//! L2 gene store (PROJECT_PLAN §8.5 + §8.8 `genes/`, ADR-0004 decision 3
//! "slow" lane; NeuroVulture `genes/strategy.py` crystallize→cross→
//! mutate→prune loop precedent, clean-room).
//!
//! Long-horizon adaptation lives here: **strategies that actually produce
//! crackable material win**. A gene freezes one strategy (a capture lever
//! in M2; decider-plan parameters later) with its params, a
//! crack-validated confidence, and the context it earns in (quality/PMF
//! class). The loop:
//!
//! - [`GeneStore::crystallize`] — crack-validated reward only: a confirmed
//!   crack crystallizes the producing strategy's gene, raising its
//!   confidence toward 1.0. Telemetry alone never crystallizes (that is
//!   the L1 bandit's job — the two lanes never blur).
//! - [`GeneStore::cross`] — blend two genes' numeric params (the child
//!   starts at the parents' mean confidence: crossing earns nothing by
//!   itself, only by cracking).
//! - [`GeneStore::mutate`] — jitter one numeric param (exploration).
//! - [`GeneStore::prune`] — drop genes below a confidence floor after
//!   [`GeneStore::decay_idle`] has aged unvalidated genes down (the
//!   selection pressure: slow timescale, days not seconds).
//!
//! Durability: JSONL per §8.8 `genes/` (one gene per line: params,
//! confidence, context), append-safe reload. Deterministic, KB-scale.

use serde::{Deserialize, Serialize};

/// Confidence gained per crack-validated crystallization.
pub const CRYSTALLIZE_STEP: f64 = 0.2;
/// Confidence a newly created (first-cracked) gene starts at.
pub const GENE_BIRTH_CONFIDENCE: f64 = 0.1;
/// Idle-decay scale: confidence lost per idle day per `decay_per_idle_day`
/// weight unit (0.01 → a max-confidence gene dies in ~100 unvalidated
/// days at the default weight — the slow lane stays slow).
pub const GENE_DECAY_PER_UNIT_PER_DAY: f64 = 0.01;
/// Default prune floor: genes under this confidence are culled.
pub const DEFAULT_PRUNE_FLOOR: f64 = 0.05;

/// One crystallized strategy gene (§8.8 `genes/` record shape).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Gene {
    /// Strategy identity (e.g. the lever name that produced the material).
    pub id: String,
    /// Frozen strategy params (typed JSON; numeric params cross/mutate).
    pub params: serde_json::Value,
    /// Crack-validated confidence in [0, 1].
    pub confidence: f64,
    /// The context this gene earns in (e.g. "quality=eapol,pmf=false").
    pub context: String,
    /// Last validation/update epoch seconds (injected clock).
    pub updated_epoch_s: u64,
}

/// The L2 gene store: a JSONL-recorded population of [`Gene`]s, keyed by
/// `id` (deduped — one gene per strategy identity).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GeneStore {
    genes: Vec<Gene>,
}

impl GeneStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Crack-validated crystallization (ADR-0004 slow lane): raise the
    /// gene's confidence toward 1.0, or create it at birth confidence.
    /// `params`/`context` refresh on every validation (the latest
    /// crack-validated evidence wins).
    pub fn crystallize(&mut self, gene: &Gene) {
        match self.genes.iter_mut().find(|g| g.id == gene.id) {
            Some(existing) => {
                existing.confidence = (existing.confidence + CRYSTALLIZE_STEP).min(1.0);
                existing.params = gene.params.clone();
                existing.context = gene.context.clone();
                existing.updated_epoch_s = gene.updated_epoch_s;
            }
            None => {
                let mut born = gene.clone();
                born.confidence = GENE_BIRTH_CONFIDENCE.max(gene.confidence);
                self.genes.push(born);
            }
        }
    }

    /// Age unvalidated genes: each full idle day since the last
    /// validation costs `decay_per_idle_day * GENE_DECAY_PER_UNIT_PER_DAY`
    /// confidence (floor 0). Validation resets the clock — this is the
    /// selection pressure [`GeneStore::prune`] feeds on.
    pub fn decay_idle(&mut self, now_epoch_s: u64, decay_per_idle_day: i32) {
        if decay_per_idle_day <= 0 {
            return;
        }
        for g in self.genes.iter_mut() {
            let idle_s = now_epoch_s.saturating_sub(g.updated_epoch_s);
            let idle_days = idle_s / 86_400;
            if idle_days == 0 {
                continue;
            }
            let loss = idle_days as f64 * decay_per_idle_day as f64 * GENE_DECAY_PER_UNIT_PER_DAY;
            g.confidence = (g.confidence - loss).max(0.0);
        }
    }

    /// Cull genes below the confidence floor; returns how many were
    /// removed (the loop's "prune" step).
    pub fn prune(&mut self, floor: f64) -> usize {
        let before = self.genes.len();
        self.genes.retain(|g| g.confidence >= floor);
        before - self.genes.len()
    }

    /// Cross two genes (NeuroVulture loop): numeric params blend to the
    /// mean; the child starts at the parents' mean confidence — crossing
    /// earns nothing by itself, only by cracking. `None` if either parent
    /// is missing or both share the same id.
    pub fn cross(&mut self, a_id: &str, b_id: &str, now_epoch_s: u64) -> Option<Gene> {
        let a = self.genes.iter().find(|g| g.id == a_id)?;
        let b = self.genes.iter().find(|g| g.id == b_id)?;
        if a_id == b_id {
            return None;
        }
        let child = Gene {
            id: format!("{a_id}+{b_id}"),
            params: blend_params(&a.params, &b.params),
            confidence: (a.confidence + b.confidence) / 2.0,
            context: if a.context == b.context {
                a.context.clone()
            } else {
                format!("{}|{}", a.context, b.context)
            },
            updated_epoch_s: now_epoch_s,
        };
        Some(child)
    }

    /// Insert a crossed/mutated child into the population (deduped by id:
    /// re-crossing replaces the previous child).
    pub fn insert_child(&mut self, child: Gene) {
        match self.genes.iter_mut().find(|g| g.id == child.id) {
            Some(existing) => *existing = child,
            None => self.genes.push(child),
        }
    }

    /// Mutate a gene in place: jitter the first numeric leaf of its params
    /// by ±10% (deterministic exploration — the seed is the gene's own
    /// confidence, so mutation is reproducible per state).
    pub fn mutate(&mut self, id: &str) -> bool {
        let Some(gene) = self.genes.iter_mut().find(|g| g.id == id) else {
            return false;
        };
        jitter_numeric(&mut gene.params, gene.confidence);
        true
    }

    /// The strongest gene for a context prefix (the decider's slow-lane
    /// preference input). `None` when nothing has crystallized yet.
    pub fn best_for(&self, context: &str) -> Option<&Gene> {
        self.genes
            .iter()
            .filter(|g| g.context.starts_with(context) || g.context == context)
            .max_by(|a, b| {
                a.confidence
                    .partial_cmp(&b.confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.id.cmp(&b.id))
            })
    }

    pub fn get(&self, id: &str) -> Option<&Gene> {
        self.genes.iter().find(|g| g.id == id)
    }

    pub fn len(&self) -> usize {
        self.genes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.genes.is_empty()
    }

    /// Serialize as JSONL (one gene per line) for §8.8 durable persistence.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for g in &self.genes {
            out.push_str(&serde_json::to_string(g).expect("gene serialization"));
            out.push('\n');
        }
        out
    }

    /// Parse JSONL (strict: a malformed line is an error — fail closed,
    /// the same contract as the manifest store).
    pub fn from_jsonl(text: &str) -> Result<Self, String> {
        let mut genes = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let gene: Gene =
                serde_json::from_str(line).map_err(|e| format!("gene line {}: {e}", i + 1))?;
            genes.push(gene);
        }
        Ok(Self { genes })
    }
}

/// Blend two param objects: numeric leaves average, non-numeric leaves
/// take the left parent's value (deterministic, type-safe).
fn blend_params(a: &serde_json::Value, b: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            let avg = (x.as_f64().unwrap_or(0.0) + y.as_f64().unwrap_or(0.0)) / 2.0;
            serde_json::json!(avg)
        }
        (Value::Object(x), Value::Object(y)) => {
            let mut out = serde_json::Map::new();
            for (k, v) in x {
                out.insert(k.clone(), blend_params(v, y.get(k).unwrap_or(v)));
            }
            Value::Object(out)
        }
        _ => a.clone(),
    }
}

/// Deterministic ±10% jitter on the first numeric leaf found (depth-first,
/// key order). The jitter direction derives from the gene's confidence so
/// the same state always mutates the same way.
fn jitter_numeric(params: &mut serde_json::Value, seed: f64) {
    let factor = if seed >= 0.5 { 1.1 } else { 0.9 };
    jitter_leaf(params, factor);
}

fn jitter_leaf(v: &mut serde_json::Value, factor: f64) -> bool {
    match v {
        serde_json::Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                *v = serde_json::json!(f * factor);
                true
            } else {
                false
            }
        }
        serde_json::Value::Object(map) => {
            for (_, child) in map.iter_mut() {
                if jitter_leaf(child, factor) {
                    return true;
                }
            }
            false
        }
        serde_json::Value::Array(items) => {
            for child in items.iter_mut() {
                if jitter_leaf(child, factor) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_700_000_000;

    fn gene(id: &str, confidence: f64, param: f64) -> Gene {
        Gene {
            id: id.into(),
            params: serde_json::json!({"dwell_ms": param}),
            confidence,
            context: "quality=eapol,pmf=false".into(),
            updated_epoch_s: T0,
        }
    }

    /// The slow lane: only crack-validated crystallization raises
    /// confidence; birth starts low; repeated validation converges to 1.0.
    #[test]
    fn crystallize_requires_validation_and_converges() {
        let mut store = GeneStore::new();
        assert!(store.get("quiet_assoc").is_none());
        store.crystallize(&gene("quiet_assoc", 0.0, 300.0));
        let g = store.get("quiet_assoc").expect("born");
        assert_eq!(g.confidence, GENE_BIRTH_CONFIDENCE, "birth confidence");
        // Repeated crack-validated wins converge to 1.0, never past.
        for i in 1..=10 {
            store.crystallize(&gene("quiet_assoc", 0.0, 300.0 + i as f64));
        }
        let g = store.get("quiet_assoc").expect("row");
        assert_eq!(g.confidence, 1.0, "capped at 1.0");
        assert_eq!(
            g.params,
            serde_json::json!({"dwell_ms": 310.0}),
            "latest evidence wins"
        );
    }

    /// Idle decay ages unvalidated genes down (the selection pressure),
    /// and prune culls what aging exposes. Validation resets the clock.
    #[test]
    fn idle_decay_and_prune_cull_the_unvalidated() {
        let mut store = GeneStore::new();
        store.crystallize(&gene("weak", 0.0, 100.0)); // 0.1 birth
        store.crystallize(&gene("strong", 0.0, 200.0));
        for _ in 0..5 {
            store.crystallize(&gene("strong", 0.0, 200.0)); // → 1.0... 0.1+1.0 capped
        }
        // 30 idle days at the default weight: -0.01/day per unit — the
        // weak gene ages out, the validated one survives.
        store.decay_idle(T0 + 30 * 86_400, 1);
        let weak = store.get("weak").expect("weak").confidence;
        let strong = store.get("strong").expect("strong").confidence;
        assert!(weak < GENE_BIRTH_CONFIDENCE && strong > weak);
        // Prune culls the aged-out weak gene, keeps the validated one.
        let culled = store.prune(DEFAULT_PRUNE_FLOOR);
        assert_eq!(culled, 1);
        assert!(store.get("weak").is_none());
        assert!(store.get("strong").is_some());
        // Decay is a no-op at weight 0 (fail-safe: never age what cannot
        // be re-validated).
        let mut frozen = GeneStore::new();
        frozen.crystallize(&gene("x", 0.0, 1.0));
        let before = frozen.get("x").expect("x").confidence;
        frozen.decay_idle(T0 + 10 * 86_400, 0);
        assert_eq!(frozen.get("x").expect("x").confidence, before);
    }

    /// The NeuroVulture loop shape: cross blends numeric params and
    /// inherits mean confidence; mutate jitters deterministically; both
    /// children join the population deduped by id.
    #[test]
    fn cross_and_mutate_produce_children() {
        let mut store = GeneStore::new();
        store.crystallize(&gene("lever_a", 0.0, 100.0));
        store.crystallize(&gene("lever_b", 0.0, 300.0));
        let child = store.cross("lever_a", "lever_b", T0 + 1).expect("cross");
        assert_eq!(
            child.params,
            serde_json::json!({"dwell_ms": 200.0}),
            "numeric mean"
        );
        assert_eq!(child.confidence, GENE_BIRTH_CONFIDENCE, "mean of births");
        // Same-id cross is rejected (a strategy cannot cross with itself).
        assert!(store.cross("lever_a", "lever_a", T0).is_none());
        store.insert_child(child);
        assert_eq!(store.len(), 3);
        // Mutate: deterministic per state — same confidence ⇒ same factor.
        store.mutate("lever_a");
        let v = store.get("lever_a").expect("a").params["dwell_ms"]
            .as_f64()
            .unwrap();
        assert!(
            (v - 90.0).abs() < 1e-9,
            "low-confidence genes jitter down: {v}"
        );
        store.mutate("lever_a");
        let v2 = store.get("lever_a").expect("a").params["dwell_ms"]
            .as_f64()
            .unwrap();
        assert!(
            (v2 - 81.0).abs() < 1e-6,
            "mutation compounds deterministically: {v2}"
        );
    }

    /// §8.8 durability: JSONL round-trip preserves the population, and
    /// malformed lines fail loud (same contract as manifests).
    #[test]
    fn jsonl_roundtrip_and_strict_parse() {
        let mut store = GeneStore::new();
        store.crystallize(&gene("quiet_assoc", 0.0, 300.0));
        store.crystallize(&gene("csa_lure", 0.0, 150.0));
        let text = store.to_jsonl();
        let loaded = GeneStore::from_jsonl(&text).expect("roundtrip");
        assert_eq!(loaded, store);
        assert!(GeneStore::from_jsonl("{broken\n").is_err(), "strict parse");
        assert!(GeneStore::from_jsonl("").expect("empty").is_empty());
    }

    /// Context preference: best_for returns the strongest gene whose
    /// context matches the prefix (the decider's slow-lane input).
    #[test]
    fn best_for_prefers_confidence_within_context() {
        let mut store = GeneStore::new();
        let mut weak = gene("a", 0.0, 1.0);
        weak.context = "quality=pmkid,pmf=true".into();
        let mut strong = gene("b", 0.0, 2.0);
        strong.context = "quality=pmkid,pmf=true".into();
        store.crystallize(&weak);
        for _ in 0..5 {
            store.crystallize(&strong);
        }
        store.crystallize(&gene("c", 0.0, 3.0)); // different context
        assert_eq!(
            store.best_for("quality=pmkid").expect("best").id,
            "b",
            "highest-confidence gene for the context"
        );
        assert!(store.best_for("quality=partial").is_none());
    }
}
