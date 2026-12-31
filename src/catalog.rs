//! Action catalog: typed schema + validation (ADR-0007, ADR-0002).
//!
//! The generated catalog (`assets/actions.generated.json`, emitted by
//! `tools/codegen.py` from the hand-authored definitions in `actions/`) is
//! the single source of truth for what the device can do. Rust consumes it
//! here; the Python plugin SDK loads the same generated JSON, so schema,
//! gate, and docs cannot drift across the two languages.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// Generated catalog embedded at compile time (freshness enforced in CI).
pub const GENERATED_CATALOG: &str = include_str!("../assets/actions.generated.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    String,
    Int,
    Float,
    Bool,
    Enum,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionParam {
    pub name: String,
    #[serde(rename = "type")]
    pub param_type: ParamType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub min: Option<f64>,
    #[serde(default)]
    pub max: Option<f64>,
    #[serde(default)]
    pub enum_values: Vec<String>,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionSpec {
    pub id: String,
    pub version: String,
    pub description: String,
    #[serde(default)]
    pub params: Vec<ActionParam>,
    #[serde(default)]
    pub returns: Vec<String>,
    pub risk_tier: RiskTier,
    /// Arm that must be set for this action to dispatch (ADR-0002).
    /// `None` means always available (passive / maintenance actions).
    #[serde(default)]
    pub arm_required: Option<String>,
    #[serde(default)]
    pub scope_class: String,
    /// Parent action whose success unlocks this child (Bjorn gating pattern,
    /// tracked per target host).
    #[serde(default)]
    pub parent: Option<String>,
    /// Any-of parent list: satisfied when ANY listed parent succeeded for
    /// the target (Bjorn pattern: one child gated by several equivalent
    /// parents, e.g. exfil after any credential crack).
    #[serde(default)]
    pub parents: Vec<String>,
    /// Port-condition gating (Bjorn port-match): dispatch only when at least
    /// one listed port is verified open on the target. Empty = no condition;
    /// unverified port state is a denial (fail-closed).
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default = "default_timeout_s")]
    pub timeout_s: u64,
}

fn default_timeout_s() -> u64 {
    30
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Catalog {
    pub schema_version: String,
    pub actions: Vec<ActionSpec>,
}

impl ActionSpec {
    /// Field-level validation. Catalog-level checks (unique ids, parent
    /// references) live in [`Catalog::validate`].
    pub fn validate(&self) -> Result<(), String> {
        let id_ok = !self.id.is_empty()
            && self
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !id_ok {
            return Err(format!("action id {:?} has invalid characters", self.id));
        }
        if self.version.is_empty() {
            return Err(format!("action {} has empty version", self.id));
        }
        if self.timeout_s == 0 || self.timeout_s > 3600 {
            return Err(format!(
                "action {} timeout_s {} out of range (1..=3600)",
                self.id, self.timeout_s
            ));
        }
        // Risk-tier enforcement (m5 audit, ADR-0002): a high-risk action
        // must declare its capability arm — default-off arming is the
        // buttonless device's safety contract, and the tier is what makes
        // the contract mandatory (an unarmed high-risk action can never
        // ship with CI green).
        if self.risk_tier == RiskTier::High && self.arm_required.is_none() {
            return Err(format!(
                "action {} is high-risk but declares no arm_required (default-off capability arming)",
                self.id
            ));
        }
        let mut seen_ports: HashSet<u16> = HashSet::new();
        for p in &self.ports {
            if *p == 0 {
                return Err(format!("action {} has port condition 0", self.id));
            }
            if !seen_ports.insert(*p) {
                return Err(format!("action {} has duplicate port {}", self.id, p));
            }
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for p in &self.params {
            if p.name.is_empty() {
                return Err(format!("action {} has empty param name", self.id));
            }
            if !seen.insert(p.name.as_str()) {
                return Err(format!("action {} has duplicate param {}", self.id, p.name));
            }
            if p.param_type == ParamType::Enum && p.enum_values.is_empty() {
                return Err(format!(
                    "action {} param {} is enum without values",
                    self.id, p.name
                ));
            }
            if let (Some(min), Some(max)) = (p.min, p.max) {
                if min > max {
                    return Err(format!("action {} param {} has min > max", self.id, p.name));
                }
            }
        }
        Ok(())
    }
}

impl Catalog {
    /// Parse + validate a catalog JSON string (used for the embedded
    /// generated catalog and in tests).
    pub fn parse_generated(json: &str) -> Result<Catalog, String> {
        let catalog: Catalog = serde_json::from_str(json).map_err(|e| e.to_string())?;
        catalog.validate()?;
        Ok(catalog)
    }

    /// Load the generated catalog embedded at compile time.
    pub fn load_generated() -> Result<Catalog, String> {
        Catalog::parse_generated(GENERATED_CATALOG)
    }

    pub fn get(&self, id: &str) -> Option<&ActionSpec> {
        self.actions.iter().find(|a| a.id == id)
    }

    /// Full validation: per-action field checks, unique ids, and parent
    /// references that resolve to known actions.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version.is_empty() {
            return Err("catalog schema_version missing".into());
        }
        let mut ids: HashSet<&str> = HashSet::new();
        for a in &self.actions {
            a.validate()?;
            if !ids.insert(a.id.as_str()) {
                return Err(format!("duplicate action id {}", a.id));
            }
        }
        for a in &self.actions {
            let mut parents: Vec<&str> = Vec::new();
            if let Some(parent) = &a.parent {
                parents.push(parent);
            }
            for p in &a.parents {
                parents.push(p);
            }
            for parent in parents {
                if !ids.contains(parent) {
                    return Err(format!(
                        "action {} references unknown parent {}",
                        a.id, parent
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(id: &str) -> ActionSpec {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "version": "0.1.0",
            "description": "test action",
            "risk_tier": "low",
        }))
        .expect("valid spec fixture")
    }

    #[test]
    fn embedded_generated_catalog_loads_and_validates() {
        let catalog = Catalog::load_generated().expect("generated catalog must be valid");
        assert!(
            !catalog.actions.is_empty(),
            "M0 demo catalog must not be empty"
        );
    }

    /// Risk-tier enforcement (m5 audit, ADR-0002): every high-risk action
    /// in the generated catalog declares its capability arm — the
    /// validator makes the default-off arming contract mandatory, so an
    /// unarmed high-risk action can never ship with CI green.
    #[test]
    fn high_risk_actions_require_an_arm() {
        let catalog = Catalog::load_generated().expect("generated catalog");
        let high: Vec<_> = catalog
            .actions
            .iter()
            .filter(|a| a.risk_tier == RiskTier::High)
            .collect();
        assert!(
            !high.is_empty(),
            "fixture sanity: the catalog has high-risk actions"
        );
        for a in high {
            assert!(
                a.arm_required.is_some(),
                "action {} is high-risk but unarmed",
                a.id
            );
        }
        // The validator rejects the unarmed variant directly (and accepts
        // it once the arm is declared).
        let mut s = spec("x");
        s.risk_tier = RiskTier::High;
        assert!(s.validate().is_err(), "unarmed high-risk must be rejected");
        s.arm_required = Some("test_arm".into());
        assert!(s.validate().is_ok(), "armed high-risk must validate");
    }

    #[test]
    fn duplicate_ids_rejected() {
        let catalog = Catalog {
            schema_version: "0".into(),
            actions: vec![spec("a.b"), spec("a.b")],
        };
        assert!(catalog.validate().is_err());
    }

    #[test]
    fn unknown_parent_rejected() {
        let mut child = spec("child");
        child.parent = Some("nope".into());
        let catalog = Catalog {
            schema_version: "0".into(),
            actions: vec![child],
        };
        assert!(catalog.validate().is_err());
    }

    #[test]
    fn bad_timeout_rejected() {
        let mut s = spec("x");
        s.timeout_s = 0;
        assert!(s.validate().is_err());
        s.timeout_s = 3601;
        assert!(s.validate().is_err());
    }

    #[test]
    fn enum_without_values_rejected() {
        let mut s = spec("x");
        s.params.push(ActionParam {
            name: "mode".into(),
            param_type: ParamType::Enum,
            required: true,
            min: None,
            max: None,
            enum_values: vec![],
            description: String::new(),
        });
        assert!(s.validate().is_err());
    }

    /// M0 exit criterion (PROJECT_PLAN §9): the catalog validates a dummy
    /// action end-to-end — the same JSON path the generated artifact takes
    /// (parse + full validation) — and rejects broken variants.
    #[test]
    fn dummy_action_validates_end_to_end() {
        let json = r#"{
            "schema_version": "0",
            "actions": [
                {
                    "id": "probe.dummy_parent",
                    "version": "0.1.0",
                    "description": "dummy parent for M0 exit-criteria evidence",
                    "risk_tier": "low",
                    "params": [
                        { "name": "target", "type": "string", "required": true }
                    ]
                },
                {
                    "id": "probe.dummy_child",
                    "version": "0.1.0",
                    "description": "dummy gated child",
                    "risk_tier": "high",
                    "arm_required": "test_arm",
                    "parent": "probe.dummy_parent",
                    "ports": [22],
                    "timeout_s": 300
                }
            ]
        }"#;
        let catalog = Catalog::parse_generated(json).expect("dummy action must validate");
        let child = catalog
            .get("probe.dummy_child")
            .expect("dummy child present");
        assert_eq!(child.ports, vec![22]);
        assert_eq!(child.parent.as_deref(), Some("probe.dummy_parent"));
        // Broken variant: the child's parent reference no longer resolves.
        let broken = json.replace(
            "\"parent\": \"probe.dummy_parent\"",
            "\"parent\": \"probe.ghost\"",
        );
        assert!(Catalog::parse_generated(&broken).is_err());
    }

    #[test]
    fn invalid_id_chars_rejected() {
        let mut s = spec("ok_id-1.2");
        assert!(s.validate().is_ok());
        s.id = "has space".into();
        assert!(s.validate().is_err());
    }
}
