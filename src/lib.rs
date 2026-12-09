//! RuleLatch — deterministic authorization for mediated tool calls.
//! Experimental research prototype; see SECURITY.md for the trust model.
pub mod contract;
mod policy;
mod request;
use contract::{ContractError, ContractPaths, VerifiedContract, load_and_verify};
pub use request::MAX_REQUEST_BYTES;

/// Why a proposal was not authorized. Every variant means DENY.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    reason: &'static str,
    detail: String,
}

impl Denial {
    /// Stable reason code: `invalid_request`, `forbidden`,
    /// `no_matching_permit` or `evaluation_error`.
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason, self.detail)
    }
}

impl std::error::Error for Denial {}

/// A verified, validated contract snapshot held in memory. The contract is
/// read once by `load`; the CLI `check` command loads it again on every call.
/// The principal is host-configured and validated at load time.
pub struct Runtime {
    contract: VerifiedContract,
    principal: String,
}

impl Runtime {
    pub fn load(
        paths: &ContractPaths,
        key: &[u8; 32],
        principal: impl Into<String>,
    ) -> Result<Self, ContractError> {
        let principal = principal.into();
        if !request::valid_name(&principal) {
            return Err(ContractError::InvalidPrincipal);
        }
        Ok(Self {
            contract: load_and_verify(paths, key)?,
            principal,
        })
    }

    /// Authorization only. The trusted adapter must execute the exact checked
    /// call, and must not expose another route to the protected operation.
    pub fn check(&self, proposal: &str) -> Result<(), Denial> {
        let req =
            request::parse_and_validate(proposal, &self.principal).map_err(|detail| Denial {
                reason: "invalid_request",
                detail,
            })?;
        policy::authorize(&req, &self.contract).map_err(|e| Denial {
            reason: e.reason(),
            detail: e.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{sign_contract, verify_bytes};
    use ed25519_dalek::SigningKey;
    const POLICY: &[u8] = include_bytes!("../contracts/policy.cedar");
    const SCHEMA: &[u8] = include_bytes!("../contracts/schema.cedarschema");
    const GOOD: &str =
        r#"{"tool":"send_email","arguments":{"recipient":"alice@example.com","subject":"report"}}"#;
    // Test fixture only. No runtime path trusts this key by default.
    const SECRET: [u8; 32] = [42; 32];
    fn runtime(principal: &str) -> Runtime {
        let signature = sign_contract(POLICY, SCHEMA, &SECRET);
        let key = SigningKey::from_bytes(&SECRET).verifying_key();
        Runtime {
            contract: verify_bytes(POLICY, SCHEMA, &signature, key.as_bytes()).unwrap(),
            principal: principal.to_string(),
        }
    }
    #[test]
    fn permitted_and_denied_calls() {
        let r = runtime("agent");
        assert!(r.check(GOOD).is_ok());
        assert!(r.check(&GOOD.replace("alice@", "attacker@")).is_err());
        assert!(r.check(&GOOD.replace("send_email", "unknown")).is_err());
        assert!(runtime("other").check(GOOD).is_err());
    }
    #[test]
    fn rejects_spoofing_and_bad_arguments() {
        let r = runtime("agent");
        for bad in [
            "{",
            r#"{"tool":"send_email","arguments":{},"principal":"agent"}"#,
            r#"{"tool":"send_email","arguments":{},"resource":"send_email"}"#,
            r#"{"tool":"send_email","arguments":{},"context":{"approved":true}}"#,
            r#"{"tool":"send_email","arguments":{"recipient":"alice@example.com"}}"#,
            r#"{"tool":"send_email","arguments":{"recipient":"alice@example.com","subject":17}}"#,
            r#"{"tool":"send_email","arguments":{"recipient":"alice@example.com","subject":"ok","extra":true}}"#,
            r#"{"tool":"send_email","arguments":{"recipient":"alice@example.com","subject":["report"]}}"#,
            r#"{"tool":"send_email","arguments":{"recipient":"alice@example.com","subject":{"__extn":{}}}}"#,
        ] {
            assert!(r.check(bad).is_err(), "accepted {bad}");
        }
        assert!(r.check(&" ".repeat(MAX_REQUEST_BYTES + 1)).is_err());
    }
    #[test]
    fn rejects_tampered_contract_and_untrusted_key() {
        let sig = sign_contract(POLICY, SCHEMA, &SECRET);
        let key = SigningKey::from_bytes(&SECRET).verifying_key();
        let other = SigningKey::from_bytes(&[43; 32]).verifying_key();
        assert!(verify_bytes(POLICY, SCHEMA, &sig, key.as_bytes()).is_ok());
        let mut tampered = POLICY.to_vec();
        tampered.push(b' ');
        assert!(verify_bytes(&tampered, SCHEMA, &sig, key.as_bytes()).is_err());
        let mut tampered = SCHEMA.to_vec();
        tampered.push(b' ');
        assert!(verify_bytes(POLICY, &tampered, &sig, key.as_bytes()).is_err());
        assert!(verify_bytes(POLICY, SCHEMA, &sig, other.as_bytes()).is_err());
        assert!(verify_bytes(POLICY, SCHEMA, &sig[..63], key.as_bytes()).is_err());
        let invalid = b"not a policy";
        let invalid_sig = sign_contract(invalid, SCHEMA, &SECRET);
        assert!(verify_bytes(invalid, SCHEMA, &invalid_sig, key.as_bytes()).is_err());
    }
    fn runtime_for(policy: &[u8], schema: &[u8]) -> Runtime {
        let sig = sign_contract(policy, schema, &SECRET);
        let key = SigningKey::from_bytes(&SECRET).verifying_key();
        Runtime {
            contract: verify_bytes(policy, schema, &sig, key.as_bytes()).unwrap(),
            principal: "agent".into(),
        }
    }
    fn contract_error(policy: &[u8], schema: &[u8]) -> String {
        let sig = sign_contract(policy, schema, &SECRET);
        let key = SigningKey::from_bytes(&SECRET).verifying_key();
        match verify_bytes(policy, schema, &sig, key.as_bytes()) {
            Ok(_) => panic!("contract unexpectedly accepted"),
            Err(e) => e.to_string(),
        }
    }
    fn reason(r: &Runtime, proposal: &str) -> &'static str {
        r.check(proposal).unwrap_err().reason()
    }

    #[test]
    fn duplicate_argument_keys_are_rejected() {
        let r = runtime("agent");
        for dup in [
            r#"{"tool":"send_email","arguments":{"recipient":"x@evil.com","recipient":"alice@example.com","subject":"s"}}"#,
            r#"{"tool":"send_email","arguments":{"recipient":"alice@example.com","subject":"s","subject":"s"}}"#,
            r#"{"tool":"send_email","tool":"send_email","arguments":{"recipient":"alice@example.com","subject":"s"}}"#,
        ] {
            assert_eq!(reason(&r, dup), "invalid_request", "accepted {dup}");
        }
        // Nested records are checked too.
        let schema = br#"entity Agent; entity Resource; action "go" appliesTo { principal: Agent, resource: Resource, context: { to: { addr: String } } };"#;
        let policy = br#"permit(principal, action, resource) when { context.to.addr == "ok" };"#;
        let r = runtime_for(policy, schema);
        assert!(
            r.check(r#"{"tool":"go","arguments":{"to":{"addr":"ok"}}}"#)
                .is_ok()
        );
        assert_eq!(
            reason(
                &r,
                r#"{"tool":"go","arguments":{"to":{"addr":"bad","addr":"ok"}}}"#
            ),
            "invalid_request"
        );
    }

    #[test]
    fn denial_reasons_are_specific() {
        let r = runtime("agent");
        assert_eq!(reason(&r, "{"), "invalid_request");
        assert_eq!(
            reason(&r, r#"{"tool":"unknown","arguments":{}}"#),
            "invalid_request"
        );
        assert_eq!(
            reason(&r, &GOOD.replace("alice@", "attacker@")),
            "no_matching_permit"
        );
        let schema = br#"entity Agent; entity Resource; action "go" appliesTo { principal: Agent, resource: Resource, context: { n: Long } };"#;
        let policy = br#"permit(principal, action, resource); forbid(principal, action, resource) when { context.n > 5 };"#;
        let r = runtime_for(policy, schema);
        assert!(r.check(r#"{"tool":"go","arguments":{"n":1}}"#).is_ok());
        assert_eq!(
            reason(&r, r#"{"tool":"go","arguments":{"n":9}}"#),
            "forbidden"
        );
    }

    #[test]
    fn erroring_forbid_still_denies() {
        // Cedar skips a forbid policy whose evaluation errors and could return
        // Allow; RuleLatch must deny whenever any evaluation error occurs.
        let schema = br#"entity Agent; entity Resource; action "go" appliesTo { principal: Agent, resource: Resource, context: { n: Long } };"#;
        let policy = br#"permit(principal, action, resource); forbid(principal, action, resource) when { context.n * 9223372036854775807 > 0 };"#;
        let r = runtime_for(policy, schema);
        assert!(r.check(r#"{"tool":"go","arguments":{"n":0}}"#).is_ok());
        assert_eq!(
            reason(&r, r#"{"tool":"go","arguments":{"n":2}}"#),
            "evaluation_error"
        );
    }

    #[test]
    fn action_groups_and_optional_attributes_work() {
        let schema = br#"entity Agent; entity Resource; action "messaging"; action "send" in ["messaging"] appliesTo { principal: Agent, resource: Resource, context: { cc?: String } };"#;
        let policy = br#"permit(principal, action in Action::"messaging", resource) unless { context has cc };"#;
        let r = runtime_for(policy, schema);
        assert!(r.check(r#"{"tool":"send","arguments":{}}"#).is_ok());
        assert_eq!(
            reason(&r, r#"{"tool":"send","arguments":{"cc":"x"}}"#),
            "no_matching_permit"
        );
        // A group without appliesTo cannot be requested as a tool.
        assert_eq!(
            reason(&r, r#"{"tool":"messaging","arguments":{}}"#),
            "invalid_request"
        );
        // Optional entity attributes are accepted (never supplied at runtime).
        let schema = br#"entity Agent { level?: Long }; entity Resource; action "go" appliesTo { principal: Agent, resource: Resource, context: {} };"#;
        let r = runtime_for(br#"permit(principal, action, resource);"#, schema);
        assert!(r.check(r#"{"tool":"go","arguments":{}}"#).is_ok());
    }

    #[test]
    fn unsupported_schema_features_are_rejected_at_signing() {
        let permit_all = br#"permit(principal, action, resource);"#;
        for (schema, expected) in [
            (
                &br#"namespace App { entity Agent; entity Resource; action "go" appliesTo { principal: Agent, resource: Resource }; }"#[..],
                "namespaced",
            ),
            (
                br#"entity Agent { level: Long }; entity Resource; action "go" appliesTo { principal: Agent, resource: Resource };"#,
                "required attributes",
            ),
            (
                br#"entity Agent enum ["agent"]; entity Resource; action "go" appliesTo { principal: Agent, resource: Resource };"#,
                "enumerated",
            ),
            (
                br#"entity Group; entity Agent in [Group]; entity Resource; action "go" appliesTo { principal: Agent, resource: Resource };"#,
                "exactly Agent and Resource",
            ),
            (
                br#"entity Agent; entity Resource; action "send email" appliesTo { principal: Agent, resource: Resource };"#,
                "tool names",
            ),
            (
                br#"entity Agent; entity Resource; action "go" appliesTo { principal: Resource, resource: Agent };"#,
                "must apply to principal Agent",
            ),
        ] {
            let err = contract_error(permit_all, schema);
            assert!(err.contains(expected), "{expected}: got {err}");
        }
    }

    #[test]
    fn signatures_are_domain_separated() {
        use ed25519_dalek::Signer;
        // A signature over the legacy message layout without domain separation is rejected.
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&(POLICY.len() as u64).to_le_bytes());
        legacy.extend_from_slice(POLICY);
        legacy.extend_from_slice(&(SCHEMA.len() as u64).to_le_bytes());
        legacy.extend_from_slice(SCHEMA);
        let signing = SigningKey::from_bytes(&SECRET);
        let sig = signing.sign(&legacy).to_bytes();
        let key = signing.verifying_key();
        assert!(verify_bytes(POLICY, SCHEMA, &sig, key.as_bytes()).is_err());
        assert!(
            crate::contract::canonical_bytes(POLICY, SCHEMA)
                .starts_with(crate::contract::SIGNATURE_DOMAIN)
        );
    }

    #[test]
    fn rejects_non_utf8_contracts_and_weak_keys() {
        let bad = b"permit(principal, action, resource); \xff";
        assert!(contract_error(bad, SCHEMA).contains("policy parse error"));
        assert!(contract_error(POLICY, b"\xff").contains("schema parse error"));
        let sig = sign_contract(POLICY, SCHEMA, &SECRET);
        // The identity point is a weak key: rejected by verify_strict.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(verify_bytes(POLICY, SCHEMA, &sig, &identity).is_err());
        assert!(verify_bytes(POLICY, SCHEMA, &sig, &[0u8; 32]).is_err());
    }

    #[test]
    fn evaluation_error_overrides_allow() {
        let schema = br#"entity Agent; entity Resource; action "count" appliesTo { principal: Agent, resource: Resource, context: { count: Long } };"#;
        let policy = br#"permit(principal, action == Action::"count", resource); permit(principal, action == Action::"count", resource) when { context.count + 1 > 0 };"#;
        let sig = sign_contract(policy, schema, &SECRET);
        let key = SigningKey::from_bytes(&SECRET).verifying_key();
        let r = Runtime {
            contract: verify_bytes(policy, schema, &sig, key.as_bytes()).unwrap(),
            principal: "agent".into(),
        };
        assert!(
            r.check(r#"{"tool":"count","arguments":{"count":1}}"#)
                .is_ok()
        );
        assert!(
            r.check(r#"{"tool":"count","arguments":{"count":9223372036854775807}}"#)
                .is_err()
        );
    }
}
