//! Cedar authorization.
//!
//! Decision stage: deny unless Cedar returns Allow without diagnostics errors.

use std::collections::HashSet;
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    Request as CedarRequest,
};

use crate::contract::VerifiedContract;
use crate::request::ValidatedRequest;

/// Authorization failures (all map to DENY at the API boundary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PolicyError {
    Forbidden,
    EvaluationError(String),
    NoMatchingPolicy,
    RequestBuild(String),
    EntityBuild(String),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::Forbidden => write!(f, "forbidden action"),
            PolicyError::EvaluationError(e) => write!(f, "cedar evaluation error: {e}"),
            PolicyError::NoMatchingPolicy => write!(f, "no matching policy"),
            PolicyError::RequestBuild(e) => write!(f, "request build error: {e}"),
            PolicyError::EntityBuild(e) => write!(f, "entity build error: {e}"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl PolicyError {
    /// Stable, coarse reason code for diagnostics; details stay in `Display`.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            PolicyError::Forbidden => "forbidden",
            PolicyError::NoMatchingPolicy => "no_matching_permit",
            PolicyError::EvaluationError(_) => "evaluation_error",
            PolicyError::RequestBuild(_) | PolicyError::EntityBuild(_) => "invalid_request",
        }
    }
}

fn entity_uid(type_name: &str, id: &str) -> Result<EntityUid, PolicyError> {
    let tn = EntityTypeName::from_str(type_name)
        .map_err(|e| PolicyError::RequestBuild(format!("type {type_name}: {e}")))?;
    let eid =
        EntityId::from_str(id).map_err(|e| PolicyError::RequestBuild(format!("id {id}: {e}")))?;
    Ok(EntityUid::from_type_name_and_id(tn, eid))
}

fn build_entities(
    req: &ValidatedRequest,
    contract: &VerifiedContract,
) -> Result<Entities, PolicyError> {
    let principal_uid = entity_uid("Agent", req.principal())?;
    let resource_uid = entity_uid("Resource", req.resource())?;

    let principal = Entity::new(
        principal_uid,
        std::collections::HashMap::new(),
        HashSet::new(),
    )
    .map_err(|e| PolicyError::EntityBuild(e.to_string()))?;
    let resource = Entity::new(
        resource_uid,
        std::collections::HashMap::new(),
        HashSet::new(),
    )
    .map_err(|e| PolicyError::EntityBuild(e.to_string()))?;

    // Passing the schema validates the entities and adds the schema's action
    // entities, so `action in Action::"group"` works for declared action groups.
    Entities::from_entities([principal, resource], Some(&contract.schema))
        .map_err(|e| PolicyError::EntityBuild(e.to_string()))
}

fn build_cedar_request(
    req: &ValidatedRequest,
    contract: &VerifiedContract,
) -> Result<CedarRequest, PolicyError> {
    let principal = entity_uid("Agent", req.principal())?;
    let action = entity_uid("Action", req.action())?;
    let resource = entity_uid("Resource", req.resource())?;

    let ctx_json = serde_json::Value::Object(req.arguments().clone());
    let context = match ctx_json.as_object() {
        Some(obj) if obj.is_empty() => Context::empty(),
        _ => Context::from_json_value(ctx_json, Some((&contract.schema, &action)))
            .map_err(|e| PolicyError::RequestBuild(format!("context: {e}")))?,
    };

    CedarRequest::new(principal, action, resource, context, Some(&contract.schema))
        .map_err(|e| PolicyError::RequestBuild(e.to_string()))
}

/// Authorize the exact proposed arguments against a verified contract.
pub(crate) fn authorize(
    req: &ValidatedRequest,
    contract: &VerifiedContract,
) -> Result<(), PolicyError> {
    let cedar_request = build_cedar_request(req, contract)?;
    let entities = build_entities(req, contract)?;
    let response = Authorizer::new().is_authorized(&cedar_request, &contract.policies, &entities);
    check_response(&response)
}

/// Apply RuleLatch's authorization acceptance rules to a Cedar [`cedar_policy::Response`].
///
/// DENY unless: `Allow` AND zero diagnostics errors AND at least one determining policy.
pub(crate) fn check_response(response: &cedar_policy::Response) -> Result<(), PolicyError> {
    let diagnostics = response.diagnostics();
    let errors: Vec<String> = diagnostics.errors().map(|e| e.to_string()).collect();
    if !errors.is_empty() {
        // RuleLatch hard-fails on any Cedar evaluation error, even if Decision::Allow.
        return Err(PolicyError::EvaluationError(errors.join("; ")));
    }

    match response.decision() {
        Decision::Allow => {
            let reasons: Vec<_> = diagnostics.reason().collect();
            if reasons.is_empty() {
                Err(PolicyError::NoMatchingPolicy)
            } else {
                Ok(())
            }
        }
        Decision::Deny => {
            let reasons: Vec<_> = diagnostics.reason().collect();
            if reasons.is_empty() {
                Err(PolicyError::NoMatchingPolicy)
            } else {
                Err(PolicyError::Forbidden)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cedar_policy::{PolicyId, Response};
    use std::collections::HashSet;

    #[test]
    fn requires_determining_policy_and_allow_decision() {
        let mut reasons = HashSet::new();
        reasons.insert(PolicyId::new("policy0"));
        // The live evaluation-error case is covered in lib.rs.
        let ok = Response::new(Decision::Allow, reasons.clone(), vec![]);
        assert!(check_response(&ok).is_ok());

        let allow_no_reason = Response::new(Decision::Allow, HashSet::new(), vec![]);
        assert_eq!(
            check_response(&allow_no_reason),
            Err(PolicyError::NoMatchingPolicy)
        );

        let deny = Response::new(Decision::Deny, reasons, vec![]);
        assert_eq!(check_response(&deny), Err(PolicyError::Forbidden));
    }
}
