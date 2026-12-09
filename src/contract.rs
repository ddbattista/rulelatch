//! Signed contract verification (Ed25519).
//!
//! Authenticity stage of the gatekeeper: a policy is trusted only if its
//! exact bytes (policy + schema) verify under an operator-provisioned trusted key.

use std::fs;
use std::io::Read;
use std::path::Path;

use std::collections::HashMap;
use std::collections::HashSet;

use cedar_policy::{Entities, Entity, EntityUid, PolicySet, Schema, ValidationMode, Validator};
use ed25519_dalek::{SIGNATURE_LENGTH, Signature, VerifyingKey};

use crate::request::valid_name;

/// A policy set + schema that passed signature verification, strict Cedar
/// validation and RuleLatch's supported-feature checks.
#[derive(Debug, Clone)]
pub struct VerifiedContract {
    pub(crate) policies: PolicySet,
    pub(crate) schema: Schema,
}

/// Paths to the on-disk contract artifacts.
#[derive(Debug, Clone)]
pub struct ContractPaths {
    pub policy: std::path::PathBuf,
    pub schema: std::path::PathBuf,
    pub signature: std::path::PathBuf,
}

impl ContractPaths {
    pub fn from_dir(dir: impl AsRef<Path>) -> Self {
        let dir = dir.as_ref();
        Self {
            policy: dir.join("policy.cedar"),
            schema: dir.join("schema.cedarschema"),
            signature: dir.join("policy.sig"),
        }
    }
}

/// Errors from contract loading / signature verification.
#[derive(Debug)]
pub enum ContractError {
    Io(String),
    InvalidSignature,
    InvalidSignatureBytes,
    InvalidPublicKey,
    PolicyParse(String),
    SchemaParse(String),
    PolicyValidation(String),
    UnsupportedSchema(String),
    InvalidPrincipal,
}

impl std::fmt::Display for ContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContractError::Io(e) => write!(f, "io error: {e}"),
            ContractError::InvalidSignature => write!(f, "invalid signature"),
            ContractError::InvalidSignatureBytes => {
                write!(f, "signature file must be exactly {SIGNATURE_LENGTH} bytes")
            }
            ContractError::InvalidPublicKey => write!(f, "invalid public key"),
            ContractError::PolicyParse(e) => write!(f, "policy parse error: {e}"),
            ContractError::SchemaParse(e) => write!(f, "schema parse error: {e}"),
            ContractError::PolicyValidation(e) => write!(f, "policy validation error: {e}"),
            ContractError::UnsupportedSchema(e) => write!(f, "unsupported schema feature: {e}"),
            ContractError::InvalidPrincipal => write!(
                f,
                "invalid principal: use 1-128 ASCII letters, digits, '.', '_' or '-'"
            ),
        }
    }
}

impl std::error::Error for ContractError {}

/// Domain-separation prefix of the signed message. It binds a signature to this
/// purpose and format version, so a signature made by the same key for another
/// protocol or a future format is never accepted as a contract signature.
pub const SIGNATURE_DOMAIN: &[u8] = b"rulelatch-contract-v1\0";

/// Canonical message bytes covering both policy and schema.
///
/// Layout: `SIGNATURE_DOMAIN || u64_le(policy_len) || policy || u64_le(schema_len) || schema`
pub fn canonical_bytes(policy: &[u8], schema: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNATURE_DOMAIN.len() + 8 + policy.len() + 8 + schema.len());
    out.extend_from_slice(SIGNATURE_DOMAIN);
    out.extend_from_slice(&(policy.len() as u64).to_le_bytes());
    out.extend_from_slice(policy);
    out.extend_from_slice(&(schema.len() as u64).to_le_bytes());
    out.extend_from_slice(schema);
    out
}

/// Sign policy + schema bytes with the given 32-byte secret key.
pub fn sign_contract(
    policy: &[u8],
    schema: &[u8],
    secret_key: &[u8; 32],
) -> [u8; SIGNATURE_LENGTH] {
    use ed25519_dalek::{Signer, SigningKey};
    let signing_key = SigningKey::from_bytes(secret_key);
    let msg = canonical_bytes(policy, schema);
    signing_key.sign(&msg).to_bytes()
}

/// Verify a signature over policy + schema under an explicit public key.
pub fn verify_with_key(
    policy: &[u8],
    schema: &[u8],
    signature: &[u8],
    public_key: &[u8; 32],
) -> Result<(), ContractError> {
    let verifying_key =
        VerifyingKey::from_bytes(public_key).map_err(|_| ContractError::InvalidPublicKey)?;
    verify_with_verifying_key(policy, schema, signature, &verifying_key)
}

fn verify_with_verifying_key(
    policy: &[u8],
    schema: &[u8],
    signature: &[u8],
    verifying_key: &VerifyingKey,
) -> Result<(), ContractError> {
    if signature.len() != SIGNATURE_LENGTH {
        return Err(ContractError::InvalidSignatureBytes);
    }
    let mut sig_bytes = [0u8; SIGNATURE_LENGTH];
    sig_bytes.copy_from_slice(signature);
    let signature = Signature::from_bytes(&sig_bytes);
    let msg = canonical_bytes(policy, schema);
    verifying_key
        .verify_strict(&msg, &signature)
        .map_err(|_| ContractError::InvalidSignature)
}

const MAX_CONTRACT_FILE_BYTES: usize = 1024 * 1024;

/// Read at most `max + 1` bytes, so callers can detect an oversized file.
fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, ContractError> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take((max + 1) as u64).read_to_end(&mut bytes))
        .map_err(|e| ContractError::Io(format!("{}: {e}", path.display())))?;
    Ok(bytes)
}

fn read_limited(path: &Path, max: usize) -> Result<Vec<u8>, ContractError> {
    let bytes = read_bounded(path, max)?;
    if bytes.len() > max {
        return Err(ContractError::Io(format!(
            "{}: contract file too large",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Read the same bounded source files for signing and runtime verification.
pub fn read_contract_sources(paths: &ContractPaths) -> Result<(Vec<u8>, Vec<u8>), ContractError> {
    Ok((
        read_limited(&paths.policy, MAX_CONTRACT_FILE_BYTES)?,
        read_limited(&paths.schema, MAX_CONTRACT_FILE_BYTES)?,
    ))
}

/// Load an authenticated contract using a separately provisioned trust root.
pub fn load_and_verify(
    paths: &ContractPaths,
    public_key: &[u8; 32],
) -> Result<VerifiedContract, ContractError> {
    let (policy, schema) = read_contract_sources(paths)?;
    let signature = read_bounded(&paths.signature, SIGNATURE_LENGTH)?;
    verify_bytes(&policy, &schema, &signature, public_key)
}

/// Authenticate exact bytes before parsing or validating.
pub fn verify_bytes(
    policy: &[u8],
    schema: &[u8],
    signature: &[u8],
    public_key: &[u8; 32],
) -> Result<VerifiedContract, ContractError> {
    verify_with_key(policy, schema, signature, public_key)?;
    parse_verified_with_mode(policy, schema, ValidationMode::Strict)
}

fn parse_verified_with_mode(
    policy: &[u8],
    schema: &[u8],
    mode: ValidationMode,
) -> Result<VerifiedContract, ContractError> {
    let policy_src = std::str::from_utf8(policy)
        .map_err(|e| ContractError::PolicyParse(e.to_string()))?
        .to_string();
    let schema_src = std::str::from_utf8(schema)
        .map_err(|e| ContractError::SchemaParse(e.to_string()))?
        .to_string();

    let schema: Schema = schema_src
        .parse()
        .map_err(|e| ContractError::SchemaParse(format!("{e}")))?;

    let policies: PolicySet = policy_src
        .parse()
        .map_err(|e| ContractError::PolicyParse(format!("{e}")))?;

    let validator = Validator::new(schema.clone());
    let result = validator.validate(&policies, mode);
    if !result.validation_passed() {
        let errs: Vec<String> = result.validation_errors().map(|e| e.to_string()).collect();
        return Err(ContractError::PolicyValidation(errs.join("; ")));
    }
    check_supported_schema(&schema)?;

    Ok(VerifiedContract { policies, schema })
}

/// Reject schema features that strict Cedar validation accepts but that the
/// RuleLatch request model can never satisfy. Without this check such a
/// contract signs successfully and then denies every request.
///
/// Supported: top-level (un-namespaced) `Agent` and `Resource` entity types
/// without required attributes, actions with valid tool names that apply to
/// `Agent` and `Resource`, and action groups.
fn check_supported_schema(schema: &Schema) -> Result<(), ContractError> {
    let unsupported = |msg: String| Err(ContractError::UnsupportedSchema(msg));
    if !schema.is_complete() {
        return unsupported("external entity type or action declarations".into());
    }
    let mut types = HashSet::new();
    for ty in schema.entity_types() {
        if !ty.namespace().is_empty() {
            return unsupported(format!("namespaced entity type {ty}"));
        }
        types.insert(ty.basename().to_string());
    }
    let expected: HashSet<String> = ["Agent", "Resource"].map(String::from).into();
    if types != expected {
        let mut found: Vec<_> = types.into_iter().collect();
        found.sort();
        return unsupported(format!(
            "entity types must be exactly Agent and Resource (found: {})",
            found.join(", ")
        ));
    }
    // Probe entities like the ones built per request: no attributes, no parents.
    // This rejects required attributes and enumerated entity types.
    let probe = |ty: &str| -> Result<Entity, ContractError> {
        let uid: EntityUid = format!("{ty}::\"rulelatch-probe\"")
            .parse()
            .map_err(|e| ContractError::UnsupportedSchema(format!("{e}")))?;
        Entity::new(uid, HashMap::new(), HashSet::new())
            .map_err(|e| ContractError::UnsupportedSchema(e.to_string()))
    };
    Entities::from_entities([probe("Agent")?, probe("Resource")?], Some(schema)).map_err(|e| {
        ContractError::UnsupportedSchema(format!(
            "Agent and Resource must not have required attributes or be enumerated ({e})"
        ))
    })?;
    for action in schema.actions() {
        if !action.type_name().namespace().is_empty() {
            return unsupported(format!("namespaced action {action}"));
        }
        let principals: Vec<String> = schema
            .principals_for_action(action)
            .into_iter()
            .flatten()
            .map(|t| t.to_string())
            .collect();
        let resources: Vec<String> = schema
            .resources_for_action(action)
            .into_iter()
            .flatten()
            .map(|t| t.to_string())
            .collect();
        if principals.is_empty() && resources.is_empty() {
            continue; // Action group without appliesTo: never requested directly.
        }
        let id = action.id().unescaped();
        if !valid_name(id) {
            return unsupported(format!(
                "action {action}: tool names must be 1-128 ASCII letters, digits, '.', '_' or '-'"
            ));
        }
        if !principals.iter().any(|t| t == "Agent") || !resources.iter().any(|t| t == "Resource") {
            return unsupported(format!(
                "action {action} must apply to principal Agent and resource Resource"
            ));
        }
    }
    Ok(())
}
