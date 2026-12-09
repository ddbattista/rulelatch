//! The wire format accepts only a tool name and proposed arguments.
//! Identity is supplied by the trusted host; resource is derived from the tool.
use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

pub const MAX_REQUEST_BYTES: usize = 256 * 1024;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    tool: String,
    arguments: StrictObject,
}

/// A JSON object that rejects duplicate keys at every nesting level.
///
/// `serde_json` keeps the last of several equal keys. A dispatcher whose JSON
/// parser keeps the first one would then execute a different call from the one
/// authorized, so duplicates are refused instead of resolved.
#[derive(Debug)]
struct StrictObject(Map<String, Value>);

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match StrictValue::deserialize(deserializer)?.0 {
            Value::Object(map) => Ok(StrictObject(map)),
            _ => Err(de::Error::custom("arguments must be a JSON object")),
        }
    }
}

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = StrictValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value without duplicate object keys")
    }
    fn visit_bool<E>(self, v: bool) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::Bool(v)))
    }
    fn visit_i64<E>(self, v: i64) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::from(v)))
    }
    fn visit_u64<E>(self, v: u64) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::from(v)))
    }
    fn visit_f64<E>(self, v: f64) -> Result<StrictValue, E> {
        Ok(StrictValue(
            Number::from_f64(v).map_or(Value::Null, Value::Number),
        ))
    }
    fn visit_str<E>(self, v: &str) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::String(v.to_owned())))
    }
    fn visit_string<E>(self, v: String) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::String(v)))
    }
    fn visit_unit<E>(self) -> Result<StrictValue, E> {
        Ok(StrictValue(Value::Null))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<StrictValue, A::Error> {
        let mut items = Vec::new();
        while let Some(StrictValue(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(StrictValue(Value::Array(items)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<StrictValue, A::Error> {
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if map.contains_key(&key) {
                return Err(de::Error::custom("duplicate object key"));
            }
            let StrictValue(value) = access.next_value()?;
            map.insert(key, value);
        }
        Ok(StrictValue(Value::Object(map)))
    }
}

#[derive(Debug)]
pub(crate) struct ValidatedRequest {
    principal: String,
    proposal: Proposal,
}

impl ValidatedRequest {
    pub(crate) fn principal(&self) -> &str {
        &self.principal
    }
    pub(crate) fn action(&self) -> &str {
        &self.proposal.tool
    }
    pub(crate) fn resource(&self) -> &str {
        &self.proposal.tool
    }
    pub(crate) fn arguments(&self) -> &Map<String, Value> {
        &self.proposal.arguments.0
    }
}

/// Shared name rule for tool names (actions/resources) and the principal.
pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

// v0.1 intentionally accepts only lossless Cedar primitive/record values.
// Arrays are not supported because Cedar sets discard order and duplicates.
fn validate_value(value: &Value, depth: usize) -> Result<(), String> {
    if depth > 16 {
        return Err("arguments nested too deeply".into());
    }
    match value {
        Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) if n.as_i64().is_some() => Ok(()),
        Value::Object(map) => {
            for (key, value) in map {
                if key.starts_with("__") {
                    return Err("reserved argument key".into());
                }
                validate_value(value, depth + 1)?;
            }
            Ok(())
        }
        _ => Err(
            "unsupported argument: use strings, booleans, signed 64-bit integers or records".into(),
        ),
    }
}

pub(crate) fn parse_and_validate(json: &str, principal: &str) -> Result<ValidatedRequest, String> {
    if json.len() > MAX_REQUEST_BYTES {
        return Err("request too large".into());
    }
    if !valid_name(principal) {
        return Err("invalid configured principal".into());
    }
    let proposal: Proposal =
        serde_json::from_str(json).map_err(|e| format!("invalid request JSON: {e}"))?;
    if !valid_name(&proposal.tool) {
        return Err("invalid tool name".into());
    }
    for (key, value) in &proposal.arguments.0 {
        if key.starts_with("__") {
            return Err("reserved argument key".into());
        }
        validate_value(value, 1)?;
    }
    Ok(ValidatedRequest {
        principal: principal.to_string(),
        proposal,
    })
}
