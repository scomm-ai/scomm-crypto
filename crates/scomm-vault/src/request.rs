//! Reading the fields of a JSON request.

use serde_json::Value;

use crate::ckvf::b64;
use crate::error::{Result, VaultError};

pub fn parse(text: &str) -> Result<Value> {
    serde_json::from_str(text)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| VaultError::argument("request is not a JSON object"))
}

fn missing(name: &str) -> VaultError {
    VaultError::argument(name)
}

pub fn opt_text<'a>(request: &'a Value, name: &str) -> Result<Option<&'a str>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(missing(name)),
    }
}

pub fn text<'a>(request: &'a Value, name: &str) -> Result<&'a str> {
    opt_text(request, name)?
        .filter(|t| !t.is_empty())
        .ok_or_else(|| missing(name))
}

pub fn flag(request: &Value, name: &str, default: bool) -> Result<bool> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(missing(name)),
    }
}

/// Base64url without padding.
pub fn bytes(request: &Value, name: &str) -> Result<Vec<u8>> {
    b64::decode(text(request, name)?).map_err(|_| missing(name))
}

pub fn opt_texts<'a>(request: &'a Value, name: &str) -> Result<Option<Vec<&'a str>>> {
    let list = match request.get(name) {
        None | Some(Value::Null) => return Ok(None),
        Some(value) => value.as_array().ok_or_else(|| missing(name))?,
    };
    let texts: Option<Vec<&str>> = list.iter().map(Value::as_str).collect();
    Ok(Some(texts.ok_or_else(|| missing(name))?))
}
