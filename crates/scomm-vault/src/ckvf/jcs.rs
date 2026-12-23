//! RFC 8785 JSON Canonicalization Scheme.
//!
//! Object keys sort by UTF-16 code units. Integer-valued finite numbers render
//! without a fraction. The size is computed first, so the output is written
//! into one buffer and no copy of a secret stays behind in memory.

use serde_json::Value;
use std::io::{self, Write};

#[derive(Debug)]
pub struct JcsError(pub String);

#[derive(Default)]
struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn encoded_len(value: &Value) -> Result<usize, JcsError> {
    let mut counter = Counter::default();
    write_value(&mut counter, value, 0)?;
    Ok(counter.0)
}

/// UTF-8 bytes of the JCS form of `value`.
pub fn canonicalize_bytes(value: &Value) -> Result<Vec<u8>, JcsError> {
    let mut out = Vec::with_capacity(encoded_len(value)?);
    write_value(&mut out, value, 0)?;
    Ok(out)
}

pub fn canonicalize(value: &Value) -> Result<String, JcsError> {
    String::from_utf8(canonicalize_bytes(value)?).map_err(|e| JcsError(e.to_string()))
}

fn write_value<W: Write>(out: &mut W, value: &Value, depth: usize) -> Result<(), JcsError> {
    if depth > 64 {
        return Err(JcsError("JCS nesting".into()));
    }
    match value {
        Value::Null => put(out, "null"),
        Value::Bool(true) => put(out, "true"),
        Value::Bool(false) => put(out, "false"),
        Value::Number(n) => put(out, &format_number(n)?),
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            put(out, "[")?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    put(out, ",")?;
                }
                write_value(out, item, depth + 1)?;
            }
            put(out, "]")
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            put(out, "{")?;
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    put(out, ",")?;
                }
                write_string(out, key)?;
                put(out, ":")?;
                write_value(out, item, depth + 1)?;
            }
            put(out, "}")
        }
    }
}

fn put<W: Write>(out: &mut W, text: &str) -> Result<(), JcsError> {
    out.write_all(text.as_bytes())
        .map_err(|e| JcsError(e.to_string()))
}

fn write_string<W: Write>(out: &mut W, text: &str) -> Result<(), JcsError> {
    serde_json::to_writer(out, text).map_err(|e| JcsError(e.to_string()))
}

fn format_number(n: &serde_json::Number) -> Result<String, JcsError> {
    if let Some(i) = n.as_i64() {
        return Ok(i.to_string());
    }
    if let Some(u) = n.as_u64() {
        return Ok(u.to_string());
    }
    let f = n
        .as_f64()
        .filter(|f| f.is_finite())
        .ok_or_else(|| JcsError("non-finite number".into()))?;
    if f == 0.0 {
        return Ok("0".into());
    }
    if f.fract() == 0.0 && f.abs() < (1u64 << 53) as f64 {
        return Ok((f as i64).to_string());
    }
    serde_json::to_string(&f).map_err(|e| JcsError(e.to_string()))
}
