//! Unpadded base64url, and standard base64 for S/MIME. The output buffer has its exact size from the start,
//! so encoding or decoding a secret leaves no copy behind.

const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Debug)]
pub struct B64Error(pub String);

pub fn encode(bytes: &[u8]) -> String {
    encode_with(bytes, URL_SAFE)
}

/// Standard alphabet, padded.
pub fn encode_standard(bytes: &[u8]) -> String {
    let mut out = encode_with(bytes, STANDARD);
    while out.len() % 4 != 0 {
        out.push('=');
    }
    out
}

fn encode_with(bytes: &[u8], alphabet: &[u8; 64]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let triple = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for i in 0..=chunk.len() {
            out.push(alphabet[(triple >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

pub fn decode(text: &str) -> Result<Vec<u8>, B64Error> {
    decode_with(text, b"-_")
}

/// Standard alphabet, padded or not.
pub fn decode_standard(text: &str) -> Result<Vec<u8>, B64Error> {
    decode_with(text.trim_end_matches('='), b"+/")
}

/// `last` holds the alphabet's last two characters.
fn decode_with(text: &str, last: &[u8; 2]) -> Result<Vec<u8>, B64Error> {
    if text.len() % 4 == 1 {
        return Err(B64Error("invalid base64url length".into()));
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for chunk in text.as_bytes().chunks(4) {
        let mut triple = 0u32;
        for i in 0..4 {
            let digit = match chunk.get(i) {
                Some(&c) => value_of(c, last)?,
                None => 0,
            };
            triple = triple << 6 | digit;
        }
        out.extend_from_slice(&triple.to_be_bytes()[1..chunk.len()]);
    }
    Ok(out)
}

fn value_of(c: u8, last: &[u8; 2]) -> Result<u32, B64Error> {
    let digit = match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        _ if c == last[0] => 62,
        _ if c == last[1] => 63,
        _ => return Err(B64Error("padded or non-base64url encoding".into())),
    };
    Ok(u32::from(digit))
}
