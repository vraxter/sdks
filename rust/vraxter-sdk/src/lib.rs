//! Vraxter Rust Skill SDK (WASI Preview 1, zero external crates — air-gap safe).
//!
//! Skills read a bounded JSON envelope from stdin and write a deterministic JSON
//! result object to stdout. All authorization, fuel limits, memory limits, and
//! network policies are enforced externally by Vraxter's Trust Kernel.

use std::io::{self, Read, Write};

/// Maximum input payload size read by a skill (256 KiB).
pub const MAX_INPUT_BYTES: usize = 256 * 1024;

/// Reads raw UTF-8 JSON input from stdin up to [`MAX_INPUT_BYTES`].
pub fn read_input() -> Result<String, String> {
    let mut buf = Vec::new();
    let stdin = io::stdin();
    let mut handle = stdin.lock().take((MAX_INPUT_BYTES + 1) as u64);
    handle
        .read_to_end(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    if buf.len() > MAX_INPUT_BYTES {
        return Err("input exceeds 256 KiB SDK safety bound".to_string());
    }
    String::from_utf8(buf).map_err(|e| format!("invalid utf-8 input: {e}"))
}

/// Writes a JSON object string to stdout and flushes cleanly.
pub fn write_output(json_body: &str) -> Result<(), String> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    handle
        .write_all(json_body.as_bytes())
        .map_err(|e| format!("write stdout: {e}"))?;
    handle.flush().map_err(|e| format!("flush stdout: {e}"))
}

/// Minimal deterministic JSON string field extractor (zero external deps) for
/// flat JSON request objects (e.g. `{"sensor_id":"plc-01","value":42}`).
pub fn extract_str_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let after_key = &json[idx + needle.len()..];
    let colon = after_key.find(':')?;
    let after_colon = after_key[colon + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let rest = &after_colon[1..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Minimal deterministic JSON integer field extractor for flat JSON objects.
pub fn extract_i64_field(json: &str, key: &str) -> Option<i64> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let after_key = &json[idx + needle.len()..];
    let colon = after_key.find(':')?;
    let after_colon = after_key[colon + 1..].trim_start();
    let end = after_colon
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(after_colon.len());
    after_colon[..end].parse::<i64>().ok()
}

/// Escapes a string safely for JSON serialization.
pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_fields_deterministically() {
        let raw = r#"{"sensor_id":"boiler-01","reading":78,"limit":100}"#;
        assert_eq!(extract_str_field(raw, "sensor_id"), Some("boiler-01"));
        assert_eq!(extract_i64_field(raw, "reading"), Some(78));
        assert_eq!(extract_i64_field(raw, "limit"), Some(100));
        assert_eq!(extract_str_field(raw, "missing"), None);
    }

    #[test]
    fn escapes_control_and_quote_chars() {
        assert_eq!(escape_json_str("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
