use vraxter_sdk::{escape_json_str, extract_i64_field, extract_str_field, read_input, write_output};

fn evaluate(raw: &str) -> String {
    let sensor = extract_str_field(raw, "sensor_id").unwrap_or("unknown");
    let reading = extract_i64_field(raw, "reading").unwrap_or(0);
    let max_safe = extract_i64_field(raw, "max_safe").unwrap_or(100);
    let status = if reading > max_safe {
        "threshold_exceeded"
    } else {
        "nominal"
    };
    format!(
        r#"{{"sdk":"rust-wasip1","sensor_id":"{}","reading":{},"max_safe":{},"status":"{}"}}"#,
        escape_json_str(sensor),
        reading,
        max_safe,
        status
    )
}

fn main() {
    let raw = read_input().unwrap_or_else(|_| "{}".to_string());
    let out = evaluate(&raw);
    let _ = write_output(&out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_nominal_and_exceeded() {
        let ok = evaluate(r#"{"sensor_id":"pump-7","reading":45,"max_safe":80}"#);
        assert!(ok.contains(r#""status":"nominal""#));
        assert!(ok.contains(r#""sdk":"rust-wasip1""#));

        let high = evaluate(r#"{"sensor_id":"pump-7","reading":120,"max_safe":80}"#);
        assert!(high.contains(r#""status":"threshold_exceeded""#));
    }
}
