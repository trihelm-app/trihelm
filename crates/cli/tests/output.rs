use serde_json::json;
use trihelmctl::output::{format_ts_ms, human_bytes, human_duration_s, render_json, render_table};

#[test]
fn table_aligns_columns_without_trailing_spaces() {
    let rows = vec![
        vec!["a".to_string(), "10".to_string()],
        vec!["long".to_string(), "2".to_string()],
    ];
    let text = render_table(&["NAME", "SIZE"], &rows);
    assert_eq!(text, "NAME  SIZE\na     10\nlong  2");
    for line in text.lines() {
        assert_eq!(line.trim_end(), line, "trailing whitespace in {line:?}");
    }
    assert_eq!(render_table(&["A", "B"], &[]), "A  B");
    let sanitized = render_table(&["A"], &[vec!["x\ny".to_string()]]);
    assert_eq!(sanitized, "A\nx y");
}

#[test]
fn human_bytes_formats_binary_units() {
    assert_eq!(human_bytes(0), "0 B");
    assert_eq!(human_bytes(512), "512 B");
    assert_eq!(human_bytes(1024), "1.0 KiB");
    assert_eq!(human_bytes(1536), "1.5 KiB");
    assert_eq!(human_bytes(1024 * 1024), "1.0 MiB");
    assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
}

#[test]
fn human_duration_formats_units() {
    assert_eq!(human_duration_s(0), "0s");
    assert_eq!(human_duration_s(45), "45s");
    assert_eq!(human_duration_s(3661), "1h 1m 1s");
    assert_eq!(human_duration_s(90061), "1d 1h 1m 1s");
}

#[test]
fn timestamps_are_utc() {
    assert_eq!(format_ts_ms(0), "1970-01-01 00:00:00Z");
    assert_eq!(format_ts_ms(1_700_000_000_000), "2023-11-14 22:13:20Z");
}

#[test]
fn json_rendering_is_pretty_and_roundtrips() {
    let value = json!({"ok": true, "items": [1, 2, 3]});
    let text = render_json(&value);
    assert!(text.contains('\n'));
    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed, value);
}
