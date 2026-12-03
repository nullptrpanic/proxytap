use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::rewrite::HeaderRewriteTarget;

/// Operation applied to a target JSON path in a request or response body.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JsonRewriteOp {
    /// Modify an existing JSON field in place (strictly preserving its original JSON type).
    #[default]
    #[serde(alias = "replace")]
    Edit,
    /// Add a new field if absent; if already present, overwrite ONLY if the value matches
    /// (or cleanly coerces to) the existing field's JSON type.
    Add,
    /// Remove an object key or remove an array element at the specified index.
    #[serde(alias = "remove")]
    Delete,
}

/// A single JSON body mutation rule inside a `UrlRewriteRule`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JsonBodyRewriteAction {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub target: HeaderRewriteTarget,
    #[serde(default)]
    pub op: JsonRewriteOp,
    /// Dot/index path expression, e.g. `location`, `test.info.age`, `location.[0]`,
    /// `location.[2].test`, `[0]`, `[2]."test"`.
    pub path: String,
    /// Raw user input; coerced against the existing field's runtime JSON type when modifying
    /// an existing value, or auto-parsed as JSON literal / fallback string when adding a new field.
    #[serde(default)]
    pub value: String,
}

impl JsonBodyRewriteAction {
    pub fn is_active_and_valid(&self) -> bool {
        self.enabled && validate_json_action(self).is_ok()
    }
}

/// One parsed segment of a JSON path expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonPathSegment {
    Key(String),
    Index(usize),
}

/// Syntax validation error for a JSON path expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonPathError {
    EmptyPath,
    EmptySegment,
    UnclosedQuote,
    InvalidEscape(char),
    InvalidArrayIndex(String),
    UnexpectedToken(String),
}

impl std::fmt::Display for JsonPathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyPath => f.write_str("empty path"),
            Self::EmptySegment => f.write_str("empty segment"),
            Self::UnclosedQuote => f.write_str("unclosed quote"),
            Self::InvalidEscape(c) => write!(f, "invalid escape '\\{c}'"),
            Self::InvalidArrayIndex(s) => write!(f, "invalid array index '{s}'"),
            Self::UnexpectedToken(s) => write!(f, "unexpected token '{s}'"),
        }
    }
}

impl std::error::Error for JsonPathError {}

/// Parses dot/index JSON paths supporting:
/// - `location`, `test.name`, `test.info.age`
/// - `location.[0]`, `location.[1]`, `location.[2].test`
/// - `[0]`, `[1]`, `[2]."test"`
/// - quoted keys containing dots/spaces (`a."b.c".d`, `"foo bar"`)
/// - adjacent brackets (`location[0].name`)
pub fn parse_json_path(raw: &str) -> Result<Vec<JsonPathSegment>, JsonPathError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(JsonPathError::EmptyPath);
    }

    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut segments = Vec::new();
    let mut expect_segment = true;

    while idx < bytes.len() {
        let ch = bytes[idx] as char;
        if ch == '.' {
            if expect_segment {
                return Err(JsonPathError::EmptySegment);
            }
            idx += 1;
            expect_segment = true;
            if idx == bytes.len() {
                return Err(JsonPathError::EmptySegment);
            }
            continue;
        }

        if !expect_segment && ch != '[' {
            return Err(JsonPathError::UnexpectedToken(s[idx..].to_string()));
        }

        if ch == '[' {
            idx += 1;
            let start = idx;
            while idx < bytes.len() && bytes[idx] != b']' {
                idx += 1;
            }
            if idx >= bytes.len() {
                return Err(JsonPathError::InvalidArrayIndex(s[start..].to_string()));
            }
            let num_str = &s[start..idx];
            if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(JsonPathError::InvalidArrayIndex(num_str.to_string()));
            }
            let array_idx = num_str
                .parse::<usize>()
                .map_err(|_| JsonPathError::InvalidArrayIndex(num_str.to_string()))?;
            segments.push(JsonPathSegment::Index(array_idx));
            idx += 1; // consume ']'
            expect_segment = false;
            continue;
        }

        if ch == '"' {
            idx += 1;
            let mut key = String::new();
            let mut closed = false;
            let mut chars = s[idx..].char_indices();
            while let Some((off, c)) = chars.next() {
                if c == '"' {
                    idx += off + 1;
                    closed = true;
                    break;
                }
                if c == '\\' {
                    let Some((_, esc)) = chars.next() else {
                        return Err(JsonPathError::UnclosedQuote);
                    };
                    match esc {
                        '"' => key.push('"'),
                        '\\' => key.push('\\'),
                        'n' => key.push('\n'),
                        'r' => key.push('\r'),
                        't' => key.push('\t'),
                        other => return Err(JsonPathError::InvalidEscape(other)),
                    }
                } else {
                    key.push(c);
                }
            }
            if !closed {
                return Err(JsonPathError::UnclosedQuote);
            }
            segments.push(JsonPathSegment::Key(key));
            expect_segment = false;
            continue;
        }

        // Bare unquoted key until next `.` or `[`.
        let start = idx;
        while idx < bytes.len() && bytes[idx] != b'.' && bytes[idx] != b'[' {
            if bytes[idx] == b']' || bytes[idx] == b'"' {
                return Err(JsonPathError::UnexpectedToken(s[idx..].to_string()));
            }
            idx += 1;
        }
        let key = &s[start..idx];
        if key.is_empty() {
            return Err(JsonPathError::EmptySegment);
        }
        segments.push(JsonPathSegment::Key(key.to_string()));
        expect_segment = false;
    }

    if segments.is_empty() {
        return Err(JsonPathError::EmptyPath);
    }
    Ok(segments)
}

/// Validates a `JsonBodyRewriteAction` (checks path syntax only; values are coerced at runtime
/// against the live field's JSON type).
pub fn validate_json_action(action: &JsonBodyRewriteAction) -> Result<(), JsonPathError> {
    parse_json_path(&action.path).map(|_| ())
}

/// Result of evaluating one `JsonBodyRewriteAction` against a parsed JSON body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonRewriteOutcome {
    Applied {
        path: String,
        op: JsonRewriteOp,
        value_type: String,
        old_value: Option<String>,
        new_value: Option<String>,
    },
    Rejected {
        path: String,
        op: JsonRewriteOp,
        value_type: String,
        old_value: String,
        attempted_value: String,
        reason: String,
    },
}

impl JsonRewriteOutcome {
    pub fn is_applied(&self) -> bool {
        matches!(self, Self::Applied { .. })
    }
}

pub fn json_value_type_name(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Machine-readable rejection reason code when an existing JSON field's runtime type
/// cannot accept the configured rewrite input value.
pub const JSON_REJECT_REASON_TYPE_MISMATCH: &str = "type_mismatch";

/// Formats a compact JSON preview string for traffic telemetry records (bounded length).
fn compact_json_preview(val: &Value) -> String {
    let raw = serde_json::to_string(val).unwrap_or_default();
    compact_text_preview(&raw)
}

/// Truncates a raw text preview at a valid UTF-8 boundary (max 512 bytes).
fn compact_text_preview(raw: &str) -> String {
    const MAX_PREVIEW_BYTES: usize = 512;
    if raw.len() <= MAX_PREVIEW_BYTES {
        return raw.to_string();
    }
    let mut end = MAX_PREVIEW_BYTES;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &raw[..end])
}

/// Coerces raw user input strictly to match `existing`'s JSON type.
///
/// - `String`: always writes `raw_input` as a JSON string (e.g., input `123` -> `"123"`).
/// - `Number`: parses `raw_input.trim()` as a JSON number; rejects non-numeric strings.
/// - `Bool` / `Null` / `Object` / `Array`: requires valid JSON matching the exact same type.
fn coerce_for_existing(existing: &Value, raw_input: &str) -> Result<Value, String> {
    let trimmed = raw_input.trim();
    match existing {
        Value::String(_) => Ok(Value::String(raw_input.to_string())),
        Value::Number(_) => match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Number(n)) => Ok(Value::Number(n)),
            _ => Err(JSON_REJECT_REASON_TYPE_MISMATCH.to_string()),
        },
        Value::Bool(_) => match trimmed {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err(JSON_REJECT_REASON_TYPE_MISMATCH.to_string()),
        },
        Value::Null => {
            if trimmed == "null" {
                Ok(Value::Null)
            } else {
                Err(JSON_REJECT_REASON_TYPE_MISMATCH.to_string())
            }
        }
        Value::Object(_) => match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(map)) => Ok(Value::Object(map)),
            _ => Err(JSON_REJECT_REASON_TYPE_MISMATCH.to_string()),
        },
        Value::Array(_) => match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Array(arr)) => Ok(Value::Array(arr)),
            _ => Err(JSON_REJECT_REASON_TYPE_MISMATCH.to_string()),
        },
    }
}

/// Parses raw user input for a brand-new field (`Add` when key/index does not exist yet):
/// valid JSON literals (`123`, `true`, `null`, `{...}`, `[...]`, `"123"`) become their JSON
/// value, while plain unquoted text (`canary`, `hello`) becomes a JSON string cleanly.
fn parse_for_new_field(raw_input: &str) -> Value {
    let trimmed = raw_input.trim();
    if !trimmed.is_empty()
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        return parsed;
    }
    Value::String(raw_input.to_string())
}

fn navigate_parent_mut<'a>(
    root: &'a mut Value,
    parent_segments: &[JsonPathSegment],
) -> Option<&'a mut Value> {
    let mut cur = root;
    for seg in parent_segments {
        match seg {
            JsonPathSegment::Key(k) => {
                cur = cur.as_object_mut()?.get_mut(k)?;
            }
            JsonPathSegment::Index(idx) => {
                cur = cur.as_array_mut()?.get_mut(*idx)?;
            }
        }
    }
    Some(cur)
}

/// Applies ordered JSON body rewrite actions to `root` in place and returns exact outcomes
/// (both applied mutations and type-mismatch rejections).
pub fn apply_json_body_rewrites(
    root: &mut Value,
    ops: &[JsonBodyRewriteAction],
) -> Vec<JsonRewriteOutcome> {
    let mut outcomes = Vec::new();

    for op in ops {
        if !op.enabled {
            continue;
        }
        let Ok(segments) = parse_json_path(&op.path) else {
            continue;
        };
        let (last, parent_segs) = segments.split_last().expect("non-empty segments");
        let Some(parent) = navigate_parent_mut(root, parent_segs) else {
            continue;
        };
        let normalized_path = op.path.trim().to_string();

        match op.op {
            JsonRewriteOp::Edit => {
                let target_slot = match last {
                    JsonPathSegment::Key(k) => parent.as_object_mut().and_then(|m| m.get_mut(k)),
                    JsonPathSegment::Index(i) => parent.as_array_mut().and_then(|a| a.get_mut(*i)),
                };
                let Some(slot) = target_slot else {
                    continue;
                };
                let old_type = json_value_type_name(slot).to_string();
                let old_preview = compact_json_preview(slot);
                match coerce_for_existing(slot, &op.value) {
                    Ok(new_val) => {
                        let new_preview = compact_json_preview(&new_val);
                        *slot = new_val;
                        outcomes.push(JsonRewriteOutcome::Applied {
                            path: normalized_path,
                            op: JsonRewriteOp::Edit,
                            value_type: old_type,
                            old_value: Some(old_preview),
                            new_value: Some(new_preview),
                        });
                    }
                    Err(reason) => {
                        outcomes.push(JsonRewriteOutcome::Rejected {
                            path: normalized_path,
                            op: JsonRewriteOp::Edit,
                            value_type: old_type,
                            old_value: old_preview,
                            attempted_value: compact_text_preview(&op.value),
                            reason,
                        });
                    }
                }
            }
            JsonRewriteOp::Add => match last {
                JsonPathSegment::Key(k) => {
                    let Some(map) = parent.as_object_mut() else {
                        continue;
                    };
                    if let Some(slot) = map.get_mut(k) {
                        let old_type = json_value_type_name(slot).to_string();
                        let old_preview = compact_json_preview(slot);
                        match coerce_for_existing(slot, &op.value) {
                            Ok(new_val) => {
                                let new_preview = compact_json_preview(&new_val);
                                *slot = new_val;
                                outcomes.push(JsonRewriteOutcome::Applied {
                                    path: normalized_path,
                                    op: JsonRewriteOp::Add,
                                    value_type: old_type,
                                    old_value: Some(old_preview),
                                    new_value: Some(new_preview),
                                });
                            }
                            Err(reason) => {
                                outcomes.push(JsonRewriteOutcome::Rejected {
                                    path: normalized_path,
                                    op: JsonRewriteOp::Add,
                                    value_type: old_type,
                                    old_value: old_preview,
                                    attempted_value: compact_text_preview(&op.value),
                                    reason,
                                });
                            }
                        }
                    } else {
                        let new_val = parse_for_new_field(&op.value);
                        let new_type = json_value_type_name(&new_val).to_string();
                        let new_preview = compact_json_preview(&new_val);
                        map.insert(k.clone(), new_val);
                        outcomes.push(JsonRewriteOutcome::Applied {
                            path: normalized_path,
                            op: JsonRewriteOp::Add,
                            value_type: new_type,
                            old_value: None,
                            new_value: Some(new_preview),
                        });
                    }
                }
                JsonPathSegment::Index(i) => {
                    let Some(arr) = parent.as_array_mut() else {
                        continue;
                    };
                    if let Some(slot) = arr.get_mut(*i) {
                        let old_type = json_value_type_name(slot).to_string();
                        let old_preview = compact_json_preview(slot);
                        match coerce_for_existing(slot, &op.value) {
                            Ok(new_val) => {
                                let new_preview = compact_json_preview(&new_val);
                                *slot = new_val;
                                outcomes.push(JsonRewriteOutcome::Applied {
                                    path: normalized_path,
                                    op: JsonRewriteOp::Add,
                                    value_type: old_type,
                                    old_value: Some(old_preview),
                                    new_value: Some(new_preview),
                                });
                            }
                            Err(reason) => {
                                outcomes.push(JsonRewriteOutcome::Rejected {
                                    path: normalized_path,
                                    op: JsonRewriteOp::Add,
                                    value_type: old_type,
                                    old_value: old_preview,
                                    attempted_value: compact_text_preview(&op.value),
                                    reason,
                                });
                            }
                        }
                    } else if *i == arr.len() {
                        let new_val = parse_for_new_field(&op.value);
                        let new_type = json_value_type_name(&new_val).to_string();
                        let new_preview = compact_json_preview(&new_val);
                        arr.push(new_val);
                        outcomes.push(JsonRewriteOutcome::Applied {
                            path: normalized_path,
                            op: JsonRewriteOp::Add,
                            value_type: new_type,
                            old_value: None,
                            new_value: Some(new_preview),
                        });
                    }
                }
            },
            JsonRewriteOp::Delete => match last {
                JsonPathSegment::Key(k) => {
                    if let Some(map) = parent.as_object_mut()
                        && let Some(removed) = map.remove(k)
                    {
                        outcomes.push(JsonRewriteOutcome::Applied {
                            path: normalized_path,
                            op: JsonRewriteOp::Delete,
                            value_type: json_value_type_name(&removed).to_string(),
                            old_value: Some(compact_json_preview(&removed)),
                            new_value: None,
                        });
                    }
                }
                JsonPathSegment::Index(i) => {
                    if let Some(arr) = parent.as_array_mut()
                        && *i < arr.len()
                    {
                        let removed = arr.remove(*i);
                        outcomes.push(JsonRewriteOutcome::Applied {
                            path: normalized_path,
                            op: JsonRewriteOp::Delete,
                            value_type: json_value_type_name(&removed).to_string(),
                            old_value: Some(compact_json_preview(&removed)),
                            new_value: None,
                        });
                    }
                }
            },
        }
    }

    outcomes
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn mk(op: JsonRewriteOp, path: &str, value: &str) -> JsonBodyRewriteAction {
        JsonBodyRewriteAction {
            id: "j".to_string(),
            enabled: true,
            target: HeaderRewriteTarget::Response,
            op,
            path: path.to_string(),
            value: value.to_string(),
        }
    }

    #[test]
    fn parses_nested_object_array_and_quoted_key_paths() {
        assert_eq!(
            parse_json_path("location").unwrap(),
            vec![JsonPathSegment::Key("location".into())]
        );
        assert_eq!(
            parse_json_path("test.info.age").unwrap(),
            vec![
                JsonPathSegment::Key("test".into()),
                JsonPathSegment::Key("info".into()),
                JsonPathSegment::Key("age".into()),
            ]
        );
        assert_eq!(
            parse_json_path("location.[0]").unwrap(),
            vec![
                JsonPathSegment::Key("location".into()),
                JsonPathSegment::Index(0),
            ]
        );
        assert_eq!(
            parse_json_path("location.[2].test").unwrap(),
            vec![
                JsonPathSegment::Key("location".into()),
                JsonPathSegment::Index(2),
                JsonPathSegment::Key("test".into()),
            ]
        );
        assert_eq!(
            parse_json_path("[0]").unwrap(),
            vec![JsonPathSegment::Index(0)]
        );
        assert_eq!(
            parse_json_path(r#"[2]."test""#).unwrap(),
            vec![
                JsonPathSegment::Index(2),
                JsonPathSegment::Key("test".into()),
            ]
        );
        assert_eq!(
            parse_json_path(r#"a."b.c".[1]"#).unwrap(),
            vec![
                JsonPathSegment::Key("a".into()),
                JsonPathSegment::Key("b.c".into()),
                JsonPathSegment::Index(1),
            ]
        );

        for invalid in [
            "",
            ".",
            ".a",
            "a.",
            "a..b",
            "a.[]",
            "a.[-1]",
            "a.[x]",
            r#""unclosed"#,
        ] {
            assert!(
                parse_json_path(invalid).is_err(),
                "expected error for {invalid:?}"
            );
        }
    }

    #[test]
    fn rewrites_nested_objects_and_arrays_preserving_original_runtime_types() {
        let mut doc = json!({
            "location": 123,
            "code": "100",
            "test": {
                "name": "test",
                "info": { "age": 10, "active": true }
            }
        });

        let outcomes = apply_json_body_rewrites(
            &mut doc,
            &[
                // Original number `123` + raw `456` -> number `456`
                mk(JsonRewriteOp::Edit, "location", "456"),
                // Original string `"100"` + raw `999` -> string `"999"` (preserved as string!)
                mk(JsonRewriteOp::Edit, "code", "999"),
                // Original string `"test"` + raw `alice` -> string `"alice"`
                mk(JsonRewriteOp::Edit, "test.name", "alice"),
                // Original number `10` + raw `not-num` -> REJECTED!
                mk(JsonRewriteOp::Edit, "test.info.age", "not-num"),
                // Original bool `true` + raw `false` -> bool `false`
                mk(JsonRewriteOp::Edit, "test.info.active", "false"),
                // Add new field -> auto-parsed as boolean / string
                mk(JsonRewriteOp::Add, "test.info.debug", "true"),
                mk(JsonRewriteOp::Add, "test.info.tag", "canary"),
                // Add on existing number with valid number -> overwrites as number
                mk(JsonRewriteOp::Add, "location", "789"),
                // Add on existing number with invalid text -> REJECTED, keeps 789
                mk(JsonRewriteOp::Add, "location", "oops"),
            ],
        );

        assert_eq!(doc["location"], json!(789));
        assert_eq!(doc["code"], json!("999"));
        assert_eq!(doc["test"]["name"], json!("alice"));
        assert_eq!(doc["test"]["info"]["age"], json!(10));
        assert_eq!(doc["test"]["info"]["active"], json!(false));
        assert_eq!(doc["test"]["info"]["debug"], json!(true));
        assert_eq!(doc["test"]["info"]["tag"], json!("canary"));

        let rejected: Vec<&str> = outcomes
            .iter()
            .filter_map(|o| match o {
                JsonRewriteOutcome::Rejected { path, .. } => Some(path.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(rejected, vec!["test.info.age", "location"]);
    }

    #[test]
    fn rewrites_and_deletes_nested_and_top_level_arrays() {
        let mut nested = json!({
            "location": [1, "2", { "test": { "name": "orig" } }]
        });
        let outcomes = apply_json_body_rewrites(
            &mut nested,
            &[
                mk(JsonRewriteOp::Edit, "location.[0]", "42"),
                mk(JsonRewriteOp::Edit, "location.[1]", "200"),
                mk(JsonRewriteOp::Edit, "location.[2].test.name", "patched"),
                mk(JsonRewriteOp::Delete, "location.[1]", ""),
            ],
        );
        assert_eq!(outcomes.len(), 4);
        assert!(outcomes.iter().all(JsonRewriteOutcome::is_applied));
        assert_eq!(
            nested,
            json!({
                "location": [42, { "test": { "name": "patched" } }]
            })
        );

        let mut top_arr = json!([10, "str", { "test": "old" }]);
        let top_outcomes = apply_json_body_rewrites(
            &mut top_arr,
            &[
                mk(JsonRewriteOp::Edit, "[0]", "99"),
                mk(JsonRewriteOp::Edit, "[1]", "123"),
                mk(JsonRewriteOp::Edit, r#"[2]."test""#, "new"),
                mk(JsonRewriteOp::Add, "[3]", "appended"),
            ],
        );
        assert_eq!(top_outcomes.len(), 4);
        assert_eq!(top_arr, json!([99, "123", { "test": "new" }, "appended"]));
    }

    #[test]
    fn preserves_arbitrary_precision_numbers_and_emits_localized_rejection_code() {
        let raw = r#"{"huge_id":18446744073709551617,"precise":0.12345678901234567890123456789,"name":"old","count":5}"#;
        let mut doc: Value = serde_json::from_str(raw).unwrap();
        let long_bad = "x".repeat(800);
        let outcomes = apply_json_body_rewrites(
            &mut doc,
            &[
                mk(JsonRewriteOp::Edit, "name", "new"),
                mk(JsonRewriteOp::Edit, "count", &long_bad),
            ],
        );
        let out = serde_json::to_string(&doc).unwrap();
        assert!(
            out.contains("\"huge_id\":18446744073709551617"),
            "large >u64 integer must remain exact: {out}"
        );
        assert!(
            out.contains("\"precise\":0.12345678901234567890123456789"),
            "high-precision decimal must remain exact: {out}"
        );
        assert!(out.contains("\"name\":\"new\""));
        assert!(out.contains("\"count\":5"));

        assert_eq!(outcomes.len(), 2);
        match &outcomes[1] {
            JsonRewriteOutcome::Rejected {
                reason,
                attempted_value,
                ..
            } => {
                assert_eq!(reason, JSON_REJECT_REASON_TYPE_MISMATCH);
                assert!(
                    attempted_value.len() <= 520,
                    "attempted_value preview must be bounded"
                );
            }
            other => panic!("expected Rejected, got {other:?}"),
        }
    }
}
