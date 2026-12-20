//! JSON helpers that match Go's encoding/json output formatting (two-space
//! indentation, sorted map keys, and HTML-safe escaping).

use serde::Serialize;

pub(crate) fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_string = false;
    let mut escaped = false;
    for c in s.chars() {
        if in_string {
            if escaped {
                escaped = false;
                out.push(c);
            } else if c == '\\' {
                escaped = true;
                out.push(c);
            } else if c == '"' {
                in_string = false;
                out.push(c);
            } else {
                match c {
                    '<' => out.push_str("\\u003c"),
                    '>' => out.push_str("\\u003e"),
                    '&' => out.push_str("\\u0026"),
                    '\u{2028}' => out.push_str("\\u2028"),
                    '\u{2029}' => out.push_str("\\u2029"),
                    _ => out.push(c),
                }
            }
        } else {
            if c == '"' {
                in_string = true;
            }
            out.push(c);
        }
    }
    out
}

pub(crate) fn marshal_indent<T: Serialize>(value: &T) -> String {
    let s = serde_json::to_string_pretty(value).unwrap_or_else(|_| "null".to_string());
    escape_html(&s)
}

pub(crate) fn marshal_compact<T: Serialize>(value: &T) -> String {
    let s = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
    escape_html(&s)
}

/// Go marshals a nil slice as `null` and an empty non-nil slice as `[]`.
/// Prowl's search/wire results are nil when nothing was appended.
pub(crate) fn marshal_indent_nullable<T: Serialize>(items: &[T]) -> String {
    if items.is_empty() {
        "null".to_string()
    } else {
        marshal_indent(&items)
    }
}
