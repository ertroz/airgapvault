use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DotenvError {
    #[error("error reading .env: {0}")]
    Io(#[from] std::io::Error),

    #[error("line {line}: {message}")]
    Syntax { line: usize, message: String },
}

/// Parses `.env` formatted content into an ordered map of key-value pairs.
/// Supports `#` comments, blank lines, optional `export ` prefix, single-quoted
/// literals, double-quoted strings with escapes, and unquoted values with inline comments.
pub fn parse_dotenv<R: Read>(reader: R) -> Result<BTreeMap<String, String>, DotenvError> {
    let mut result = BTreeMap::new();
    let buf = BufReader::new(reader);

    for (idx, line_res) in buf.lines().enumerate() {
        let line_num = idx + 1;
        let raw_line = line_res?;
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim();
        } else if let Some(rest) = line.strip_prefix("export\t") {
            line = rest.trim();
        }

        let Some(eq_idx) = line.find('=') else {
            return Err(DotenvError::Syntax {
                line: line_num,
                message: "invalid syntax (expected KEY=VALUE)".to_string(),
            });
        };

        if eq_idx == 0 {
            return Err(DotenvError::Syntax {
                line: line_num,
                message: "empty key".to_string(),
            });
        }

        let key = line[..eq_idx].trim();
        if key.is_empty() {
            return Err(DotenvError::Syntax {
                line: line_num,
                message: "empty key".to_string(),
            });
        }

        let raw_val = line[eq_idx + 1..].trim();
        let val = parse_dotenv_value(raw_val).map_err(|msg| DotenvError::Syntax {
            line: line_num,
            message: format!("({key}): {msg}"),
        })?;

        result.insert(key.to_string(), val);
    }

    Ok(result)
}

fn parse_dotenv_value(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() {
        return Ok(String::new());
    }

    if let Some(after_open) = raw.strip_prefix('\'') {
        let Some(end_idx) = after_open.find('\'') else {
            return Err("unterminated single-quoted value");
        };
        let rest = after_open[end_idx + 1..].trim();
        if !rest.is_empty() && !rest.starts_with('#') {
            return Err("unexpected trailing characters after closing quote");
        }
        return Ok(after_open[..end_idx].to_string());
    }

    if let Some(after_open) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut escaped = false;
        let mut closed_rest: Option<&str> = None;

        for (i, ch) in after_open.char_indices() {
            if escaped {
                match ch {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' | '\\' | '$' => out.push(ch),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                closed_rest = Some(after_open[i + ch.len_utf8()..].trim());
                break;
            }
            out.push(ch);
        }

        let Some(rest) = closed_rest else {
            return Err("unterminated double-quoted value");
        };
        if !rest.is_empty() && !rest.starts_with('#') {
            return Err("unexpected trailing characters after closing quote");
        }
        return Ok(out);
    }

    // Unquoted: strip inline comments preceded by space or tab
    let cut = match (raw.find(" #"), raw.find("\t#")) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let val = match cut {
        Some(idx) => &raw[..idx],
        None => raw,
    };
    Ok(val.trim().to_string())
}

/// Formats a secret map into deterministic, safely quoted `.env` lines.
pub fn format_dotenv(secrets: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (k, v) in secrets {
        out.push_str(k);
        out.push('=');
        out.push_str(&quote_dotenv_value(v));
        out.push('\n');
    }
    out
}

fn quote_dotenv_value(v: &str) -> String {
    if v.is_empty() {
        return "\"\"".to_string();
    }
    let needs_quote = v
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '#' | '"' | '\'' | '\\' | '$'));
    if !needs_quote {
        return v.to_string();
    }

    let mut out = String::with_capacity(v.len() + 2);
    out.push('"');
    for ch in v.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dotenv_cases() {
        let input = r#"
# Full line comment
   # Indented comment

PLAIN=hello_world
export EXPORTED_VAR=exported_value
WITH_INLINE=value123 # inline comment
SINGLE_QUOTED='hello # not a comment'
DOUBLE_QUOTED="line1\nline2\t\"quoted\"\\slash" # trailing comment
EMPTY_VAL=
QUOTED_EMPTY=""
URL=https://example.com?a=1&b=2
"#;
        let got = parse_dotenv(input.as_bytes()).expect("parse should succeed");

        let expected = BTreeMap::from([
            ("PLAIN".into(), "hello_world".into()),
            ("EXPORTED_VAR".into(), "exported_value".into()),
            ("WITH_INLINE".into(), "value123".into()),
            ("SINGLE_QUOTED".into(), "hello # not a comment".into()),
            (
                "DOUBLE_QUOTED".into(),
                "line1\nline2\t\"quoted\"\\slash".into(),
            ),
            ("EMPTY_VAL".into(), "".into()),
            ("QUOTED_EMPTY".into(), "".into()),
            ("URL".into(), "https://example.com?a=1&b=2".into()),
        ]);

        assert_eq!(got, expected);
    }

    #[test]
    fn format_dotenv_round_trip() {
        let orig = BTreeMap::from([
            ("SIMPLE".into(), "abc".into()),
            ("SPACES".into(), "hello world".into()),
            ("MULTILINE".into(), "a\nb".into()),
            ("HASH".into(), "val#1".into()),
            ("EMPTY".into(), "".into()),
        ]);

        let formatted = format_dotenv(&orig);
        let parsed = parse_dotenv(formatted.as_bytes()).expect("round-trip parse should succeed");
        assert_eq!(parsed, orig);
    }
}
