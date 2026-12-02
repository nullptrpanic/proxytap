use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui_kit::component::input::{
    EditorState, FoldRange, HighlightStyleResolver, InputEdit, InputHighlighter, Rope,
};
use gpui_kit::{Context, FontWeight, HighlightStyle, SharedString, Window};

use super::theme::json_syntax_colors;

pub fn pretty_format_json(raw: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    serde_json::to_string_pretty(&val).ok()
}

/// Binary-searches pre-tokenized `(Range<usize>, T)` spans for a visible line slice and fills
/// gaps with `HighlightStyle::default()`. Shared by JSON and raw HTTP highlighters.
fn slice_styled_spans<T>(
    spans: &[(Range<usize>, T)],
    range: &Range<usize>,
    mut style_for: impl FnMut(&T) -> HighlightStyle,
) -> Vec<(Range<usize>, HighlightStyle)> {
    if range.start >= range.end {
        return Vec::new();
    }
    let mut runs = Vec::new();
    let mut cursor = range.start;

    let start_idx = spans.partition_point(|(span, _)| span.end <= range.start);
    for (span, kind) in &spans[start_idx..] {
        if span.start >= range.end {
            break;
        }
        let seg_start = span.start.max(range.start);
        let seg_end = span.end.min(range.end);
        if seg_start > cursor {
            runs.push((cursor..seg_start, HighlightStyle::default()));
        }
        if seg_end > seg_start {
            runs.push((seg_start..seg_end, style_for(kind)));
            cursor = seg_end;
        }
    }
    if cursor < range.end {
        runs.push((cursor..range.end, HighlightStyle::default()));
    }
    runs
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonTokenKind {
    Key,
    String,
    Number,
    Keyword,
    Punctuation,
    Plain,
}

/// Tokenizes a single line of JSON (pretty-printed or compact) for syntax highlighting.
pub fn tokenize_json_line(line: &str) -> Vec<(JsonTokenKind, String)> {
    let mut tokens = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];

        // Preserve leading / inline whitespace cleanly.
        if b.is_ascii_whitespace() {
            let start = i;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push((JsonTokenKind::Plain, line[start..i].to_string()));
            continue;
        }

        // JSON string literal (key if followed by whitespace + ':').
        if b == b'"' {
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < len {
                let c = bytes[i];
                i += 1;
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == b'"' {
                    break;
                }
            }
            let mut lookahead = i;
            while lookahead < len && bytes[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            let kind = if lookahead < len && bytes[lookahead] == b':' {
                JsonTokenKind::Key
            } else {
                JsonTokenKind::String
            };
            tokens.push((kind, line[start..i].to_string()));
            continue;
        }

        // Structural punctuation.
        if matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',') {
            tokens.push((JsonTokenKind::Punctuation, (b as char).to_string()));
            i += 1;
            continue;
        }

        // Number literal.
        if b == b'-' || b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_digit()
                    || matches!(bytes[i], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                i += 1;
            }
            tokens.push((JsonTokenKind::Number, line[start..i].to_string()));
            continue;
        }

        // Keywords: true / false / null.
        if line[i..].starts_with("true") && is_token_boundary(bytes, i + 4) {
            tokens.push((JsonTokenKind::Keyword, "true".to_string()));
            i += 4;
            continue;
        }
        if line[i..].starts_with("false") && is_token_boundary(bytes, i + 5) {
            tokens.push((JsonTokenKind::Keyword, "false".to_string()));
            i += 5;
            continue;
        }
        if line[i..].starts_with("null") && is_token_boundary(bytes, i + 4) {
            tokens.push((JsonTokenKind::Keyword, "null".to_string()));
            i += 4;
            continue;
        }

        // Fallback plain text run (for non-JSON log lines).
        let start = i;
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
        while i < len
            && !matches!(
                bytes[i],
                b'"' | b'{' | b'}' | b'[' | b']' | b':' | b',' | b' ' | b'\t'
            )
        {
            let step = line[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
        }
        tokens.push((JsonTokenKind::Plain, line[start..i].to_string()));
    }

    tokens
}

fn is_token_boundary(bytes: &[u8], pos: usize) -> bool {
    pos >= bytes.len()
        || bytes[pos].is_ascii_whitespace()
        || matches!(bytes[pos], b',' | b'}' | b']' | b':')
}

/// Lightweight parser-free JSON syntax highlighter feeding `gpui_kit::component::input::Editor`
/// so detail panels provide native drag/double-click/triple-click selection and copying
/// without pulling in tree-sitter or syntect grammars.
pub(super) struct JsonLogHighlighter {
    is_dark: Arc<AtomicBool>,
    spans: Vec<(Range<usize>, JsonTokenKind)>,
}

impl JsonLogHighlighter {
    pub(super) fn new(is_dark: Arc<AtomicBool>) -> Self {
        Self {
            is_dark,
            spans: Vec::new(),
        }
    }

    fn reparse(&mut self, full_text: &str) {
        self.spans.clear();
        let mut offset = 0usize;
        for chunk in full_text.split_inclusive('\n') {
            let line_body = chunk.trim_end_matches(['\r', '\n']);
            let mut cursor = offset;
            for (kind, tok) in tokenize_json_line(line_body) {
                let end = cursor + tok.len();
                if end > cursor {
                    self.spans.push((cursor..end, kind));
                }
                cursor = end;
            }
            let chunk_end = offset + chunk.len();
            if chunk_end > cursor {
                self.spans.push((cursor..chunk_end, JsonTokenKind::Plain));
            }
            offset = chunk_end;
        }
    }
}

impl InputHighlighter for JsonLogHighlighter {
    fn language(&self) -> SharedString {
        "json".into()
    }

    fn update(
        &mut self,
        _edit: Option<InputEdit>,
        text: &Rope,
        _folding: bool,
        _window: &mut Window,
        _cx: &mut Context<EditorState>,
    ) {
        self.reparse(&text.to_string());
    }

    fn styles(
        &self,
        range: &Range<usize>,
        _resolver: &dyn HighlightStyleResolver,
    ) -> Vec<(Range<usize>, HighlightStyle)> {
        let palette = json_syntax_colors(self.is_dark.load(Ordering::Relaxed));
        slice_styled_spans(&self.spans, range, |kind| match kind {
            JsonTokenKind::Key => HighlightStyle {
                color: Some(palette.key),
                ..Default::default()
            },
            JsonTokenKind::String => HighlightStyle {
                color: Some(palette.string),
                ..Default::default()
            },
            JsonTokenKind::Number => HighlightStyle {
                color: Some(palette.number),
                ..Default::default()
            },
            JsonTokenKind::Keyword => HighlightStyle {
                color: Some(palette.keyword),
                ..Default::default()
            },
            JsonTokenKind::Punctuation => HighlightStyle {
                color: Some(palette.punctuation),
                ..Default::default()
            },
            JsonTokenKind::Plain => HighlightStyle::default(),
        })
    }

    fn fold_ranges(&self, text: &Rope) -> Vec<FoldRange> {
        compute_json_fold_ranges(&text.to_string())
    }
}

/// Computes multi-line JSON object (`{ ... }`) and array (`[ ... ]`) fold ranges so
/// every JSON key with a nested object/array value gets a native fold chevron in the gutter.
pub(super) fn compute_json_fold_ranges(text: &str) -> Vec<FoldRange> {
    let mut stack: Vec<(u8, usize)> = Vec::new();
    let mut by_start: BTreeMap<usize, usize> = BTreeMap::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut line = 0usize;

    for &b in text.as_bytes() {
        if b == b'\n' {
            line += 1;
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => stack.push((b, line)),
            b'}' | b']' => {
                let expected = if b == b'}' { b'{' } else { b'[' };
                if let Some(&(open, start_line)) = stack.last()
                    && open == expected
                {
                    stack.pop();
                    if line > start_line {
                        // Keep the outermost fold range when multiple brackets open on the same line.
                        by_start
                            .entry(start_line)
                            .and_modify(|end| *end = (*end).max(line))
                            .or_insert(line);
                    }
                }
            }
            _ => {}
        }
    }

    by_start
        .into_iter()
        .map(|(start, end)| FoldRange::new(start, end))
        .collect()
}

/// Returns true when at least one fold candidate sits strictly inside another (e.g. a
/// nested JSON key object/array inside a root `{ ... }`), so `fold_at_level(2)` collapses
/// top-level keys while leaving the root brace open.
pub(super) fn has_nested_fold_candidate(candidates: &[FoldRange]) -> bool {
    let mut open: Vec<usize> = Vec::new();
    for c in candidates {
        while open.last().is_some_and(|&end| end < c.end_line) {
            open.pop();
        }
        if !open.is_empty() {
            return true;
        }
        open.push(c.end_line);
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RawHttpTokenKind {
    StartLine,
    HeaderKey,
    Punctuation,
    Plain,
}

/// Lightweight highlighter for read-only selectable Raw HTTP requests/responses and
/// raw SSE streams so users get native mouse drag-selection, `⌘A` / `⌘C`, and clean coloring.
pub(super) struct HttpRawHighlighter {
    is_dark: Arc<AtomicBool>,
    spans: Vec<(Range<usize>, RawHttpTokenKind)>,
}

impl HttpRawHighlighter {
    pub(super) fn new(is_dark: Arc<AtomicBool>) -> Self {
        Self {
            is_dark,
            spans: Vec::new(),
        }
    }

    fn reparse(&mut self, full_text: &str) {
        self.spans.clear();
        let mut offset = 0usize;
        let mut in_http_body = false;

        for (line_idx, chunk) in full_text.split_inclusive('\n').enumerate() {
            let line = chunk.trim_end_matches(['\r', '\n']);
            let line_end = offset + line.len();
            let chunk_end = offset + chunk.len();

            if in_http_body {
                if chunk_end > offset {
                    self.spans
                        .push((offset..chunk_end, RawHttpTokenKind::Plain));
                }
            } else if line.is_empty() {
                in_http_body = true;
                if chunk_end > offset {
                    self.spans
                        .push((offset..chunk_end, RawHttpTokenKind::Plain));
                }
            } else {
                let colon = if let Some(rest) = line.strip_prefix(':') {
                    rest.find(':').map(|i| i + 1)
                } else {
                    line.find(':')
                };
                if let Some(c) = colon {
                    if c > 0 {
                        self.spans
                            .push((offset..offset + c, RawHttpTokenKind::HeaderKey));
                    }
                    self.spans
                        .push((offset + c..offset + c + 1, RawHttpTokenKind::Punctuation));
                    if chunk_end > offset + c + 1 {
                        self.spans
                            .push((offset + c + 1..chunk_end, RawHttpTokenKind::Plain));
                    }
                } else if line_idx == 0 && (line.starts_with("HTTP/") || line.contains(" HTTP/")) {
                    self.spans
                        .push((offset..line_end, RawHttpTokenKind::StartLine));
                    if chunk_end > line_end {
                        self.spans
                            .push((line_end..chunk_end, RawHttpTokenKind::Plain));
                    }
                } else if chunk_end > offset {
                    self.spans
                        .push((offset..chunk_end, RawHttpTokenKind::Plain));
                }
            }

            offset = chunk_end;
        }
    }
}

impl InputHighlighter for HttpRawHighlighter {
    fn language(&self) -> SharedString {
        "headers".into()
    }

    fn update(
        &mut self,
        _edit: Option<InputEdit>,
        text: &Rope,
        _folding: bool,
        _window: &mut Window,
        _cx: &mut Context<EditorState>,
    ) {
        self.reparse(&text.to_string());
    }

    fn styles(
        &self,
        range: &Range<usize>,
        _resolver: &dyn HighlightStyleResolver,
    ) -> Vec<(Range<usize>, HighlightStyle)> {
        let palette = json_syntax_colors(self.is_dark.load(Ordering::Relaxed));
        slice_styled_spans(&self.spans, range, |kind| match kind {
            RawHttpTokenKind::StartLine => HighlightStyle {
                color: Some(palette.key),
                font_weight: Some(FontWeight::SEMIBOLD),
                ..Default::default()
            },
            RawHttpTokenKind::HeaderKey => HighlightStyle {
                color: Some(palette.key),
                ..Default::default()
            },
            RawHttpTokenKind::Punctuation => HighlightStyle {
                color: Some(palette.punctuation),
                ..Default::default()
            },
            RawHttpTokenKind::Plain => HighlightStyle::default(),
        })
    }

    fn fold_ranges(&self, _text: &Rope) -> Vec<FoldRange> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_json_line_classifies_keys_strings_numbers_keywords_and_punctuation() {
        let tokens = tokenize_json_line(r#"  "ok": true, "port": 1087, "msg": "hi""#);
        assert!(
            tokens
                .iter()
                .any(|(k, v)| *k == JsonTokenKind::Key && v == "\"ok\"")
        );
        assert!(
            tokens
                .iter()
                .any(|(k, v)| *k == JsonTokenKind::Keyword && v == "true")
        );
        assert!(
            tokens
                .iter()
                .any(|(k, v)| *k == JsonTokenKind::Number && v == "1087")
        );
        assert!(
            tokens
                .iter()
                .any(|(k, v)| *k == JsonTokenKind::String && v == "\"hi\"")
        );
        assert!(
            tokens
                .iter()
                .any(|(k, v)| *k == JsonTokenKind::Punctuation && v == ":")
        );
    }

    #[test]
    fn compute_json_fold_ranges_handles_nested_keys_arrays_and_braces_in_strings() {
        let json = "{\n  \"msg\": \"literal { not a brace }\",\n  \"tls\": {\n    \"sni\": \"chatgpt.com\",\n    \"groups\": [\n      \"X25519\",\n      \"secp256r1\"\n    ]\n  },\n  \"empty\": {}\n}";
        let ranges = compute_json_fold_ranges(json);
        let pairs: Vec<(usize, usize)> =
            ranges.iter().map(|r| (r.start_line, r.end_line)).collect();
        assert_eq!(pairs, vec![(0, 10), (2, 8), (4, 7)]);
        assert!(has_nested_fold_candidate(&ranges));

        let flat = compute_json_fold_ranges("{\n  \"a\": 1,\n  \"b\": 2\n}");
        assert_eq!(
            flat.iter()
                .map(|r| (r.start_line, r.end_line))
                .collect::<Vec<_>>(),
            vec![(0, 3)]
        );
        assert!(!has_nested_fold_candidate(&flat));
    }

    #[test]
    fn http_raw_highlighter_parses_http2_pseudo_headers_and_stops_at_body() {
        let mut hl = HttpRawHighlighter::new(Arc::new(AtomicBool::new(false)));
        let text = "POST /v1/chat HTTP/2\r\n:authority: api.openai.com\r\ncontent-type: application/json\r\n\r\n{\"key\": \"val\"}";
        hl.reparse(text);

        let key_slices: Vec<&str> = hl
            .spans
            .iter()
            .filter(|(_, k)| *k == RawHttpTokenKind::HeaderKey)
            .map(|(r, _)| &text[r.clone()])
            .collect();
        assert_eq!(key_slices, vec![":authority", "content-type"]);

        let section_slices: Vec<&str> = hl
            .spans
            .iter()
            .filter(|(_, k)| *k == RawHttpTokenKind::StartLine)
            .map(|(r, _)| &text[r.clone()])
            .collect();
        assert_eq!(section_slices, vec!["POST /v1/chat HTTP/2"]);
    }
}
