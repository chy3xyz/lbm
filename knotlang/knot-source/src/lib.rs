#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Source files, source identifiers and byte spans for KnotLang.
//!
//! Every token, AST node, KSIR node and diagnostic carries a [`Span`] so that
//! source positions are never lost across compilation stages (ARCH-003 §4.1).

use std::fmt;

/// Stable identifier of a source file within one compilation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId(pub u32);

impl fmt::Display for SourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "src:{}", self.0)
    }
}

/// Byte range in a source file. Offsets are UTF-8 byte offsets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Span {
    /// Source file this span refers to.
    pub source_id: SourceId,
    /// Inclusive start byte offset.
    pub start: u32,
    /// Exclusive end byte offset.
    pub end: u32,
}

impl Span {
    /// Construct a span, clamping `end` to at least `start`.
    pub fn new(source_id: SourceId, start: u32, end: u32) -> Self {
        Self {
            source_id,
            start,
            end: end.max(start),
        }
    }

    /// Length in bytes.
    pub fn len(&self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    /// True when the span is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Smallest span covering both `self` and `other` (same source required).
    pub fn merge(self, other: Self) -> Self {
        debug_assert_eq!(self.source_id, other.source_id);
        Self {
            source_id: self.source_id,
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}..{}", self.source_id, self.start, self.end)
    }
}

/// One immutable source file handed to the compiler.
///
/// Construct via [`SourceFile::new`]: the private line-start index is built
/// from `text` at construction time, so external struct literals are not
/// supported and `text` should be treated as immutable after construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFile {
    /// Identifier used by spans.
    pub id: SourceId,
    /// File name or display label.
    pub name: String,
    /// UTF-8 source text.
    pub text: String,
    /// Byte offset of the first byte of each line, starting with 0.
    line_starts: Vec<u32>,
}

impl SourceFile {
    /// Construct a source file from a name and text.
    ///
    /// Performs a single O(n) pass to index line starts so subsequent
    /// [`SourceFile::line_col`] calls are O(log lines) (ARCH-003 §11.2).
    pub fn new(id: SourceId, name: impl Into<String>, text: impl Into<String>) -> Self {
        let text = text.into();
        let mut line_starts = vec![0u32];
        for (index, byte) in text.bytes().enumerate() {
            if byte == b'\n' {
                match u32::try_from(index + 1) {
                    Ok(start) => line_starts.push(start),
                    // Byte offsets beyond u32::MAX cannot be addressed by Span.
                    Err(_) => break,
                }
            }
        }
        Self {
            id,
            name: name.into(),
            text,
            line_starts,
        }
    }

    /// Slice the source text covered by `span`, returning `None` when invalid.
    pub fn slice(&self, span: Span) -> Option<&str> {
        if span.source_id != self.id {
            return None;
        }
        let start = usize::try_from(span.start).ok()?;
        let end = usize::try_from(span.end).ok()?;
        self.text.get(start..end)
    }

    /// Convert a byte offset into a 1-based `(line, column)` pair.
    ///
    /// Runs in `O(log lines)` using the line-start index built by
    /// [`SourceFile::new`]. Offsets beyond the end of the text are clamped to
    /// the end; columns count bytes since the last `\n` (so `\r` in CRLF
    /// contributes to the column), matching the original linear scan.
    pub fn line_col(&self, offset: u32) -> (usize, usize) {
        let target = (offset as usize).min(self.text.len());
        // `line_starts[0] == 0` and the table is sorted, so `index` is >= 1.
        let index = self
            .line_starts
            .partition_point(|&start| (start as usize) <= target)
            - 1;
        let line = index + 1;
        let column = target - self.line_starts[index] as usize + 1;
        (line, column)
    }

    /// Human-readable `name:line:column` location for a byte offset.
    pub fn location(&self, offset: u32) -> String {
        let (line, col) = self.line_col(offset);
        format!("{}:{line}:{col}", self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference implementation matching the original linear scan.
    fn naive_line_col(text: &str, offset: u32) -> (usize, usize) {
        let target = offset as usize;
        let mut line = 1usize;
        let mut column = 1usize;
        for (index, byte) in text.bytes().enumerate() {
            if index >= target {
                break;
            }
            if byte == b'\n' {
                line += 1;
                column = 1;
            } else {
                column += 1;
            }
        }
        (line, column)
    }

    #[test]
    fn line_col_matches_linear_scan_for_edge_cases() {
        let samples = [
            "",
            "a",
            "a\n",
            "\n\n",
            "a\r\nb\r\n",
            "module \"demo\";\n\n材料 {\n  λ: u64;\n}\n",
            "no newline at all",
        ];
        for text in samples {
            let file = SourceFile::new(SourceId(1), "edge.knot", text);
            let max = text.len() as u32 + 4;
            for offset in 0..=max {
                assert_eq!(
                    file.line_col(offset),
                    naive_line_col(text, offset),
                    "text={text:?}, offset={offset}"
                );
            }
        }
    }

    #[test]
    fn line_col_preserves_crlf_trailing_newline_and_oob_semantics() {
        let file = SourceFile::new(SourceId(1), "crlf.knot", "ab\r\ncd\n");
        assert_eq!(file.line_col(0), (1, 1));
        assert_eq!(file.line_col(2), (1, 3));
        assert_eq!(file.line_col(3), (1, 4));
        assert_eq!(file.line_col(4), (2, 1));
        assert_eq!(file.line_col(6), (2, 3));
        assert_eq!(file.line_col(7), (3, 1));
        assert_eq!(file.line_col(999), (3, 1));

        let empty = SourceFile::new(SourceId(1), "empty.knot", "");
        assert_eq!(empty.line_col(0), (1, 1));
        assert_eq!(empty.line_col(42), (1, 1));
    }
}
