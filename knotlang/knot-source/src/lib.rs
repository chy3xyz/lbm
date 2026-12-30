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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFile {
    /// Identifier used by spans.
    pub id: SourceId,
    /// File name or display label.
    pub name: String,
    /// UTF-8 source text.
    pub text: String,
}

impl SourceFile {
    /// Construct a source file from a name and text.
    pub fn new(id: SourceId, name: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            text: text.into(),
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
    pub fn line_col(&self, offset: u32) -> (usize, usize) {
        let target = offset as usize;
        let mut line = 1usize;
        let mut column = 1usize;
        for (index, byte) in self.text.bytes().enumerate() {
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

    /// Human-readable `name:line:column` location for a byte offset.
    pub fn location(&self, offset: u32) -> String {
        let (line, col) = self.line_col(offset);
        format!("{}:{line}:{col}", self.name)
    }
}
