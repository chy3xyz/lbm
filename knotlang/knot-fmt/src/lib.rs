#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Deterministic, token-preserving KnotLang source formatter.
//!
//! This formatter normalizes indentation, trailing whitespace, consecutive
//! blank lines and line endings while preserving every token and comment
//! verbatim. It deliberately does not reflow expressions: `LBM02SC` canonical
//! encoding binds source spans and `source_hash`, so a whitespace-only,
//! idempotent transformation keeps formatting auditable and prevents silently
//! changing program structure. Use `knot fmt --check` in CI to enforce style.

use std::fmt;

use knot_lexer::{Punct, TokenKind, tokenize};
use knot_source::{SourceFile, SourceId};

/// Four spaces per nesting level.
pub const INDENT_SPACES: usize = 4;

/// Failure to format an input source (lexical errors are fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatError {
    /// Human-readable reason, including the stable diagnostic code.
    pub message: String,
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FormatError {}

#[derive(Default, Clone, Copy)]
struct LineStats {
    opens: usize,
    closes: usize,
    leading_closes: usize,
    seen_open: bool,
    has_code: bool,
}

fn line_of(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(index) => index,
        Err(index) => index.saturating_sub(1),
    }
}

/// Return the canonical formatting of `source`, or a lexical error.
///
/// The result is idempotent: `format_source(format_source(s)?)? == format_source(s)?`.
pub fn format_source(source: &str) -> Result<String, FormatError> {
    let file = SourceFile::new(SourceId(0), "<fmt>", source);
    let lex = tokenize(&file);
    if let Some(diagnostic) = lex.diagnostics.first() {
        return Err(FormatError {
            message: format!("{}: {}", diagnostic.code, diagnostic.message),
        });
    }

    let mut line_starts = vec![0usize];
    for (index, byte) in source.bytes().enumerate() {
        if byte == b'\n' {
            line_starts.push(index + 1);
        }
    }

    let mut stats: Vec<LineStats> = vec![LineStats::default(); line_starts.len()];
    for token in lex.tokens {
        if token.kind == TokenKind::Eof {
            continue;
        }
        let line = line_of(&line_starts, token.span.start as usize);
        if let Some(entry) = stats.get_mut(line) {
            entry.has_code = true;
            match token.kind {
                TokenKind::Punct(Punct::LBrace) => {
                    entry.opens += 1;
                    entry.seen_open = true;
                }
                TokenKind::Punct(Punct::RBrace) => {
                    entry.closes += 1;
                    if !entry.seen_open {
                        entry.leading_closes += 1;
                    }
                }
                _ => {}
            }
        }
    }

    let normalized = source.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut out = String::new();
    let mut depth: usize = 0;
    let mut pending_blank = false;
    let mut emitted_any = false;

    for (index, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        let entry = stats.get(index).copied().unwrap_or_default();
        if !entry.has_code && trimmed.is_empty() {
            if emitted_any {
                pending_blank = true;
            }
            continue;
        }
        if pending_blank {
            out.push('\n');
            pending_blank = false;
        }
        let indent = depth.saturating_sub(entry.leading_closes);
        for _ in 0..indent * INDENT_SPACES {
            out.push(' ');
        }
        out.push_str(trimmed);
        out.push('\n');
        emitted_any = true;
        depth = depth
            .saturating_add(entry.opens)
            .saturating_sub(entry.closes);
    }
    Ok(out)
}

/// True when `source` is already in canonical formatting.
pub fn is_formatted(source: &str) -> Result<bool, FormatError> {
    Ok(format_source(source)? == source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_indentation_blank_lines_and_crlf() {
        let input = "module\"fmt\";\r\n\r\n  fn f(x:u64)->u64{\r\nlet y=x+1;\r\n\r\n\r\n  return y;\r\n}\r\n";
        let expected = "module\"fmt\";\n\nfn f(x:u64)->u64{\n    let y=x+1;\n\n    return y;\n}\n";
        let formatted = format_source(input).unwrap();
        assert_eq!(formatted, expected);
        assert_eq!(format_source(&formatted).unwrap(), formatted);
        assert!(!is_formatted(input).unwrap());
        assert!(is_formatted(&formatted).unwrap());
    }

    #[test]
    fn preserves_comments_and_braces_in_strings() {
        let input = "module\"fmt\";\n/// doc comment with }\nfn f()->bool{\n// line comment with {\nlet s=\"a{b}c\";\nreturn s==\"a{b}c\";\n}\n";
        let formatted = format_source(input).unwrap();
        assert!(formatted.contains("/// doc comment with }"));
        assert!(formatted.contains("// line comment with {"));
        assert!(formatted.contains("let s=\"a{b}c\";"));
        assert_eq!(format_source(&formatted).unwrap(), formatted);
    }

    #[test]
    fn handles_else_brace_and_double_close() {
        let input =
            "module\"fmt\";\nfn f(x:u64)->u64{\nif x==0{\nreturn 1;\n} else {\nreturn 2;\n}}\n";
        let formatted = format_source(input).unwrap();
        assert!(formatted.contains("    } else {\n        return 2;\n}}\n"));
        assert_eq!(format_source(&formatted).unwrap(), formatted);
    }

    #[test]
    fn lexical_errors_fail_closed() {
        let err = format_source("module\"fmt\";\n/* unterminated").unwrap_err();
        assert!(err.message.contains("K001") || err.message.contains("unterminated"));
    }

    #[test]
    fn block_expressions_and_destructuring_format_idempotently() {
        let input = "module\"fmt\";\nfn f(x:u64)->u64{\nlet a:u64={\nlet y=x*2;\ny+1\n};\nlet(p,_,q)=(a,1,a+1);\nlet Point{x,y:renamed}=Point{x:p,y:q};\nreturn helper({let z=renamed+x;z});\n}\n";
        let formatted = format_source(input).unwrap();
        assert!(formatted.contains("    let a:u64={\n        let y=x*2;\n        y+1\n    };"));
        assert_eq!(format_source(&formatted).unwrap(), formatted);
        assert!(is_formatted(&formatted).unwrap());
    }

    #[test]
    fn adr038_bitwise_and_bytes_tokens_format_idempotently() {
        let input = "module\"fmt\";\nfn f(x:u64,b:bytes)->u64{\nlet y=(x&255|x^1)<<2>>1;\nreturn bytes_len(bytes_concat(bytes_slice(b,0,y),b\"x\"));\n}\n";
        let expected = "module\"fmt\";\nfn f(x:u64,b:bytes)->u64{\n    let y=(x&255|x^1)<<2>>1;\n    return bytes_len(bytes_concat(bytes_slice(b,0,y),b\"x\"));\n}\n";
        let formatted = format_source(input).unwrap();
        assert_eq!(formatted, expected);
        assert_eq!(format_source(&formatted).unwrap(), formatted);
        assert!(is_formatted(&formatted).unwrap());
    }
}
