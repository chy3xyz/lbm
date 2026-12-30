#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Stable KnotLang diagnostic codes, categories and structured reports
//! (ARCH-003 §12).
//!
//! Codes are part of the compiler's public contract: once published, their
//! meaning must not change. `K1001` and above are reserved for LBM-layer
//! diagnostics reported back through the compiler.

use std::fmt;

pub use knot_source::Span;

/// Stable diagnostic code of the KnotLang compiler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum DiagnosticCode {
    /// K001: lexical error.
    K001 = 1,
    /// K101: syntax error.
    K101 = 101,
    /// K201: name resolution failure.
    K201 = 201,
    /// K301: type mismatch or invalid type rule.
    K301 = 301,
    /// K401: incomplete or invalid material definition (H1).
    K401 = 401,
    /// K501: incomplete or invalid symbol mapping (H2).
    K501 = 501,
    /// K601: missing or invalid meaning authorization (H3).
    K601 = 601,
    /// K701: material-symbol relation does not hold (H4).
    K701 = 701,
    /// K702: symbol-meaning relation does not hold (H5).
    K702 = 702,
    /// K703: material-meaning relation does not hold (H6).
    K703 = 703,
    /// K704: global harmony consistency failure (H7).
    K704 = 704,
    /// K801: lowering failure.
    K801 = 801,
    /// K901: LBM encoding failure.
    K901 = 901,
    /// K1001: LBM verification failure.
    K1001 = 1001,
}

impl DiagnosticCode {
    /// Stable string form, e.g. `"K701"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::K001 => "K001",
            Self::K101 => "K101",
            Self::K201 => "K201",
            Self::K301 => "K301",
            Self::K401 => "K401",
            Self::K501 => "K501",
            Self::K601 => "K601",
            Self::K701 => "K701",
            Self::K702 => "K702",
            Self::K703 => "K703",
            Self::K704 => "K704",
            Self::K801 => "K801",
            Self::K901 => "K901",
            Self::K1001 => "K1001",
        }
    }

    /// Default category for this code.
    pub const fn category(self) -> DiagnosticCategory {
        match self {
            Self::K001 => DiagnosticCategory::Lexical,
            Self::K101 => DiagnosticCategory::Syntax,
            Self::K201 => DiagnosticCategory::Resolution,
            Self::K301 => DiagnosticCategory::Type,
            Self::K401 => DiagnosticCategory::Material,
            Self::K501 => DiagnosticCategory::Symbol,
            Self::K601 => DiagnosticCategory::Meaning,
            Self::K701 => DiagnosticCategory::Harmony,
            Self::K702 => DiagnosticCategory::Harmony,
            Self::K703 => DiagnosticCategory::Harmony,
            Self::K704 => DiagnosticCategory::Harmony,
            Self::K801 => DiagnosticCategory::Lowering,
            Self::K901 => DiagnosticCategory::Encoding,
            Self::K1001 => DiagnosticCategory::Verification,
        }
    }

    /// Stable human-readable meaning of the code.
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::K001 => "lexical error",
            Self::K101 => "syntax error",
            Self::K201 => "name resolution failure",
            Self::K301 => "type mismatch",
            Self::K401 => "material definition incomplete",
            Self::K501 => "symbol mapping incomplete",
            Self::K601 => "meaning authorization missing",
            Self::K701 => "material-symbol relation does not hold",
            Self::K702 => "symbol-meaning relation does not hold",
            Self::K703 => "material-meaning relation does not hold",
            Self::K704 => "global harmony consistency failed",
            Self::K801 => "lowering failed",
            Self::K901 => "LBM encoding failed",
            Self::K1001 => "LBM verification failed",
        }
    }

    /// Stable explanation of the code for `knot explain` (ARCH-003 §12.2).
    pub const fn description(&self) -> &'static str {
        match *self {
            Self::K001 => {
                "The source contains a character or token that the lexer cannot recognize."
            }
            Self::K101 => "The source does not conform to the KnotLang grammar.",
            Self::K201 => {
                "A referenced name cannot be resolved, or an identifier is declared more than once."
            }
            Self::K301 => "An expression or declaration violates the KnotLang type rules.",
            Self::K401 => {
                "The material domain declaration is missing required properties, states or effects (H1)."
            }
            Self::K501 => "The symbol domain mapping is missing or invalid (H2).",
            Self::K601 => {
                "A meaning declaration lacks the required authorization or capability (H3)."
            }
            Self::K701 => {
                "A material-symbol relation does not satisfy its declared mapping rule (H4)."
            }
            Self::K702 => {
                "A symbol-meaning relation does not satisfy its declared mapping rule (H5)."
            }
            Self::K703 => {
                "A material-meaning relation does not satisfy its declared mapping rule (H6)."
            }
            Self::K704 => "The three-source harmony relations are not globally consistent (H7).",
            Self::K801 => "KSIR cannot be lowered to BSIR for the target LBM version.",
            Self::K901 => "The lowered module cannot be encoded into a canonical LBM 0.1 binary.",
            Self::K1001 => "The independent LBM verifier rejected the binary.",
        }
    }
}

impl fmt::Display for DiagnosticCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The complete stable diagnostic catalog (ARCH-003 §12.2).
pub const CATALOG: &[DiagnosticCode] = &[
    DiagnosticCode::K001,
    DiagnosticCode::K101,
    DiagnosticCode::K201,
    DiagnosticCode::K301,
    DiagnosticCode::K401,
    DiagnosticCode::K501,
    DiagnosticCode::K601,
    DiagnosticCode::K701,
    DiagnosticCode::K702,
    DiagnosticCode::K703,
    DiagnosticCode::K704,
    DiagnosticCode::K801,
    DiagnosticCode::K901,
    DiagnosticCode::K1001,
];

/// Category of a KnotLang diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiagnosticCategory {
    /// Lexical analysis.
    Lexical,
    /// Syntax analysis.
    Syntax,
    /// Name and module resolution.
    Resolution,
    /// Static type checking.
    Type,
    /// Material domain rules.
    Material,
    /// Symbol domain rules.
    Symbol,
    /// Meaning domain rules.
    Meaning,
    /// Three-source harmony rules.
    Harmony,
    /// KSIR to BSIR lowering.
    Lowering,
    /// LBM binary encoding.
    Encoding,
    /// Independent LBM verification.
    Verification,
    /// Runtime execution.
    Runtime,
}

impl DiagnosticCategory {
    /// Lower-case stable name of the category.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lexical => "lexical",
            Self::Syntax => "syntax",
            Self::Resolution => "resolution",
            Self::Type => "type",
            Self::Material => "material",
            Self::Symbol => "symbol",
            Self::Meaning => "meaning",
            Self::Harmony => "harmony",
            Self::Lowering => "lowering",
            Self::Encoding => "encoding",
            Self::Verification => "verification",
            Self::Runtime => "runtime",
        }
    }
}

/// Severity of a diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Severity {
    /// Prevents compilation or execution.
    Error,
    /// Advisory, does not block compilation.
    Warning,
    /// Informational note.
    Info,
}

impl Severity {
    /// Lower-case stable name of the severity.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

/// A secondary location or cause attached to a diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelatedDiagnostic {
    /// Code associated with the related location.
    pub code: DiagnosticCode,
    /// Explanation of the related location.
    pub message: String,
    /// Source span of the related location.
    pub span: Option<Span>,
}

/// A structured compilation or semantic diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Stable error code.
    pub code: DiagnosticCode,
    /// Diagnostic severity.
    pub severity: Severity,
    /// Stage or domain that produced the diagnostic.
    pub category: DiagnosticCategory,
    /// Human-readable message.
    pub message: String,
    /// Primary source location, when available.
    pub span: Option<Span>,
    /// Related locations and causes.
    pub related: Vec<RelatedDiagnostic>,
    /// Optional actionable hint.
    pub help: Option<String>,
}

impl Diagnostic {
    /// Construct an error diagnostic with the code's default category.
    pub fn error(code: DiagnosticCode, message: impl Into<String>, span: Option<Span>) -> Self {
        Self {
            code,
            severity: Severity::Error,
            category: code.category(),
            message: message.into(),
            span,
            related: Vec::new(),
            help: None,
        }
    }

    /// Construct a warning diagnostic.
    pub fn warning(code: DiagnosticCode, message: impl Into<String>, span: Option<Span>) -> Self {
        Self {
            severity: Severity::Warning,
            ..Self::error(code, message, span)
        }
    }

    /// Attach an actionable hint.
    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    /// Attach a related location.
    pub fn with_related(mut self, related: RelatedDiagnostic) -> Self {
        self.related.push(related);
        self
    }

    /// True when this diagnostic blocks compilation.
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }

    /// Render a human-readable diagnostic including `code`, `severity`,
    /// `category`, `line:column` location, `message`, `help` and `related`
    /// locations (ARCH-003 §12.2).
    ///
    /// When `source` is supplied and its `knot_source::SourceFile::id`
    /// matches the span, locations are formatted as `name:line:column`.
    /// Without a matching source, the raw [`Span`] is shown instead.
    pub fn render(&self, source: Option<&knot_source::SourceFile>) -> String {
        let mut text = format!(
            "{}[{}] {} at {}: {}",
            self.severity.as_str(),
            self.code,
            self.category.as_str(),
            render_location(source, self.span),
            self.message
        );
        if let Some(help) = &self.help {
            text.push_str(&format!("\n  help: {help}"));
        }
        for related in &self.related {
            text.push_str(&format!(
                "\n  related [{}] at {}: {}",
                related.code,
                render_location(source, related.span),
                related.message
            ));
        }
        text
    }
}

/// Locations reuse `SourceFile::location` / `line_col`, which resolve via the
/// precomputed line-start index in `O(log lines)` without rescanning the text.
fn render_location(source: Option<&knot_source::SourceFile>, span: Option<Span>) -> String {
    match (source, span) {
        (Some(source), Some(span)) if span.source_id == source.id => source.location(span.start),
        (_, Some(span)) => span.to_string(),
        (_, None) => "<unknown>".to_string(),
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}[{}]: {}",
            self.code,
            self.category.as_str(),
            self.message
        )?;
        if let Some(span) = self.span {
            write!(f, " ({span})")?;
        }
        if let Some(help) = &self.help {
            write!(f, "\n  help: {help}")?;
        }
        for related in &self.related {
            write!(f, "\n  related [{}]: {}", related.code, related.message)?;
            if let Some(span) = related.span {
                write!(f, " ({span})")?;
            }
        }
        Ok(())
    }
}
