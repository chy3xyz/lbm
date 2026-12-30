//! Conformance tests for stable diagnostic codes and rendering (ARCH-003 §12.2).

use knot_diagnostics::{
    CATALOG, Diagnostic, DiagnosticCategory, DiagnosticCode, RelatedDiagnostic, Severity,
};
use knot_source::{SourceFile, SourceId, Span};

#[test]
fn catalog_is_stable_and_complete() {
    let expected = [
        (DiagnosticCode::K001, "K001", 1, DiagnosticCategory::Lexical),
        (
            DiagnosticCode::K101,
            "K101",
            101,
            DiagnosticCategory::Syntax,
        ),
        (
            DiagnosticCode::K201,
            "K201",
            201,
            DiagnosticCategory::Resolution,
        ),
        (DiagnosticCode::K301, "K301", 301, DiagnosticCategory::Type),
        (
            DiagnosticCode::K401,
            "K401",
            401,
            DiagnosticCategory::Material,
        ),
        (
            DiagnosticCode::K501,
            "K501",
            501,
            DiagnosticCategory::Symbol,
        ),
        (
            DiagnosticCode::K601,
            "K601",
            601,
            DiagnosticCategory::Meaning,
        ),
        (
            DiagnosticCode::K701,
            "K701",
            701,
            DiagnosticCategory::Harmony,
        ),
        (
            DiagnosticCode::K702,
            "K702",
            702,
            DiagnosticCategory::Harmony,
        ),
        (
            DiagnosticCode::K703,
            "K703",
            703,
            DiagnosticCategory::Harmony,
        ),
        (
            DiagnosticCode::K704,
            "K704",
            704,
            DiagnosticCategory::Harmony,
        ),
        (
            DiagnosticCode::K801,
            "K801",
            801,
            DiagnosticCategory::Lowering,
        ),
        (
            DiagnosticCode::K901,
            "K901",
            901,
            DiagnosticCategory::Encoding,
        ),
        (
            DiagnosticCode::K1001,
            "K1001",
            1001,
            DiagnosticCategory::Verification,
        ),
    ];
    let expected_codes: Vec<DiagnosticCode> = expected.iter().map(|(code, ..)| *code).collect();
    assert_eq!(CATALOG.len(), 14);
    assert_eq!(CATALOG, expected_codes.as_slice());
    for (code, name, discriminant, category) in expected {
        assert_eq!(code.as_str(), name);
        assert_eq!(code as u16, discriminant);
        assert_eq!(code.category(), category);
        assert_eq!(code.to_string(), name);
    }
}

#[test]
fn every_stable_code_has_non_empty_description() {
    let mut descriptions = std::collections::BTreeSet::new();
    for code in CATALOG {
        let description = code.description();
        assert!(
            !description.trim().is_empty(),
            "empty description for {code}"
        );
        assert_eq!(description, code.description(), "unstable description");
        assert!(
            descriptions.insert(description),
            "duplicate description for {code}"
        );
        assert!(
            !code.meaning().trim().is_empty(),
            "empty meaning for {code}"
        );
    }
    assert_eq!(descriptions.len(), 14);
}

#[test]
fn render_with_source_includes_line_column_help_and_related() {
    let source = SourceFile::new(
        SourceId(7),
        "hello.knot",
        "module \"demo\";\n\nmaterial Counter {\n    property value: u64;\n}\n",
    );
    let primary = Span::new(SourceId(7), 29, 36);
    let secondary = Span::new(SourceId(7), 54, 60);
    let diagnostic = Diagnostic::error(
        DiagnosticCode::K701,
        "material-symbol relation does not hold",
        Some(primary),
    )
    .with_help("declare the missing mapping rule")
    .with_related(RelatedDiagnostic {
        code: DiagnosticCode::K401,
        message: "material declared here".to_string(),
        span: Some(secondary),
    });

    let rendered = diagnostic.render(Some(&source));
    let (line, col) = source.line_col(primary.start);
    let (related_line, related_col) = source.line_col(secondary.start);
    assert!(rendered.contains("error[K701]"), "{rendered}");
    assert!(rendered.contains("harmony"), "{rendered}");
    assert!(
        rendered.contains(&format!("hello.knot:{line}:{col}")),
        "{rendered}"
    );
    assert!(
        rendered.contains("material-symbol relation does not hold"),
        "{rendered}"
    );
    assert!(
        rendered.contains("help: declare the missing mapping rule"),
        "{rendered}"
    );
    assert!(rendered.contains("related [K401]"), "{rendered}");
    assert!(rendered.contains("material declared here"), "{rendered}");
    assert!(
        rendered.contains(&format!("hello.knot:{related_line}:{related_col}")),
        "{rendered}"
    );
}

#[test]
fn render_without_source_degrades_gracefully() {
    let span = Span::new(SourceId(3), 4, 9);
    let diagnostic = Diagnostic::warning(DiagnosticCode::K301, "expected u64", Some(span))
        .with_help("cast explicitly")
        .with_related(RelatedDiagnostic {
            code: DiagnosticCode::K201,
            message: "first referenced here".to_string(),
            span: Some(Span::new(SourceId(3), 0, 3)),
        });

    let rendered = diagnostic.render(None);
    assert!(rendered.contains("warning[K301]"), "{rendered}");
    assert!(rendered.contains("type"), "{rendered}");
    assert!(rendered.contains("expected u64"), "{rendered}");
    assert!(rendered.contains("src:3:4..9"), "{rendered}");
    assert!(rendered.contains("help: cast explicitly"), "{rendered}");
    assert!(rendered.contains("related [K201]"), "{rendered}");
    assert!(rendered.contains("first referenced here"), "{rendered}");

    let no_span = Diagnostic::error(DiagnosticCode::K1001, "no location", None);
    let plain = no_span.render(None);
    assert!(plain.contains("error[K1001]"), "{plain}");
    assert!(plain.contains("<unknown>"), "{plain}");
    assert!(plain.contains("no location"), "{plain}");
}

#[test]
fn render_ignores_spans_from_a_different_source() {
    let source = SourceFile::new(SourceId(1), "a.knot", "hello\nworld\n");
    let diagnostic = Diagnostic::error(
        DiagnosticCode::K101,
        "foreign span",
        Some(Span::new(SourceId(2), 0, 5)),
    );
    let rendered = diagnostic.render(Some(&source));
    assert!(rendered.contains("src:2:0..5"), "{rendered}");
    assert!(!rendered.contains("a.knot:"), "{rendered}");
    assert_eq!(diagnostic.severity, Severity::Error);
}
