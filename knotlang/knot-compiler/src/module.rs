//! Deterministic multi-file module linking (ARCH-003 §4.3, §10.1).
//!
//! `import "name";` maps deterministically to `<module-path>/name.knot`. All
//! participating files are parsed with distinct [`SourceId`]s and merged into
//! one AST compilation unit *before* semantic analysis, so functions,
//! three-source nodes, harmony relations and type declarations from imported
//! modules are never dropped or treated as opaque stubs.
//!
//! Boundary of the merge: the entry module's `module` name and `budget` own
//! the compilation unit; imported `budget` declarations are rejected (`K201`)
//! rather than silently ignored. Imported `effect` and `capability` headers are
//! merged in topological order (imported capabilities keep their own module
//! name as scope when no explicit scope is written). Every source file keeps
//! its own [`SourceId`], so diagnostics retain exact `file:line:column`
//! locations through semantic analysis, lowering and reporting.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use knot_ast::{ImportDecl, Item, Module};
use knot_diagnostics::{Diagnostic, DiagnosticCode, RelatedDiagnostic, Span};
use knot_parser::parse;
use knot_source::{SourceFile, SourceId};
use lbm_core::Hash256;
use lbm_hash::sha256;

pub use knot_ast::{ExportEntry, ExportKind, ExportTable, Visibility, VisibilityAnnotation};

/// Maximum number of source files in one compilation unit.
pub const MAX_MODULES: usize = 64;
/// Maximum total source bytes across all modules in one compilation unit.
pub const MAX_TOTAL_SOURCE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum import chain depth (the entry module has depth 0).
pub const MAX_DEPTH: usize = 32;
/// Maximum number of `--module-path` search directories.
pub const MAX_MODULE_PATHS: usize = 32;

/// Fail-closed resource ceilings for module graph loading (§11.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleLimits {
    /// Maximum number of loaded source files.
    pub max_modules: usize,
    /// Maximum sum of source bytes across all loaded files.
    pub max_total_bytes: usize,
    /// Maximum import chain depth.
    pub max_depth: usize,
}

impl Default for ModuleLimits {
    fn default() -> Self {
        Self {
            max_modules: MAX_MODULES,
            max_total_bytes: MAX_TOTAL_SOURCE_BYTES,
            max_depth: MAX_DEPTH,
        }
    }
}

/// All source files of one compilation, indexed by [`SourceId`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceMap {
    files: Vec<SourceFile>,
}

impl SourceMap {
    /// Create an empty source map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a source file and return its stable [`SourceId`].
    pub fn insert(&mut self, name: impl Into<String>, text: impl Into<String>) -> SourceId {
        let id = SourceId(self.files.len() as u32);
        self.files.push(SourceFile::new(id, name, text));
        id
    }

    /// Look up a source file by id.
    pub fn get(&self, id: SourceId) -> Option<&SourceFile> {
        self.files.get(id.0 as usize)
    }

    /// Number of registered source files.
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// True when no source files are registered.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Iterate all registered source files in [`SourceId`] order.
    pub fn iter(&self) -> impl Iterator<Item = &SourceFile> {
        self.files.iter()
    }

    /// Human-readable `name:line:column` location for a span, when known.
    pub fn location(&self, span: Span) -> Option<String> {
        self.get(span.source_id)
            .map(|file| file.location(span.start))
    }

    /// Render a diagnostic with the exact `name:line:column` of its primary
    /// span (and of any related spans sharing a known source file).
    pub fn render(&self, diagnostic: &Diagnostic) -> String {
        let source = diagnostic
            .span
            .and_then(|span| self.get(span.source_id))
            .or_else(|| {
                diagnostic
                    .related
                    .iter()
                    .filter_map(|related| related.span)
                    .find_map(|span| self.get(span.source_id))
            });
        diagnostic.render(source)
    }
}

/// A linked, merged compilation unit ready for semantic analysis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedModules {
    /// Source files with their display names and [`SourceId`]s.
    pub sources: SourceMap,
    /// Merged AST of all participating modules in topological order.
    pub ast: Module,
    /// Logical module names known to the unit (entry plus all imports).
    pub known_modules: HashSet<String>,
    /// Topological order of logical module names (dependencies before importers).
    pub order: Vec<String>,
    /// SHA-256 over all participating module contents in topological order.
    pub source_hash: Hash256,
    /// Non-error diagnostics collected during linking.
    pub diagnostics: Vec<Diagnostic>,
    /// Deterministic link-time export table (ADR-036 D2; never serialized).
    pub export_table: ExportTable,
    /// Whether cross-module references require explicit `pub` (ADR-036 D3).
    pub require_pub: bool,
}

/// Load `entry_path` and its transitive imports, returning one merged AST.
///
/// `module_paths` are searched in declaration order; when empty, the entry
/// file's directory is used. Import names are validated fail-closed before any
/// filesystem access so path traversal, absolute paths and non-`.knot` targets
/// are rejected.
pub fn load_modules(
    entry_path: &str,
    module_paths: &[String],
    limits: &ModuleLimits,
) -> Result<LoadedModules, crate::CompilationError> {
    load_modules_with_sources(entry_path, module_paths, limits).map_err(|(_, error)| error)
}

/// Like [`load_modules`], but returns the partial [`SourceMap`] alongside
/// link errors so callers can render `file:line:column` locations.
pub fn load_modules_with_sources(
    entry_path: &str,
    module_paths: &[String],
    limits: &ModuleLimits,
) -> Result<LoadedModules, (SourceMap, crate::CompilationError)> {
    use crate::CompilationError;

    let entry = PathBuf::from(entry_path);
    let canonical_entry = entry.canonicalize().unwrap_or_else(|_| entry.clone());
    let entry_dir = canonical_entry
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let entry_label = display_label(&canonical_entry, &entry_dir);

    let mut search_dirs = Vec::new();
    if module_paths.is_empty() {
        search_dirs.push(entry_dir.clone());
    } else {
        if module_paths.len() > MAX_MODULE_PATHS {
            return Err((
                SourceMap::new(),
                CompilationError::Diagnostics(vec![Diagnostic::error(
                    DiagnosticCode::K201,
                    format!(
                        "too many `--module-path` directories: {} (max {MAX_MODULE_PATHS})",
                        module_paths.len()
                    ),
                    None,
                )]),
            ));
        }
        for raw in module_paths {
            let path = PathBuf::from(raw);
            let canonical = match path.canonicalize() {
                Ok(canonical) => canonical,
                Err(error) => {
                    return Err((
                        SourceMap::new(),
                        CompilationError::Diagnostics(vec![Diagnostic::error(
                            DiagnosticCode::K201,
                            format!("cannot use module path `{raw}`: {error}"),
                            None,
                        )]),
                    ));
                }
            };
            if !canonical.is_dir() {
                return Err((
                    SourceMap::new(),
                    CompilationError::Diagnostics(vec![Diagnostic::error(
                        DiagnosticCode::K201,
                        format!("module path `{raw}` is not a directory"),
                        None,
                    )]),
                ));
            }
            search_dirs.push(canonical);
        }
    }

    let mut loader = Loader {
        limits,
        search_dirs,
        entry_dir,
        sources: SourceMap::new(),
        nodes: Vec::new(),
        by_path: HashMap::new(),
        by_name: HashMap::new(),
        visiting: Vec::new(),
        diagnostics: Vec::new(),
        total_bytes: 0,
        order: Vec::new(),
    };
    let entry_id = match loader.load_file(&canonical_entry, entry_label, None, 0) {
        Ok(id) => id,
        Err(()) => {
            return Err((
                loader.sources,
                CompilationError::Diagnostics(loader.diagnostics),
            ));
        }
    };
    if loader.diagnostics.iter().any(Diagnostic::is_error) {
        return Err((
            loader.sources,
            CompilationError::Diagnostics(loader.diagnostics),
        ));
    }

    let mut diagnostics = loader.diagnostics;
    let (ast, export_table) = merge_ast(&loader.nodes, &loader.order, entry_id, &mut diagnostics);
    if diagnostics.iter().any(Diagnostic::is_error) {
        return Err((loader.sources, CompilationError::Diagnostics(diagnostics)));
    }

    let order = loader
        .order
        .iter()
        .map(|&id| loader.nodes[id].name.clone())
        .collect();
    let known_modules = loader.by_name.keys().cloned().collect();
    let source_hash = compute_source_hash(&loader.nodes, &loader.order);

    Ok(LoadedModules {
        sources: loader.sources,
        ast,
        known_modules,
        order,
        source_hash,
        diagnostics,
        export_table,
        require_pub: false,
    })
}

struct LoadedNode {
    name: String,
    name_span: Span,
    path: PathBuf,
    content_hash: Hash256,
    imports: Vec<ImportDecl>,
    ast: Module,
    visibility: Vec<VisibilityAnnotation>,
}

struct Loader<'a> {
    limits: &'a ModuleLimits,
    search_dirs: Vec<PathBuf>,
    entry_dir: PathBuf,
    sources: SourceMap,
    nodes: Vec<LoadedNode>,
    by_path: HashMap<PathBuf, usize>,
    by_name: HashMap<String, usize>,
    visiting: Vec<usize>,
    diagnostics: Vec<Diagnostic>,
    total_bytes: usize,
    /// Post-order DFS: every dependency precedes the module that imports it.
    order: Vec<usize>,
}

impl Loader<'_> {
    fn load_file(
        &mut self,
        path: &Path,
        label: String,
        expected: Option<(&str, Span)>,
        depth: usize,
    ) -> Result<usize, ()> {
        let canonical = path.canonicalize().map_err(|error| {
            self.push_load_error(
                format!("cannot resolve module `{label}`: {error}"),
                expected.map(|(_, span)| span),
                None,
            );
        })?;
        if let Some(&id) = self.by_path.get(&canonical) {
            if self.visiting.contains(&id) {
                let chain: Vec<String> = self
                    .visiting
                    .iter()
                    .chain(std::iter::once(&id))
                    .map(|&index| self.nodes[index].name.clone())
                    .collect();
                self.push_load_error(
                    format!("circular import detected: {}", chain.join(" -> ")),
                    expected.map(|(_, span)| span),
                    None,
                );
                return Err(());
            }
            if let Some((name, span)) = expected {
                if self.nodes[id].name != name {
                    self.push_load_error(
                        format!(
                            "module name mismatch: import `{name}` resolved to `{}` declaring `{}`",
                            self.nodes[id].path.display(),
                            self.nodes[id].name
                        ),
                        Some(span),
                        Some(RelatedDiagnostic {
                            code: DiagnosticCode::K201,
                            message: "declared module name".into(),
                            span: Some(self.nodes[id].name_span),
                        }),
                    );
                    return Err(());
                }
            }
            return Ok(id);
        }
        if self.nodes.len() >= self.limits.max_modules {
            self.push_load_error(
                format!(
                    "module count exceeds the maximum of {} files",
                    self.limits.max_modules
                ),
                expected.map(|(_, span)| span),
                None,
            );
            return Err(());
        }
        if depth > self.limits.max_depth {
            self.push_load_error(
                format!(
                    "import depth {depth} exceeds the maximum of {}",
                    self.limits.max_depth
                ),
                expected.map(|(_, span)| span),
                None,
            );
            return Err(());
        }

        let source = std::fs::read_to_string(&canonical).map_err(|error| {
            self.push_load_error(
                format!("cannot read module `{label}`: {error}"),
                expected.map(|(_, span)| span),
                None,
            );
        })?;
        if source.len() > knot_parser::MAX_SOURCE_BYTES {
            let mut diagnostic = crate::source_too_large(source.len());
            if let Some(location) = expected.and_then(|(_, span)| self.sources.location(span)) {
                diagnostic.message = format!("{} at {location}", diagnostic.message);
            }
            self.diagnostics.push(diagnostic.with_help(format!(
                "module `{label}` exceeds the per-file source limit (ARCH-003 §11.2)"
            )));
            return Err(());
        }
        self.total_bytes = self.total_bytes.saturating_add(source.len());
        if self.total_bytes > self.limits.max_total_bytes {
            self.push_load_error(
                format!(
                    "total source bytes exceed the maximum of {} bytes",
                    self.limits.max_total_bytes
                ),
                expected.map(|(_, span)| span),
                None,
            );
            return Err(());
        }

        let source_id = self.sources.insert(label.clone(), source);
        let source_file = self.sources.get(source_id).expect("just inserted").clone();
        let parsed = parse(&source_file);
        self.diagnostics.extend(parsed.diagnostics);
        if self.diagnostics.iter().any(Diagnostic::is_error) {
            return Err(());
        }
        let Some(ast) = parsed.module else {
            self.push_load_error(
                format!("module `{label}` lacks a `module` declaration"),
                expected.map(|(_, span)| span),
                None,
            );
            return Err(());
        };

        let name = ast.header.name.trim().to_string();
        if name.is_empty() {
            self.push_load_error(
                format!("module `{label}` has an empty module name"),
                expected.map(|(_, span)| span),
                Some(RelatedDiagnostic {
                    code: DiagnosticCode::K201,
                    message: "empty `module` declaration".into(),
                    span: Some(ast.header.name_span),
                }),
            );
            return Err(());
        }
        if let Some((expected_name, span)) = expected {
            if name != expected_name {
                self.push_load_error(
                    format!(
                        "module name mismatch: import `{expected_name}` resolved to `{label}` declaring `{name}`"
                    ),
                    Some(span),
                    Some(RelatedDiagnostic {
                        code: DiagnosticCode::K201,
                        message: format!("declared module name `{name}`"),
                        span: Some(ast.header.name_span),
                    }),
                );
                return Err(());
            }
        }
        if let Some(&previous) = self.by_name.get(&name) {
            self.push_load_error(
                format!("duplicate module name `{name}`"),
                Some(ast.header.name_span),
                Some(RelatedDiagnostic {
                    code: DiagnosticCode::K201,
                    message: format!("previous declaration of module `{name}`"),
                    span: Some(self.nodes[previous].name_span),
                }),
            );
            return Err(());
        }

        let content_hash = sha256(source_file.text.as_bytes());
        let imports = ast.imports.clone();
        let visibility = parsed.visibility;
        let id = self.nodes.len();
        self.nodes.push(LoadedNode {
            name: name.clone(),
            name_span: ast.header.name_span,
            path: canonical.clone(),
            content_hash,
            imports,
            ast,
            visibility,
        });
        self.by_path.insert(canonical, id);
        self.by_name.insert(name, id);
        self.visiting.push(id);

        let imports = self.nodes[id].imports.clone();
        let mut seen_imports = HashSet::new();
        let mut failed = false;
        for import in &imports {
            let target = import.path.trim();
            if let Err(message) = validate_import_name(target) {
                self.diagnostics.push(
                    self.located_error(
                        format!("invalid import `{target}`: {message}"),
                        Some(import.path_span),
                    )
                    .with_help(
                        "import names must be plain module names mapped to `<module-path>/<name>.knot`",
                    ),
                );
                failed = true;
                continue;
            }
            if !seen_imports.insert(target.to_string()) {
                self.diagnostics.push(self.located_error(
                    format!("duplicate import of `{target}`"),
                    Some(import.path_span),
                ));
                failed = true;
                continue;
            }
            let Some(candidate) = self.resolve_import_path(target) else {
                let dirs: Vec<String> = self
                    .search_dirs
                    .iter()
                    .map(|dir| dir.display().to_string())
                    .collect();
                self.diagnostics.push(
                    self.located_error(
                        format!("unknown module `{target}` in import"),
                        Some(import.path_span),
                    )
                    .with_help(format!(
                        "expected `{target}.knot` in module path(s): {}",
                        dirs.join(", ")
                    )),
                );
                failed = true;
                continue;
            };
            let import_label = display_label(&candidate, &self.entry_dir);
            if self
                .load_file(
                    &candidate,
                    import_label,
                    Some((target, import.path_span)),
                    depth + 1,
                )
                .is_err()
            {
                failed = true;
            }
        }

        self.visiting.pop();
        self.order.push(id);
        if failed {
            return Err(());
        }
        Ok(id)
    }

    fn push_load_error(
        &mut self,
        message: String,
        span: Option<Span>,
        related: Option<RelatedDiagnostic>,
    ) {
        let mut diagnostic = self.located_error(message, span);
        if let Some(related) = related {
            diagnostic = diagnostic.with_related(related);
        }
        self.diagnostics.push(diagnostic);
    }

    /// Locate linking diagnostics directly in their `file:line:column` form so
    /// they remain precise even without a returned [`SourceMap`] on error.
    fn located_error(&self, message: String, span: Option<Span>) -> Diagnostic {
        let message = match span.and_then(|span| self.sources.location(span)) {
            Some(location) => format!("{message} at {location}"),
            None => message,
        };
        Diagnostic::error(DiagnosticCode::K201, message, span)
    }

    fn resolve_import_path(&self, name: &str) -> Option<PathBuf> {
        let file_name = format!("{name}.knot");
        for dir in &self.search_dirs {
            let candidate = dir.join(&file_name);
            let Ok(canonical) = candidate.canonicalize() else {
                continue;
            };
            if canonical.parent() != Some(dir.as_path()) {
                continue;
            }
            if canonical.file_name().and_then(|value| value.to_str()) != Some(file_name.as_str()) {
                continue;
            }
            if canonical.is_file() {
                return Some(canonical);
            }
        }
        None
    }
}

/// Fail-closed module name validation: no separators, no absolute paths, no
/// `..`, no `.knot` suffix and no characters outside `[A-Za-z0-9_.-]`.
fn validate_import_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("empty import module name");
    }
    if !name.is_ascii() {
        return Err("non-ASCII characters are not allowed");
    }
    if name.contains('/') || name.contains('\\') || name.contains(':') {
        return Err("path separators and absolute paths are not allowed");
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Err("parent directory traversal is not allowed");
    }
    if name.ends_with(".knot") {
        return Err("import names must omit the `.knot` extension");
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return Err("contains illegal characters");
    }
    Ok(())
}

/// Choose a deterministic, human-readable label for a source file.
fn display_label(path: &Path, entry_dir: &Path) -> String {
    path.strip_prefix(entry_dir)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

/// Merge all linked modules into one AST in topological order, recording
/// `owner_module`, `SourceId` and explicit visibility for every top-level
/// declaration in a deterministic export table (ADR-036 D2).
fn merge_ast(
    nodes: &[LoadedNode],
    order: &[usize],
    entry_id: usize,
    diagnostics: &mut Vec<Diagnostic>,
) -> (Module, ExportTable) {
    let mut header = nodes[entry_id].ast.header.clone();
    let mut imports: Vec<ImportDecl> = Vec::new();
    let mut type_decls = Vec::new();
    let mut items = Vec::new();
    let mut entries = Vec::new();
    let mut module_spans = Vec::new();

    for &id in order {
        let node = &nodes[id];
        module_spans.push((node.ast.span, node.name.clone()));
        let visibility_by_start: HashMap<u32, Visibility> = node
            .visibility
            .iter()
            .map(|annotation| (annotation.decl_span.start, annotation.visibility))
            .collect();
        let visibility_of = |start: u32| {
            visibility_by_start
                .get(&start)
                .copied()
                .unwrap_or(Visibility::Inherited)
        };
        if id != entry_id {
            if let Some(budget) = &node.ast.header.budget {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K201,
                    "imported modules must not declare `budget`; only the entry module owns the compilation budget",
                    Some(budget.span),
                ));
            }
            for effect in &node.ast.header.effects {
                if !header
                    .effects
                    .iter()
                    .any(|existing| existing.text == effect.text)
                {
                    header.effects.push(effect.clone());
                }
            }
            for mut capability in node.ast.header.capabilities.clone() {
                if capability.scope.is_none() {
                    capability.scope = Some(node.name.clone());
                }
                header.capabilities.push(capability);
            }
        }
        for import in &node.ast.imports {
            if !imports.iter().any(|existing| existing.path == import.path) {
                imports.push(import.clone());
            }
        }
        for decl in &node.ast.type_decls {
            entries.push(ExportEntry {
                name: decl.name.text.clone(),
                owner_module: node.name.clone(),
                kind: ExportKind::Type,
                visibility: visibility_of(decl.span.start),
                span: decl.span,
            });
        }
        for item in &node.ast.items {
            if let Item::Function(decl) = item {
                entries.push(ExportEntry {
                    name: decl.name.text.clone(),
                    owner_module: node.name.clone(),
                    kind: ExportKind::Function,
                    visibility: visibility_of(decl.span.start),
                    span: decl.span,
                });
            }
        }
        type_decls.extend(node.ast.type_decls.iter().cloned());
        items.extend(node.ast.items.iter().cloned());
    }

    (
        Module {
            header,
            items,
            span: nodes[entry_id].ast.span,
            imports,
            type_decls,
        },
        ExportTable::new(entries, module_spans),
    )
}

/// Deterministic content hash over every participating module in topological
/// order, using length-prefixed chunks so concatenations cannot collide.
fn compute_source_hash(nodes: &[LoadedNode], order: &[usize]) -> Hash256 {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(order.len() as u64).to_le_bytes());
    for &id in order {
        let node = &nodes[id];
        push_chunk(&mut bytes, node.name.as_bytes());
        push_chunk(&mut bytes, &node.content_hash.0);
    }
    sha256(&bytes)
}

fn push_chunk(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}
