//! Human-friendly diagnostic rendering for config load and validation errors.

use std::fmt::Write as _;
use std::ops::Range;
use std::path::Path;

use crate::config::load::LoadError;
use crate::config::validate::{Diagnostic, Severity, ValidationReport};

/// Render a [`LoadError`] with `file:line:col`, source excerpt, and hint when available.
#[must_use]
pub fn render_load_error(err: &LoadError) -> String {
    match err {
        LoadError::Parse {
            path,
            source_text,
            span,
            message,
        } => {
            let (rule, hint) = classify_parse_error(message);
            render_snippet(
                "error",
                rule,
                path,
                source_text,
                span.clone(),
                message,
                hint.as_deref(),
            )
        }
        LoadError::Io { .. } | LoadError::FileTooLarge { .. } | LoadError::InvalidUtf8 { .. } => {
            format!("error[V-30]: {err}")
        }
    }
}

/// Render all diagnostics in a [`ValidationReport`] with source locations and hints.
#[must_use]
pub fn render_validation_report(
    path: &Path,
    source_text: &str,
    report: &ValidationReport,
) -> String {
    let mut out = String::new();
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&render_diagnostic(path, source_text, diag));
    }
    out
}

/// Render a single [`Diagnostic`] against `source_text`.
#[must_use]
pub fn render_diagnostic(path: &Path, source_text: &str, diag: &Diagnostic) -> String {
    let severity = match diag.severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
    };
    let span = locate_path_span(source_text, &diag.path);
    render_snippet(
        severity,
        diag.rule,
        path,
        source_text,
        span,
        &diag.message,
        diag.hint.as_deref(),
    )
}

fn classify_parse_error(message: &str) -> (&'static str, Option<String>) {
    let lower = message.to_ascii_lowercase();
    if lower.contains("unknown field") {
        let secret_fields = [
            "`token`",
            "`auth_token`",
            "`api_key`",
            "`secret`",
            "`password`",
            "`private_key`",
        ];
        if secret_fields.iter().any(|f| lower.contains(f)) {
            return (
                "V-30",
                Some(
                    "inline secrets are forbidden; use `*_env` or `*_file` indirection instead"
                        .to_owned(),
                ),
            );
        }
        return ("V-01", None);
    }
    if lower.contains("1.2") && lower.contains("1.3") {
        return (
            "V-11",
            Some("supported values are \"1.2\" and \"1.3\"".to_owned()),
        );
    }
    ("V-01", None)
}

fn render_snippet(
    severity: &str,
    rule: &str,
    path: &Path,
    source_text: &str,
    span: Option<Range<usize>>,
    message: &str,
    hint: Option<&str>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{severity}[{rule}]: {message}");

    if let Some(range) = span
        && let Some((line_no, col_no, line_str, caret_len)) = resolve_line_col(source_text, range)
    {
        let width = line_no.to_string().len();
        let pad = " ".repeat(width);
        let caret_pad = " ".repeat(col_no.saturating_sub(1));
        let carets = "^".repeat(caret_len.max(1));

        let _ = writeln!(out, "{pad}--> {}:{line_no}:{col_no}", path.display());
        let _ = writeln!(out, "{pad} |");
        let _ = writeln!(out, "{line_no} | {line_str}");
        let _ = writeln!(out, "{pad} | {caret_pad}{carets}");
    } else {
        let _ = writeln!(out, " --> {}:1:1", path.display());
    }

    if let Some(h) = hint {
        let _ = writeln!(out, " = hint: {h}");
    }
    out
}

/// Resolve a logical diagnostic path (e.g. `upstreams[0].name`) to `(line, column)`
/// (1-indexed) within `source_text`, if locatable.
#[must_use]
pub fn resolve_diagnostic_location(
    source_text: &str,
    logical_path: &str,
) -> Option<(usize, usize)> {
    let span = locate_path_span(source_text, logical_path)?;
    resolve_span_location(source_text, span)
}

/// Resolve a byte `span` in `source_text` to `(line, column)` (1-indexed).
#[must_use]
pub fn resolve_span_location(source_text: &str, span: Range<usize>) -> Option<(usize, usize)> {
    let (line, col, _, _) = resolve_line_col(source_text, span)?;
    Some((line, col))
}

fn resolve_line_col(source: &str, range: Range<usize>) -> Option<(usize, usize, &str, usize)> {
    let start = range.start.min(source.len());
    let end = range.end.min(source.len()).max(start);

    let before = source.get(..start)?;
    let line_no = before.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let line_end = source
        .get(line_start..)?
        .find('\n')
        .map_or(source.len(), |i| line_start + i);
    let line_str = source.get(line_start..line_end)?;
    let col_no = source.get(line_start..start)?.chars().count() + 1;
    let span_chars = source
        .get(start..end.min(line_end))
        .map_or(1, |s| s.chars().count());

    Some((line_no, col_no, line_str, span_chars.max(1)))
}

/// Best-effort locator mapping a logical path (e.g. `upstreams[0].name`) to a byte span in TOML.
fn locate_path_span(source: &str, logical_path: &str) -> Option<Range<usize>> {
    let (target_section, target_index, target_key) = parse_logical_path(logical_path);
    let mut current_section = String::new();
    let mut upstream_idx: isize = -1;
    let mut route_idx: isize = -1;
    let mut fallback_section_span: Option<Range<usize>> = None;

    let mut offset = 0usize;
    for line in source.split_inclusive('\n') {
        let trimmed = line.trim();
        let line_len = line.len();

        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some(inner) = trimmed
                .strip_prefix("[[")
                .and_then(|s| s.strip_suffix("]]"))
            {
                inner.trim().clone_into(&mut current_section);
                if current_section == "upstreams" {
                    upstream_idx += 1;
                } else if current_section == "routes" {
                    route_idx += 1;
                }
                if section_matches(
                    &current_section,
                    target_section,
                    upstream_idx,
                    route_idx,
                    target_index,
                ) {
                    let lead = line.find('[').unwrap_or(0);
                    fallback_section_span = Some((offset + lead)..(offset + line.trim_end().len()));
                }
            } else if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
            {
                inner.trim().clone_into(&mut current_section);
                if section_matches(
                    &current_section,
                    target_section,
                    upstream_idx,
                    route_idx,
                    target_index,
                ) {
                    let lead = line.find('[').unwrap_or(0);
                    fallback_section_span = Some((offset + lead)..(offset + line.trim_end().len()));
                }
            } else if section_matches(
                &current_section,
                target_section,
                upstream_idx,
                route_idx,
                target_index,
            ) && let Some(key) = target_key
                && let Some((lhs, _)) = trimmed.split_once('=')
                && lhs.trim() == key
            {
                let lead = line.find(key).unwrap_or(0);
                return Some((offset + lead)..(offset + line.trim_end().len()));
            }
        }

        offset += line_len;
    }

    fallback_section_span
}

fn parse_logical_path(logical_path: &str) -> (&str, Option<isize>, Option<&str>) {
    if let Some(rest) = logical_path.strip_prefix("upstreams[")
        && let Some((idx_s, tail)) = rest.split_once(']')
        && let Ok(idx) = idx_s.parse::<isize>()
    {
        let key = tail.strip_prefix('.').and_then(|t| t.split('[').next());
        let key_leaf = key.and_then(|k| k.rsplit('.').next()).or(key);
        return ("upstreams", Some(idx), key_leaf);
    }
    if let Some(rest) = logical_path.strip_prefix("routes[")
        && let Some((idx_s, tail)) = rest.split_once(']')
        && let Ok(idx) = idx_s.parse::<isize>()
    {
        let key = tail.strip_prefix('.').and_then(|t| t.split('[').next());
        let key_leaf = key.and_then(|k| k.rsplit('.').next()).or(key);
        return ("routes", Some(idx), key_leaf);
    }
    if let Some((sec, key)) = logical_path.rsplit_once('.') {
        let sec_clean = sec.split('[').next().unwrap_or(sec);
        let key_clean = key.split('[').next().unwrap_or(key);
        return (sec_clean, None, Some(key_clean));
    }
    (logical_path, None, None)
}

fn section_matches(
    current: &str,
    target_section: &str,
    upstream_idx: isize,
    route_idx: isize,
    target_index: Option<isize>,
) -> bool {
    match target_section {
        "upstreams" => {
            (current == "upstreams" || current.starts_with("upstreams."))
                && target_index.is_none_or(|i| i == upstream_idx)
        }
        "routes" => {
            (current == "routes" || current.starts_with("routes."))
                && target_index.is_none_or(|i| i == route_idx)
        }
        other => current == other,
    }
}
