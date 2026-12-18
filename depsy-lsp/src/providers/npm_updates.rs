//! Clickable version targets and versioned edits for npm manifests.

use core::cmp::Ordering;

use semver::{Version, VersionReq};
use tower_lsp::lsp_types::{
    Command, DocumentChanges, InlayHintLabel, InlayHintLabelPart, InlayHintLabelPartTooltip, OneOf,
    OptionalVersionedTextDocumentIdentifier, Position, TextDocumentEdit, TextEdit,
    VersionedTextDocumentIdentifier, WorkspaceEdit,
};

use super::inlay_hints::normalize_version;
use super::version_edit::{render_version_update, utf16_range};
use crate::file_types::FileType;
use crate::parsers::{Dependency, Parser, npm::NpmParser, npm_lock::npm_spec_range};
use crate::registries::VersionInfo;

pub(crate) const UPDATE_NPM: &str = "depsy/updateNpmVersion";

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct NpmUpdate {
    pub document: VersionedTextDocumentIdentifier,
    pub start: Position,
    pub name: String,
    pub original: String,
    pub target: String,
}

/// Use the declared version as the floor. A lockfile can refine a range
/// while it still satisfies the manifest, for example after a fresh install.
pub(crate) fn npm_update_base(dep: &Dependency) -> Option<Version> {
    let range = npm_spec_range(dep.declared_spec());
    // An upper bound provides no declared floor for clickable updates.
    if range.starts_with('<') {
        return None;
    }
    if let Ok(exact) = Version::parse(range) {
        return Some(exact);
    }
    let declared = Version::parse(&normalize_version(range)).ok()?;
    // A bare npm partial range like 1.2 is a wildcard, while Rust's
    // VersionReq interprets it as a caret requirement unless '=' is supplied.
    let requirement = if range.starts_with(|c: char| c.is_ascii_digit()) {
        VersionReq::parse(&format!("={range}"))
    } else {
        VersionReq::parse(range)
    };
    let locked = dep
        .resolved_version
        .as_deref()
        .and_then(|v| Version::parse(v).ok());
    match (requirement, locked) {
        (Ok(req), Some(locked))
            if req.matches(&locked) && locked.cmp_precedence(&declared).is_gt() =>
        {
            Some(locked)
        }
        _ => Some(declared),
    }
}

/// Pick the highest eligible stable release per update type. The major
/// target comes from the nearest higher major, even if latest is further ahead.
pub(crate) fn npm_version_targets(
    current: &Version,
    latest: &str,
    info: &VersionInfo,
) -> Option<Vec<(&'static str, Version)>> {
    let latest = Version::parse(latest).ok()?;
    if !latest.pre.is_empty() || !latest.cmp_precedence(current).is_gt() {
        return None;
    }

    let deprecated: hashbrown::HashSet<&str> = info
        .deprecated_versions
        .iter()
        .map(String::as_str)
        .collect();
    let mut major: Option<Version> = None;
    let mut minor = None;
    let mut patch = None;
    let candidates = info
        .versions
        .iter()
        .filter(|value| !deprecated.contains(value.as_str()))
        .filter_map(|value| Version::parse(value).ok());
    for version in candidates {
        if !version.pre.is_empty()
            || !version.cmp_precedence(current).is_gt()
            || version.cmp_precedence(&latest).is_gt()
        {
            continue;
        }
        if version.major > current.major {
            if major.as_ref().is_none_or(|next| {
                version.major < next.major
                    || (version.major == next.major && version.cmp_precedence(next).is_gt())
            }) {
                major = Some(version);
            }
        } else if version.minor > current.minor {
            if minor
                .as_ref()
                .is_none_or(|best| version.cmp_precedence(best).is_gt())
            {
                minor = Some(version);
            }
        } else if patch
            .as_ref()
            .is_none_or(|best| version.cmp_precedence(best).is_gt())
        {
            patch = Some(version);
        }
    }

    let mut targets = Vec::new();
    if !deprecated.contains(latest.to_string().as_str()) {
        targets.push(("latest", latest.clone()));
    }
    for (name, target) in [("major", major), ("minor", minor), ("patch", patch)] {
        if let Some(version) = target
            && targets
                .iter()
                .all(|(_, v)| version.cmp_precedence(v).is_ne())
        {
            targets.push((name, version));
        }
    }
    (!targets.is_empty()).then_some(targets)
}

pub(crate) fn breakdown_label(
    prefix: &str,
    targets: Vec<(&str, Version)>,
    dep: &Dependency,
    document: &VersionedTextDocumentIdentifier,
) -> Option<InlayHintLabel> {
    let mut parts = Vec::new();
    let mut has_command = false;
    for (index, (kind, version)) in targets.into_iter().enumerate() {
        parts.push(InlayHintLabelPart {
            value: if index == 0 {
                format!(" {prefix}")
            } else {
                " | ".into()
            },
            tooltip: None,
            location: None,
            command: None,
        });
        let target = version.to_string();
        let command = render_version_update(dep, &target, FileType::Npm).and_then(|rendered| {
            let update = NpmUpdate {
                document: document.clone(),
                start: Position::new(dep.version_span.line, dep.version_span.line_start),
                name: dep.name.clone(),
                original: dep.version.clone(),
                target,
            };
            Some(Command::new(
                format!("Update {} to {rendered}", dep.name),
                UPDATE_NPM.into(),
                Some(vec![serde_json::to_value(update).ok()?]),
            ))
        });
        has_command |= command.is_some();
        parts.push(InlayHintLabelPart {
            value: format!("↑ {kind} {version}"),
            tooltip: command
                .as_ref()
                .map(|cmd| InlayHintLabelPartTooltip::String(cmd.title.clone())),
            location: None,
            command,
        });
    }
    has_command.then_some(InlayHintLabel::LabelParts(parts))
}

/// Reparse the editor snapshot and validate the target before building the edit.
pub(crate) fn build_edit(
    text: &str,
    version: i32,
    update: NpmUpdate,
) -> Result<WorkspaceEdit, &'static str> {
    if version != update.document.version {
        return Err("the document version changed");
    }
    let target = Version::parse(&update.target).map_err(|_| "the target is not a version")?;
    if !target.pre.is_empty() {
        return Err("the target is a prerelease");
    }
    let dep = NpmParser::new()
        .parse(text)
        .into_iter()
        .find(|dep| {
            dep.name == update.name
                && dep.version == update.original
                && dep.version_span.line == update.start.line
                && dep.version_span.line_start == update.start.character
        })
        .ok_or("the dependency no longer matches the hint")?;
    let base = npm_update_base(&dep).ok_or("the dependency has no comparable version")?;
    if target.cmp_precedence(&base) != Ordering::Greater {
        return Err("the target does not advance the manifest version");
    }
    let new_text = render_version_update(&dep, &update.target, FileType::Npm)
        .ok_or("the target cannot change the manifest range")?;
    let range = utf16_range(text, &dep.version_span).ok_or("the version range is invalid")?;
    Ok(WorkspaceEdit {
        document_changes: Some(DocumentChanges::Edits(vec![TextDocumentEdit {
            text_document: OptionalVersionedTextDocumentIdentifier {
                uri: update.document.uri,
                version: Some(version),
            },
            edits: vec![OneOf::Left(TextEdit { range, new_text })],
        }])),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use tower_lsp::lsp_types::{Range, Url};

    use super::*;

    const MANIFEST: &str = "{\n  \"dependencies\": {\n    \"pkg\": \"^1.2.3\"\n  }\n}";
    const DOCUMENT_VERSION: i32 = 7;

    /// The update a hint drawn on `MANIFEST` at `DOCUMENT_VERSION` carries.
    fn update_from_hint() -> NpmUpdate {
        let dep = NpmParser::new().parse(MANIFEST).remove(0);
        let document = VersionedTextDocumentIdentifier::new(
            Url::parse("file:///example/package.json").unwrap(),
            DOCUMENT_VERSION,
        );
        let Some(InlayHintLabel::LabelParts(parts)) =
            breakdown_label("", vec![("patch", Version::new(1, 2, 6))], &dep, &document)
        else {
            panic!("expected a clickable label");
        };
        let command = parts.into_iter().find_map(|part| part.command).unwrap();
        serde_json::from_value(command.arguments.unwrap().remove(0)).unwrap()
    }

    #[test]
    fn build_edit_accepts_the_snapshot_the_hint_was_drawn_on() {
        let edit = build_edit(MANIFEST, DOCUMENT_VERSION, update_from_hint()).unwrap();

        let Some(DocumentChanges::Edits(changes)) = edit.document_changes else {
            panic!("expected a versioned workspace edit");
        };
        let [change] = changes.as_slice() else {
            panic!("expected exactly one document edit");
        };
        let [OneOf::Left(text_edit)] = change.edits.as_slice() else {
            panic!("expected exactly one text edit");
        };
        assert_eq!(text_edit.new_text, "^1.2.6");
        assert_eq!(
            text_edit.range,
            Range::new(Position::new(2, 12), Position::new(2, 18)),
            "the edit replaces `^1.2.3` and leaves the quotes"
        );
    }

    #[test]
    fn build_edit_rejects_a_different_document_version() {
        // Reopening a document resets its version, so it can also go down.
        for version in [DOCUMENT_VERSION + 1, DOCUMENT_VERSION - 1] {
            let result = build_edit(MANIFEST, version, update_from_hint());

            assert_eq!(
                result.err(),
                Some("the document version changed"),
                "version {version}"
            );
        }
    }

    #[test]
    fn build_edit_rejects_a_dependency_moved_to_another_line() {
        // Same name, spec and column: only the line differs from the hint.
        let moved = MANIFEST.replacen("{\n", "{\n  \"name\": \"app\",\n", 1);
        let update = update_from_hint();
        let dep = NpmParser::new().parse(&moved).remove(0);
        assert_eq!(dep.version_span.line, update.start.line + 1);
        assert_eq!(dep.version_span.line_start, update.start.character);

        let result = build_edit(&moved, DOCUMENT_VERSION, update);

        assert_eq!(
            result.err(),
            Some("the dependency no longer matches the hint")
        );
    }
}
