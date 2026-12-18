//! Inlay hint provider — displays version status inline next to dependency declarations.
//!
//! The central function [`crate::providers::inlay_hints::create_inlay_hint`]
//! constructs an [`tower_lsp::lsp_types::InlayHint`] for one dependency using
//! metadata from the version cache.  Status labels follow a strict priority
//! order:
//!
//! 1. **Local/path dependency** — `→ Local` (no registry lookup performed).
//! 2. **Yanked version** — `⊘ Yanked [→ latest]`.
//! 3. **Deprecated package** — `⚠ Deprecated [→ latest]`, unless
//!    [`crate::config::DeprecatedConfig`] hides it for that package.
//! 4. **Vulnerabilities** — `⚠ N vuln(s) [→ latest]`.
//! 5. **Up to date** — `✓`.
//! 6. **Update available** — `→ X.Y.Z`.
//! 7. **Unknown** — `? Unknown` (registry unreachable, package not found, etc.).
//!
//! Pure helper functions
//! [`crate::providers::inlay_hints::compare_versions`] and
//! [`crate::providers::inlay_hints::normalize_version`] are public so other
//! providers and tests can reuse them.

use core::fmt::{self, Write};
use std::borrow::Cow;

use super::npm_updates::{breakdown_label, npm_update_base, npm_version_targets};
use tower_lsp::lsp_types::{
    InlayHint, InlayHintKind, InlayHintLabel, Position, VersionedTextDocumentIdentifier,
};

use crate::config::{Config, DeprecatedFilter, InlayHintsConfig, InlineMode};
use crate::file_types::FileType;
use crate::parsers::npm_lock::npm_spec_range;
use crate::providers::diagnostics::{DependencyWarning, DiagnosticOptions, dependency_warning};
use crate::registries::{VersionInfo, VulnerabilitySeverity};
use crate::utils::fmt_truncate_string;
use crate::vulnerabilities::npm_alias_package;
use crate::{parsers::Dependency, registries::Vulnerability};

/// Outcome of comparing a dependency's declared version against the latest available.
///
/// Produced by [`compare_versions`] and consumed by [`create_inlay_hint`] as
/// well as the diagnostics and code-actions providers.
#[derive(Debug, Clone)]
pub enum VersionStatus {
    /// The declared version is at least as recent as the latest known version.
    UpToDate,
    /// A newer version is available; the inner `String` is the latest version string.
    UpdateAvailable(String),
    /// Version status could not be determined (e.g. no cache entry, no `latest` field).
    Unknown,
}

/// Build an [`InlayHint`] for a single dependency.
///
/// The hint is positioned immediately after the version span and displays a
/// label chosen by the priority rules documented in the [module level
/// docs](self).  A tooltip string is attached when additional context is
/// available (vulnerability details, deprecation reasons, etc.).
///
/// Returns `None` when `show_up_to_date` is `false` and the dependency is
/// cleanly up to date. Dependencies on the latest version that still require
/// attention (yanked, deprecated, or vulnerable) are always returned.
///
/// # Parameters
///
/// - `dep` — parsed dependency; its `version_span` determines hint placement.
/// - `version_info` — cached registry metadata, or `None` when unavailable.
/// - `file_type` — used to format registry URLs inside tooltips.
/// - `deprecated` — packages whose deprecation is not shown.
/// - `config` — display settings for up-to-date packages and version breakdowns.
/// - `document` — versioned buffer identifier for clickable npm updates.
///
/// # Examples
///
/// ```
/// use depsy_lsp::config::{DeprecatedFilter, InlayHintsConfig};
/// use depsy_lsp::providers::inlay_hints::create_inlay_hint;
/// use depsy_lsp::file_types::FileType;
/// use depsy_lsp::registries::VersionInfo;
/// use depsy_lsp::parsers::{Dependency, Span};
/// use tower_lsp::lsp_types::InlayHintLabel;
///
/// let dep = Dependency {
///     name: "serde".to_string(),
///     version: "1.0.0".to_string(),
///     name_span: Span { line: 5, line_start: 0, line_end: 5 },
///     version_span: Span { line: 5, line_start: 9, line_end: 14 },
///     dev: false, optional: false, registry: None, resolved_version: None,
///     has_additional_version_constraints: false,
///     catalog_spec: None,
///     local_source: false,
/// };
/// let info = VersionInfo { latest: Some("1.0.0".to_string()), ..Default::default() };
/// let hint = create_inlay_hint(&dep, Some(&info), FileType::Cargo, DeprecatedFilter::default(), &InlayHintsConfig::default(), None).unwrap();
/// assert_eq!(hint.position.line, 5);
/// assert!(matches!(hint.label, InlayHintLabel::String(ref s) if s.contains("✓")));
/// ```
pub fn create_inlay_hint(
    dep: &Dependency,
    version_info: Option<&VersionInfo>,
    file_type: FileType,
    deprecated: DeprecatedFilter<'_>,
    config: &InlayHintsConfig,
    document: Option<&VersionedTextDocumentIdentifier>,
) -> Option<InlayHint> {
    let npm_base =
        (config.show_version_breakdown && file_type == FileType::Npm && document.is_some())
            .then(|| npm_update_base(dep))
            .flatten();
    let status = match version_info {
        Some(info) => match &npm_base {
            Some(base) => compare_versions(&base.to_string(), info),
            None => compare_versions(dep.effective_version(), info),
        },
        None => VersionStatus::Unknown,
    };

    // Only a hidden deprecation pays for a copy of the cached info.
    let shown: Option<Cow<'_, VersionInfo>> = version_info.map(|info| {
        let has_deprecation =
            info.deprecated || info.vulnerabilities.iter().any(|v| v.unmaintained);
        if has_deprecation && deprecated.hides_dependency(dep, file_type.to_ecosystem()) {
            let mut info = info.clone();
            info.hide_deprecation();
            Cow::Owned(info)
        } else {
            Cow::Borrowed(info)
        }
    });
    let version_info = shown.as_deref();
    let vulnerabilities: Vec<&Vulnerability> = version_info
        .map(|info| info.vulnerabilities.iter().collect())
        .unwrap_or_default();

    let update_label = |prefix: &str, latest: &str| {
        if let (Some(base), Some(info), Some(document)) = (&npm_base, version_info, document)
            && let Some(targets) = npm_version_targets(base, latest, info)
            && let Some(label) = breakdown_label(prefix, targets, dep, document)
        {
            return label;
        }
        plain(&format!("{prefix}-> {latest}"))
    };
    let (label, tooltip) = create_hint_label_and_tooltip(
        &status,
        &vulnerabilities,
        dep,
        version_info,
        file_type,
        config.show_up_to_date,
        update_label,
    )?;

    Some(InlayHint {
        position: Position {
            line: dep.version_span.line,
            character: dep.version_span.line_end + 1,
        },
        label,
        kind: Some(InlayHintKind::PARAMETER),
        text_edits: None,
        tooltip: tooltip.map(tower_lsp::lsp_types::InlayHintTooltip::String),
        padding_left: Some(true),
        padding_right: Some(true),
        data: None,
    })
}

fn plain(text: &str) -> InlayHintLabel {
    InlayHintLabel::String(format!(" {text}"))
}

pub(crate) fn create_hint_with_warning_mode(
    dep: &Dependency,
    mut info: Option<VersionInfo>,
    file_type: FileType,
    config: &Config,
    document: Option<&VersionedTextDocumentIdentifier>,
) -> Option<InlayHint> {
    let removed_warning = info.as_mut().is_some_and(|info| {
        let options = DiagnosticOptions::from_config(config);
        // Only a published direct warning can duplicate a version hint.
        // Transitive-only diagnostics have no direct marker to suppress here.
        let published = if config.diagnostics.enabled && options.inline_mode == InlineMode::Compact
        {
            dependency_warning(dep, Some(info), file_type, &[], options)
        } else {
            None
        };
        suppress_warning_markers(dep, info, file_type, config, options, published)
    });

    let inlay_hints = InlayHintsConfig {
        show_up_to_date: config.inlay_hints.show_up_to_date && !removed_warning,
        ..config.inlay_hints.clone()
    };
    create_inlay_hint(
        dep,
        info.as_ref(),
        file_type,
        // `suppress_warning_markers` already applied the user's hint filter.
        DeprecatedFilter::default(),
        &inlay_hints,
        document,
    )
}

// Keep warning data used by hover and diagnostics intact. This only filters
// the owned metadata for a single hint. A warning removed by the inline mode
// or by `security.show_in_hints` must not become ✓. A deprecation hidden by
// the user's hint filter is dropped first and does not count.
fn suppress_warning_markers(
    dep: &Dependency,
    info: &mut VersionInfo,
    file_type: FileType,
    config: &Config,
    options: DiagnosticOptions<'_>,
    published: Option<DependencyWarning>,
) -> bool {
    let hide_inline = options.inline_mode == InlineMode::Off;
    let mut removed_warning = false;

    // A deprecation the user's own filter hides was never going to show in
    // the hint, so dropping it here does not count as a removed warning.
    let ecosystem = file_type.to_ecosystem();
    if config.deprecated.hints().hides_dependency(dep, ecosystem) {
        info.hide_deprecation();
    }

    if hide_inline || published == Some(DependencyWarning::Yanked) {
        removed_warning |= info.is_version_yanked(dep.effective_version());
        info.yanked_versions.clear();
    }
    let vulnerability_count = info.vulnerabilities.len();
    if hide_inline || published == Some(DependencyWarning::Deprecated) {
        removed_warning |= info.deprecated;
        info.hide_deprecation();
    }
    if hide_inline || !config.security.show_in_hints {
        info.vulnerabilities.clear();
    } else if published == Some(DependencyWarning::Vulnerabilities) {
        info.vulnerabilities
            .retain(|v| !options.reports_direct(dep, file_type, v));
    }

    removed_warning || info.vulnerabilities.len() < vulnerability_count
}

/// Create label and tooltip based on version status and vulnerabilities
fn create_hint_label_and_tooltip(
    status: &VersionStatus,
    vulnerabilities: &[&Vulnerability],
    dep: &Dependency,
    version_info: Option<&VersionInfo>,
    file_type: FileType,
    show_up_to_date: bool,
    update_label: impl Fn(&str, &str) -> InlayHintLabel,
) -> Option<(InlayHintLabel, Option<String>)> {
    let is_deprecated = version_info.is_some_and(|info| info.deprecated);
    if is_deprecated {
        tracing::debug!("Package {} {} is deprecated", dep.name, dep.version);
    }
    let dep_name = &*dep.name;

    // An npm alias of another package keeps the local hint unless OSV has
    // something to report on it. An alias of the declared package is compared
    // against the registry like any other range.
    let alias = npm_alias_package(file_type.to_ecosystem(), dep);
    if let Some(package) = alias.filter(|package| *package != dep_name)
        && vulnerabilities.is_empty()
        && !is_deprecated
    {
        let tooltip = format!(
            "**npm Alias**\n\n\
            \"{dep_name}\" is an alias of the registry package \"{package}\".\n\n\
            Version info is not shown for aliases. Vulnerabilities and \
            deprecations reported for \"{package}\" still are.",
        );
        return Some((plain("→ Local"), Some(tooltip)));
    }

    // Handle local dependencies first (highest priority - no registry lookup needed)
    if dep.is_local() {
        let tooltip = format!(
            "**Local Dependency**\n\n\
            \"{dep_name}\" is a local/path dependency.\n\n\
            Version info is not available for local packages.\n\n\
            This is expected for dependencies using:\n\
            • path = \"./...\"\n\
            • git = \"https://...\"\n\
            • git = \"git@...\"\n\
            • github:owner/repo",
        );
        return Some((plain("→ Local"), Some(tooltip)));
    }

    let dep_version = dep.effective_version();
    tracing::debug!("Not a local dependency: {dep_name} with version '{dep_version}'",);

    // Handle yanked versions (highest priority - critical issue)
    if let Some(info) = version_info
        && info.is_version_yanked(dep_version)
    {
        let yanked_label = "⊘ Yanked";
        let yanked_tooltip = fmt_yanked_tooltip(dep, info, file_type);

        return Some(match status {
            VersionStatus::UpdateAvailable(latest) => {
                let label = update_label(&format!("{yanked_label} "), latest);
                let tooltip = format!(
                    "{yanked_tooltip}\n\n---\n**Update available:** {dep_version} -> {latest}",
                );
                (label, Some(tooltip))
            }
            _ => (plain(yanked_label), Some(yanked_tooltip.to_string())),
        });
    }

    // Handle deprecation (second highest priority)
    if let Some(info) = version_info
        && is_deprecated
    {
        let dep_label = "⚠ Deprecated";
        let package = npm_alias_package(file_type.to_ecosystem(), dep).unwrap_or(dep_name);
        let dep_tooltip = fmt_deprecation_tooltip(package, info);

        // Combine with update info if available
        return Some(match status {
            VersionStatus::UpdateAvailable(latest) => {
                let label = update_label(&format!("{dep_label} "), latest);
                let tooltip = format!(
                    "{dep_tooltip}\n\n---\n**Update available:** {dep_version} -> {latest}",
                );
                (label, Some(tooltip))
            }
            _ => (plain(dep_label), Some(dep_tooltip.to_string())),
        });
    }

    // Handle vulnerabilities
    if !vulnerabilities.is_empty() {
        let vuln_count = vulnerabilities.len();
        let vuln_label = fmt::from_fn(move |f| {
            write!(f, "⚠ {vuln_count} vuln")?;
            if vuln_count != 1 {
                f.write_char('s')?;
            }
            Ok(())
        });
        let vuln_tooltip = fmt_vulnerability_tooltip(vulnerabilities);

        // Combine with update info if available
        return Some(match status {
            VersionStatus::UpdateAvailable(latest) => {
                let label = update_label(&format!("{vuln_label} "), latest);
                let tooltip = format!(
                    "{vuln_tooltip}\n\n---\n**Update available:** {dep_version} -> {latest}",
                );
                (label, Some(tooltip))
            }
            _ => (
                plain(&vuln_label.to_string()),
                Some(vuln_tooltip.to_string()),
            ),
        });
    }

    // No vulnerabilities - show version status
    match status {
        VersionStatus::UpToDate if !show_up_to_date => None,
        VersionStatus::UpToDate => Some((plain("✓"), Some("Up to date".to_string()))),
        VersionStatus::UpdateAvailable(latest) => {
            let label = update_label("", latest);
            let tooltip = format!("Update available: {dep_version} -> {latest}");
            Some((label, Some(tooltip)))
        }
        VersionStatus::Unknown => {
            let tooltip = format!(
                "**Could not fetch version info**\n\n\
                Possible causes:\n\
                • Network error - check internet connection\n\
                • Package not found - verify spelling\n\
                • Rate limiting - wait and retry\n\
                • Registry down - try again later\n\n\
                **Troubleshooting:**\n\
                1. Check your network connection\n\
                2. Verify the package name \"{dep_name}\" is spelled correctly\n\
                3. Search for the package on the registry\n\
                4. If recently published, wait a few minutes for indexing",
            );
            Some((plain("? Unknown"), Some(tooltip)))
        }
    }
}

/// Format vulnerability details for tooltip
#[must_use = "returns a type implementing Display and Debug, which does not have any effects unless they are used"]
fn fmt_vulnerability_tooltip(vulnerabilities: &[&Vulnerability]) -> impl fmt::Display + fmt::Debug {
    let count = vulnerabilities.len();

    fmt::from_fn(move |f| {
        writeln!(
            f,
            "**⚠ {count} {} Found**",
            if count == 1 {
                "Vulnerability"
            } else {
                "Vulnerabilities"
            }
        )?;
        writeln!(f)?;

        for (
            i,
            Vulnerability {
                id,
                severity,
                description,
                url,
                ..
            },
        ) in vulnerabilities.iter().copied().take(5).enumerate()
        {
            let severity_icon = match severity {
                VulnerabilitySeverity::Critical => "⚠ CRITICAL",
                VulnerabilitySeverity::High => "▲ HIGH",
                VulnerabilitySeverity::Medium => "● MEDIUM",
                VulnerabilitySeverity::Low => "○ LOW",
            };

            writeln!(f, "{n}. **{id}** ({severity_icon})", n = i + 1)?;
            writeln!(f, "   {}", fmt_truncate_string(description, 100))?;

            if let Some(url) = url.as_deref() {
                writeln!(f, "   [View Advisory]({url})")?;
            }
        }

        if count > 5 {
            writeln!(f)?;
            writeln!(f, "... and {rest} more vulnerabilities", rest = count - 5)?;
        }

        Ok(())
    })
}

/// Format deprecation warning for tooltip
#[must_use = "returns a type implementing Display and Debug, which does not have any effects unless they are used"]
fn fmt_deprecation_tooltip(package: &str, info: &VersionInfo) -> impl fmt::Display + fmt::Debug {
    fmt::from_fn(move |f| {
        writeln!(
            f,
            "**⚠ PACKAGE DEPRECATED**\n\
             \n\
             The package \"{package}\" is deprecated.\n\
             \n\
             **Why was it deprecated?**\n\
             • Superseded by a better alternative\n\
             • Has unresolved critical bugs\n\
             • Known security vulnerabilities\n\
             • No longer maintained\n\
             • Has been renamed\n\
             \n\
             **What should you do?**",
        )?;

        if let Some(homepage) = info.homepage.as_deref() {
            writeln!(f, "• Check the package homepage: {homepage}")?;
        }

        if let Some(repo) = info.repository.as_deref() {
            writeln!(f, "• View the repository for more information: {repo}")?;
        }

        writeln!(f, "• Search for an alternative package on the registry")?;

        if let Some(latest) = info.latest.as_deref() {
            writeln!(
                f,
                "• Consider the latest version: {latest} (may not be deprecated)"
            )?;
        }

        Ok(())
    })
}

/// Format yanked version warning for tooltip
#[must_use = "returns a type implementing Display and Debug, which does not have any effects unless they are used"]
fn fmt_yanked_tooltip(
    dep: &Dependency,
    info: &VersionInfo,
    file_type: FileType,
) -> impl fmt::Display + fmt::Debug {
    let dep_name = &*dep.name;
    let dep_version = dep.effective_version();
    let has_custom_registry = dep.registry.is_some();

    fmt::from_fn(move |f| {
        if has_custom_registry {
            writeln!(
                f,
                "**⊘ YANKED VERSION**\n\
                 \n\
                 The version \"{dep_version}\" of \"{dep_name}\" has been yanked.\n\
                 \n\
                 **Why was it yanked?**\n\
                 A yanked version typically has:\n\
                 • Critical bugs that break functionality\n\
                 • Security vulnerabilities\n\
                 • Published by mistake\n\
                 • Corrupted or incomplete package\n\
                 \n\
                 **What should you do?**"
            )?;
        } else {
            let registry = file_type.registry_name();
            writeln!(
                f,
                "**⊘ YANKED VERSION**\n\
                 \n\
                 The version \"{dep_version}\" of \"{dep_name}\" has been yanked from {registry}.\n\
                 \n\
                 **Why was it yanked?**\n\
                 A yanked version typically has:\n\
                 • Critical bugs that break functionality\n\
                 • Security vulnerabilities\n\
                 • Published by mistake\n\
                 • Corrupted or incomplete package\n\
                 \n\
                 **What should you do?**"
            )?;
        }

        if let Some(latest) = info.latest.as_deref() {
            writeln!(f, "• Update to the latest version: {latest}")?;
        }

        if let Some(repo) = info.repository.as_deref() {
            writeln!(f, "• Check the repository for more info: {repo}")?;
        }

        if has_custom_registry {
            Ok(())
        } else {
            let registry = file_type.registry_name();
            writeln!(
                f,
                "• View on {registry}: {}",
                file_type.fmt_registry_package_url(dep_name),
            )
        }
    })
}

/// Strip PEP 440 pre-release suffixes from a version string
/// Examples: "4.0a" → "4.0", "4.0a1" → "4.0", "4.0.0b2" → "4.0.0", "4.0rc1" → "4.0"
fn strip_python_prerelease(version: &str) -> String {
    version
        .split('.')
        .map(|part| {
            let lower = part.to_lowercase();
            // Long patterns first (to avoid partial matches with short ones)
            for pattern in ["alpha", "beta", "dev", "rc"] {
                if let Some(pos) = lower.find(pattern) {
                    return if pos > 0 {
                        &part[..pos]
                    } else {
                        // Pure pre-release segment like "dev1" → "0"
                        "0"
                    };
                }
            }
            // Short patterns (a, b, c) — only when preceded by a digit
            if let Some(pos @ 1..) = lower.find(['a', 'b', 'c'])
                && lower.as_bytes()[pos - 1].is_ascii_digit()
            {
                return &part[..pos];
            }
            part
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Compare a dependency's declared version against the latest version in `info`.
///
/// The comparison handles several version-string formats:
///
/// - **Standard semver** — `^`, `~`, `>=`, `<=`, `>`, `<`, `=`, `v` prefixes
///   are stripped before parsing.
/// - **Python compatible-release operator** (`~=X.Y`) — compared at the same
///   granularity as the base specifier (see PEP 440).
/// - **PEP 440 pre-release suffixes** (`a`, `b`, `rc`, `alpha`, `beta`, `dev`)
///   — stripped for the semver parse attempt so that e.g. `4.0.0a6` compared
///   against stable `3.11.2` correctly returns [`VersionStatus::UpToDate`]
///   rather than suggesting a downgrade.
/// - **Calendar versions** — four-segment versions like `2024.1.1.5` are not
///   truncated when they do not contain pre-release markers.
/// - **`npm:` specs** — `npm:^1.0.0` and `npm:name@^1.0.0` are compared by
///   their range. The caller checks that the range belongs to the package
///   `info` describes.
/// - **`latest` and `*`** — the dist-tag and the any-version range already
///   accept the newest release, so they are [`VersionStatus::UpToDate`].
///
/// Returns [`VersionStatus::Unknown`] when `info.latest` is `None`.
///
/// # Examples
///
/// ```
/// use depsy_lsp::providers::inlay_hints::{compare_versions, VersionStatus};
/// use depsy_lsp::registries::VersionInfo;
///
/// let up_to_date = VersionInfo { latest: Some("1.0.0".to_string()), ..Default::default() };
/// assert!(matches!(compare_versions("1.0.0", &up_to_date), VersionStatus::UpToDate));
///
/// let outdated = VersionInfo { latest: Some("2.0.0".to_string()), ..Default::default() };
/// assert!(matches!(
///     compare_versions("^1.0.0", &outdated),
///     VersionStatus::UpdateAvailable(ref v) if v == "2.0.0"
/// ));
///
/// let no_latest = VersionInfo { latest: None, ..Default::default() };
/// assert!(matches!(compare_versions("1.0.0", &no_latest), VersionStatus::Unknown));
/// ```
pub fn compare_versions(current: &str, info: &VersionInfo) -> VersionStatus {
    let Some(latest) = info.latest.as_deref() else {
        return VersionStatus::Unknown;
    };
    // `npm:^1.0.0` is the range `^1.0.0` of the declared package, and
    // `npm:lodash@^4.0.0` the range `^4.0.0` of the package it names.
    let current = npm_spec_range(current);
    // The `latest` tag follows the newest release and `*` accepts it, so there
    // is nothing to update to.
    if matches!(current, "latest" | "*") {
        return VersionStatus::UpToDate;
    }

    // Handle Python compatible release operator (~=)
    // ~=X.Y means >=X.Y, ==X.* — compare at the same granularity
    if let Some(base) = current.strip_prefix("~=") {
        let base = base.trim();
        // Strip PEP 440 pre-release markers (e.g., "4.0a" → "4.0") so that
        // semver parsing succeeds and we compare numeric parts correctly
        let base_clean = strip_python_prerelease(base);
        let segments = base_clean.split('.').count();
        let truncated_latest = truncate_version(latest, segments);

        let base_normalized = normalize_version(&base_clean);
        let truncated_normalized = normalize_version(&truncated_latest);

        return match (
            semver::Version::parse(&base_normalized),
            semver::Version::parse(&truncated_normalized),
        ) {
            (Ok(base_ver), Ok(trunc_ver)) => {
                if base_ver >= trunc_ver {
                    VersionStatus::UpToDate
                } else {
                    VersionStatus::UpdateAvailable(truncated_latest)
                }
            }
            _ => {
                if base_normalized == truncated_normalized {
                    VersionStatus::UpToDate
                } else {
                    VersionStatus::UpdateAvailable(truncated_latest)
                }
            }
        };
    }

    // Normalize versions for comparison
    let current_normalized = normalize_version(current);
    let latest_normalized = normalize_version(latest);

    // First attempt: direct semver parse (handles clean semver and semver pre-release
    // like Rust's `1.0.0-alpha.1`).
    if let (Ok(current_ver), Ok(latest_ver)) = (
        semver::Version::parse(&current_normalized),
        semver::Version::parse(&latest_normalized),
    ) {
        return if current_ver >= latest_ver {
            VersionStatus::UpToDate
        } else {
            VersionStatus::UpdateAvailable(latest.to_owned())
        };
    }

    // Second attempt: strip PEP 440 pre-release markers, then retry semver parse.
    // Handles Python bare pre-release versions (e.g., `4.0.0a6` coming from a
    // lockfile resolution or an explicit pin like `==4.0.0a6`), which the first
    // attempt cannot parse and which would otherwise trigger a bogus downgrade
    // suggestion via the string-equality fallback (see issue #154).
    //
    // Only truncate to 3 segments when stripping actually changed the input
    // (a PEP 440 marker like `dev1` can expand to a trailing `.0` that pushes
    // the result to 4 segments). Leaving genuine 4-segment calendar versions
    // like `2024.1.1.5` untouched avoids silently collapsing them.
    let current_clean = clean_for_semver(&current_normalized);
    let latest_clean = clean_for_semver(&latest_normalized);

    match (
        semver::Version::parse(&current_clean),
        semver::Version::parse(&latest_clean),
    ) {
        (Ok(current_ver), Ok(latest_ver)) => match current_ver.cmp(&latest_ver) {
            core::cmp::Ordering::Greater => VersionStatus::UpToDate,
            core::cmp::Ordering::Less => VersionStatus::UpdateAvailable(latest.to_owned()),
            core::cmp::Ordering::Equal => {
                // Cleaned versions parsed equal — check whether stripping
                // collapsed a real difference (e.g., `4.0.0a6` vs `4.0.0a7`
                // both strip to `4.0.0`). If originals differ, report an
                // update rather than hiding the change.
                if current_normalized == latest_normalized {
                    VersionStatus::UpToDate
                } else {
                    VersionStatus::UpdateAvailable(latest.to_owned())
                }
            }
        },
        _ => {
            // Final fallback: string comparison on cleaned versions
            if current_clean == latest_clean {
                VersionStatus::UpToDate
            } else {
                VersionStatus::UpdateAvailable(latest.to_owned())
            }
        }
    }
}

/// Normalize a version for the second-attempt semver parse in `compare_versions`.
/// Strips PEP 440 pre-release markers. Truncates to 3 segments only when the
/// strip actually modified the input, so genuine 4-segment calendar versions
/// (e.g., `2024.1.1.5`) are preserved.
fn clean_for_semver(version: &str) -> String {
    let stripped = strip_python_prerelease(version);
    if stripped == version {
        normalize_version(&stripped)
    } else {
        normalize_version(&truncate_version(&stripped, 3))
    }
}

/// Truncate a version string to a specific number of segments
/// e.g., truncate_version("14.3.3", 2) → "14.3"
fn truncate_version(version: &str, segments: usize) -> String {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() <= segments {
        version.to_string()
    } else {
        parts[..segments].join(".")
    }
}

/// Normalize a version string into a three-component `MAJOR.MINOR.PATCH` form.
///
/// Leading range operators (`^`, `~`, `>=`, `<=`, `>`, `<`, `=`, `~=`, `~>`,
/// `==`, `!=`, `===`) are stripped.  When the string contains a
/// comma-separated range (e.g. `>=1.0, <2.0`), only the first component is
/// kept.  One- and two-component versions are padded with `.0` segments.
///
/// Note: the bare `v` prefix is **not** stripped by this function; use
/// `format_version` in the code-actions provider when writing back to the
/// manifest.
///
/// # Examples
///
/// ```
/// use depsy_lsp::providers::inlay_hints::normalize_version;
/// assert_eq!(normalize_version("1.0.0"),       "1.0.0");
/// assert_eq!(normalize_version("^1.0"),        "1.0.0");
/// assert_eq!(normalize_version("~=14.3"),      "14.3.0");
/// assert_eq!(normalize_version(">=1.0, <2.0"), "1.0.0");
/// assert_eq!(normalize_version("3"),           "3.0.0");
/// ```
pub fn normalize_version(version: &str) -> String {
    let version = version.trim();

    // Remove common prefixes (multi-char operators first to avoid partial matches)
    let version = version
        .strip_prefix("~=")
        .or_else(|| version.strip_prefix("~>"))
        .or_else(|| version.strip_prefix("==="))
        .or_else(|| version.strip_prefix("!="))
        .or_else(|| version.strip_prefix("=="))
        .or_else(|| version.strip_prefix(">="))
        .or_else(|| version.strip_prefix("<="))
        .or_else(|| version.strip_prefix('^'))
        .or_else(|| version.strip_prefix('~'))
        .or_else(|| version.strip_prefix('>'))
        .or_else(|| version.strip_prefix('<'))
        .or_else(|| version.strip_prefix('='))
        .map(str::trim_start) // end was already trimmed
        .unwrap_or(version);

    // Handle version ranges like ">=1.0, <2.0" - take the first part
    let version = version
        .split(',')
        .next()
        .map(str::trim_end) // start was already trimmed
        .unwrap_or(version);

    // Ensure we have at least major.minor.patch
    let parts: Vec<&str> = version.split('.').collect();
    match *parts.as_slice() {
        [major] => format!("{major}.0.0"),
        [major, minor] => format!("{major}.{minor}.0"),
        _ => version.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DeprecatedConfig;
    use crate::file_types::FileType;
    use crate::parsers::{Span, is_local_dependency};
    use crate::registries::Vulnerability;

    fn make_version_info(latest: &str) -> VersionInfo {
        VersionInfo {
            latest: Some(latest.to_string()),
            ..Default::default()
        }
    }

    fn create_inlay_hint(
        dep: &Dependency,
        version_info: Option<&VersionInfo>,
        file_type: FileType,
        deprecated: DeprecatedFilter<'_>,
    ) -> InlayHint {
        super::create_inlay_hint(
            dep,
            version_info,
            file_type,
            deprecated,
            &InlayHintsConfig::default(),
            None,
        )
        .expect("show_up_to_date = true always produces a hint")
    }

    fn make_test_dep(name: &str, version: &str) -> Dependency {
        Dependency {
            name: name.to_string(),
            version: version.to_string(),
            name_span: Span {
                line: 5,
                line_start: 0,
                line_end: name.len() as u32,
            },
            version_span: Span {
                line: 5,
                line_start: name.len() as u32 + 4,
                line_end: name.len() as u32 + 4 + version.len() as u32,
            },
            dev: false,
            optional: false,
            registry: None,
            resolved_version: None,
            has_additional_version_constraints: false,
            catalog_spec: None,
            local_source: false,
        }
    }

    #[test]
    fn test_compare_versions_up_to_date() {
        let info = make_version_info("1.0.0");
        assert!(matches!(
            compare_versions("1.0.0", &info),
            VersionStatus::UpToDate
        ));
    }

    #[test]
    fn test_compare_versions_reads_the_range_of_an_npm_alias() {
        let info = make_version_info("4.0.0");
        for current in ["npm:lodash@^4.0.0", "npm:@scope/pkg@4.0.0"] {
            assert!(
                matches!(compare_versions(current, &info), VersionStatus::UpToDate),
                "{current}"
            );
        }
        for current in ["npm:lodash@^3.0.0", "npm:@scope/pkg@~3.1.0"] {
            assert!(
                matches!(
                    compare_versions(current, &info),
                    VersionStatus::UpdateAvailable(ref v) if v == "4.0.0"
                ),
                "{current}"
            );
        }
    }

    #[test]
    fn test_compare_versions_update_available() {
        let info = make_version_info("2.0.0");
        match compare_versions("1.0.0", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "2.0.0"),
            _ => panic!("Expected UpdateAvailable"),
        }
    }

    #[test]
    fn test_compare_versions_with_caret() {
        let info = make_version_info("1.5.0");
        match compare_versions("^1.0", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "1.5.0"),
            _ => panic!("Expected UpdateAvailable"),
        }
    }

    #[test]
    fn test_compare_versions_with_tilde() {
        let info = make_version_info("1.0.5");
        match compare_versions("~1.0.0", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "1.0.5"),
            _ => panic!("Expected UpdateAvailable"),
        }
    }

    #[test]
    fn test_normalize_version() {
        assert_eq!(normalize_version("1.0.0"), "1.0.0");
        assert_eq!(normalize_version("^1.0"), "1.0.0");
        assert_eq!(normalize_version("~1.0.0"), "1.0.0");
        assert_eq!(normalize_version(">=1.0, <2.0"), "1.0.0");
        assert_eq!(normalize_version("1"), "1.0.0");
        assert_eq!(normalize_version("1.2"), "1.2.0");
        // Python operators
        assert_eq!(normalize_version("~=14.3"), "14.3.0");
        assert_eq!(normalize_version("==2.0.0"), "2.0.0");
        assert_eq!(normalize_version("!=1.0"), "1.0.0");
    }

    #[test]
    fn test_compare_versions_compatible_release_up_to_date() {
        // ~=14.3 with latest 14.3.3: latest truncated to 14.3, matches base → UpToDate
        let info = make_version_info("14.3.3");
        assert!(matches!(
            compare_versions("~=14.3", &info),
            VersionStatus::UpToDate
        ));
    }

    #[test]
    fn test_compare_versions_compatible_release_outdated() {
        // ~=14.2 with latest 14.3.3: truncated to 14.3, 14.2 < 14.3 → UpdateAvailable("14.3")
        let info = make_version_info("14.3.3");
        match compare_versions("~=14.2", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "14.3"),
            _ => panic!("Expected UpdateAvailable"),
        }
    }

    #[test]
    fn test_compare_versions_compatible_release_3_segments() {
        // ~=14.3.2 with latest 14.3.5: truncated to 14.3.5, 14.3.2 < 14.3.5 → UpdateAvailable
        let info = make_version_info("14.3.5");
        match compare_versions("~=14.3.2", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "14.3.5"),
            _ => panic!("Expected UpdateAvailable"),
        }
    }

    #[test]
    fn test_compare_versions_compatible_release_3_segments_up_to_date() {
        // ~=14.3.3 with latest 14.3.3: truncated matches → UpToDate
        let info = make_version_info("14.3.3");
        assert!(matches!(
            compare_versions("~=14.3.3", &info),
            VersionStatus::UpToDate
        ));
    }

    #[test]
    fn test_compare_versions_compatible_release_major_jump() {
        // ~=14.3 with latest 15.0.0: truncated to 15.0, 14.3 < 15.0 → UpdateAvailable("15.0")
        let info = make_version_info("15.0.0");
        match compare_versions("~=14.3", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "15.0"),
            _ => panic!("Expected UpdateAvailable"),
        }
    }

    #[test]
    fn test_strip_python_prerelease() {
        assert_eq!(strip_python_prerelease("4.0a"), "4.0");
        assert_eq!(strip_python_prerelease("4.0a1"), "4.0");
        assert_eq!(strip_python_prerelease("4.0.0a1"), "4.0.0");
        assert_eq!(strip_python_prerelease("1.0b2"), "1.0");
        assert_eq!(strip_python_prerelease("1.0.0b2"), "1.0.0");
        assert_eq!(strip_python_prerelease("2.0rc1"), "2.0");
        assert_eq!(strip_python_prerelease("2.0.0rc1"), "2.0.0");
        assert_eq!(strip_python_prerelease("1.0alpha"), "1.0");
        assert_eq!(strip_python_prerelease("1.0beta"), "1.0");
        assert_eq!(strip_python_prerelease("4.0.dev1"), "4.0.0");
        // Stable versions should pass through unchanged
        assert_eq!(strip_python_prerelease("3.11.0"), "3.11.0");
        assert_eq!(strip_python_prerelease("14.3"), "14.3");
        assert_eq!(strip_python_prerelease("1.0.0"), "1.0.0");
        // Post-releases are stable per PEP 440
        assert_eq!(strip_python_prerelease("1.0.0.post1"), "1.0.0.post1");
    }

    #[test]
    fn test_compare_versions_compatible_release_prerelease_up_to_date() {
        // ~=4.0a with latest 3.11.0: user is on a pre-release of 4.0, which is
        // a higher major-minor than 3.11 → UpToDate (no downgrade suggestion)
        let info = make_version_info("3.11.0");
        assert!(matches!(
            compare_versions("~=4.0a", &info),
            VersionStatus::UpToDate
        ));
    }

    #[test]
    fn test_issue_154_compatible_release_matches_real_pypi_latest() {
        // Reproduces the reported scenario of issue #154: a PyPI package
        // (apscheduler) with stable latest in a lower major than the pinned
        // pre-release (`~=4.0a`) — must be UpToDate, not a downgrade suggestion.
        let info = make_version_info("3.11.2");
        let result = compare_versions("~=4.0a", &info);
        assert!(matches!(result, VersionStatus::UpToDate), "Got: {result:?}");
    }

    #[test]
    fn test_issue_154_bare_prerelease_from_lockfile() {
        // If a Python lockfile resolves apscheduler to a pre-release (e.g., "4.0.0a6"),
        // `effective_version()` returns the bare pre-release, which bypasses the ~= path
        let info = make_version_info("3.11.2");
        let result = compare_versions("4.0.0a6", &info);
        assert!(matches!(result, VersionStatus::UpToDate), "Got: {result:?}");
    }

    #[test]
    fn test_issue_154_bare_prerelease_variants() {
        let info = make_version_info("3.11.2");
        for v in [
            "4.0a",
            "4.0a1",
            "4.0.0a1",
            "4.0.0b2",
            "4.0.0rc1",
            "4.0.0.dev1",
        ] {
            let result = compare_versions(v, &info);
            assert!(
                matches!(result, VersionStatus::UpToDate),
                "Input {v}: Got {result:?}"
            );
        }
    }

    #[test]
    fn test_issue_154_exact_pin_prerelease() {
        // Exact pin with == operator
        let info = make_version_info("3.11.2");
        let result = compare_versions("==4.0.0a6", &info);
        assert!(matches!(result, VersionStatus::UpToDate), "Got: {result:?}");
    }

    #[test]
    fn test_compare_versions_prerelease_older_than_latest_prerelease() {
        // When latest itself is a pre-release (no stable on PyPI yet), a lower
        // pre-release on the same base version must still report an update
        // instead of collapsing to UpToDate via the strip.
        let info = make_version_info("4.0.0a7");
        match compare_versions("4.0.0a6", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "4.0.0a7"),
            other => panic!("Expected UpdateAvailable, got: {other:?}"),
        }
    }

    #[test]
    fn test_compare_versions_prerelease_vs_same_base_stable() {
        // Pre-release on the same base as a released stable must report an
        // update: 4.0.0a6 < 4.0.0.
        let info = make_version_info("4.0.0");
        match compare_versions("4.0.0a6", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "4.0.0"),
            other => panic!("Expected UpdateAvailable, got: {other:?}"),
        }
    }

    #[test]
    fn test_compare_versions_calver_four_segments_update_available() {
        // Calendar-versioned packages can legitimately use 4 segments (e.g.,
        // `2024.1.1.5`). The second-attempt path must not silently truncate
        // `latest` and report UpToDate when a real update exists.
        let info = make_version_info("2024.1.1.5");
        match compare_versions("2024.1.1.3", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "2024.1.1.5"),
            other => panic!("Expected UpdateAvailable, got: {other:?}"),
        }
    }

    #[test]
    fn test_compare_versions_calver_four_segments_up_to_date() {
        let info = make_version_info("2024.1.1.5");
        let result = compare_versions("2024.1.1.5", &info);
        assert!(matches!(result, VersionStatus::UpToDate), "Got: {result:?}");
    }

    #[test]
    fn test_compare_versions_compatible_release_prerelease_alpha_newer() {
        // ~=4.0a with latest 4.1.0: user is on 4.0a, latest truncated to 4.1,
        // 4.0 < 4.1 → legitimate UpdateAvailable
        let info = make_version_info("4.1.0");
        match compare_versions("~=4.0a", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "4.1"),
            _ => panic!("Expected UpdateAvailable"),
        }
    }

    #[test]
    fn test_compare_versions_compatible_release_prerelease_rc() {
        // ~=2.0rc1 with latest 1.9.0: 2.0 > 1.9 → UpToDate
        let info = make_version_info("1.9.0");
        assert!(matches!(
            compare_versions("~=2.0rc1", &info),
            VersionStatus::UpToDate
        ));
    }

    #[test]
    fn test_compare_versions_compatible_release_prerelease_beta_3seg() {
        // ~=1.0.0b2 with latest 1.0.5: base_clean = 1.0.0, truncated = 1.0.5,
        // 1.0.0 < 1.0.5 → UpdateAvailable
        let info = make_version_info("1.0.5");
        match compare_versions("~=1.0.0b2", &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "1.0.5"),
            _ => panic!("Expected UpdateAvailable"),
        }
    }

    #[test]
    fn test_compare_versions_compatible_release_prerelease_dev() {
        // ~=4.0.dev1 with latest 3.11.0: base_clean = 4.0.0 (dev1 → 0),
        // segments = 3, truncated = 3.11.0, 4.0.0 > 3.11.0 → UpToDate
        let info = make_version_info("3.11.0");
        assert!(matches!(
            compare_versions("~=4.0.dev1", &info),
            VersionStatus::UpToDate
        ));
    }

    #[test]
    fn test_truncate_version() {
        assert_eq!(truncate_version("14.3.3", 2), "14.3");
        assert_eq!(truncate_version("14.3.3", 3), "14.3.3");
        assert_eq!(truncate_version("14.3.3", 1), "14");
        assert_eq!(truncate_version("1.0", 2), "1.0");
        assert_eq!(truncate_version("1.0", 3), "1.0");
    }

    #[test]
    fn test_create_inlay_hint_up_to_date() {
        let dep = make_test_dep("serde", "1.0.0");
        let info = make_version_info("1.0.0");
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        assert_eq!(hint.position.line, 5);
        assert_eq!(hint.padding_right, Some(true));
        match hint.label {
            InlayHintLabel::String(s) => assert_eq!(s, " ✓"),
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn breakdown_selects_stable_targets_in_semver_order() {
        let versions = [
            "4.1.0",
            "1.2.10",
            "3.1.0",
            "2.9.9",
            "2.10.0",
            "1.2.3",
            "1.12.0",
            "1.2.9",
            "1.9.0",
            "1.2.11-rc.1",
            "1.13.0-beta.1",
            "invalid",
            "2.0.0",
        ]
        .map(String::from);
        assert_eq!(
            npm_version_breakdown("^1.2.3", "4.1.0", &versions).as_deref(),
            Some("↑ latest 4.1.0 | ↑ major 2.10.0 | ↑ minor 1.12.0 | ↑ patch 1.2.10")
        );
    }

    fn npm_version_breakdown(current: &str, latest: &str, versions: &[String]) -> Option<String> {
        let dep = make_test_dep("pkg", current);
        let info = VersionInfo {
            versions: versions.to_vec(),
            ..Default::default()
        };
        let targets = npm_version_targets(&npm_update_base(&dep)?, latest, &info)?;
        Some(
            targets
                .into_iter()
                .map(|(kind, version)| format!("↑ {kind} {version}"))
                .collect::<Vec<_>>()
                .join(" | "),
        )
    }

    #[test]
    fn breakdown_skips_duplicate_targets_and_releases_above_latest() {
        let versions = ["0.1.2", "0.1.3", "0.2.0", "2.0.0", "3.0.0"].map(String::from);
        for (latest, expected) in [
            ("2.0.0", "↑ latest 2.0.0 | ↑ minor 0.2.0 | ↑ patch 0.1.3"),
            ("0.2.0", "↑ latest 0.2.0 | ↑ patch 0.1.3"),
            ("0.1.3", "↑ latest 0.1.3"),
        ] {
            assert_eq!(
                npm_version_breakdown("~0.1.2", latest, &versions).as_deref(),
                Some(expected)
            );
        }
        assert!(npm_version_breakdown("next", "1.0.0", &versions).is_none());
        assert!(npm_version_breakdown("0.1.2", "1.0.0-rc.1", &versions).is_none());
    }

    fn npm_breakdown_config() -> InlayHintsConfig {
        InlayHintsConfig {
            show_version_breakdown: true,
            ..Default::default()
        }
    }

    fn npm_document() -> VersionedTextDocumentIdentifier {
        VersionedTextDocumentIdentifier::new(
            tower_lsp::lsp_types::Url::parse("file:///example/package.json").unwrap(),
            1,
        )
    }

    #[test]
    fn breakdown_is_opt_in_for_npm_and_preserves_warnings() {
        let dep = make_test_dep_with_resolved("pkg", "^1.0.0", "1.2.0");
        let info = VersionInfo {
            versions: vec!["1.2.1".into(), "1.0.7".into(), "2.0.0".into()],
            deprecated: true,
            ..make_version_info("2.0.0")
        };
        let document = npm_document();
        let label = |info, file_type, config: &InlayHintsConfig, document| {
            let hint = super::create_inlay_hint(
                &dep,
                Some(info),
                file_type,
                DeprecatedFilter::default(),
                config,
                document,
            )
            .unwrap();
            match hint.label {
                InlayHintLabel::String(text) => text,
                InlayHintLabel::LabelParts(parts) => parts.into_iter().map(|p| p.value).collect(),
            }
        };
        let enabled = npm_breakdown_config();
        assert_eq!(
            label(&info, FileType::Npm, &enabled, Some(&document)),
            " ⚠ Deprecated ↑ latest 2.0.0 | ↑ patch 1.2.1"
        );
        assert_eq!(
            label(&info, FileType::Cargo, &enabled, Some(&document)),
            " ⚠ Deprecated -> 2.0.0"
        );
        assert_eq!(
            label(&info, FileType::Npm, &Default::default(), Some(&document)),
            " ⚠ Deprecated -> 2.0.0"
        );
        assert_eq!(
            label(&info, FileType::Npm, &enabled, None),
            " ⚠ Deprecated -> 2.0.0"
        );

        let vulnerable = VersionInfo {
            deprecated: false,
            vulnerabilities: vec![Vulnerability {
                id: "TEST-1".into(),
                severity: VulnerabilitySeverity::High,
                description: "Test advisory".into(),
                url: None,
                unmaintained: false,
            }],
            ..info.clone()
        };
        assert_eq!(
            label(&vulnerable, FileType::Npm, &enabled, Some(&document)),
            " ⚠ 1 vuln ↑ latest 2.0.0 | ↑ patch 1.2.1"
        );
    }

    #[test]
    fn breakdown_ignores_a_stale_lockfile_after_manifest_update() {
        let dep = make_test_dep_with_resolved("pkg", "^2.8.1", "1.2.3");
        let info = VersionInfo {
            latest: Some("3.0.0".into()),
            versions: ["1.9.0", "2.8.2", "3.0.0"].map(String::from).to_vec(),
            ..Default::default()
        };
        let hint = super::create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Npm,
            DeprecatedFilter::default(),
            &npm_breakdown_config(),
            Some(&npm_document()),
        )
        .unwrap();
        let InlayHintLabel::LabelParts(parts) = hint.label else {
            panic!("expected clickable version labels");
        };
        let commands: Vec<_> = parts
            .iter()
            .filter_map(|part| part.command.as_ref())
            .collect();
        assert_eq!(
            commands
                .iter()
                .map(|c| c.title.as_str())
                .collect::<Vec<_>>(),
            ["Update pkg to ^3.0.0", "Update pkg to ^2.8.2"]
        );
    }

    #[test]
    fn breakdown_stabilizes_prereleases_and_skips_deprecated_targets() {
        let dep = make_test_dep("pkg", "~2.0.0-rc.1");
        let info = VersionInfo {
            latest: Some("3.0.0".into()),
            versions: ["2.0.0", "2.0.1", "2.0.2", "3.0.0"]
                .map(String::from)
                .to_vec(),
            deprecated_versions: vec!["2.0.1".into(), "2.0.2".into()],
            ..Default::default()
        };
        let hint = super::create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Npm,
            DeprecatedFilter::default(),
            &npm_breakdown_config(),
            Some(&npm_document()),
        )
        .unwrap();
        let InlayHintLabel::LabelParts(parts) = hint.label else {
            panic!("expected clickable version labels");
        };
        assert_eq!(
            parts.into_iter().map(|p| p.value).collect::<String>(),
            " ↑ latest 3.0.0 | ↑ patch 2.0.0"
        );
        let mut info = info;
        info.deprecated_versions.push("3.0.0".into());
        let targets = npm_version_targets(&npm_update_base(&dep).unwrap(), "3.0.0", &info).unwrap();
        assert_eq!(targets, vec![("patch", semver::Version::new(2, 0, 0))]);
    }

    #[test]
    fn breakdown_commands_only_change_renderable_ranges() {
        let dep = make_test_dep_with_resolved("pkg", "^1", "1.2.0");
        let info = VersionInfo {
            latest: Some("2.0.0".into()),
            versions: vec!["1.2.1".into(), "2.0.0".into()],
            ..Default::default()
        };
        let hint = |dep: &Dependency| {
            super::create_inlay_hint(
                dep,
                Some(&info),
                FileType::Npm,
                DeprecatedFilter::default(),
                &npm_breakdown_config(),
                Some(&npm_document()),
            )
            .unwrap()
        };
        let InlayHintLabel::LabelParts(parts) = hint(&dep).label else {
            panic!("expected a mix of plain and clickable labels");
        };
        assert_eq!(parts[1].command.as_ref().unwrap().title, "Update pkg to ^2");
        assert_eq!(parts[3].value, "↑ patch 1.2.1");
        assert!(parts[3].command.is_none() && parts[3].tooltip.is_none());

        let mut catalog = make_test_dep_with_resolved("pkg", "catalog:", "1.2.0");
        catalog.catalog_spec = Some("^1".into());
        for dep in [
            catalog,
            make_test_dep_with_resolved("pkg", ">=1.2.0 <2.0.0", "1.2.0"),
        ] {
            assert!(
                matches!(hint(&dep).label, InlayHintLabel::String(ref label) if label == " -> 2.0.0")
            );
        }
    }

    #[test]
    fn breakdown_uses_the_plain_hint_for_upper_bounded_ranges() {
        let info = make_version_info("2.0.0");
        for range in ["<2.0.0", "<=2.0.0", "<2"] {
            let dep = make_test_dep_with_resolved("pkg", range, "1.5.0");
            let hint = super::create_inlay_hint(
                &dep,
                Some(&info),
                FileType::Npm,
                DeprecatedFilter::default(),
                &npm_breakdown_config(),
                Some(&npm_document()),
            )
            .unwrap();
            assert!(
                matches!(&hint.label, InlayHintLabel::String(label) if label == " -> 2.0.0"),
                "{range}: {:?}",
                hint.label
            );
        }
    }

    #[test]
    fn npm_breakdown_base_agrees_with_manifest_operators() {
        for (spec, locked, expected) in [
            ("1.2.0", "1.8.0", "1.2.0"),
            ("1.2", "1.8.0", "1.2.0"),
            ("^1.2", "1.8.0", "1.8.0"),
            (">=1.2.3", "1.0.0", "1.2.3"),
            (">=1.2.3", "1.8.0", "1.8.0"),
        ] {
            let dep = make_test_dep_with_resolved("pkg", spec, locked);
            assert_eq!(
                npm_update_base(&dep).unwrap().to_string(),
                expected,
                "{spec}"
            );
        }
    }

    #[test]
    fn test_create_inlay_hint_update_available() {
        let dep = make_test_dep("serde", "1.0.0");
        let info = make_version_info("2.0.0");
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(s.contains("->"));
                assert!(s.contains("2.0.0"));
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_deprecated_inlay_hint() {
        let dep = make_test_dep("old-dep", "1.0.0");
        let info = VersionInfo {
            deprecated: true,
            latest: Some("2.0.0".to_string()),
            description: Some("Superseded by new-package".to_string()),
            homepage: Some("https://example.com".to_string()),
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(s.contains("Deprecated"));
                assert!(s.contains("⚠"));
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_deprecated_with_update() {
        let dep = make_test_dep("old-dep", "1.0.0");
        let info = VersionInfo {
            deprecated: true,
            latest: Some("2.0.0".to_string()),
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(s.contains("Deprecated"));
                assert!(s.contains("2.0.0"));
                assert!(s.contains("->"));
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_no_deprecated_warning() {
        let dep = make_test_dep("serde", "1.0.0");
        let info = VersionInfo {
            deprecated: false,
            latest: Some("1.0.0".to_string()),
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(!s.contains("Deprecated"));
                assert!(!s.contains("⚠"));
                assert!(s.contains("✓"));
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_vulnerability_label_singular() {
        let dep = make_test_dep("serde", "1.0.0");
        let info = VersionInfo {
            latest: Some("1.0.0".to_string()),
            vulnerabilities: vec![Vulnerability {
                id: "CVE-2024-1234".to_string(),
                severity: VulnerabilitySeverity::High,
                description: "Test vulnerability".to_string(),
                url: None,
                unmaintained: false,
            }],
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(
                    s.contains("⚠ 1 vuln"),
                    "Expected '⚠ 1 vuln' in label, got: {s}"
                );
                assert!(!s.contains("vulns"), "Should use singular 'vuln', got: {s}");
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_vulnerability_label_plural() {
        let dep = make_test_dep("serde", "1.0.0");
        let info = VersionInfo {
            latest: Some("1.0.0".to_string()),
            vulnerabilities: vec![
                Vulnerability {
                    id: "CVE-2024-1234".to_string(),
                    severity: VulnerabilitySeverity::High,
                    description: "Test vulnerability 1".to_string(),
                    url: None,
                    unmaintained: false,
                },
                Vulnerability {
                    id: "CVE-2024-5678".to_string(),
                    severity: VulnerabilitySeverity::Medium,
                    description: "Test vulnerability 2".to_string(),
                    url: None,
                    unmaintained: false,
                },
            ],
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(
                    s.contains("⚠ 2 vulns"),
                    "Expected '⚠ 2 vulns' in label, got: {s}"
                );
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_vulnerability_with_update_label() {
        let dep = make_test_dep("serde", "1.0.0");
        let info = VersionInfo {
            latest: Some("2.0.0".to_string()),
            vulnerabilities: vec![
                Vulnerability {
                    id: "CVE-2024-1234".to_string(),
                    severity: VulnerabilitySeverity::High,
                    description: "Test vulnerability 1".to_string(),
                    url: None,
                    unmaintained: false,
                },
                Vulnerability {
                    id: "CVE-2024-5678".to_string(),
                    severity: VulnerabilitySeverity::Medium,
                    description: "Test vulnerability 2".to_string(),
                    url: None,
                    unmaintained: false,
                },
            ],
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(
                    s.contains("⚠ 2 vulns"),
                    "Expected '⚠ 2 vulns' in label, got: {s}",
                );
                assert!(
                    s.contains("-> 2.0.0"),
                    "Expected '-> 2.0.0' in label, got: {s}",
                );
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_deprecated_priority_over_vulnerabilities() {
        let dep = make_test_dep("dep", "1.0.0");
        let info = VersionInfo {
            deprecated: true,
            latest: None,
            vulnerabilities: vec![Vulnerability {
                id: "CVE-2024-1234".to_string(),
                severity: VulnerabilitySeverity::High,
                description: "Test vulnerability".to_string(),
                url: None,
                unmaintained: false,
            }],
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(s.contains("Deprecated"));
                assert!(!s.contains("vuln"));
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_yanked_inlay_hint() {
        let dep = make_test_dep("serde", "1.0.0");
        let info = VersionInfo {
            yanked_versions: vec!["1.0.0".to_string()],
            latest: Some("2.0.0".to_string()),
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(s.contains("Yanked"));
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_yanked_with_update() {
        let dep = make_test_dep("serde", "1.0.0");
        let info = VersionInfo {
            yanked_versions: vec!["1.0.0".to_string()],
            latest: Some("2.0.0".to_string()),
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(s.contains("Yanked"));
                assert!(s.contains("2.0.0"));
                assert!(s.contains("->"));
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_no_yanked_warning() {
        let dep = make_test_dep("serde", "1.0.0");
        let info = VersionInfo {
            yanked_versions: vec!["0.9.0".to_string()],
            latest: Some("1.0.0".to_string()),
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(!s.contains("Yanked"));
                assert!(s.contains("✓"));
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_yanked_priority_over_deprecated() {
        let dep = make_test_dep("dep", "1.0.0");
        let info = VersionInfo {
            yanked_versions: vec!["1.0.0".to_string()],
            deprecated: true,
            latest: Some("2.0.0".to_string()),
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(s.contains("Yanked"));
                assert!(!s.contains("Deprecated"));
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_yanked_priority_over_vulnerabilities() {
        let dep = make_test_dep("dep", "1.0.0");
        let info = VersionInfo {
            yanked_versions: vec!["1.0.0".to_string()],
            vulnerabilities: vec![Vulnerability {
                id: "CVE-2024-1234".to_string(),
                severity: VulnerabilitySeverity::High,
                description: "Test vulnerability".to_string(),
                url: None,
                unmaintained: false,
            }],
            latest: Some("2.0.0".to_string()),
            ..Default::default()
        };
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(s.contains("Yanked"));
                assert!(!s.contains("⚠"));
            }
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_is_local_dependency() {
        // Path-based
        assert!(is_local_dependency("./my-lib"));
        assert!(is_local_dependency("../other-lib"));
        assert!(is_local_dependency("/absolute/path"));

        // File protocol (npm style)
        assert!(is_local_dependency("file:./my-local-lib"));
        assert!(is_local_dependency("file:../shared"));
        assert!(is_local_dependency("file:///absolute/path"));

        // Git dependencies
        assert!(is_local_dependency("git+https://github.com/user/repo"));
        assert!(is_local_dependency("git@github.com:user/repo.git"));
        assert!(is_local_dependency("git://github.com/user/repo.git"));

        // URL-based
        assert!(is_local_dependency("https://github.com/user/repo"));
        assert!(is_local_dependency("http://example.com/repo.tgz"));

        // Platform shortcuts
        assert!(is_local_dependency("github:user/repo"));
        assert!(is_local_dependency("gitlab:user/repo"));
        assert!(is_local_dependency("bitbucket:user/repo"));

        // Workspace protocols
        assert!(is_local_dependency("workspace:*"));
        assert!(is_local_dependency("link:./my-lib"));
        assert!(is_local_dependency("portal:./my-lib"));

        // Not local - an `npm:` spec names a registry package
        assert!(!is_local_dependency("npm:lodash@^4.0.0"));
        assert!(!is_local_dependency("npm:latest"));
        assert!(!is_local_dependency("npm:^1.0.0"));

        // Not local - regular versions
        assert!(!is_local_dependency("1.0.0"));
        assert!(!is_local_dependency("^1.0"));
        assert!(!is_local_dependency("~1.0.0"));
        assert!(!is_local_dependency(">=1.0, <2.0"));
        assert!(!is_local_dependency("*"));
        assert!(!is_local_dependency("latest"));
    }

    #[test]
    fn test_npm_alias_hint_shows_osv_findings_and_stays_local_otherwise() {
        let alias = make_test_dep("foo", "npm:bar@^1.0.0");
        let label = |info: &VersionInfo| match create_inlay_hint(
            &alias,
            Some(info),
            FileType::Npm,
            DeprecatedFilter::default(),
        )
        .label
        {
            InlayHintLabel::String(label) => label,
            other => panic!("unexpected label: {other:?}"),
        };

        assert_eq!(label(&VersionInfo::default()).trim(), "→ Local");
        let vulnerable = VersionInfo {
            vulnerabilities: vec![Vulnerability {
                id: "GHSA-bar".to_string(),
                severity: VulnerabilitySeverity::High,
                description: String::new(),
                url: None,
                unmaintained: false,
            }],
            ..Default::default()
        };
        assert!(label(&vulnerable).contains("1 vuln"));
        let deprecated = VersionInfo {
            deprecated: true,
            ..Default::default()
        };
        assert!(label(&deprecated).contains("Deprecated"));
    }

    #[test]
    fn test_npm_tag_or_range_of_the_package_itself_gets_a_registry_hint() {
        let info = VersionInfo {
            latest: Some("1.2.0".to_string()),
            ..Default::default()
        };
        let label = |spec: &str| match create_inlay_hint(
            &make_test_dep("lodash", spec),
            Some(&info),
            FileType::Npm,
            DeprecatedFilter::default(),
        )
        .label
        {
            InlayHintLabel::String(label) => label,
            other => panic!("unexpected label: {other:?}"),
        };

        assert_eq!(label("npm:1.2.0").trim(), "✓");
        assert_eq!(label("npm:^1.2.0").trim(), "✓");
        assert_eq!(label("npm:^1.0.0").trim(), "-> 1.2.0");
        // The `latest` tag follows the newest release, so it has nothing to update to.
        assert_eq!(label("npm:latest").trim(), "✓");
        assert_eq!(label("latest").trim(), "✓");
    }

    #[test]
    fn test_npm_alias_of_the_declared_package_gets_a_registry_hint() {
        let info = VersionInfo {
            latest: Some("1.2.0".to_string()),
            ..Default::default()
        };
        let label = |spec: &str| match create_inlay_hint(
            &make_test_dep("lodash", spec),
            Some(&info),
            FileType::Npm,
            DeprecatedFilter::default(),
        )
        .label
        {
            InlayHintLabel::String(label) => label,
            other => panic!("unexpected label: {other:?}"),
        };

        assert_eq!(label("npm:lodash@^1.2.0").trim(), "✓");
        assert_eq!(label("npm:lodash@^1.0.0").trim(), "-> 1.2.0");
        // Without a range the alias accepts any version.
        assert_eq!(label("npm:lodash").trim(), "✓");
    }

    #[test]
    fn test_compare_versions_any_version_range_is_up_to_date() {
        let info = VersionInfo {
            latest: Some("1.2.0".to_string()),
            ..Default::default()
        };

        for spec in ["*", "npm:*", "npm:lodash", " *", " npm:latest ", " npm:* "] {
            assert!(
                matches!(compare_versions(spec, &info), VersionStatus::UpToDate),
                "{spec}"
            );
        }
    }

    #[test]
    fn test_quiet_npm_alias_tooltip_names_the_real_package() {
        let hint = create_inlay_hint(
            &make_test_dep("foo", "npm:bar@^1.0.0"),
            Some(&VersionInfo::default()),
            FileType::Npm,
            DeprecatedFilter::default(),
        );
        let Some(tower_lsp::lsp_types::InlayHintTooltip::String(tooltip)) = hint.tooltip else {
            panic!("unexpected tooltip: {:?}", hint.tooltip);
        };

        assert!(tooltip.contains("\"bar\""), "tooltip: {tooltip}");
        assert!(!tooltip.contains("local/path"), "tooltip: {tooltip}");
    }

    #[test]
    fn test_npm_alias_deprecation_tooltip_names_the_real_package() {
        let alias = make_test_dep("foo", "npm:bar@^1.0.0");
        let deprecated = VersionInfo {
            deprecated: true,
            ..Default::default()
        };

        let hint = create_inlay_hint(
            &alias,
            Some(&deprecated),
            FileType::Npm,
            DeprecatedFilter::default(),
        );
        let Some(tower_lsp::lsp_types::InlayHintTooltip::String(tooltip)) = hint.tooltip else {
            panic!("unexpected tooltip: {:?}", hint.tooltip);
        };
        assert!(tooltip.contains("\"bar\""), "{tooltip}");
        assert!(!tooltip.contains("\"foo\""), "{tooltip}");
    }

    #[test]
    fn test_catalog_alias_hint_stays_local_without_a_finding() {
        let mut alias = make_test_dep("foo", "catalog:");
        alias.resolved_version = Some("^1.0.0".to_string());
        alias.catalog_spec = Some("npm:bar@^1.0.0".to_string());

        let hint = create_inlay_hint(
            &alias,
            Some(&VersionInfo::default()),
            FileType::Npm,
            DeprecatedFilter::default(),
        );
        let InlayHintLabel::String(label) = hint.label else {
            panic!("unexpected label: {:?}", hint.label);
        };
        assert_eq!(label.trim(), "→ Local");
    }

    #[test]
    fn test_npm_local_deps_detection() {
        use crate::parsers::{Parser, npm::NpmParser};

        let content = r#"{
  "dependencies": {
    "express": "^4.17.0",
    "my-local-lib": "file:./my-local-lib",
    "shared-utils": "../shared-utils",
    "git-package": "git+https://github.com/user/repo.git",
    "github-dep": "github:owner/project"
  }
}"#;

        let parser = NpmParser::new();
        let deps = parser.parse(content);

        assert_eq!(deps.len(), 5);

        for dep in &deps {
            println!("Dep: {} @ '{}'", dep.name, dep.version);
            let is_local = is_local_dependency(&dep.version);
            println!("  -> is_local: {is_local}");
        }

        let my_local = deps.iter().find(|d| d.name == "my-local-lib").unwrap();
        assert!(
            is_local_dependency(&my_local.version),
            "file:./my-local-lib should be local, got version: '{}'",
            my_local.version
        );

        let shared = deps.iter().find(|d| d.name == "shared-utils").unwrap();
        assert!(
            is_local_dependency(&shared.version),
            "../shared-utils should be local, got version: '{}'",
            shared.version
        );

        let git_pkg = deps.iter().find(|d| d.name == "git-package").unwrap();
        assert!(
            is_local_dependency(&git_pkg.version),
            "git+https://... should be local, got version: '{}'",
            git_pkg.version
        );

        let github = deps.iter().find(|d| d.name == "github-dep").unwrap();
        assert!(
            is_local_dependency(&github.version),
            "github:... should be local, got version: '{}'",
            github.version
        );

        let express = deps.iter().find(|d| d.name == "express").unwrap();
        assert!(
            !is_local_dependency(&express.version),
            "^4.17.0 should NOT be local"
        );
    }

    #[test]
    fn test_local_source_hint_ignores_the_cached_registry_version() {
        // Another manifest can cache a registry crate of the same name.
        let dep = Dependency {
            local_source: true,
            ..make_test_dep("foo", "1.0.0")
        };
        let info = VersionInfo {
            latest: Some("2.0.0".to_string()),
            ..Default::default()
        };

        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );

        match hint.label {
            InlayHintLabel::String(label) => assert!(label.contains("Local"), "got: {label}"),
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_unknown_status_local_dependency() {
        let dep = make_test_dep("my-local-lib", "./my-local-lib");
        let hint = create_inlay_hint(&dep, None, FileType::Cargo, DeprecatedFilter::default());

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(
                    s.contains("→") || s.contains("Local"),
                    "Expected → Local in label, got: {s}"
                );
            }
            _ => panic!("Expected string label"),
        }

        if let Some(tower_lsp::lsp_types::InlayHintTooltip::String(tooltip)) = hint.tooltip {
            assert!(tooltip.contains("Local Dependency"));
            assert!(tooltip.contains("my-local-lib"));
        } else {
            panic!("Expected string tooltip");
        }
    }

    #[test]
    fn test_unknown_status_network_error() {
        let dep = make_test_dep("unknown-package", "1.0.0");
        let hint = create_inlay_hint(&dep, None, FileType::Cargo, DeprecatedFilter::default());

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(s.contains("?"), "Expected ? in label, got: {s}");
                assert!(!s.contains("Local"));
            }
            _ => panic!("Expected string label"),
        }

        if let Some(tower_lsp::lsp_types::InlayHintTooltip::String(tooltip)) = hint.tooltip {
            assert!(tooltip.contains("Could not fetch version info"));
            assert!(tooltip.contains("unknown-package"));
            assert!(tooltip.contains("Troubleshooting"));
        } else {
            panic!("Expected string tooltip");
        }
    }

    #[test]
    fn test_unknown_status_git_dependency() {
        let dep = make_test_dep("git-dep", "git@github.com:user/repo.git");
        let hint = create_inlay_hint(&dep, None, FileType::Cargo, DeprecatedFilter::default());

        match hint.label {
            InlayHintLabel::String(s) => {
                assert!(
                    s.contains("→") || s.contains("Local"),
                    "Expected → Local in label, got: {s}",
                );
            }
            _ => panic!("Expected string label"),
        }
    }

    // --- Cargo.lock resolved version tests (issue #184) ---

    fn make_test_dep_with_resolved(name: &str, version: &str, resolved: &str) -> Dependency {
        Dependency {
            name: name.to_string(),
            version: version.to_string(),
            name_span: Span {
                line: 5,
                line_start: 0,
                line_end: name.len() as u32,
            },
            version_span: Span {
                line: 5,
                line_start: name.len() as u32 + 4,
                line_end: name.len() as u32 + 4 + version.len() as u32,
            },
            dev: false,
            optional: false,
            registry: None,
            resolved_version: Some(resolved.to_string()),
            has_additional_version_constraints: false,
            catalog_spec: None,
            local_source: false,
        }
    }

    #[test]
    fn test_effective_version_with_resolved() {
        let dep = make_test_dep_with_resolved("bon", "3.9", "3.9.1");
        assert_eq!(dep.effective_version(), "3.9.1");
    }

    #[test]
    fn test_effective_version_without_resolved() {
        let dep = make_test_dep("bon", "3.9");
        assert_eq!(dep.effective_version(), "3.9");
    }

    #[test]
    fn test_resolved_version_prevents_false_positive() {
        // Issue #184: "bon = 3.9" with Cargo.lock having 3.9.1, latest is 3.9.1
        // Without resolved_version: compare_versions("3.9", info) → "3.9.0" < "3.9.1" → UpdateAvailable (BUG)
        // With resolved_version: compare_versions("3.9.1", info) → UpToDate (FIXED)
        let dep = make_test_dep_with_resolved("bon", "3.9", "3.9.1");
        let info = make_version_info("3.9.1");
        assert!(matches!(
            compare_versions(dep.effective_version(), &info),
            VersionStatus::UpToDate
        ));
    }

    #[test]
    fn test_resolved_version_caret_syntax() {
        // "^3.9" with Cargo.lock having 3.9.1, latest is 3.9.1
        let dep = make_test_dep_with_resolved("bon", "^3.9", "3.9.1");
        let info = make_version_info("3.9.1");
        assert!(matches!(
            compare_versions(dep.effective_version(), &info),
            VersionStatus::UpToDate
        ));
    }

    #[test]
    fn test_resolved_version_real_update_available() {
        // "3.9" with Cargo.lock having 3.9.1, but latest is 3.10.0
        let dep = make_test_dep_with_resolved("bon", "3.9", "3.9.1");
        let info = make_version_info("3.10.0");
        match compare_versions(dep.effective_version(), &info) {
            VersionStatus::UpdateAvailable(v) => assert_eq!(v, "3.10.0"),
            _ => panic!("Expected UpdateAvailable for genuine update"),
        }
    }

    #[test]
    fn test_resolved_version_major_only() {
        // "1" with Cargo.lock having 1.5.3, latest is 1.5.3
        let dep = make_test_dep_with_resolved("serde", "1", "1.5.3");
        let info = make_version_info("1.5.3");
        assert!(matches!(
            compare_versions(dep.effective_version(), &info),
            VersionStatus::UpToDate
        ));
    }

    #[test]
    fn test_inlay_hint_uses_resolved_version() {
        // End-to-end: create_inlay_hint should show UpToDate when resolved matches latest
        let dep = make_test_dep_with_resolved("bon", "3.9", "3.9.1");
        let info = make_version_info("3.9.1");
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );
        match hint.label {
            InlayHintLabel::String(s) => assert!(
                s.contains("✓"),
                "Expected ✓ (up to date) with resolved version, got: {s}",
            ),
            _ => panic!("Expected string label"),
        }
    }

    #[test]
    fn test_inlay_hint_without_resolved_shows_update() {
        // Without resolved_version, minimal syntax shows update available (original behavior)
        let dep = make_test_dep("bon", "3.9");
        let info = make_version_info("3.9.1");
        let hint = create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            DeprecatedFilter::default(),
        );
        match hint.label {
            InlayHintLabel::String(s) => assert!(
                s.contains("->"),
                "Expected -> (update available) without resolved version, got: {s}",
            ),
            _ => panic!("Expected string label"),
        }
    }

    fn label_of(hint: InlayHint) -> String {
        let InlayHintLabel::String(label) = hint.label else {
            panic!("unexpected label: {:?}", hint.label);
        };
        label.trim().to_string()
    }

    fn deprecated_crate_hint(
        vulnerabilities: Vec<Vulnerability>,
        deprecated: &DeprecatedConfig,
    ) -> String {
        let dep = make_test_dep("fxhash", "0.2.1");
        let info = VersionInfo {
            latest: Some("0.2.1".to_string()),
            deprecated: true,
            vulnerabilities,
            ..Default::default()
        };
        label_of(create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            deprecated.hints(),
        ))
    }

    #[test]
    fn allowed_deprecated_package_hint_shows_its_vulnerabilities_instead() {
        let deprecated = DeprecatedConfig {
            allow: vec!["fx*".to_string()],
            ..Default::default()
        };
        let vulnerability = Vulnerability {
            id: "CVE-2026-0001".to_string(),
            severity: VulnerabilitySeverity::High,
            description: "Remote code execution".to_string(),
            url: None,
            unmaintained: false,
        };

        assert_eq!(
            deprecated_crate_hint(vec![vulnerability], &deprecated),
            "⚠ 1 vuln"
        );
    }

    #[test]
    fn deprecation_hints_can_be_turned_off_for_every_package() {
        let deprecated = DeprecatedConfig {
            show_in_hints: false,
            ..Default::default()
        };

        assert_eq!(deprecated_crate_hint(Vec::new(), &deprecated), "✓");
    }

    #[test]
    fn hiding_deprecation_in_diagnostics_keeps_the_hint() {
        let deprecated = DeprecatedConfig {
            show_diagnostics: false,
            ..Default::default()
        };

        assert_eq!(
            deprecated_crate_hint(Vec::new(), &deprecated),
            "⚠ Deprecated"
        );
    }

    #[test]
    fn npm_alias_deprecation_hint_is_allowed_by_declared_or_real_name() {
        let alias = make_test_dep("foo", "npm:bar@^1.0.0");
        let info = VersionInfo {
            deprecated: true,
            ..Default::default()
        };

        for allowed in ["foo", "bar"] {
            let deprecated = DeprecatedConfig {
                allow: vec![allowed.to_string()],
                ..Default::default()
            };
            let label = label_of(create_inlay_hint(
                &alias,
                Some(&info),
                FileType::Npm,
                deprecated.hints(),
            ));
            assert!(!label.contains("Deprecated"), "{allowed}: {label}");
        }
    }

    #[test]
    fn yanked_hint_is_shown_even_when_the_deprecation_is_allowed() {
        let deprecated = DeprecatedConfig {
            allow: vec!["fxhash".to_string()],
            ..Default::default()
        };
        let dep = make_test_dep("fxhash", "0.2.1");
        let info = VersionInfo {
            latest: Some("0.2.1".to_string()),
            deprecated: true,
            yanked_versions: vec!["0.2.1".to_string()],
            ..Default::default()
        };

        let label = label_of(create_inlay_hint(
            &dep,
            Some(&info),
            FileType::Cargo,
            deprecated.hints(),
        ));

        assert!(label.contains("Yanked"), "got {label}");
    }

    #[test]
    fn allowed_deprecated_package_hint_drops_its_unmaintained_advisory() {
        let deprecated = DeprecatedConfig {
            allow: vec!["fxhash".to_string()],
            ..Default::default()
        };
        let unmaintained = Vulnerability {
            id: "RUSTSEC-2025-0057".to_string(),
            severity: VulnerabilitySeverity::Medium,
            description: "fxhash is unmaintained".to_string(),
            url: None,
            unmaintained: true,
        };

        assert_eq!(deprecated_crate_hint(vec![unmaintained], &deprecated), "✓");
    }

    #[test]
    fn show_up_to_date_false_hides_only_clean_up_to_date_hints() {
        let up_to_date = make_test_dep("serde", "1.0.200");
        let up_to_date_info = VersionInfo {
            latest: Some("1.0.200".to_string()),
            ..Default::default()
        };

        assert!(
            super::create_inlay_hint(
                &up_to_date,
                Some(&up_to_date_info),
                FileType::Cargo,
                DeprecatedFilter::default(),
                &InlayHintsConfig {
                    show_up_to_date: false,
                    ..Default::default()
                },
                None,
            )
            .is_none()
        );
        assert_eq!(
            label_of(
                super::create_inlay_hint(
                    &up_to_date,
                    Some(&up_to_date_info),
                    FileType::Cargo,
                    DeprecatedFilter::default(),
                    &InlayHintsConfig::default(),
                    None,
                )
                .unwrap()
            ),
            "✓"
        );

        // Outdated hint is kept
        let outdated = make_test_dep("serde", "1.0.100");
        assert_eq!(
            label_of(
                super::create_inlay_hint(
                    &outdated,
                    Some(&up_to_date_info),
                    FileType::Cargo,
                    DeprecatedFilter::default(),
                    &InlayHintsConfig {
                        show_up_to_date: false,
                        ..Default::default()
                    },
                    None,
                )
                .unwrap()
            ),
            "-> 1.0.200"
        );

        // Unknown hint is kept
        assert_eq!(
            label_of(
                super::create_inlay_hint(
                    &up_to_date,
                    None,
                    FileType::Cargo,
                    DeprecatedFilter::default(),
                    &InlayHintsConfig {
                        show_up_to_date: false,
                        ..Default::default()
                    },
                    None,
                )
                .unwrap()
            ),
            "? Unknown"
        );

        // Local dependency hint is kept
        let local = make_test_dep("my-crate", "../my-crate");
        assert_eq!(
            label_of(
                super::create_inlay_hint(
                    &local,
                    None,
                    FileType::Cargo,
                    DeprecatedFilter::default(),
                    &InlayHintsConfig {
                        show_up_to_date: false,
                        ..Default::default()
                    },
                    None,
                )
                .unwrap()
            ),
            "→ Local"
        );
    }

    #[test]
    fn show_up_to_date_false_keeps_attention_hints_on_latest_version() {
        let dep = make_test_dep("fxhash", "0.2.1");

        // Latest version with a vulnerability
        let vulnerable_info = VersionInfo {
            latest: Some("0.2.1".to_string()),
            vulnerabilities: vec![Vulnerability {
                id: "CVE-2026-0001".to_string(),
                severity: VulnerabilitySeverity::High,
                description: "Memory corruption".to_string(),
                url: None,
                unmaintained: false,
            }],
            ..Default::default()
        };
        let vuln_hint = super::create_inlay_hint(
            &dep,
            Some(&vulnerable_info),
            FileType::Cargo,
            DeprecatedFilter::default(),
            &InlayHintsConfig {
                show_up_to_date: false,
                ..Default::default()
            },
            None,
        )
        .expect("vulnerable package on latest version must stay visible");
        assert_eq!(label_of(vuln_hint), "⚠ 1 vuln");

        // Latest version that is yanked
        let yanked_info = VersionInfo {
            latest: Some("0.2.1".to_string()),
            yanked_versions: vec!["0.2.1".to_string()],
            ..Default::default()
        };
        let yanked_hint = super::create_inlay_hint(
            &dep,
            Some(&yanked_info),
            FileType::Cargo,
            DeprecatedFilter::default(),
            &InlayHintsConfig {
                show_up_to_date: false,
                ..Default::default()
            },
            None,
        )
        .expect("yanked package on latest version must stay visible");
        assert_eq!(label_of(yanked_hint), "⊘ Yanked");

        // Latest version that is deprecated
        let deprecated_info = VersionInfo {
            latest: Some("0.2.1".to_string()),
            deprecated: true,
            ..Default::default()
        };
        let deprecated_hint = super::create_inlay_hint(
            &dep,
            Some(&deprecated_info),
            FileType::Cargo,
            DeprecatedFilter::default(),
            &InlayHintsConfig {
                show_up_to_date: false,
                ..Default::default()
            },
            None,
        )
        .expect("deprecated package on latest version must stay visible");
        assert_eq!(label_of(deprecated_hint), "⚠ Deprecated");

        // Once the deprecation is hidden, the fallback up-to-date hint is hidden too
        let hidden_deprecated = DeprecatedConfig {
            show_in_hints: false,
            ..Default::default()
        };
        assert!(
            super::create_inlay_hint(
                &dep,
                Some(&deprecated_info),
                FileType::Cargo,
                hidden_deprecated.hints(),
                &InlayHintsConfig {
                    show_up_to_date: false,
                    ..Default::default()
                },
                None,
            )
            .is_none()
        );
    }
}
