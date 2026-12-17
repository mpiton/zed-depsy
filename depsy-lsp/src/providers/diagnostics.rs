//! Diagnostic provider for dependency manifests.
//!
//! [`crate::providers::diagnostics::create_diagnostics`] is the main entry
//! point. For each non-ignored dependency it pushes LSP
//! [`tower_lsp::lsp_types::Diagnostic`] entries chosen as follows:
//!
//! - **Local / path dependency** — a summary of eligible transitive
//!   vulnerabilities, or an informational `→ Local` hint when none are reported.
//! - **Registry dependency** — an optional **outdated** hint
//!   (`Update available: X → Y`) plus, when applicable, exactly one of the
//!   higher-severity diagnostics below, picked in this priority order:
//!
//!   1. **Yanked version** — warning with a link to the registry page.
//!   2. **Deprecated package** — warning with optional homepage / repository links,
//!      unless [`crate::config::DeprecatedConfig`] hides it for that package.
//!   3. **Vulnerability summary** — error/warning/hint depending on max severity.
//!
//! Setting `security.show_diagnostics` to `false` suppresses direct and
//! transitive vulnerability summaries for all dependencies.
//!
//! Helper function
//! [`crate::providers::diagnostics::build_transitive_summary_message`] is
//! public so the vulnerability report generator can reuse the formatting logic.

use core::fmt;

use tower_lsp::lsp_types::*;

use crate::cache::ReadCache;
use crate::config::{DeprecatedFilter, InlineMode};
use crate::file_types::FileType;
use crate::parsers::Dependency;
use crate::providers::inlay_hints::{VersionStatus, compare_versions};
use crate::registries::{TransitiveVuln, VersionInfo, Vulnerability, VulnerabilitySeverity};
use crate::utils::fmt_truncate_string;
use crate::vulnerabilities::cache::VulnerabilityCache;
use crate::vulnerabilities::{cached_version_info, npm_alias_package};

/// Vulnerability data kept outside the name-keyed version cache.
#[derive(Clone, Copy)]
pub struct VulnSources<'a> {
    /// OSV results keyed by (ecosystem, name, version). The entry matching a
    /// dependency's resolved version supplies its advisories and deprecation status.
    pub osv_results: &'a VulnerabilityCache,
    /// Per-document transitive findings keyed by direct-dependency name. Stored
    /// apart from the shared version cache to avoid cross-workspace contamination.
    pub transitive: &'a hashbrown::HashMap<String, Vec<TransitiveVuln>>,
}

/// Severity threshold for vulnerability diagnostics, or complete suppression.
#[derive(Clone, Copy)]
pub enum VulnerabilityReporting {
    Hidden,
    AtLeast(VulnerabilitySeverity),
}

impl Default for VulnerabilityReporting {
    fn default() -> Self {
        Self::AtLeast(VulnerabilitySeverity::Low)
    }
}

impl VulnerabilityReporting {
    fn includes(self, vulnerability: &Vulnerability) -> bool {
        match self {
            Self::Hidden => false,
            Self::AtLeast(min) => vulnerability.severity.meets_threshold(&min),
        }
    }
}

/// Diagnostic display settings and package filters from the user configuration.
#[derive(Clone, Copy, Default)]
pub struct DiagnosticOptions<'a> {
    /// First-line presentation for dependency warnings.
    pub inline_mode: InlineMode,
    /// Which vulnerabilities may be reported.
    pub vulnerabilities: VulnerabilityReporting,
    /// Package names (wildcards supported) that should be skipped.
    pub ignored: &'a [String],
    /// Packages whose deprecation is not reported.
    pub deprecated: DeprecatedFilter<'a>,
}

impl<'a> DiagnosticOptions<'a> {
    pub(crate) fn from_config(config: &'a crate::config::Config) -> Self {
        Self {
            inline_mode: config.diagnostics.inline,
            vulnerabilities: if config.security.show_diagnostics {
                VulnerabilityReporting::AtLeast(config.security.min_severity_level())
            } else {
                VulnerabilityReporting::Hidden
            },
            ignored: &config.ignore,
            deprecated: config.deprecated.diagnostics(),
        }
    }

    pub(crate) fn reports_direct(
        self,
        dep: &Dependency,
        file_type: FileType,
        vulnerability: &Vulnerability,
    ) -> bool {
        self.vulnerabilities.includes(vulnerability)
            && !(vulnerability.unmaintained
                && self
                    .deprecated
                    .hides_dependency(dep, file_type.to_ecosystem()))
    }

    fn reports_transitive(self, transitive: &TransitiveVuln) -> bool {
        self.vulnerabilities.includes(&transitive.vulnerability)
            && !(transitive.vulnerability.unmaintained
                && self.deprecated.hides(&transitive.package_name))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DependencyWarning {
    Yanked,
    Deprecated,
    Vulnerabilities,
}

/// Choose the highest-priority warning that diagnostics will publish.
pub(crate) fn dependency_warning(
    dep: &Dependency,
    version_info: Option<&VersionInfo>,
    file_type: FileType,
    transitive: &[TransitiveVuln],
    options: DiagnosticOptions<'_>,
) -> Option<DependencyWarning> {
    if dep.is_local() {
        return transitive
            .iter()
            .any(|finding| options.reports_transitive(finding))
            .then_some(DependencyWarning::Vulnerabilities);
    }

    let info = version_info?;
    if info.is_version_yanked(dep.effective_version()) {
        Some(DependencyWarning::Yanked)
    } else if info.deprecated
        && !options
            .deprecated
            .hides_dependency(dep, file_type.to_ecosystem())
    {
        Some(DependencyWarning::Deprecated)
    } else {
        (info
            .vulnerabilities
            .iter()
            .any(|v| options.reports_direct(dep, file_type, v))
            || transitive
                .iter()
                .any(|finding| options.reports_transitive(finding)))
        .then_some(DependencyWarning::Vulnerabilities)
    }
}

/// Build LSP diagnostics for the given dependency list.
///
/// For each non-ignored dependency the function performs a single cache lookup
/// and may emit an outdated-version hint and one warning according to the
/// priority in the [module level docs](self).
pub async fn create_diagnostics(
    dependencies: &[Dependency],
    cache: &impl ReadCache,
    cache_key_fn: impl Fn(&str) -> String,
    file_type: FileType,
    vulns: VulnSources<'_>,
    options: DiagnosticOptions<'_>,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();

    for dep in dependencies {
        if crate::config::is_package_ignored(&dep.name, options.ignored) {
            continue;
        }

        // Local dependencies can have transitive findings even without a registry entry.
        let local = dep.is_local();
        let info = if local {
            None
        } else {
            cached_version_info(
                cache,
                &cache_key_fn(&dep.name),
                vulns.osv_results,
                file_type.to_ecosystem(),
                dep,
            )
            .await
        };
        if let Some(diag) = create_outdated_diagnostic(dep, info.as_ref()) {
            diagnostics.push(diag);
        }

        // Document data keeps transitive findings isolated from other workspaces.
        let transitive = vulns
            .transitive
            .get(&dep.name)
            .map_or(&[][..], Vec::as_slice);
        let warning = match (
            dependency_warning(dep, info.as_ref(), file_type, transitive, options),
            &info,
        ) {
            (Some(DependencyWarning::Yanked), Some(info)) => {
                create_yanked_diagnostic(dep, info, file_type, options.inline_mode)
            }
            (Some(DependencyWarning::Deprecated), Some(info)) => {
                let package = npm_alias_package(file_type.to_ecosystem(), dep).unwrap_or(&dep.name);
                create_deprecation_diagnostic(dep, package, info, options.inline_mode)
            }
            (Some(DependencyWarning::Vulnerabilities), _) => {
                let direct: Vec<_> = info
                    .iter()
                    .flat_map(|info| &info.vulnerabilities)
                    .filter(|v| options.reports_direct(dep, file_type, v))
                    .collect();
                let transitive: Vec<_> = transitive
                    .iter()
                    .filter(|finding| options.reports_transitive(finding))
                    .collect();
                create_vulnerability_summary_diagnostic(
                    dep,
                    &direct,
                    &transitive,
                    options.inline_mode,
                )
            }
            (None, _) if local => create_local_dependency_diagnostic(dep),
            _ => continue,
        };
        diagnostics.push(warning);
    }
    diagnostics
}

/// Create a diagnostic for an outdated dependency.
///
/// Takes the already-fetched `VersionInfo` to avoid an extra cache round-trip
/// (the caller in `create_diagnostics` looks the value up once and reuses it
/// for outdated, yanked, deprecated, and vulnerability checks).
fn create_outdated_diagnostic(
    dep: &Dependency,
    version_info: Option<&VersionInfo>,
) -> Option<Diagnostic> {
    let version_info = version_info?;

    match compare_versions(dep.effective_version(), version_info) {
        VersionStatus::UpdateAvailable(new_version) => Some(Diagnostic {
            range: Range {
                start: Position {
                    line: dep.version_span.line,
                    character: dep.version_span.line_start,
                },
                end: Position {
                    line: dep.version_span.line,
                    character: dep.version_span.line_end,
                },
            },
            severity: Some(DiagnosticSeverity::HINT),
            code: Some(NumberOrString::String("outdated".to_string())),
            source: Some("depsy".to_string()),
            message: format!(
                "Update available: {} -> {new_version}",
                dep.effective_version()
            ),
            related_information: None,
            tags: None,
            code_description: None,
            data: None,
        }),
        VersionStatus::UpToDate | VersionStatus::Unknown => None,
    }
}

/// Create a diagnostic for a local/path dependency
fn create_local_dependency_diagnostic(dep: &Dependency) -> Diagnostic {
    Diagnostic {
        range: Range {
            start: Position {
                line: dep.version_span.line,
                character: dep.version_span.line_start,
            },
            end: Position {
                line: dep.version_span.line,
                character: dep.version_span.line_end,
            },
        },
        severity: Some(DiagnosticSeverity::HINT),
        code: Some(NumberOrString::String("local".to_string())),
        source: Some("depsy".to_string()),
        message: "→ Local".to_string(),
        related_information: None,
        tags: None,
        code_description: None,
        data: None,
    }
}

// Zed trims each message before showing the first line inline. Preserve a
// visually blank first line without changing the severity or dropping details.
const HIDDEN_LINE: &str = "\u{200b}\n";

fn hide_first_line(details: &str) -> String {
    format!("{HIDDEN_LINE}{details}")
}

fn warning_message(mode: InlineMode, summary: &str, details: String) -> String {
    match mode {
        InlineMode::Full => details,
        InlineMode::Compact => format!("{summary}\n{details}"),
        InlineMode::Off => hide_first_line(&details),
    }
}

/// Create a diagnostic for a deprecated package
fn create_deprecation_diagnostic(
    dep: &Dependency,
    package: &str,
    version_info: &VersionInfo,
    inline: InlineMode,
) -> Diagnostic {
    let mut message =
        format!("The package '{package}' is deprecated. Consider migrating to an alternative.");

    if let Some(latest) = version_info.latest.as_deref() {
        message.push_str(&format!(
            " Latest version: {latest} (may not be deprecated)."
        ));
    }

    let mut related_info = Vec::new();

    if let Some(homepage) = &version_info.homepage {
        related_info.push(DiagnosticRelatedInformation {
            location: Location {
                uri: Url::parse(homepage).unwrap_or_else(|_| {
                    Url::parse("https://example.com").expect("Invalid fallback URL")
                }),
                range: Range::default(),
            },
            message: "Visit package homepage".to_string(),
        });
    }

    if let Some(repo) = &version_info.repository {
        related_info.push(DiagnosticRelatedInformation {
            location: Location {
                uri: Url::parse(repo).unwrap_or_else(|_| {
                    Url::parse("https://github.com").expect("Invalid fallback URL")
                }),
                range: Range::default(),
            },
            message: "View repository for migration guide".to_string(),
        });
    }

    Diagnostic {
        range: Range {
            start: Position {
                line: dep.version_span.line,
                character: dep.version_span.line_start,
            },
            end: Position {
                line: dep.version_span.line,
                character: dep.version_span.line_end,
            },
        },
        severity: Some(DiagnosticSeverity::WARNING),
        code: Some(NumberOrString::String("deprecated-package".to_string())),
        source: Some("depsy".to_string()),
        message: warning_message(inline, "⚠ Deprecated", message),
        related_information: if related_info.is_empty() {
            None
        } else {
            Some(related_info)
        },
        tags: None,
        code_description: None,
        data: None,
    }
}

/// Create a diagnostic for a yanked version
fn create_yanked_diagnostic(
    dep: &Dependency,
    version_info: &VersionInfo,
    file_type: FileType,
    inline: InlineMode,
) -> Diagnostic {
    let dep_name = &*dep.name;
    let dep_version = dep.effective_version();
    let has_custom_registry = dep.registry.is_some();

    let message = if has_custom_registry {
        // Alternative registry — omit registry name since fmt_registry_package_url
        // would incorrectly point to the default registry
        fmt::from_fn(|f| {
            write!(
                f,
                "The version '{dep_version}' of '{dep_name}' has been yanked and should not be used.",
            )?;
            if let Some(latest) = version_info.latest.as_deref() {
                write!(f, " Update to {latest}.")?;
            }
            Ok(())
        })
        .to_string()
    } else {
        let registry = file_type.registry_name();
        fmt::from_fn(|f| {
            write!(
                f,
                "The version '{dep_version}' of '{dep_name}' has been yanked from {registry} and should not be used.",
            )?;
            if let Some(latest) = version_info.latest.as_deref() {
                write!(f, " Update to {latest}.")?;
            }
            Ok(())
        })
        .to_string()
    };

    let mut related_info = Vec::new();

    // Only add registry package link for default registries
    if !has_custom_registry {
        let registry_url_str = file_type.fmt_registry_package_url(&dep.name).to_string();
        if let Ok(url) = Url::parse(&registry_url_str) {
            related_info.push(DiagnosticRelatedInformation {
                location: Location {
                    uri: url,
                    range: Range::default(),
                },
                message: format!("View package on {}", file_type.registry_name()),
            });
        }
    }

    if let Some(repo) = &version_info.repository {
        related_info.push(DiagnosticRelatedInformation {
            location: Location {
                uri: Url::parse(repo).unwrap_or_else(|_| {
                    Url::parse("https://github.com").expect("fallback URL is valid")
                }),
                range: Range::default(),
            },
            message: "View repository for more information".to_string(),
        });
    }

    // Use registry URL for code_description only for default registries
    let code_description_href = if has_custom_registry {
        version_info
            .repository
            .as_deref()
            .and_then(|r| Url::parse(r).ok())
    } else {
        let registry_url_str = file_type.fmt_registry_package_url(&dep.name).to_string();
        Url::parse(&registry_url_str).ok()
    };

    Diagnostic {
        range: Range {
            start: Position {
                line: dep.version_span.line,
                character: dep.version_span.line_start,
            },
            end: Position {
                line: dep.version_span.line,
                character: dep.version_span.line_end,
            },
        },
        severity: Some(DiagnosticSeverity::WARNING),
        code: Some(NumberOrString::String("yanked-version".to_string())),
        source: Some("depsy".to_string()),
        message: warning_message(inline, "⊘ Yanked", message),
        related_information: if related_info.is_empty() {
            None
        } else {
            Some(related_info)
        },
        tags: None,
        code_description: code_description_href.map(|href| CodeDescription { href }),
        data: None,
    }
}

/// Format a short summary of transitive vulnerabilities for display in a diagnostic message.
///
/// Lists up to three entries as `pkg@ver (ID)` and appends `+N more` when
/// there are additional entries.  Returns an empty string when `tv` is empty.
///
/// # Examples
///
/// ```
/// use depsy_lsp::providers::diagnostics::build_transitive_summary_message;
/// use depsy_lsp::registries::{TransitiveVuln, Vulnerability, VulnerabilitySeverity};
///
/// let tv = vec![TransitiveVuln {
///     package_name: "scheduler".to_string(),
///     package_version: "1.2.3".to_string(),
///     vulnerability: Vulnerability {
///         id: "CVE-1".to_string(),
///         severity: VulnerabilitySeverity::High,
///         description: "desc".to_string(),
///         url: None,
///         unmaintained: false,
///     },
/// }];
/// let refs: Vec<&_> = tv.iter().collect();
/// let msg = build_transitive_summary_message(&refs);
/// assert!(msg.contains("scheduler@1.2.3"));
/// assert!(msg.contains("CVE-1"));
/// assert!(msg.contains("1 transitive"));
/// ```
pub fn build_transitive_summary_message(tv: &[&TransitiveVuln]) -> String {
    if tv.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = tv
        .iter()
        .take(3)
        .map(|t| {
            let name = &t.package_name;
            let ver = &t.package_version;
            let id = &t.vulnerability.id;
            format!("{name}@{ver} ({id})")
        })
        .collect();
    if tv.len() > 3 {
        parts.push(format!("+{} more", tv.len() - 3));
    }
    let n = tv.len();
    format!("{n} transitive vuln(s): {}", parts.join(", "))
}

/// Create a summary diagnostic for multiple vulnerabilities
fn vulnerability_summary_message(
    direct: &[&Vulnerability],
    transitive: &[&TransitiveVuln],
    inline: InlineMode,
) -> String {
    match inline {
        InlineMode::Full => full_vulnerability_summary(direct, transitive),
        InlineMode::Compact => compact_vulnerability_summary(direct, transitive),
        InlineMode::Off => hide_first_line(&compact_vulnerability_summary(direct, transitive)),
    }
}

fn full_vulnerability_summary(direct: &[&Vulnerability], transitive: &[&TransitiveVuln]) -> String {
    if direct.is_empty() {
        return build_transitive_summary_message(transitive);
    }

    let count = direct.len();
    let noun = if count == 1 { "vuln" } else { "vulns" };
    let ids: Vec<_> = direct.iter().map(|v| v.id.as_str()).collect();
    let mut message = format!("⚠ {count} {noun}: {}", ids.join(", "));
    if !transitive.is_empty() {
        message.push_str(" — ");
        message.push_str(&build_transitive_summary_message(transitive));
    }
    message
}

fn compact_vulnerability_summary(
    direct: &[&Vulnerability],
    transitive: &[&TransitiveVuln],
) -> String {
    let count = direct.len() + transitive.len();
    let noun = if count == 1 { "vuln" } else { "vulns" };
    let mut message = format!("⚠ {count} {noun}");
    for vulnerability in direct {
        message.push_str("\nDirect: ");
        message.push_str(&vulnerability.id);
    }
    for finding in transitive {
        message.push_str(&format!(
            "\nTransitive: {}@{} ({})",
            finding.package_name, finding.package_version, finding.vulnerability.id,
        ));
    }
    message
}

fn create_vulnerability_summary_diagnostic(
    dep: &Dependency,
    vulns: &[&Vulnerability],
    transitive_vulns: &[&TransitiveVuln],
    inline: InlineMode,
) -> Diagnostic {
    let total_count = vulns.len() + transitive_vulns.len();

    // Use the highest severity among all vulnerabilities (direct + transitive)
    let severity_to_num = |s: &VulnerabilitySeverity| match s {
        VulnerabilitySeverity::Critical => 4,
        VulnerabilitySeverity::High => 3,
        VulnerabilitySeverity::Medium => 2,
        VulnerabilitySeverity::Low => 1,
    };
    let max_direct_sev = vulns
        .iter()
        .map(|v| &v.severity)
        .max_by_key(|s| severity_to_num(s))
        .unwrap_or(&VulnerabilitySeverity::Low);
    let max_transitive_sev = transitive_vulns
        .iter()
        .map(|t| &t.vulnerability.severity)
        .max_by_key(|s| severity_to_num(s));
    let max_severity = if vulns.is_empty() {
        max_transitive_sev.unwrap_or(&VulnerabilitySeverity::Low)
    } else {
        match max_transitive_sev {
            Some(ts) if severity_to_num(ts) > severity_to_num(max_direct_sev) => ts,
            _ => max_direct_sev,
        }
    };

    let diagnostic_severity = match max_severity {
        VulnerabilitySeverity::Critical | VulnerabilitySeverity::High => DiagnosticSeverity::ERROR,
        VulnerabilitySeverity::Medium => DiagnosticSeverity::WARNING,
        VulnerabilitySeverity::Low => DiagnosticSeverity::HINT,
    };

    let message = vulnerability_summary_message(vulns, transitive_vulns, inline);

    // Collect related information for direct vulnerabilities
    let related_info: Vec<_> = vulns
        .iter()
        .filter_map(|&vuln| {
            vuln.url.as_deref().map(|url| DiagnosticRelatedInformation {
                location: Location {
                    uri: Url::parse(url).unwrap_or_else(|_| {
                        Url::parse("https://osv.dev").expect("Invalid fallback URL")
                    }),
                    range: Range::default(),
                },
                message: format!(
                    "{}: {}",
                    vuln.id,
                    fmt_truncate_string(&vuln.description, 80)
                ),
            })
        })
        .collect();

    Diagnostic {
        range: Range {
            start: Position {
                line: dep.version_span.line,
                character: dep.version_span.line_start,
            },
            end: Position {
                line: dep.version_span.line,
                character: dep.version_span.line_end,
            },
        },
        severity: Some(diagnostic_severity),
        code: Some(NumberOrString::String(format!("{total_count}-vulns"))),
        source: Some("depsy-security".to_string()),
        message,
        related_information: (!related_info.is_empty()).then_some(related_info),
        tags: None,
        code_description: vulns.first().and_then(|v| {
            v.url
                .as_ref()
                .and_then(|url| Url::parse(url).ok().map(|href| CodeDescription { href }))
        }),
        data: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{MemoryCache, WriteCache};
    use crate::config::DeprecatedConfig;
    use crate::file_types::FileType;
    use crate::parsers::Span;
    use crate::registries::VersionInfo;
    use crate::vulnerabilities::cache::VulnCacheKey;
    use crate::vulnerabilities::osv::QueryResult;

    /// OSV results giving each of `deps` the same advisories.
    fn osv_results_for(
        deps: &[Dependency],
        vulnerabilities: Vec<Vulnerability>,
    ) -> VulnerabilityCache {
        let osv_results = VulnerabilityCache::with_ttl(3600);
        for dep in deps {
            osv_results.insert(
                VulnCacheKey::for_dependency(FileType::Cargo.to_ecosystem(), dep),
                QueryResult {
                    vulnerabilities: vulnerabilities.clone(),
                    deprecated: false,
                },
            );
        }
        osv_results
    }

    #[tokio::test]
    async fn npm_alias_reports_its_osv_result_without_a_registry_entry() {
        let alias = Dependency {
            resolved_version: Some("1.2.0".to_string()),
            ..create_test_dependency("foo", "npm:bar@^1.0.0", 0)
        };
        let osv_results = VulnerabilityCache::with_ttl(3600);
        osv_results.insert(
            VulnCacheKey::for_dependency(FileType::Npm.to_ecosystem(), &alias),
            QueryResult {
                vulnerabilities: vec![Vulnerability {
                    id: "GHSA-bar".to_string(),
                    severity: VulnerabilitySeverity::High,
                    description: "bar advisory".to_string(),
                    url: None,
                    unmaintained: false,
                }],
                deprecated: false,
            },
        );
        let transitive = hashbrown::HashMap::new();

        let diagnostics = create_diagnostics(
            std::slice::from_ref(&alias),
            &MemoryCache::new(),
            |name| format!("npm:{name}"),
            FileType::Npm,
            VulnSources {
                osv_results: &osv_results,
                transitive: &transitive,
            },
            DiagnosticOptions::default(),
        )
        .await;

        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].severity, Some(DiagnosticSeverity::ERROR));
    }

    #[tokio::test]
    async fn npm_tag_or_range_of_the_package_itself_is_checked_against_the_registry() {
        let deps = [
            create_test_dependency("lodash", "npm:^1.0.0", 0),
            create_test_dependency("lodash", "npm:2.0.0", 1),
            create_test_dependency("lodash", "npm:latest", 2),
        ];
        let cache = MemoryCache::new();
        cache
            .insert(
                "npm:lodash".to_string(),
                VersionInfo {
                    latest: Some("2.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("npm:{name}"),
            FileType::Npm,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let local = NumberOrString::String("local".to_string());
        assert!(
            diagnostics.iter().all(|d| d.code.as_ref() != Some(&local)),
            "{diagnostics:?}"
        );
        let on_line = |line: u32| -> Vec<&str> {
            diagnostics
                .iter()
                .filter(|d| d.range.start.line == line)
                .map(|d| d.message.as_str())
                .collect()
        };
        assert_eq!(on_line(0), ["Update available: npm:^1.0.0 -> 2.0.0"]);
        assert!(on_line(1).is_empty(), "{diagnostics:?}");
        // `latest` follows the newest release: nothing to update to.
        assert!(on_line(2).is_empty(), "{diagnostics:?}");
    }

    #[tokio::test]
    async fn npm_alias_is_compared_by_its_range_and_only_against_its_own_package() {
        let deps = [
            create_test_dependency("lodash", "npm:lodash@^4.0.0", 0),
            create_test_dependency("lodash", "npm:lodash@^3.0.0", 1),
            // The cached entry belongs to `lodash`, not to `other`.
            create_test_dependency("lodash", "npm:other@^1.0.0", 2),
        ];
        let cache = MemoryCache::new();
        cache
            .insert(
                "npm:lodash".to_string(),
                VersionInfo {
                    latest: Some("4.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("npm:{name}"),
            FileType::Npm,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let on_line = |line: u32| -> Vec<&str> {
            diagnostics
                .iter()
                .filter(|d| d.range.start.line == line)
                .map(|d| d.message.as_str())
                .collect()
        };
        assert!(on_line(0).is_empty(), "{diagnostics:?}");
        assert_eq!(on_line(1), ["Update available: npm:lodash@^3.0.0 -> 4.0.0"]);
        assert!(on_line(2).is_empty(), "{diagnostics:?}");
    }

    #[tokio::test]
    async fn npm_alias_deprecation_names_the_real_package() {
        let alias = Dependency {
            resolved_version: Some("1.2.0".to_string()),
            ..create_test_dependency("foo", "npm:bar@^1.0.0", 0)
        };
        let osv_results = VulnerabilityCache::with_ttl(3600);
        osv_results.insert(
            VulnCacheKey::for_dependency(FileType::Npm.to_ecosystem(), &alias),
            QueryResult {
                vulnerabilities: Vec::new(),
                deprecated: true,
            },
        );
        let transitive = hashbrown::HashMap::new();

        let diagnostics = create_diagnostics(
            std::slice::from_ref(&alias),
            &MemoryCache::new(),
            |name| format!("npm:{name}"),
            FileType::Npm,
            VulnSources {
                osv_results: &osv_results,
                transitive: &transitive,
            },
            DiagnosticOptions::default(),
        )
        .await;

        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert!(diagnostics[0].message.contains("'bar'"), "{diagnostics:?}");
    }

    fn create_test_dependency(name: &str, version: &str, line: u32) -> Dependency {
        Dependency {
            name: name.to_string(),
            version: version.to_string(),
            name_span: Span {
                line,
                line_start: 0,
                line_end: name.len() as u32,
            },
            version_span: Span {
                line,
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

    #[tokio::test]
    async fn test_create_diagnostic_outdated() {
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:serde".to_string(),
                VersionInfo {
                    latest: Some("2.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let deps = vec![create_test_dependency("serde", "1.0.0", 5)];
        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message.contains("2.0.0"));
        assert_eq!(diagnostics[0].severity, Some(DiagnosticSeverity::HINT));
    }

    #[tokio::test]
    async fn test_no_diagnostic_up_to_date() {
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:serde".to_string(),
                VersionInfo {
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let deps = vec![create_test_dependency("serde", "1.0.0", 5)];
        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        assert_eq!(diagnostics.len(), 0);
    }

    #[tokio::test]
    async fn test_no_diagnostic_no_cache() {
        let cache = MemoryCache::new();
        let deps = vec![create_test_dependency("unknown", "1.0.0", 5)];
        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        assert_eq!(diagnostics.len(), 0);
    }

    #[test]
    fn test_severity_filtering() {
        assert!(
            VulnerabilityReporting::AtLeast(VulnerabilitySeverity::Low).includes(&Vulnerability {
                severity: VulnerabilitySeverity::Critical,
                ..high_vulnerability()
            })
        );
        assert!(
            VulnerabilityReporting::AtLeast(VulnerabilitySeverity::Medium).includes(
                &Vulnerability {
                    severity: VulnerabilitySeverity::High,
                    ..high_vulnerability()
                }
            )
        );
        assert!(
            !VulnerabilityReporting::AtLeast(VulnerabilitySeverity::High).includes(
                &Vulnerability {
                    severity: VulnerabilitySeverity::Low,
                    ..high_vulnerability()
                }
            )
        );
        assert!(
            VulnerabilityReporting::AtLeast(VulnerabilitySeverity::Medium).includes(
                &Vulnerability {
                    severity: VulnerabilitySeverity::Medium,
                    ..high_vulnerability()
                }
            )
        );
    }

    #[test]
    fn inline_status_changes_only_the_first_line_of_package_warnings() {
        let dep = create_test_dependency("example", "1.0.0", 5);
        let info = VersionInfo {
            latest: Some("2.0.0".into()),
            ..Default::default()
        };
        let warnings = |mode| {
            [
                create_deprecation_diagnostic(&dep, &dep.name, &info, mode),
                create_yanked_diagnostic(&dep, &info, FileType::Cargo, mode),
            ]
        };
        for (mode, labels) in [
            (InlineMode::Compact, ["⚠ Deprecated", "⊘ Yanked"]),
            (InlineMode::Off, ["\u{200b}", "\u{200b}"]),
        ] {
            for ((mut actual, full), label) in warnings(mode)
                .into_iter()
                .zip(warnings(InlineMode::Full))
                .zip(labels)
            {
                let (first, rest) = actual.message.trim().split_once('\n').unwrap();
                assert_eq!(first, label);
                actual.message = rest.to_owned();
                assert_eq!(actual, full);
            }
        }
    }

    #[tokio::test]
    async fn test_deprecated_diagnostic() {
        let deps = vec![create_test_dependency("old-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:old-dep".to_string(),
                VersionInfo {
                    deprecated: true,
                    latest: Some("2.0.0".to_string()),
                    homepage: Some("https://example.com".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let deprecation_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .and_then(|c| match c {
                        NumberOrString::String(s) => Some(s.contains("deprecated")),
                        _ => None,
                    })
                    .unwrap_or(false)
            })
            .collect();

        assert_eq!(deprecation_diags.len(), 1);
        assert!(deprecation_diags[0].message.contains("deprecated"));
        assert_eq!(
            deprecation_diags[0].severity,
            Some(DiagnosticSeverity::WARNING)
        );
        assert!(deprecation_diags[0].related_information.is_some());
    }

    #[tokio::test]
    async fn test_no_deprecated_diagnostic_for_active() {
        let deps = vec![create_test_dependency("serde", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:serde".to_string(),
                VersionInfo {
                    deprecated: false,
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let deprecation_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .and_then(|c| match c {
                        NumberOrString::String(s) => Some(s.contains("deprecated")),
                        _ => None,
                    })
                    .unwrap_or(false)
            })
            .collect();

        assert_eq!(deprecation_diags.len(), 0);
    }

    #[tokio::test]
    async fn test_deprecated_with_vulnerabilities() {
        let deps = vec![create_test_dependency("vuln-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:vuln-dep".to_string(),
                VersionInfo {
                    deprecated: true,
                    ..Default::default()
                },
            )
            .await;

        let osv_results = osv_results_for(
            &deps,
            vec![Vulnerability {
                id: "CVE-2024-1234".to_string(),
                severity: VulnerabilitySeverity::High,
                description: "Test vulnerability".to_string(),
                url: None,
                unmaintained: false,
            }],
        );
        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &osv_results,
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let deprecation_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .and_then(|c| match c {
                        NumberOrString::String(s) => Some(s.contains("deprecated")),
                        _ => None,
                    })
                    .unwrap_or(false)
            })
            .collect();

        let vuln_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .and_then(|c| match c {
                        NumberOrString::String(s) => Some(s.starts_with("CVE")),
                        _ => None,
                    })
                    .unwrap_or(false)
            })
            .collect();

        assert_eq!(deprecation_diags.len(), 1);
        assert_eq!(
            vuln_diags.len(),
            0,
            "Deprecated packages should not show individual vulnerability diagnostics"
        );
    }

    #[tokio::test]
    async fn test_yanked_diagnostic() {
        let deps = vec![create_test_dependency("serde", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:serde".to_string(),
                VersionInfo {
                    yanked_versions: vec!["1.0.0".to_string()],
                    latest: Some("2.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let yanked_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .and_then(|c| match c {
                        NumberOrString::String(s) => Some(s.contains("yanked")),
                        _ => None,
                    })
                    .unwrap_or(false)
            })
            .collect();

        assert_eq!(yanked_diags.len(), 1);
        assert!(yanked_diags[0].message.contains("yanked"));
        assert_eq!(yanked_diags[0].severity, Some(DiagnosticSeverity::WARNING));
    }

    #[tokio::test]
    async fn test_no_yanked_diagnostic_for_non_yanked() {
        let deps = vec![create_test_dependency("serde", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:serde".to_string(),
                VersionInfo {
                    yanked_versions: vec!["0.9.0".to_string()],
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let yanked_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .and_then(|c| match c {
                        NumberOrString::String(s) => Some(s.contains("yanked")),
                        _ => None,
                    })
                    .unwrap_or(false)
            })
            .collect();

        assert_eq!(yanked_diags.len(), 0);
    }

    #[tokio::test]
    async fn test_yanked_priority_over_deprecated_diagnostic() {
        let deps = vec![create_test_dependency("serde", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:serde".to_string(),
                VersionInfo {
                    yanked_versions: vec!["1.0.0".to_string()],
                    deprecated: true,
                    latest: Some("2.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let yanked_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .and_then(|c| match c {
                        NumberOrString::String(s) => Some(s.contains("yanked")),
                        _ => None,
                    })
                    .unwrap_or(false)
            })
            .collect();

        let deprecated_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .and_then(|c| match c {
                        NumberOrString::String(s) => Some(s.contains("deprecated")),
                        _ => None,
                    })
                    .unwrap_or(false)
            })
            .collect();

        assert_eq!(yanked_diags.len(), 1, "Should show yanked diagnostic");
        assert_eq!(
            deprecated_diags.len(),
            0,
            "Yanked packages should not show deprecated diagnostic"
        );
    }

    #[tokio::test]
    async fn test_yanked_priority_over_vulnerabilities_diagnostic() {
        let deps = vec![create_test_dependency("serde", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:serde".to_string(),
                VersionInfo {
                    yanked_versions: vec!["1.0.0".to_string()],
                    latest: Some("2.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let osv_results = osv_results_for(
            &deps,
            vec![Vulnerability {
                id: "CVE-2024-1234".to_string(),
                severity: VulnerabilitySeverity::High,
                description: "Test vulnerability".to_string(),
                url: None,
                unmaintained: false,
            }],
        );
        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &osv_results,
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let yanked_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .and_then(|c| match c {
                        NumberOrString::String(s) => Some(s.contains("yanked")),
                        _ => None,
                    })
                    .unwrap_or(false)
            })
            .collect();

        let vuln_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .and_then(|c| match c {
                        NumberOrString::String(s) => Some(s.starts_with("CVE")),
                        _ => None,
                    })
                    .unwrap_or(false)
            })
            .collect();

        assert_eq!(yanked_diags.len(), 1, "Should show yanked diagnostic");
        assert_eq!(
            vuln_diags.len(),
            0,
            "Yanked packages should not show vulnerability diagnostics"
        );
    }

    #[tokio::test]
    async fn test_local_dependency_diagnostic() {
        let deps = vec![create_test_dependency("local-crate", "../local", 5)];
        let cache = MemoryCache::new();

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message.contains("Local"));
        assert_eq!(diagnostics[0].severity, Some(DiagnosticSeverity::HINT));
    }

    #[tokio::test]
    async fn test_local_source_dependency_ignores_the_cached_registry_version() {
        // Another manifest can cache a registry crate of the same name.
        let deps = vec![Dependency {
            local_source: true,
            ..create_test_dependency("foo", "1.0.0", 5)
        }];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:foo".to_string(),
                VersionInfo {
                    latest: Some("2.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message.contains("Local"));
        assert_eq!(diagnostics[0].severity, Some(DiagnosticSeverity::HINT));
    }

    #[tokio::test]
    async fn test_local_source_dependency_keeps_its_transitive_vulns() {
        let deps = vec![Dependency {
            local_source: true,
            ..create_test_dependency("foo", "0.3", 5)
        }];
        let doc_transitives = hashbrown::HashMap::from([(
            "foo".to_string(),
            vec![TransitiveVuln {
                package_name: "scheduler".into(),
                package_version: "1.2.3".into(),
                vulnerability: Vulnerability {
                    id: "CVE-1".into(),
                    severity: VulnerabilitySeverity::High,
                    description: "desc".into(),
                    url: None,
                    unmaintained: false,
                },
            }],
        )]);

        let diagnostics = create_diagnostics(
            &deps,
            &MemoryCache::new(),
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &doc_transitives,
            },
            DiagnosticOptions::default(),
        )
        .await;

        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0].message.contains("scheduler@1.2.3"),
            "got: {}",
            diagnostics[0].message
        );
        assert_eq!(diagnostics[0].severity, Some(DiagnosticSeverity::ERROR));
    }

    #[tokio::test]
    async fn test_vulnerability_summary_diagnostic() {
        let deps = vec![create_test_dependency("vuln-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:vuln-dep".to_string(),
                VersionInfo {
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let osv_results = osv_results_for(
            &deps,
            vec![
                Vulnerability {
                    id: "CVE-2024-1234".to_string(),
                    severity: VulnerabilitySeverity::High,
                    description: "High severity vulnerability".to_string(),
                    url: Some("https://osv.dev/CVE-2024-1234".to_string()),
                    unmaintained: false,
                },
                Vulnerability {
                    id: "CVE-2024-5678".to_string(),
                    severity: VulnerabilitySeverity::Medium,
                    description: "Medium severity vulnerability".to_string(),
                    url: None,
                    unmaintained: false,
                },
            ],
        );
        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &osv_results,
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let vuln_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .is_some_and(|c| matches!(c, NumberOrString::String(s) if s.contains("vulns")))
            })
            .collect();

        assert_eq!(vuln_diags.len(), 1);
        assert!(vuln_diags[0].message.starts_with("⚠ 2 vulns: "));
        assert!(vuln_diags[0].message.contains("CVE-2024-5678"));
        assert_eq!(vuln_diags[0].severity, Some(DiagnosticSeverity::ERROR));
        assert!(vuln_diags[0].related_information.is_some());
    }

    #[tokio::test]
    async fn test_vulnerability_severity_filtering() {
        let deps = vec![create_test_dependency("vuln-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:vuln-dep".to_string(),
                VersionInfo {
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let osv_results = osv_results_for(
            &deps,
            vec![
                Vulnerability {
                    id: "CVE-2024-LOW".to_string(),
                    severity: VulnerabilitySeverity::Low,
                    description: "Low severity".to_string(),
                    url: None,
                    unmaintained: false,
                },
                Vulnerability {
                    id: "CVE-2024-HIGH".to_string(),
                    severity: VulnerabilitySeverity::High,
                    description: "High severity".to_string(),
                    url: None,
                    unmaintained: false,
                },
            ],
        );
        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &osv_results,
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions {
                vulnerabilities: VulnerabilityReporting::AtLeast(VulnerabilitySeverity::High),
                ..Default::default()
            },
        )
        .await;

        let vuln_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .is_some_and(|c| matches!(c, NumberOrString::String(s) if s.contains("vulns")))
            })
            .collect();

        assert_eq!(vuln_diags.len(), 1);
        assert!(vuln_diags[0].message.contains("1 vuln"));
    }

    #[tokio::test]
    async fn test_deprecation_diagnostic_with_repository() {
        let deps = vec![create_test_dependency("old-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:old-dep".to_string(),
                VersionInfo {
                    deprecated: true,
                    latest: Some("2.0.0".to_string()),
                    repository: Some("https://github.com/user/old-dep".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let deprecation_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code.as_ref().is_some_and(
                    |c| matches!(c, NumberOrString::String(s) if s.contains("deprecated")),
                )
            })
            .collect();

        assert_eq!(deprecation_diags.len(), 1);
        assert!(deprecation_diags[0].related_information.is_some());
        let related = deprecation_diags[0].related_information.as_ref().unwrap();
        assert!(!related.is_empty());
    }

    #[tokio::test]
    async fn test_yanked_diagnostic_with_repository() {
        let deps = vec![create_test_dependency("serde", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:serde".to_string(),
                VersionInfo {
                    yanked_versions: vec!["1.0.0".to_string()],
                    latest: Some("2.0.0".to_string()),
                    repository: Some("https://github.com/serde-rs/serde".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let yanked_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .is_some_and(|c| matches!(c, NumberOrString::String(s) if s.contains("yanked")))
            })
            .collect();

        assert_eq!(yanked_diags.len(), 1);
        assert!(yanked_diags[0].related_information.is_some());
        let related = yanked_diags[0].related_information.as_ref().unwrap();
        assert_eq!(related.len(), 2);
    }

    #[test]
    fn test_build_transitive_summary_message_formats_correctly() {
        let tvs = [crate::registries::TransitiveVuln {
            package_name: "scheduler".to_string(),
            package_version: "1.2.3".to_string(),
            vulnerability: crate::registries::Vulnerability {
                id: "CVE-1".to_string(),
                severity: crate::registries::VulnerabilitySeverity::High,
                description: "x".to_string(),
                url: None,
                unmaintained: false,
            },
        }];
        let refs: Vec<&_> = tvs.iter().collect();
        let msg = build_transitive_summary_message(&refs);
        assert!(msg.contains("scheduler@1.2.3"));
        assert!(msg.contains("CVE-1"));
        assert!(msg.contains("1 transitive"));
    }

    #[test]
    fn inline_modes_preserve_direct_and_transitive_findings() {
        let dep = create_test_dependency("example", "1.0.0", 1);
        let direct = Vulnerability {
            id: "DIRECT-1".into(),
            ..high_vulnerability()
        };
        let transitive = TransitiveVuln {
            package_name: "scheduler".into(),
            package_version: "1.2.3".into(),
            vulnerability: Vulnerability {
                id: "CVE-1".into(),
                ..high_vulnerability()
            },
        };
        let refs = [&transitive];
        let mixed =
            create_vulnerability_summary_diagnostic(&dep, &[&direct], &refs, InlineMode::Compact);
        assert_eq!(
            mixed.message,
            "⚠ 2 vulns\nDirect: DIRECT-1\nTransitive: scheduler@1.2.3 (CVE-1)"
        );
        let indirect =
            create_vulnerability_summary_diagnostic(&dep, &[], &refs, InlineMode::Compact);
        assert_eq!(indirect.message.lines().next(), Some("⚠ 1 vuln"));
        let full =
            create_vulnerability_summary_diagnostic(&dep, &[&direct], &refs, InlineMode::Full);
        assert!(
            full.message
                .starts_with("⚠ 1 vuln: DIRECT-1 — 1 transitive")
        );
        assert_eq!(full.severity, mixed.severity);
        assert_eq!(full.code, mixed.code);
        let mut off =
            create_vulnerability_summary_diagnostic(&dep, &[&direct], &refs, InlineMode::Off);
        let (first, details) = off.message.trim().split_once('\n').unwrap();
        assert_eq!(first, "\u{200b}");
        assert_eq!(details, mixed.message);
        off.message = details.to_owned();
        assert_eq!(off, mixed);
    }

    #[test]
    fn test_build_transitive_summary_message_truncates_after_three() {
        let mk = |name: &str, id: &str| crate::registries::TransitiveVuln {
            package_name: name.to_string(),
            package_version: "1.0.0".to_string(),
            vulnerability: crate::registries::Vulnerability {
                id: id.to_string(),
                severity: crate::registries::VulnerabilitySeverity::Low,
                description: "x".to_string(),
                url: None,
                unmaintained: false,
            },
        };
        let tvs = [
            mk("a", "X1"),
            mk("b", "X2"),
            mk("c", "X3"),
            mk("d", "X4"),
            mk("e", "X5"),
        ];
        let refs: Vec<&_> = tvs.iter().collect();
        let msg = build_transitive_summary_message(&refs);
        assert!(msg.contains("+2 more"));
    }

    #[test]
    fn test_build_transitive_summary_message_empty() {
        let msg = build_transitive_summary_message(&[]);
        assert_eq!(msg, "");
    }

    #[tokio::test]
    async fn test_vulnerability_low_severity_hint() {
        let deps = vec![create_test_dependency("vuln-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:vuln-dep".to_string(),
                VersionInfo {
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let osv_results = osv_results_for(
            &deps,
            vec![Vulnerability {
                id: "CVE-2024-LOW".to_string(),
                severity: VulnerabilitySeverity::Low,
                description: "Low severity".to_string(),
                url: None,
                unmaintained: false,
            }],
        );
        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &osv_results,
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let vuln_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .is_some_and(|c| matches!(c, NumberOrString::String(s) if s.contains("vulns")))
            })
            .collect();

        assert_eq!(vuln_diags.len(), 1);
        assert_eq!(vuln_diags[0].severity, Some(DiagnosticSeverity::HINT));
    }

    #[tokio::test]
    async fn test_vulnerability_medium_severity_warning() {
        let deps = vec![create_test_dependency("vuln-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:vuln-dep".to_string(),
                VersionInfo {
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let osv_results = osv_results_for(
            &deps,
            vec![Vulnerability {
                id: "CVE-2024-MED".to_string(),
                severity: VulnerabilitySeverity::Medium,
                description: "Medium severity".to_string(),
                url: None,
                unmaintained: false,
            }],
        );
        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &osv_results,
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let vuln_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .is_some_and(|c| matches!(c, NumberOrString::String(s) if s.contains("vulns")))
            })
            .collect();

        assert_eq!(vuln_diags.len(), 1);
        assert_eq!(vuln_diags[0].severity, Some(DiagnosticSeverity::WARNING));
    }

    #[tokio::test]
    async fn test_vulnerability_critical_severity_error() {
        let deps = vec![create_test_dependency("vuln-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:vuln-dep".to_string(),
                VersionInfo {
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let osv_results = osv_results_for(
            &deps,
            vec![Vulnerability {
                id: "CVE-2024-CRIT".to_string(),
                severity: VulnerabilitySeverity::Critical,
                description: "Critical severity".to_string(),
                url: None,
                unmaintained: false,
            }],
        );
        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &osv_results,
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let vuln_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .is_some_and(|c| matches!(c, NumberOrString::String(s) if s.contains("vulns")))
            })
            .collect();

        assert_eq!(vuln_diags.len(), 1);
        assert_eq!(vuln_diags[0].severity, Some(DiagnosticSeverity::ERROR));
    }

    #[tokio::test]
    async fn test_yanked_diagnostic_uses_registry_name_npm() {
        let deps = vec![create_test_dependency("lodash", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:lodash".to_string(),
                VersionInfo {
                    yanked_versions: vec!["1.0.0".to_string()],
                    latest: Some("4.17.21".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Npm,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await;

        let yanked_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .is_some_and(|c| matches!(c, NumberOrString::String(s) if s.contains("yanked")))
            })
            .collect();

        assert_eq!(yanked_diags.len(), 1);
        // Must reference npm, NOT crates.io
        assert!(
            yanked_diags[0].message.contains("npm"),
            "Yanked diagnostic should reference 'npm', got: {}",
            yanked_diags[0].message
        );
        assert!(
            !yanked_diags[0].message.contains("crates.io"),
            "Yanked diagnostic should NOT reference 'crates.io' for npm packages"
        );
    }

    #[tokio::test]
    async fn test_diagnostic_fires_on_transitive_only_vulns() {
        use crate::registries::{
            TransitiveVuln, VersionInfo, Vulnerability, VulnerabilitySeverity,
        };

        let deps = vec![create_test_dependency("my-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:my-dep".to_string(),
                VersionInfo {
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        // Transitive vulns are now stored per-document, not in version_cache.
        let mut doc_transitives: hashbrown::HashMap<String, Vec<TransitiveVuln>> =
            hashbrown::HashMap::new();
        doc_transitives.insert(
            "my-dep".to_string(),
            vec![TransitiveVuln {
                package_name: "scheduler".into(),
                package_version: "1.2.3".into(),
                vulnerability: Vulnerability {
                    id: "CVE-1".into(),
                    severity: VulnerabilitySeverity::High,
                    description: "desc".into(),
                    url: None,
                    unmaintained: false,
                },
            }],
        );

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &doc_transitives,
            },
            DiagnosticOptions::default(),
        )
        .await;

        let vuln_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .is_some_and(|c| matches!(c, NumberOrString::String(s) if s.contains("vulns")))
            })
            .collect();

        assert_eq!(
            vuln_diags.len(),
            1,
            "Should emit diagnostic for transitive-only vulns"
        );
        assert!(
            vuln_diags[0].message.contains("transitive"),
            "Message should contain 'transitive', got: {}",
            vuln_diags[0].message
        );
        assert!(
            vuln_diags[0].message.contains("scheduler@1.2.3"),
            "Message should contain 'scheduler@1.2.3', got: {}",
            vuln_diags[0].message
        );
        assert_eq!(vuln_diags[0].severity, Some(DiagnosticSeverity::ERROR));
    }

    #[tokio::test]
    async fn disabling_vulnerability_diagnostics_keeps_version_and_local_diagnostics() {
        let deps = [
            create_test_dependency("registry-dep", "1.0.0", 1),
            Dependency {
                local_source: true,
                ..create_test_dependency("local-dep", "1.0.0", 2)
            },
        ];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:registry-dep".to_owned(),
                VersionInfo {
                    latest: Some("2.0.0".into()),
                    vulnerabilities: vec![high_vulnerability()],
                    ..Default::default()
                },
            )
            .await;

        let transitive = deps
            .iter()
            .map(|dep| {
                (
                    dep.name.clone(),
                    vec![TransitiveVuln {
                        package_name: "scheduler".into(),
                        package_version: "1.2.3".into(),
                        vulnerability: high_vulnerability(),
                    }],
                )
            })
            .collect();
        let osv_results = VulnerabilityCache::with_ttl(3600);
        let sources = VulnSources {
            osv_results: &osv_results,
            transitive: &transitive,
        };
        let build = |vulnerabilities| {
            create_diagnostics(
                &deps,
                &cache,
                |name| format!("test:{name}"),
                FileType::Cargo,
                sources,
                DiagnosticOptions {
                    vulnerabilities,
                    ..Default::default()
                },
            )
        };
        let visible = build(VulnerabilityReporting::default()).await;
        assert_eq!(visible.len(), 3);
        assert!(visible[1].message.contains("scheduler@1.2.3"));
        assert!(visible[2].message.contains("scheduler@1.2.3"));

        let hidden = build(VulnerabilityReporting::Hidden).await;
        assert_eq!(hidden.len(), 2);
        assert_eq!(hidden[0], visible[0]);
        assert_eq!(hidden[1].message, "→ Local");
    }

    #[tokio::test]
    async fn test_transitive_vulns_respect_min_severity() {
        let deps = vec![create_test_dependency("my-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:my-dep".to_string(),
                VersionInfo {
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;

        let mut doc_transitives: hashbrown::HashMap<String, Vec<TransitiveVuln>> =
            hashbrown::HashMap::new();
        doc_transitives.insert(
            "my-dep".to_string(),
            vec![
                TransitiveVuln {
                    package_name: "low-pkg".into(),
                    package_version: "1.0".into(),
                    vulnerability: Vulnerability {
                        id: "LOW-1".into(),
                        severity: VulnerabilitySeverity::Low,
                        description: "low".into(),
                        url: None,
                        unmaintained: false,
                    },
                },
                TransitiveVuln {
                    package_name: "high-pkg".into(),
                    package_version: "2.0".into(),
                    vulnerability: Vulnerability {
                        id: "HIGH-1".into(),
                        severity: VulnerabilitySeverity::High,
                        description: "high".into(),
                        url: None,
                        unmaintained: false,
                    },
                },
            ],
        );

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &doc_transitives,
            },
            DiagnosticOptions {
                vulnerabilities: VulnerabilityReporting::AtLeast(VulnerabilitySeverity::High),
                ..Default::default()
            },
        )
        .await;

        let vuln_diags: Vec<_> = diagnostics
            .iter()
            .filter(|d| {
                d.code
                    .as_ref()
                    .is_some_and(|c| matches!(c, NumberOrString::String(s) if s.contains("vulns")))
            })
            .collect();

        assert_eq!(
            vuln_diags.len(),
            1,
            "Should emit exactly one diagnostic for the high-severity transitive vuln"
        );
        assert!(
            vuln_diags[0].message.contains("HIGH-1"),
            "Message should contain HIGH-1, got: {}",
            vuln_diags[0].message
        );
        assert!(
            !vuln_diags[0].message.contains("LOW-1"),
            "Message should NOT contain LOW-1 when min_severity=High, got: {}",
            vuln_diags[0].message
        );
    }

    #[tokio::test]
    async fn test_diagnostic_skipped_for_ignored_package() {
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:lodash".to_string(),
                VersionInfo {
                    latest: Some("2.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;
        let deps = vec![create_test_dependency("lodash", "1.0.0", 5)];
        let ignored = vec!["lodash".to_string()];

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions {
                ignored: &ignored,
                ..Default::default()
            },
        )
        .await;

        assert!(
            diagnostics.is_empty(),
            "ignored package should not produce diagnostics"
        );
    }

    #[tokio::test]
    async fn test_diagnostic_skipped_for_wildcard_match() {
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:@internal/utils".to_string(),
                VersionInfo {
                    latest: Some("2.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;
        let deps = vec![create_test_dependency("@internal/utils", "1.0.0", 5)];
        let ignored = vec!["@internal/*".to_string()];

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions {
                ignored: &ignored,
                ..Default::default()
            },
        )
        .await;

        assert!(
            diagnostics.is_empty(),
            "wildcard-matched package should not produce diagnostics"
        );
    }

    #[tokio::test]
    async fn test_diagnostic_emitted_when_not_ignored() {
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:react".to_string(),
                VersionInfo {
                    latest: Some("18.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;
        let deps = vec![create_test_dependency("react", "17.0.0", 5)];
        let ignored = vec!["lodash".to_string()];

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions {
                ignored: &ignored,
                ..Default::default()
            },
        )
        .await;

        assert_eq!(
            diagnostics.len(),
            1,
            "non-ignored package should produce diagnostic"
        );
    }

    /// Diagnostics for one deprecated crate `fxhash` with the given advisories
    async fn deprecated_crate_diagnostics(
        vulnerabilities: Vec<Vulnerability>,
        deprecated: &DeprecatedConfig,
    ) -> Vec<Diagnostic> {
        let deps = vec![create_test_dependency("fxhash", "0.2.1", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:fxhash".to_string(),
                VersionInfo {
                    deprecated: true,
                    ..Default::default()
                },
            )
            .await;

        create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &osv_results_for(&deps, vulnerabilities),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions {
                ignored: &[],
                deprecated: deprecated.diagnostics(),
                ..Default::default()
            },
        )
        .await
    }

    fn high_vulnerability() -> Vulnerability {
        Vulnerability {
            id: "CVE-2026-0001".to_string(),
            severity: VulnerabilitySeverity::High,
            description: "remote code execution".to_string(),
            url: None,
            unmaintained: false,
        }
    }

    fn has_code(diagnostics: &[Diagnostic], code: &str) -> bool {
        diagnostics
            .iter()
            .any(|d| d.code == Some(NumberOrString::String(code.to_string())))
    }

    #[tokio::test]
    async fn allowed_deprecated_package_shows_its_vulnerabilities_instead() {
        let deprecated = DeprecatedConfig {
            allow: vec!["fx*".to_string()],
            ..Default::default()
        };

        let diagnostics =
            deprecated_crate_diagnostics(vec![high_vulnerability()], &deprecated).await;

        assert!(
            !has_code(&diagnostics, "deprecated-package"),
            "{diagnostics:?}"
        );
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].severity, Some(DiagnosticSeverity::ERROR));
    }

    #[tokio::test]
    async fn deprecation_diagnostics_can_be_turned_off_for_every_package() {
        let deprecated = DeprecatedConfig {
            show_diagnostics: false,
            ..Default::default()
        };

        let diagnostics = deprecated_crate_diagnostics(Vec::new(), &deprecated).await;

        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    #[tokio::test]
    async fn hiding_deprecation_in_hints_keeps_the_diagnostic() {
        let deprecated = DeprecatedConfig {
            show_in_hints: false,
            ..Default::default()
        };

        let diagnostics = deprecated_crate_diagnostics(Vec::new(), &deprecated).await;

        assert!(
            has_code(&diagnostics, "deprecated-package"),
            "{diagnostics:?}"
        );
    }

    #[tokio::test]
    async fn npm_alias_deprecation_is_allowed_by_declared_or_real_name() {
        let alias = Dependency {
            resolved_version: Some("1.2.0".to_string()),
            ..create_test_dependency("foo", "npm:bar@^1.0.0", 0)
        };
        let osv_results = VulnerabilityCache::with_ttl(3600);
        osv_results.insert(
            VulnCacheKey::for_dependency(FileType::Npm.to_ecosystem(), &alias),
            QueryResult {
                vulnerabilities: Vec::new(),
                deprecated: true,
            },
        );
        let transitive = hashbrown::HashMap::new();

        for name in ["foo", "bar"] {
            let deprecated = DeprecatedConfig {
                allow: vec![name.to_string()],
                ..Default::default()
            };
            let diagnostics = create_diagnostics(
                std::slice::from_ref(&alias),
                &MemoryCache::new(),
                |name| format!("npm:{name}"),
                FileType::Npm,
                VulnSources {
                    osv_results: &osv_results,
                    transitive: &transitive,
                },
                DiagnosticOptions {
                    ignored: &[],
                    deprecated: deprecated.diagnostics(),
                    ..Default::default()
                },
            )
            .await;

            assert!(diagnostics.is_empty(), "allow {name}: {diagnostics:?}");
        }
    }

    #[tokio::test]
    async fn yanked_version_is_reported_even_when_its_deprecation_is_allowed() {
        let deprecated = DeprecatedConfig {
            allow: vec!["fxhash".to_string()],
            ..Default::default()
        };
        let deps = vec![create_test_dependency("fxhash", "0.2.1", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:fxhash".to_string(),
                VersionInfo {
                    deprecated: true,
                    yanked_versions: vec!["0.2.1".to_string()],
                    ..Default::default()
                },
            )
            .await;

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &osv_results_for(&deps, Vec::new()),
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions {
                ignored: &[],
                deprecated: deprecated.diagnostics(),
                ..Default::default()
            },
        )
        .await;

        assert!(has_code(&diagnostics, "yanked-version"));
        assert!(!has_code(&diagnostics, "deprecated-package"));
    }

    #[tokio::test]
    async fn allowed_deprecated_package_drops_its_unmaintained_advisory() {
        let deprecated = DeprecatedConfig {
            allow: vec!["fxhash".to_string()],
            ..Default::default()
        };
        let unmaintained = Vulnerability {
            id: "RUSTSEC-2025-0057".to_string(),
            unmaintained: true,
            ..high_vulnerability()
        };

        let diagnostics =
            deprecated_crate_diagnostics(vec![unmaintained, high_vulnerability()], &deprecated)
                .await;

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].message, "⚠ 1 vuln: CVE-2026-0001");
    }

    #[tokio::test]
    async fn allowed_transitive_package_drops_its_unmaintained_advisory() {
        let deps = vec![create_test_dependency("my-dep", "1.0.0", 5)];
        let cache = MemoryCache::new();
        cache
            .insert(
                "test:my-dep".to_string(),
                VersionInfo {
                    latest: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            )
            .await;
        let transitive_vuln = |package: &str, vulnerability: Vulnerability| TransitiveVuln {
            package_name: package.to_string(),
            package_version: "0.2.1".to_string(),
            vulnerability,
        };
        let mut transitive = hashbrown::HashMap::new();
        transitive.insert(
            "my-dep".to_string(),
            vec![
                transitive_vuln(
                    "fxhash",
                    Vulnerability {
                        id: "RUSTSEC-2025-0057".to_string(),
                        unmaintained: true,
                        ..high_vulnerability()
                    },
                ),
                transitive_vuln("fxhash", high_vulnerability()),
            ],
        );
        let deprecated = DeprecatedConfig {
            allow: vec!["fxhash".to_string()],
            ..Default::default()
        };

        let diagnostics = create_diagnostics(
            &deps,
            &cache,
            |name| format!("test:{name}"),
            FileType::Cargo,
            VulnSources {
                osv_results: &VulnerabilityCache::with_ttl(3600),
                transitive: &transitive,
            },
            DiagnosticOptions {
                ignored: &[],
                deprecated: deprecated.diagnostics(),
                ..Default::default()
            },
        )
        .await;

        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0].message.contains("CVE-2026-0001"),
            "{}",
            diagnostics[0].message
        );
        assert!(
            !diagnostics[0].message.contains("RUSTSEC-2025-0057"),
            "{}",
            diagnostics[0].message
        );
    }
}
