//! Configuration management for Depsy LSP

use std::time::Duration;

use hashbrown::HashMap;
use serde::{Deserialize, Deserializer};

use crate::parsers::Dependency;
use crate::vulnerabilities::{Ecosystem, npm_alias_package};

/// Default cache TTL (1 hour)
const DEFAULT_CACHE_TTL_SECS: u64 = 3600;

/// Lowest accepted cache TTL (1 minute)
///
/// Expired data is fetched again by the 10-second background refresh, and update code actions need
/// live data, so a TTL close to zero would refetch open packages constantly and offer no updates.
const MIN_CACHE_TTL_SECS: u64 = 60;

/// Highest accepted cache TTL (10 years)
const MAX_CACHE_TTL_SECS: u64 = crate::cache::MAX_TTL.as_secs();

/// Default vulnerability cache TTL (6 hours)
const DEFAULT_VULN_CACHE_TTL_SECS: u64 = 6 * 3600;

/// LSP configuration
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    /// Inlay hints configuration
    pub inlay_hints: InlayHintsConfig,
    /// Diagnostics configuration
    pub diagnostics: DiagnosticsConfig,
    /// Cache configuration
    pub cache: CacheConfig,
    /// RustSec advisory cache configuration (issue #237)
    pub advisory_cache: AdvisoryCacheConfig,
    /// Security/vulnerability configuration
    pub security: SecurityConfig,
    /// Deprecated package warnings configuration (issue #431)
    pub deprecated: DeprecatedConfig,
    /// Packages to ignore (glob patterns)
    #[serde(default)]
    pub ignore: Vec<String>,
    /// Package registries configuration
    #[serde(default)]
    pub registries: RegistriesConfig,
}

/// Inlay hints configuration
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct InlayHintsConfig {
    /// Enable inlay hints
    pub enabled: bool,
    /// Show hints for up-to-date packages
    pub show_up_to_date: bool,
    /// Include distinct stable major, minor and patch targets in npm hints.
    pub show_version_breakdown: bool,
}

impl Default for InlayHintsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            show_up_to_date: true,
            show_version_breakdown: false,
        }
    }
}

/// How dependency warnings appear at the end of a line in Zed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InlineMode {
    Compact,
    Off,
    #[default]
    Full,
}

// Use the default mode for invalid values so one typo does not reset the rest
// of the initialization options to their defaults.
impl<'de> Deserialize<'de> for InlineMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(match value.as_str() {
            Some("compact") => Self::Compact,
            Some("off") => Self::Off,
            _ => Self::Full,
        })
    }
}

/// Diagnostics configuration
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DiagnosticsConfig {
    /// Enable diagnostics
    pub enabled: bool,
    /// Presentation of dependency warnings in the editor.
    pub inline: InlineMode,
}

impl Default for DiagnosticsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            inline: InlineMode::Full,
        }
    }
}

/// Default debounce delay for did_change notifications (200ms)
const DEFAULT_DEBOUNCE_MS: u64 = 200;

/// Cache configuration
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CacheConfig {
    /// Cache TTL in seconds
    #[serde(deserialize_with = "saturating_secs")]
    pub ttl_secs: u64,
    /// Debounce delay for did_change notifications in milliseconds
    pub debounce_ms: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            ttl_secs: DEFAULT_CACHE_TTL_SECS,
            debounce_ms: DEFAULT_DEBOUNCE_MS,
        }
    }
}

/// Reads any JSON number as whole seconds, so that a value `u64` cannot hold reaches the clamp in
/// [`CacheConfig::ttl`] instead of failing the parse and resetting every setting
///
/// The float cast saturates: negative values give 0, too large ones `u64::MAX`, fractions are
/// dropped. Its precision loss only starts far above the highest accepted TTL.
fn saturating_secs<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    f64::deserialize(deserializer).map(|secs| secs as u64)
}

impl CacheConfig {
    /// Version cache TTL, with `ttl_secs` clamped to the accepted range
    pub fn ttl(&self) -> Duration {
        Duration::from_secs(self.ttl_secs.clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS))
    }
}

/// Configuration for the RustSec advisory cache (issue #237).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AdvisoryCacheConfig {
    /// Enable the cache. Disabled => NullAdvisoryCache (every call hits HTTP).
    pub enabled: bool,
    /// Positive cache TTL in seconds.
    pub ttl_secs: u64,
    /// Negative cache TTL in seconds (used for OSV 404 responses).
    pub negative_ttl_secs: u64,
    /// Optional override for the SQLite database path.
    pub db_path: Option<std::path::PathBuf>,
}

impl Default for AdvisoryCacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ttl_secs: 86_400,
            negative_ttl_secs: 3_600,
            db_path: None,
        }
    }
}

/// Security/vulnerability scanning configuration
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Enable vulnerability scanning
    pub enabled: bool,
    /// Show vulnerabilities in inlay hints
    pub show_in_hints: bool,
    /// Show vulnerabilities as diagnostics
    pub show_diagnostics: bool,
    /// Minimum severity level to display ("low", "medium", "high", "critical")
    pub min_severity: String,
    /// Vulnerability cache TTL in seconds (default: 6 hours)
    pub cache_ttl_secs: u64,
}

/// Deprecated package warnings configuration
///
/// Deprecation comes from the registry, or for crates from a RustSec "unmaintained" advisory.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DeprecatedConfig {
    /// Show deprecated packages in inlay hints
    pub show_in_hints: bool,
    /// Show deprecated packages as diagnostics
    pub show_diagnostics: bool,
    /// Packages whose deprecation is accepted (same patterns as `ignore`)
    ///
    /// Each pattern is matched against the declared name or, for an npm alias, the target package.
    pub allow: Vec<String>,
}

impl Default for DeprecatedConfig {
    fn default() -> Self {
        Self {
            show_in_hints: true,
            show_diagnostics: true,
            allow: Vec::new(),
        }
    }
}

impl DeprecatedConfig {
    /// Deprecation rule applied to inlay hints
    pub fn hints(&self) -> DeprecatedFilter<'_> {
        DeprecatedFilter {
            show: self.show_in_hints,
            allow: &self.allow,
        }
    }

    /// Deprecation rule applied to diagnostics
    pub fn diagnostics(&self) -> DeprecatedFilter<'_> {
        DeprecatedFilter {
            show: self.show_diagnostics,
            allow: &self.allow,
        }
    }
}

/// Deprecation rule for one surface, inlay hints or diagnostics
#[derive(Debug, Clone, Copy)]
pub struct DeprecatedFilter<'a> {
    show: bool,
    allow: &'a [String],
}

impl Default for DeprecatedFilter<'_> {
    fn default() -> Self {
        Self {
            show: true,
            allow: &[],
        }
    }
}

impl DeprecatedFilter<'_> {
    /// Returns true if the deprecation of the package named `package` must not be shown
    pub fn hides(&self, package: &str) -> bool {
        !self.show || is_package_ignored(package, self.allow)
    }

    /// Returns true if the deprecation of a manifest dependency must not be shown
    ///
    /// An npm alias is hidden when either its declared name or its target package is allowed.
    pub fn hides_dependency(&self, dep: &Dependency, ecosystem: Ecosystem) -> bool {
        self.hides(&dep.name) || npm_alias_package(ecosystem, dep).is_some_and(|p| self.hides(p))
    }
}

/// Authentication configuration for a registry.
///
/// Currently supports reading tokens from environment variables.
/// Tokens should NEVER be stored directly in LSP settings.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct AuthConfig {
    /// Authentication type: "env" for environment variable
    #[serde(rename = "type", default)]
    pub auth_type: String,
    /// Environment variable name containing the token
    #[serde(default)]
    pub variable: String,
}

impl AuthConfig {
    /// Read token from the configured source.
    ///
    /// Currently only supports environment variables.
    /// Returns `None` if the auth type is unsupported or the variable is not set.
    pub fn get_token(&self) -> Option<String> {
        match self.auth_type.as_str() {
            "env" => std::env::var(&self.variable).ok(),
            _ => None,
        }
    }

    /// Check if authentication is configured.
    pub fn is_configured(&self) -> bool {
        self.auth_type == "env" && !self.variable.is_empty()
    }
}

/// URL of the public npm registry
pub const DEFAULT_NPM_REGISTRY_URL: &str = "https://registry.npmjs.org";

/// URL of Maven Central
pub const DEFAULT_MAVEN_REGISTRY_URL: &str = "https://repo1.maven.org/maven2";

/// Configuration for a scoped npm registry
#[derive(Debug, Clone, Deserialize, Default)]
pub struct NpmScopedConfig {
    /// Registry URL for this scope
    #[serde(default)]
    pub url: String,
    /// Authentication configuration
    #[serde(default)]
    pub auth: Option<AuthConfig>,
}

/// Registry selection from the workspace .npmrc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProjectNpmRoute {
    Url(String),
    Blocked,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ProjectNpmRegistries {
    pub default: Option<ProjectNpmRoute>,
    pub scoped: HashMap<String, ProjectNpmRoute>,
    pub block_unmapped_scopes: bool,
}

impl ProjectNpmRegistries {
    /// A file or settings error can hide private routes from the resolver.
    pub(crate) fn unavailable() -> Self {
        Self {
            default: Some(ProjectNpmRoute::Blocked),
            block_unmapped_scopes: true,
            ..Self::default()
        }
    }

    pub(crate) fn has_urls(&self) -> bool {
        matches!(self.default, Some(ProjectNpmRoute::Url(_)))
            || self
                .scoped
                .values()
                .any(|route| matches!(route, ProjectNpmRoute::Url(_)))
    }
}

/// Resolved route for a package. Project-provided URLs use stricter HTTP rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpmRoute<'a> {
    BuiltIn,
    Explicit(&'a str),
    Project(&'a str),
    Blocked,
}

impl<'a> NpmRoute<'a> {
    pub fn url(self) -> Option<&'a str> {
        match self {
            Self::BuiltIn => Some(DEFAULT_NPM_REGISTRY_URL),
            Self::Explicit(url) | Self::Project(url) => Some(url),
            Self::Blocked => None,
        }
    }
}

impl<'a> From<&'a ProjectNpmRoute> for NpmRoute<'a> {
    fn from(route: &'a ProjectNpmRoute) -> Self {
        match route {
            ProjectNpmRoute::Url(url) => Self::Project(url),
            ProjectNpmRoute::Blocked => Self::Blocked,
        }
    }
}

/// npm registry configuration
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct NpmRegistryConfig {
    /// Explicit default registry URL. A blank or missing URL leaves it unset.
    #[serde(deserialize_with = "nonblank_npm_url")]
    pub url: Option<String>,
    /// Authentication for the explicit default `url`. Ignored without one, so
    /// that the workspace `.npmrc` never chooses the host that gets the token.
    pub auth: Option<AuthConfig>,
    /// Scope-specific registry configurations (scope name without @)
    pub scoped: HashMap<String, NpmScopedConfig>,
    /// Resolved only from the current workspace at startup.
    #[serde(skip)]
    pub(crate) project: ProjectNpmRegistries,
}

fn nonblank_npm_url<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?
        .and_then(|url| nonblank_url(&url).map(str::to_owned)))
}

pub(crate) fn nonblank_url(url: &str) -> Option<&str> {
    let url = url.trim();
    (!url.is_empty()).then_some(url)
}

impl NpmRegistryConfig {
    /// Explicit URL for a scope. If several spellings match, the first in sort
    /// order wins. Blank URLs are unset and carry no authentication.
    pub fn scoped_url(&self, scope: &str) -> Option<&str> {
        self.scoped
            .iter()
            .filter(|(name, cfg)| {
                let name = name.trim();
                nonblank_url(&cfg.url).is_some() && name.strip_prefix('@').unwrap_or(name) == scope
            })
            .min_by_key(|(name, _)| name.as_str())
            .and_then(|(_, cfg)| nonblank_url(&cfg.url))
    }

    /// Route of a scope that has its own mapping.
    ///
    /// An explicit LSP setting wins over the project route.
    pub(crate) fn scoped_route(&self, scope: &str) -> Option<NpmRoute<'_>> {
        if let Some(url) = self.scoped_url(scope) {
            return Some(NpmRoute::Explicit(url));
        }
        self.project.scoped.get(scope).map(NpmRoute::from)
    }

    pub(crate) fn default_route(&self) -> NpmRoute<'_> {
        if let Some(url) = self.url.as_deref().and_then(nonblank_url) {
            return NpmRoute::Explicit(url);
        }
        self.project
            .default
            .as_ref()
            .map_or(NpmRoute::BuiltIn, NpmRoute::from)
    }

    /// The route used by both the npm client and the cache.
    pub fn url_for(&self, package_name: &str) -> NpmRoute<'_> {
        if let Some((scope, _)) = package_name
            .strip_prefix('@')
            .and_then(|p| p.split_once('/'))
        {
            if let Some(route) = self.scoped_route(scope) {
                return route;
            }
            if self.project.block_unmapped_scopes {
                return NpmRoute::Blocked;
            }
        }
        self.default_route()
    }
}

/// Configuration for a custom Cargo registry
#[derive(Debug, Clone, Deserialize, Default)]
pub struct CargoCustomRegistryConfig {
    /// Sparse index URL for this registry (without sparse+ prefix)
    pub index_url: String,
    /// Authentication configuration
    #[serde(default)]
    pub auth: Option<AuthConfig>,
}

/// Cargo registry configuration
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct CargoRegistryConfig {
    /// Named registries (registry name -> config)
    #[serde(default)]
    pub registries: HashMap<String, CargoCustomRegistryConfig>,
}

/// Maven registry configuration
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct MavenRegistryConfig {
    /// Base URL for the Maven repository (no trailing slash).
    /// Defaults to Maven Central. Configure to point at Nexus/Artifactory mirrors.
    pub url: String,
}

impl Default for MavenRegistryConfig {
    fn default() -> Self {
        Self {
            url: DEFAULT_MAVEN_REGISTRY_URL.to_string(),
        }
    }
}

/// Package registries configuration
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct RegistriesConfig {
    /// npm registry configuration
    pub npm: NpmRegistryConfig,
    /// Cargo alternative registries configuration
    #[serde(default)]
    pub cargo: CargoRegistryConfig,
    /// Maven registry configuration (Maven Central by default)
    #[serde(default)]
    pub maven: MavenRegistryConfig,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            show_in_hints: true,
            show_diagnostics: true,
            min_severity: "low".to_string(),
            cache_ttl_secs: DEFAULT_VULN_CACHE_TTL_SECS,
        }
    }
}

impl SecurityConfig {
    /// Parse minimum severity level to VulnerabilitySeverity
    pub fn min_severity_level(&self) -> crate::registries::VulnerabilitySeverity {
        crate::registries::VulnerabilitySeverity::from_str_loose(&self.min_severity)
    }
}

/// Invalid initialization option, described without its value.
///
/// Option values can hold registry URLs or secrets, so only the option path
/// and a coarse reason are kept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason} at `{option}`")]
pub struct InitOptionsError {
    /// Dotted path of the offending option, `.` for the options root.
    ///
    /// Holds option names and user-chosen map keys such as a scope or a
    /// registry name, never an option value.
    pub option: String,
    /// Kind of failure, free of user input
    pub reason: &'static str,
}

impl InitOptionsError {
    fn from_serde(error: &serde_path_to_error::Error<serde_json::Error>) -> Self {
        // The serde message quotes the offending value. Keep its kind only.
        let message = error.inner().to_string();
        let mut option = error.path().to_string();
        let reason = if let Some(field) = message
            .strip_prefix("missing field `")
            .and_then(|rest| rest.split('`').next())
        {
            // serde reports a missing field at its parent. The field name
            // comes from the config types, not from the user. The parent is
            // never the root, which has no required field.
            option.push('.');
            option.push_str(field);
            "missing required option"
        } else if message.starts_with("invalid type") {
            "unexpected option type"
        } else {
            "invalid option value"
        };
        Self { option, reason }
    }
}

impl Config {
    /// Parse initialization options. The caller decides how to handle invalid settings.
    ///
    /// # Errors
    ///
    /// Returns the path of the first option that does not match the expected shape.
    pub fn from_init_options(options: Option<serde_json::Value>) -> Result<Self, InitOptionsError> {
        match options {
            None | Some(serde_json::Value::Null) => Ok(Self::default()),
            Some(value) => serde_path_to_error::deserialize(value)
                .map_err(|error| InitOptionsError::from_serde(&error)),
        }
    }
}

/// Returns true if `name` matches any pattern in `patterns`.
///
/// Supported pattern syntax (preserves the historical inlay-hints filter behavior):
/// - exact match: `"lodash"` matches only `"lodash"`
/// - prefix wildcard: `"@company/*"` matches names starting with `"@company/"`
/// - suffix wildcard: `"*-test"` matches names ending with `"-test"`
/// - both wildcards: `"internal-*-lib"` matches names with that prefix AND suffix
///   (the middle may be empty: `"internal--lib"` is matched)
///
/// Caveats — known sharp edges of this simple matcher:
/// - A bare `"*"` pattern matches every package.
/// - Patterns with more than one `*` (e.g., `"a-*-b-*-c"`) are NOT fully supported;
///   they fall back to a prefix-only match against the substring before the first `*`.
///   For richer matching, prefer one or two `*` patterns, or list packages explicitly.
pub fn is_package_ignored(name: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        if pattern.contains('*') {
            let parts: Vec<&str> = pattern.split('*').collect();
            if parts.len() == 2 {
                name.starts_with(parts[0]) && name.ends_with(parts[1])
            } else {
                name.starts_with(parts[0])
            }
        } else {
            name == *pattern
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use serial_test::serial;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert!(config.inlay_hints.enabled);
        assert!(config.inlay_hints.show_up_to_date);
        assert!(config.diagnostics.enabled);
        assert_eq!(config.cache.ttl_secs, DEFAULT_CACHE_TTL_SECS);
        assert!(config.ignore.is_empty());
    }

    #[test]
    fn test_parse_from_json() {
        let json = json!({
            "inlay_hints": {
                "enabled": false,
                "show_up_to_date": false
            },
            "diagnostics": {
                "enabled": false
            },
            "cache": {
                "ttl_secs": 7200
            },
            "ignore": ["test-*", "internal-pkg"]
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        assert!(!config.inlay_hints.enabled);
        assert!(!config.inlay_hints.show_up_to_date);
        assert!(!config.diagnostics.enabled);
        assert_eq!(config.cache.ttl_secs, 7200);
        assert_eq!(config.ignore.len(), 2);
    }

    #[test]
    fn deprecated_warnings_are_shown_by_default() {
        let config = Config::from_init_options(Some(json!({}))).unwrap();
        assert!(config.deprecated.show_in_hints);
        assert!(config.deprecated.show_diagnostics);
        assert!(config.deprecated.allow.is_empty());
    }

    #[test]
    fn deprecated_settings_are_read() {
        let json = json!({
            "deprecated": {
                "show_in_hints": false,
                "show_diagnostics": false,
                "allow": ["fxhash", "@old/*"]
            }
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        assert!(!config.deprecated.show_in_hints);
        assert!(!config.deprecated.show_diagnostics);
        assert_eq!(config.deprecated.allow, ["fxhash", "@old/*"]);
    }

    #[test]
    fn partial_deprecated_settings_keep_the_other_defaults() {
        let json = json!({
            "deprecated": { "allow": ["fxhash"] },
            "inlay_hints": { "enabled": false }
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        assert_eq!(config.deprecated.allow, ["fxhash"]);
        assert!(config.deprecated.show_in_hints);
        assert!(config.deprecated.show_diagnostics);
        assert!(!config.inlay_hints.enabled);
    }

    #[test]
    fn test_partial_config() {
        let json = json!({
            "inlay_hints": {
                "enabled": false
            }
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        assert!(!config.inlay_hints.enabled);
        // Other fields should use defaults
        assert!(config.inlay_hints.show_up_to_date);
        assert!(config.diagnostics.enabled);
    }

    #[test]
    fn inline_mode_does_not_change_scanning_or_other_options() {
        assert_eq!(Config::default().diagnostics.inline, InlineMode::Full);
        for (value, expected) in [
            (json!("compact"), InlineMode::Compact),
            (json!("off"), InlineMode::Off),
            (json!("full"), InlineMode::Full),
            (json!("unknown"), InlineMode::Full),
            (json!(null), InlineMode::Full),
            (json!(true), InlineMode::Full),
            (json!({"unexpected": "off"}), InlineMode::Full),
        ] {
            let config = Config::from_init_options(Some(json!({
                "diagnostics": { "inline": value },
                "security": { "min_severity": "medium" },
                "inlay_hints": { "show_up_to_date": false }
            })))
            .unwrap();
            assert_eq!(config.diagnostics.inline, expected);
            assert!(config.security.enabled && config.security.show_diagnostics);
            assert_eq!(config.security.min_severity, "medium");
            assert!(!config.inlay_hints.show_up_to_date);
        }
    }

    #[test]
    fn test_security_config_defaults() {
        let config = SecurityConfig::default();
        assert!(config.enabled);
        assert!(config.show_in_hints);
        assert!(config.show_diagnostics);
        assert_eq!(config.min_severity, "low");
        assert_eq!(config.cache_ttl_secs, DEFAULT_VULN_CACHE_TTL_SECS);
    }

    #[test]
    fn test_security_config_from_json() {
        let json = json!({
            "security": {
                "enabled": false,
                "show_in_hints": false,
                "show_diagnostics": false,
                "min_severity": "high",
                "cache_ttl_secs": 3600
            }
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        assert!(!config.security.enabled);
        assert!(!config.security.show_in_hints);
        assert!(!config.security.show_diagnostics);
        assert_eq!(config.security.min_severity, "high");
        assert_eq!(config.security.cache_ttl_secs, 3600);
    }

    #[test]
    fn test_min_severity_level_parsing() {
        use crate::registries::VulnerabilitySeverity;

        let config = SecurityConfig {
            min_severity: "low".to_string(),
            ..Default::default()
        };
        assert_eq!(config.min_severity_level(), VulnerabilitySeverity::Low);

        let config = SecurityConfig {
            min_severity: "medium".to_string(),
            ..Default::default()
        };
        assert_eq!(config.min_severity_level(), VulnerabilitySeverity::Medium);

        let config = SecurityConfig {
            min_severity: "high".to_string(),
            ..Default::default()
        };
        assert_eq!(config.min_severity_level(), VulnerabilitySeverity::High);

        let config = SecurityConfig {
            min_severity: "critical".to_string(),
            ..Default::default()
        };
        assert_eq!(config.min_severity_level(), VulnerabilitySeverity::Critical);
    }

    #[test]
    fn test_from_init_options_none() {
        let config = Config::from_init_options(None).unwrap();
        assert!(config.inlay_hints.enabled);
        assert!(config.diagnostics.enabled);
    }

    #[test]
    fn test_from_init_options_invalid_json() {
        let json = json!("invalid");
        assert!(Config::from_init_options(Some(json)).is_err());
    }

    #[test]
    fn invalid_init_options_name_the_option_without_its_value() {
        let error = Config::from_init_options(Some(json!({
            "registries": {"npm": {"scoped": {"tools": {"url": "https://tools.example", "auth": "s3cr3t-value"}}}}
        })))
        .unwrap_err();
        assert_eq!(error.option, "registries.npm.scoped.tools.auth");
        assert_eq!(error.reason, "unexpected option type");
        assert!(!error.to_string().contains("s3cr3t"), "{error}");
        assert!(error.to_string().contains(&error.option), "{error}");

        let error = Config::from_init_options(Some(json!({
            "registries": {"cargo": {"registries": {"private": {}}}}
        })))
        .unwrap_err();
        assert_eq!(
            error.option,
            "registries.cargo.registries.private.index_url"
        );
        assert_eq!(error.reason, "missing required option");

        let error =
            Config::from_init_options(Some(json!({"cache": {"debounce_ms": -1}}))).unwrap_err();
        assert_eq!(error.option, "cache.debounce_ms");
        assert_eq!(error.reason, "invalid option value");
        assert!(!error.to_string().contains("-1"), "{error}");

        let error = Config::from_init_options(Some(json!("s3cr3t-value"))).unwrap_err();
        assert_eq!(error.option, ".");
        assert_eq!(error.reason, "unexpected option type");
        assert!(!error.to_string().contains("s3cr3t"), "{error}");
    }

    #[test]
    fn test_cache_config_defaults() {
        let config = CacheConfig::default();
        assert_eq!(config.ttl_secs, DEFAULT_CACHE_TTL_SECS);
        assert_eq!(config.debounce_ms, DEFAULT_DEBOUNCE_MS);
    }

    #[test]
    fn cache_ttl_keeps_a_value_in_range_and_clamps_the_others() {
        let ttl = |ttl_secs| {
            CacheConfig {
                ttl_secs,
                ..CacheConfig::default()
            }
            .ttl()
            .as_secs()
        };

        assert_eq!(ttl(7200), 7200);
        assert_eq!(ttl(0), MIN_CACHE_TTL_SECS);
        assert_eq!(ttl(u64::MAX), 315_360_000);
    }

    #[test]
    fn cache_ttl_a_u64_cannot_hold_is_clamped_and_keeps_the_other_settings() {
        for (ttl_secs, expected) in [
            (serde_json::json!(-1), 60),
            (serde_json::json!(3600.5), 3600),
            (serde_json::json!(1e30), 315_360_000),
        ] {
            let config = Config::from_init_options(Some(serde_json::json!({
                "cache": { "ttl_secs": ttl_secs },
                "ignore": ["lodash"]
            })))
            .unwrap();

            assert_eq!(config.cache.ttl().as_secs(), expected, "{ttl_secs}");
            assert_eq!(config.ignore, ["lodash"], "{ttl_secs}");
        }
    }

    #[test]
    fn test_diagnostics_config_defaults() {
        let config = DiagnosticsConfig::default();
        assert!(config.enabled);
    }

    #[test]
    fn test_inlay_hints_config_defaults() {
        let config = InlayHintsConfig::default();
        assert!(config.enabled);
        assert!(config.show_up_to_date);
    }

    #[test]
    fn test_npm_registry_config_defaults() {
        let config = NpmRegistryConfig::default();
        assert_eq!(config.url_for("react"), NpmRoute::BuiltIn);
        assert!(config.scoped.is_empty());
    }

    #[test]
    fn test_registries_config_defaults() {
        let config = RegistriesConfig::default();
        assert_eq!(config.npm.url_for("react"), NpmRoute::BuiltIn);
    }

    #[test]
    fn test_registries_config_from_json() {
        let json = json!({
            "registries": {
                "npm": {
                    "url": "https://npm.company.com",
                    "scoped": {
                        "company": {
                            "url": "https://npm.internal.company.com"
                        },
                        "github": {
                            "url": "https://npm.pkg.github.com"
                        }
                    }
                }
            }
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        assert_eq!(
            config.registries.npm.url.as_deref(),
            Some("https://npm.company.com")
        );
        assert_eq!(config.registries.npm.scoped.len(), 2);
        assert_eq!(
            config.registries.npm.scoped.get("company").unwrap().url,
            "https://npm.internal.company.com"
        );
        assert_eq!(
            config.registries.npm.scoped.get("github").unwrap().url,
            "https://npm.pkg.github.com"
        );
    }

    #[test]
    fn test_npm_url_for_routes_scoped_packages() {
        let config: NpmRegistryConfig = serde_json::from_value(serde_json::json!({
            "url": "https://npm.company.com",
            "scoped": {
                "@zeta": { "url": "https://second.example.com" },
                "zeta": { "url": "https://first.example.com" },
                "empty": { "url": "" }
            }
        }))
        .unwrap();

        assert_eq!(
            config.url_for("lodash"),
            NpmRoute::Explicit("https://npm.company.com")
        );
        assert_eq!(
            config.url_for("@other/pkg"),
            NpmRoute::Explicit("https://npm.company.com")
        );
        assert_eq!(
            config.url_for("@empty/pkg"),
            NpmRoute::Explicit("https://npm.company.com")
        );
        // "@zeta" sorts before "zeta"
        assert_eq!(
            config.url_for("@zeta/pkg"),
            NpmRoute::Explicit("https://second.example.com")
        );
    }

    #[test]
    fn test_registries_config_partial() {
        let json = json!({
            "registries": {
                "npm": {
                    "url": "https://custom.registry.com"
                }
            }
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        assert_eq!(
            config.registries.npm.url.as_deref(),
            Some("https://custom.registry.com")
        );
        assert!(config.registries.npm.scoped.is_empty());
    }

    #[test]
    fn test_registries_config_empty() {
        let json = json!({});

        let config = Config::from_init_options(Some(json)).unwrap();
        assert_eq!(config.registries.npm.url_for("react"), NpmRoute::BuiltIn);
    }

    #[test]
    fn test_auth_config_defaults() {
        let config = AuthConfig::default();
        assert_eq!(config.auth_type, "");
        assert_eq!(config.variable, "");
        assert!(!config.is_configured());
        assert!(config.get_token().is_none());
    }

    #[test]
    #[serial]
    fn test_auth_config_env_type() {
        // SAFETY: serial_test ensures this test runs exclusively, preventing race conditions
        unsafe {
            std::env::set_var("TEST_AUTH_TOKEN", "secret123");
        }

        let json = json!({
            "registries": {
                "npm": {
                    "scoped": {
                        "company": {
                            "url": "https://npm.company.com",
                            "auth": {
                                "type": "env",
                                "variable": "TEST_AUTH_TOKEN"
                            }
                        }
                    }
                }
            }
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        let scoped = config.registries.npm.scoped.get("company").unwrap();
        assert_eq!(scoped.url, "https://npm.company.com");

        let auth = scoped.auth.as_ref().unwrap();
        assert_eq!(auth.auth_type, "env");
        assert_eq!(auth.variable, "TEST_AUTH_TOKEN");
        assert!(auth.is_configured());
        assert_eq!(auth.get_token(), Some("secret123".to_string()));

        // SAFETY: serial_test ensures this test runs exclusively, preventing race conditions
        unsafe {
            std::env::remove_var("TEST_AUTH_TOKEN");
        }
    }

    #[test]
    fn test_auth_config_missing_env_var() {
        let json = json!({
            "registries": {
                "npm": {
                    "scoped": {
                        "company": {
                            "url": "https://npm.company.com",
                            "auth": {
                                "type": "env",
                                "variable": "NONEXISTENT_TOKEN_12345"
                            }
                        }
                    }
                }
            }
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        let scoped = config.registries.npm.scoped.get("company").unwrap();
        let auth = scoped.auth.as_ref().unwrap();

        assert!(auth.is_configured());
        assert!(auth.get_token().is_none());
    }

    #[test]
    fn test_cargo_registry_config_defaults() {
        let config = CargoRegistryConfig::default();
        assert!(config.registries.is_empty());
    }

    #[test]
    fn test_cargo_registry_config_from_json() {
        let json = json!({
            "registries": {
                "cargo": {
                    "registries": {
                        "kellnr": {
                            "index_url": "https://kellnr.example.com/api/v1/crates"
                        },
                        "private": {
                            "index_url": "https://private.registry.com/index",
                            "auth": {
                                "type": "env",
                                "variable": "PRIVATE_REGISTRY_TOKEN"
                            }
                        }
                    }
                }
            }
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        assert_eq!(config.registries.cargo.registries.len(), 2);

        let kellnr = config.registries.cargo.registries.get("kellnr").unwrap();
        assert_eq!(kellnr.index_url, "https://kellnr.example.com/api/v1/crates");
        assert!(kellnr.auth.is_none());

        let private = config.registries.cargo.registries.get("private").unwrap();
        assert_eq!(private.index_url, "https://private.registry.com/index");
        assert!(private.auth.is_some());
        let auth = private.auth.as_ref().unwrap();
        assert_eq!(auth.auth_type, "env");
        assert_eq!(auth.variable, "PRIVATE_REGISTRY_TOKEN");
    }

    #[test]
    fn test_cargo_registry_config_empty() {
        let json = json!({});
        let config = Config::from_init_options(Some(json)).unwrap();
        assert!(config.registries.cargo.registries.is_empty());
    }

    #[test]
    fn test_auth_config_unsupported_type() {
        let json = json!({
            "registries": {
                "npm": {
                    "scoped": {
                        "company": {
                            "url": "https://npm.company.com",
                            "auth": {
                                "type": "unknown",
                                "variable": "SOME_VAR"
                            }
                        }
                    }
                }
            }
        });

        let config = Config::from_init_options(Some(json)).unwrap();
        let scoped = config.registries.npm.scoped.get("company").unwrap();
        let auth = scoped.auth.as_ref().unwrap();

        assert!(!auth.is_configured());
        assert!(auth.get_token().is_none());
    }

    #[test]
    fn test_maven_registry_config_default() {
        let config = Config::default();
        assert_eq!(
            config.registries.maven.url,
            "https://repo1.maven.org/maven2"
        );
    }

    #[test]
    fn test_maven_registry_config_custom_url() {
        let json = json!({
            "registries": {
                "maven": {
                    "url": "https://nexus.internal.corp/repository/maven-public"
                }
            }
        });
        let config = Config::from_init_options(Some(json)).unwrap();
        assert_eq!(
            config.registries.maven.url,
            "https://nexus.internal.corp/repository/maven-public"
        );
    }

    #[test]
    fn test_is_package_ignored_exact_match() {
        let patterns = vec!["lodash".to_string(), "react".to_string()];
        assert!(super::is_package_ignored("lodash", &patterns));
        assert!(super::is_package_ignored("react", &patterns));
        assert!(!super::is_package_ignored("vue", &patterns));
    }

    #[test]
    fn test_is_package_ignored_prefix_wildcard() {
        let patterns = vec!["@company/*".to_string()];
        assert!(super::is_package_ignored("@company/utils", &patterns));
        assert!(super::is_package_ignored("@company/", &patterns));
        assert!(!super::is_package_ignored("@other/utils", &patterns));
    }

    #[test]
    fn test_is_package_ignored_suffix_wildcard() {
        let patterns = vec!["*-test".to_string()];
        assert!(super::is_package_ignored("foo-test", &patterns));
        assert!(super::is_package_ignored("-test", &patterns));
        assert!(!super::is_package_ignored("foo-prod", &patterns));
    }

    #[test]
    fn test_is_package_ignored_both_wildcards() {
        let patterns = vec!["internal-*-lib".to_string()];
        assert!(super::is_package_ignored("internal-foo-lib", &patterns));
        assert!(super::is_package_ignored("internal--lib", &patterns));
        assert!(!super::is_package_ignored("external-foo-lib", &patterns));
    }

    #[test]
    fn test_is_package_ignored_empty_patterns() {
        let patterns: Vec<String> = vec![];
        assert!(!super::is_package_ignored("lodash", &patterns));
    }

    #[test]
    fn test_is_package_ignored_multiple_wildcards_falls_back_to_prefix() {
        let patterns = vec!["a-*-b-*-c".to_string()];
        assert!(super::is_package_ignored("a-anything", &patterns));
        assert!(!super::is_package_ignored("b-anything", &patterns));
    }

    #[test]
    fn test_is_package_ignored_bare_wildcard_matches_all() {
        // Documented sharp edge: bare "*" matches every name.
        let patterns = vec!["*".to_string()];
        assert!(super::is_package_ignored("anything", &patterns));
        assert!(super::is_package_ignored("", &patterns));
    }

    #[test]
    fn test_is_package_ignored_prefix_suffix_overlap_with_empty_middle() {
        // Pattern "prefix*suffix" matches when prefix and suffix overlap to zero middle chars.
        let patterns = vec!["internal-*-lib".to_string()];
        assert!(super::is_package_ignored("internal--lib", &patterns));
    }

    #[test]
    fn test_is_package_ignored_empty_pattern_string_matches_only_empty_name() {
        // An empty-string pattern is an exact-match for the empty name.
        let patterns = vec!["".to_string()];
        assert!(super::is_package_ignored("", &patterns));
        assert!(!super::is_package_ignored("anything", &patterns));
    }
}

#[cfg(test)]
mod advisory_config_tests {
    use super::AdvisoryCacheConfig;

    #[test]
    fn defaults_match_design_spec() {
        let cfg = AdvisoryCacheConfig::default();
        assert!(cfg.enabled);
        assert_eq!(cfg.ttl_secs, 86_400);
        assert_eq!(cfg.negative_ttl_secs, 3_600);
        assert!(cfg.db_path.is_none());
    }

    #[test]
    fn deserialise_partial_json_uses_defaults_for_missing_fields() {
        let cfg: AdvisoryCacheConfig =
            serde_json::from_str(r#"{"enabled":false}"#).expect("partial deserialise");
        assert!(!cfg.enabled);
        assert_eq!(cfg.ttl_secs, 86_400);
        assert_eq!(cfg.negative_ttl_secs, 3_600);
    }
}
