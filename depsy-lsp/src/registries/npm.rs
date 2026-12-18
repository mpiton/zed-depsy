//! # npm Registry Client
//!
//! This module implements a client for the [npm](https://www.npmjs.com) registry,
//! the default package registry for Node.js and JavaScript packages.
//!
//! ## API Details
//!
//! - **Base URL**: `https://registry.npmjs.org`
//! - **API Version**: Registry API (stable)
//! - **Authentication**: Optional bearer token from an environment variable configured for a scope
//! - **CORS**: Enabled for browser-based access
//!
//! ## Rate Limiting
//!
//! npm does **not** enforce hard rate limits on read operations, but implements:
//!
//! - **IP-based blocking**: For abusive behavior patterns
//! - **Cloudflare protection**: May trigger CAPTCHA for suspicious traffic
//! - **Best practice**: Keep requests under 100/minute for bulk operations
//!
//! ## API Endpoints Used
//!
//! ### Fetch Package Info
//!
//! - **Endpoint**: `GET /{package-name}`
//! - **Scoped packages**: `GET /@scope%2fpackage-name` (URL encoded `/`)
//! - **Response**: JSON with full package metadata
//! - **Fields**:
//!   - `dist-tags.latest`: Current stable version
//!   - `dist-tags.next`: Latest prerelease (if exists)
//!   - `versions{}`: Map of version string to version metadata
//!   - `time{}`: Map of version string to publish timestamp
//!
//! ## Response Parsing
//!
//! - **Version format**: Semver with optional prerelease (`-alpha`, `-beta`, `-canary`)
//! - **Date format**: RFC 3339 (`2024-01-15T10:30:00.000Z`)
//! - **Deprecated packages**: `deprecated` field in version metadata (string message)
//! - **License**: Can be string or object with `type` field
//! - **Repository**: Can be string or object with `url` field
//!
//! ## Edge Cases and Quirks
//!
//! - **Scoped packages**: Must URL-encode the slash (`@scope/pkg` → `@scope%2fpkg`)
//! - **Repository URL formats**: May include `git+https://`, `git://`, or `.git` suffix
//! - **Large packages**: May have thousands of versions (e.g., lodash)
//! - **Unpublished packages**: Return 404 but may have been available previously
//! - **Private packages**: Require authentication; return 401/403 without token
//! - **Engines field**: Contains Node.js version constraints (not exposed by this client)
//!
//! ## Error Handling
//!
//! - **Network errors**: Returned as `anyhow::Error`
//! - **API errors**: 404 for not found, 401/403 for auth issues
//! - **Timeouts**: 10 second default timeout
//!
//! ## External References
//!
//! - [npm Registry API](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md)
//! - [Package Metadata Specification](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md)
//! - [npm CLI Documentation](https://docs.npmjs.com/cli)

use std::sync::Arc;

use chrono::{DateTime, Utc};
use hashbrown::HashMap;
use reqwest::Client;
use serde::Deserialize;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};

use super::http_client::{create_project_npm_client, create_shared_client};
use super::version_utils::is_prerelease_npm;
use super::{Registry, VersionInfo};
use crate::auth::fmt_redact_token;
use crate::auth::npmrc::registry_host;
use crate::config::{AuthConfig, NpmRegistryConfig, NpmRoute, nonblank_url};
use crate::registries::url_sanitizer::{sanitize_external_url, sanitize_repo_url};

/// Maximum packument body from a registry chosen by project configuration.
// Full npm metadata for packages with many prereleases can exceed 30 MiB.
const MAX_PROJECT_PACKUMENT_BYTES: usize = 48 * 1024 * 1024;

/// Client for the npm registry
pub struct NpmRegistry {
    client: Arc<Client>,
    project_client: Option<Client>,
    routes: NpmRegistryConfig,
    /// Authentication headers keyed by explicitly configured HTTPS registry URL.
    auth_headers: HashMap<String, HeaderMap>,
}

fn auth_key(registry_url: &str) -> Option<String> {
    let url = url::Url::parse(registry_url).ok()?;
    (url.scheme() == "https").then(|| url.as_str().trim_end_matches('/').to_owned())
}

fn bearer_headers(token: &str) -> Option<HeaderMap> {
    let value = HeaderValue::from_str(&format!("Bearer {token}")).ok()?;
    Some(HeaderMap::from_iter([(AUTHORIZATION, value)]))
}

/// Token of `auth`, or `None` when its variable is unset or blank.
fn nonblank_token(auth: &AuthConfig) -> Option<String> {
    auth.get_token().filter(|token| !token.trim().is_empty())
}

/// Header key and bearer header of `registries.npm.auth`.
///
/// Returns `None` when the entry is absent, when its `type` is not `env` or
/// its `variable` is empty, or when the explicit default URL is not HTTPS.
/// The header is `None` when the token variable is unset or blank, or its
/// value is not a valid header value: the entry still claims its URL, so no scoped token
/// is sent there. A warning reports each case except an absent entry.
fn default_auth(config: &NpmRegistryConfig) -> Option<(String, Option<HeaderMap>)> {
    let auth = config.auth.as_ref()?;
    if !auth.is_configured() {
        tracing::warn!(
            "registries.npm.auth needs type \"env\" and a non-empty variable, the entry is ignored"
        );
        return None;
    }
    let Some(registry_url) = config.url.as_deref().and_then(nonblank_url) else {
        // A token without an explicit URL must not be bound to a workspace-selected host.
        tracing::warn!(
            "registries.npm.auth requires an explicit registries.npm.url, no token is sent"
        );
        return None;
    };
    let Some(key) = auth_key(registry_url) else {
        tracing::warn!(
            "registries.npm.auth requires an HTTPS registries.npm.url, no token is sent"
        );
        return None;
    };
    let Some(token) = nonblank_token(auth) else {
        tracing::warn!(
            variable = auth.variable,
            "npm default registry token variable is unset or blank, no token is sent"
        );
        return Some((key, None));
    };
    let Some(headers) = bearer_headers(&token) else {
        tracing::warn!(
            variable = auth.variable,
            "npm default registry token is not a valid HTTP header value, no token is sent"
        );
        return Some((key, None));
    };
    tracing::info!(token = %fmt_redact_token(&token), "Configured npm authentication for the default registry");
    Some((key, Some(headers)))
}

/// Scoped entry whose token is not sent, because an earlier scope claims the URL.
#[derive(Debug, PartialEq)]
struct ScopedTokenConflict<'a> {
    winner: &'a str,
    loser: &'a str,
    /// Host, plus the port when it is not the default one. Never the URL path, which
    /// can identify a private repository.
    host: Option<String>,
}

/// Scoped entry with a usable token for the registry URL behind `key`.
#[derive(Debug)]
struct ScopedCandidate<'a> {
    scope: &'a str,
    key: String,
    token: String,
    headers: HeaderMap,
}

/// Picks one candidate per registry URL.
///
/// The first candidate for a URL wins, so the caller passes them in priority
/// order, and the winners keep that order. A later candidate for the same URL
/// with a different token is reported as a conflict; the same token is not.
fn pick_scoped_tokens<'a>(
    candidates: impl IntoIterator<Item = ScopedCandidate<'a>>,
) -> (Vec<ScopedCandidate<'a>>, Vec<ScopedTokenConflict<'a>>) {
    let mut winners: Vec<ScopedCandidate<'a>> = Vec::new();
    let mut conflicts = Vec::new();
    for candidate in candidates {
        match winners.iter().find(|winner| winner.key == candidate.key) {
            Some(winner) => {
                if winner.token != candidate.token {
                    conflicts.push(ScopedTokenConflict {
                        winner: winner.scope,
                        loser: candidate.scope,
                        host: registry_host(&candidate.key),
                    });
                }
            }
            None => winners.push(candidate),
        }
    }
    (winners, conflicts)
}

/// Bearer headers of the scoped entries, one per registry URL key.
///
/// `default_key` is the URL claimed by `registries.npm.auth`: a scoped entry
/// for that URL is skipped. A warning reports each entry whose token is not
/// sent.
fn scoped_auth(config: &NpmRegistryConfig, default_key: Option<&str>) -> Vec<(String, HeaderMap)> {
    // Sorted so that the scope that wins a shared URL does not depend on
    // the map iteration order.
    let mut scoped: Vec<_> = config.scoped.iter().collect();
    scoped.sort_unstable_by(|left, right| left.0.cmp(right.0));
    let mut candidates = Vec::new();
    for (scope, cfg) in scoped {
        let Some(registry_url) = nonblank_url(&cfg.url) else {
            // A token without an explicit URL must not be bound to a workspace-selected host.
            continue;
        };
        let Some(auth) = cfg.auth.as_ref().filter(|auth| auth.is_configured()) else {
            continue;
        };
        let name = scope.trim();
        if config.scoped_url(name.strip_prefix('@').unwrap_or(name)) != Some(registry_url) {
            // Another spelling of the scope routes its packages elsewhere,
            // so this entry must not claim a token for its own URL.
            tracing::warn!(
                scope,
                "npm scope entry is shadowed by another spelling of the same scope, its token is not used"
            );
            continue;
        }
        let Some(key) = auth_key(registry_url) else {
            tracing::warn!(
                scope,
                "npm authentication requires an explicit HTTPS registry URL"
            );
            continue;
        };
        if default_key == Some(key.as_str()) {
            tracing::warn!(
                scope,
                "npm scope authentication is overridden by registries.npm.auth for the same registry URL"
            );
            continue;
        }
        let Some(token) = nonblank_token(auth) else {
            tracing::warn!(
                scope,
                variable = auth.variable,
                "npm registry token variable is unset or blank, the scoped entry is skipped"
            );
            continue;
        };
        let Some(headers) = bearer_headers(&token) else {
            tracing::warn!(
                scope,
                variable = auth.variable,
                "npm registry token is not a valid HTTP header value, the scoped entry is skipped"
            );
            continue;
        };
        candidates.push(ScopedCandidate {
            scope: scope.as_str(),
            key,
            token,
            headers,
        });
    }

    let (winners, conflicts) = pick_scoped_tokens(candidates);
    for conflict in &conflicts {
        tracing::warn!(
            winner = conflict.winner,
            loser = conflict.loser,
            host = conflict.host.as_deref(),
            "npm scopes configure different tokens for the same registry URL, the token of the first scope in sort order is sent"
        );
    }
    winners
        .into_iter()
        .map(|winner| {
            tracing::info!(scope = winner.scope, token = %fmt_redact_token(&winner.token), "Configured npm authentication");
            (winner.key, winner.headers)
        })
        .collect()
}

impl NpmRegistry {
    /// Constructs an NpmRegistry with custom configuration for registry URL and scoped packages.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use std::sync::Arc;
    /// use depsy_lsp::registries::npm::NpmRegistry;
    /// use depsy_lsp::config::NpmRegistryConfig;
    ///
    /// let client = Arc::new(reqwest::Client::new());
    /// let config = NpmRegistryConfig::default();
    /// let registry = NpmRegistry::with_client_and_config(client, &config);
    /// ```
    pub fn with_client_and_config(client: Arc<Client>, config: &NpmRegistryConfig) -> Self {
        let project_client = if config.project.has_urls() {
            match create_project_npm_client() {
                Ok(client) => Some(client),
                Err(error) => {
                    tracing::warn!(%error, "Cannot build HTTP client for project npm registries");
                    None
                }
            }
        } else {
            None
        };
        let mut auth_headers: HashMap<String, HeaderMap> = HashMap::new();
        let mut default_key = None;
        if let Some((key, headers)) = default_auth(config) {
            if let Some(headers) = headers {
                auth_headers.insert(key.clone(), headers);
            }
            default_key = Some(key);
        }

        auth_headers.extend(scoped_auth(config, default_key.as_deref()));

        Self {
            client,
            project_client,
            routes: config.clone(),
            auth_headers,
        }
    }

    /// Headers are shared only by requests to the same configured registry URL.
    fn get_auth_headers(&self, registry_url: &str) -> Option<&HeaderMap> {
        self.auth_headers.get(&auth_key(registry_url)?)
    }

    fn get_registry_url(&self, package_name: &str) -> NpmRoute<'_> {
        self.routes.url_for(package_name)
    }
}

impl Default for NpmRegistry {
    /// Creates a default NpmRegistry configured with a shared HTTP client and the standard npm registry base URL.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use depsy_lsp::registries::npm::NpmRegistry;
    ///
    /// let registry = NpmRegistry::default();
    /// ```
    fn default() -> Self {
        Self::with_client_and_config(
            create_shared_client().expect("Failed to create HTTP client"),
            &NpmRegistryConfig::default(),
        )
    }
}

// API response structures
#[derive(Debug, Deserialize)]
struct PackageResponse {
    description: Option<String>,
    homepage: Option<String>,
    repository: Option<Repository>,
    license: Option<LicenseField>,
    #[serde(rename = "dist-tags")]
    dist_tags: Option<DistTags>,
    versions: Option<HashMap<String, VersionMetadata>>,
    // Artifactory may return null for time.unpublished, and npm may return an object.
    time: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Repository {
    String(String),
    Object { url: Option<String> },
}

impl Repository {
    fn url(&self) -> Option<String> {
        match self {
            Repository::String(s) => sanitize_repo_url(s),
            Repository::Object { url } => url.as_ref().and_then(|u| sanitize_repo_url(u)),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum LicenseField {
    String(String),
    Object { r#type: Option<String> },
}

impl LicenseField {
    fn as_string(&self) -> Option<String> {
        match self {
            LicenseField::String(s) => Some(s.clone()),
            LicenseField::Object { r#type } => r#type.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct DistTags {
    latest: Option<String>,
    next: Option<String>,
}

/// The `deprecated` field on an npm version can be either a deprecation message (string)
/// or a boolean (some packages publish `"deprecated": false`, e.g. react 16.7.0).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum DeprecatedField {
    Message(String),
    Flag(bool),
}

impl DeprecatedField {
    fn is_deprecated(&self) -> bool {
        match self {
            DeprecatedField::Message(s) => !s.is_empty(),
            DeprecatedField::Flag(b) => *b,
        }
    }
}

#[derive(Debug, Deserialize)]
struct VersionMetadata {
    deprecated: Option<DeprecatedField>,
}

async fn read_project_packument(
    mut response: reqwest::Response,
    limit: usize,
) -> anyhow::Result<PackageResponse> {
    const LIMIT_MESSAGE: &str = "Project npm registry response exceeds the metadata size limit";
    anyhow::ensure!(
        response
            .content_length()
            .is_none_or(|size| size <= limit as u64),
        LIMIT_MESSAGE
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(chunk.len() <= limit - body.len(), LIMIT_MESSAGE);
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body)?)
}

impl Registry for NpmRegistry {
    fn http_client(&self) -> Arc<Client> {
        Arc::clone(&self.client)
    }

    async fn get_version_info(&self, package_name: &str) -> anyhow::Result<VersionInfo> {
        // Handle scoped packages (@scope/name -> @scope%2fname)
        let encoded_name = if package_name.starts_with('@') {
            package_name.replace('/', "%2f")
        } else {
            package_name.to_string()
        };

        let route = self.get_registry_url(package_name);
        let registry_url = route.url().ok_or_else(|| {
            anyhow::anyhow!(
                "Cannot use this npm registry. Check the project .npmrc and LSP registry settings"
            )
        })?;
        let client = match route {
            NpmRoute::Project(_) => self.project_client.as_ref().ok_or_else(|| {
                anyhow::anyhow!("Project npm registry HTTP client is unavailable")
            })?,
            _ => self.client.as_ref(),
        };
        let url = format!("{}/{encoded_name}", registry_url.trim_end_matches('/'));

        let mut request = client.get(&url);
        if let Some(headers) = self.get_auth_headers(registry_url) {
            for (key, value) in headers.iter() {
                request = request.header(key, value);
            }
        }

        let response = request.send().await?;

        anyhow::ensure!(
            response.status().is_success(),
            "Failed to fetch package info for {package_name}: {}",
            response.status()
        );

        let pkg: PackageResponse = if matches!(route, NpmRoute::Project(_)) {
            read_project_packument(response, MAX_PROJECT_PACKUMENT_BYTES).await?
        } else {
            response.json().await?
        };

        // Get latest version from dist-tags
        let latest = pkg.dist_tags.as_ref().and_then(|t| t.latest.clone());

        // Get all versions
        let versions: Vec<String> = pkg
            .versions
            .as_ref()
            .map(|v| {
                let mut versions: Vec<String> = v.keys().cloned().collect();
                // Sort versions in descending order (newest first)
                versions.sort_by(|a, b| {
                    match (semver::Version::parse(a), semver::Version::parse(b)) {
                        (Ok(va), Ok(vb)) => vb.cmp(&va),
                        _ => b.cmp(a),
                    }
                });
                versions
            })
            .unwrap_or_default();

        // Find latest prerelease
        let latest_prerelease = pkg
            .dist_tags
            .as_ref()
            .and_then(|t| t.next.clone())
            .or_else(|| versions.iter().find(|v| is_prerelease_npm(v)).cloned());

        let deprecated_versions: Vec<_> = versions
            .iter()
            .filter(|version| {
                pkg.versions
                    .as_ref()
                    .and_then(|metadata| metadata.get(version.as_str()))
                    .and_then(|m| m.deprecated.as_ref())
                    .is_some_and(DeprecatedField::is_deprecated)
            })
            .cloned()
            .collect();
        let deprecated = latest
            .as_ref()
            .is_some_and(|version| deprecated_versions.contains(version));

        // Get repository URL
        let repository = pkg.repository.as_ref().and_then(|r| r.url());

        // Parse release dates from the time field (excluding "created" and "modified" keys)
        let release_dates: HashMap<String, DateTime<Utc>> = pkg
            .time
            .as_ref()
            .map(|time_map| {
                time_map
                    .iter()
                    .filter(|(k, _)| *k != "created" && *k != "modified")
                    .filter_map(|(version, value)| {
                        DateTime::parse_from_rfc3339(value.as_str()?)
                            .ok()
                            .map(|dt| (version.clone(), dt.with_timezone(&Utc)))
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(VersionInfo {
            latest,
            latest_prerelease,
            versions,
            description: pkg.description,
            homepage: pkg.homepage.as_deref().and_then(sanitize_external_url),
            repository,
            license: pkg.license.and_then(|l| l.as_string()),
            vulnerabilities: vec![], // Filled by the shared OSV vulnerability scan.
            deprecated,
            yanked: false,
            yanked_versions: vec![], // Not applicable to npm
            release_dates,
            transitive_vulnerabilities: vec![],
            deprecated_versions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn collects_individual_deprecated_releases_from_npm_metadata() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "dist-tags": {"latest": "3.0.0"},
                "versions": {
                    "3.0.0": {"deprecated": false},
                    "2.0.2": {"deprecated": "Use 3.0.0"},
                    "2.0.1": {"deprecated": true},
                    "2.0.0": {}
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        let registry = NpmRegistry::with_client_and_config(
            Arc::new(Client::new()),
            &NpmRegistryConfig {
                url: Some(server.uri()),
                ..Default::default()
            },
        );
        let info = registry.get_version_info("pkg").await.unwrap();
        assert_eq!(info.deprecated_versions, ["2.0.2", "2.0.1"]);
        assert!(!info.deprecated);
    }

    #[test]
    fn test_is_prerelease() {
        assert!(is_prerelease_npm("1.0.0-alpha"));
        assert!(is_prerelease_npm("1.0.0-beta.1"));
        assert!(is_prerelease_npm("1.0.0-rc.1"));
        assert!(is_prerelease_npm("18.3.0-canary"));
        assert!(!is_prerelease_npm("1.0.0"));
        assert!(!is_prerelease_npm("2.3.4"));
    }

    #[test]
    fn test_repository_string_sanitization() {
        let repo = Repository::String("git+https://github.com/user/repo.git".to_string());
        assert_eq!(repo.url(), Some("https://github.com/user/repo".to_string()));
    }

    #[test]
    fn test_repository_string_legacy_git_protocol() {
        let repo = Repository::String("git://github.com/user/repo".to_string());
        assert_eq!(repo.url(), Some("https://github.com/user/repo".to_string()));
    }

    #[test]
    fn test_repository_string_passthrough_https() {
        let repo = Repository::String("https://github.com/user/repo".to_string());
        assert_eq!(repo.url(), Some("https://github.com/user/repo".to_string()));
    }

    #[test]
    fn test_repository_object_drops_invalid_scheme() {
        let repo = Repository::Object {
            url: Some("ssh://git@github.com/user/repo".to_string()),
        };
        assert_eq!(repo.url(), None);
    }

    #[test]
    fn test_repository_object_none() {
        let repo = Repository::Object { url: None };
        assert_eq!(repo.url(), None);
    }

    #[test]
    fn test_license_field_string() {
        let license = LicenseField::String("MIT".to_string());
        assert_eq!(license.as_string(), Some("MIT".to_string()));
    }

    #[test]
    fn test_license_field_object() {
        let license = LicenseField::Object {
            r#type: Some("Apache-2.0".to_string()),
        };
        assert_eq!(license.as_string(), Some("Apache-2.0".to_string()));
    }

    #[test]
    fn test_license_field_object_none() {
        let license = LicenseField::Object { r#type: None };
        assert_eq!(license.as_string(), None);
    }

    #[test]
    fn test_scoped_package_url_encoding() {
        let package_name = "@types/node";
        let encoded = if package_name.starts_with('@') {
            package_name.replace('/', "%2f")
        } else {
            package_name.to_string()
        };
        assert_eq!(encoded, "@types%2fnode");
    }

    #[test]
    fn test_normal_package_no_encoding() {
        let package_name = "lodash";
        let encoded = if package_name.starts_with('@') {
            package_name.replace('/', "%2f")
        } else {
            package_name.to_string()
        };
        assert_eq!(encoded, "lodash");
    }

    #[tokio::test]
    async fn npm_time_ignores_non_string_metadata_and_keeps_release_dates() {
        use serde_json::json;
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

        let server = MockServer::start().await;
        let registry = NpmRegistry::with_client_and_config(
            create_shared_client().unwrap(),
            &NpmRegistryConfig {
                url: Some(server.uri()),
                ..Default::default()
            },
        );
        let published = "2024-01-02T03:04:05Z";
        for (name, unpublished) in [
            ("artifactory", json!(null)),
            ("unpublished", json!({"versions": ["0.9.0"]})),
        ] {
            Mock::given(path(format!("/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "dist-tags": {"latest": "1.0.0"},
                    "versions": {"1.0.0": {}},
                    "time": {"1.0.0": published, "unpublished": unpublished}
                })))
                .mount(&server)
                .await;

            let info = registry.get_version_info(name).await.unwrap();
            assert_eq!(info.latest.as_deref(), Some("1.0.0"));
            assert_eq!(info.versions, ["1.0.0"]);
            assert_eq!(info.release_dates.len(), 1);
            assert_eq!(
                info.get_release_date("1.0.0"),
                Some(published.parse().unwrap())
            );
        }
    }

    #[test]
    fn test_deprecated_field_string_message() {
        let json = r#"{"deprecated": "use foo instead"}"#;
        let v: VersionMetadata = serde_json::from_str(json).unwrap();
        assert!(v.deprecated.as_ref().unwrap().is_deprecated());
    }

    #[test]
    fn test_deprecated_field_bool_false() {
        // Regression: react publishes `"deprecated": false` on some versions.
        // Previously broke deserialization of the entire package response.
        let json = r#"{"deprecated": false}"#;
        let v: VersionMetadata = serde_json::from_str(json).unwrap();
        assert!(!v.deprecated.as_ref().unwrap().is_deprecated());
    }

    #[test]
    fn test_deprecated_field_bool_true() {
        let json = r#"{"deprecated": true}"#;
        let v: VersionMetadata = serde_json::from_str(json).unwrap();
        assert!(v.deprecated.as_ref().unwrap().is_deprecated());
    }

    #[test]
    fn test_deprecated_field_absent() {
        let json = r#"{}"#;
        let v: VersionMetadata = serde_json::from_str(json).unwrap();
        assert!(v.deprecated.is_none());
    }

    #[test]
    fn test_deprecated_field_empty_string_not_deprecated() {
        let json = r#"{"deprecated": ""}"#;
        let v: VersionMetadata = serde_json::from_str(json).unwrap();
        assert!(!v.deprecated.as_ref().unwrap().is_deprecated());
    }

    #[test]
    fn test_package_response_with_mixed_deprecated_types() {
        // Regression: full PackageResponse must deserialize when versions mix
        // string and bool `deprecated` values (real-world react payload shape).
        let json = r#"{
            "dist-tags": {"latest": "19.2.5"},
            "versions": {
                "16.7.0": {"deprecated": false},
                "0.7.1": {"deprecated": "renamed to autoflow"},
                "19.2.5": {}
            }
        }"#;
        let pkg: PackageResponse = serde_json::from_str(json).unwrap();
        let versions = pkg.versions.unwrap();
        assert_eq!(versions.len(), 3);
        assert!(
            !versions
                .get("16.7.0")
                .unwrap()
                .deprecated
                .as_ref()
                .unwrap()
                .is_deprecated()
        );
        assert!(
            versions
                .get("0.7.1")
                .unwrap()
                .deprecated
                .as_ref()
                .unwrap()
                .is_deprecated()
        );
        assert!(versions.get("19.2.5").unwrap().deprecated.is_none());
    }

    #[test]
    fn test_with_client_and_config_default() {
        use crate::config::NpmRegistryConfig;
        use crate::registries::http_client::create_shared_client;

        let client = create_shared_client().unwrap();
        let config = NpmRegistryConfig::default();
        let registry = NpmRegistry::with_client_and_config(client, &config);

        assert_eq!(
            registry.get_registry_url("express").url(),
            Some("https://registry.npmjs.org")
        );
        assert_eq!(registry.get_registry_url("@other/pkg"), NpmRoute::BuiltIn);
    }

    #[test]
    fn test_with_client_and_config_custom_url() {
        use crate::config::NpmRegistryConfig;
        use crate::registries::http_client::create_shared_client;

        let client = create_shared_client().unwrap();
        let config = NpmRegistryConfig {
            url: Some("https://npm.company.com".to_string()),
            scoped: HashMap::new(),
            ..Default::default()
        };
        let registry = NpmRegistry::with_client_and_config(client, &config);

        assert_eq!(
            registry.get_registry_url("express"),
            NpmRoute::Explicit("https://npm.company.com")
        );
    }

    #[test]
    fn test_with_client_and_config_scoped() {
        use crate::config::{NpmRegistryConfig, NpmScopedConfig};
        use crate::registries::http_client::create_shared_client;

        let client = create_shared_client().unwrap();
        let mut scoped = HashMap::new();
        scoped.insert(
            "company".to_string(),
            NpmScopedConfig {
                url: "https://npm.internal.company.com".to_string(),
                auth: None,
            },
        );
        scoped.insert(
            "github".to_string(),
            NpmScopedConfig {
                url: "https://npm.pkg.github.com".to_string(),
                auth: None,
            },
        );
        let config = NpmRegistryConfig {
            url: Some("https://registry.npmjs.org".to_string()),
            scoped,
            ..Default::default()
        };
        let registry = NpmRegistry::with_client_and_config(client, &config);

        assert_eq!(
            registry.get_registry_url("express").url(),
            Some("https://registry.npmjs.org")
        );
        // End-to-end: verify routing works for scoped packages
        assert_eq!(
            registry.get_registry_url("@company/utils").url(),
            Some("https://npm.internal.company.com")
        );
        assert_eq!(
            registry.get_registry_url("@github/actions").url(),
            Some("https://npm.pkg.github.com")
        );
    }

    #[test]
    fn test_get_registry_url_default() {
        use crate::config::NpmRegistryConfig;
        use crate::registries::http_client::create_shared_client;

        let client = create_shared_client().unwrap();
        let config = NpmRegistryConfig::default();
        let registry = NpmRegistry::with_client_and_config(client, &config);

        // Non-scoped package should use default
        assert_eq!(
            registry.get_registry_url("express").url(),
            Some("https://registry.npmjs.org")
        );

        // Scoped package without specific config should use default
        assert_eq!(
            registry.get_registry_url("@types/node").url(),
            Some("https://registry.npmjs.org")
        );
    }

    #[test]
    fn test_get_registry_url_scoped() {
        use crate::config::{NpmRegistryConfig, NpmScopedConfig};
        use crate::registries::http_client::create_shared_client;

        let client = create_shared_client().unwrap();
        let mut scoped = HashMap::new();
        scoped.insert(
            "company".to_string(),
            NpmScopedConfig {
                url: "https://npm.company.com".to_string(),
                auth: None,
            },
        );
        let config = NpmRegistryConfig {
            url: Some("https://registry.npmjs.org".to_string()),
            scoped,
            ..Default::default()
        };
        let registry = NpmRegistry::with_client_and_config(client, &config);

        // Scoped package with matching config should use scoped URL
        assert_eq!(
            registry.get_registry_url("@company/utils").url(),
            Some("https://npm.company.com")
        );

        // Non-scoped package should use default
        assert_eq!(
            registry.get_registry_url("express").url(),
            Some("https://registry.npmjs.org")
        );

        // Scoped package without specific config should use default
        assert_eq!(
            registry.get_registry_url("@types/node").url(),
            Some("https://registry.npmjs.org")
        );
    }

    #[test]
    #[serial_test::serial]
    fn project_default_reuses_auth_for_the_same_explicit_registry_url() {
        use crate::config::{AuthConfig, NpmScopedConfig, ProjectNpmRegistries, ProjectNpmRoute};

        const VARIABLE: &str = "DEPSY_TEST_SHARED_NPM_TOKEN";
        let url = "https://packages.example/npm";
        let config = NpmRegistryConfig {
            scoped: HashMap::from([(
                "tools".to_owned(),
                NpmScopedConfig {
                    url: format!("{url}/"),
                    auth: Some(AuthConfig {
                        auth_type: "env".to_owned(),
                        variable: VARIABLE.to_owned(),
                    }),
                },
            )]),
            project: ProjectNpmRegistries {
                default: Some(ProjectNpmRoute::Url(url.to_owned())),
                scoped: HashMap::from([(
                    "other".to_owned(),
                    ProjectNpmRoute::Url("https://packages.example/other".to_owned()),
                )]),
                ..Default::default()
            },
            ..Default::default()
        };
        let previous = std::env::var_os(VARIABLE);
        // SAFETY: `#[serial]` excludes the other tests that change the environment, and
        // no other test uses this variable. Tests without `#[serial]` can still read the
        // environment from other threads. That residual race is accepted here, as in
        // the `auth/npmrc.rs` tests.
        unsafe {
            std::env::set_var(VARIABLE, "test-token");
        }
        let registry =
            NpmRegistry::with_client_and_config(create_shared_client().unwrap(), &config);
        // SAFETY: same as the `set_var` call above.
        unsafe {
            match previous {
                Some(value) => std::env::set_var(VARIABLE, value),
                None => std::env::remove_var(VARIABLE),
            }
        }

        let default = registry.get_registry_url("demo");
        assert_eq!(default, NpmRoute::Project(url));
        assert_eq!(
            registry.get_auth_headers(default.url().unwrap()).unwrap()[AUTHORIZATION],
            "Bearer test-token"
        );
        let other = registry.get_registry_url("@other/demo").url().unwrap();
        assert!(registry.get_auth_headers(other).is_none());
    }

    /// Builds the registry from JSON settings while `variables` are set.
    ///
    /// Callers must be `#[serial]` and use variable names no other test uses.
    fn registry_from_settings(
        settings: serde_json::Value,
        variables: &[(&str, &str)],
    ) -> NpmRegistry {
        let config: NpmRegistryConfig = serde_json::from_value(settings).unwrap();
        registry_with_env(&config, variables)
    }

    fn registry_with_env(config: &NpmRegistryConfig, variables: &[(&str, &str)]) -> NpmRegistry {
        let previous: Vec<_> = variables
            .iter()
            .map(|(name, _)| std::env::var_os(name))
            .collect();
        for (name, value) in variables {
            // SAFETY: `#[serial]` excludes the other tests that change the environment, and
            // no other test uses these variables. Tests without `#[serial]` can still read
            // the environment from other threads. That residual race is accepted here, as
            // in the `auth/npmrc.rs` tests.
            unsafe { std::env::set_var(name, value) };
        }
        let registry = NpmRegistry::with_client_and_config(create_shared_client().unwrap(), config);
        for ((name, _), value) in variables.iter().zip(previous) {
            // SAFETY: same as the `set_var` call above.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
        registry
    }

    fn bearer<'a>(registry: &'a NpmRegistry, package: &str) -> Option<&'a HeaderValue> {
        let url = registry.get_registry_url(package).url()?;
        registry.get_auth_headers(url)?.get(AUTHORIZATION)
    }

    #[test]
    #[serial_test::serial]
    fn default_registry_auth_applies_to_its_explicit_https_url() {
        const VARIABLE: &str = "DEPSY_TEST_DEFAULT_NPM_TOKEN";
        let registry = registry_from_settings(
            serde_json::json!({
                "url": "https://packages.example/npm",
                "auth": {"type": "env", "variable": VARIABLE},
                "scoped": {"other": {"url": "https://other.example/npm"}}
            }),
            &[(VARIABLE, "default-token")],
        );

        assert_eq!(bearer(&registry, "demo").unwrap(), "Bearer default-token");
        // A scope with no mapping of its own resolves to the default registry.
        assert_eq!(
            bearer(&registry, "@unmapped/demo").unwrap(),
            "Bearer default-token"
        );
        assert!(bearer(&registry, "@other/demo").is_none());
    }

    #[test]
    #[serial_test::serial]
    fn default_registry_auth_is_not_bound_to_a_project_selected_url() {
        use crate::config::{AuthConfig, ProjectNpmRegistries, ProjectNpmRoute};

        const VARIABLE: &str = "DEPSY_TEST_DEFAULT_NPM_TOKEN";
        let url = "https://packages.example/npm";
        let auth = Some(AuthConfig {
            auth_type: "env".to_owned(),
            variable: VARIABLE.to_owned(),
        });
        for explicit_url in [None, Some("  ".to_owned())] {
            let config = NpmRegistryConfig {
                url: explicit_url,
                auth: auth.clone(),
                project: ProjectNpmRegistries {
                    default: Some(ProjectNpmRoute::Url(url.to_owned())),
                    ..Default::default()
                },
                ..Default::default()
            };
            let registry = registry_with_env(&config, &[(VARIABLE, "default-token")]);

            assert_eq!(registry.get_registry_url("demo"), NpmRoute::Project(url));
            assert!(bearer(&registry, "demo").is_none());
        }
    }

    #[test]
    #[serial_test::serial]
    fn default_registry_auth_is_not_sent_over_http() {
        const VARIABLE: &str = "DEPSY_TEST_DEFAULT_NPM_TOKEN";
        let registry = registry_from_settings(
            serde_json::json!({
                "url": "http://packages.example/npm",
                "auth": {"type": "env", "variable": VARIABLE}
            }),
            &[(VARIABLE, "default-token")],
        );

        assert_eq!(
            registry.get_registry_url("demo"),
            NpmRoute::Explicit("http://packages.example/npm")
        );
        assert!(registry.auth_headers.is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn default_registry_auth_without_its_variable_sends_no_token() {
        const VARIABLE: &str = "DEPSY_TEST_UNSET_NPM_TOKEN";
        assert!(std::env::var_os(VARIABLE).is_none());
        let registry = registry_from_settings(
            serde_json::json!({
                "url": "https://packages.example/npm",
                "auth": {"type": "env", "variable": VARIABLE}
            }),
            &[],
        );

        assert!(registry.auth_headers.is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn default_registry_auth_without_its_variable_blocks_scoped_auth_for_the_same_url() {
        const DEFAULT: &str = "DEPSY_TEST_UNSET_NPM_TOKEN";
        const SCOPED: &str = "DEPSY_TEST_SCOPED_NPM_TOKEN";
        assert!(std::env::var_os(DEFAULT).is_none());
        let registry = registry_from_settings(
            serde_json::json!({
                "url": "https://packages.example/npm",
                "auth": {"type": "env", "variable": DEFAULT},
                "scoped": {
                    "company": {
                        "url": "https://packages.example/npm/",
                        "auth": {"type": "env", "variable": SCOPED}
                    },
                    "other": {
                        "url": "https://other.example/npm",
                        "auth": {"type": "env", "variable": SCOPED}
                    }
                }
            }),
            &[(SCOPED, "scoped-token")],
        );

        assert_eq!(bearer(&registry, "@company/demo"), None);
        assert_eq!(bearer(&registry, "demo"), None);
        assert_eq!(
            bearer(&registry, "@other/demo").and_then(|value| value.to_str().ok()),
            Some("Bearer scoped-token")
        );
    }

    #[test]
    #[serial_test::serial]
    fn default_registry_auth_with_an_invalid_header_token_blocks_scoped_auth_for_the_same_url() {
        const DEFAULT: &str = "DEPSY_TEST_DEFAULT_NPM_TOKEN";
        const SCOPED: &str = "DEPSY_TEST_SCOPED_NPM_TOKEN";
        let registry = registry_from_settings(
            serde_json::json!({
                "url": "https://packages.example/npm",
                "auth": {"type": "env", "variable": DEFAULT},
                "scoped": {
                    "company": {
                        "url": "https://packages.example/npm",
                        "auth": {"type": "env", "variable": SCOPED}
                    }
                }
            }),
            &[(DEFAULT, "bad\ntoken"), (SCOPED, "scoped-token")],
        );

        assert_eq!(bearer(&registry, "demo"), None);
        assert_eq!(bearer(&registry, "@company/demo"), None);
    }

    #[test]
    #[serial_test::serial]
    fn default_registry_auth_with_a_blank_token_sends_no_token() {
        const DEFAULT: &str = "DEPSY_TEST_DEFAULT_NPM_TOKEN";
        const SCOPED: &str = "DEPSY_TEST_SCOPED_NPM_TOKEN";
        for blank in ["", "  "] {
            let registry = registry_from_settings(
                serde_json::json!({
                    "url": "https://packages.example/npm",
                    "auth": {"type": "env", "variable": DEFAULT},
                    "scoped": {
                        "company": {
                            "url": "https://packages.example/npm",
                            "auth": {"type": "env", "variable": SCOPED}
                        }
                    }
                }),
                &[(DEFAULT, blank), (SCOPED, "scoped-token")],
            );

            assert_eq!(bearer(&registry, "demo"), None);
            assert_eq!(bearer(&registry, "@company/demo"), None);
        }
    }

    #[test]
    #[serial_test::serial]
    fn scoped_registry_auth_with_a_blank_token_sends_no_token() {
        const SCOPED: &str = "DEPSY_TEST_SCOPED_NPM_TOKEN";
        for blank in ["", "  "] {
            let registry = registry_from_settings(
                serde_json::json!({
                    "scoped": {
                        "company": {
                            "url": "https://packages.example/npm",
                            "auth": {"type": "env", "variable": SCOPED}
                        }
                    }
                }),
                &[(SCOPED, blank)],
            );

            assert_eq!(bearer(&registry, "@company/demo"), None);
        }
    }

    #[test]
    #[serial_test::serial]
    fn unusable_default_registry_auth_leaves_scoped_auth_for_the_same_url() {
        const SCOPED: &str = "DEPSY_TEST_SCOPED_NPM_TOKEN";
        for auth in [
            serde_json::json!({"type": "token", "variable": "DEPSY_TEST_DEFAULT_NPM_TOKEN"}),
            serde_json::json!({"type": "env", "variable": ""}),
        ] {
            let registry = registry_from_settings(
                serde_json::json!({
                    "url": "https://packages.example/npm",
                    "auth": auth,
                    "scoped": {
                        "company": {
                            "url": "https://packages.example/npm",
                            "auth": {"type": "env", "variable": SCOPED}
                        }
                    }
                }),
                &[(SCOPED, "scoped-token")],
            );

            assert_eq!(
                bearer(&registry, "demo").and_then(|value| value.to_str().ok()),
                Some("Bearer scoped-token")
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn default_registry_auth_wins_over_scoped_auth_for_the_same_url() {
        const DEFAULT: &str = "DEPSY_TEST_DEFAULT_NPM_TOKEN";
        const SCOPED: &str = "DEPSY_TEST_SCOPED_NPM_TOKEN";
        // Several scopes share the URL so that any map iteration order is covered.
        let scoped: serde_json::Map<String, serde_json::Value> = ["a", "b", "c", "d"]
            .into_iter()
            .map(|scope| {
                let entry = serde_json::json!({
                    "url": "https://packages.example/npm/",
                    "auth": {"type": "env", "variable": SCOPED}
                });
                (scope.to_owned(), entry)
            })
            .collect();
        let registry = registry_from_settings(
            serde_json::json!({
                "url": "https://packages.example/npm",
                "auth": {"type": "env", "variable": DEFAULT},
                "scoped": scoped
            }),
            &[(DEFAULT, "default-token"), (SCOPED, "scoped-token")],
        );

        assert_eq!(bearer(&registry, "demo").unwrap(), "Bearer default-token");
        assert_eq!(
            bearer(&registry, "@a/demo").unwrap(),
            "Bearer default-token"
        );
        assert_eq!(registry.auth_headers.len(), 1);
    }

    /// Registry whose scopes each read the token variable paired with them.
    fn registry_with_scoped_auth(
        entries: &[(&str, &str, &str)],
        variables: &[(&str, &str)],
    ) -> NpmRegistry {
        use crate::config::{AuthConfig, NpmScopedConfig};

        let mut scoped = HashMap::new();
        for (scope, url, variable) in entries {
            scoped.insert(
                (*scope).to_owned(),
                NpmScopedConfig {
                    url: (*url).to_owned(),
                    auth: Some(AuthConfig {
                        auth_type: "env".to_owned(),
                        variable: (*variable).to_owned(),
                    }),
                },
            );
        }
        let config = NpmRegistryConfig {
            url: Some("https://packages.example/npm".to_owned()),
            scoped,
            ..Default::default()
        };
        registry_with_env(&config, variables)
    }

    const SCOPE_TOKEN_A: &str = "DEPSY_TEST_SCOPE_A_NPM_TOKEN";
    const SCOPE_TOKEN_B: &str = "DEPSY_TEST_SCOPE_B_NPM_TOKEN";

    #[test]
    #[serial_test::serial]
    fn scoped_auth_for_a_shared_url_uses_the_first_scope_in_sort_order() {
        const URL: &str = "https://packages.example/npm";
        // Many later scopes share the URL, so a result that follows the map
        // iteration order fails almost surely, whatever the insertion order.
        let mut entries = vec![("team-a", URL, SCOPE_TOKEN_A)];
        let losers: Vec<String> = (0..16).map(|index| format!("team-b{index:02}")).collect();
        entries.extend(
            losers
                .iter()
                .map(|scope| (scope.as_str(), URL, SCOPE_TOKEN_B)),
        );
        let variables = [(SCOPE_TOKEN_A, "token-a"), (SCOPE_TOKEN_B, "token-b")];

        for reversed in [false, true] {
            if reversed {
                entries.reverse();
            }
            let registry = registry_with_scoped_auth(&entries, &variables);

            assert_eq!(bearer(&registry, "@team-a/demo").unwrap(), "Bearer token-a");
            assert_eq!(
                bearer(&registry, "@team-b00/demo").unwrap(),
                "Bearer token-a"
            );
            // The default route uses the same URL.
            assert_eq!(bearer(&registry, "demo").unwrap(), "Bearer token-a");
        }
    }

    #[test]
    #[serial_test::serial]
    fn scoped_auth_for_urls_differing_by_a_trailing_slash_uses_the_first_scope() {
        let mut entries = vec![("team-a", "https://packages.example/npm/", SCOPE_TOKEN_A)];
        let losers: Vec<String> = (0..16).map(|index| format!("team-b{index:02}")).collect();
        entries.extend(losers.iter().map(|scope| {
            (
                scope.as_str(),
                "https://packages.example/npm",
                SCOPE_TOKEN_B,
            )
        }));
        let registry = registry_with_scoped_auth(
            &entries,
            &[(SCOPE_TOKEN_A, "token-a"), (SCOPE_TOKEN_B, "token-b")],
        );

        assert_eq!(bearer(&registry, "@team-a/demo").unwrap(), "Bearer token-a");
        assert_eq!(
            bearer(&registry, "@team-b07/demo").unwrap(),
            "Bearer token-a"
        );
        assert_eq!(registry.auth_headers.len(), 1);
    }

    #[test]
    #[serial_test::serial]
    fn scoped_auth_for_a_shared_url_skips_a_scope_without_a_usable_token() {
        const URL: &str = "https://packages.example/npm";
        const UNSET: &str = "DEPSY_TEST_UNSET_NPM_TOKEN";
        assert!(std::env::var_os(UNSET).is_none());
        let entries = [
            ("team-a", URL, UNSET),
            ("team-b", URL, SCOPE_TOKEN_A),
            ("team-c", URL, SCOPE_TOKEN_B),
        ];
        for unusable in [None, Some(""), Some("bad\ntoken")] {
            let mut variables = vec![(SCOPE_TOKEN_A, "token-b"), (SCOPE_TOKEN_B, "token-c")];
            variables.extend(unusable.map(|value| (UNSET, value)));
            let registry = registry_with_scoped_auth(&entries, &variables);

            assert_eq!(bearer(&registry, "@team-a/demo").unwrap(), "Bearer token-b");
            assert_eq!(bearer(&registry, "@team-c/demo").unwrap(), "Bearer token-b");
        }
    }

    #[test]
    #[serial_test::serial]
    fn scoped_auth_for_a_shared_url_sorts_scope_names_byte_wise() {
        const URL: &str = "https://shared.example/npm";
        const OTHER_URL: &str = "https://other.example/npm";
        // Byte order differs from the case-insensitive and the numeric order.
        let entries = [
            ("Zeta", URL, SCOPE_TOKEN_A),
            ("alpha", URL, SCOPE_TOKEN_B),
            ("team-10", OTHER_URL, SCOPE_TOKEN_A),
            ("team-2", OTHER_URL, SCOPE_TOKEN_B),
        ];
        let registry = registry_with_scoped_auth(
            &entries,
            &[(SCOPE_TOKEN_A, "token-a"), (SCOPE_TOKEN_B, "token-b")],
        );

        assert_eq!(bearer(&registry, "@alpha/demo").unwrap(), "Bearer token-a");
        assert_eq!(bearer(&registry, "@team-2/demo").unwrap(), "Bearer token-a");
    }

    #[test]
    #[serial_test::serial]
    fn scoped_auth_ignores_an_entry_shadowed_by_another_spelling_of_its_scope() {
        const SHARED_URL: &str = "https://shared.example/npm";
        // `@team` routes the scope, so the `team` entry never routes a package
        // and must not win the token of the URL it shares with `zeta`.
        let entries = [
            ("@team", "https://team.example/npm", SCOPE_TOKEN_A),
            ("team", SHARED_URL, SCOPE_TOKEN_B),
            ("zeta", SHARED_URL, SCOPE_TOKEN_A),
        ];
        let registry = registry_with_scoped_auth(
            &entries,
            &[(SCOPE_TOKEN_A, "token-a"), (SCOPE_TOKEN_B, "token-b")],
        );

        assert_eq!(bearer(&registry, "@zeta/demo").unwrap(), "Bearer token-a");
        assert_eq!(bearer(&registry, "@team/demo").unwrap(), "Bearer token-a");
    }

    fn candidate<'a>(scope: &'a str, key: &str, token: &str) -> ScopedCandidate<'a> {
        ScopedCandidate {
            scope,
            key: key.to_owned(),
            token: token.to_owned(),
            headers: bearer_headers(token).unwrap(),
        }
    }

    #[test]
    fn scoped_token_conflicts_name_each_losing_scope_once() {
        // A path and a port: the conflict keeps the host and the port only.
        const URL: &str = "https://packages.example:8443/private/npm";
        let (winners, conflicts) = pick_scoped_tokens([
            candidate("team-a", URL, "token-a"),
            candidate("team-b", URL, "token-b"),
            // Same token as the winner: not a conflict.
            candidate("team-c", URL, "token-a"),
            candidate("team-d", "https://packages.example/private/npm", "token-d"),
            candidate("team-e", "https://packages.example/private/npm", "token-e"),
            candidate("team-f", URL, "token-f"),
        ]);

        // Winners keep the order of the candidates.
        let winning_scopes: Vec<_> = winners.iter().map(|winner| winner.scope).collect();
        assert_eq!(winning_scopes, ["team-a", "team-d"]);
        assert_eq!(
            conflicts,
            [
                ScopedTokenConflict {
                    winner: "team-a",
                    loser: "team-b",
                    host: Some("packages.example:8443".to_owned()),
                },
                ScopedTokenConflict {
                    winner: "team-d",
                    loser: "team-e",
                    host: Some("packages.example".to_owned()),
                },
                ScopedTokenConflict {
                    winner: "team-a",
                    loser: "team-f",
                    host: Some("packages.example:8443".to_owned()),
                },
            ]
        );
    }

    #[tokio::test]
    async fn project_packument_is_read_only_within_the_size_limit() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let body = r#"{"description":"test package"}"#;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .mount(&server)
            .await;

        let client = create_shared_client().unwrap();
        let response = client.get(server.uri()).send().await.unwrap();
        let package = read_project_packument(response, body.len()).await.unwrap();
        assert_eq!(package.description.as_deref(), Some("test package"));

        let response = client.get(server.uri()).send().await.unwrap();
        let error = read_project_packument(response, body.len() - 1)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("metadata size limit"));
    }

    #[test]
    fn test_auth_not_attached_for_http_urls() {
        use crate::config::{AuthConfig, NpmRegistryConfig, NpmScopedConfig};
        use crate::registries::http_client::create_shared_client;

        let client = create_shared_client().unwrap();
        let mut scoped = HashMap::new();

        // Configure a scope with HTTP (insecure) URL and auth
        scoped.insert(
            "insecure".to_string(),
            NpmScopedConfig {
                url: "http://insecure.registry.com".to_string(), // HTTP, not HTTPS
                auth: Some(AuthConfig {
                    auth_type: "env".to_string(),
                    variable: "SOME_TOKEN".to_string(),
                }),
            },
        );

        // Configure a scope with HTTPS (secure) URL - no auth for this test
        scoped.insert(
            "secure".to_string(),
            NpmScopedConfig {
                url: "https://secure.registry.com".to_string(),
                auth: None,
            },
        );

        let config = NpmRegistryConfig {
            url: Some("https://registry.npmjs.org".to_string()),
            scoped,
            ..Default::default()
        };
        let registry = NpmRegistry::with_client_and_config(client, &config);

        assert_eq!(
            registry.get_registry_url("@insecure/pkg"),
            NpmRoute::Explicit("http://insecure.registry.com")
        );

        // But auth headers should NOT be attached for the HTTP URL
        assert!(
            !registry
                .auth_headers
                .contains_key("http://insecure.registry.com"),
            "Auth headers should not be attached to HTTP URLs"
        );
    }
}
