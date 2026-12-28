//! # crates.io Registry Client
//!
//! This module implements a client for the [crates.io](https://crates.io) registry,
//! the official Rust package registry managed by the Rust Foundation.
//!
//! ## Two Sources
//!
//! - **Versions** come from the sparse index, `https://index.crates.io`: version numbers, yanked
//!   status and release dates. The index is a set of static files and has no rate limit.
//! - **Metadata** comes from the API, `https://crates.io/api/v1`: description, homepage,
//!   repository and license, which the index does not have. The callers load it in the
//!   background, so that it never delays the versions.
//!
//! The API stops returning the versions of a crate on 2027-02-01: `versions` is then `null`,
//! unless the request asks for the default version.
//!
//! ## Rate Limiting
//!
//! The crates.io API enforces **strict rate limits** to protect the service.
//! This client implements a built-in rate limiter that enforces **1 API request per second**.
//!
//! **Exceeding the rate limit may result in IP-based blocking.**
//!
//! ## Endpoints Used
//!
//! ### Fetch the Versions
//!
//! - **Endpoint**: `GET https://index.crates.io/{prefix}/{crate_name}`
//! - **Response**: one JSON entry per line and per version, oldest first
//! - **Fields**: `vers`, `yanked` and `pubtime`
//!
//! ### Fetch the Metadata
//!
//! - **Endpoint**: `GET /api/v1/crates/{crate_name}?include=default_version`
//! - **Fields**:
//!   - `crate.name`: Name as it was published
//!   - `crate.description`: Package description
//!   - `crate.homepage`: Optional homepage URL
//!   - `crate.repository`: Optional repository URL
//!   - `versions[0].license`: License of the default version (SPDX expression)
//!
//! ## Edge Cases and Quirks
//!
//! - **Name normalization**: The API treats underscores and hyphens as equivalent
//!   (`foo-bar` = `foo_bar`), but the index only has the published name. When the index does not
//!   list a name, the client asks the API how it was published.
//! - **Case sensitivity**: Names are case-insensitive, index paths are lowercase
//! - **Yanked versions**: Still available but marked; users are warned
//!
//! ## Error Handling
//!
//! - **Network errors**: Returned as `anyhow::Error`
//! - **API errors**: Non-success status codes return an error
//!
//! ## External References
//!
//! - [crates.io Data Access](https://crates.io/data-access)
//! - [crates.io Policies](https://crates.io/policies)
//! - [Registry Index Format](https://doc.rust-lang.org/cargo/reference/registry-index.html)

use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Client;
use serde::Deserialize;
use tokio::sync::Mutex;

use super::cargo_sparse::{ensure_crate_name, fetch_index};
use super::http_client::create_shared_client;
use super::{Registry, VersionInfo};

/// API that has the crate metadata, limited to one request per second.
const API_URL: &str = "https://crates.io/api/v1";

/// Sparse index that has the crate versions, without a rate limit.
const INDEX_URL: &str = "https://index.crates.io";

/// Rate limiter to respect crates.io's 1 request/second limit
struct RateLimiter {
    last_request: Instant,
    min_interval: Duration,
}

impl RateLimiter {
    fn new(requests_per_second: f64) -> Self {
        Self {
            last_request: Instant::now() - Duration::from_secs(10),
            min_interval: Duration::from_secs_f64(1.0 / requests_per_second),
        }
    }

    async fn wait(&mut self) {
        let elapsed = self.last_request.elapsed();
        if elapsed < self.min_interval {
            tokio::time::sleep(self.min_interval - elapsed).await;
        }
        self.last_request = Instant::now();
    }
}

/// Client for the crates.io registry
pub struct CratesIoRegistry {
    client: Arc<Client>,
    rate_limiter: Arc<Mutex<RateLimiter>>,
    base_url: String,
    index_url: String,
}

impl CratesIoRegistry {
    /// Creates a CratesIoRegistry that uses the provided shared HTTP client.
    ///
    /// The registry will use the given `client` for all HTTP requests, enforce a
    /// default rate limit of 1 API request per second, and target the crates.io API
    /// and sparse index.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use std::sync::Arc;
    /// use depsy_lsp::registries::crates_io::CratesIoRegistry;
    /// use depsy_lsp::registries::http_client::create_shared_client;
    ///
    /// let client = create_shared_client().expect("failed to create client");
    /// let registry = CratesIoRegistry::with_client(client);
    /// ```
    pub fn with_client(client: Arc<Client>) -> Self {
        Self::with_urls(client, API_URL.to_string(), INDEX_URL.to_string())
    }

    /// Creates a client of the API at `base_url` and of the index at `index_url`.
    pub(crate) fn with_urls(client: Arc<Client>, base_url: String, index_url: String) -> Self {
        Self {
            client,
            rate_limiter: Arc::new(Mutex::new(RateLimiter::new(1.0))),
            base_url,
            index_url,
        }
    }

    /// Fetches the description, links and license of a crate.
    ///
    /// This is an API request, so it waits for its turn under the rate limit.
    ///
    /// # Errors
    ///
    /// Returns an error if `package_name` is not a valid crate name, or if the request fails.
    pub async fn get_metadata(&self, package_name: &str) -> anyhow::Result<CrateMetadata> {
        let response = self.fetch_crate(package_name).await?;
        Ok(CrateMetadata {
            description: response.crate_info.description,
            homepage: response.crate_info.homepage,
            repository: response.crate_info.repository,
            license: response
                .versions
                .and_then(|versions| versions.into_iter().next())
                .and_then(|version| version.license),
        })
    }

    async fn fetch_crate(&self, package_name: &str) -> anyhow::Result<CrateResponse> {
        ensure_crate_name(package_name)?;
        self.rate_limiter.lock().await.wait().await;

        let url = format!(
            "{}/crates/{package_name}?include=default_version",
            self.base_url
        );
        let response = self.client.get(&url).send().await?;
        anyhow::ensure!(
            response.status().is_success(),
            "Failed to fetch crate info for {package_name}: {}",
            response.status()
        );
        Ok(response.json().await?)
    }
}

impl Default for CratesIoRegistry {
    /// Creates a `CratesIoRegistry` configured with a shared HTTP client and default rate limiting.
    ///
    /// The registry is initialized with a shared `reqwest::Client`, a 1 request/second API rate
    /// limiter, and the default crates.io API and index URLs.
    ///
    /// # Panics
    ///
    /// This function will panic if creating the shared HTTP client fails.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use depsy_lsp::registries::crates_io::CratesIoRegistry;
    ///
    /// let _registry = CratesIoRegistry::default();
    /// ```
    fn default() -> Self {
        Self::with_client(create_shared_client().expect("Failed to create HTTP client"))
    }
}

/// What the index does not say about a crate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CrateMetadata {
    pub description: Option<String>,
    pub homepage: Option<String>,
    pub repository: Option<String>,
    pub license: Option<String>,
}

impl CrateMetadata {
    /// Reads the metadata that `info` holds.
    pub fn of(info: &VersionInfo) -> Self {
        Self {
            description: info.description.clone(),
            homepage: info.homepage.clone(),
            repository: info.repository.clone(),
            license: info.license.clone(),
        }
    }

    /// Replaces the metadata of `info`, leaving its versions alone.
    pub fn apply_to(self, info: &mut VersionInfo) {
        info.description = self.description;
        info.homepage = self.homepage;
        info.repository = self.repository;
        info.license = self.license;
    }

    /// Whether there is nothing to show, as when the metadata was never loaded.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

// API response structures
#[derive(Debug, Deserialize)]
struct CrateResponse {
    #[serde(rename = "crate")]
    crate_info: CrateInfo,
    versions: Option<Vec<VersionEntry>>,
}

#[derive(Debug, Deserialize)]
struct CrateInfo {
    name: String,
    description: Option<String>,
    homepage: Option<String>,
    repository: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VersionEntry {
    license: Option<String>,
}

impl Registry for CratesIoRegistry {
    fn http_client(&self) -> Arc<Client> {
        Arc::clone(&self.client)
    }

    /// Fetches the versions of a crate from the index.
    ///
    /// The metadata fields are left empty: see [`CratesIoRegistry::get_metadata`].
    async fn get_version_info(&self, package_name: &str) -> anyhow::Result<VersionInfo> {
        if let Some(info) = fetch_index(&self.client, &self.index_url, None, package_name).await? {
            return Ok(info);
        }

        // Cargo accepts `serde-json` for `serde_json`, but the index only has the published name
        if package_name.contains(['-', '_']) {
            let published = self.fetch_crate(package_name).await?.crate_info.name;
            if let Some(info) = fetch_index(&self.client, &self.index_url, None, &published).await?
            {
                return Ok(info);
            }
        }
        anyhow::bail!("crates.io has no crate named {package_name}")
    }
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    async fn serve(server: &MockServer, at: &str, body: &str) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(server)
            .await;
    }

    fn registry_at(server: &MockServer) -> CratesIoRegistry {
        CratesIoRegistry::with_urls(
            create_shared_client().unwrap(),
            format!("{}/api/v1", server.uri()),
            format!("{}/index", server.uri()),
        )
    }

    async fn requested_paths(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| request.url.path().to_string())
            .collect()
    }

    #[tokio::test]
    async fn versions_survive_a_crate_response_without_them() {
        // Given crates.io as it answers from 2027-02-01, with no versions in the crate response
        let server = MockServer::start().await;
        serve(
            &server,
            "/api/v1/crates/serde",
            r#"{"categories":null,"crate":{"id":"serde","name":"serde","description":"A framework","homepage":"https://serde.rs","repository":"https://github.com/serde-rs/serde","max_stable_version":"1.0.2","versions":null},"keywords":null,"versions":null}"#,
        )
        .await;
        serve(
            &server,
            "/index/se/rd/serde",
            concat!(
                r#"{"name":"serde","vers":"1.0.0","yanked":false}"#,
                "\n",
                r#"{"name":"serde","vers":"1.0.1","yanked":true}"#,
                "\n",
                r#"{"name":"serde","vers":"1.0.2","yanked":false}"#,
                "\n",
            ),
        )
        .await;
        let registry = registry_at(&server);

        // When the crate is looked up
        let info = registry.get_version_info("serde").await.unwrap();
        let metadata = registry.get_metadata("serde").await.unwrap();

        // Then its versions are listed newest first, without the yanked one
        assert_eq!(info.versions, ["1.0.2", "1.0.0"]);
        assert_eq!(info.yanked_versions, ["1.0.1"]);
        assert_eq!(metadata.description.as_deref(), Some("A framework"));
        assert_eq!(metadata.license, None);
    }

    #[tokio::test]
    async fn versions_are_read_without_an_api_request() {
        let server = MockServer::start().await;
        serve(
            &server,
            "/index/se/rd/serde",
            r#"{"name":"serde","vers":"1.0.0"}"#,
        )
        .await;

        registry_at(&server)
            .get_version_info("serde")
            .await
            .unwrap();

        assert_eq!(requested_paths(&server).await, ["/index/se/rd/serde"]);
    }

    #[tokio::test]
    async fn metadata_has_the_license_of_the_default_version() {
        // Given an API that only returns a version when the default one is asked for
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/crates/serde"))
            .and(query_param("include", "default_version"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"crate":{"name":"serde","description":"A framework","homepage":"https://serde.rs","repository":"https://github.com/serde-rs/serde"},"versions":[{"num":"1.0.2","license":"MIT OR Apache-2.0"}]}"#,
            ))
            .mount(&server)
            .await;

        let metadata = registry_at(&server).get_metadata("serde").await.unwrap();

        assert_eq!(
            metadata,
            CrateMetadata {
                description: Some("A framework".to_string()),
                homepage: Some("https://serde.rs".to_string()),
                repository: Some("https://github.com/serde-rs/serde".to_string()),
                license: Some("MIT OR Apache-2.0".to_string()),
            }
        );
    }

    #[tokio::test]
    async fn a_hyphen_for_an_underscore_finds_the_published_crate() {
        // Given an index that only has the published name, and an API that accepts both
        let server = MockServer::start().await;
        serve(
            &server,
            "/api/v1/crates/serde-json",
            r#"{"crate":{"name":"serde_json"},"versions":null}"#,
        )
        .await;
        serve(
            &server,
            "/index/se/rd/serde_json",
            r#"{"name":"serde_json","vers":"1.0.0"}"#,
        )
        .await;

        let info = registry_at(&server)
            .get_version_info("serde-json")
            .await
            .unwrap();

        assert_eq!(info.versions, ["1.0.0"]);
    }

    #[tokio::test]
    async fn an_unknown_crate_is_an_error() {
        let server = MockServer::start().await;

        let error = registry_at(&server)
            .get_version_info("nosuchcrate")
            .await
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            "crates.io has no crate named nosuchcrate"
        );
        assert_eq!(requested_paths(&server).await, ["/index/no/su/nosuchcrate"]);
    }
}
