//! # Cargo Sparse Registry Client
//!
//! Client for alternative Cargo registries using the sparse index protocol.
//! Supports registries like Kellnr, Cloudsmith, and other Cargo-compatible registries.
//!
//! The [`crates_io`](super::crates_io) client reads the crates.io index through the same code.

use std::cmp::Reverse;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, StatusCode};
use serde::Deserialize;

use super::http_client::create_shared_client;
use super::version_utils::is_prerelease_rust;
use super::{Registry, VersionInfo};

/// Compute the sparse index path for a crate name.
///
/// Path format follows the Cargo registry index specification:
/// - 1 character: `1/{name}`
/// - 2 characters: `2/{name}`
/// - 3 characters: `3/{first_char}/{name}`
/// - 4+ characters: `{first_two}/{next_two}/{name}`
fn sparse_index_path(name: &str) -> String {
    let name = name.to_lowercase();
    match name.len() {
        0 => name,
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    }
}

/// A single entry from the sparse index (one JSON line per version)
#[derive(Debug, Deserialize)]
struct SparseIndexEntry {
    #[allow(dead_code)]
    name: String,
    vers: String,
    #[serde(default)]
    yanked: bool,
    /// Publication time in RFC 3339, which registries may leave out
    pubtime: Option<String>,
}

/// Checks that `name` only holds the characters a registry accepts in a crate name.
///
/// The name comes from a manifest and ends up in a URL path.
///
/// # Errors
///
/// Returns an error if `name` is empty or holds anything but ASCII letters, digits, `-` and `_`.
pub(super) fn ensure_crate_name(name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')),
        "Invalid crate name: {name:?}"
    );
    Ok(())
}

/// Reads the versions of the crate `name` from the sparse index at `index_url`.
///
/// Returns `None` when the index does not list the crate. The index has no description, links
/// or license, so the metadata fields are left empty.
///
/// # Errors
///
/// Returns an error if `name` is not a valid crate name, if the request fails, or if the index
/// file has no readable version.
pub(super) async fn fetch_index(
    client: &Client,
    index_url: &str,
    auth_headers: Option<&HeaderMap>,
    name: &str,
) -> anyhow::Result<Option<VersionInfo>> {
    ensure_crate_name(name)?;

    let mut request = client.get(format!("{index_url}/{}", sparse_index_path(name)));
    if let Some(headers) = auth_headers {
        request = request.headers(headers.clone());
    }
    let response = request.send().await?;
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    anyhow::ensure!(
        response.status().is_success(),
        "Failed to fetch the index file of {name}: {}",
        response.status()
    );

    let info = parse_index(name, &response.text().await?);
    anyhow::ensure!(
        !(info.versions.is_empty() && info.yanked_versions.is_empty()),
        "The index file of {name} has no readable version"
    );
    Ok(Some(info))
}

/// Parses an index file: one JSON entry per line, oldest version first.
///
/// Entries that do not parse are skipped with a warning. The version lists are returned highest
/// first, since the completions label the first version as the latest.
fn parse_index(name: &str, body: &str) -> VersionInfo {
    let mut info = VersionInfo::default();
    for line in body.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let entry = match serde_json::from_str::<SparseIndexEntry>(line) {
            Ok(entry) => entry,
            Err(e) => {
                tracing::warn!("Failed to parse sparse index entry for {name}: {e}");
                continue;
            }
        };
        if let Some(date) = entry
            .pubtime
            .as_deref()
            .and_then(|date| DateTime::parse_from_rfc3339(date).ok())
        {
            info.release_dates
                .insert(entry.vers.clone(), date.with_timezone(&Utc));
        }
        if entry.yanked {
            info.yanked_versions.push(entry.vers);
        } else {
            info.versions.push(entry.vers);
        }
    }

    // Not the publication order: a backport may be published after the highest version
    info.versions
        .sort_by_cached_key(|version| Reverse(precedence(version)));
    info.yanked_versions
        .sort_by_cached_key(|version| Reverse(precedence(version)));

    let highest = |prerelease: bool| {
        let mut versions = info.versions.iter();
        versions
            .find(|version| is_prerelease_rust(version) == prerelease)
            .cloned()
    };
    info.latest = highest(false);
    info.latest_prerelease = highest(true);
    info.yanked = info.yanked_versions.first().is_some_and(|yanked| {
        info.versions
            .first()
            .is_none_or(|available| precedence(yanked) > precedence(available))
    });
    info
}

/// Semver rank of `version`; a version that does not parse ranks lowest.
fn precedence(version: &str) -> Option<semver::Version> {
    semver::Version::parse(version).ok()
}

/// Client for Cargo sparse registries (alternative registries)
pub struct CargoSparseRegistry {
    client: Arc<Client>,
    index_url: String,
    auth_headers: Option<HeaderMap>,
}

impl CargoSparseRegistry {
    /// Create a new sparse registry client with the given configuration.
    pub fn with_client_and_config(
        client: Arc<Client>,
        index_url: String,
        auth_token: Option<String>,
    ) -> Self {
        let auth_headers = auth_token.and_then(|token| {
            let mut headers = HeaderMap::new();
            let auth_value = format!("Bearer {token}");
            if let Ok(value) = HeaderValue::from_str(&auth_value) {
                headers.insert(AUTHORIZATION, value);
                Some(headers)
            } else {
                None
            }
        });

        Self {
            client,
            index_url: index_url.trim_end_matches('/').to_string(),
            auth_headers,
        }
    }
}

impl Default for CargoSparseRegistry {
    fn default() -> Self {
        Self::with_client_and_config(
            create_shared_client().expect("Failed to create HTTP client"),
            String::new(),
            None,
        )
    }
}

impl Registry for CargoSparseRegistry {
    fn http_client(&self) -> Arc<Client> {
        Arc::clone(&self.client)
    }

    async fn get_version_info(&self, package_name: &str) -> anyhow::Result<VersionInfo> {
        fetch_index(
            &self.client,
            &self.index_url,
            self.auth_headers.as_ref(),
            package_name,
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("The registry index does not list {package_name}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sparse_index_path_single_char() {
        assert_eq!(sparse_index_path("a"), "1/a");
    }

    #[test]
    fn test_sparse_index_path_two_chars() {
        assert_eq!(sparse_index_path("ab"), "2/ab");
    }

    #[test]
    fn test_sparse_index_path_three_chars() {
        assert_eq!(sparse_index_path("foo"), "3/f/foo");
    }

    #[test]
    fn test_sparse_index_path_four_plus_chars() {
        assert_eq!(sparse_index_path("serde"), "se/rd/serde");
        assert_eq!(sparse_index_path("tokio"), "to/ki/tokio");
        assert_eq!(sparse_index_path("my-crate"), "my/-c/my-crate");
    }

    #[test]
    fn test_sparse_index_path_case_insensitive() {
        assert_eq!(sparse_index_path("Serde"), "se/rd/serde");
        assert_eq!(sparse_index_path("TOKIO"), "to/ki/tokio");
    }

    #[test]
    fn test_parse_sparse_index_entry() {
        let line = r#"{"name":"serde","vers":"1.0.0","deps":[],"cksum":"abc","features":{},"yanked":false}"#;
        let entry: SparseIndexEntry = serde_json::from_str(line).unwrap();
        assert_eq!(entry.name, "serde");
        assert_eq!(entry.vers, "1.0.0");
        assert!(!entry.yanked);
    }

    #[test]
    fn test_parse_sparse_index_entry_yanked() {
        let line = r#"{"name":"serde","vers":"0.9.0","deps":[],"cksum":"abc","features":{},"yanked":true}"#;
        let entry: SparseIndexEntry = serde_json::from_str(line).unwrap();
        assert_eq!(entry.vers, "0.9.0");
        assert!(entry.yanked);
    }

    #[test]
    fn index_versions_are_listed_highest_first() {
        // Given an index file, which lists the oldest version first
        let body = concat!(
            r#"{"name":"a","vers":"1.0.0","yanked":false}"#,
            "\n",
            r#"{"name":"a","vers":"1.0.1","yanked":true}"#,
            "\n",
            r#"{"name":"a","vers":"1.1.0","yanked":true}"#,
            "\n",
            r#"{"name":"a","vers":"2.0.0-rc.1","yanked":false}"#,
            "\n",
            r#"{"name":"a","vers":"2.0.0","yanked":false}"#,
            "\n",
        );

        // When it is parsed
        let info = parse_index("a", body);

        // Then both lists start with the highest version
        assert_eq!(info.versions, ["2.0.0", "2.0.0-rc.1", "1.0.0"]);
        assert_eq!(info.yanked_versions, ["1.1.0", "1.0.1"]);
        assert_eq!(info.latest.as_deref(), Some("2.0.0"));
        assert_eq!(info.latest_prerelease.as_deref(), Some("2.0.0-rc.1"));
        assert!(!info.yanked);
    }

    #[test]
    fn a_backport_is_listed_below_the_highest_version_published_before_it() {
        let body = concat!(
            r#"{"name":"a","vers":"1.0.9"}"#,
            "\n",
            r#"{"name":"a","vers":"2.0.1","yanked":true}"#,
            "\n",
            r#"{"name":"a","vers":"2.0.0"}"#,
            "\n",
            r#"{"name":"a","vers":"1.0.11","yanked":true}"#,
            "\n",
            r#"{"name":"a","vers":"1.0.10"}"#,
            "\n",
        );

        let info = parse_index("a", body);

        assert_eq!(info.latest.as_deref(), Some("2.0.0"));
        assert_eq!(info.versions, ["2.0.0", "1.0.10", "1.0.9"]);
        assert_eq!(info.yanked_versions, ["2.0.1", "1.0.11"]);
    }

    #[test]
    fn a_crate_is_yanked_when_its_highest_version_is() {
        let highest_yanked = concat!(
            r#"{"name":"a","vers":"1.0.0"}"#,
            "\n",
            r#"{"name":"a","vers":"1.0.1","yanked":true}"#,
        );
        let all_yanked = r#"{"name":"a","vers":"1.0.0","yanked":true}"#;

        assert!(parse_index("a", highest_yanked).yanked);
        assert!(parse_index("a", all_yanked).yanked);
    }

    #[test]
    fn release_dates_come_from_the_index_when_it_has_them() {
        let body = concat!(
            r#"{"name":"a","vers":"1.0.0"}"#,
            "\n",
            r#"{"name":"a","vers":"1.0.1","pubtime":null}"#,
            "\n",
            r#"{"name":"a","vers":"1.0.2","pubtime":"yesterday"}"#,
            "\n",
            r#"{"name":"a","vers":"1.0.3","pubtime":"2026-01-02T03:04:05Z"}"#,
            "\n",
        );

        let info = parse_index("a", body);

        assert_eq!(info.versions, ["1.0.3", "1.0.2", "1.0.1", "1.0.0"]);
        assert_eq!(info.release_dates.len(), 1);
        assert_eq!(
            info.release_dates["1.0.3"].to_rfc3339(),
            "2026-01-02T03:04:05+00:00"
        );
    }

    #[test]
    fn an_unreadable_index_line_is_skipped() {
        let info = parse_index("a", "not json\n\n{\"name\":\"a\",\"vers\":\"1.0.0\"}\n");

        assert_eq!(info.versions, ["1.0.0"]);
    }

    #[tokio::test]
    async fn a_name_that_is_not_a_crate_name_is_refused_without_a_request() {
        let registry = CargoSparseRegistry::default();

        for name in ["", "é€", "../../etc", "a/b", "a?b"] {
            let error = registry.get_version_info(name).await.unwrap_err();
            assert!(error.to_string().contains("Invalid crate name"), "{name}");
        }
    }
}
