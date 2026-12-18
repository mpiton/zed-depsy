//! Shared HTTP client for all registry clients.
//!
//! This module provides a shared HTTP client with proper configuration
//! for connection pooling, HTTP/2, and timeout handling. Sharing a single
//! client across all registries enables:
//!
//! - Connection reuse across different registries
//! - HTTP/2 multiplexing where supported
//! - Reduced TLS handshake overhead
//! - Shared DNS cache
//! - Lower memory footprint

use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;

const USER_AGENT: &str = concat!(
    "depsy-lsp/",
    env!("CARGO_PKG_VERSION"),
    " (https://github.com/mpiton/zed-depsy)"
);

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn registry_client_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .user_agent(USER_AGENT)
        .timeout(DEFAULT_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .pool_max_idle_per_host(10)
        .tcp_keepalive(Duration::from_secs(60))
}

pub fn create_shared_client() -> anyhow::Result<Arc<Client>> {
    Ok(Arc::new(registry_client_builder().build()?))
}

fn allowed_project_redirect(initial: &url::Url, target: &url::Url) -> bool {
    initial.scheme() == "https"
        && target.scheme() == "https"
        && initial.host() == target.host()
        && initial.port_or_known_default() == target.port_or_known_default()
        && target.username().is_empty()
        && target.password().is_none()
}

/// Prevent a workspace-selected npm registry from redirecting to a new origin.
pub(crate) fn create_project_npm_client() -> anyhow::Result<Client> {
    Ok(registry_client_builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                attempt.error("Too many npm registry redirects")
            } else if attempt
                .previous()
                .first()
                .is_some_and(|initial| allowed_project_redirect(initial, attempt.url()))
            {
                attempt.follow()
            } else {
                attempt.error("Project npm registry redirects must stay on the same HTTPS origin")
            }
        }))
        .build()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registries::Registry;
    use crate::registries::crates_io::CratesIoRegistry;
    use crate::registries::go_proxy::GoProxyRegistry;
    use crate::registries::npm::NpmRegistry;
    use crate::registries::nuget::NuGetRegistry;
    use crate::registries::packagist::PackagistRegistry;
    use crate::registries::pub_dev::PubDevRegistry;
    use crate::registries::pypi::PyPiRegistry;
    use crate::registries::rubygems::RubyGemsRegistry;

    #[test]
    fn project_npm_redirects_stay_on_the_original_https_origin() {
        let initial = url::Url::parse("https://packages.example/api/npm/pkg").unwrap();
        for (target, allowed) in [
            ("https://packages.example/metadata/pkg", true),
            ("https://packages.example:443/metadata/pkg", true),
            ("http://packages.example/metadata/pkg", false),
            ("https://mirror.example/metadata/pkg", false),
            ("https://packages.example:8443/metadata/pkg", false),
            ("https://user@packages.example/metadata/pkg", false),
        ] {
            assert_eq!(
                allowed_project_redirect(&initial, &url::Url::parse(target).unwrap()),
                allowed,
                "{target}"
            );
        }
    }

    #[test]
    fn test_create_shared_client() {
        let client = create_shared_client().expect("Failed to create client");
        assert!(Arc::strong_count(&client) == 1);
    }

    #[test]
    fn test_client_can_be_cloned() {
        let client = create_shared_client().expect("Failed to create client");
        let client2 = Arc::clone(&client);
        assert!(Arc::strong_count(&client) == 2);
        drop(client2);
        assert!(Arc::strong_count(&client) == 1);
    }

    #[test]
    fn test_registries_share_client_instance() {
        use crate::config::NpmRegistryConfig;

        let shared_client = create_shared_client().expect("Failed to create client");
        let client_ptr = Arc::as_ptr(&shared_client);

        let crates_io = CratesIoRegistry::with_client(Arc::clone(&shared_client));
        let npm = NpmRegistry::with_client_and_config(
            Arc::clone(&shared_client),
            &NpmRegistryConfig::default(),
        );
        let pypi = PyPiRegistry::with_client(Arc::clone(&shared_client));
        let go_proxy = GoProxyRegistry::with_client(Arc::clone(&shared_client));
        let packagist = PackagistRegistry::with_client(Arc::clone(&shared_client));
        let pub_dev = PubDevRegistry::with_client(Arc::clone(&shared_client));
        let nuget = NuGetRegistry::with_client(Arc::clone(&shared_client));
        let rubygems = RubyGemsRegistry::with_client(Arc::clone(&shared_client));

        assert_eq!(Arc::as_ptr(&crates_io.http_client()), client_ptr);
        assert_eq!(Arc::as_ptr(&npm.http_client()), client_ptr);
        assert_eq!(Arc::as_ptr(&pypi.http_client()), client_ptr);
        assert_eq!(Arc::as_ptr(&go_proxy.http_client()), client_ptr);
        assert_eq!(Arc::as_ptr(&packagist.http_client()), client_ptr);
        assert_eq!(Arc::as_ptr(&pub_dev.http_client()), client_ptr);
        assert_eq!(Arc::as_ptr(&nuget.http_client()), client_ptr);
        assert_eq!(Arc::as_ptr(&rubygems.http_client()), client_ptr);

        assert_eq!(Arc::strong_count(&shared_client), 9);
    }

    #[test]
    fn test_default_registries_create_separate_clients() {
        let crates_io = CratesIoRegistry::default();
        let npm = NpmRegistry::default();

        assert_ne!(
            Arc::as_ptr(&crates_io.http_client()),
            Arc::as_ptr(&npm.http_client())
        );
    }
}
