//! Background load of the crates.io metadata.
//!
//! The versions of a crate come from the index, which has no description, links or license. These
//! come from the crates.io API, limited to one request per second. They are loaded once the
//! versions are cached, so a large `Cargo.toml` does not wait for them.

use std::collections::BTreeSet;
use std::time::Instant;

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use hashbrown::HashSet;

use super::{FetchTarget, ProcessingContext};
use crate::cache::ReadCache;
use crate::file_types::FileType;
use crate::registries::VersionInfo;
use crate::registries::crates_io::CrateMetadata;

/// Progress of the metadata of a crate.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Load {
    /// Waiting for its request, or for the answer.
    Pending,
    /// Answered, or failed.
    Done,
}

/// The crates whose metadata was asked for since the server started, by cache key.
#[derive(Default)]
pub(super) struct MetadataLoads(DashMap<String, Load>);

impl MetadataLoads {
    /// Claims the load of a crate whose versions were just fetched, unless one is pending.
    fn claim(&self, key: &str) -> bool {
        self.0.insert(key.to_string(), Load::Pending) != Some(Load::Pending)
    }

    /// Claims the load of a crate that never had one since the server started.
    ///
    /// Each edit of a manifest looks at its cached crates again. Without this, a crate that has
    /// no metadata, or whose load failed, would cost an API request per edit.
    fn claim_first(&self, key: &str) -> bool {
        match self.0.entry(key.to_string()) {
            Entry::Occupied(_) => false,
            Entry::Vacant(slot) => {
                slot.insert(Load::Pending);
                true
            }
        }
    }

    fn finish(&self, key: &str) {
        self.0.insert(key.to_string(), Load::Done);
    }
}

impl FetchTarget {
    /// Whether the package comes from crates.io, not from an alternative registry.
    ///
    /// The crates of an alternative registry may be private, and have a key of their own.
    fn is_on_crates_io(&self) -> bool {
        self.file_type == FileType::Cargo && self.key == FileType::Cargo.cache_key(&self.name)
    }
}

impl ProcessingContext {
    /// Caches registry responses, each with its fetch start, then loads the missing metadata.
    ///
    /// Returns once the versions are cached. Until its metadata is loaded, a crate keeps the one
    /// of its expired row.
    pub(super) async fn cache_fetched(&self, fetched: Vec<(FetchTarget, VersionInfo, Instant)>) {
        let mut entries = Vec::with_capacity(fetched.len());
        let mut crates = Vec::new();
        for (target, mut info, started) in fetched {
            self.add_known_metadata(&target, &mut info).await;
            if target.is_on_crates_io() {
                crates.push(target.clone());
            }
            entries.push((target.key, info, started));
        }
        self.version_cache.insert_many(entries).await;

        crates.retain(|target| self.metadata_loads.claim(&target.key));
        self.spawn_metadata_load(crates);
    }

    /// Gives `info`, fetched for a crate of crates.io, the metadata its cached row has.
    pub(super) async fn add_known_metadata(&self, target: &FetchTarget, info: &mut VersionInfo) {
        if target.is_on_crates_io()
            && let Some(cached) = self.version_cache.get_stale(&target.key).await
        {
            CrateMetadata::of(&cached).apply_to(info);
        }
    }

    /// Loads the metadata that the `cached` crates still lack.
    ///
    /// The editor may have been closed before an earlier load was over.
    pub(super) async fn resume_metadata_load(&self, cached: Vec<FetchTarget>) {
        let mut crates = Vec::new();
        for target in cached {
            if !target.is_on_crates_io() || !self.metadata_loads.claim_first(&target.key) {
                continue;
            }
            let info = self.version_cache.get(&target.key).await;
            if info.is_some_and(|info| CrateMetadata::of(&info).is_empty()) {
                crates.push(target);
            } else {
                self.metadata_loads.finish(&target.key);
            }
        }
        self.spawn_metadata_load(crates);
    }

    fn spawn_metadata_load(&self, crates: Vec<FetchTarget>) {
        if crates.is_empty() {
            return;
        }
        let ctx = self.clone();
        tokio::spawn(async move { ctx.load_metadata(crates).await });
    }

    /// Loads the metadata of `crates` one by one, then republishes the open documents using them.
    ///
    /// A failure only costs the crate its metadata: the versions stay cached.
    async fn load_metadata(&self, crates: Vec<FetchTarget>) {
        let mut loaded = HashSet::new();
        for target in crates {
            let result = self.crates_io.get_metadata(&target.name).await;
            // Before the update: versions cached after it must be able to claim another load
            self.metadata_loads.finish(&target.key);
            match result {
                Ok(metadata) => {
                    self.version_cache
                        .update(&target.key, move |info| metadata.clone().apply_to(info))
                        .await;
                    loaded.insert(target.key);
                }
                Err(e) => {
                    tracing::warn!("Failed to load the metadata of '{}': {e}", target.name);
                }
            }
        }

        // Listed now, not before the load: documents may have been opened or closed meanwhile
        let users: BTreeSet<_> = self
            .collect_refresh_targets()
            .into_iter()
            .filter(|(key, _)| loaded.contains(key))
            .flat_map(|(_, target)| target.users)
            .collect();
        self.republish(&users).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use tower_lsp::lsp_types::Url;
    use tower_lsp::{ClientSocket, LspService};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::super::DepsyBackend;
    use super::super::refresh::tests::{next_message, observe};
    use super::super::tests::{make_dep, requested_paths};
    use super::*;
    use crate::cache::HybridCache;
    use crate::config::Config;
    use crate::document::DocumentState;
    use crate::registries::crates_io::CratesIoRegistry;

    /// How long a test waits for something it expects to happen; never reached when it passes.
    const PATIENCE: Duration = Duration::from_secs(10);
    /// Older than the version cache TTL.
    const EXPIRED: Duration = Duration::from_secs(2 * 60 * 60);
    const SERDE_INDEX: &str = "/index/se/rd/serde";
    const SERDE_API: &str = "/api/v1/crates/serde";

    async fn mock(server: &MockServer, at: &str, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(response)
            .mount(server)
            .await;
    }

    /// A crates.io whose index has `serde`, and whose API gives `api_response` for it.
    async fn crates_io_with(api_response: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        let index = ResponseTemplate::new(200)
            .set_body_string(r#"{"name":"serde","vers":"1.0.0","yanked":false}"#);
        mock(&server, SERDE_INDEX, index).await;
        mock(&server, SERDE_API, api_response).await;
        server
    }

    fn described() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_string(
            r#"{"crate":{"name":"serde","description":"A framework"},"versions":[{"license":"MIT"}]}"#,
        )
    }

    fn backend_using(server: &MockServer) -> (LspService<DepsyBackend>, ClientSocket) {
        let uri = server.uri();
        LspService::new(move |client| {
            let mut config = Config::default();
            config.advisory_cache.enabled = false;
            config.security.enabled = false;
            let mut backend =
                DepsyBackend::with_parts(client, None, HybridCache::in_memory(), config);
            backend.crates_io = Arc::new(CratesIoRegistry::with_urls(
                Arc::clone(&backend.http_client),
                format!("{uri}/api/v1"),
                format!("{uri}/index"),
            ));
            backend
        })
    }

    fn serde_target() -> FetchTarget {
        FetchTarget::of(
            &make_dep("serde", "1.0", None),
            FileType::Cargo,
            &Config::default().registries,
        )
    }

    fn is_done(ctx: &ProcessingContext, key: &str) -> bool {
        ctx.metadata_loads
            .0
            .get(key)
            .is_some_and(|load| *load == Load::Done)
    }

    /// Waits for the API to answer for `key`; the cache is updated just after.
    async fn load_done(ctx: &ProcessingContext, key: &str) {
        tokio::time::timeout(PATIENCE, async {
            while !is_done(ctx, key) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the metadata load of {key} never ended"));
    }

    /// Waits for the cached `key` to have a description.
    async fn described_info(ctx: &ProcessingContext, key: &str) -> VersionInfo {
        tokio::time::timeout(PATIENCE, async {
            loop {
                if let Some(info) = ctx.version_cache.get(key).await
                    && info.description.is_some()
                {
                    return info;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{key} never got its metadata"))
    }

    async fn requests_to(server: &MockServer, at: &str) -> usize {
        let paths = requested_paths(server).await;
        paths.iter().filter(|path| *path == at).count()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn versions_do_not_wait_for_the_metadata() {
        // Given an API slower than the patience of the test
        let server = crates_io_with(described().set_delay(PATIENCE * 2)).await;
        let (service, _socket) = backend_using(&server);
        let ctx = service.inner().create_processing_context().await;
        let target = serde_target();

        // When the crate is fetched
        tokio::time::timeout(PATIENCE, ctx.fetch_missing(vec![target.clone()]))
            .await
            .expect("the fetch waited for the API");

        // Then its versions are there without its metadata
        let info = ctx.version_cache.get(&target.key).await.unwrap();
        assert_eq!(info.versions, ["1.0.0"]);
        assert_eq!(info.description, None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn metadata_joins_the_cached_versions() {
        let server = crates_io_with(described()).await;
        let (service, _socket) = backend_using(&server);
        let ctx = service.inner().create_processing_context().await;
        let target = serde_target();

        ctx.fetch_missing(vec![target.clone()]).await;

        let info = described_info(&ctx, &target.key).await;
        assert_eq!(info.versions, ["1.0.0"]);
        assert_eq!(info.description.as_deref(), Some("A framework"));
        assert_eq!(info.license.as_deref(), Some("MIT"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_load_keeps_the_versions_and_is_not_repeated_by_edits() {
        // Given an API that is down
        let server = crates_io_with(ResponseTemplate::new(503)).await;
        let (service, _socket) = backend_using(&server);
        let ctx = service.inner().create_processing_context().await;
        let target = serde_target();

        // When the manifest is processed, then processed again after an edit
        ctx.fetch_missing(vec![target.clone()]).await;
        load_done(&ctx, &target.key).await;
        ctx.fetch_missing(vec![target.clone()]).await;

        // Then the versions are there, and the edit claims no other load
        let info = ctx.version_cache.get(&target.key).await.unwrap();
        assert_eq!(info.versions, ["1.0.0"]);
        assert!(is_done(&ctx, &target.key));
        assert_eq!(requests_to(&server, SERDE_API).await, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interrupted_load_is_resumed_for_a_cached_crate() {
        // Given a fresh row without metadata, left by an editor closed too early
        let server = crates_io_with(described()).await;
        let (service, _socket) = backend_using(&server);
        let ctx = service.inner().create_processing_context().await;
        let target = serde_target();
        let info = VersionInfo {
            versions: vec!["1.0.0".to_string()],
            ..Default::default()
        };
        ctx.version_cache
            .insert_many(vec![(target.key.clone(), info, Instant::now())])
            .await;

        // When a manifest using it is opened
        ctx.fetch_missing(vec![target.clone()]).await;

        // Then its metadata is loaded, without another request for its versions
        let info = described_info(&ctx, &target.key).await;
        assert_eq!(info.description.as_deref(), Some("A framework"));
        assert_eq!(requests_to(&server, SERDE_INDEX).await, 0);
    }

    /// Caches an expired row of `serde` that has metadata.
    async fn cache_expired_serde(ctx: &ProcessingContext) {
        let expired = VersionInfo {
            versions: vec!["0.9.0".to_string()],
            description: Some("A framework".to_string()),
            ..Default::default()
        };
        ctx.version_cache
            .insert_many(vec![(
                serde_target().key,
                expired,
                Instant::now() - EXPIRED,
            )])
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_shows_the_expired_metadata_with_the_new_versions() {
        let server = crates_io_with(ResponseTemplate::new(503)).await;
        let (service, _socket) = backend_using(&server);
        let backend = service.inner();
        cache_expired_serde(&backend.create_processing_context().await).await;

        let info = backend
            .get_version_info(FileType::Cargo, "serde", None)
            .await
            .unwrap();

        assert_eq!(info.versions, ["1.0.0"]);
        assert_eq!(info.description.as_deref(), Some("A framework"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expired_metadata_is_kept_until_the_load_ends() {
        // Given an expired row with metadata, and an API that fails
        let server = crates_io_with(ResponseTemplate::new(503)).await;
        let (service, _socket) = backend_using(&server);
        let ctx = service.inner().create_processing_context().await;
        let target = serde_target();
        cache_expired_serde(&ctx).await;

        // When the crate is fetched again
        ctx.fetch_missing(vec![target.clone()]).await;
        load_done(&ctx, &target.key).await;

        // Then the new versions come with the metadata already known
        let info = ctx.version_cache.get(&target.key).await.unwrap();
        assert_eq!(info.versions, ["1.0.0"]);
        assert_eq!(info.description.as_deref(), Some("A framework"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_a_crate_shows_its_metadata_once_loaded() {
        let server = crates_io_with(described()).await;
        let (service, _socket) = backend_using(&server);
        let backend = service.inner();
        let ctx = backend.create_processing_context().await;

        let first = backend
            .get_version_info(FileType::Cargo, "serde", None)
            .await
            .unwrap();
        described_info(&ctx, &serde_target().key).await;
        let second = backend
            .get_version_info(FileType::Cargo, "serde", None)
            .await
            .unwrap();

        assert_eq!(first.versions, ["1.0.0"]);
        assert_eq!(second.description.as_deref(), Some("A framework"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn crate_of_an_alternative_registry_is_never_asked_to_crates_io() {
        // Given a crate of the alternative registry "corp", which may be private
        let server = crates_io_with(described()).await;
        let (service, _socket) = backend_using(&server);
        let ctx = service.inner().create_processing_context().await;
        let target = FetchTarget {
            key: "0123@crates:serde".to_string(),
            registry: Some("corp".to_string()),
            ..serde_target()
        };

        // When its versions are cached, then found in the cache
        ctx.cache_fetched(vec![(
            target.clone(),
            VersionInfo::default(),
            Instant::now(),
        )])
        .await;
        ctx.fetch_missing(vec![target]).await;

        // Then no load is claimed for it, so crates.io sees no request
        assert!(ctx.metadata_loads.0.is_empty());
        assert_eq!(requested_paths(&server).await, Vec::<String>::new());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loaded_metadata_reaches_the_open_document() {
        // Given an open manifest using the crate
        let server = crates_io_with(described()).await;
        let options = json!({ "advisory_cache": { "enabled": false } });
        let (service, mut observed) = observe(backend_using(&server), options).await;
        let ctx = service.inner().create_processing_context().await;
        let uri = Url::parse("file:///metadata/Cargo.toml").unwrap();
        ctx.documents.insert(
            uri.clone(),
            DocumentState {
                dependencies: vec![make_dep("serde", "1.0", None)],
                file_type: FileType::Cargo,
                lockfile_graph: None,
                transitive_vulns_by_direct: hashbrown::HashMap::new(),
            },
        );

        // When its versions are fetched
        ctx.fetch_missing(vec![serde_target()]).await;

        // Then the diagnostics are published again once the metadata is loaded
        let published = next_message(&mut observed, "textDocument/publishDiagnostics").await;
        assert_eq!(published["uri"], uri.as_str());
        let info = ctx.version_cache.get(&serde_target().key).await.unwrap();
        assert_eq!(info.description.as_deref(), Some("A framework"));
    }
}
