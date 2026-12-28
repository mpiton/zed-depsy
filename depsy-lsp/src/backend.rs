//! LSP backend — the central [`LanguageServer`](tower_lsp::LanguageServer) implementation.
//!
//! [`crate::backend::DepsyBackend`] owns all shared state and routes LSP
//! notifications and requests to the appropriate parsers, registry clients,
//! and providers. The public surface is intentionally small: callers construct
//! the backend with [`crate::backend::DepsyBackend::new`] (or
//! [`crate::backend::DepsyBackend::with_http_client`] for tests) and hand it
//! to [`tower_lsp::LspService::new`].
//!
//! # Concurrency model
//!
//! All mutable state is shared via `Arc`. Most collections use
//! [`dashmap::DashMap`] — a sharded `RwLock`-backed concurrent hashmap that
//! lets disjoint shards proceed in parallel without locking the whole map.
//! Fields that require full replacement at runtime (e.g. `osv_client`,
//! `advisory_cache`) are wrapped in [`tokio::sync::RwLock`]; each is swapped
//! atomically on its own when [`crate::backend::DepsyBackend`]`::initialize`
//! reconfigures the server, but the swaps happen sequentially — there is no
//! single global atomic replacement of the runtime. The backend itself is
//! `Clone` only in the sense that tower-lsp clones the handler type; each
//! clone shares the same underlying `Arc` handles — there is no deep copy.
//!
//! Document processing is debounced: `did_change` spawns a [`tokio`] task that
//! waits for a configurable idle period before calling the full
//! parse→fetch→diagnose pipeline. Vulnerability queries are always fired as a
//! second background `tokio::spawn` so they never block the initial inlay-hint
//! refresh.
//!
//! # Error handling at the LSP boundary
//!
//! [`tower_lsp::jsonrpc::Result`] is used as the return type for handler
//! methods. Internal errors are logged with `tracing` and either converted
//! to an LSP error response or silently swallowed (for notifications, which
//! have no response channel). Registry and network errors are `anyhow::Result`
//! internally and are downgraded to `tracing::warn!` / `tracing::error!` logs
//! so a single failing registry never crashes the server.

use core::fmt;
use std::time::Duration;
use std::{
    path::PathBuf,
    sync::{Arc, PoisonError, RwLock},
};

use dashmap::DashMap;
use futures::stream::{self, Stream, StreamExt};
use hashbrown::{HashMap, HashSet};
use reqwest::Client as HttpClient;
use tower_lsp::jsonrpc::Result;
use tower_lsp::lsp_types::*;
use tower_lsp::{Client, LanguageServer};

use crate::cache::{HybridCache, ReadCache};
use crate::config::{
    Config, DEFAULT_MAVEN_REGISTRY_URL, DEFAULT_NPM_REGISTRY_URL, RegistriesConfig,
    is_package_ignored,
};
use crate::document::DocumentState;
use crate::file_types::{FileType, is_pnpm_workspace};
use crate::parsers::Parser;
use crate::parsers::cargo::CargoParser;
use crate::parsers::csharp::CsharpParser;
use crate::parsers::dart::DartParser;
use crate::parsers::go::GoParser;
use crate::parsers::maven::MavenParser;
use crate::parsers::npm::NpmParser;
use crate::parsers::php::PhpParser;
use crate::parsers::pnpm_workspace::{
    PnpmWorkspaceParser, read_pnpm_workspace_for_package, resolve_catalog_references,
};
use crate::parsers::python::PythonParser;
use crate::parsers::ruby::RubyParser;
use crate::providers::code_actions::create_code_actions;
use crate::providers::completion::{fmt_release_age, get_completions};
use crate::providers::diagnostics::{DiagnosticOptions, VulnSources, create_diagnostics};
use crate::providers::document_links::create_document_links;
use crate::providers::inlay_hints::create_hint_with_warning_mode;
use crate::providers::npm_updates::{NpmUpdate, UPDATE_NPM, build_edit};
use crate::registries::cargo_sparse::CargoSparseRegistry;
use crate::registries::crates_io::CratesIoRegistry;
use crate::registries::go_proxy::GoProxyRegistry;
use crate::registries::http_client::create_shared_client;
use crate::registries::maven_central::MavenCentralRegistry;
use crate::registries::npm::NpmRegistry;
use crate::registries::nuget::NuGetRegistry;
use crate::registries::packagist::PackagistRegistry;
use crate::registries::pub_dev::PubDevRegistry;
use crate::registries::pypi::PyPiRegistry;
use crate::registries::rubygems::RubyGemsRegistry;
use crate::registries::{Registry, VersionInfo, Vulnerability, VulnerabilitySeverity};
use crate::reports::{VulnerabilityReportEntry, VulnerabilitySummary};
use crate::vulnerabilities::cache::{VulnCacheKey, VulnerabilityCache};
use crate::vulnerabilities::osv::OsvClient;
use crate::vulnerabilities::{
    DirectRoots, VulnerabilityQuery, apply_osv_result, cached_version_info,
    normalize_version_for_osv, npm_alias_package,
};
use crate::{
    auth::{EnvTokenProvider, TokenProviderManager, cargo_credentials, fmt_redact_token},
    reports::fmt_markdown_report,
};

mod crate_metadata;
mod refresh;

use crate_metadata::MetadataLoads;

/// Registry requests one document pass or background refresh runs at once.
const FETCH_CONCURRENCY: usize = 5;

/// SHA-256 bytes kept to tell registries apart in cache keys.
///
/// 128 bits keep a crafted collision with another project's registry out of reach. Changing this
/// value orphans the rows of custom registries, which are then fetched again.
const REGISTRY_DIGEST_BYTES: usize = 16;

/// Walk parents of `file_path` looking for a `.zed/` directory.
/// Returns the first ancestor that contains it, or `None` if no ancestor has `.zed/`.
///
/// Returning `None` (rather than guessing the file's parent) avoids writing
/// `.zed/settings.json` to a nested directory when the real workspace lives higher up.
/// The Ignore code action degrades gracefully when this returns `None`.
///
/// Uses `tokio::fs::metadata` (async) per project rule: no blocking I/O in async tasks.
async fn find_workspace_root(file_path: &std::path::Path) -> Option<std::path::PathBuf> {
    let start = file_path.parent()?;
    for ancestor in start.ancestors() {
        let candidate = ancestor.join(".zed");
        if let Ok(meta) = tokio::fs::metadata(&candidate).await
            && meta.is_dir()
        {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

/// Compute cache key for a dependency, including the registry it is fetched from.
///
/// See [`cache_key_for`] for the key formats.
fn dep_cache_key(
    dep: &crate::parsers::Dependency,
    file_type: FileType,
    registries: &RegistriesConfig,
) -> String {
    cache_key_for(registries, file_type, &dep.name, dep.registry.as_deref())
}

/// Compute cache key for package `name`, from the alternative Cargo `registry` if it has one.
///
/// `cache.db` is shared by every project of the user, while the npm, Maven and alternative Cargo
/// registries are set per project. Packages of a non-default registry therefore use
/// `{url digest}@{standard key}`, so a project cannot read rows another project fetched from a
/// different registry. The digest keeps URLs, which can embed credentials, out of the database,
/// and a standard key never starts with one. All other deps use the standard key, including Cargo
/// deps naming a registry this project does not configure: those are fetched from crates.io.
/// A Cargo registry declared with a blank `index_url` still gets a digest key: its crates are never
/// fetched, and the standard key would show them the crates.io rows of a same-named public crate.
fn cache_key_for(
    registries: &RegistriesConfig,
    file_type: FileType,
    name: &str,
    registry: Option<&str>,
) -> String {
    let (url, default_url) = match (file_type, registry) {
        (FileType::Cargo, Some(registry)) => match registries.cargo.registries.get(registry) {
            // No default URL: crates.io behind the sparse client answers with less metadata than
            // the crates.io client, so its rows must not replace the standard ones
            Some(config) => (config.index_url.as_str(), None),
            None => return file_type.cache_key(name),
        },
        (FileType::Npm, _) => {
            let Some(url) = registries.npm.url_for(name).url() else {
                return format!("blocked-npm@{}", file_type.fmt_cache_key(name));
            };
            (url, Some(DEFAULT_NPM_REGISTRY_URL))
        }
        (FileType::Maven, _) => (
            registries.maven.url.as_str(),
            Some(DEFAULT_MAVEN_REGISTRY_URL),
        ),
        _ => return file_type.cache_key(name),
    };
    match custom_registry_digest(url, default_url) {
        Some(digest) => format!("{digest}@{}", file_type.fmt_cache_key(name)),
        None => file_type.cache_key(name),
    }
}

/// Hex digest identifying the registry at `url`, or `None` when `url` is the default registry.
///
/// A blank `url` stands for the default registry. Without a `default_url` nothing is the default,
/// so a blank `url` gets a digest too.
fn custom_registry_digest(url: &str, default_url: Option<&str>) -> Option<String> {
    let url = normalize_registry_url(url);
    if default_url.is_some_and(|default| url.is_empty() || url == normalize_registry_url(default)) {
        return None;
    }
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, url.as_bytes());
    Some(
        digest.as_ref()[..REGISTRY_DIGEST_BYTES]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

/// Spells a registry URL one way, so that `https://host/` and `https://host` share their rows.
fn normalize_registry_url(url: &str) -> String {
    let url = url.trim();
    Url::parse(url)
        .map_or_else(|_| url.to_string(), String::from)
        .trim_end_matches('/')
        .to_string()
}

/// The registries that select cache keys.
///
/// A poisoned lock still holds the configuration: the defaults would select the rows of the
/// public registries for a project that uses private ones.
fn configured_registries(config: &RwLock<Config>) -> RegistriesConfig {
    config
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .registries
        .clone()
}

/// The `ignore` patterns: packages matching one are never looked up on a registry.
///
/// A poisoned lock still holds the configuration: an empty list would send the names of
/// ignored, possibly private, packages to their registry.
fn ignored_packages(config: &RwLock<Config>) -> Vec<String> {
    config
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .ignore
        .clone()
}

/// The advisories OSV reported for the declared version of `dep`, none when it has no result yet.
///
/// They do not depend on registry data, which ignored packages never get.
fn osv_vulnerabilities(
    osv_results: &VulnerabilityCache,
    ecosystem: crate::vulnerabilities::Ecosystem,
    dep: &crate::parsers::Dependency,
) -> Vec<Vulnerability> {
    let mut info = VersionInfo::default();
    apply_osv_result(&mut info, osv_results, ecosystem, dep);
    info.vulnerabilities
}

#[derive(Default)]
struct DocPasses {
    counter: std::sync::atomic::AtomicU64,
    claims: DashMap<Url, u64>,
}
impl DocPasses {
    fn claim(&self, uri: &Url) -> u64 {
        let mut claim = self.claims.entry(uri.clone()).or_insert(0);
        let pass = self
            .counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *claim = pass;
        pass
    }

    fn release(&self, uri: &Url) {
        self.claims.remove(uri);
    }

    /// The pass that owns `uri`, if the document is still claimed.
    fn current(&self, uri: &Url) -> Option<u64> {
        self.claims.get(uri).as_deref().copied()
    }

    fn if_current(&self, uri: &Url, pass: u64, write: impl FnOnce()) -> bool {
        let claim = self.claims.get(uri);
        let is_current = claim.as_deref().is_some_and(|current| *current == pass);
        if is_current {
            write();
        }
        is_current
    }
}

/// A package to fetch from its registry.
#[derive(Clone)]
struct FetchTarget {
    key: String,
    file_type: FileType,
    name: String,
    registry: Option<String>,
}

impl FetchTarget {
    fn of(
        dep: &crate::parsers::Dependency,
        file_type: FileType,
        registries: &RegistriesConfig,
    ) -> Self {
        Self {
            key: dep_cache_key(dep, file_type, registries),
            file_type,
            name: dep.name.clone(),
            registry: dep.registry.clone(),
        }
    }
}

/// Holds cloneable references to backend state for async document processing.
/// Used by debounce tasks to process documents after the debounce period.
#[derive(Clone)]
struct ProcessingContext {
    client: Client,
    config: Arc<RwLock<Config>>,
    documents: Arc<DashMap<Url, DocumentState>>,
    version_cache: Arc<HybridCache>,
    cargo_parser: Arc<CargoParser>,
    npm_parser: Arc<NpmParser>,
    python_parser: Arc<PythonParser>,
    go_parser: Arc<GoParser>,
    php_parser: Arc<PhpParser>,
    dart_parser: Arc<DartParser>,
    csharp_parser: Arc<CsharpParser>,
    ruby_parser: Arc<RubyParser>,
    maven_parser: Arc<MavenParser>,
    crates_io: Arc<CratesIoRegistry>,
    cargo_custom_registries: Arc<DashMap<String, Arc<CargoSparseRegistry>>>,
    npm_registry: Arc<tokio::sync::RwLock<NpmRegistry>>,
    pypi: Arc<PyPiRegistry>,
    go_proxy: Arc<GoProxyRegistry>,
    packagist: Arc<PackagistRegistry>,
    pub_dev: Arc<PubDevRegistry>,
    nuget: Arc<NuGetRegistry>,
    rubygems: Arc<RubyGemsRegistry>,
    maven_central: Arc<tokio::sync::RwLock<MavenCentralRegistry>>,
    osv_client: Arc<OsvClient>,
    vuln_cache: Arc<VulnerabilityCache>,
    doc_passes: Arc<DocPasses>,
    metadata_loads: Arc<MetadataLoads>,
}

/// Parse an npm-ecosystem manifest: the catalogs of a `pnpm-workspace.yaml`,
/// the dependency sections of a `package.json` otherwise.
fn parse_npm_manifest(
    uri: &Url,
    content: &str,
    npm_parser: &NpmParser,
) -> Vec<crate::parsers::Dependency> {
    if is_pnpm_workspace(uri) {
        PnpmWorkspaceParser.parse(content)
    } else {
        npm_parser.parse(content)
    }
}

impl ProcessingContext {
    fn parse_document(&self, uri: &Url, content: &str) -> Vec<crate::parsers::Dependency> {
        match FileType::detect(uri) {
            Some(FileType::Cargo) => self.cargo_parser.parse(content),
            Some(FileType::Npm) => parse_npm_manifest(uri, content, &self.npm_parser),
            Some(FileType::Python) => self.python_parser.parse(content),
            Some(FileType::Go) => self.go_parser.parse(content),
            Some(FileType::Php) => self.php_parser.parse(content),
            Some(FileType::Dart) => self.dart_parser.parse(content),
            Some(FileType::Csharp) => self.csharp_parser.parse(content),
            Some(FileType::Ruby) => self.ruby_parser.parse(content),
            Some(FileType::Maven) => self.maven_parser.parse(content),
            None => vec![],
        }
    }

    async fn process_document(&self, uri: &Url, content: &str) {
        let Some(file_type) = FileType::detect(uri) else {
            return;
        };

        // An older pass may finish after a newer one; only the latest claim may store its parse
        let pass = self.doc_passes.claim(uri);

        let mut dependencies = self.parse_document(uri, content);
        let is_pnpm_workspace = is_pnpm_workspace(uri);
        if file_type == FileType::Npm
            && !is_pnpm_workspace
            && let Ok(manifest_path) = uri.to_file_path()
        {
            let workspace_content = read_pnpm_workspace_for_package(&manifest_path).await;
            dependencies = resolve_catalog_references(dependencies, workspace_content.as_deref());
        }

        let lockfile_graph = if let Ok(manifest_path) = uri.to_file_path() {
            if let Some(resolver) = crate::parsers::lockfile_resolver::select_resolver(
                file_type,
                &manifest_path,
                content,
            )
            .await
            {
                crate::parsers::lockfile_resolver::resolve_versions_from_lockfile(
                    &mut dependencies,
                    resolver,
                    &manifest_path,
                )
                .await
            } else {
                None
            }
        } else {
            None
        };

        tracing::info!(
            "Parsed {} dependencies from {}",
            dependencies.len(),
            uri.path()
        );

        // Spawned so a newer edit aborting this pass does not lose the responses:
        // the fetch and its cache write finish on their own
        let registries = configured_registries(&self.config);
        let ignored = ignored_packages(&self.config);
        let targets = dependencies
            .iter()
            .filter(|dep| !dep.is_local() && !is_package_ignored(&dep.name, &ignored))
            .map(|dep| FetchTarget::of(dep, file_type, &registries))
            .collect();
        let ctx = self.clone();
        if let Err(e) = tokio::spawn(async move { ctx.fetch_missing(targets).await }).await {
            tracing::error!("Version fetch failed for {}: {e}", uri.path());
        }

        // Store document state IMMEDIATELY (before vulnerability check), unless a newer pass (or `did_close`)
        // took the document over while this one was fetching: its parse is stale and must not replace the newer one
        // The registry data this pass cached is new either way, so the publish and hint refresh below still run
        // against whatever state is current
        let is_current = self.doc_passes.if_current(uri, pass, || {
            self.documents.insert(
                uri.clone(),
                DocumentState {
                    dependencies: dependencies.clone(),
                    file_type,
                    lockfile_graph: lockfile_graph.clone(),
                    transitive_vulns_by_direct: hashbrown::HashMap::new(),
                },
            );
        });

        // Publish diagnostics IMMEDIATELY (versions are available, vulnerabilities will update later)
        self.publish_diagnostics(uri).await;

        // Refresh inlay hints IMMEDIATELY (versions are available)
        self.client
            .send_request::<request::InlayHintRefreshRequest>(())
            .await
            .ok();

        let security_enabled = self
            .config
            .read()
            .map(|c| c.security.enabled)
            .unwrap_or(true);

        // Fetch vulnerabilities from OSV.dev in BACKGROUND (non-blocking), then
        // republish so the findings reach the Problems panel without an edit.
        // A superseded pass leaves the scan to the pass that replaced it
        if is_current && security_enabled && !dependencies.is_empty() {
            let ctx = self.clone();
            let uri = uri.clone();

            tokio::spawn(async move {
                DepsyBackend::fetch_vulnerabilities_background(
                    dependencies,
                    file_type,
                    Arc::clone(&ctx.osv_client),
                    Arc::clone(&ctx.vuln_cache),
                    ctx.client.clone(),
                    VulnBgContext {
                        documents: Arc::clone(&ctx.documents),
                        uri: uri.clone(),
                        lockfile_graph,
                        doc_passes: Arc::clone(&ctx.doc_passes),
                        pass,
                    },
                )
                .await;
                ctx.publish_diagnostics(&uri).await;
            });
        }
    }

    /// Fetches `name` from the registry of `file_type`, or from the alternative Cargo `registry` the manifest names
    async fn fetch_version_info(
        &self,
        file_type: FileType,
        name: &str,
        registry: Option<&str>,
    ) -> anyhow::Result<VersionInfo> {
        match file_type {
            FileType::Cargo => {
                let custom = registry.map(|reg_name| {
                    // Cloned out so no DashMap guard is held across the fetch
                    let reg = self.cargo_custom_registries.get(reg_name).map(|reg| Arc::clone(&reg));
                    if reg.is_none() {
                        // Declared, so the crate may be private: crates.io must neither learn its
                        // name nor answer with a public crate squatting it
                        anyhow::ensure!(
                            !configured_registries(&self.config).cargo.registries.contains_key(reg_name),
                            "Cargo registry '{reg_name}' has no usable index_url, not looking up '{name}'"
                        );
                        tracing::warn!("Unknown Cargo registry '{reg_name}' for package '{name}', falling back to crates.io");
                    }
                    Ok(reg)
                });
                match custom.transpose()?.flatten() {
                    Some(reg) => reg.get_version_info(name).await,
                    None => self.crates_io.get_version_info(name).await,
                }
            }
            FileType::Npm => self.npm_registry.read().await.get_version_info(name).await,
            FileType::Python => self.pypi.get_version_info(name).await,
            FileType::Go => self.go_proxy.get_version_info(name).await,
            FileType::Php => self.packagist.get_version_info(name).await,
            FileType::Dart => self.pub_dev.get_version_info(name).await,
            FileType::Csharp => self.nuget.get_version_info(name).await,
            FileType::Ruby => self.rubygems.get_version_info(name).await,
            FileType::Maven => self.maven_central.read().await.get_version_info(name).await,
        }
    }

    /// Fetches `targets` at bounded concurrency, yielding each response with its fetch start.
    fn fetch_versions(
        &self,
        targets: Vec<FetchTarget>,
    ) -> impl Stream<Item = (FetchTarget, anyhow::Result<VersionInfo>, std::time::Instant)> + '_
    {
        stream::iter(targets)
            .map(move |target| async move {
                let started = std::time::Instant::now();
                let result = self
                    .fetch_version_info(target.file_type, &target.name, target.registry.as_deref())
                    .await;
                (target, result, started)
            })
            .buffer_unordered(FETCH_CONCURRENCY)
    }

    /// Fetches the `targets` without fresh cached data and caches the responses.
    ///
    /// One SQLite transaction for the whole manifest instead of one per package.
    async fn fetch_missing(&self, targets: Vec<FetchTarget>) {
        let mut cached = Vec::new();
        let mut due = Vec::with_capacity(targets.len());
        for target in targets {
            if self.version_cache.contains(&target.key).await {
                tracing::debug!("Cache hit for '{}' (key: {})", target.name, target.key);
                cached.push(target);
            } else {
                tracing::debug!(
                    "Cache miss for '{}' (key: {}), fetching from registry {:?}",
                    target.name,
                    target.key,
                    target.registry
                );
                due.push(target);
            }
        }

        let fetched = self
            .fetch_versions(due)
            .filter_map(|(target, result, started)| {
                futures::future::ready(match result {
                    Ok(info) => Some((target, info, started)),
                    Err(e) => {
                        tracing::error!(
                            "Failed to fetch version info for '{}' (registry: {:?}): {e}",
                            target.name,
                            target.registry,
                        );
                        None
                    }
                })
            })
            .collect()
            .await;
        self.cache_fetched(fetched).await;
        self.resume_metadata_load(cached).await;
    }

    /// Publishes diagnostics for `uri` from its current document state.
    ///
    /// Runs once versions are fetched and again after the background OSV
    /// check. Does nothing when the document was closed in the meantime.
    async fn publish_diagnostics(&self, uri: &Url) {
        // Snapshot the document so no DashMap guard is held across an await.
        let Some((dependencies, file_type, transitive)) = self.documents.get(uri).map(|doc| {
            (
                doc.dependencies.clone(),
                doc.file_type,
                doc.transitive_vulns_by_direct.clone(),
            )
        }) else {
            return;
        };
        let config = self
            .config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if !config.diagnostics.enabled {
            return;
        }

        // Pre-build cache key map for registry-aware lookups
        let registries = configured_registries(&self.config);
        let cache_key_map: HashMap<String, String> = dependencies
            .iter()
            .map(|dep| (dep.name.clone(), dep_cache_key(dep, file_type, &registries)))
            .collect();
        let diagnostics = create_diagnostics(
            &dependencies,
            &self.version_cache,
            |name| {
                cache_key_map
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| cache_key_for(&registries, file_type, name, None))
            },
            file_type,
            VulnSources {
                osv_results: &self.vuln_cache,
                transitive: &transitive,
            },
            DiagnosticOptions::from_config(&config),
        )
        .await;

        self.client
            .publish_diagnostics(uri.clone(), diagnostics, None)
            .await;
    }
}

/// The cache trio + OsvClient + cleanup-task handles produced by
/// [`build_advisory_runtime`]. Returned together so callers can swap the
/// runtime atomically and abort the previous cleanup tasks instead of
/// leaking them.
struct AdvisoryRuntime {
    positive: Arc<crate::cache::HybridAdvisoryCache>,
    negative: Arc<crate::cache::HybridAdvisoryCache>,
    osv_client: Arc<OsvClient>,
    cleanup_handles: Vec<tokio::task::JoinHandle<()>>,
}

/// Build the cache trio + OsvClient configured from
/// [`crate::config::AdvisoryCacheConfig`] and spawn the cleanup tasks.
///
/// Extracted as a free function so [`DepsyBackend::with_http_client`] and
/// [`DepsyBackend::initialize`] share one construction path. Keeping the
/// helper isolated also makes the configuration wiring testable without
/// instantiating an LSP `Client`.
///
/// Infallible: reuses the caller-supplied `reqwest::Client` (the LSP's
/// shared HTTP client) instead of building a second one. The caller has
/// already proven `reqwest` works on this platform, so this avoids a
/// second TLS/builder failure point that previously forced the helper to
/// either panic or fall back to the panicky `Client::new()`.
fn build_advisory_runtime(
    config: &crate::config::AdvisoryCacheConfig,
    http_client: Arc<HttpClient>,
) -> AdvisoryRuntime {
    let positive = Arc::new(crate::cache::HybridAdvisoryCache::from_config(config));
    let h1 = positive.spawn_default_cleanup_task();
    let negative = Arc::new(crate::cache::HybridAdvisoryCache::negative_from_config(
        config,
    ));
    let h2 = negative.spawn_default_cleanup_task();

    let positive_dyn = Arc::clone(&positive) as Arc<dyn crate::cache::AdvisoryWriteCache>;
    let negative_dyn = Arc::clone(&negative) as Arc<dyn crate::cache::AdvisoryWriteCache>;
    let osv_client = Arc::new(OsvClient::with_shared_client_and_caches(
        http_client,
        positive_dyn,
        negative_dyn,
    ));

    AdvisoryRuntime {
        positive,
        negative,
        osv_client,
        cleanup_handles: vec![h1, h2],
    }
}

/// Context passed to the background vulnerability fetch task so it can store
/// per-document transitive attribution after the query completes.
struct VulnBgContext {
    documents: Arc<DashMap<Url, DocumentState>>,
    uri: Url,
    lockfile_graph: Option<std::sync::Arc<crate::parsers::lockfile_graph::LockfileGraph>>,
    /// Claims of the passes that own each document
    doc_passes: Arc<DocPasses>,
    /// The pass that stored the document state this scan was started for
    pass: u64,
}

/// The main LSP backend for Depsy.
///
/// `DepsyBackend` implements [`tower_lsp::LanguageServer`] and owns every
/// piece of shared state required to serve LSP requests: parsed document state,
/// version and advisory caches, registry clients, parsers, and the OSV
/// vulnerability client.
///
/// # Responsibilities
///
/// - Parsing manifest files into [`crate::parsers::Dependency`] lists via
///   ecosystem-specific parsers.
/// - Fetching and caching package metadata from remote registries.
/// - Running vulnerability queries against the OSV API and caching results.
/// - Publishing diagnostics, inlay hints, code actions, and completions.
/// - Managing per-URI debounce tasks so rapid edits do not flood the network.
///
/// # Cloning
///
/// `DepsyBackend` is `Clone` (required by tower-lsp) but cloning is cheap:
/// every field is either `Clone` by value (primitives, `Client`) or an `Arc`
/// handle. All clones share the same underlying state.
///
/// # Construction
///
/// Use [`DepsyBackend::new`] for production. Use
/// [`DepsyBackend::with_http_client`] in tests to inject a pre-built
/// `reqwest::Client` (e.g. one backed by a mock server).
pub struct DepsyBackend {
    client: Client,
    /// Configuration (Arc-wrapped for sharing with debounce tasks)
    config: Arc<RwLock<Config>>,
    /// Cache for documents and their parsed state (Arc-wrapped for sharing with debounce tasks)
    documents: Arc<DashMap<Url, DocumentState>>,
    /// Cache for version information (keyed by "registry:package")
    version_cache: Arc<HybridCache>,
    /// Parsers (Arc-wrapped for sharing with debounce tasks)
    cargo_parser: Arc<CargoParser>,
    npm_parser: Arc<NpmParser>,
    python_parser: Arc<PythonParser>,
    go_parser: Arc<GoParser>,
    php_parser: Arc<PhpParser>,
    dart_parser: Arc<DartParser>,
    csharp_parser: Arc<CsharpParser>,
    ruby_parser: Arc<RubyParser>,
    maven_parser: Arc<MavenParser>,
    /// Registry clients
    crates_io: Arc<CratesIoRegistry>,
    /// Cargo alternative registries (registry name -> sparse registry client)
    cargo_custom_registries: Arc<DashMap<String, Arc<CargoSparseRegistry>>>,
    /// npm registry (tokio::sync::RwLock-wrapped to allow reconfiguration during initialize)
    npm_registry: Arc<tokio::sync::RwLock<NpmRegistry>>,
    pypi: Arc<PyPiRegistry>,
    go_proxy: Arc<GoProxyRegistry>,
    packagist: Arc<PackagistRegistry>,
    pub_dev: Arc<PubDevRegistry>,
    nuget: Arc<NuGetRegistry>,
    rubygems: Arc<RubyGemsRegistry>,
    maven_central: Arc<tokio::sync::RwLock<MavenCentralRegistry>>,
    /// Shared HTTP client for creating new registry instances
    http_client: Arc<HttpClient>,
    /// Token provider manager for authentication across all ecosystems
    token_manager: Arc<TokenProviderManager>,
    /// Vulnerability scanning. Wrapped in `RwLock` so [`Self::initialize`]
    /// can swap the client to one wired with caches built from the user's
    /// `AdvisoryCacheConfig` once the LSP receives client settings.
    osv_client: Arc<tokio::sync::RwLock<Arc<OsvClient>>>,
    vuln_cache: Arc<VulnerabilityCache>,
    /// RustSec advisory cache (issue #237).
    ///
    /// Held on the struct so the background cleanup task spawned by
    /// `HybridAdvisoryCache::spawn_default_cleanup_task` keeps a strong
    /// reference to the underlying memory/SQLite layers for the lifetime of
    /// the backend. Wrapped in `RwLock` so [`Self::initialize`] can swap in
    /// a cache built from the user's `AdvisoryCacheConfig`. Exposed via
    /// [`DepsyBackend::advisory_cache`] for tests and observability.
    advisory_cache: Arc<tokio::sync::RwLock<Arc<crate::cache::HybridAdvisoryCache>>>,
    /// Negative RustSec advisory cache (issue #237).
    ///
    /// Same shape as [`Self::advisory_cache`] but with `negative_ttl_secs`
    /// and no SQLite layer — 404 entries should not be persisted across
    /// LSP sessions. Held on the struct so the spawned cleanup task can
    /// keep strong references. Wrapped in `RwLock` for the same
    /// reconfiguration reason as `advisory_cache`.
    negative_advisory_cache: Arc<tokio::sync::RwLock<Arc<crate::cache::HybridAdvisoryCache>>>,
    /// `JoinHandle`s for the advisory cache cleanup tasks (issue #237).
    ///
    /// `initialize` rebuilds the advisory runtime and must abort the previous
    /// cleanup tasks before installing the new caches; otherwise the old
    /// tasks keep ticking forever holding `Arc` clones of the previous
    /// memory/SQLite layers (a slow leak that grows on every reconfigure).
    advisory_cleanup_handles: Arc<tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    /// Debounce tasks for did_change notifications (per-URI)
    /// Maps URI -> (generation, JoinHandle) for safe cleanup with racing tasks
    debounce_tasks: Arc<DashMap<Url, (u64, tokio::task::JoinHandle<()>)>>,
    /// Generation counter for debounce tasks (incremented on each spawn)
    debounce_generation: Arc<std::sync::atomic::AtomicU64>,
    /// Current editor text for clickable manifests or a pending debounce task.
    open_buffers: Arc<DashMap<Url, OpenBuffer>>,
    /// Which processing pass owns each open document
    doc_passes: Arc<DocPasses>,
    /// Which crates had their metadata loaded (see [`crate_metadata`])
    metadata_loads: Arc<MetadataLoads>,
    /// Background task refreshing open documents (see [`refresh`])
    refresh_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

struct OpenBuffer {
    version: i32,
    text: Arc<str>,
}

impl DepsyBackend {
    fn keeps_npm_buffer(&self, uri: &Url) -> bool {
        uri.path().ends_with("/package.json")
            && self
                .config
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .inlay_hints
                .show_version_breakdown
    }

    fn npm_hint_edit(&self, update: NpmUpdate) -> std::result::Result<WorkspaceEdit, &'static str> {
        if !self.keeps_npm_buffer(&update.document.uri) {
            return Err("clickable updates are unavailable for this document");
        }
        let snapshot = self
            .open_buffers
            .get(&update.document.uri)
            .ok_or("the document is no longer open")?;
        build_edit(&snapshot.text, snapshot.version, update)
    }

    /// Create a new [`DepsyBackend`] with default configuration, parsers,
    /// registry clients, caches, and an OSV client.
    ///
    /// Builds a shared `reqwest::Client` internally (TLS-enabled) and uses it
    /// for all outbound HTTP traffic. All registry clients, the advisory cache,
    /// and the OSV client are initialised from [`crate::config::Config::default`].
    /// The configuration is replaced by the values received in the LSP
    /// `initialize` request.
    ///
    /// # Parameters
    ///
    /// - `client`: The tower-lsp [`Client`] handle used to push diagnostics,
    ///   inlay-hint refresh requests, and other server-initiated messages to the
    ///   editor.
    ///
    /// # Examples
    ///
    /// ```text
    /// // Obtain an LSP `Client` from the tower-lsp runtime and pass it in:
    /// //
    /// //   let (service, socket) = LspService::new(DepsyBackend::new);
    /// //   Server::new(stdin, stdout, socket).serve(service).await;
    /// //
    /// // See the integration tests under depsy-lsp/tests/ for a full example.
    /// ```
    pub fn new(client: Client) -> Self {
        Self::with_http_client(client, None)
    }

    /// Create a [`DepsyBackend`] with an optional pre-built HTTP client.
    ///
    /// This is the canonical constructor used by both [`DepsyBackend::new`] and
    /// integration tests. Passing `None` for `http_client` is equivalent to
    /// calling [`DepsyBackend::new`]: a shared `reqwest::Client` is built
    /// automatically.
    ///
    /// Passing `Some(client)` lets tests inject a mock HTTP client (e.g. one
    /// pointing at a local wiremock server) without touching the network.
    ///
    /// # Parameters
    ///
    /// - `client`: The tower-lsp [`Client`] handle for server-initiated messages.
    /// - `http_client`: Optional pre-built `reqwest::Client`. Pass `None` to use
    ///   the default TLS-enabled client.
    ///
    /// # Panics
    ///
    /// Panics if `http_client` is `None` and building the default
    /// `reqwest::Client` fails (e.g. TLS initialisation error on the current
    /// platform).
    pub fn with_http_client(client: Client, http_client: Option<Arc<HttpClient>>) -> Self {
        Self::with_parts(client, http_client, HybridCache::new(), Config::default())
    }

    #[cfg(test)]
    fn in_memory(client: Client) -> Self {
        let mut config = Config::default();
        config.advisory_cache.enabled = false;
        config.security.enabled = false;
        Self::with_parts(client, None, HybridCache::in_memory(), config)
    }

    fn with_parts(
        client: Client,
        http_client: Option<Arc<HttpClient>>,
        version_cache: HybridCache,
        config: Config,
    ) -> Self {
        let http_client = http_client.unwrap_or_else(|| {
            create_shared_client().expect("Failed to create shared HTTP client")
        });

        let npm_registry = Arc::new(tokio::sync::RwLock::new(
            NpmRegistry::with_client_and_config(Arc::clone(&http_client), &config.registries.npm),
        ));
        let maven_central = Arc::new(tokio::sync::RwLock::new(
            MavenCentralRegistry::with_client_and_config(
                Arc::clone(&http_client),
                &config.registries.maven,
            ),
        ));

        // Create token provider manager for centralized auth management
        let token_manager = Arc::new(TokenProviderManager::new());

        // Build the RustSec advisory caches (issue #237) from defaults so the
        // backend has a working OsvClient even before `initialize` arrives.
        // The trio is wrapped in RwLock and replaced in `initialize` once the
        // user's `AdvisoryCacheConfig` is parsed; otherwise client overrides
        // (custom `db_path`, custom TTLs, `enabled = false`) would never take
        // effect because the LSP cannot see them at struct-construction time.
        let runtime = build_advisory_runtime(&config.advisory_cache, Arc::clone(&http_client));
        let advisory_cache = runtime.positive;
        let negative_advisory_cache = runtime.negative;
        let osv_client = runtime.osv_client;
        let advisory_cleanup_handles = runtime.cleanup_handles;

        Self {
            client,
            config: Arc::new(RwLock::new(config)),
            documents: Arc::new(DashMap::new()),
            version_cache: Arc::new(version_cache),
            cargo_parser: Arc::new(CargoParser::new()),
            npm_parser: Arc::new(NpmParser::new()),
            python_parser: Arc::new(PythonParser::new()),
            go_parser: Arc::new(GoParser::new()),
            php_parser: Arc::new(PhpParser::new()),
            dart_parser: Arc::new(DartParser::new()),
            csharp_parser: Arc::new(CsharpParser::new()),
            ruby_parser: Arc::new(RubyParser::new()),
            maven_parser: Arc::new(MavenParser::new()),
            crates_io: Arc::new(CratesIoRegistry::with_client(Arc::clone(&http_client))),
            cargo_custom_registries: Arc::new(DashMap::new()),
            npm_registry,
            pypi: Arc::new(PyPiRegistry::with_client(Arc::clone(&http_client))),
            go_proxy: Arc::new(GoProxyRegistry::with_client(Arc::clone(&http_client))),
            packagist: Arc::new(PackagistRegistry::with_client(Arc::clone(&http_client))),
            pub_dev: Arc::new(PubDevRegistry::with_client(Arc::clone(&http_client))),
            nuget: Arc::new(NuGetRegistry::with_client(Arc::clone(&http_client))),
            rubygems: Arc::new(RubyGemsRegistry::with_client(Arc::clone(&http_client))),
            maven_central,
            http_client,
            token_manager,
            osv_client: Arc::new(tokio::sync::RwLock::new(osv_client)),
            vuln_cache: Arc::new(VulnerabilityCache::new()),
            advisory_cache: Arc::new(tokio::sync::RwLock::new(advisory_cache)),
            negative_advisory_cache: Arc::new(tokio::sync::RwLock::new(negative_advisory_cache)),
            advisory_cleanup_handles: Arc::new(tokio::sync::Mutex::new(advisory_cleanup_handles)),
            debounce_tasks: Arc::new(DashMap::new()),
            debounce_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            open_buffers: Arc::new(DashMap::new()),
            doc_passes: Arc::new(DocPasses::default()),
            metadata_loads: Arc::new(MetadataLoads::default()),
            refresh_task: std::sync::Mutex::new(None),
        }
    }

    /// Return a clone of the current positive advisory cache.
    ///
    /// Returns the hybrid memory+SQLite [`crate::cache::HybridAdvisoryCache`]
    /// that [`crate::vulnerabilities::osv::OsvClient`] consults
    /// before issuing HTTP requests for individual RustSec advisories.
    ///
    /// The cache is wrapped in a [`tokio::sync::RwLock`] so the `initialize`
    /// handler can atomically swap in a cache built from the user's
    /// [`crate::config::AdvisoryCacheConfig`]. This method acquires a read
    /// lock and returns an `Arc` clone — callers do not hold the lock.
    ///
    /// Primarily used by integration tests and observability tooling.
    pub async fn advisory_cache(&self) -> Arc<crate::cache::HybridAdvisoryCache> {
        Arc::clone(&*self.advisory_cache.read().await)
    }

    /// Return a clone of the current negative advisory cache.
    ///
    /// The negative cache stores "not-found" (HTTP 404) advisory responses so
    /// the server does not re-query OSV for packages with no known advisories.
    /// Unlike the positive cache it has no SQLite backing layer — 404 entries
    /// should not persist across LSP sessions.
    ///
    /// Primarily used by integration tests to inspect 404 caching state.
    pub async fn negative_advisory_cache(&self) -> Arc<crate::cache::HybridAdvisoryCache> {
        Arc::clone(&*self.negative_advisory_cache.read().await)
    }

    async fn create_processing_context(&self) -> ProcessingContext {
        ProcessingContext {
            client: self.client.clone(),
            config: Arc::clone(&self.config),
            documents: Arc::clone(&self.documents),
            version_cache: Arc::clone(&self.version_cache),
            cargo_parser: Arc::clone(&self.cargo_parser),
            npm_parser: Arc::clone(&self.npm_parser),
            python_parser: Arc::clone(&self.python_parser),
            go_parser: Arc::clone(&self.go_parser),
            php_parser: Arc::clone(&self.php_parser),
            dart_parser: Arc::clone(&self.dart_parser),
            csharp_parser: Arc::clone(&self.csharp_parser),
            ruby_parser: Arc::clone(&self.ruby_parser),
            maven_parser: Arc::clone(&self.maven_parser),
            crates_io: Arc::clone(&self.crates_io),
            cargo_custom_registries: Arc::clone(&self.cargo_custom_registries),
            npm_registry: Arc::clone(&self.npm_registry),
            pypi: Arc::clone(&self.pypi),
            go_proxy: Arc::clone(&self.go_proxy),
            packagist: Arc::clone(&self.packagist),
            pub_dev: Arc::clone(&self.pub_dev),
            nuget: Arc::clone(&self.nuget),
            rubygems: Arc::clone(&self.rubygems),
            maven_central: Arc::clone(&self.maven_central),
            osv_client: Arc::clone(&*self.osv_client.read().await),
            vuln_cache: Arc::clone(&self.vuln_cache),
            doc_passes: Arc::clone(&self.doc_passes),
            metadata_loads: Arc::clone(&self.metadata_loads),
        }
    }

    async fn get_version_info(
        &self,
        file_type: FileType,
        package_name: &str,
        cargo_registry: Option<&str>,
    ) -> Option<VersionInfo> {
        let registries = configured_registries(&self.config);
        let cache_key = cache_key_for(&registries, file_type, package_name, cargo_registry);

        // Check cache first
        if let Some(cached) = self.version_cache.get(&cache_key).await {
            return Some(cached);
        }

        // Fetch from appropriate registry
        let started = std::time::Instant::now();
        let ctx = self.create_processing_context().await;
        let result = ctx
            .fetch_version_info(file_type, package_name, cargo_registry)
            .await;

        match result {
            Ok(mut info) => {
                let target = FetchTarget {
                    key: cache_key,
                    file_type,
                    name: package_name.to_string(),
                    registry: cargo_registry.map(str::to_string),
                };
                ctx.add_known_metadata(&target, &mut info).await;
                // With its fetch start like every registry response:
                // a hover that waited on a slow registry must not replace data a later fetch already stored
                ctx.cache_fetched(vec![(target, info.clone(), started)])
                    .await;
                Some(info)
            }
            Err(e) => {
                tracing::warn!("Failed to fetch version info for {}: {}", package_name, e);
                // Outdated data beats an empty hover when the registry is unreachable
                self.version_cache.get_stale(&cache_key).await
            }
        }
    }

    async fn fetch_vulnerabilities_background(
        dependencies: Vec<crate::parsers::Dependency>,
        file_type: FileType,
        osv_client: Arc<OsvClient>,
        vuln_cache: Arc<VulnerabilityCache>,
        client: Client,
        bg_ctx: VulnBgContext,
    ) {
        let ecosystem = file_type.to_ecosystem();

        // Collect transitive packages from the lockfile graph.
        // Names are canonicalized to match the lockfile graph keys (Python/PHP/Ruby normalize).
        // Also build a reverse map so that normalized parent names from reverse_index can be
        // translated back to the raw manifest name used as keys in diagnostics/hover lookups.
        let direct_roots = DirectRoots::new(
            &dependencies,
            ecosystem,
            bg_ctx.lockfile_graph.as_deref(),
            |name| match file_type {
                FileType::Python => crate::parsers::python_lock::normalize_python_name(name),
                FileType::Php => crate::parsers::composer_lock::normalize_composer_name(name),
                FileType::Ruby => crate::parsers::gemfile_lock::normalize_gem_name(name),
                _ => name.to_string(),
            },
        );
        let transitives: Vec<crate::parsers::lockfile_graph::LockfilePackage> = bg_ctx
            .lockfile_graph
            .as_deref()
            .map(|g| direct_roots.transitives(g).into_iter().cloned().collect())
            .unwrap_or_default();

        // Build queries for direct packages not in vulnerability cache.
        // Track the filtered subset so we can correlate results back.
        let mut direct_queries: Vec<VulnerabilityQuery> = Vec::new();
        let mut direct_query_keys: Vec<VulnCacheKey> = Vec::new();
        for dep in dependencies.iter() {
            // A crate built from `path` or `git` is not the registry package OSV
            // knows under that name.
            if dep.local_source {
                continue;
            }
            let vuln_key = VulnCacheKey::for_dependency(ecosystem, dep);
            if vuln_cache.contains(&vuln_key) {
                continue;
            }
            direct_queries.push(VulnerabilityQuery {
                ecosystem,
                package_name: vuln_key.package_name.clone(),
                version: vuln_key.version.clone(),
            });
            direct_query_keys.push(vuln_key);
        }

        // Build queries for transitive packages not in vulnerability cache.
        // Cached transitives with advisories are kept so we can still attribute them.
        let mut transitive_queries: Vec<VulnerabilityQuery> = Vec::new();
        let mut transitive_query_pkgs: Vec<&crate::parsers::lockfile_graph::LockfilePackage> =
            Vec::new();
        let mut transitive_cached_vulns: Vec<(
            &crate::parsers::lockfile_graph::LockfilePackage,
            Vec<Vulnerability>,
        )> = Vec::new();
        for t in transitives.iter() {
            let normalized_version = normalize_version_for_osv(&t.version);
            let vuln_key = VulnCacheKey::new(ecosystem, &t.name, &normalized_version);
            if let Some(result) = vuln_cache.get(&vuln_key) {
                if !result.vulnerabilities.is_empty() {
                    transitive_cached_vulns.push((t, result.vulnerabilities));
                }
                continue;
            }
            transitive_queries.push(VulnerabilityQuery {
                ecosystem,
                package_name: t.name.clone(),
                version: normalized_version,
            });
            transitive_query_pkgs.push(t);
        }

        let direct_count = direct_queries.len();
        let mut all_queries = direct_queries;
        all_queries.extend(transitive_queries);

        tracing::info!(
            "Background: Querying OSV.dev for {} packages ({} direct, {} transitive)",
            all_queries.len(),
            direct_count,
            transitive_query_pkgs.len()
        );

        // Transitive findings to attribute: the cached ones, plus the fresh ones
        // once OSV answers.
        let mut transitive_findings = transitive_cached_vulns;

        // Batch query OSV.dev
        let osv_answered = match osv_client.query_batch(&all_queries).await {
            Ok(results) => {
                let (direct_results, transitive_results) = results.split_at(direct_count);

                // Store direct results per (ecosystem, name, version), not in the
                // name-keyed version_cache: the same package can be declared at two
                // versions (two manifests, or pnpm named catalogs).
                // direct_query_keys is the filtered list (cached ones were skipped above).
                for (vuln_key, result) in direct_query_keys.into_iter().zip(direct_results.iter()) {
                    if result.deprecated {
                        tracing::info!(
                            "Background: Package {} {} is deprecated (unmaintained)",
                            vuln_key.package_name,
                            vuln_key.version
                        );
                    }
                    tracing::debug!(
                        "Background: Updated {} {} with {} vulnerabilities, deprecated={}",
                        vuln_key.package_name,
                        vuln_key.version,
                        result.vulnerabilities.len(),
                        result.deprecated
                    );
                    vuln_cache.insert(vuln_key, result.clone());
                }

                // transitive_query_pkgs is the filtered list (cached ones were skipped above).
                for (tpkg, result) in transitive_query_pkgs.iter().zip(transitive_results.iter()) {
                    let normalized_version = normalize_version_for_osv(&tpkg.version);
                    vuln_cache.insert(
                        VulnCacheKey::new(ecosystem, &tpkg.name, &normalized_version),
                        result.clone(),
                    );
                    if !result.vulnerabilities.is_empty() {
                        transitive_findings.push((tpkg, result.vulnerabilities.clone()));
                    }
                }

                tracing::info!(
                    "Background: Cached vulnerability info for {} packages",
                    direct_count
                );
                true
            }
            Err(e) => {
                tracing::warn!(
                    "Background: Failed to fetch vulnerabilities from OSV.dev: {}",
                    e
                );
                false
            }
        };

        // Attribute transitive vulnerabilities to ALL direct parents that reach them.
        // This runs even when OSV fails: process_document cleared the previous
        // findings, and the cached ones must come back.
        // Stored per-document (not in global version_cache) to avoid cross-workspace
        // contamination: transitive attribution depends on this document's lockfile graph.
        if let Some(graph) = bg_ctx.lockfile_graph.as_deref() {
            use crate::registries::TransitiveVuln;

            let inverse = graph.reverse_index(&direct_roots.names);

            // Build per-document transitive attribution map.
            let mut transitive_vulns_by_direct: hashbrown::HashMap<String, Vec<TransitiveVuln>> =
                hashbrown::HashMap::new();

            for (tpkg, vulns) in &transitive_findings {
                // Attribute to ALL direct parents that transitively reach this package.
                let parents = inverse.get(&tpkg.name).cloned().unwrap_or_default();

                if parents.is_empty() {
                    // No known parent — attribute to "(unknown)" so we don't drop the finding.
                    for v in vulns {
                        transitive_vulns_by_direct
                            .entry_ref("(unknown)")
                            .or_default()
                            .push(TransitiveVuln {
                                package_name: tpkg.name.clone(),
                                package_version: tpkg.version.clone(),
                                vulnerability: v.clone(),
                            });
                    }
                } else {
                    for parent in &parents {
                        // Translate normalized parent name back to the raw manifest names
                        // so that diagnostics/hover lookups using dep.name succeed.
                        let raw_parents = direct_roots
                            .manifest_names
                            .get(parent.as_str())
                            .map_or(std::slice::from_ref(parent), Vec::as_slice);
                        for raw_parent in raw_parents {
                            for v in vulns {
                                transitive_vulns_by_direct
                                    .entry_ref(raw_parent.as_str())
                                    .or_default()
                                    .push(TransitiveVuln {
                                        package_name: tpkg.name.clone(),
                                        package_version: tpkg.version.clone(),
                                        vulnerability: v.clone(),
                                    });
                            }
                            tracing::debug!(
                                "Background: Attributed {} transitive vulns from {}@{} to direct dep {}",
                                vulns.len(),
                                tpkg.name,
                                tpkg.version,
                                raw_parent
                            );
                        }
                    }
                }
            }

            // Dedup within each parent bucket.
            for bucket in transitive_vulns_by_direct.values_mut() {
                bucket.sort_by(|a, b| {
                    (&a.package_name, &a.package_version, &a.vulnerability.id).cmp(&(
                        &b.package_name,
                        &b.package_version,
                        &b.vulnerability.id,
                    ))
                });
                bucket.dedup_by(|a, b| {
                    a.package_name == b.package_name
                        && a.package_version == b.package_version
                        && a.vulnerability.id == b.vulnerability.id
                });
            }

            // Write per-document transitive findings into the DocumentState so they are
            // isolated from other workspaces that share the same global version_cache.
            // The scan can outlive its pass: once a newer pass has claimed the document, these
            // findings describe an older lockfile graph and must not replace the newer ones
            bg_ctx.doc_passes.if_current(&bg_ctx.uri, bg_ctx.pass, || {
                if let Some(mut doc) = bg_ctx.documents.get_mut(&bg_ctx.uri) {
                    doc.transitive_vulns_by_direct = transitive_vulns_by_direct;
                }
            });
        }

        if osv_answered {
            // Refresh UI with new vulnerability data
            tracing::debug!("Background: Refreshing inlay hints after vulnerability check");
            client
                .send_request::<request::InlayHintRefreshRequest>(())
                .await
                .ok();
            client
                .send_request::<request::WorkspaceDiagnosticRefresh>(())
                .await
                .ok();

            tracing::info!("Background: Vulnerability check complete, UI updated");
        }
    }

    async fn process_document(&self, uri: &Url, content: &str) {
        self.create_processing_context()
            .await
            .process_document(uri, content)
            .await;
    }

    /// Generate a vulnerability report for a document
    async fn generate_vulnerability_report(
        &self,
        arguments: &[serde_json::Value],
    ) -> serde_json::Value {
        // Parse arguments
        let format = arguments
            .first()
            .and_then(|v| v.get("format"))
            .and_then(|v| v.as_str())
            .unwrap_or("json");

        let uri_str = arguments
            .first()
            .and_then(|v| v.get("uri"))
            .and_then(|v| v.as_str());

        // Find the document
        let (uri, doc_state) = if let Some(uri_str) = uri_str {
            if let Ok(uri) = Url::parse(uri_str) {
                if let Some(doc) = self.documents.get(&uri) {
                    (uri.clone(), Some((doc.file_type, doc.dependencies.clone())))
                } else {
                    (uri, None)
                }
            } else {
                return serde_json::json!({
                    "error": "Invalid URI format"
                });
            }
        } else {
            // Use the first open document
            if let Some(entry) = self.documents.iter().next() {
                (
                    entry.key().clone(),
                    Some((entry.value().file_type, entry.value().dependencies.clone())),
                )
            } else {
                return serde_json::json!({
                    "error": "No open documents"
                });
            }
        };

        let Some((file_type, dependencies)) = doc_state else {
            return serde_json::json!({
                "error": "Document not found or not yet processed"
            });
        };

        // Collect vulnerabilities from the per-version OSV results
        let hits: Vec<(&crate::parsers::Dependency, Vec<Vulnerability>)> = dependencies
            .iter()
            .map(|dep| {
                let vulns = osv_vulnerabilities(&self.vuln_cache, file_type.to_ecosystem(), dep);
                (dep, vulns)
            })
            .collect();
        let (summary, vulnerabilities) =
            build_vulnerability_report(hits.iter().map(|(dep, vulns)| (*dep, vulns.as_slice())));

        // Generate report based on format
        match format {
            "markdown" => {
                let md = fmt_markdown_report(&uri, &summary, &vulnerabilities).to_string();
                serde_json::json!({
                    "format": "markdown",
                    "content": md
                })
            }
            _ => {
                // Default to JSON
                serde_json::json!({
                    "summary": summary,
                    "vulnerabilities": vulnerabilities,
                    "file": String::from(uri) // .to_string() clones the inner String of the Url
                })
            }
        }
    }
}

/// Format the hover content for a dependency with version info.
///
/// Extracted from the hover handler to enable unit testing.
/// Folds cached advisories into a report plus its severity summary.
///
/// A crate declared in several sections — the manifest root plus one or more
/// `[target.<cfg>]` tables — produces one [`Dependency`] per declaration, each
/// carrying its own span. They all resolve to the same cache entry, so the same
/// advisory is reachable several times; `(package, version, id)` is counted and
/// listed once so the summary is not inflated.
///
/// [`Dependency`]: crate::parsers::Dependency
fn build_vulnerability_report<'a>(
    hits: impl IntoIterator<Item = (&'a crate::parsers::Dependency, &'a [Vulnerability])>,
) -> (VulnerabilitySummary, Vec<VulnerabilityReportEntry>) {
    let mut summary = VulnerabilitySummary::default();
    let mut entries: Vec<VulnerabilityReportEntry> = Vec::new();
    let mut seen: HashSet<(&str, &str, &str)> = HashSet::new();

    for (dep, vulns) in hits {
        for vuln in vulns {
            if !seen.insert((&dep.name, &dep.version, &vuln.id)) {
                continue;
            }
            summary.total += 1;
            match vuln.severity {
                VulnerabilitySeverity::Critical => summary.critical += 1,
                VulnerabilitySeverity::High => summary.high += 1,
                VulnerabilitySeverity::Medium => summary.medium += 1,
                VulnerabilitySeverity::Low => summary.low += 1,
            }

            entries.push(VulnerabilityReportEntry {
                package: dep.name.clone(),
                version: dep.version.clone(),
                id: vuln.id.clone(),
                severity: format!("{:?}", vuln.severity).to_lowercase(),
                description: vuln.description.clone(),
                url: vuln.url.clone(),
            });
        }
    }

    (summary, entries)
}

fn format_hover_content(
    dep: &crate::parsers::Dependency,
    file_type: FileType,
    info: &VersionInfo,
    doc_transitive_vulns: &[crate::registries::TransitiveVuln],
) -> String {
    let dep_name = &*dep.name;
    let dep_version = dep.effective_version();

    fmt::from_fn(|f| {
        writeln!(f, "## {dep_name}\n")?;

        if let Some(desc) = &info.description {
            writeln!(f, "{desc}\n")?;
        }

        // Current version with release date
        let current_date_str = info
            .get_release_date(dep_version)
            .map(|dt| format!(" ({})", fmt_release_age(dt)))
            .unwrap_or_default();
        writeln!(f, "**Current:** {dep_version}{current_date_str}")?;

        if let Some(latest) = info.latest.as_deref() {
            let latest_date_str = info
                .get_release_date(latest)
                .map(|dt| format!(" ({})", fmt_release_age(dt)))
                .unwrap_or_default();
            writeln!(f, "**Latest:** {latest}{latest_date_str}")?;
        }

        if let Some(license) = info.license.as_deref() {
            writeln!(f, "**License:** {license}")?;
        }

        if let Some(repo) = info.repository.as_deref() {
            writeln!(f, "\n[Repository]({repo})")?;
        }

        if let Some(homepage) = info.homepage.as_deref() {
            writeln!(f, "[Homepage]({homepage})")?;
        }

        if dep.registry.is_none() {
            let registry_name =
                npm_alias_package(file_type.to_ecosystem(), dep).unwrap_or(dep_name);
            let registry_url = file_type.fmt_registry_package_url(registry_name);
            writeln!(f, "[View on {}]({registry_url})", file_type.registry_name())?;
        }

        write_direct_vulns(f, &info.vulnerabilities)?;

        // Add transitive vulnerability information if present.
        // Uses per-document attribution (not global version_cache) to avoid cross-workspace leaks.
        write_transitive_vulns(f, doc_transitive_vulns)
    })
    .to_string()
}

/// Writes the security section of a hover for the package's own advisories, or nothing without any.
fn write_direct_vulns(
    f: &mut fmt::Formatter<'_>,
    vulnerabilities: &[Vulnerability],
) -> fmt::Result {
    if vulnerabilities.is_empty() {
        return Ok(());
    }
    let vulns_count = vulnerabilities.len();
    let suffix = if vulns_count == 1 {
        "Vulnerability"
    } else {
        "Vulnerabilities"
    };
    writeln!(f, "\n### ⚠ {vulns_count} Security {suffix}")?;

    for vuln in vulnerabilities {
        let (severity_icon, severity_str) = match vuln.severity {
            VulnerabilitySeverity::Critical => ("⚠", "CRITICAL"),
            VulnerabilitySeverity::High => ("▲", "HIGH"),
            VulnerabilitySeverity::Medium => ("●", "MEDIUM"),
            VulnerabilitySeverity::Low => ("○", "LOW"),
        };

        let id = &*vuln.id;
        if let Some(url) = vuln.url.as_deref() {
            writeln!(f, "\n#### [{id}]({url}) - {severity_icon} {severity_str}")?;
        } else {
            writeln!(f, "\n#### {id} - {severity_icon} {severity_str}")?;
        }
        f.write_str(&vuln.description)?;
    }
    Ok(())
}

/// Formats the hover of an ignored package.
///
/// Ignored packages are never looked up on their registry, so the hover shows no registry data,
/// even data cached before the package was ignored. OSV still checks them, so their advisories
/// and those of their transitive packages follow the notice.
fn format_ignored_hover_content(
    dep_name: &str,
    vulnerabilities: &[Vulnerability],
    doc_transitive_vulns: &[crate::registries::TransitiveVuln],
) -> String {
    fmt::from_fn(|f| {
        write!(
            f,
            "## {dep_name}\n\nIgnored by the `ignore` setting: not looked up on the registry."
        )?;
        if !vulnerabilities.is_empty() || !doc_transitive_vulns.is_empty() {
            writeln!(f)?;
        }
        write_direct_vulns(f, vulnerabilities)?;
        write_transitive_vulns(f, doc_transitive_vulns)
    })
    .to_string()
}

/// Formats the hover of a path, git or workspace dependency, which no registry publishes.
///
/// The lockfile can still attribute vulnerable transitive packages to it, so they follow
/// the local notice.
fn format_local_hover_content(
    dep_name: &str,
    doc_transitive_vulns: &[crate::registries::TransitiveVuln],
) -> String {
    fmt::from_fn(|f| {
        write!(
            f,
            "## {dep_name}\n\nLocal dependency. Version info is not available for local packages."
        )?;
        if !doc_transitive_vulns.is_empty() {
            writeln!(f)?;
        }
        write_transitive_vulns(f, doc_transitive_vulns)
    })
    .to_string()
}

/// Writes the transitive vulnerability section of a hover, or nothing without findings.
fn write_transitive_vulns(
    f: &mut fmt::Formatter<'_>,
    doc_transitive_vulns: &[crate::registries::TransitiveVuln],
) -> fmt::Result {
    if doc_transitive_vulns.is_empty() {
        return Ok(());
    }
    writeln!(f, "\n## Transitive vulnerabilities")?;
    for t in doc_transitive_vulns {
        let link = match &t.vulnerability.url {
            Some(u) => format!("[{}]({u})", t.vulnerability.id),
            None => t.vulnerability.id.clone(),
        };
        let sev = t.vulnerability.severity.as_str();
        let name = &t.package_name;
        let ver = &t.package_version;
        let desc = &t.vulnerability.description;
        writeln!(f, "- {link} **{sev}** — {name}@{ver}: {desc}")?;
    }
    Ok(())
}

#[tower_lsp::async_trait]
impl LanguageServer for DepsyBackend {
    async fn initialize(&self, params: InitializeParams) -> Result<InitializeResult> {
        let (mut config, valid_settings) =
            match Config::from_init_options(params.initialization_options) {
                Ok(config) => (config, true),
                Err(error) => {
                    tracing::warn!(
                        reason = error.reason,
                        option = error.option,
                        "Invalid LSP initialization options. Skipping npm registry lookups"
                    );
                    // A reset may drop explicitly configured private registry routes.
                    let mut config = Config::default();
                    config.registries.npm.project =
                        crate::config::ProjectNpmRegistries::unavailable();
                    (config, false)
                }
            };
        // Only use a local workspace root. Never search ancestor directories.
        let root = params.root_uri.as_ref().or_else(|| {
            params
                .workspace_folders
                .as_ref()?
                .first()
                .map(|folder| &folder.uri)
        });
        if valid_settings && let Some(root) = root.and_then(|uri| uri.to_file_path().ok()) {
            crate::auth::npmrc::apply_project(&root, &mut config.registries.npm).await;
        }
        crate::auth::npmrc::log_default_route(&config.registries.npm);
        crate::auth::npmrc::log_scoped_routes(&config.registries.npm);

        // Register token providers from npm scoped registry config
        for (scope, scoped_config) in &config.registries.npm.scoped {
            if let Some(url) = crate::config::nonblank_url(&scoped_config.url)
                && let Some(auth) = &scoped_config.auth
                && auth.is_configured()
            {
                if let Some(token) = auth.get_token() {
                    let provider = Arc::new(EnvTokenProvider::new(token.clone()));
                    self.token_manager.register(url.to_owned(), provider).await;
                    tracing::info!(
                        "Registered auth provider for npm scope @{scope} (token: {})",
                        fmt_redact_token(&token)
                    );
                } else {
                    tracing::warn!(
                        "Auth configured for npm scope @{scope} but token not found in env var {}",
                        auth.variable
                    );
                }
            }
        }

        tracing::info!(
            "Token manager initialized with {} providers",
            self.token_manager.provider_count().await
        );

        // Reconfigure npm registry with custom settings if provided
        {
            let new_npm_registry = NpmRegistry::with_client_and_config(
                Arc::clone(&self.http_client),
                &config.registries.npm,
            );
            let mut registry = self.npm_registry.write().await;
            *registry = new_npm_registry;
            tracing::info!("npm registry configured");
        }

        // Reconfigure Maven Central registry with custom base URL if provided
        {
            let new_maven = MavenCentralRegistry::with_client_and_config(
                Arc::clone(&self.http_client),
                &config.registries.maven,
            );
            let mut registry = self.maven_central.write().await;
            *registry = new_maven;
            tracing::info!(
                "Maven Central registry configured with base URL: {}",
                config.registries.maven.url
            );
        }

        // Configure Cargo alternative registries
        if !config.registries.cargo.registries.is_empty() {
            // Read tokens from ~/.cargo/credentials.toml (fallback auth source)
            let credential_tokens = {
                let cargo_home = std::env::var_os("CARGO_HOME")
                    .map(PathBuf::from)
                    .or_else(|| dirs::home_dir().map(|h| h.join(".cargo")));

                let mut tokens = HashMap::new();
                if let Some(cargo_home) = cargo_home {
                    let cred_path = cargo_home.join("credentials.toml");
                    let content = if let Ok(c) = tokio::fs::read_to_string(&cred_path).await {
                        c
                    } else {
                        let alt_path = cargo_home.join("credentials");
                        tokio::fs::read_to_string(&alt_path)
                            .await
                            .unwrap_or_default()
                    };

                    if !content.is_empty() {
                        tokens = cargo_credentials::parse_credentials_content(&content);
                        tracing::debug!("Loaded {} tokens from Cargo credentials", tokens.len());
                    }
                }
                tokens
            };

            for (registry_name, registry_config) in &config.registries.cargo.registries {
                // No client: `fetch_version_info` refuses to look up the crates of this registry
                if normalize_registry_url(&registry_config.index_url).is_empty() {
                    tracing::warn!(
                        "Ignoring Cargo registry '{registry_name}': empty index_url, its crates will not be looked up"
                    );
                    continue;
                }

                // Token priority: LSP config auth > credentials.toml
                let token = registry_config
                    .auth
                    .as_ref()
                    .and_then(|auth| auth.get_token())
                    .or_else(|| credential_tokens.get(registry_name).cloned());

                if let Some(t) = token.as_deref() {
                    tracing::info!(
                        "Using auth token for Cargo registry '{registry_name}' (token: {})",
                        fmt_redact_token(t)
                    );
                }

                let registry = Arc::new(CargoSparseRegistry::with_client_and_config(
                    Arc::clone(&self.http_client),
                    registry_config.index_url.clone(),
                    token,
                ));

                self.cargo_custom_registries
                    .insert(registry_name.clone(), registry);
                tracing::info!(
                    "Configured Cargo alternative registry: {registry_name} -> {}",
                    registry_config.index_url
                );
            }

            tracing::info!(
                "Cargo alternative registries configured: {}",
                self.cargo_custom_registries.len()
            );
        }

        // Reconfigure the RustSec advisory cache trio (issue #237). The
        // backend was constructed with `Config::default()` because the LSP
        // protocol delivers client settings only at `initialize` time, so
        // user overrides for `db_path`, TTLs, or `enabled` would otherwise
        // never take effect. Abort the previous cleanup tasks before
        // installing the new runtime; otherwise they keep ticking with
        // strong references to the now-replaced caches (slow leak).
        let new_runtime =
            build_advisory_runtime(&config.advisory_cache, Arc::clone(&self.http_client));
        {
            let mut handles = self.advisory_cleanup_handles.lock().await;
            for handle in handles.drain(..) {
                handle.abort();
            }
            *handles = new_runtime.cleanup_handles;
        }
        *self.advisory_cache.write().await = new_runtime.positive;
        *self.negative_advisory_cache.write().await = new_runtime.negative;
        *self.osv_client.write().await = new_runtime.osv_client;
        tracing::info!(
            "Advisory cache reconfigured from client settings (enabled={}, ttl_secs={}, negative_ttl_secs={})",
            config.advisory_cache.enabled,
            config.advisory_cache.ttl_secs,
            config.advisory_cache.negative_ttl_secs
        );

        // Same reason as above: the version cache was built before the client settings arrived
        let cache_ttl = config.cache.ttl();
        if cache_ttl.as_secs() != config.cache.ttl_secs {
            tracing::warn!(
                requested = config.cache.ttl_secs,
                applied = cache_ttl.as_secs(),
                "cache.ttl_secs out of range, clamped"
            );
        }
        self.version_cache.set_ttl(cache_ttl);

        // Store the configuration
        if let Ok(mut cfg) = self.config.write() {
            *cfg = config;
        }

        Ok(InitializeResult {
            server_info: Some(ServerInfo {
                name: "depsy-lsp".to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }),
            capabilities: ServerCapabilities {
                text_document_sync: Some(TextDocumentSyncCapability::Kind(
                    TextDocumentSyncKind::FULL,
                )),
                inlay_hint_provider: Some(OneOf::Left(true)),
                hover_provider: Some(HoverProviderCapability::Simple(true)),
                code_action_provider: Some(CodeActionProviderCapability::Simple(true)),
                document_link_provider: Some(DocumentLinkOptions {
                    resolve_provider: Some(false),
                    work_done_progress_options: Default::default(),
                }),
                completion_provider: Some(CompletionOptions {
                    trigger_characters: Some(vec!["\"".to_string(), "=".to_string()]),
                    ..Default::default()
                }),
                execute_command_provider: Some(ExecuteCommandOptions {
                    commands: vec!["depsy/generateReport".to_string(), UPDATE_NPM.to_string()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        })
    }

    async fn initialized(&self, _: InitializedParams) {
        self.client
            .log_message(MessageType::INFO, "Depsy LSP initialized")
            .await;

        // Verify all registries share the same HTTP client
        let base_client = self.crates_io.http_client();
        debug_assert!(Arc::ptr_eq(
            &base_client,
            &self.npm_registry.read().await.http_client()
        ));
        debug_assert!(Arc::ptr_eq(&base_client, &self.pypi.http_client()));
        debug_assert!(Arc::ptr_eq(&base_client, &self.go_proxy.http_client()));
        debug_assert!(Arc::ptr_eq(&base_client, &self.packagist.http_client()));
        debug_assert!(Arc::ptr_eq(&base_client, &self.pub_dev.http_client()));
        debug_assert!(Arc::ptr_eq(&base_client, &self.nuget.http_client()));
        debug_assert!(Arc::ptr_eq(&base_client, &self.rubygems.http_client()));

        let ctx = self.create_processing_context().await;
        let refresh = refresh::spawn_refresh_task(ctx, refresh::REFRESH_INTERVAL);
        // A client that sends `initialized` twice must not leave two refreshers running
        if let Ok(mut task) = self.refresh_task.lock()
            && let Some(previous) = task.replace(refresh)
        {
            previous.abort();
        }

        tracing::info!("Depsy LSP initialized");
    }

    async fn shutdown(&self) -> Result<()> {
        tracing::info!("Depsy LSP shutting down");
        if let Some(task) = self
            .refresh_task
            .lock()
            .ok()
            .and_then(|mut task| task.take())
        {
            task.abort();
        }
        Ok(())
    }

    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        let uri = params.text_document.uri;
        let content = params.text_document.text;

        if self.keeps_npm_buffer(&uri) {
            self.open_buffers.insert(
                uri.clone(),
                OpenBuffer {
                    version: params.text_document.version,
                    text: Arc::from(content.as_str()),
                },
            );
        }
        tracing::debug!("Document opened: {}", uri);
        self.process_document(&uri, &content).await;
    }

    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        use std::sync::atomic::Ordering;

        let uri = params.text_document.uri;

        // The server is attached to every TOML/JSON/YAML/XML/Ruby/plain-text buffer;
        // skip the copy and the debounce task for non-manifests
        if FileType::detect(&uri).is_none() {
            return;
        }

        // With FULL sync every change carries the entire document, so the last one is the current content
        let mut content_changes = params.content_changes;
        if let Some(change) = content_changes.pop() {
            tracing::debug!("Document changed: {}", uri);

            let version = params.text_document.version;
            let content: Arc<str> = Arc::from(change.text);
            let keep_buffer = self.keeps_npm_buffer(&uri);
            self.open_buffers.insert(
                uri.clone(),
                OpenBuffer {
                    version,
                    text: Arc::clone(&content),
                },
            );

            // Cancel any existing debounce task for this URI
            if let Some((_, (_, handle))) = self.debounce_tasks.remove(&uri) {
                handle.abort();
            }

            // Increment generation for this new task
            let generation = self.debounce_generation.fetch_add(1, Ordering::SeqCst) + 1;

            // Get debounce delay from config (default 200ms)
            let debounce_ms = self
                .config
                .read()
                .map(|c| c.cache.debounce_ms)
                .unwrap_or(200);

            // Create processing context for the spawned task
            let ctx = self.create_processing_context().await;
            let uri_clone = uri.clone();
            let open_buffers = Arc::clone(&self.open_buffers);
            let debounce_tasks = Arc::clone(&self.debounce_tasks);

            // Spawn debounced processing task
            let handle = tokio::spawn(async move {
                // Wait for debounce period
                tokio::time::sleep(Duration::from_millis(debounce_ms)).await;

                // A buffer version can reset after reopen. The shared text identifies this change.
                let is_current = |buffer: &OpenBuffer| {
                    buffer.version == version && Arc::ptr_eq(&buffer.text, &content)
                };
                let should_process = open_buffers
                    .get(&uri_clone)
                    .is_some_and(|buffer| is_current(&buffer));

                if should_process {
                    tracing::debug!("Processing document after debounce: {}", uri_clone);
                    ctx.process_document(&uri_clone, &content).await;
                    if !keep_buffer {
                        open_buffers.remove_if(&uri_clone, |_, buffer| is_current(buffer));
                    }
                }

                // Clean up task handle only if generation matches (no newer task spawned)
                debounce_tasks
                    .remove_if(&uri_clone, |_, (stored_gen, _)| *stored_gen == generation);
            });

            // Store new task handle with generation
            self.debounce_tasks.insert(uri, (generation, handle));
        }
    }

    async fn did_save(&self, params: DidSaveTextDocumentParams) {
        let uri = params.text_document.uri;

        // Re-process on save if we have the text
        if let Some(text) = params.text {
            tracing::debug!("Document saved: {}", uri);

            // Cancel any pending debounce task for this URI (save bypasses debounce)
            if let Some((_, (_, handle))) = self.debounce_tasks.remove(&uri) {
                handle.abort();
            }
            if !self.keeps_npm_buffer(&uri) {
                self.open_buffers.remove(&uri);
            }

            // Process immediately on save
            self.process_document(&uri, &text).await;
        }
    }

    async fn did_close(&self, params: DidCloseTextDocumentParams) {
        let uri = params.text_document.uri;
        tracing::debug!("Document closed: {}", uri);

        // Cancel any pending debounce task for this URI
        if let Some((_, (_, handle))) = self.debounce_tasks.remove(&uri) {
            handle.abort();
        }
        self.open_buffers.remove(&uri);

        // Unclaim first so a pass still in flight cannot re-insert the document
        self.doc_passes.release(&uri);
        self.documents.remove(&uri);

        // Clear diagnostics for this document
        self.client.publish_diagnostics(uri, vec![], None).await;
    }

    async fn inlay_hint(&self, params: InlayHintParams) -> Result<Option<Vec<InlayHint>>> {
        // Read config values and drop the guard immediately so it doesn't cross await points.
        // A poisoned lock still holds the configuration, so the hints and the ignore list
        // stay as configured.
        let config = self
            .config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if !config.inlay_hints.enabled {
            return Ok(Some(vec![]));
        }

        let uri = &params.text_document.uri;

        let document =
            if config.inlay_hints.show_version_breakdown && uri.path().ends_with("/package.json") {
                self.open_buffers.get(uri).map(|snapshot| {
                    VersionedTextDocumentIdentifier::new(uri.clone(), snapshot.version)
                })
            } else {
                None
            };
        // Clone doc data out of DashMap before any await points to avoid holding
        // the non-Send DashMap Ref guard across await boundaries.
        let (file_type, visible_deps) = {
            let Some(doc) = self.documents.get(uri) else {
                return Ok(Some(vec![]));
            };
            let file_type = doc.file_type;
            let visible_deps: Vec<_> = doc
                .dependencies
                .iter()
                .filter(|dep| {
                    // Only show hints for dependencies in the visible range
                    (params.range.start.line..=params.range.end.line)
                        .contains(&dep.version_span.line)
                })
                .filter(|dep| !crate::config::is_package_ignored(&dep.name, &config.ignore))
                .cloned()
                .collect();
            (file_type, visible_deps)
        };

        // Pre-fetch all cache values asynchronously before the sync iterator chain.
        // Bound the fan-out so a large file or canceled inlay-hint request can't
        // enqueue an unbounded number of `spawn_blocking` SQLite jobs (which are
        // not cancelable: a dropped future may still complete the underlying op).
        // Prefetch per dependency, not per cache key: two declarations of one
        // package (pnpm named catalogs) share a key but need their own overlay.
        const PREFETCH_CONCURRENCY: usize = 8;
        let registries = configured_registries(&self.config);
        let version_infos: Vec<Option<VersionInfo>> = {
            use futures::stream::{self, StreamExt};
            // Collected first: keeping the `&Dependency` closure inside the stream
            // trips a higher-ranked lifetime error in the async-trait future.
            let registries = &registries;
            let lookups: Vec<_> = visible_deps
                .iter()
                .map(|dep| async move {
                    cached_version_info(
                        &self.version_cache,
                        &dep_cache_key(dep, file_type, registries),
                        &self.vuln_cache,
                        file_type.to_ecosystem(),
                        dep,
                    )
                    .await
                })
                .collect();
            stream::iter(lookups)
                .buffered(PREFETCH_CONCURRENCY)
                .collect()
                .await
        };

        let hints: Vec<InlayHint> = visible_deps
            .into_iter()
            .zip(version_infos)
            .filter_map(|(dep, info)| {
                create_hint_with_warning_mode(&dep, info, file_type, &config, document.as_ref())
            })
            .collect();

        tracing::debug!("Returning {} inlay hints for {}", hints.len(), uri);
        Ok(Some(hints))
    }

    async fn document_link(&self, params: DocumentLinkParams) -> Result<Option<Vec<DocumentLink>>> {
        let uri = &params.text_document.uri;

        let Some(doc) = self.documents.get(uri) else {
            return Ok(Some(vec![]));
        };

        let links = create_document_links(&doc.dependencies, &doc.file_type);
        tracing::debug!("Returning {} document links for {}", links.len(), uri);
        Ok(Some(links))
    }

    async fn hover(&self, params: HoverParams) -> Result<Option<Hover>> {
        let uri = &params.text_document_position_params.text_document.uri;
        let position = params.text_document_position_params.position;

        let Some(doc) = self.documents.get(uri) else {
            return Ok(None);
        };

        let file_type = doc.file_type;

        enum HoveredSpan {
            Name,
            Version,
        }

        // Find dependency at this position
        let Some((dep, hovered_span)) = doc.dependencies.iter().find_map(|d| {
            if d.name_span.contains_lsp_position(&position) {
                Some((d.clone(), HoveredSpan::Name))
            } else if d.version_span.contains_lsp_position(&position) {
                Some((d.clone(), HoveredSpan::Version))
            } else {
                None
            }
        }) else {
            return Ok(None);
        };
        let dep_name = &*dep.name;
        let hovered_span = match hovered_span {
            HoveredSpan::Name => dep.name_span,
            HoveredSpan::Version => dep.version_span,
        };

        // Snapshot per-document transitive vulns for this dependency before dropping the lock.
        let doc_transitive_vulns: Vec<crate::registries::TransitiveVuln> = doc
            .transitive_vulns_by_direct
            .get(dep_name)
            .cloned()
            .unwrap_or_default();

        // Drop the lock before async call
        drop(doc);

        let content = if dep.is_local() {
            format_local_hover_content(dep_name, &doc_transitive_vulns)
        } else if is_package_ignored(dep_name, &ignored_packages(&self.config)) {
            // Never looked up, so registry data cached before the package was ignored can
            // no longer be refreshed, and may describe a public package of the same name
            format_ignored_hover_content(
                dep_name,
                &osv_vulnerabilities(&self.vuln_cache, file_type.to_ecosystem(), &dep),
                &doc_transitive_vulns,
            )
        } else {
            // Get version info
            let registry_name =
                npm_alias_package(file_type.to_ecosystem(), &dep).unwrap_or(dep_name);
            let mut version_info = self
                .get_version_info(file_type, registry_name, dep.registry.as_deref())
                .await;
            if let Some(info) = version_info.as_mut() {
                apply_osv_result(info, &self.vuln_cache, file_type.to_ecosystem(), &dep);
            }

            match version_info {
                Some(info) => format_hover_content(&dep, file_type, &info, &doc_transitive_vulns),
                None => format!("## {dep_name}\n\nCould not fetch package information."),
            }
        };

        Ok(Some(Hover {
            contents: HoverContents::Markup(MarkupContent {
                kind: MarkupKind::Markdown,
                value: content,
            }),
            range: Some(Range {
                start: Position {
                    line: hovered_span.line,
                    character: hovered_span.line_start,
                },
                end: Position {
                    line: hovered_span.line,
                    character: hovered_span.line_end,
                },
            }),
        }))
    }

    async fn code_action(&self, params: CodeActionParams) -> Result<Option<CodeActionResponse>> {
        let uri = &params.text_document.uri;

        // Snapshot everything we need from the document state, then drop the
        // DashMap guard before any .await — holding a guard across .await can
        // deadlock other tasks waiting on the same key.
        let registries = configured_registries(&self.config);
        let (file_type, dependencies, cache_key_map) = {
            let Some(doc) = self.documents.get(uri) else {
                return Ok(Some(vec![]));
            };
            let file_type = doc.file_type;
            let dependencies = doc.dependencies.clone();
            let cache_key_map: HashMap<String, String> = doc
                .dependencies
                .iter()
                .map(|dep| (dep.name.clone(), dep_cache_key(dep, file_type, &registries)))
                .collect();
            (file_type, dependencies, cache_key_map)
        };

        let ignored_packages = ignored_packages(&self.config);

        // Detect workspace root + read .zed/settings.json (best-effort).
        // If anything fails, the Ignore action will be omitted but Update actions still work.
        let file_path = uri.to_file_path().ok();
        let workspace_root = match file_path.as_deref() {
            Some(p) => find_workspace_root(p).await,
            None => None,
        };
        let current_settings: Option<String> = match &workspace_root {
            Some(root) => {
                let settings_path = root.join(".zed").join("settings.json");
                tokio::fs::read_to_string(&settings_path).await.ok()
            }
            None => None,
        };

        let actions = create_code_actions(
            &dependencies,
            &self.version_cache,
            uri,
            params.range,
            file_type,
            |name| {
                cache_key_map
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| cache_key_for(&registries, file_type, name, None))
            },
            &ignored_packages,
            workspace_root.as_deref(),
            current_settings.as_deref(),
        )
        .await;

        Ok(Some(actions))
    }

    async fn completion(&self, params: CompletionParams) -> Result<Option<CompletionResponse>> {
        let uri = &params.text_document_position.text_document.uri;
        let position = params.text_document_position.position;

        // Snapshot everything we need from the document state, then drop the
        // DashMap guard before any .await — holding a guard across .await can
        // block other tasks waiting on the same key.
        let registries = configured_registries(&self.config);
        let (file_type, dependencies, cache_key_map) = {
            let Some(doc) = self.documents.get(uri) else {
                return Ok(Some(CompletionResponse::Array(vec![])));
            };
            let file_type = doc.file_type;
            let dependencies = doc.dependencies.clone();
            let cache_key_map: HashMap<String, String> = doc
                .dependencies
                .iter()
                .map(|dep| (dep.name.clone(), dep_cache_key(dep, file_type, &registries)))
                .collect();
            (file_type, dependencies, cache_key_map)
        };

        let completions = get_completions(&dependencies, position, &self.version_cache, |name| {
            cache_key_map
                .get(name)
                .cloned()
                .unwrap_or_else(|| cache_key_for(&registries, file_type, name, None))
        })
        .await;

        match completions {
            Some(items) => Ok(Some(CompletionResponse::Array(items))),
            None => Ok(Some(CompletionResponse::Array(vec![]))),
        }
    }

    async fn execute_command(
        &self,
        params: ExecuteCommandParams,
    ) -> Result<Option<serde_json::Value>> {
        match params.command.as_str() {
            UPDATE_NPM => {
                let Some(arg) = params.arguments.into_iter().next() else {
                    tracing::warn!("npm update command has no argument");
                    return Ok(Some(false.into()));
                };
                let update = match serde_json::from_value(arg) {
                    Ok(update) => update,
                    Err(error) => {
                        tracing::warn!(%error, "Invalid npm update command argument");
                        return Ok(Some(false.into()));
                    }
                };
                let edit = match self.npm_hint_edit(update) {
                    Ok(edit) => edit,
                    Err(reason) => {
                        tracing::warn!(reason, "Skipped npm update");
                        return Ok(Some(false.into()));
                    }
                };
                let result = match self.client.apply_edit(edit).await {
                    Ok(result) => result,
                    Err(error) => {
                        tracing::warn!(%error, "Editor failed to apply npm update");
                        return Err(error);
                    }
                };
                if !result.applied {
                    tracing::warn!(
                        reason = result.failure_reason.as_deref(),
                        "Editor declined npm update"
                    );
                }
                Ok(Some(result.applied.into()))
            }
            "depsy/generateReport" => {
                let report = self.generate_vulnerability_report(&params.arguments).await;
                Ok(Some(report))
            }
            _ => {
                tracing::warn!("Unknown command: {}", params.command);
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::WriteCache;
    use crate::parsers::{Dependency, Span};

    #[test]
    fn npm_manifests_are_parsed_according_to_their_file_name() {
        // Given a pnpm workspace file with a catalog and a package.json
        // When each is parsed as an npm manifest
        // Then the workspace file yields its catalog entries
        // And the package.json yields its dependency sections
        let npm_parser = NpmParser::new();
        let names = |uri: &str, content: &str| {
            let uri = Url::parse(uri).unwrap();
            parse_npm_manifest(&uri, content, &npm_parser)
                .into_iter()
                .map(|dependency| dependency.name)
                .collect::<Vec<_>>()
        };

        let workspace_names = names(
            "file:///w/pnpm-workspace.yaml",
            "catalog:\n  react: ^18.3.1\ncatalogs:\n  legacy:\n    lodash: ^4.17.21\n",
        );
        let package_names = names(
            "file:///w/package.json",
            r#"{"dependencies": {"express": "^4.18.0"}}"#,
        );

        assert_eq!(workspace_names, vec!["react", "lodash"]);
        assert_eq!(package_names, vec!["express"]);
    }

    pub(super) fn make_dep(name: &str, version: &str, resolved: Option<&str>) -> Dependency {
        Dependency {
            name: name.to_string(),
            version: version.to_string(),
            name_span: Span {
                line: 0,
                line_start: 0,
                line_end: name.len() as u32,
            },
            version_span: Span {
                line: 0,
                line_start: name.len() as u32 + 3,
                line_end: name.len() as u32 + 3 + version.len() as u32,
            },
            dev: false,
            optional: false,
            registry: None,
            resolved_version: resolved.map(str::to_string),
            has_additional_version_constraints: false,
            catalog_spec: None,
            local_source: false,
        }
    }

    #[test]
    fn vulnerability_report_counts_a_crate_declared_in_several_sections_once() {
        // Same crate in [dependencies] and two [target.<cfg>.dependencies] tables:
        // three Dependency values, three spans, one cache entry.
        let root = make_dep("libc", "0.2", None);
        let linux = make_dep("libc", "0.2", None);
        let macos = make_dep("libc", "0.2", None);
        let vulns = [Vulnerability {
            id: "RUSTSEC-0000-0000".to_string(),
            severity: VulnerabilitySeverity::Critical,
            description: "boom".to_string(),
            url: None,
            unmaintained: false,
        }];

        let (summary, entries) = build_vulnerability_report([
            (&root, vulns.as_slice()),
            (&linux, vulns.as_slice()),
            (&macos, vulns.as_slice()),
        ]);

        assert_eq!(summary.total, 1, "{entries:#?}");
        assert_eq!(summary.critical, 1);
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn vulnerability_report_keeps_distinct_advisories_and_versions() {
        let serde = make_dep("serde", "1.0", None);
        let libc = make_dep("libc", "0.2", None);
        let critical = Vulnerability {
            id: "RUSTSEC-0000-0001".to_string(),
            severity: VulnerabilitySeverity::Critical,
            description: "one".to_string(),
            url: None,
            unmaintained: false,
        };
        let low = Vulnerability {
            id: "RUSTSEC-0000-0002".to_string(),
            severity: VulnerabilitySeverity::Low,
            description: "two".to_string(),
            url: None,
            unmaintained: false,
        };

        let (summary, entries) = build_vulnerability_report([
            (&serde, std::slice::from_ref(&critical)),
            (&libc, std::slice::from_ref(&critical)),
            (&libc, std::slice::from_ref(&low)),
        ]);

        assert_eq!(summary.total, 3, "{entries:#?}");
        assert_eq!(summary.critical, 2);
        assert_eq!(summary.low, 1);
        assert_eq!(entries.len(), 3);
    }

    #[test]
    fn test_hover_uses_effective_version_not_manifest_specifier() {
        let dep = make_dep("serde", "^1.0", Some("1.0.200"));
        let info = VersionInfo {
            latest: Some("1.0.210".to_string()),
            ..Default::default()
        };

        let content = format_hover_content(&dep, FileType::Cargo, &info, &[]);

        // Must show the resolved version, not the manifest specifier
        assert!(
            content.contains("**Current:** 1.0.200"),
            "Hover should show effective_version '1.0.200', got:\n{content}"
        );
        assert!(
            !content.contains("**Current:** ^1.0"),
            "Hover should NOT show manifest specifier '^1.0'"
        );
    }

    #[test]
    fn test_hover_uses_manifest_version_when_no_lockfile() {
        let dep = make_dep("tokio", "1.35.0", None);
        let info = VersionInfo {
            latest: Some("1.40.0".to_string()),
            ..Default::default()
        };

        let content = format_hover_content(&dep, FileType::Cargo, &info, &[]);

        assert!(
            content.contains("**Current:** 1.35.0"),
            "Without lockfile, should show manifest version, got:\n{content}"
        );
    }

    #[test]
    fn test_hover_release_date_uses_effective_version() {
        use chrono::{TimeZone, Utc};

        let dep = make_dep("serde", "^1.0", Some("1.0.200"));
        let release_date = Utc.with_ymd_and_hms(2025, 1, 15, 0, 0, 0).unwrap();

        let mut info = VersionInfo {
            latest: Some("1.0.200".to_string()),
            ..Default::default()
        };
        // Insert release date keyed by the resolved version, NOT the specifier
        info.release_dates
            .insert("1.0.200".to_string(), release_date);

        let content = format_hover_content(&dep, FileType::Cargo, &info, &[]);

        // The release date should be found (keyed by effective_version "1.0.200")
        assert!(
            content.contains("2025-01-15") || content.contains("ago"),
            "Release date should be found via effective_version lookup, got:\n{content}"
        );
    }

    #[test]
    fn test_hover_links_an_alias_to_its_real_package() {
        let dep = make_dep("foo", "npm:bar@^1.0.0", Some("1.2.0"));
        let content = format_hover_content(&dep, FileType::Npm, &VersionInfo::default(), &[]);
        assert!(content.contains("https://www.npmjs.com/package/bar"));
        assert!(!content.contains("https://www.npmjs.com/package/foo"));
    }

    #[test]
    fn test_hover_lists_transitive_vulnerabilities() {
        use crate::registries::{TransitiveVuln, Vulnerability, VulnerabilitySeverity};

        let dep = make_dep("react", "^18.0", Some("18.2.0"));
        let info = VersionInfo {
            latest: Some("18.2.0".to_string()),
            ..Default::default()
        };
        let transitive_vulns = vec![TransitiveVuln {
            package_name: "scheduler".to_string(),
            package_version: "1.2.3".to_string(),
            vulnerability: Vulnerability {
                id: "CVE-1".to_string(),
                severity: VulnerabilitySeverity::High,
                description: "desc".to_string(),
                url: None,
                unmaintained: false,
            },
        }];
        let content = format_hover_content(&dep, FileType::Npm, &info, &transitive_vulns);
        assert!(
            content.contains("Transitive vulnerabilities"),
            "Hover should contain transitive section, got:\n{content}"
        );
        assert!(
            content.contains("scheduler@1.2.3"),
            "Hover should contain transitive package, got:\n{content}"
        );
        assert!(
            content.contains("CVE-1"),
            "Hover should contain transitive vuln id, got:\n{content}"
        );
    }

    #[tokio::test]
    async fn test_find_workspace_root_locates_zed_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let workspace = dir.path();
        std::fs::create_dir_all(workspace.join(".zed")).expect("create .zed");

        let nested_file = workspace.join("subdir").join("Cargo.toml");
        std::fs::create_dir_all(nested_file.parent().unwrap()).expect("create subdir");
        std::fs::write(&nested_file, "").expect("create file");

        let found = super::find_workspace_root(&nested_file).await;
        assert_eq!(found.as_deref(), Some(workspace));
    }

    #[tokio::test]
    async fn test_find_workspace_root_returns_none_when_no_zed_ancestor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("a").join("b").join("c").join("d");
        std::fs::create_dir_all(&nested).expect("create nested");
        let file = nested.join("Cargo.toml");
        std::fs::write(&file, "").expect("create file");

        let found = super::find_workspace_root(&file).await;
        assert!(
            found.is_none(),
            "expected None when no ancestor has .zed/, got {found:?}"
        );
    }

    /// Regression for issue #237 reviewer finding: `AdvisoryCacheConfig` must
    /// flow through to the SQLite layer instead of being locked to defaults.
    /// We point the helper at a custom `db_path` and verify the file appears
    /// after a write — proof that the user's config was honoured end-to-end.
    #[tokio::test]
    async fn build_advisory_runtime_honors_custom_db_path() {
        use crate::cache::{AdvisoryKind, AdvisoryWriteCache, CachedAdvisory};
        use crate::config::AdvisoryCacheConfig;
        use std::time::SystemTime;

        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("nested").join("custom.db");
        let config = AdvisoryCacheConfig {
            enabled: true,
            ttl_secs: 60,
            negative_ttl_secs: 30,
            db_path: Some(db_path.clone()),
        };

        let http_client = crate::registries::http_client::create_shared_client()
            .expect("shared client builds in test");
        let runtime = super::build_advisory_runtime(&config, http_client);
        runtime
            .positive
            .insert(CachedAdvisory {
                id: "RUSTSEC-2020-0036".into(),
                kind: AdvisoryKind::Found {
                    summary: None,
                    unmaintained: false,
                },
                fetched_at: SystemTime::now(),
            })
            .await;

        assert!(
            db_path.exists(),
            "custom db_path {db_path:?} was not honoured by the helper"
        );

        // Abort the cleanup tasks so dropping the tempdir does not leave them
        // ticking on a stale advisory_cache.db path.
        for handle in runtime.cleanup_handles {
            handle.abort();
        }
    }

    /// Holds the tower-lsp `Client` handed to a server that is never initialized,
    /// so requests sent through it fail immediately instead of waiting on a peer.
    struct UninitializedServer(Client);

    #[tower_lsp::async_trait]
    impl LanguageServer for UninitializedServer {
        async fn initialize(&self, _: InitializeParams) -> Result<InitializeResult> {
            Ok(InitializeResult::default())
        }

        async fn shutdown(&self) -> Result<()> {
            Ok(())
        }
    }

    /// Starts an OSV mock that reports `GHSA-vh95-rmgr-6w4m` for version 1.2.5 only.
    async fn osv_server_flagging_1_2_5() -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/querybatch"))
            .respond_with(|request: &wiremock::Request| {
                let body: serde_json::Value = request.body_json().unwrap();
                let results: Vec<serde_json::Value> = body["queries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|query| {
                        if query["version"] == "1.2.5" {
                            serde_json::json!({
                                "vulns": [{ "id": "GHSA-vh95-rmgr-6w4m", "modified": "2024-01-01T00:00:00Z" }]
                            })
                        } else {
                            serde_json::json!({ "vulns": [] })
                        }
                    })
                    .collect();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
            })
            .mount(&server)
            .await;
        server
    }

    /// Lines of the direct-vulnerability diagnostics built for `deps`.
    async fn vulnerable_lines(deps: &[Dependency], osv_results: &VulnerabilityCache) -> Vec<u32> {
        use crate::cache::MemoryCache;

        let version_cache = MemoryCache::new();
        version_cache
            .insert(
                FileType::Npm.cache_key("minimist"),
                VersionInfo {
                    latest: Some("1.2.8".to_string()),
                    ..Default::default()
                },
            )
            .await;
        create_diagnostics(
            deps,
            &version_cache,
            |name| FileType::Npm.cache_key(name),
            FileType::Npm,
            VulnSources {
                osv_results,
                transitive: &hashbrown::HashMap::new(),
            },
            DiagnosticOptions::default(),
        )
        .await
        .iter()
        .filter(|diagnostic| {
            matches!(&diagnostic.code, Some(NumberOrString::String(code)) if code.ends_with("-vulns"))
        })
        .map(|diagnostic| diagnostic.range.start.line)
        .collect()
    }

    #[tokio::test]
    async fn direct_vulnerabilities_follow_each_declared_version() {
        // Given minimist declared at 1.2.5 in one manifest and at 1.2.8 in another
        // And OSV reports an advisory for 1.2.5 only
        // When the background vulnerability check runs for both manifests
        // Then only the 1.2.5 declaration gets a vulnerability diagnostic
        let server = osv_server_flagging_1_2_5().await;
        let (service, _socket) = tower_lsp::LspService::new(UninitializedServer);
        let client = service.inner().0.clone();
        let osv_client = Arc::new(OsvClient::with_endpoint(server.uri()).unwrap());
        let vuln_cache = Arc::new(VulnerabilityCache::new());
        let documents = Arc::new(DashMap::new());

        let vulnerable = make_dep("minimist", "1.2.5", None);
        let mut patched = make_dep("minimist", "1.2.8", None);
        patched.name_span.line = 1;
        patched.version_span.line = 1;

        for (manifest, dep) in [("a", &vulnerable), ("b", &patched)] {
            DepsyBackend::fetch_vulnerabilities_background(
                vec![dep.clone()],
                FileType::Npm,
                Arc::clone(&osv_client),
                Arc::clone(&vuln_cache),
                client.clone(),
                VulnBgContext::owning(
                    Arc::clone(&documents),
                    Url::parse(&format!("file:///{manifest}/package.json")).unwrap(),
                    None,
                ),
            )
            .await;
        }

        assert_eq!(
            vulnerable_lines(&[vulnerable, patched], &vuln_cache).await,
            vec![0]
        );
    }

    #[tokio::test]
    async fn npm_alias_is_queried_and_cached_under_the_real_package() {
        // Given a manifest declaring `foo` as an alias of `bar` locked at 1.2.0
        // When the background vulnerability check runs
        // Then OSV is asked about `bar` and the answer is stored under `bar`
        let server = osv_server_flagging_1_2_5().await;
        let (service, _socket) = tower_lsp::LspService::new(UninitializedServer);
        let client = service.inner().0.clone();
        let vuln_cache = Arc::new(VulnerabilityCache::new());

        DepsyBackend::fetch_vulnerabilities_background(
            vec![make_dep("foo", "npm:bar@^1.0.0", Some("1.2.0"))],
            FileType::Npm,
            Arc::new(OsvClient::with_endpoint(server.uri()).unwrap()),
            Arc::clone(&vuln_cache),
            client,
            VulnBgContext::owning(
                Arc::new(DashMap::new()),
                Url::parse("file:///a/package.json").unwrap(),
                None,
            ),
        )
        .await;

        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = requests
            .iter()
            .find(|request| request.url.path() == "/querybatch")
            .unwrap()
            .body_json()
            .unwrap();
        assert_eq!(body["queries"][0]["package"]["name"], "bar");
        assert_eq!(body["queries"][0]["version"], "1.2.0");
        assert!(
            vuln_cache
                .get(&VulnCacheKey::new(
                    FileType::Npm.to_ecosystem(),
                    "bar",
                    "1.2.0"
                ))
                .is_some()
        );
    }

    #[tokio::test]
    async fn cargo_path_dependency_is_not_sent_to_osv() {
        // Given a crate built from `path` next to a registry crate
        let server = osv_server_flagging_1_2_5().await;
        let (service, _socket) = tower_lsp::LspService::new(UninitializedServer);
        let client = service.inner().0.clone();
        let vuln_cache = Arc::new(VulnerabilityCache::new());
        let local = Dependency {
            local_source: true,
            ..make_dep("my-crate", "0.1.0", None)
        };
        let ecosystem = FileType::Cargo.to_ecosystem();
        let local_key = VulnCacheKey::for_dependency(ecosystem, &local);

        // When the background vulnerability check runs
        DepsyBackend::fetch_vulnerabilities_background(
            vec![local, make_dep("serde", "1.0.0", None)],
            FileType::Cargo,
            Arc::new(OsvClient::with_endpoint(server.uri()).unwrap()),
            Arc::clone(&vuln_cache),
            client,
            VulnBgContext::owning(
                Arc::new(DashMap::new()),
                Url::parse("file:///a/Cargo.toml").unwrap(),
                None,
            ),
        )
        .await;

        // Then OSV is asked about the registry crate only, and nothing is stored for the local one
        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = requests
            .iter()
            .find(|request| request.url.path() == "/querybatch")
            .unwrap()
            .body_json()
            .unwrap();
        let queried: Vec<&str> = body["queries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|query| query["package"]["name"].as_str())
            .collect();
        assert_eq!(queried, vec!["serde"]);
        assert!(!vuln_cache.contains(&local_key));
        assert!(vuln_cache.contains(&VulnCacheKey::new(ecosystem, "serde", "1.0.0")));
    }

    #[tokio::test]
    async fn catalog_alias_is_queried_and_cached_under_the_real_package() {
        // Given `foo: catalog:` whose catalog entry aliases `bar`, with no lockfile
        // When the background vulnerability check runs
        // Then OSV is asked about `bar` at the catalog's range and the answer is stored there
        let server = osv_server_flagging_1_2_5().await;
        let (service, _socket) = tower_lsp::LspService::new(UninitializedServer);
        let client = service.inner().0.clone();
        let vuln_cache = Arc::new(VulnerabilityCache::new());
        let deps = crate::parsers::pnpm_workspace::resolve_catalog_references(
            vec![make_dep("foo", "catalog:", None)],
            Some("catalog:\n  foo: npm:bar@^1.0.0\n"),
        );

        DepsyBackend::fetch_vulnerabilities_background(
            deps,
            FileType::Npm,
            Arc::new(OsvClient::with_endpoint(server.uri()).unwrap()),
            Arc::clone(&vuln_cache),
            client,
            VulnBgContext::owning(
                Arc::new(DashMap::new()),
                Url::parse("file:///a/package.json").unwrap(),
                None,
            ),
        )
        .await;

        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = requests
            .iter()
            .find(|request| request.url.path() == "/querybatch")
            .unwrap()
            .body_json()
            .unwrap();
        assert_eq!(body["queries"][0]["package"]["name"], "bar");
        assert_eq!(body["queries"][0]["version"], "1.0.0");
        assert!(
            vuln_cache
                .get(&VulnCacheKey::new(
                    FileType::Npm.to_ecosystem(),
                    "bar",
                    "1.0.0"
                ))
                .is_some()
        );
    }

    #[tokio::test]
    async fn one_manifest_declaring_two_versions_keeps_them_apart() {
        // Given one manifest declaring minimist at 1.2.5 and 1.2.8 (pnpm named catalogs)
        // And OSV reports an advisory for 1.2.5 only
        // When the background vulnerability check queries both in one batch
        // Then only the 1.2.5 declaration gets a vulnerability diagnostic
        let server = osv_server_flagging_1_2_5().await;
        let (service, _socket) = tower_lsp::LspService::new(UninitializedServer);
        let vuln_cache = Arc::new(VulnerabilityCache::new());

        let vulnerable = make_dep("minimist", "1.2.5", None);
        let mut patched = make_dep("minimist", "1.2.8", None);
        patched.name_span.line = 1;
        patched.version_span.line = 1;

        DepsyBackend::fetch_vulnerabilities_background(
            vec![vulnerable.clone(), patched.clone()],
            FileType::Npm,
            Arc::new(OsvClient::with_endpoint(server.uri()).unwrap()),
            Arc::clone(&vuln_cache),
            service.inner().0.clone(),
            VulnBgContext::owning(
                Arc::new(DashMap::new()),
                Url::parse("file:///pnpm-workspace.yaml").unwrap(),
                None,
            ),
        )
        .await;

        assert_eq!(
            vulnerable_lines(&[vulnerable, patched], &vuln_cache).await,
            vec![0]
        );
    }

    /// Lockfile graph where direct dependency `a` pulls minimist 1.2.5.
    fn graph_a_pulling_minimist_1_2_5() -> Arc<crate::parsers::lockfile_graph::LockfileGraph> {
        use crate::parsers::lockfile_graph::{LockfileGraph, LockfilePackage};

        Arc::new(LockfileGraph {
            packages: vec![
                LockfilePackage {
                    name: "a".to_string(),
                    version: "1.0.0".to_string(),
                    dependencies: vec!["minimist".to_string()],
                    is_root: false,
                },
                LockfilePackage {
                    name: "minimist".to_string(),
                    version: "1.2.5".to_string(),
                    dependencies: vec![],
                    is_root: false,
                },
            ],
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn cached_transitive_vulnerabilities_are_attributed_again() {
        // Given direct dependency `a` pulling minimist 1.2.5 through the lockfile
        // And OSV reports an advisory for minimist 1.2.5
        // When the document is processed a second time, with OSV results cached
        // Then the advisory is attributed to `a` again without a new OSV query
        let server = osv_server_flagging_1_2_5().await;
        let (service, _socket) = tower_lsp::LspService::new(UninitializedServer);
        let client = service.inner().0.clone();
        let osv_client = Arc::new(OsvClient::with_endpoint(server.uri()).unwrap());
        let vuln_cache = Arc::new(VulnerabilityCache::new());
        let documents = Arc::new(DashMap::new());
        let uri = Url::parse("file:///app/package.json").unwrap();
        let direct = make_dep("a", "1.0.0", None);
        let graph = graph_a_pulling_minimist_1_2_5();

        for _ in 0..2 {
            // process_document resets the transitive findings on every run.
            documents.insert(
                uri.clone(),
                DocumentState {
                    dependencies: vec![direct.clone()],
                    file_type: FileType::Npm,
                    lockfile_graph: Some(Arc::clone(&graph)),
                    transitive_vulns_by_direct: hashbrown::HashMap::new(),
                },
            );
            DepsyBackend::fetch_vulnerabilities_background(
                vec![direct.clone()],
                FileType::Npm,
                Arc::clone(&osv_client),
                Arc::clone(&vuln_cache),
                client.clone(),
                VulnBgContext::owning(
                    Arc::clone(&documents),
                    uri.clone(),
                    Some(Arc::clone(&graph)),
                ),
            )
            .await;
        }

        let osv_queries = server.received_requests().await.unwrap_or_default().len();
        let attributed: Vec<String> = documents
            .get(&uri)
            .and_then(|doc| doc.transitive_vulns_by_direct.get("a").cloned())
            .unwrap_or_default()
            .into_iter()
            .map(|finding| finding.vulnerability.id)
            .collect();
        assert_eq!(
            osv_queries, 1,
            "the second run must be served from the cache"
        );
        assert_eq!(attributed, vec!["GHSA-vh95-rmgr-6w4m".to_string()]);
    }

    #[tokio::test]
    async fn cached_transitive_vulnerabilities_survive_an_osv_failure() {
        // Given direct dependency `a` pulling minimist 1.2.5 through the lockfile
        // And the minimist 1.2.5 advisory already in the vulnerability cache
        // When the document is processed again and the OSV query for `a` fails
        // Then the cached advisory is still attributed to `a`
        use crate::vulnerabilities::osv::QueryResult;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/querybatch"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let (service, _socket) = tower_lsp::LspService::new(UninitializedServer);
        let vuln_cache = Arc::new(VulnerabilityCache::new());
        vuln_cache.insert(
            VulnCacheKey::new(FileType::Npm.to_ecosystem(), "minimist", "1.2.5"),
            QueryResult {
                vulnerabilities: vec![Vulnerability {
                    id: "GHSA-vh95-rmgr-6w4m".to_string(),
                    severity: VulnerabilitySeverity::High,
                    description: String::new(),
                    url: None,
                    unmaintained: false,
                }],
                deprecated: false,
            },
        );
        let documents = Arc::new(DashMap::new());
        let uri = Url::parse("file:///app/package.json").unwrap();
        let direct = make_dep("a", "1.0.0", None);
        let graph = graph_a_pulling_minimist_1_2_5();
        // process_document resets the transitive findings before the check.
        documents.insert(
            uri.clone(),
            DocumentState {
                dependencies: vec![direct.clone()],
                file_type: FileType::Npm,
                lockfile_graph: Some(Arc::clone(&graph)),
                transitive_vulns_by_direct: hashbrown::HashMap::new(),
            },
        );

        DepsyBackend::fetch_vulnerabilities_background(
            vec![direct],
            FileType::Npm,
            Arc::new(OsvClient::with_endpoint(server.uri()).unwrap()),
            Arc::clone(&vuln_cache),
            service.inner().0.clone(),
            VulnBgContext::owning(Arc::clone(&documents), uri.clone(), Some(graph)),
        )
        .await;

        let osv_queries = server.received_requests().await.unwrap_or_default().len();
        let attributed: Vec<String> = documents
            .get(&uri)
            .and_then(|doc| doc.transitive_vulns_by_direct.get("a").cloned())
            .unwrap_or_default()
            .into_iter()
            .map(|finding| finding.vulnerability.id)
            .collect();
        assert_eq!(osv_queries, 1, "the query for `a` must reach OSV and fail");
        assert_eq!(attributed, vec!["GHSA-vh95-rmgr-6w4m".to_string()]);
    }

    impl VulnBgContext {
        /// Context of a scan whose pass owns `uri`, as it does when `process_document` starts one
        fn owning(
            documents: Arc<DashMap<Url, DocumentState>>,
            uri: Url,
            lockfile_graph: Option<Arc<crate::parsers::lockfile_graph::LockfileGraph>>,
        ) -> Self {
            let doc_passes = Arc::new(DocPasses::default());
            let pass = doc_passes.claim(&uri);
            Self {
                documents,
                uri,
                lockfile_graph,
                doc_passes,
                pass,
            }
        }
    }

    #[test]
    fn only_the_latest_claim_on_a_document_is_current() {
        let passes = DocPasses::default();
        let uri = Url::parse("file:///w/package.json").unwrap();
        let other = Url::parse("file:///w/Cargo.toml").unwrap();
        let ran = |pass| {
            let mut ran = false;
            assert_eq!(passes.if_current(&uri, pass, || ran = true), ran);
            ran
        };

        let first = passes.claim(&uri);
        assert!(ran(first));

        // A pass on another document does not supersede it; a newer pass on the same one does
        passes.claim(&other);
        assert!(ran(first));
        let second = passes.claim(&uri);
        assert!(!ran(first));
        assert!(ran(second));

        // After `did_close`, nothing owns the document, and a reopen gets a fresh id
        passes.release(&uri);
        assert!(!ran(second));
        assert!(passes.claim(&uri) > second);
    }

    #[tokio::test]
    async fn superseded_scan_does_not_replace_the_newer_transitive_findings() {
        // Given a document whose state was stored by a newer pass
        // And the vulnerability scan of the pass it replaced is still running
        // When that scan gets its OSV answer (minimist 1.2.5, reached through `a`, is vulnerable)
        // Then the newer state's transitive findings are left alone
        let server = osv_server_flagging_1_2_5().await;
        let (service, _socket) = tower_lsp::LspService::new(UninitializedServer);
        let uri = Url::parse("file:///superseded-scan/package.json").unwrap();
        let graph = graph_a_pulling_minimist_1_2_5();
        let direct = make_dep("a", "1.0.0", None);
        let documents = Arc::new(DashMap::new());
        documents.insert(
            uri.clone(),
            DocumentState {
                dependencies: vec![direct.clone()],
                file_type: FileType::Npm,
                lockfile_graph: Some(Arc::clone(&graph)),
                transitive_vulns_by_direct: hashbrown::HashMap::new(),
            },
        );
        let doc_passes = Arc::new(DocPasses::default());
        let superseded = doc_passes.claim(&uri);
        doc_passes.claim(&uri);

        DepsyBackend::fetch_vulnerabilities_background(
            vec![direct],
            FileType::Npm,
            Arc::new(OsvClient::with_endpoint(server.uri()).unwrap()),
            Arc::new(VulnerabilityCache::new()),
            service.inner().0.clone(),
            VulnBgContext {
                documents: Arc::clone(&documents),
                uri: uri.clone(),
                lockfile_graph: Some(graph),
                doc_passes,
                pass: superseded,
            },
        )
        .await;

        let osv_queries = server.received_requests().await.unwrap_or_default().len();
        assert_eq!(osv_queries, 1, "the scan must have run to its write");
        assert!(
            documents
                .get(&uri)
                .unwrap()
                .transitive_vulns_by_direct
                .is_empty()
        );
    }

    const SLOW: &str = "depsy-test-slow";
    const FAST: &str = "depsy-test-fast";

    /// npm registry where `SLOW` answers after 500 ms and `FAST` at once
    async fn registry_with_a_slow_package() -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let packument = serde_json::json!({
            "dist-tags": { "latest": "1.0.0" },
            "versions": { "1.0.0": {} }
        });
        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{SLOW}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(500))
                    .set_body_json(&packument),
            )
            .mount(&registry)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{FAST}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&packument))
            .mount(&registry)
            .await;
        registry
    }

    pub(super) async fn use_npm_registry(backend: &DepsyBackend, registry: &wiremock::MockServer) {
        use crate::config::NpmRegistryConfig;

        *backend.npm_registry.write().await = NpmRegistry::with_client_and_config(
            Arc::clone(&backend.http_client),
            &NpmRegistryConfig {
                url: Some(registry.uri()),
                ..Default::default()
            },
        );
    }

    /// Starts a pass over a manifest depending on `SLOW` and `FAST`, and returns once it is
    /// waiting on the slow package
    async fn pass_waiting_on_the_slow_package(
        backend: &DepsyBackend,
        registry: &wiremock::MockServer,
        uri: &Url,
    ) -> tokio::task::JoinHandle<()> {
        let manifest = format!(r#"{{"dependencies": {{"{SLOW}": "1.0.0", "{FAST}": "1.0.0"}}}}"#);
        let pass = tokio::spawn({
            let (ctx, uri) = (backend.create_processing_context().await, uri.clone());
            async move { ctx.process_document(&uri, &manifest).await }
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let requests = registry.received_requests().await.unwrap_or_default();
                if requests.iter().any(|r| r.url.path().ends_with(SLOW)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the slow package was never requested from the mock registry");
        pass
    }

    #[tokio::test]
    async fn initialize_applies_project_npmrc_to_client_and_cache_keys() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(".npmrc"),
            "registry=https://project.example/npm/\n@tools:registry=https://tools.example/\n@broken:registry=\n",
        ).unwrap();
        let folder = WorkspaceFolder {
            uri: Url::from_directory_path(root.path()).unwrap(),
            name: "project".into(),
        };
        for url in [None, Some(""), Some("   "), Some(DEFAULT_NPM_REGISTRY_URL)] {
            let explicit = url == Some(DEFAULT_NPM_REGISTRY_URL);
            let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
            let backend = service.inner();
            let mut options = serde_json::json!({
                "advisory_cache": { "enabled": false },
                "security": { "enabled": false }
            });
            if let Some(url) = url {
                options["registries"] = serde_json::json!({"npm": {"url": url}});
            }
            backend
                .initialize(InitializeParams {
                    workspace_folders: Some(vec![folder.clone()]),
                    initialization_options: Some(options),
                    ..Default::default()
                })
                .await
                .unwrap();

            let registries = configured_registries(&backend.config);
            let default = if explicit {
                DEFAULT_NPM_REGISTRY_URL
            } else {
                "https://project.example/npm"
            };
            assert_eq!(registries.npm.url_for("demo").url(), Some(default));
            assert_eq!(
                registries.npm.url_for("@tools/demo").url(),
                Some("https://tools.example")
            );
            assert_eq!(
                cache_key_for(&registries, FileType::Npm, "demo", None)
                    == FileType::Npm.cache_key("demo"),
                explicit
            );
            let err = backend
                .npm_registry
                .read()
                .await
                .get_version_info("@broken/demo")
                .await
                .unwrap_err();
            assert!(err.to_string().contains(".npmrc"));
        }
    }

    #[tokio::test]
    async fn initialize_uses_root_uri_before_the_first_workspace_folder() {
        let root = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join(".npmrc"), "registry=https://root.example/").unwrap();
        std::fs::write(
            other.path().join(".npmrc"),
            "registry=https://other.example/",
        )
        .unwrap();
        let root_uri = Url::from_directory_path(root.path()).unwrap();
        let folders = vec![WorkspaceFolder {
            uri: Url::from_directory_path(other.path()).unwrap(),
            name: "other".into(),
        }];

        for workspace_folders in [None, Some(folders)] {
            let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
            let backend = service.inner();
            backend
                .initialize(InitializeParams {
                    root_uri: Some(root_uri.clone()),
                    workspace_folders,
                    initialization_options: Some(serde_json::json!({
                        "advisory_cache": {"enabled": false},
                        "security": {"enabled": false}
                    })),
                    ..Default::default()
                })
                .await
                .unwrap();

            let registries = configured_registries(&backend.config);
            assert_eq!(
                registries.npm.url_for("demo").url(),
                Some("https://root.example")
            );
        }
    }

    #[tokio::test]
    async fn malformed_initialization_options_do_not_route_private_names_to_npmjs() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(".npmrc"),
            "registry=https://project.example/npm/",
        )
        .unwrap();
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        backend
            .initialize(InitializeParams {
                workspace_folders: Some(vec![WorkspaceFolder {
                    uri: Url::from_directory_path(root.path()).unwrap(),
                    name: "project".into(),
                }]),
                initialization_options: Some(serde_json::json!({
                    "registries": {"npm": {"url": "https://private.example/npm/"}},
                    "security": {"enabled": "invalid"}
                })),
                ..Default::default()
            })
            .await
            .unwrap();

        let registries = configured_registries(&backend.config);
        for name in ["private-package", "@private/package"] {
            assert_eq!(
                registries.npm.url_for(name),
                crate::config::NpmRoute::Blocked
            );
            assert_ne!(
                cache_key_for(&registries, FileType::Npm, name, None),
                FileType::Npm.cache_key(name)
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initialize_applies_the_configured_cache_ttl() {
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();

        backend
            .initialize(InitializeParams {
                initialization_options: Some(serde_json::json!({
                    "cache": { "ttl_secs": 7200 },
                    "advisory_cache": { "enabled": false },
                    "security": { "enabled": false }
                })),
                ..Default::default()
            })
            .await
            .unwrap();

        assert_eq!(
            backend.version_cache.ttl(),
            std::time::Duration::from_secs(7200)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initialize_clamps_an_out_of_range_cache_ttl() {
        for (ttl_secs, expected) in [
            (serde_json::json!(0), 60),
            (serde_json::json!(-1), 60),
            (serde_json::json!(u64::MAX), 315_360_000),
        ] {
            let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
            let backend = service.inner();

            backend
                .initialize(InitializeParams {
                    initialization_options: Some(serde_json::json!({
                        "cache": { "ttl_secs": ttl_secs },
                        "advisory_cache": { "enabled": false },
                        "security": { "enabled": false }
                    })),
                    ..Default::default()
                })
                .await
                .unwrap();

            assert_eq!(
                backend.version_cache.ttl(),
                std::time::Duration::from_secs(expected),
                "{ttl_secs}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn superseded_pass_does_not_replace_the_newer_document_state() {
        // Given a pass still waiting on a slow package
        let registry = registry_with_a_slow_package().await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        let dir = tempfile::tempdir().unwrap();
        let uri = Url::from_file_path(dir.path().join("package.json")).unwrap();
        let slow_pass = pass_waiting_on_the_slow_package(backend, &registry, &uri).await;

        // When an edit removes that package and is processed to completion first
        let after_edit = format!(r#"{{"dependencies": {{"{FAST}": "1.0.0"}}}}"#);
        backend
            .create_processing_context()
            .await
            .process_document(&uri, &after_edit)
            .await;
        slow_pass.await.unwrap();

        // Then the document state is the one parsed from the edit
        let names: Vec<String> = backend
            .documents
            .get(&uri)
            .map(|doc| doc.dependencies.iter().map(|d| d.name.clone()).collect())
            .unwrap_or_default();
        assert_eq!(names, vec![FAST.to_string()]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pass_in_flight_does_not_store_a_document_closed_meanwhile() {
        // Given a pass still waiting on a slow package
        let registry = registry_with_a_slow_package().await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        let dir = tempfile::tempdir().unwrap();
        let uri = Url::from_file_path(dir.path().join("package.json")).unwrap();
        let slow_pass = pass_waiting_on_the_slow_package(backend, &registry, &uri).await;

        // When the document is closed before the pass finishes
        backend
            .did_close(DidCloseTextDocumentParams {
                text_document: TextDocumentIdentifier { uri: uri.clone() },
            })
            .await;
        slow_pass.await.unwrap();

        // Then the pass does not bring the document back
        assert!(backend.documents.get(&uri).is_none());
    }

    /// Paths the mock `registry` was asked for, in request order.
    pub(super) async fn requested_paths(registry: &wiremock::MockServer) -> Vec<String> {
        registry
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|request| request.url.path().to_string())
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn opening_a_manifest_does_not_look_up_ignored_packages() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        // Given a manifest with a package ignored by name, one ignored by a glob and one that is not
        let registry = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/lodash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "dist-tags": { "latest": "4.17.21" },
                "versions": { "4.17.21": {} }
            })))
            .mount(&registry)
            .await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        backend.config.write().unwrap().ignore =
            vec!["my-private-pkg".to_string(), "@company/*".to_string()];
        let dir = tempfile::tempdir().unwrap();
        let uri = Url::from_file_path(dir.path().join("package.json")).unwrap();
        let manifest = r#"{"dependencies": {
            "my-private-pkg": "1.0.0",
            "@company/utils": "1.0.0",
            "lodash": "4.17.21"
        }}"#;

        // When the manifest is processed
        backend
            .create_processing_context()
            .await
            .process_document(&uri, manifest)
            .await;

        // Then only the package that is not ignored reaches the registry
        assert_eq!(requested_paths(&registry).await, vec!["/lodash"]);
        let lodash = backend
            .version_cache
            .get(&FileType::Npm.cache_key("lodash"))
            .await;
        assert_eq!(
            lodash.and_then(|info| info.latest).as_deref(),
            Some("4.17.21")
        );
    }

    fn full_text_change(text: &str) -> TextDocumentContentChangeEvent {
        TextDocumentContentChangeEvent {
            range: None,
            range_length: None,
            text: text.to_string(),
        }
    }

    #[tokio::test]
    async fn did_change_keeps_the_last_of_several_full_text_changes() {
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        let uri = Url::parse("file:///did-change/package.json").unwrap();

        backend
            .did_change(DidChangeTextDocumentParams {
                text_document: VersionedTextDocumentIdentifier {
                    uri: uri.clone(),
                    version: 2,
                },
                content_changes: vec![full_text_change("{}"), full_text_change(r#"{"name": "x"}"#)],
            })
            .await;

        let pending = backend
            .open_buffers
            .get(&uri)
            .map(|buffer| Arc::clone(&buffer.text));
        // Closing aborts the debounce task before it can reach the real npm registry
        backend
            .did_close(DidCloseTextDocumentParams {
                text_document: TextDocumentIdentifier { uri },
            })
            .await;
        assert_eq!(pending.as_deref(), Some(r#"{"name": "x"}"#));
    }

    #[tokio::test]
    async fn did_change_ignores_buffers_that_are_not_manifests() {
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();

        backend
            .did_change(DidChangeTextDocumentParams {
                text_document: VersionedTextDocumentIdentifier {
                    uri: Url::parse("file:///did-change/tsconfig.json").unwrap(),
                    version: 2,
                },
                content_changes: vec![full_text_change("{}")],
            })
            .await;

        assert!(backend.open_buffers.is_empty());
        assert!(backend.debounce_tasks.is_empty());
    }

    #[tokio::test]
    async fn shutdown_stops_the_refresh_task() {
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();

        backend.initialized(InitializedParams {}).await;
        let task = backend
            .refresh_task
            .lock()
            .unwrap()
            .as_ref()
            .expect("refresh task started")
            .abort_handle();
        assert!(!task.is_finished());

        backend.shutdown().await.unwrap();
        // Aborting takes effect at the task's next poll
        for _ in 0..100 {
            if task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(task.is_finished());
        assert!(backend.refresh_task.lock().unwrap().is_none());
    }

    /// Mock answer that signals its request, then waits for the test to release it.
    ///
    /// wiremock serves one request at a time on its own thread, so nothing else
    /// reaches this mock server until the release.
    struct Gated {
        received: Arc<tokio::sync::Notify>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        response: wiremock::ResponseTemplate,
    }

    impl wiremock::Respond for Gated {
        fn respond(&self, _: &wiremock::Request) -> wiremock::ResponseTemplate {
            self.received.notify_one();
            // Also returns once the test dropped the sender
            self.release.lock().unwrap().recv().ok();
            self.response.clone()
        }
    }

    /// npm registry serving `name` through a [`Gated`] answer with `latest` as its latest version.
    async fn gated_registry(
        name: &str,
        latest: &str,
    ) -> (
        wiremock::MockServer,
        Arc<tokio::sync::Notify>,
        std::sync::mpsc::Sender<()>,
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let received = Arc::new(tokio::sync::Notify::new());
        let (release, gate) = std::sync::mpsc::channel();
        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(Gated {
                received: Arc::clone(&received),
                release: std::sync::Mutex::new(gate),
                response: ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "dist-tags": { "latest": latest },
                    "versions": { latest: {} }
                })),
            })
            .mount(&registry)
            .await;
        (registry, received, release)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_hover_lookup_does_not_replace_newer_data() {
        // Given a hover lookup whose request reached a registry that holds its answer of 1.0.0
        let (registry, received, release) = gated_registry("lodash", "1.0.0").await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        let hover = backend.get_version_info(FileType::Npm, "lodash", None);
        let key = FileType::Npm.cache_key("lodash");

        // When a fetch started after it stores 2.0.0 first
        let newer = async {
            received.notified().await;
            let info = VersionInfo {
                latest: Some("2.0.0".to_string()),
                ..Default::default()
            };
            backend
                .version_cache
                .insert_many(vec![(key.clone(), info, std::time::Instant::now())])
                .await;
            release.send(()).unwrap();
        };
        let (hovered, ()) = tokio::join!(hover, newer);

        // Then the hover shows what it fetched, and the cache keeps the newer data
        assert_eq!(hovered.unwrap().latest.as_deref(), Some("1.0.0"));
        let cached = backend.version_cache.get(&key).await.unwrap();
        assert_eq!(cached.latest.as_deref(), Some("2.0.0"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_falls_back_to_stale_data_when_the_registry_fails() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Given a package cached past the TTL and a registry that is down
        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/lodash"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&registry)
            .await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        let old = VersionInfo {
            latest: Some("1.0.0".to_string()),
            ..Default::default()
        };
        backend
            .version_cache
            .insert_many(vec![(
                FileType::Npm.cache_key("lodash"),
                old,
                std::time::Instant::now() - Duration::from_secs(2 * 60 * 60),
            )])
            .await;

        // When the hover looks it up
        let hovered = backend
            .get_version_info(FileType::Npm, "lodash", None)
            .await;

        // Then it shows the expired data rather than nothing
        assert_eq!(hovered.unwrap().latest.as_deref(), Some("1.0.0"));
    }

    /// Hovers the version of the only dependency of an npm manifest and returns the markdown.
    async fn hover_markdown(
        backend: &DepsyBackend,
        dep: Dependency,
        transitive_vulns: Vec<crate::registries::TransitiveVuln>,
    ) -> String {
        let uri = Url::parse("file:///hover/package.json").unwrap();
        let transitive_vulns_by_direct = if transitive_vulns.is_empty() {
            hashbrown::HashMap::new()
        } else {
            hashbrown::HashMap::from([(dep.name.to_string(), transitive_vulns)])
        };
        let position = Position {
            line: dep.version_span.line,
            character: dep.version_span.line_start,
        };
        backend.documents.insert(
            uri.clone(),
            DocumentState {
                dependencies: vec![dep],
                file_type: FileType::Npm,
                lockfile_graph: None,
                transitive_vulns_by_direct,
            },
        );
        let hover = backend
            .hover(HoverParams {
                text_document_position_params: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position,
                },
                work_done_progress_params: WorkDoneProgressParams::default(),
            })
            .await
            .unwrap()
            .expect("the version span must produce a hover");
        match hover.contents {
            HoverContents::Markup(markup) => markup.value,
            other => panic!("expected markdown, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_a_workspace_dependency_skips_the_registry() {
        // Given a workspace package that no registry publishes
        let registry = wiremock::MockServer::start().await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;

        // When its version is hovered
        let markdown = hover_markdown(
            backend,
            make_dep("@scope/other-package", "workspace:*", None),
            Vec::new(),
        )
        .await;

        // Then the hover says it is local, and the registry was never asked
        assert_eq!(
            markdown,
            "## @scope/other-package\n\nLocal dependency. Version info is not available for local packages."
        );
        let requests = registry.received_requests().await.unwrap_or_default();
        assert!(requests.is_empty(), "unexpected lookups: {requests:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_a_cargo_path_dependency_skips_the_registry() {
        // Given a dependency with a plain version whose manifest names a `path` source
        let registry = wiremock::MockServer::start().await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        let dep = Dependency {
            local_source: true,
            ..make_dep("my-crate", "1.0.0", None)
        };

        // When its version is hovered
        let markdown = hover_markdown(backend, dep, Vec::new()).await;

        // Then the hover says it is local, and the registry was never asked
        assert_eq!(
            markdown,
            "## my-crate\n\nLocal dependency. Version info is not available for local packages."
        );
        let requests = registry.received_requests().await.unwrap_or_default();
        assert!(requests.is_empty(), "unexpected lookups: {requests:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_a_catalog_dependency_linked_locally_skips_the_registry() {
        // Given a pnpm catalog entry that points at a local package
        let registry = wiremock::MockServer::start().await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        let mut dep = make_dep("pkg", "catalog:", None);
        dep.catalog_spec = Some("link:../pkg".to_string());

        // When its version is hovered
        let markdown = hover_markdown(backend, dep, Vec::new()).await;

        // Then the catalog spec decides: the hover says it is local, and the registry
        // was never asked
        assert_eq!(
            markdown,
            "## pkg\n\nLocal dependency. Version info is not available for local packages."
        );
        let requests = registry.received_requests().await.unwrap_or_default();
        assert!(requests.is_empty(), "unexpected lookups: {requests:?}");
    }

    /// npm registry that publishes every package, so any lookup would succeed.
    async fn registry_publishing_everything() -> wiremock::MockServer {
        use wiremock::matchers::method;
        use wiremock::{Mock, ResponseTemplate};

        let registry = wiremock::MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "dist-tags": { "latest": "9.9.9" },
                "versions": { "9.9.9": {} }
            })))
            .mount(&registry)
            .await;
        registry
    }

    /// One high-severity advisory, as OSV would report it.
    pub(super) fn advisory(id: &str) -> Vulnerability {
        Vulnerability {
            id: id.to_string(),
            severity: VulnerabilitySeverity::High,
            description: "desc".to_string(),
            url: None,
            unmaintained: false,
        }
    }

    async fn cache_hint_document(
        backend: &DepsyBackend,
        uri: &Url,
        dep: &Dependency,
        version_info: VersionInfo,
        vulnerabilities: Vec<Vulnerability>,
    ) {
        let file_type = FileType::Cargo;
        backend
            .version_cache
            .insert(file_type.cache_key(&dep.name), version_info)
            .await;
        backend.vuln_cache.insert(
            VulnCacheKey::for_dependency(file_type.to_ecosystem(), dep),
            crate::vulnerabilities::osv::QueryResult {
                vulnerabilities,
                deprecated: false,
            },
        );
        backend.documents.insert(
            uri.clone(),
            DocumentState {
                dependencies: vec![dep.clone()],
                file_type,
                lockfile_graph: None,
                transitive_vulns_by_direct: Default::default(),
            },
        );
    }

    async fn single_hint_label(backend: &DepsyBackend, uri: &Url) -> Option<String> {
        let hints = backend
            .inlay_hint(InlayHintParams {
                text_document: TextDocumentIdentifier { uri: uri.clone() },
                range: Range::new(Position::new(0, 0), Position::new(1, 0)),
                work_done_progress_params: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        match hints.as_slice() {
            [] => None,
            [hint] => {
                let InlayHintLabel::String(label) = &hint.label else {
                    panic!("expected a version hint");
                };
                assert_eq!(hint.padding_left, Some(true));
                assert_eq!(hint.padding_right, Some(true));
                Some(label.clone())
            }
            _ => panic!("expected at most one hint, got {hints:?}"),
        }
    }

    #[tokio::test]
    async fn inline_modes_keep_updates_and_hover_without_duplicate_warning_markers() {
        use serde_json::json;

        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        let uri = Url::parse("file:///hints/Cargo.toml").unwrap();
        let dep = make_dep("example", "1.0.0", None);
        cache_hint_document(
            backend,
            &uri,
            &dep,
            VersionInfo {
                latest: Some("2.0.0".into()),
                ..Default::default()
            },
            vec![
                advisory("CVE-HIGH"),
                Vulnerability {
                    severity: VulnerabilitySeverity::Low,
                    ..advisory("CVE-LOW")
                },
            ],
        )
        .await;
        for (inline, enabled, show_in_hints, show_diagnostics, min_severity, expected) in [
            ("full", true, true, true, "low", " ⚠ 2 vulns -> 2.0.0"),
            ("full", true, false, true, "low", " -> 2.0.0"),
            ("compact", true, true, true, "low", " -> 2.0.0"),
            ("compact", true, true, true, "high", " ⚠ 1 vuln -> 2.0.0"),
            (
                "compact",
                true,
                true,
                true,
                "critical",
                " ⚠ 2 vulns -> 2.0.0",
            ),
            ("compact", true, true, false, "low", " ⚠ 2 vulns -> 2.0.0"),
            ("compact", false, true, true, "low", " ⚠ 2 vulns -> 2.0.0"),
            ("compact", false, false, true, "low", " -> 2.0.0"),
            ("off", true, true, true, "low", " -> 2.0.0"),
        ] {
            *backend.config.write().unwrap() = Config::from_init_options(Some(json!({
                "diagnostics": { "inline": inline, "enabled": enabled },
                "security": {
                    "show_in_hints": show_in_hints,
                    "show_diagnostics": show_diagnostics,
                    "min_severity": min_severity,
                },
            })))
            .unwrap();
            assert_eq!(
                single_hint_label(backend, &uri).await.as_deref(),
                Some(expected)
            );
        }
        let hover = backend
            .hover(HoverParams {
                text_document_position_params: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position: Position::new(dep.version_span.line, dep.version_span.line_start),
                },
                work_done_progress_params: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        let HoverContents::Markup(markup) = hover.contents else {
            panic!("expected Markdown hover");
        };
        assert!(markup.value.contains("CVE-HIGH"), "{}", markup.value);
        assert!(markup.value.contains("CVE-LOW"), "{}", markup.value);
    }

    #[tokio::test]
    async fn deprecation_and_yanked_hints_keep_warnings_that_diagnostics_do_not_publish() {
        use serde_json::json;

        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        let uri = Url::parse("file:///hints/Cargo.toml").unwrap();
        let dep = make_dep("example", "1.0.0", None);

        for (
            deprecated,
            yanked,
            vulnerable,
            inline,
            diagnostics,
            deprecation_diagnostics,
            expected,
        ) in [
            (true, false, false, "compact", true, true, " -> 2.0.0"),
            (false, true, false, "compact", true, true, " -> 2.0.0"),
            (
                true,
                false,
                false,
                "compact",
                false,
                true,
                " ⚠ Deprecated -> 2.0.0",
            ),
            (
                false,
                true,
                false,
                "compact",
                false,
                true,
                " ⊘ Yanked -> 2.0.0",
            ),
            (true, false, false, "off", true, true, " -> 2.0.0"),
            (false, true, false, "off", true, true, " -> 2.0.0"),
            (
                true,
                false,
                false,
                "compact",
                true,
                false,
                " ⚠ Deprecated -> 2.0.0",
            ),
            (
                true,
                false,
                true,
                "compact",
                true,
                true,
                " ⚠ 1 vuln -> 2.0.0",
            ),
            (
                false,
                true,
                true,
                "compact",
                true,
                true,
                " ⚠ 1 vuln -> 2.0.0",
            ),
            (
                true,
                false,
                true,
                "compact",
                true,
                false,
                " ⚠ Deprecated -> 2.0.0",
            ),
        ] {
            *backend.config.write().unwrap() = Config::from_init_options(Some(json!({
                "diagnostics": { "inline": inline, "enabled": diagnostics },
                "deprecated": { "show_diagnostics": deprecation_diagnostics },
            })))
            .unwrap();
            cache_hint_document(
                backend,
                &uri,
                &dep,
                VersionInfo {
                    latest: Some("2.0.0".into()),
                    deprecated,
                    yanked_versions: yanked.then(|| dep.version.clone()).into_iter().collect(),
                    ..Default::default()
                },
                vulnerable.then(|| advisory("CVE-1")).into_iter().collect(),
            )
            .await;
            assert_eq!(
                single_hint_label(backend, &uri).await.as_deref(),
                Some(expected)
            );
        }
    }

    #[tokio::test]
    async fn hidden_warnings_on_the_latest_version_do_not_become_checkmarks() {
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        let uri = Url::parse("file:///hints/Cargo.toml").unwrap();
        let dep = make_dep("example", "1.0.0", None);
        for (deprecated, yanked, vulnerable) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (false, false, false),
        ] {
            cache_hint_document(
                backend,
                &uri,
                &dep,
                VersionInfo {
                    latest: Some(dep.version.clone()),
                    deprecated,
                    yanked_versions: yanked.then(|| dep.version.clone()).into_iter().collect(),
                    ..Default::default()
                },
                vulnerable.then(|| advisory("CVE-1")).into_iter().collect(),
            )
            .await;
            let expected = (!(deprecated || yanked || vulnerable)).then_some(" ✓");
            for mode in [
                crate::config::InlineMode::Compact,
                crate::config::InlineMode::Off,
            ] {
                backend.config.write().unwrap().diagnostics.inline = mode;
                assert_eq!(
                    single_hint_label(backend, &uri).await.as_deref(),
                    expected,
                    "{mode:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn deprecation_hidden_by_the_user_keeps_the_checkmark_in_every_inline_mode() {
        use serde_json::json;

        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        let uri = Url::parse("file:///hints/Cargo.toml").unwrap();
        let dep = make_dep("example", "1.0.0", None);
        let unmaintained = || Vulnerability {
            unmaintained: true,
            ..advisory("RUSTSEC-1")
        };
        let allowed = json!({ "allow": ["example"] });
        let hints_off = json!({ "show_in_hints": false });
        // `full` keeps the markers that `off` and `compact` remove.
        for (deprecated_config, deprecated, advisories, expected, full) in [
            (allowed.clone(), true, vec![], Some(" ✓"), " ✓"),
            (hints_off.clone(), true, vec![], Some(" ✓"), " ✓"),
            (
                allowed.clone(),
                false,
                vec![unmaintained()],
                Some(" ✓"),
                " ✓",
            ),
            (
                hints_off.clone(),
                false,
                vec![unmaintained()],
                Some(" ✓"),
                " ✓",
            ),
            (json!({}), true, vec![], None, " ⚠ Deprecated"),
            (json!({}), false, vec![unmaintained()], None, " ⚠ 1 vuln"),
            (
                allowed.clone(),
                true,
                vec![advisory("CVE-1")],
                None,
                " ⚠ 1 vuln",
            ),
        ] {
            cache_hint_document(
                backend,
                &uri,
                &dep,
                VersionInfo {
                    latest: Some(dep.version.clone()),
                    deprecated,
                    ..Default::default()
                },
                advisories.clone(),
            )
            .await;
            for (inline, expected) in [
                ("off", expected),
                ("compact", expected),
                ("full", Some(full)),
            ] {
                *backend.config.write().unwrap() = Config::from_init_options(Some(json!({
                    "diagnostics": { "inline": inline },
                    "deprecated": deprecated_config,
                })))
                .unwrap();
                assert_eq!(
                    single_hint_label(backend, &uri).await.as_deref(),
                    expected,
                    "{inline} {deprecated_config} deprecated={deprecated} {advisories:?}"
                );
            }
        }

        // `security.show_in_hints: false` removes the vulnerability marker in
        // `full` too. A hidden unmaintained advisory is not such a marker.
        for (deprecated_config, deprecated, advisories, expected) in [
            (allowed.clone(), false, vec![unmaintained()], Some(" ✓")),
            (hints_off, false, vec![unmaintained()], Some(" ✓")),
            (allowed, true, vec![advisory("CVE-1")], None),
        ] {
            cache_hint_document(
                backend,
                &uri,
                &dep,
                VersionInfo {
                    latest: Some(dep.version.clone()),
                    deprecated,
                    ..Default::default()
                },
                advisories.clone(),
            )
            .await;
            *backend.config.write().unwrap() = Config::from_init_options(Some(json!({
                "diagnostics": { "inline": "full" },
                "security": { "show_in_hints": false },
                "deprecated": deprecated_config,
            })))
            .unwrap();
            assert_eq!(
                single_hint_label(backend, &uri).await.as_deref(),
                expected,
                "{deprecated_config} deprecated={deprecated} {advisories:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_an_ignored_package_skips_the_registry() {
        // Given a package ignored by a glob, with nothing cached
        let registry = registry_publishing_everything().await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        backend.config.write().unwrap().ignore = vec!["@company/*".to_string()];

        // When its version is hovered
        let markdown = hover_markdown(
            backend,
            make_dep("@company/utils", "1.0.0", None),
            Vec::new(),
        )
        .await;

        // Then the hover says it is ignored, and the registry was never asked
        assert_eq!(
            markdown,
            "## @company/utils\n\nIgnored by the `ignore` setting: not looked up on the registry."
        );
        let requests = registry.received_requests().await.unwrap_or_default();
        assert!(requests.is_empty(), "unexpected lookups: {requests:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_an_ignored_package_keeps_its_vulnerabilities() {
        use crate::vulnerabilities::osv::QueryResult;

        // Given an ignored package that OSV flagged, with no registry data cached
        let registry = registry_publishing_everything().await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        backend.config.write().unwrap().ignore = vec!["lodash".to_string()];
        let dep = make_dep("lodash", "4.17.20", None);
        backend.vuln_cache.insert(
            VulnCacheKey::for_dependency(FileType::Npm.to_ecosystem(), &dep),
            QueryResult {
                vulnerabilities: vec![advisory("CVE-1")],
                deprecated: false,
            },
        );

        // When its version is hovered
        let markdown = hover_markdown(backend, dep, Vec::new()).await;

        // Then the advisory still shows, and the registry was never asked
        assert!(
            markdown.starts_with("## lodash\n\nIgnored by the `ignore` setting"),
            "{markdown}"
        );
        assert!(markdown.contains("CVE-1"), "{markdown}");
        let requests = registry.received_requests().await.unwrap_or_default();
        assert!(requests.is_empty(), "unexpected lookups: {requests:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_an_ignored_package_hides_its_cached_registry_data() {
        // Given an ignored package whose registry data was cached before it was ignored
        let registry = registry_publishing_everything().await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        backend.config.write().unwrap().ignore = vec!["lodash".to_string()];
        let cached = VersionInfo {
            description: Some("public package of the same name".to_string()),
            latest: Some("4.17.21".to_string()),
            ..Default::default()
        };
        backend
            .version_cache
            .insert(FileType::Npm.cache_key("lodash"), cached)
            .await;

        // When its version is hovered
        let markdown =
            hover_markdown(backend, make_dep("lodash", "4.17.20", None), Vec::new()).await;

        // Then the hover says it is ignored instead of showing data that can no longer be
        // refreshed, and the registry was never asked
        assert_eq!(
            markdown,
            "## lodash\n\nIgnored by the `ignore` setting: not looked up on the registry."
        );
        let requests = registry.received_requests().await.unwrap_or_default();
        assert!(requests.is_empty(), "unexpected lookups: {requests:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_an_ignored_npm_alias_shows_the_ignored_notice() {
        // Given an ignored npm alias, with nothing cached
        let registry = registry_publishing_everything().await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        backend.config.write().unwrap().ignore = vec!["my-lodash".to_string()];

        // When its version is hovered
        let markdown = hover_markdown(
            backend,
            make_dep("my-lodash", "npm:lodash@4.17.21", None),
            Vec::new(),
        )
        .await;

        // Then the hover says it is ignored, and the registry was never asked
        assert_eq!(
            markdown,
            "## my-lodash\n\nIgnored by the `ignore` setting: not looked up on the registry."
        );
        let requests = registry.received_requests().await.unwrap_or_default();
        assert!(requests.is_empty(), "unexpected lookups: {requests:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vulnerability_report_lists_an_ignored_package_flagged_by_osv() {
        use crate::vulnerabilities::osv::QueryResult;

        // Given an open manifest whose ignored package OSV flagged, with no registry data cached
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        backend.config.write().unwrap().ignore = vec!["lodash".to_string()];
        let dep = make_dep("lodash", "4.17.20", None);
        backend.vuln_cache.insert(
            VulnCacheKey::for_dependency(FileType::Npm.to_ecosystem(), &dep),
            QueryResult {
                vulnerabilities: vec![advisory("CVE-1")],
                deprecated: false,
            },
        );
        let uri = Url::parse("file:///report/package.json").unwrap();
        backend.documents.insert(
            uri.clone(),
            DocumentState {
                dependencies: vec![dep],
                file_type: FileType::Npm,
                lockfile_graph: None,
                transitive_vulns_by_direct: hashbrown::HashMap::new(),
            },
        );

        // When the vulnerability report is generated
        let report = backend
            .generate_vulnerability_report(&[serde_json::json!({ "uri": uri.as_str() })])
            .await;

        // Then the advisory is reported: ignoring a package does not hide what OSV found
        assert_eq!(report["summary"]["total"], 1, "{report}");
        assert_eq!(report["vulnerabilities"][0]["id"], "CVE-1", "{report}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vulnerability_report_lists_a_package_without_registry_data() {
        use crate::vulnerabilities::osv::QueryResult;

        // Given an open manifest whose package OSV flagged, and whose registry lookup failed
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        let dep = make_dep("lodash", "4.17.20", None);
        backend.vuln_cache.insert(
            VulnCacheKey::for_dependency(FileType::Npm.to_ecosystem(), &dep),
            QueryResult {
                vulnerabilities: vec![advisory("CVE-1")],
                deprecated: false,
            },
        );
        let uri = Url::parse("file:///report/package.json").unwrap();
        backend.documents.insert(
            uri.clone(),
            DocumentState {
                dependencies: vec![dep],
                file_type: FileType::Npm,
                lockfile_graph: None,
                transitive_vulns_by_direct: hashbrown::HashMap::new(),
            },
        );

        // When the vulnerability report is generated
        let report = backend
            .generate_vulnerability_report(&[serde_json::json!({ "uri": uri.as_str() })])
            .await;

        // Then the advisory is reported: the report does not depend on the registry
        assert_eq!(report["summary"]["total"], 1, "{report}");
        assert_eq!(report["vulnerabilities"][0]["id"], "CVE-1", "{report}");
    }

    /// Poisons the configuration lock, as a panic while it is held for writing would.
    pub(super) fn poison_config(backend: &DepsyBackend) {
        let config = Arc::clone(&backend.config);
        let poisoner = std::thread::spawn(move || {
            let _guard = config.write().unwrap();
            panic!("poisoning the configuration lock");
        });
        assert!(poisoner.join().is_err());
        assert!(backend.config.is_poisoned());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn code_actions_keep_the_ignore_list_when_the_config_lock_is_poisoned() {
        // Given an outdated ignored package, and a poisoned configuration lock
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        backend.config.write().unwrap().ignore = vec!["lodash".to_string()];
        backend
            .version_cache
            .insert(
                FileType::Npm.cache_key("lodash"),
                VersionInfo {
                    latest: Some("4.17.21".to_string()),
                    ..Default::default()
                },
            )
            .await;
        let uri = Url::parse("file:///actions/package.json").unwrap();
        backend.documents.insert(
            uri.clone(),
            DocumentState {
                dependencies: vec![make_dep("lodash", "4.17.20", None)],
                file_type: FileType::Npm,
                lockfile_graph: None,
                transitive_vulns_by_direct: hashbrown::HashMap::new(),
            },
        );
        poison_config(backend);

        // When the code actions of its line are requested
        let actions = backend
            .code_action(CodeActionParams {
                text_document: TextDocumentIdentifier { uri },
                range: Range::new(Position::new(0, 0), Position::new(1, 0)),
                context: CodeActionContext::default(),
                work_done_progress_params: WorkDoneProgressParams::default(),
                partial_result_params: PartialResultParams::default(),
            })
            .await
            .unwrap()
            .unwrap_or_default();

        // Then it still gets no update action, as with a healthy lock
        assert!(actions.is_empty(), "{actions:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_a_workspace_dependency_keeps_its_transitive_vulnerabilities() {
        use crate::registries::{TransitiveVuln, Vulnerability, VulnerabilitySeverity};

        // Given a workspace package whose lockfile subtree holds a vulnerable package
        let registry = wiremock::MockServer::start().await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        let transitive_vulns = vec![TransitiveVuln {
            package_name: "scheduler".to_string(),
            package_version: "1.2.3".to_string(),
            vulnerability: Vulnerability {
                id: "CVE-1".to_string(),
                severity: VulnerabilitySeverity::High,
                description: "desc".to_string(),
                url: None,
                unmaintained: false,
            },
        }];

        // When its version is hovered
        let markdown = hover_markdown(
            backend,
            make_dep("@scope/other-package", "workspace:*", None),
            transitive_vulns,
        )
        .await;

        // Then the finding follows the local notice, and the registry was never asked
        assert_eq!(
            markdown,
            "## @scope/other-package\n\nLocal dependency. Version info is not available for local packages.\n\n## Transitive vulnerabilities\n- CVE-1 **high** — scheduler@1.2.3: desc\n"
        );
        let requests = registry.received_requests().await.unwrap_or_default();
        assert!(requests.is_empty(), "unexpected lookups: {requests:?}");
    }

    /// Hovers the version of `dep` while the npm registry is down, and returns the markdown.
    ///
    /// Fails the test unless the registry was asked for `package`.
    async fn hover_markdown_with_the_registry_down(package: &str, dep: Dependency) -> String {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{package}")))
            .respond_with(ResponseTemplate::new(503))
            .expect(1..)
            .mount(&registry)
            .await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;

        let markdown = hover_markdown(backend, dep, Vec::new()).await;
        registry.verify().await;
        markdown
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_an_npm_alias_still_asks_the_registry_for_the_real_package() {
        // Given an alias, whose `npm:` spec reads like a local one, and a registry that is down
        // When its version is hovered
        let markdown = hover_markdown_with_the_registry_down(
            "lodash",
            make_dep("my-lodash", "npm:lodash@4.17.21", None),
        )
        .await;

        // Then the real package was looked up, and the failure is reported
        assert_eq!(
            markdown,
            "## my-lodash\n\nCould not fetch package information."
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hover_on_an_npm_tag_of_the_package_itself_still_asks_the_registry() {
        // Given `npm:latest`, a tag of the declared package and not an alias, and a registry
        // that is down
        // When its version is hovered
        let markdown =
            hover_markdown_with_the_registry_down("lodash", make_dep("lodash", "npm:latest", None))
                .await;

        // Then the declared package was looked up, and the failure is reported
        assert_eq!(
            markdown,
            "## lodash\n\nCould not fetch package information."
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aborted_pass_still_caches_what_it_fetched() {
        // Given a pass whose request reached a registry that holds its answer
        let (registry, received, release) = gated_registry("lodash", "2.0.0").await;
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        use_npm_registry(backend, &registry).await;
        let ctx = backend.create_processing_context().await;
        let dir = tempfile::tempdir().unwrap();
        let uri = Url::from_file_path(dir.path().join("package.json")).unwrap();
        let pass = tokio::spawn(async move {
            ctx.process_document(&uri, r#"{"dependencies": {"lodash": "1.0.0"}}"#)
                .await;
        });
        tokio::time::timeout(Duration::from_secs(10), received.notified())
            .await
            .expect("the package was never requested");

        // When the next edit aborts the pass before the answer arrives
        pass.abort();
        release.send(()).unwrap();

        // Then the response still reaches the cache
        let key = FileType::Npm.cache_key("lodash");
        tokio::time::timeout(Duration::from_secs(10), async {
            while !backend.version_cache.contains(&key).await {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the aborted pass lost its response");
    }

    fn registries_with(npm_url: &str, maven_url: &str) -> RegistriesConfig {
        let mut registries = RegistriesConfig::default();
        registries.npm.url = Some(npm_url.to_string());
        registries.maven.url = maven_url.to_string();
        registries
    }

    #[test]
    fn default_registries_keep_their_keys() {
        let spellings = [
            registries_with(DEFAULT_NPM_REGISTRY_URL, DEFAULT_MAVEN_REGISTRY_URL),
            registries_with(
                "https://registry.npmjs.org/",
                "https://repo1.maven.org/maven2/",
            ),
            registries_with(
                "HTTPS://Registry.npmjs.org",
                "https://REPO1.maven.org:443/maven2",
            ),
            registries_with("", ""),
        ];
        for registries in &spellings {
            assert_eq!(
                cache_key_for(registries, FileType::Npm, "lodash", None),
                "npm:lodash"
            );
            assert_eq!(
                cache_key_for(registries, FileType::Maven, "org.slf4j:slf4j-api", None),
                "maven:org.slf4j:slf4j-api"
            );
        }
    }

    #[test]
    fn custom_registries_get_their_own_keys() {
        let first = registries_with("https://npm.one.example", "https://maven.one.example");
        let second = registries_with("https://npm.two.example", "https://maven.two.example");
        for (file_type, name) in [
            (FileType::Npm, "lodash"),
            (FileType::Maven, "org.slf4j:slf4j-api"),
        ] {
            let public = file_type.cache_key(name);
            let first_key = cache_key_for(&first, file_type, name, None);
            let second_key = cache_key_for(&second, file_type, name, None);

            assert_ne!(first_key, public);
            assert_ne!(first_key, second_key);
            assert!(first_key.ends_with(&format!("@{public}")));
        }
    }

    #[test]
    fn custom_registry_key_does_not_store_the_url() {
        let url = "https://user:secret@npm.example.com/token/abc";
        let key = cache_key_for(&registries_with(url, ""), FileType::Npm, "lodash", None);

        assert!(!key.contains("secret"));
        assert!(!key.contains("npm.example.com"));
    }

    #[test]
    fn crafted_package_name_cannot_reach_a_custom_registry_key() {
        // Given a manifest naming a package after the URL of a custom registry
        let url = "https://npm.example.com";
        let custom = cache_key_for(&registries_with(url, ""), FileType::Npm, "lodash", None);
        let public = RegistriesConfig::default();

        // Then the public key of that name differs from the custom registry's key
        for name in [format!("{url}:lodash"), custom.clone()] {
            assert_ne!(cache_key_for(&public, FileType::Npm, &name, None), custom);
        }
    }

    #[test]
    fn scoped_npm_registry_only_changes_the_keys_of_its_scope() {
        let mut registries = RegistriesConfig::default();
        registries.npm.scoped.insert(
            "@company".to_string(),
            crate::config::NpmScopedConfig {
                url: "https://npm.company.example".to_string(),
                auth: None,
            },
        );

        assert_eq!(
            cache_key_for(&registries, FileType::Npm, "lodash", None),
            "npm:lodash"
        );
        assert_ne!(
            cache_key_for(&registries, FileType::Npm, "@company/utils", None),
            "npm:@company/utils"
        );
    }

    #[test]
    fn other_ecosystems_ignore_the_npm_and_maven_registries() {
        let registries = registries_with("https://npm.example.com", "https://maven.example.com");

        assert_eq!(
            cache_key_for(&registries, FileType::Python, "requests", None),
            "pypi:requests"
        );
        assert_eq!(
            cache_key_for(&registries, FileType::Cargo, "serde", None),
            "crates:serde"
        );
    }

    fn registries_with_cargo(entries: &[(&str, &str)]) -> RegistriesConfig {
        let mut registries = RegistriesConfig::default();
        for (name, index_url) in entries {
            registries.cargo.registries.insert(
                (*name).to_string(),
                crate::config::CargoCustomRegistryConfig {
                    index_url: (*index_url).to_string(),
                    auth: None,
                },
            );
        }
        registries
    }

    #[test]
    fn same_cargo_registry_name_with_other_index_url_gets_its_own_key() {
        let first = registries_with_cargo(&[("corp", "https://one.example/index")]);
        let second = registries_with_cargo(&[("corp", "https://two.example/index")]);

        let first_key = cache_key_for(&first, FileType::Cargo, "serde", Some("corp"));
        let second_key = cache_key_for(&second, FileType::Cargo, "serde", Some("corp"));

        assert_ne!(first_key, second_key);
        assert!(first_key.ends_with("@crates:serde"));
        assert!(second_key.ends_with("@crates:serde"));
    }

    #[test]
    fn cargo_key_follows_the_index_url_and_not_the_registry_name() {
        let first = registries_with_cargo(&[("corp", "https://one.example/index")]);
        let second = registries_with_cargo(&[("mirror", "https://one.example/index/")]);

        assert_eq!(
            cache_key_for(&first, FileType::Cargo, "serde", Some("corp")),
            cache_key_for(&second, FileType::Cargo, "serde", Some("mirror"))
        );
    }

    #[test]
    fn cargo_key_does_not_store_the_index_url_or_the_registry_name() {
        let registries =
            registries_with_cargo(&[("corp", "https://user:secret@cargo.example/token/abc")]);
        let key = cache_key_for(&registries, FileType::Cargo, "serde", Some("corp"));

        assert!(!key.contains("secret"));
        assert!(!key.contains("cargo.example"));
        assert!(!key.contains("corp"));
    }

    #[test]
    fn cargo_registry_this_project_does_not_configure_uses_the_crates_io_key() {
        // Given a manifest naming a registry that falls back to crates.io
        let unconfigured = RegistriesConfig::default();
        let other = registries_with_cargo(&[("other", "https://other.example/index")]);

        // Then its row is the crates.io row, which is where the data comes from
        for registries in [&unconfigured, &other] {
            assert_eq!(
                cache_key_for(registries, FileType::Cargo, "serde", Some("corp")),
                "crates:serde"
            );
        }
    }

    #[test]
    fn cargo_registry_declared_without_a_url_does_not_use_the_crates_io_key() {
        for index_url in ["", "  ", "/"] {
            let registries = registries_with_cargo(&[("corp", index_url)]);

            assert_ne!(
                cache_key_for(&registries, FileType::Cargo, "serde", Some("corp")),
                "crates:serde"
            );
        }
    }

    #[test]
    fn manifest_dependency_naming_an_unconfigured_registry_uses_the_crates_io_key() {
        let dep = Dependency {
            registry: Some("corp".to_string()),
            ..make_dep("serde", "1.0", None)
        };

        assert_eq!(
            dep_cache_key(&dep, FileType::Cargo, &RegistriesConfig::default()),
            "crates:serde"
        );
    }

    #[test]
    fn crates_io_index_as_alternative_registry_keeps_its_own_key() {
        let registries = registries_with_cargo(&[("mirror", "https://index.crates.io")]);

        assert_ne!(
            cache_key_for(&registries, FileType::Cargo, "serde", Some("mirror")),
            "crates:serde"
        );
    }

    #[test]
    fn crafted_crate_name_cannot_reach_an_alternative_registry_key() {
        let registries = registries_with_cargo(&[("corp", "https://one.example/index")]);
        let custom = cache_key_for(&registries, FileType::Cargo, "serde", Some("corp"));

        for name in ["corp:serde", custom.as_str()] {
            assert_ne!(
                cache_key_for(&registries, FileType::Cargo, name, None),
                custom
            );
        }
    }

    /// A backend with the settings of `configure`, sharing the one cache of this user.
    fn project_sharing(
        shared: &Arc<HybridCache>,
        configure: impl FnOnce(&mut Config),
    ) -> (tower_lsp::LspService<DepsyBackend>, tower_lsp::ClientSocket) {
        let shared = Arc::clone(shared);
        tower_lsp::LspService::new(move |client| {
            let mut config = Config::default();
            config.advisory_cache.enabled = false;
            config.security.enabled = false;
            configure(&mut config);
            let mut backend =
                DepsyBackend::with_parts(client, None, HybridCache::in_memory(), config);
            backend.version_cache = shared;
            backend
        })
    }

    /// A backend initialized with `cargo_registries`, sharing the one cache of this user.
    async fn cargo_project(
        shared: &Arc<HybridCache>,
        cargo_registries: serde_json::Value,
    ) -> (tower_lsp::LspService<DepsyBackend>, tower_lsp::ClientSocket) {
        let (service, socket) = project_sharing(shared, |_| {});
        let params = InitializeParams {
            initialization_options: Some(serde_json::json!({
                "security": { "enabled": false },
                "advisory_cache": { "enabled": false },
                "registries": { "cargo": { "registries": cargo_registries } },
            })),
            ..Default::default()
        };
        service
            .inner()
            .initialize(params)
            .await
            .expect("initialize failed");
        (service, socket)
    }

    async fn sparse_registry_serving(version: &str) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/se/rd/serde"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"{{"name":"serde","vers":"{version}","yanked":false}}"#
            )))
            .mount(&registry)
            .await;
        registry
    }

    #[tokio::test]
    async fn projects_with_the_same_cargo_registry_name_do_not_read_each_others_rows() {
        // Given two projects calling different registries "corp"
        let shared = Arc::new(HybridCache::in_memory());
        let (first_registry, second_registry) = (
            sparse_registry_serving("1.0.0").await,
            sparse_registry_serving("2.0.0").await,
        );
        let (first, _first_socket) = cargo_project(
            &shared,
            serde_json::json!({ "corp": { "index_url": first_registry.uri() } }),
        )
        .await;
        let (second, _second_socket) = cargo_project(
            &shared,
            serde_json::json!({ "corp": { "index_url": second_registry.uri() } }),
        )
        .await;

        // When both look up the same crate
        let first_info = first
            .inner()
            .get_version_info(FileType::Cargo, "serde", Some("corp"))
            .await;
        let second_info = second
            .inner()
            .get_version_info(FileType::Cargo, "serde", Some("corp"))
            .await;

        // Then each one sees what its own registry answered, and the crates.io key stays empty
        assert_eq!(first_info.unwrap().latest.as_deref(), Some("1.0.0"));
        assert_eq!(second_info.unwrap().latest.as_deref(), Some("2.0.0"));
        assert!(
            shared
                .get_stale(&FileType::Cargo.cache_key("serde"))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn opening_a_manifest_does_not_look_up_cargo_path_and_git_dependencies() {
        // Given `path` and `git` crates that name a registry able to answer for them
        let shared = Arc::new(HybridCache::in_memory());
        let registry = sparse_registry_serving("1.0.0").await;
        let (project, _socket) = cargo_project(
            &shared,
            serde_json::json!({ "corp": { "index_url": registry.uri() } }),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let uri = Url::from_file_path(dir.path().join("Cargo.toml")).unwrap();
        let manifest = r#"[dependencies]
serde = { version = "*", path = "../serde", registry = "corp" }
my-fork = { git = "https://example.com/my-fork.git", registry = "corp" }
"#;

        // When the manifest is processed
        project
            .inner()
            .create_processing_context()
            .await
            .process_document(&uri, manifest)
            .await;

        // Then the registry sees no request at all
        assert_eq!(requested_paths(&registry).await, Vec::<String>::new());
    }

    #[tokio::test]
    async fn manifest_dependency_of_an_alternative_registry_uses_its_own_row() {
        // Given a manifest dependency of the registry "corp"
        let shared = Arc::new(HybridCache::in_memory());
        let registry = sparse_registry_serving("1.0.0").await;
        let (project, _socket) = cargo_project(
            &shared,
            serde_json::json!({ "corp": { "index_url": registry.uri() } }),
        )
        .await;
        let registries = configured_registries(&project.inner().config);
        let dep = Dependency {
            registry: Some("corp".to_string()),
            ..make_dep("serde", "1.0", None)
        };

        // When the manifest pass fetches it
        project
            .inner()
            .create_processing_context()
            .await
            .fetch_missing(vec![FetchTarget::of(&dep, FileType::Cargo, &registries)])
            .await;

        // Then the key diagnostics read holds the registry's answer, and the crates.io key stays empty
        let row = shared
            .get_stale(&dep_cache_key(&dep, FileType::Cargo, &registries))
            .await;
        assert_eq!(row.unwrap().latest.as_deref(), Some("1.0.0"));
        assert!(
            shared
                .get_stale(&FileType::Cargo.cache_key("serde"))
                .await
                .is_none()
        );
    }

    /// The one cache of this user, holding a crates.io row for `serde`.
    async fn shared_cache_with_crates_io_row(latest: &str) -> Arc<HybridCache> {
        let shared = Arc::new(HybridCache::in_memory());
        let crates_io_info = VersionInfo {
            latest: Some(latest.to_string()),
            ..Default::default()
        };
        shared
            .insert_many(vec![(
                FileType::Cargo.cache_key("serde"),
                crates_io_info,
                std::time::Instant::now(),
            )])
            .await;
        shared
    }

    #[tokio::test]
    async fn unconfigured_cargo_registry_shares_nothing_with_a_project_configuring_it() {
        // Given a crates.io row, and a project that does not configure the registry "corp"
        let shared = shared_cache_with_crates_io_row("9.9.9").await;
        let (fallback, _fallback_socket) = cargo_project(&shared, serde_json::json!({})).await;
        let registry = sparse_registry_serving("1.0.0").await;
        let (configured, _configured_socket) = cargo_project(
            &shared,
            serde_json::json!({ "corp": { "index_url": registry.uri() } }),
        )
        .await;

        // When both look up a crate of that registry
        let fallback_info = fallback
            .inner()
            .get_version_info(FileType::Cargo, "serde", Some("corp"))
            .await;
        let configured_info = configured
            .inner()
            .get_version_info(FileType::Cargo, "serde", Some("corp"))
            .await;

        // Then the fallback reads the crates.io row, and the other project its own registry
        assert_eq!(fallback_info.unwrap().latest.as_deref(), Some("9.9.9"));
        assert_eq!(configured_info.unwrap().latest.as_deref(), Some("1.0.0"));
    }

    #[tokio::test]
    async fn blank_index_url_never_falls_back_to_crates_io() {
        for index_url in ["", " ", "/"] {
            // Given a crates.io row, and a project declaring "corp" without a usable URL
            let shared = shared_cache_with_crates_io_row("9.9.9").await;
            let (project, _socket) = cargo_project(
                &shared,
                serde_json::json!({ "corp": { "index_url": index_url } }),
            )
            .await;
            let backend = project.inner();

            // When it looks up a crate of that registry
            let info = backend
                .get_version_info(FileType::Cargo, "serde", Some("corp"))
                .await;
            let fetched = backend
                .create_processing_context()
                .await
                .fetch_version_info(FileType::Cargo, "serde", Some("corp"))
                .await;

            // Then it builds no client, sees no public row, and stops before any request
            assert!(backend.cargo_custom_registries.is_empty());
            assert!(info.is_none());
            let error = fetched.expect_err("the fetch must be refused");
            assert!(error.to_string().contains("no usable index_url"));
        }
    }

    #[tokio::test]
    async fn projects_with_different_npm_registries_do_not_read_each_others_rows() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        async fn registry_serving(version: &str) -> MockServer {
            let registry = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/lodash"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "dist-tags": { "latest": version },
                    "versions": { version: {} }
                })))
                .mount(&registry)
                .await;
            registry
        }

        // Given two projects with their own registry and the one cache of this user
        let shared = Arc::new(HybridCache::in_memory());
        let (first_registry, second_registry) = (
            registry_serving("1.0.0").await,
            registry_serving("2.0.0").await,
        );
        let (first, _first_socket) = project_sharing(&shared, |config| {
            config.registries.npm.url = Some(first_registry.uri());
        });
        let (second, _second_socket) = project_sharing(&shared, |config| {
            config.registries.npm.url = Some(second_registry.uri());
        });

        // When both look up the same package
        let first_info = first
            .inner()
            .get_version_info(FileType::Npm, "lodash", None)
            .await;
        let second_info = second
            .inner()
            .get_version_info(FileType::Npm, "lodash", None)
            .await;

        // Then each one sees what its own registry answered, and the public key stays empty
        assert_eq!(first_info.unwrap().latest.as_deref(), Some("1.0.0"));
        assert_eq!(second_info.unwrap().latest.as_deref(), Some("2.0.0"));
        assert!(
            shared
                .get_stale(&FileType::Npm.cache_key("lodash"))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn npm_hint_commands_apply_versioned_edits_and_reject_invalid_updates() {
        use futures::{SinkExt, future::poll_fn};
        use serde_json::{Value, json};
        use tower_lsp::jsonrpc::{Request, Response};
        use tower_service::Service;

        let (mut service, socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let (mut requests, mut responses) = socket.split();
        let (seen, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let (answer, mut answers) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(request) = requests.next().await {
                let Some(id) = request.id().cloned() else {
                    continue;
                };
                let result = if request.method() == "workspace/applyEdit" {
                    seen.send(request).unwrap();
                    let applied: bool = answers.recv().await.unwrap();
                    json!({"applied": applied})
                } else {
                    Value::Null
                };
                responses.send(Response::from_ok(id, result)).await.unwrap();
            }
        });
        let initialize = Request::build("initialize")
            .params(json!({
                "capabilities": {"workspace": {"applyEdit": true}},
                "initializationOptions": {
                    "inlay_hints": {"show_version_breakdown": true},
                    "diagnostics": {"inline": "off"},
                    "advisory_cache": {"enabled": false},
                    "security": {"enabled": false}
                }
            }))
            .id(1)
            .finish();
        poll_fn(|cx| service.poll_ready(cx)).await.unwrap();
        service.call(initialize).await.unwrap();
        let backend = service.inner();

        let uri = Url::parse("file:///example/package.json").unwrap();
        let text =
            r#"{"note":"🐈","dependencies":{"pkg":"~1.2.3"},"devDependencies":{"pkg":"^1.2.3"}}"#;
        let document = VersionedTextDocumentIdentifier::new(uri.clone(), 1);
        let info = VersionInfo {
            latest: Some("3.0.0".into()),
            deprecated: true,
            versions: ["1.2.6", "1.4.0", "2.1.0", "3.0.0"]
                .map(String::from)
                .to_vec(),
            ..Default::default()
        };
        backend
            .version_cache
            .insert(FileType::Npm.cache_key("pkg"), info)
            .await;
        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem::new(uri.clone(), "json".into(), 1, text.into()),
            })
            .await;

        let hints = backend
            .inlay_hint(InlayHintParams {
                text_document: TextDocumentIdentifier::new(uri.clone()),
                range: Range::new(Position::new(0, 0), Position::new(1, 0)),
                work_done_progress_params: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hints.len(), 2);
        let mut updates = Vec::new();
        for hint in hints {
            let InlayHintLabel::LabelParts(parts) = hint.label else {
                panic!("expected clickable version labels");
            };
            assert_eq!(parts[0].value, " ", "off hides the warning marker");
            let commands: Vec<_> = parts.into_iter().filter_map(|p| p.command).collect();
            assert_eq!(commands.len(), 4);
            let command = commands.last().unwrap();
            assert_eq!(command.command, UPDATE_NPM);
            let arg = command.arguments.as_ref().unwrap()[0].clone();
            let update: NpmUpdate = serde_json::from_value(arg.clone()).unwrap();
            assert_eq!(update.document, document);
            let applied = update.original.starts_with('~');
            answer.send(applied).unwrap();
            let execute = |args| {
                backend.execute_command(ExecuteCommandParams {
                    command: UPDATE_NPM.into(),
                    arguments: args,
                    work_done_progress_params: Default::default(),
                })
            };
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(3), execute(vec![arg.clone()]))
                    .await
                    .unwrap()
                    .unwrap(),
                Some(Value::Bool(applied))
            );

            let request = observed.try_recv().unwrap();
            let params: ApplyWorkspaceEditParams =
                serde_json::from_value(request.params().unwrap().clone()).unwrap();
            let Some(DocumentChanges::Edits(changes)) = params.edit.document_changes else {
                panic!("expected versioned workspace edit");
            };
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].text_document.uri, uri);
            assert_eq!(changes[0].text_document.version, Some(1));
            let [OneOf::Left(edit)] = changes[0].edits.as_slice() else {
                panic!("expected exactly one text edit");
            };
            let prefix = if applied { "~" } else { "^" };
            assert_eq!(edit.new_text, format!("{prefix}1.2.6"));
            let original = format!("{prefix}1.2.3");
            let start = text.split_once(&original).unwrap().0.encode_utf16().count() as u32;
            assert_eq!(
                edit.range,
                Range::new(Position::new(0, start), Position::new(0, start + 6))
            );
            updates.push(arg);
        }
        let execute = |args| async {
            tokio::time::timeout(
                Duration::from_secs(3),
                backend.execute_command(ExecuteCommandParams {
                    command: UPDATE_NPM.into(),
                    arguments: args,
                    work_done_progress_params: Default::default(),
                }),
            )
            .await
            .expect("rejected updates must not wait for the editor")
        };
        for (field, invalid) in [
            ("name", json!("other")),
            ("original", json!("~1.2.4")),
            ("start", json!({"line": 0, "character": 0})),
            ("target", json!("2.0.0-rc.1")),
            ("target", json!("1.1.0")),
        ] {
            let mut arg = updates[0].clone();
            arg[field] = invalid;
            assert_eq!(
                execute(vec![arg]).await.unwrap(),
                Some(json!(false)),
                "{field}"
            );
        }
        assert_eq!(execute(vec![]).await.unwrap(), Some(json!(false)));
        assert_eq!(
            execute(vec![json!({"target": "invalid"})]).await.unwrap(),
            Some(json!(false))
        );

        backend
            .did_change(DidChangeTextDocumentParams {
                text_document: VersionedTextDocumentIdentifier::new(uri.clone(), 2),
                content_changes: vec![full_text_change(&text.replace("~1.2.3", "~1.2.6"))],
            })
            .await;
        assert_eq!(
            execute(vec![updates.remove(0)]).await.unwrap(),
            Some(json!(false))
        );
        backend
            .did_close(DidCloseTextDocumentParams {
                text_document: TextDocumentIdentifier::new(uri.clone()),
            })
            .await;
        assert!(!backend.open_buffers.contains_key(&uri));
        assert!(
            observed.try_recv().is_err(),
            "rejected updates must not request edits"
        );
    }

    #[tokio::test]
    async fn pnpm_workspace_keeps_plain_hints_and_disabled_breakdown_drops_snapshots() {
        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();
        {
            let mut config = backend.config.write().unwrap();
            config.inlay_hints.show_version_breakdown = true;
            config.security.enabled = false;
        }
        backend
            .version_cache
            .insert(
                FileType::Npm.cache_key("pkg"),
                VersionInfo {
                    latest: Some("2.0.0".into()),
                    versions: vec!["1.2.3".into(), "2.0.0".into()],
                    ..Default::default()
                },
            )
            .await;

        let workspace = Url::parse("file:///example/pnpm-workspace.yaml").unwrap();
        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem::new(
                    workspace.clone(),
                    "yaml".into(),
                    1,
                    "catalog:\n  pkg: ^1.2.0\n".into(),
                ),
            })
            .await;
        let hints = backend
            .inlay_hint(InlayHintParams {
                text_document: TextDocumentIdentifier::new(workspace.clone()),
                range: Range::new(Position::new(0, 0), Position::new(8, 0)),
                work_done_progress_params: Default::default(),
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hints.len(), 1);
        assert!(
            matches!(hints[0].label, InlayHintLabel::String(ref label) if label == " -> 2.0.0")
        );
        assert!(!backend.open_buffers.contains_key(&workspace));

        backend
            .config
            .write()
            .unwrap()
            .inlay_hints
            .show_version_breakdown = false;
        let manifest = Url::parse("file:///example/package.json").unwrap();
        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem::new(
                    manifest.clone(),
                    "json".into(),
                    1,
                    r#"{"dependencies":{"pkg":"^1.2.0"}}"#.into(),
                ),
            })
            .await;
        assert!(!backend.open_buffers.contains_key(&manifest));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inlay_hints_hide_up_to_date_packages_when_show_up_to_date_is_false() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/lodash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "dist-tags": { "latest": "4.17.21" },
                "versions": { "4.17.21": {} }
            })))
            .mount(&registry)
            .await;
        Mock::given(method("GET"))
            .and(path("/axios"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "dist-tags": { "latest": "1.7.0" },
                "versions": { "1.6.0": {}, "1.7.0": {} }
            })))
            .mount(&registry)
            .await;

        let (service, _socket) = tower_lsp::LspService::new(DepsyBackend::in_memory);
        let backend = service.inner();

        backend
            .initialize(InitializeParams {
                initialization_options: Some(serde_json::json!({
                    "inlay_hints": { "show_up_to_date": false },
                    "advisory_cache": { "enabled": false },
                    "security": { "enabled": false }
                })),
                ..Default::default()
            })
            .await
            .unwrap();
        use_npm_registry(backend, &registry).await;

        let dir = tempfile::tempdir().unwrap();
        let uri = Url::from_file_path(dir.path().join("package.json")).unwrap();
        let manifest = r#"{
  "dependencies": {
    "lodash": "4.17.21",
    "axios": "1.6.0"
  }
}"#;
        backend
            .create_processing_context()
            .await
            .process_document(&uri, manifest)
            .await;

        let hints = backend
            .inlay_hint(InlayHintParams {
                text_document: TextDocumentIdentifier { uri },
                range: Range::new(Position::new(0, 0), Position::new(10, 0)),
                work_done_progress_params: Default::default(),
            })
            .await
            .unwrap()
            .unwrap_or_default();

        fn hint_label(hint: &InlayHint) -> &str {
            match &hint.label {
                InlayHintLabel::String(s) => s.as_str(),
                other => panic!("expected string label, got: {other:?}"),
            }
        }

        assert_eq!(
            hints.len(),
            1,
            "expected only the outdated dependency hint, got: {hints:?}"
        );
        assert_eq!(hints[0].position.line, 3);
        assert_eq!(hint_label(&hints[0]), " -> 1.7.0");

        // Default configuration (show_up_to_date omitted -> true) keeps both hints
        let (default_service, _default_socket) =
            tower_lsp::LspService::new(DepsyBackend::in_memory);
        let default_backend = default_service.inner();
        default_backend
            .initialize(InitializeParams {
                initialization_options: Some(serde_json::json!({
                    "advisory_cache": { "enabled": false },
                    "security": { "enabled": false }
                })),
                ..Default::default()
            })
            .await
            .unwrap();
        use_npm_registry(default_backend, &registry).await;

        let default_uri = Url::from_file_path(dir.path().join("package.json")).unwrap();
        default_backend
            .create_processing_context()
            .await
            .process_document(&default_uri, manifest)
            .await;

        let mut default_hints = default_backend
            .inlay_hint(InlayHintParams {
                text_document: TextDocumentIdentifier { uri: default_uri },
                range: Range::new(Position::new(0, 0), Position::new(10, 0)),
                work_done_progress_params: Default::default(),
            })
            .await
            .unwrap()
            .unwrap_or_default();
        default_hints.sort_by_key(|h| h.position.line);

        assert_eq!(default_hints.len(), 2, "{default_hints:?}");
        assert_eq!(default_hints[0].position.line, 2);
        assert_eq!(hint_label(&default_hints[0]), " ✓");
        assert_eq!(default_hints[1].position.line, 3);
        assert_eq!(hint_label(&default_hints[1]), " -> 1.7.0");
    }
}
