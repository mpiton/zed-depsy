//! Cache layer for package version information
//!
//! This module provides traits and implementations for caching package
//! metadata. The cache layer uses a trait hierarchy:
//!
//! - **ReadCache**: For read-only cache operations
//! - **WriteCache**: Extends ReadCache with write operations
//!
//! This separation allows for:
//! - Read-only cache views for providers that don't need to write
//! - Dependency injection with minimal interface requirements
//! - Clear separation of concerns

use std::fmt::Display;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;

use crate::registries::VersionInfo;

pub mod advisory;
pub mod sqlite;
pub(crate) mod sqlite_manager;

pub use advisory::{
    ADVISORY_CLEANUP_INTERVAL, AdvisoryCacheStats, AdvisoryKind, AdvisoryReadCache,
    AdvisoryWriteCache, CachedAdvisory, DEFAULT_ADVISORY_TTL, HybridAdvisoryCache,
    MemoryAdvisoryCache, NullAdvisoryCache,
};
pub use sqlite::SqliteCache;
use sqlite::StoredRow;

/// Trait for read-only cache operations
///
/// This trait defines the minimal interface for reading cached values.
/// Implementations can provide additional write operations via the
/// [`WriteCache`] trait.
///
/// Note: `async_fn_in_trait` is allowed because this trait is internal and
/// already bounds `Send + Sync`. Pattern matches `crate::registries::Registry`.
#[allow(async_fn_in_trait)]
pub trait ReadCache: Send + Sync {
    /// Get a value from the cache.
    ///
    /// Returns `None` if the key doesn't exist or the entry is expired.
    async fn get(&self, key: &str) -> Option<VersionInfo>;

    /// Check if a key exists in the cache (without fetching the value).
    async fn contains(&self, key: &str) -> bool {
        self.get(key).await.is_some()
    }

    /// Get a value even if it is past its TTL, as long as the cache still keeps it
    async fn get_stale(&self, key: &str) -> Option<VersionInfo>;
}

/// Trait for writeable cache operations
///
/// This trait extends [`ReadCache`] with the ability to insert and update
/// cache entries. Caches that support both read and write operations should
/// implement this trait.
#[allow(async_fn_in_trait)]
pub trait WriteCache: ReadCache {
    /// Insert a value into the cache.
    ///
    /// If a value with the same key already exists, it will be overwritten.
    /// The value counts as fetched now, so it replaces any value already there.
    /// A registry response goes through [`HybridCache::insert_many`] with its fetch start instead, so a slow response cannot replace a newer one
    async fn insert(&self, key: String, value: VersionInfo);

    /// Remove a value from the cache.
    async fn remove(&self, key: &str);

    /// Clear all entries from the cache.
    async fn clear(&self);
}

impl<T: ReadCache> ReadCache for Arc<T> {
    async fn get(&self, key: &str) -> Option<VersionInfo> {
        (**self).get(key).await
    }

    async fn contains(&self, key: &str) -> bool {
        (**self).contains(key).await
    }

    async fn get_stale(&self, key: &str) -> Option<VersionInfo> {
        (**self).get_stale(key).await
    }
}

impl<T: WriteCache> WriteCache for Arc<T> {
    async fn insert(&self, key: String, value: VersionInfo) {
        (**self).insert(key, value).await
    }

    async fn remove(&self, key: &str) {
        (**self).remove(key).await
    }

    async fn clear(&self) {
        (**self).clear().await
    }
}

/// Default TTL for cache entries (1 hour)
const DEFAULT_TTL: Duration = Duration::from_secs(3600);
/// How long an entry is kept after its TTL, served as stale until it is refetched (7 days)
pub(crate) const STALE_FOR: Duration = Duration::from_hours(7 * 24);
/// Longest TTL a cache entry can have (10 years)
///
/// The SQLite layer compares timestamps as `i64` nanoseconds, so `inserted_at + ttl` has to fit.
pub(crate) const MAX_TTL: Duration = Duration::from_hours(10 * 365 * 24);

/// Cache entry with expiration
#[derive(Debug, Clone)]
struct CacheEntry {
    data: VersionInfo,
    inserted_at: Instant,
    ttl: Duration,
}

impl CacheEntry {
    fn is_expired(&self) -> bool {
        self.inserted_at.elapsed() > self.ttl
    }
    /// Past its TTL and past the window in which it is still served as stale
    fn is_evictable(&self, stale_for: Duration) -> bool {
        self.inserted_at.elapsed() > self.ttl + stale_for
    }
}

/// In-memory cache using DashMap for thread-safety
#[derive(Clone)]
pub struct MemoryCache {
    entries: Arc<DashMap<String, CacheEntry>>,
    /// TTL in milliseconds of the entries inserted from now on, shared between clones
    ttl_ms: Arc<AtomicU64>,
    /// How long an expired entry is still kept for [`ReadCache::get_stale`]
    stale_for: Duration,
}

/// `ttl` in milliseconds, saturating at what the cache can store
fn ttl_millis(ttl: Duration) -> u64 {
    u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX)
}

impl Default for MemoryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryCache {
    /// Create a new cache with default TTL
    pub fn new() -> Self {
        Self::with_stale_window(STALE_FOR)
    }

    /// Create a new cache with default TTL that keeps expired entries for `stale_for`
    fn with_stale_window(stale_for: Duration) -> Self {
        Self {
            entries: Arc::new(DashMap::new()),
            ttl_ms: Arc::new(AtomicU64::new(ttl_millis(DEFAULT_TTL))),
            stale_for,
        }
    }

    /// Set the TTL of the entries inserted from now on
    ///
    /// Each entry keeps the TTL it was inserted with, so existing entries are unaffected.
    pub fn set_ttl(&self, ttl: Duration) {
        self.ttl_ms.store(ttl_millis(ttl), Ordering::Relaxed);
    }

    /// TTL of the entries inserted from now on
    fn ttl(&self) -> Duration {
        Duration::from_millis(self.ttl_ms.load(Ordering::Relaxed))
    }
}

impl ReadCache for MemoryCache {
    async fn get(&self, key: &str) -> Option<VersionInfo> {
        self.entries.get(key).and_then(|entry| {
            if entry.is_expired() {
                None
            } else {
                Some(entry.data.clone())
            }
        })
    }

    async fn contains(&self, key: &str) -> bool {
        // No clone: `VersionInfo` carries every published version of the package
        self.entries
            .get(key)
            .is_some_and(|entry| !entry.is_expired())
    }

    async fn get_stale(&self, key: &str) -> Option<VersionInfo> {
        self.entries
            .get(key)
            .filter(|entry| !entry.is_evictable(self.stale_for))
            .map(|entry| entry.data.clone())
    }
}

impl WriteCache for MemoryCache {
    async fn insert(&self, key: String, value: VersionInfo) {
        self.insert_at(key, value, Instant::now(), self.ttl());
    }

    async fn remove(&self, key: &str) {
        self.entries.remove(key);
    }

    async fn clear(&self) {
        self.entries.clear();
    }
}

impl MemoryCache {
    /// Stores `value` as fetched at `fetched_at`, unless the entry holds data fetched later
    ///
    /// `ttl` runs from `fetched_at`
    fn insert_at(&self, key: String, value: VersionInfo, fetched_at: Instant, ttl: Duration) {
        use dashmap::mapref::entry::Entry;

        let entry = CacheEntry {
            data: value,
            inserted_at: fetched_at,
            ttl,
        };
        match self.entries.entry(key) {
            Entry::Occupied(mut current) => {
                if current.get().inserted_at <= fetched_at {
                    current.insert(entry);
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(entry);
            }
        }
    }

    /// Remove the entries that are past their TTL and past the stale window
    ///
    /// Returns the number of entries removed.
    pub fn cleanup_expired(&self) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| !entry.is_evictable(self.stale_for));
        let removed = before - self.entries.len();
        if removed > 0 {
            tracing::debug!(
                "Cleaned up {} expired cache entries ({} remaining)",
                removed,
                self.entries.len()
            );
        }
        removed
    }

    /// Get statistics about the cache contents
    ///
    /// Returns counts of total, expired, and valid entries.
    pub fn stats(&self) -> CacheStats {
        let total = self.entries.len();
        let expired = self.entries.iter().filter(|e| e.is_expired()).count();
        CacheStats {
            total_entries: total,
            expired_entries: expired,
            valid_entries: total.saturating_sub(expired),
        }
    }

    /// Get the number of entries in the cache (including expired)
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if the cache is empty
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Create a new cache with custom TTL that drops entries at expiry (no stale window)
    #[cfg(test)]
    pub fn with_ttl(ttl: Duration) -> Self {
        Self::with_ttl_and_stale(ttl, Duration::ZERO)
    }

    #[cfg(test)]
    pub fn with_ttl_and_stale(ttl: Duration, stale_for: Duration) -> Self {
        Self {
            entries: Arc::new(DashMap::new()),
            ttl_ms: Arc::new(AtomicU64::new(ttl_millis(ttl))),
            stale_for,
        }
    }
}

/// Statistics about cache contents
#[derive(Debug, Clone)]
pub struct CacheStats {
    /// Total number of entries in the cache
    pub total_entries: usize,
    /// Number of expired entries
    pub expired_entries: usize,
    /// Number of valid (non-expired) entries
    pub valid_entries: usize,
}

impl Display for CacheStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CacheStats {{ total: {}, expired: {}, valid: {} }}",
            self.total_entries, self.expired_entries, self.valid_entries
        )
    }
}

/// Hybrid cache that uses memory for fast access and SQLite for persistence
pub struct HybridCache {
    memory: MemoryCache,
    sqlite: Option<Arc<SqliteCache>>,
}

impl Default for HybridCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Cleanup interval for background task (30 minutes)
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30 * 60);

impl HybridCache {
    /// Create a new hybrid cache
    pub fn new() -> Self {
        let sqlite = match SqliteCache::new() {
            Ok(cache) => {
                tracing::info!("SQLite cache initialized");
                Some(Arc::new(cache))
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to initialize SQLite cache, using memory only: {}",
                    e
                );
                None
            }
        };

        // With a disk layer, stale reads go there: memory drops entries at their TTL
        let memory = MemoryCache::with_stale_window(if sqlite.is_some() {
            Duration::ZERO
        } else {
            STALE_FOR
        });
        Self::spawn_cleanup_task(memory.clone(), sqlite.clone());

        Self { memory, sqlite }
    }

    /// Set the TTL of the entries written from now on, in both layers
    ///
    /// The cache is built and shared before the client settings arrive in `initialize`, hence a setter
    /// rather than a constructor parameter. A disk row lasts for the shorter of the TTL it was written with
    /// and this one, see [`SqliteCache::set_ttl`].
    pub fn set_ttl(&self, ttl: Duration) {
        self.memory.set_ttl(ttl);
        if let Some(ref sqlite) = self.sqlite {
            sqlite.set_ttl(ttl);
        }
    }

    /// TTL of the entries written from now on
    #[cfg(test)]
    pub fn ttl(&self) -> Duration {
        self.memory.ttl()
    }

    /// Create a hybrid cache whose persistent layer is an in-memory SQLite database
    ///
    /// Nothing is read from or written to the user's cache directory, and no cleanup task is spawned
    #[cfg(test)]
    pub fn in_memory() -> Self {
        Self {
            memory: MemoryCache::with_stale_window(Duration::ZERO),
            sqlite: Some(Arc::new(
                SqliteCache::in_memory().expect("in-memory SQLite cache"),
            )),
        }
    }

    /// Spawn a background task that periodically removes entries past their stale window
    fn spawn_cleanup_task(memory: MemoryCache, sqlite: Option<Arc<SqliteCache>>) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
            interval.tick().await; // Skip immediate first tick

            loop {
                interval.tick().await;

                let stats = memory.stats();
                let removed = memory.cleanup_expired();
                if removed > 0 {
                    tracing::info!(
                        "Background cleanup: removed {} evictable entries from memory cache (was: {})",
                        removed,
                        stats
                    );
                }

                if let Some(ref sqlite) = sqlite {
                    match sqlite.cleanup_expired().await {
                        Ok(rows) if rows > 0 => {
                            tracing::info!(
                                "Background cleanup: removed {} evictable entries from SQLite cache",
                                rows
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::error!(
                                "Background cleanup: SQLite cleanup_expired failed: {err}"
                            );
                        }
                    }
                }
            }
        });
    }

    /// Copies a fresh disk row to memory, with its age and TTL so it expires when the row does
    ///
    /// A row older than this process's monotonic clock can reach is served from disk instead
    fn promote(&self, key: &str, row: &StoredRow) {
        if let Some(fetched_at) = Instant::now().checked_sub(row.age) {
            self.memory
                .insert_at(key.to_string(), row.value.clone(), fetched_at, row.ttl);
        }
    }

    /// Insert several values, each with the time its fetch started
    ///
    /// A value does not replace one whose fetch started later, so a slow response cannot put
    /// older registry data back. The values are written on disk in one transaction, retried once
    /// if it fails since another window may hold the write lock; if that fails too they stay in
    /// memory only, for their TTL
    pub async fn insert_many(&self, entries: Vec<(String, VersionInfo, Instant)>) {
        let Some(ref sqlite) = self.sqlite else {
            for (key, value, fetched_at) in entries {
                self.memory
                    .insert_at(key, value, fetched_at, self.memory.ttl());
            }
            return;
        };
        let (now, wall_now) = (Instant::now(), std::time::SystemTime::now());
        let rows = || {
            entries
                .iter()
                .map(|(key, value, fetched_at)| {
                    let fetched_at = wall_now
                        .checked_sub(now.saturating_duration_since(*fetched_at))
                        .unwrap_or(wall_now);
                    (key.clone(), value.clone(), fetched_at)
                })
                .collect::<Vec<_>>()
        };

        let written = match sqlite.insert_batch(rows()).await {
            Ok(superseded) => Ok(superseded),
            Err(err) => {
                tracing::debug!("SQLite cache batch insert failed, retrying: {err}");
                sqlite.insert_batch(rows()).await
            }
        };
        let superseded = written.unwrap_or_else(|err| {
            tracing::warn!("SQLite cache batch insert failed: {err}");
            Vec::new()
        });
        for (key, value, fetched_at) in entries {
            if superseded.contains(&key) {
                // Dropped so the next read loads the newer row with its age
                self.memory.remove(&key).await;
            } else {
                self.memory
                    .insert_at(key, value, fetched_at, self.memory.ttl());
            }
        }
    }

    /// Applies `change` to the value of `key` in both layers, without making it look newer
    ///
    /// Does nothing when the key is not cached. If the disk write fails, the change stays in
    /// memory only
    pub async fn update(
        &self,
        key: &str,
        change: impl Fn(&mut VersionInfo) + Clone + Send + 'static,
    ) {
        // Disk first: a read that promotes the old row meanwhile is then corrected below
        if let Some(ref sqlite) = self.sqlite
            && let Err(err) = sqlite.update(key, change.clone()).await
        {
            tracing::warn!("SQLite cache update of '{key}' failed: {err}");
        }
        if let Some(mut entry) = self.memory.entries.get_mut(key) {
            change(&mut entry.data);
        }
    }
}

impl ReadCache for HybridCache {
    async fn get(&self, key: &str) -> Option<VersionInfo> {
        // Fast path: check memory cache first
        if let Some(value) = self.memory.get(key).await {
            return Some(value);
        }

        // Slow path: check SQLite cache
        if let Some(ref sqlite) = self.sqlite
            && let Some(row) = sqlite.read(key, false).await
        {
            // Populate memory cache for future fast access
            self.promote(key, &row);
            return Some(row.value);
        }

        None
    }

    async fn contains(&self, key: &str) -> bool {
        // Memory hit: no clone; Miss: go through `get` so a row that only exists on disk is loaded once
        // and promoted for the lookups that follow
        self.memory.contains(key).await || self.get(key).await.is_some()
    }

    async fn get_stale(&self, key: &str) -> Option<VersionInfo> {
        // Fast path: a fresh entry in memory needs no disk read
        if let Some(value) = self.memory.get(key).await {
            return Some(value);
        }
        let Some(ref sqlite) = self.sqlite else {
            return self.memory.get_stale(key).await;
        };
        let row = sqlite.read(key, true).await?;
        // A stale row is not promoted: it must not come back looking fresh
        if row.fresh {
            self.promote(key, &row);
        }
        Some(row.value)
    }
}

impl WriteCache for HybridCache {
    async fn insert(&self, key: String, value: VersionInfo) {
        self.memory.insert(key.clone(), value.clone()).await;
        if let Some(ref sqlite) = self.sqlite {
            sqlite.insert(key, value).await;
        }
    }

    async fn remove(&self, key: &str) {
        self.memory.remove(key).await;
        if let Some(ref sqlite) = self.sqlite {
            sqlite.remove(key).await;
        }
    }

    async fn clear(&self) {
        self.memory.clear().await;
        if let Some(ref sqlite) = self.sqlite {
            sqlite.clear().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_version_info() -> VersionInfo {
        VersionInfo {
            latest: Some("1.0.0".to_string()),
            latest_prerelease: None,
            versions: vec!["1.0.0".to_string()],
            description: None,
            homepage: None,
            repository: None,
            license: None,
            vulnerabilities: vec![],
            deprecated: false,
            yanked: false,
            yanked_versions: vec![],
            release_dates: Default::default(),
            transitive_vulnerabilities: vec![],
            deprecated_versions: vec![],
        }
    }

    #[tokio::test]
    async fn test_memory_cache_cleanup_expired() {
        let cache = MemoryCache::with_ttl(Duration::from_millis(10));

        cache
            .insert("key1".to_string(), create_test_version_info())
            .await;
        cache
            .insert("key2".to_string(), create_test_version_info())
            .await;

        assert_eq!(cache.len(), 2);

        // Wait for entries to expire
        std::thread::sleep(Duration::from_millis(20));

        let removed = cache.cleanup_expired();
        assert_eq!(removed, 2);
        assert_eq!(cache.len(), 0);
    }

    #[tokio::test]
    async fn test_memory_cache_cleanup_partial() {
        let cache = MemoryCache::with_ttl(Duration::from_millis(200));

        cache
            .insert("key1".to_string(), create_test_version_info())
            .await;

        // Wait for first entry to almost expire
        std::thread::sleep(Duration::from_millis(150));

        // Insert second entry
        cache
            .insert("key2".to_string(), create_test_version_info())
            .await;

        // Wait for first to expire but not second
        std::thread::sleep(Duration::from_millis(100));

        let removed = cache.cleanup_expired();
        assert_eq!(removed, 1);
        assert_eq!(cache.len(), 1);
        assert!(cache.get("key2").await.is_some());
    }

    #[tokio::test]
    async fn test_memory_cache_stats() {
        let cache = MemoryCache::with_ttl(Duration::from_millis(100));

        cache
            .insert("key1".to_string(), create_test_version_info())
            .await;
        cache
            .insert("key2".to_string(), create_test_version_info())
            .await;

        let stats = cache.stats();
        assert_eq!(stats.total_entries, 2);
        assert_eq!(stats.expired_entries, 0);
        assert_eq!(stats.valid_entries, 2);

        // Wait for expiration
        std::thread::sleep(Duration::from_millis(150));

        let stats = cache.stats();
        assert_eq!(stats.total_entries, 2);
        assert_eq!(stats.expired_entries, 2);
        assert_eq!(stats.valid_entries, 0);
    }

    #[test]
    fn test_cache_stats_display() {
        let stats = CacheStats {
            total_entries: 10,
            expired_entries: 3,
            valid_entries: 7,
        };
        let display = stats.to_string();
        assert!(display.contains("total: 10"));
        assert!(display.contains("expired: 3"));
        assert!(display.contains("valid: 7"));
    }

    #[tokio::test]
    async fn test_memory_cache_is_empty() {
        let cache = MemoryCache::with_ttl(Duration::from_secs(60));
        assert!(cache.is_empty());
        cache
            .insert("key".to_string(), create_test_version_info())
            .await;
        assert!(!cache.is_empty());
    }

    #[tokio::test]
    async fn test_read_cache_contains() {
        async fn assert_contains_via_trait<C: ReadCache>(cache: &C, key: &str) -> bool {
            cache.contains(key).await
        }

        let cache = MemoryCache::new();
        assert!(!assert_contains_via_trait(&cache, "key").await);

        cache
            .insert("key".to_string(), create_test_version_info())
            .await;
        assert!(assert_contains_via_trait(&cache, "key").await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_contains_finds_a_disk_only_entry_and_promotes_it() {
        // Given an entry present in the SQLite layer only, as after a restart
        let cache = HybridCache::in_memory();
        let sqlite = cache.sqlite.as_ref().expect("in-memory SQLite layer");
        sqlite
            .insert("key".to_string(), create_test_version_info())
            .await;
        assert!(!cache.memory.contains("key").await);

        // When `contains` is asked for it
        // Then it is found, and promoted so the lookups that follow stay in memory
        assert!(cache.contains("key").await);
        assert!(cache.memory.contains("key").await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_contains_misses_an_unknown_key() {
        let cache = HybridCache::in_memory();

        assert!(!cache.contains("key").await);
        assert!(!cache.memory.contains("key").await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_set_ttl_expires_new_entries_in_both_layers() {
        // Given a TTL shorter than the default
        let cache = HybridCache::in_memory();
        cache.set_ttl(Duration::from_secs(60));

        // When one entry is written within it and another one past it
        cache
            .insert_many(vec![
                (
                    "within".to_string(),
                    create_test_version_info(),
                    Instant::now() - Duration::from_secs(30),
                ),
                (
                    "past".to_string(),
                    create_test_version_info(),
                    Instant::now() - Duration::from_secs(90),
                ),
            ])
            .await;

        // Then both layers serve the first one and neither serves the other
        let sqlite = cache.sqlite.as_ref().expect("in-memory SQLite layer");
        assert!(cache.memory.get("within").await.is_some());
        assert!(sqlite.get("within").await.is_some());
        assert!(cache.memory.get("past").await.is_none());
        assert!(sqlite.get("past").await.is_none());
        assert!(cache.get("past").await.is_none());
    }

    /// Hybrid cache holding one row on disk only, written `age` ago with `written_ttl`
    async fn hybrid_with_disk_row(written_ttl: Duration, age: Duration) -> HybridCache {
        let cache = HybridCache::in_memory();
        cache.set_ttl(written_ttl);
        cache
            .insert_many(vec![(
                "key".to_string(),
                create_test_version_info(),
                Instant::now() - age,
            )])
            .await;
        cache.memory.remove("key").await;
        cache
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn promoted_row_keeps_its_ttl_after_the_ttl_is_raised() {
        let written_ttl = Duration::from_secs(600);
        let cache = hybrid_with_disk_row(written_ttl, Duration::from_secs(30)).await;

        cache.set_ttl(Duration::from_secs(86400));
        assert!(cache.get("key").await.is_some());

        let entry = cache.memory.entries.get("key").unwrap();
        assert_eq!(entry.ttl, written_ttl);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn promoted_row_takes_a_ttl_lower_than_the_one_it_was_written_with() {
        let cache = hybrid_with_disk_row(Duration::from_secs(3600), Duration::from_secs(30)).await;

        let lowered_ttl = Duration::from_secs(60);
        cache.set_ttl(lowered_ttl);
        assert!(cache.get("key").await.is_some());

        let entry = cache.memory.entries.get("key").unwrap();
        assert_eq!(entry.ttl, lowered_ttl);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn row_past_a_lowered_ttl_is_stale_for_this_project() {
        // Given a row another project wrote with a long TTL
        let cache = hybrid_with_disk_row(MAX_TTL, Duration::from_secs(90)).await;

        // When this project reads it with a TTL the row has outlived
        cache.set_ttl(Duration::from_secs(60));

        // Then it is stale here, whichever way it is looked up
        let sqlite = cache.sqlite.as_ref().expect("in-memory SQLite layer");
        assert!(!sqlite.contains("key").await);
        assert!(cache.get("key").await.is_none());
        assert!(!cache.contains("key").await);
        assert!(cache.get_stale("key").await.is_some());
        assert!(!cache.memory.contains("key").await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_window_runs_from_the_lowered_ttl() {
        let cache = hybrid_with_test_windows();
        cache.set_ttl(MAX_TTL);
        cache
            .insert_many(vec![(
                "key".to_string(),
                create_test_version_info(),
                Instant::now() - EVICTABLE_AGE,
            )])
            .await;
        cache.memory.remove("key").await;

        cache.set_ttl(TEST_WINDOW);

        assert!(cache.get_stale("key").await.is_none());
    }

    #[tokio::test]
    async fn memory_set_ttl_applies_to_new_entries_only() {
        // Given an entry inserted with a TTL about to end
        let cache = MemoryCache::with_ttl(Duration::from_millis(20));
        cache
            .insert("old".to_string(), create_test_version_info())
            .await;

        // When the TTL is raised before another entry is inserted
        cache.set_ttl(Duration::from_secs(60));
        cache
            .insert("new".to_string(), create_test_version_info())
            .await;
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Then only the entry inserted after the change outlives the old TTL
        assert!(cache.get("old").await.is_none());
        assert!(cache.get("new").await.is_some());
    }

    /// How long a test entry lives, and how long it is then served as stale
    const TEST_WINDOW: Duration = Duration::from_secs(60);
    /// Age of an entry past its TTL but within the stale window
    const STALE_AGE: Duration = Duration::from_secs(90);
    /// Age of an entry past its TTL and past the stale window
    const EVICTABLE_AGE: Duration = Duration::from_secs(180);

    fn hybrid_with_test_windows() -> HybridCache {
        HybridCache {
            memory: MemoryCache::with_ttl(TEST_WINDOW),
            sqlite: Some(Arc::new(
                SqliteCache::in_memory_with_config(sqlite::SqliteCacheConfig {
                    ttl_secs: TEST_WINDOW.as_secs() as i64,
                    stale_secs: TEST_WINDOW.as_secs() as i64,
                    ..Default::default()
                })
                .unwrap(),
            )),
        }
    }

    #[tokio::test]
    async fn expired_memory_entry_is_served_stale_until_the_window_ends() {
        let cache = MemoryCache::with_ttl_and_stale(TEST_WINDOW, TEST_WINDOW);

        // Past the TTL: not fresh, so it gets refetched, but still shown
        cache.insert_at(
            "key".to_string(),
            create_test_version_info(),
            Instant::now() - STALE_AGE,
            cache.ttl(),
        );
        assert!(cache.get("key").await.is_none());
        assert!(!cache.contains("key").await);
        assert!(cache.get_stale("key").await.is_some());
        assert_eq!(cache.cleanup_expired(), 0);

        // Past the stale window: gone
        cache.remove("key").await;
        cache.insert_at(
            "key".to_string(),
            create_test_version_info(),
            Instant::now() - EVICTABLE_AGE,
            cache.ttl(),
        );
        assert!(cache.get_stale("key").await.is_none());
        assert_eq!(cache.cleanup_expired(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expired_sqlite_row_is_served_stale_until_the_window_ends() {
        let cache = SqliteCache::in_memory_with_config(sqlite::SqliteCacheConfig {
            ttl_secs: TEST_WINDOW.as_secs() as i64,
            stale_secs: TEST_WINDOW.as_secs() as i64,
            ..Default::default()
        })
        .unwrap();
        let insert_aged = |age| {
            cache.insert_batch(vec![(
                "key".to_string(),
                create_test_version_info(),
                std::time::SystemTime::now() - age,
            )])
        };

        // Within the stale window: not fresh, still served, kept by cleanup
        insert_aged(STALE_AGE).await.unwrap();
        assert!(cache.get("key").await.is_none());
        assert!(!cache.contains("key").await);
        assert!(cache.get_stale("key").await.is_some());
        assert_eq!(cache.cleanup_expired().await.unwrap(), 0);

        // Past it: not served, removed by cleanup
        cache.remove("key").await;
        insert_aged(EVICTABLE_AGE).await.unwrap();
        assert!(cache.get_stale("key").await.is_none());
        assert_eq!(cache.cleanup_expired().await.unwrap(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_serves_a_stale_entry_without_promoting_it_as_fresh() {
        let cache = hybrid_with_test_windows();
        cache
            .insert_many(vec![(
                "key".to_string(),
                create_test_version_info(),
                Instant::now() - STALE_AGE,
            )])
            .await;

        assert!(cache.get_stale("key").await.is_some());
        // Still due for a refetch afterwards
        assert!(!cache.contains("key").await);
        assert!(!cache.memory.contains("key").await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_serves_a_stale_row_that_only_exists_on_disk() {
        // Given a stale row and an empty memory layer, as after a restart
        let cache = hybrid_with_test_windows();
        cache
            .insert_many(vec![(
                "key".to_string(),
                create_test_version_info(),
                Instant::now() - STALE_AGE,
            )])
            .await;
        cache.memory.clear().await;

        // Then it is served, and neither `get_stale` nor `contains` makes it look fresh
        assert!(cache.get_stale("key").await.is_some());
        assert!(!cache.memory.contains("key").await);
        assert!(!cache.contains("key").await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_get_stale_promotes_a_fresh_disk_row() {
        let cache = HybridCache::in_memory();
        let sqlite = cache.sqlite.as_ref().unwrap();
        sqlite
            .insert("key".to_string(), create_test_version_info())
            .await;

        assert!(cache.get_stale("key").await.is_some());
        assert!(cache.memory.contains("key").await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_keeps_a_batch_in_memory_when_the_disk_write_fails() {
        // Given a disk layer that rejects writes
        let cache = HybridCache::in_memory();
        let sqlite = cache.sqlite.as_ref().unwrap();
        sqlite.drop_table_for_test();

        // When a batch lands
        cache
            .insert_many(vec![(
                "key".to_string(),
                create_test_version_info(),
                Instant::now(),
            )])
            .await;

        // Then it stays available for its TTL
        assert!(cache.memory.contains("key").await);
    }

    fn info_with_latest(latest: &str) -> VersionInfo {
        VersionInfo {
            latest: Some(latest.to_string()),
            ..create_test_version_info()
        }
    }

    #[tokio::test]
    async fn memory_keeps_the_value_whose_fetch_started_last() {
        // Given a value fetched now, and a response to an earlier request that arrives after it
        let cache = MemoryCache::new();
        let earlier = Instant::now();
        cache
            .insert("key".to_string(), info_with_latest("2.0.0"))
            .await;
        cache.insert_at(
            "key".to_string(),
            info_with_latest("1.0.0"),
            earlier,
            cache.ttl(),
        );

        // Then the later fetch wins
        assert_eq!(
            cache.get("key").await.unwrap().latest.as_deref(),
            Some("2.0.0")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_insert_many_does_not_shadow_a_newer_disk_row() {
        // Given a disk row from another window, fetched after this process's batch started
        let cache = HybridCache::in_memory();
        let started = Instant::now() - STALE_AGE;
        let sqlite = cache.sqlite.as_ref().unwrap();
        sqlite
            .insert("key".to_string(), info_with_latest("2.0.0"))
            .await;

        // When the batch lands with older data
        cache
            .insert_many(vec![(
                "key".to_string(),
                info_with_latest("1.0.0"),
                started,
            )])
            .await;

        // Then memory holds nothing older than disk, and reads return the newer row
        assert!(!cache.memory.contains("key").await);
        assert_eq!(
            cache.get("key").await.unwrap().latest.as_deref(),
            Some("2.0.0")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn promoted_disk_row_keeps_its_age() {
        // Given a fresh disk row fetched a while ago
        let age = TEST_WINDOW / 2;
        let cache = hybrid_with_test_windows();
        cache
            .insert_many(vec![(
                "key".to_string(),
                create_test_version_info(),
                Instant::now() - age,
            )])
            .await;
        cache.memory.clear().await;

        // When a read promotes it to memory
        assert!(cache.get("key").await.is_some());

        // Then its TTL still runs from its fetch, not from the promotion
        let promoted = cache.memory.entries.get("key").unwrap();
        assert!(promoted.inserted_at.elapsed() >= age);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_insert_many_fills_both_layers() {
        let cache = HybridCache::in_memory();
        cache
            .insert_many(vec![
                ("a".to_string(), create_test_version_info(), Instant::now()),
                ("b".to_string(), create_test_version_info(), Instant::now()),
            ])
            .await;

        let sqlite = cache.sqlite.as_ref().unwrap();
        for key in ["a", "b"] {
            assert!(cache.memory.contains(key).await);
            assert!(sqlite.get(key).await.is_some());
        }
    }

    fn describe(info: &mut VersionInfo) {
        info.description = Some("A framework".to_string());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_update_changes_both_layers_and_keeps_the_age() {
        // Given an entry fetched a while ago
        let age = TEST_WINDOW / 2;
        let cache = hybrid_with_test_windows();
        cache
            .insert_many(vec![(
                "key".to_string(),
                create_test_version_info(),
                Instant::now() - age,
            )])
            .await;

        // When it is updated
        cache.update("key", describe).await;

        // Then both layers have the change, and still expire when they did
        let entry = cache.memory.entries.get("key").unwrap().clone();
        assert_eq!(entry.data.description.as_deref(), Some("A framework"));
        assert!(entry.inserted_at.elapsed() >= age);
        let sqlite = cache.sqlite.as_ref().unwrap();
        let row = sqlite.read("key", false).await.unwrap();
        assert_eq!(row.value.description.as_deref(), Some("A framework"));
        assert_eq!(row.value.versions, ["1.0.0"]);
        assert!(row.age >= age);
        assert_eq!(row.ttl, TEST_WINDOW);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_update_of_an_unknown_key_adds_nothing() {
        let cache = HybridCache::in_memory();

        cache.update("key", describe).await;

        assert!(cache.get_stale("key").await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_update_reaches_memory_when_the_disk_write_fails() {
        // Given a cached entry, and a disk layer that fails from now on
        let cache = HybridCache::in_memory();
        cache
            .insert("key".to_string(), create_test_version_info())
            .await;
        cache.sqlite.as_ref().unwrap().drop_table_for_test();

        cache.update("key", describe).await;

        let info = cache.get("key").await.unwrap();
        assert_eq!(info.description.as_deref(), Some("A framework"));
    }

    #[tokio::test]
    async fn test_write_cache_remove() {
        async fn insert_via_trait<C: WriteCache>(cache: &C, key: String, v: VersionInfo) {
            cache.insert(key, v).await;
        }
        async fn remove_via_trait<C: WriteCache>(cache: &C, key: &str) {
            cache.remove(key).await;
        }

        let cache = MemoryCache::new();
        insert_via_trait(&cache, "key".to_string(), create_test_version_info()).await;
        assert!(cache.get("key").await.is_some());

        remove_via_trait(&cache, "key").await;
        assert!(cache.get("key").await.is_none());
    }

    #[tokio::test]
    async fn test_write_cache_clear() {
        async fn clear_via_trait<C: WriteCache>(cache: &C) {
            cache.clear().await;
        }

        let cache = MemoryCache::new();
        cache
            .insert("key1".to_string(), create_test_version_info())
            .await;
        cache
            .insert("key2".to_string(), create_test_version_info())
            .await;
        assert_eq!(cache.len(), 2);

        clear_via_trait(&cache).await;
        assert!(cache.is_empty());
    }
}
