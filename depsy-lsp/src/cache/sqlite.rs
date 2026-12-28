//! SQLite persistent cache for package version information with connection pooling

use std::path::PathBuf;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::sqlite_manager::{NANOS_PER_SEC, SqliteConnectionManager};
use r2d2::Pool;
use rusqlite::params;

use crate::cache::{MAX_TTL, ReadCache, WriteCache};
use crate::registries::VersionInfo;

/// Default TTL for cache entries (1 hour)
const DEFAULT_TTL_SECS: i64 = 3600;

/// The upsert's SQL text shared by `UPSERT_SQL` and `UPSERT_RETURNING_SQL`
macro_rules! upsert_sql {
    () => {
        "INSERT INTO packages (key, data, inserted_at, ttl_secs) VALUES (?, ?, ?, ?) \
         ON CONFLICT(key) DO UPDATE SET \
            data = excluded.data, \
            inserted_at = excluded.inserted_at, \
            ttl_secs = excluded.ttl_secs \
         WHERE excluded.inserted_at >= packages.inserted_at"
    };
}

/// Writes one entry
/// A row only replaces one written at the same time or earlier
/// so a write that was submitted first but committed last (another task, or another editor window sharing the file)
/// cannot put older registry data back
const UPSERT_SQL: &str = upsert_sql!();

/// [`UPSERT_SQL`] returning a row only when it wrote one
const UPSERT_RETURNING_SQL: &str = concat!(upsert_sql!(), " RETURNING 1");

/// Deletes the rows past their TTL and past the stale window
///
/// Bound to the stale window in seconds, [`NANOS_PER_SEC`] and the current time
const EVICT_SQL: &str = "DELETE FROM packages WHERE inserted_at + (ttl_secs + ?) * ? < ?";

#[cfg(test)]
static TEST_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Configuration for SQLite cache pool
#[derive(Debug, Clone)]
pub struct SqliteCacheConfig {
    /// Maximum number of connections in the pool
    pub max_pool_size: u32,
    /// Minimum number of idle connections to maintain
    pub min_idle_connections: u32,
    /// Timeout in seconds for acquiring a connection
    pub connection_timeout_secs: u64,
    /// SQLite busy timeout in milliseconds
    pub busy_timeout_ms: u32,
    /// SQLite cache size in kilobytes
    pub cache_size_kb: i64,
    /// Time-to-live for cache entries in seconds
    pub ttl_secs: i64,
    /// Seconds an entry is kept after its TTL, served by [`ReadCache::get_stale`] until refetched
    pub stale_secs: i64,
}

impl Default for SqliteCacheConfig {
    fn default() -> Self {
        Self {
            max_pool_size: 10,
            min_idle_connections: 2,
            connection_timeout_secs: 5,
            busy_timeout_ms: 5000,
            cache_size_kb: 64000,
            ttl_secs: DEFAULT_TTL_SECS,
            stale_secs: super::STALE_FOR.as_secs() as i64,
        }
    }
}

/// SQLite-based persistent cache with connection pooling
pub struct SqliteCache {
    pool: Arc<Pool<SqliteConnectionManager>>,
    /// TTL stored with the rows written from now on, and upper bound of the TTL of the rows read,
    /// see [`Self::set_ttl`]
    ttl_secs: AtomicI64,
    stale_secs: i64,
}

impl SqliteCache {
    /// Create a new SQLite cache at the default location (~/.cache/depsy/cache.db)
    pub fn new() -> anyhow::Result<Self> {
        Self::with_config(SqliteCacheConfig::default())
    }

    /// Set the TTL of the rows written from now on, truncated to whole seconds and capped at [`MAX_TTL`]
    ///
    /// A row read later lasts for the shorter of its stored TTL and this one. The file is shared by
    /// every project, so a long TTL set by one of them must not bind the others, and raising the TTL
    /// does not extend the rows already written.
    pub fn set_ttl(&self, ttl: Duration) {
        let ttl_secs = i64::try_from(ttl.min(MAX_TTL).as_secs()).unwrap_or(i64::MAX);
        self.ttl_secs.store(ttl_secs, Ordering::Relaxed);
    }

    /// Create a new SQLite cache with custom configuration
    pub fn with_config(config: SqliteCacheConfig) -> anyhow::Result<Self> {
        let cache_dir = Self::cache_dir()?;
        std::fs::create_dir_all(&cache_dir)?;
        let db_path = cache_dir.join("cache.db");
        Self::with_path_and_config(db_path, config)
    }

    /// Create a new SQLite cache at a custom path with custom configuration
    pub fn with_path_and_config(path: PathBuf, config: SqliteCacheConfig) -> anyhow::Result<Self> {
        let busy_timeout_ms = config.busy_timeout_ms;
        let cache_size_kb = config.cache_size_kb;

        let manager =
            SqliteConnectionManager::file_with_config(&path, busy_timeout_ms, cache_size_kb);

        let pool = Pool::builder()
            .max_size(config.max_pool_size)
            .min_idle(Some(config.min_idle_connections))
            .connection_timeout(Duration::from_secs(config.connection_timeout_secs))
            .idle_timeout(Some(Duration::from_secs(600)))
            .max_lifetime(Some(Duration::from_secs(1800)))
            .build(manager)?;

        let cache = Self {
            pool: Arc::new(pool),
            ttl_secs: AtomicI64::new(config.ttl_secs),
            stale_secs: config.stale_secs,
        };

        cache.init_schema()?;
        // cleanup_expired is async; perform the initial cleanup synchronously
        // here since we are still in a sync constructor (no tokio executor yet).
        {
            let conn = cache.pool.get()?;
            let now = current_timestamp();
            conn.execute(EVICT_SQL, params![cache.stale_secs, NANOS_PER_SEC, now])?;
        }

        let state = cache.pool_state();
        tracing::debug!(
            connections = state.connections,
            idle = state.idle_connections,
            "SQLite cache pool initialized"
        );

        Ok(cache)
    }

    /// Create an in-memory cache (for testing)
    ///
    /// Uses a shared in-memory database URI so all pooled connections access
    /// the same database. Each call generates a unique database name to avoid
    /// conflicts between tests.
    #[cfg(test)]
    pub fn in_memory() -> anyhow::Result<Self> {
        Self::in_memory_with_config(SqliteCacheConfig::default())
    }

    #[cfg(test)]
    pub fn in_memory_with_config(config: SqliteCacheConfig) -> anyhow::Result<Self> {
        let db_id = TEST_DB_COUNTER.fetch_add(1, Ordering::SeqCst);
        let uri = format!("file:memdb{db_id}?mode=memory&cache=shared");

        let manager = SqliteConnectionManager::in_memory(&uri);

        let pool = Pool::builder().max_size(5).build(manager)?;

        let cache = Self {
            pool: Arc::new(pool),
            ttl_secs: AtomicI64::new(config.ttl_secs),
            stale_secs: config.stale_secs,
        };

        cache.init_schema_memory()?;
        Ok(cache)
    }

    /// Initialize schema for in-memory database (no WAL mode)
    #[cfg(test)]
    fn init_schema_memory(&self) -> anyhow::Result<()> {
        let conn = self.pool.get()?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS packages (
                key TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                inserted_at INTEGER NOT NULL,
                ttl_secs INTEGER NOT NULL
            )",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_expiry ON packages(inserted_at, ttl_secs)",
            [],
        )?;
        Ok(())
    }

    /// Get the cache directory
    fn cache_dir() -> anyhow::Result<PathBuf> {
        let cache_dir = dirs::cache_dir()
            .ok_or_else(|| anyhow::anyhow!("Could not determine cache directory"))?;
        Ok(cache_dir.join("depsy"))
    }

    /// Initialize the database schema with WAL mode
    ///
    /// Note: Per-connection PRAGMAs (busy_timeout, synchronous, cache_size)
    /// are applied in SqliteConnectionManager::connect() on every new connection.
    /// Only WAL mode (database-level) is set here.
    fn init_schema(&self) -> anyhow::Result<()> {
        let conn = self.pool.get()?;

        conn.execute_batch("PRAGMA journal_mode=WAL;")?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS packages (
                key TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                inserted_at INTEGER NOT NULL,
                ttl_secs INTEGER NOT NULL
            )",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_expiry ON packages(inserted_at, ttl_secs)",
            [],
        )?;
        Ok(())
    }
}

impl ReadCache for SqliteCache {
    async fn get(&self, key: &str) -> Option<VersionInfo> {
        self.read(key, false).await.map(|row| row.value)
    }

    /// Value for `key` until its stale window ends, fresh or not
    async fn get_stale(&self, key: &str) -> Option<VersionInfo> {
        self.read(key, true).await.map(|row| row.value)
    }

    async fn contains(&self, key: &str) -> bool {
        // Cheap existence check: avoid loading and deserializing the payload.
        // Mirrors `get`'s expiration policy but only reads `inserted_at`/`ttl_secs`.
        let pool = Arc::clone(&self.pool);
        let key = key.to_string();
        let max_ttl_secs = self.ttl_secs.load(Ordering::Relaxed);
        tokio::task::spawn_blocking(move || {
            let Ok(conn) = pool.get() else {
                return false;
            };
            let now = current_timestamp();
            let result: Result<(i64, i64), _> = conn.query_row(
                "SELECT inserted_at, ttl_secs FROM packages WHERE key = ? LIMIT 1",
                [key.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            );
            match result {
                Ok((inserted_at, ttl_secs)) => {
                    now <= inserted_at + ttl_secs.min(max_ttl_secs) * NANOS_PER_SEC
                }
                Err(_) => false,
            }
        })
        .await
        .unwrap_or(false)
    }
}

impl WriteCache for SqliteCache {
    async fn insert(&self, key: String, value: VersionInfo) {
        let pool = Arc::clone(&self.pool);
        let ttl_secs = self.ttl_secs.load(Ordering::Relaxed);
        // Compute the submission timestamp BEFORE handing off to spawn_blocking
        // so concurrent inserts carry their actual submission time. The UPSERT
        // below only overwrites when the new timestamp is at least as recent as
        // the stored one, preventing late/older writes from clobbering newer
        // values that completed first. `current_timestamp()` is nanosecond
        // resolution, so same-instant ties between writes for the same key
        // are extremely unlikely in practice.
        let now = current_timestamp();
        let _ = tokio::task::spawn_blocking(move || {
            let Some(conn) = pool.get().ok() else {
                return;
            };
            let data = match serde_json::to_string(&value) {
                Ok(d) => d,
                Err(_) => return,
            };
            let _ = conn.execute(UPSERT_SQL, params![key, data, now, ttl_secs]);
        })
        .await;
    }

    async fn remove(&self, key: &str) {
        let pool = Arc::clone(&self.pool);
        let key = key.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            let Some(conn) = pool.get().ok() else {
                return;
            };
            let _ = conn.execute("DELETE FROM packages WHERE key = ?", [key.as_str()]);
        })
        .await;
    }

    async fn clear(&self) {
        let pool = Arc::clone(&self.pool);
        let _ = tokio::task::spawn_blocking(move || {
            let Some(conn) = pool.get().ok() else {
                return;
            };
            let _ = conn.execute("DELETE FROM packages", []);
        })
        .await;
    }
}

impl SqliteCache {
    /// Row for `key`: fresh only or also stale with `allow_stale`
    ///
    /// A row past its stale window is left for [`Self::cleanup_expired`]
    pub(crate) async fn read(&self, key: &str, allow_stale: bool) -> Option<StoredRow> {
        let pool = Arc::clone(&self.pool);
        let key = key.to_string();
        let stale_secs = self.stale_secs;
        let max_ttl_secs = self.ttl_secs.load(Ordering::Relaxed);
        // spawn_blocking offloads the blocking rusqlite work to the dedicated blocking thread pool
        // keeping the tokio event loop responsive
        // Note: spawn_blocking tasks are not cancelable if the future is dropped
        // the closure still runs to completion
        // Acceptable here: this is a short read and nothing is written
        tokio::task::spawn_blocking(move || {
            let conn = pool.get().ok()?;
            let now = current_timestamp();
            let (data, inserted_at, ttl_secs): (String, i64, i64) = conn
                .query_row(
                    "SELECT data, inserted_at, ttl_secs FROM packages WHERE key = ?",
                    [key.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .ok()?;
            let ttl_secs = ttl_secs.min(max_ttl_secs);
            let fresh = now <= inserted_at + ttl_secs * NANOS_PER_SEC;
            let in_stale_window = now <= inserted_at + (ttl_secs + stale_secs) * NANOS_PER_SEC;
            if !(fresh || allow_stale && in_stale_window) {
                return None;
            }
            let age = Duration::from_nanos(u64::try_from(now - inserted_at).unwrap_or(0));
            serde_json::from_str(&data).ok().map(|value| StoredRow {
                value,
                age,
                ttl: Duration::from_secs(u64::try_from(ttl_secs).unwrap_or(0)),
                fresh,
            })
        })
        .await
        .ok()
        .flatten()
    }

    /// Insert multiple values in a single transaction
    ///
    /// Each value is stored as fetched at its own time
    /// A row fetched later by another task or another editor window is kept
    /// the keys of those rows are returned so the caller can drop the older value it holds in memory
    pub async fn insert_batch(
        &self,
        entries: Vec<(String, VersionInfo, SystemTime)>,
    ) -> anyhow::Result<Vec<String>> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }

        let pool = Arc::clone(&self.pool);
        let ttl_secs = self.ttl_secs.load(Ordering::Relaxed);
        tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<String>> {
            // Serialized before the transaction starts, so the write lock is held for the writes only
            let rows = entries
                .into_iter()
                .map(|(key, value, fetched_at)| {
                    Ok((key, serde_json::to_string(&value)?, timestamp(fetched_at)))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let mut conn = pool.get()?;
            // IMMEDIATE takes the write lock up front, waiting out `busy_timeout` if another window holds it
            // instead of failing on the first write
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut superseded = Vec::new();
            {
                // RETURNING yields a row only when the upsert wrote one
                let mut upsert = tx.prepare_cached(UPSERT_RETURNING_SQL)?;
                for (key, data, fetched_at) in rows {
                    let written = upsert
                        .query(params![key, data, fetched_at, ttl_secs])?
                        .next()?
                        .is_some();
                    if !written {
                        superseded.push(key);
                    }
                }
            }

            tx.commit()?;
            Ok(superseded)
        })
        .await
        .map_err(|e| anyhow::anyhow!("spawn_blocking join error: {e}"))?
    }

    /// Applies `change` to the row of `key`, which keeps its age and TTL
    ///
    /// Does nothing when there is no such row
    ///
    /// # Errors
    ///
    /// Returns an error if the row cannot be read or written; it is then left as it was.
    pub(crate) async fn update(
        &self,
        key: &str,
        change: impl FnOnce(&mut VersionInfo) + Send + 'static,
    ) -> anyhow::Result<()> {
        let pool = Arc::clone(&self.pool);
        let key = key.to_string();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            let mut conn = pool.get()?;
            // IMMEDIATE takes the write lock before the read, so the row another window writes
            // meanwhile is not replaced by the one read here
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let data: String = match tx.query_row(
                "SELECT data FROM packages WHERE key = ?",
                [key.as_str()],
                |row| row.get(0),
            ) {
                Ok(data) => data,
                Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(()),
                Err(err) => return Err(err.into()),
            };
            let mut value: VersionInfo = serde_json::from_str(&data)?;
            change(&mut value);
            tx.execute(
                "UPDATE packages SET data = ? WHERE key = ?",
                params![serde_json::to_string(&value)?, key],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow::anyhow!("spawn_blocking join error: {e}"))?
    }

    /// Remove a value from the cache, returning whether it existed
    #[cfg(test)]
    pub async fn remove_with_result(&self, key: &str) -> bool {
        let pool = Arc::clone(&self.pool);
        let key = key.to_string();
        tokio::task::spawn_blocking(move || -> bool {
            let Some(conn) = pool.get().ok() else {
                return false;
            };
            conn.execute("DELETE FROM packages WHERE key = ?", [key.as_str()])
                .map(|rows| rows > 0)
                .unwrap_or(false)
        })
        .await
        .unwrap_or(false)
    }

    /// Makes every later write fail
    #[cfg(test)]
    pub(crate) fn drop_table_for_test(&self) {
        let conn = self.pool.get().expect("test connection");
        conn.execute("DROP TABLE packages", [])
            .expect("drop test table");
    }

    /// Clear all entries from the cache, returning the count
    #[cfg(test)]
    pub async fn clear_with_count(&self) -> anyhow::Result<usize> {
        let pool = Arc::clone(&self.pool);
        tokio::task::spawn_blocking(move || -> anyhow::Result<usize> {
            let conn = pool.get()?;
            let rows = conn.execute("DELETE FROM packages", [])?;
            Ok(rows)
        })
        .await
        .map_err(|e| anyhow::anyhow!("spawn_blocking join error: {e}"))?
    }

    /// Remove the entries that are past their TTL and past the stale window
    pub async fn cleanup_expired(&self) -> anyhow::Result<usize> {
        let pool = Arc::clone(&self.pool);
        let stale_secs = self.stale_secs;
        tokio::task::spawn_blocking(move || -> anyhow::Result<usize> {
            let conn = pool.get()?;
            let now = current_timestamp();
            let rows = conn.execute(EVICT_SQL, params![stale_secs, NANOS_PER_SEC, now])?;
            Ok(rows)
        })
        .await
        .map_err(|e| anyhow::anyhow!("spawn_blocking join error: {e}"))?
    }

    /// Get pool statistics for monitoring
    pub fn pool_state(&self) -> PoolState {
        let state = self.pool.state();
        PoolState {
            connections: state.connections,
            idle_connections: state.idle_connections,
        }
    }
}

/// Row read from the cache
pub(crate) struct StoredRow {
    /// The cached value
    pub(crate) value: VersionInfo,
    /// How long ago the value was fetched
    pub(crate) age: Duration,
    /// Shorter of the TTL the row was written with and the current one
    pub(crate) ttl: Duration,
    /// Whether the row is still within that TTL
    pub(crate) fresh: bool,
}

/// Pool statistics for monitoring
#[derive(Debug, Clone, Copy)]
pub struct PoolState {
    /// Total number of connections in the pool
    pub connections: u32,
    /// Number of idle connections available
    pub idle_connections: u32,
}

/// Current Unix time in nanoseconds.
///
/// Nanosecond resolution makes same-instant collisions on the `inserted_at`
/// column effectively impossible in practice, which keeps the conditional
/// UPSERT in `insert()` (`excluded.inserted_at >= packages.inserted_at`) from
/// allowing a late-finishing older write to clobber a newer value that landed
/// first. i64 nanoseconds since UNIX_EPOCH overflow at year 2262.
fn current_timestamp() -> i64 {
    timestamp(SystemTime::now())
}

fn timestamp(time: SystemTime) -> i64 {
    let nanos = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    nanos.min(i64::MAX as u128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_version_info() -> VersionInfo {
        VersionInfo {
            latest: Some("1.0.0".to_string()),
            latest_prerelease: None,
            versions: vec!["1.0.0".to_string(), "0.9.0".to_string()],
            description: Some("Test package".to_string()),
            homepage: None,
            repository: None,
            license: Some("MIT".to_string()),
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
    async fn test_insert_and_get() {
        let cache = SqliteCache::in_memory().unwrap();
        let info = create_test_version_info();

        cache.insert("test:package".to_string(), info.clone()).await;
        let retrieved = cache.get("test:package").await;

        assert!(retrieved.is_some());
        let retrieved = retrieved.unwrap();
        assert_eq!(retrieved.latest, info.latest);
        assert_eq!(retrieved.versions, info.versions);
    }

    #[tokio::test]
    async fn test_get_nonexistent() {
        let cache = SqliteCache::in_memory().unwrap();
        let retrieved = cache.get("nonexistent").await;
        assert!(retrieved.is_none());
    }

    #[tokio::test]
    async fn test_overwrite() {
        let cache = SqliteCache::in_memory().unwrap();

        let info1 = VersionInfo {
            latest: Some("1.0.0".to_string()),
            ..create_test_version_info()
        };
        let info2 = VersionInfo {
            latest: Some("2.0.0".to_string()),
            ..create_test_version_info()
        };

        cache.insert("test:package".to_string(), info1).await;
        cache.insert("test:package".to_string(), info2).await;

        let retrieved = cache.get("test:package").await.unwrap();
        assert_eq!(retrieved.latest, Some("2.0.0".to_string()));
    }

    #[test]
    fn test_pool_state() {
        let cache = SqliteCache::in_memory().unwrap();
        let state = cache.pool_state();
        assert!(state.connections > 0);
    }

    #[tokio::test]
    async fn test_remove() {
        let cache = SqliteCache::in_memory().unwrap();
        let info = create_test_version_info();

        cache.insert("test:package".to_string(), info).await;
        assert!(cache.get("test:package").await.is_some());

        let removed = cache.remove_with_result("test:package").await;
        assert!(removed);
        assert!(cache.get("test:package").await.is_none());

        let removed_again = cache.remove_with_result("test:package").await;
        assert!(!removed_again);
    }

    #[tokio::test]
    async fn test_clear() {
        let cache = SqliteCache::in_memory().unwrap();
        let info = create_test_version_info();

        cache.insert("pkg1".to_string(), info.clone()).await;
        cache.insert("pkg2".to_string(), info.clone()).await;
        cache.insert("pkg3".to_string(), info).await;

        let cleared = cache.clear_with_count().await.unwrap();
        assert_eq!(cleared, 3);

        assert!(cache.get("pkg1").await.is_none());
        assert!(cache.get("pkg2").await.is_none());
        assert!(cache.get("pkg3").await.is_none());
    }

    #[tokio::test]
    async fn test_insert_batch() {
        let cache = SqliteCache::in_memory().unwrap();

        let entries: Vec<(String, VersionInfo, SystemTime)> = (0..10)
            .map(|i| {
                let mut info = create_test_version_info();
                info.latest = Some(format!("{i}.0.0"));
                (format!("pkg{i}"), info, SystemTime::now())
            })
            .collect();

        let superseded = cache.insert_batch(entries).await.unwrap();
        assert!(superseded.is_empty());

        for i in 0..10 {
            let retrieved = cache.get(&format!("pkg{i}")).await.unwrap();
            assert_eq!(retrieved.latest, Some(format!("{i}.0.0")));
        }
    }

    #[tokio::test]
    async fn test_insert_batch_empty() {
        let cache = SqliteCache::in_memory().unwrap();
        let superseded = cache.insert_batch(vec![]).await.unwrap();
        assert!(superseded.is_empty());
    }

    #[tokio::test]
    async fn a_row_written_with_chrono_is_still_readable() {
        // Given a row as releases up to 2.3.0 stored it, with dates serialized by `chrono`
        let data = r#"{
            "latest": "1.0.1",
            "latest_prerelease": null,
            "versions": ["1.0.1", "1.0.0"],
            "description": null,
            "homepage": null,
            "repository": null,
            "license": null,
            "vulnerabilities": [],
            "deprecated": false,
            "yanked": false,
            "yanked_versions": [],
            "release_dates": {
                "1.0.0": "2024-01-02T03:04:05Z",
                "1.0.1": "2024-06-07T08:09:10.123456700Z"
            },
            "transitive_vulnerabilities": []
        }"#;
        let cache = SqliteCache::in_memory().unwrap();
        cache
            .pool
            .get()
            .unwrap()
            .execute(
                "INSERT INTO packages (key, data, inserted_at, ttl_secs) VALUES ('old', ?, ?, 3600)",
                params![data, current_timestamp()],
            )
            .unwrap();

        // When it is read back
        let info = cache.get("old").await.expect("the row is a cache hit");

        // Then both dates survive, fraction included
        assert_eq!(info.release_dates.len(), 2);
        assert_eq!(
            info.get_release_date("1.0.0"),
            Some("2024-01-02T03:04:05Z".parse().unwrap())
        );
        assert_eq!(
            info.get_release_date("1.0.1"),
            Some("2024-06-07T08:09:10.1234567Z".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn insert_batch_does_not_replace_a_newer_row() {
        // Given a row written later than the batch (another window committed first)
        let cache = SqliteCache::in_memory().unwrap();
        {
            let conn = cache.pool.get().unwrap();
            conn.execute(
                    "INSERT INTO packages (key, data, inserted_at, ttl_secs) VALUES ('newer', ?, ?, 3600)",
                    params![
                        serde_json::to_string(&create_test_version_info()).unwrap(),
                        i64::MAX / 2
                    ],
                )
                .unwrap();
        }
        let mut stale = create_test_version_info();
        stale.latest = Some("0.0.1".to_string());

        // When the batch writes both keys
        let superseded = cache
            .insert_batch(vec![
                ("newer".to_string(), stale.clone(), SystemTime::now()),
                ("fresh".to_string(), stale, SystemTime::now()),
            ])
            .await
            .unwrap();

        // Then the newer row keeps its data and is reported, and the other one is written
        assert_eq!(superseded, vec!["newer".to_string()]);
        let conn = cache.pool.get().unwrap();
        let latest = |key: &str| -> String {
            let data: String = conn
                .query_row("SELECT data FROM packages WHERE key = ?", [key], |row| {
                    row.get(0)
                })
                .unwrap();
            serde_json::from_str::<VersionInfo>(&data)
                .unwrap()
                .latest
                .unwrap()
        };
        assert_eq!(latest("newer"), "1.0.0");
        assert_eq!(latest("fresh"), "0.0.1");
    }

    #[tokio::test]
    async fn a_read_past_the_stale_window_leaves_the_row_for_cleanup() {
        // Given a row past its TTL and its stale window
        let cache = SqliteCache::in_memory_with_config(SqliteCacheConfig {
            ttl_secs: 60,
            stale_secs: 60,
            ..Default::default()
        })
        .unwrap();
        let fetched_at = SystemTime::now() - Duration::from_secs(180);
        cache
            .insert_batch(vec![(
                "key".to_string(),
                create_test_version_info(),
                fetched_at,
            )])
            .await
            .unwrap();

        // When it is read, it is not served
        assert!(cache.get("key").await.is_none());
        assert!(cache.get_stale("key").await.is_none());

        // Then reads wrote nothing, and cleanup is what removes it
        assert_eq!(cache.cleanup_expired().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn opening_the_database_purges_only_rows_past_the_stale_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let open = |stale_secs| {
            SqliteCache::with_path_and_config(
                path.clone(),
                SqliteCacheConfig {
                    ttl_secs: 60,
                    stale_secs,
                    ..Default::default()
                },
            )
            .unwrap()
        };

        // Given a row fetched 90 s ago with a 60 s TTL
        let fetched_at = SystemTime::now() - Duration::from_secs(90);
        open(3600)
            .insert_batch(vec![(
                "key".to_string(),
                create_test_version_info(),
                fetched_at,
            )])
            .await
            .unwrap();

        // Then a restart within the stale window keeps it
        assert!(open(3600).get_stale("key").await.is_some());

        // And a restart past the window deletes the row, even for a later reader with a longer window
        drop(open(0));
        assert!(open(3600).get_stale("key").await.is_none());
    }

    #[test]
    fn test_config_default() {
        let config = SqliteCacheConfig::default();
        assert_eq!(config.max_pool_size, 10);
        assert_eq!(config.min_idle_connections, 2);
        assert_eq!(config.busy_timeout_ms, 5000);
        assert_eq!(config.cache_size_kb, 64000);
        assert_eq!(config.ttl_secs, DEFAULT_TTL_SECS);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_ttl_is_stored_with_new_rows_only() {
        let cache = SqliteCache::in_memory().unwrap();
        cache
            .insert("old".to_string(), create_test_version_info())
            .await;

        cache.set_ttl(Duration::from_secs(7200));
        cache
            .insert("new".to_string(), create_test_version_info())
            .await;

        let stored_ttl = |key: &str| -> i64 {
            cache
                .pool
                .get()
                .unwrap()
                .query_row(
                    "SELECT ttl_secs FROM packages WHERE key = ?",
                    params![key],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(stored_ttl("old"), DEFAULT_TTL_SECS);
        assert_eq!(stored_ttl("new"), 7200);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_ttl_caps_values_the_freshness_check_cannot_hold() {
        let cache = SqliteCache::in_memory().unwrap();
        cache.set_ttl(Duration::from_secs(u64::MAX));
        cache
            .insert("k".to_string(), create_test_version_info())
            .await;

        assert_eq!(
            cache.ttl_secs.load(Ordering::Relaxed),
            i64::try_from(MAX_TTL.as_secs()).unwrap()
        );
        assert!(cache.get("k").await.is_some());
        assert!(cache.contains("k").await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_get_does_not_block_runtime() {
        let cache = Arc::new(SqliteCache::in_memory().unwrap());
        cache
            .insert("k".to_string(), create_test_version_info())
            .await;

        let cache_clone = Arc::clone(&cache);
        let read_task = tokio::spawn(async move { cache_clone.get("k").await });

        let timer_ok = tokio::time::timeout(
            Duration::from_millis(500),
            tokio::time::sleep(Duration::from_millis(20)),
        )
        .await;

        assert!(
            timer_ok.is_ok(),
            "tokio runtime appears blocked while SQLite read in flight"
        );
        assert!(
            read_task.await.unwrap().is_some(),
            "expected cache hit on key 'k'"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_concurrent_reads_async() {
        let cache = Arc::new(SqliteCache::in_memory().unwrap());

        for i in 0..20 {
            let mut info = create_test_version_info();
            info.latest = Some(format!("{i}.0.0"));
            cache.insert(format!("pkg{i}"), info).await;
        }

        let mut handles = Vec::new();
        for thread_id in 0..10 {
            let cache = Arc::clone(&cache);
            handles.push(tokio::spawn(async move {
                for i in 0..20 {
                    let key = format!("pkg{i}");
                    let result = cache.get(&key).await;
                    assert!(result.is_some(), "Task {thread_id} failed to read {key}");
                }
            }));
        }

        for h in handles {
            h.await.expect("task panicked");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_concurrent_writes_async() {
        let cache = Arc::new(SqliteCache::in_memory().unwrap());

        let mut handles = Vec::new();
        for thread_id in 0..5 {
            let cache = Arc::clone(&cache);
            handles.push(tokio::spawn(async move {
                for i in 0..10 {
                    let key = format!("thread{thread_id}:pkg{i}");
                    let mut info = create_test_version_info();
                    info.latest = Some(format!("{thread_id}.{i}.0"));
                    cache.insert(key, info).await;
                }
            }));
        }

        for h in handles {
            h.await.expect("task panicked");
        }

        for thread_id in 0..5 {
            for i in 0..10 {
                let key = format!("thread{thread_id}:pkg{i}");
                let result = cache.get(&key).await;
                assert!(result.is_some(), "Missing key: {key}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_concurrent_mixed_async() {
        let cache = Arc::new(SqliteCache::in_memory().unwrap());

        for i in 0..50 {
            let mut info = create_test_version_info();
            info.latest = Some(format!("{i}.0.0"));
            cache.insert(format!("pkg{i}"), info).await;
        }

        let mut handles = Vec::new();
        for thread_id in 0..10 {
            let cache = Arc::clone(&cache);
            handles.push(tokio::spawn(async move {
                for i in 0..50 {
                    match thread_id % 3 {
                        0 => {
                            let _ = cache.get(&format!("pkg{i}")).await;
                        }
                        1 => {
                            let mut info = create_test_version_info();
                            info.latest = Some(format!("updated-{thread_id}-{i}"));
                            cache.insert(format!("pkg{i}"), info).await;
                        }
                        _ => {
                            let mut info = create_test_version_info();
                            info.latest = Some(format!("new-{thread_id}-{i}"));
                            cache.insert(format!("new-pkg-{thread_id}-{i}"), info).await;
                        }
                    }
                }
            }));
        }

        for h in handles {
            h.await.expect("task panicked");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_dropped_future_does_not_corrupt_cache() {
        use std::time::Duration;

        let cache = Arc::new(SqliteCache::in_memory().unwrap());

        {
            let cache = Arc::clone(&cache);
            let info = create_test_version_info();
            let fut = cache.insert("dropme".to_string(), info);
            // Drop the future without ever polling it. Because spawn_blocking is only
            // called when the future is first polled, no blocking task is submitted in
            // this scenario. This test verifies that a never-started insert leaves the
            // cache in a clean state and that subsequent operations work normally.
            drop(fut);
        }

        // Allow any in-flight blocking task to settle.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Cache must remain consistent (key may or may not be present, but no panic).
        let _ = cache.get("dropme").await;

        // A subsequent insert + get must work normally.
        cache
            .insert("k".to_string(), create_test_version_info())
            .await;
        assert!(cache.get("k").await.is_some());
    }

    #[tokio::test]
    async fn test_spawn_blocking_panic_yields_join_error() {
        // Documents the pattern used by SqliteCache: a panic inside the closure
        // surfaces as JoinError, which is downgraded to None via .ok().flatten().
        let result: Option<i32> = tokio::task::spawn_blocking(|| -> Option<i32> {
            panic!("simulated rusqlite failure");
        })
        .await
        .ok()
        .flatten();

        assert!(
            result.is_none(),
            "panic must downgrade to None via fail-soft pattern"
        );
    }
}
