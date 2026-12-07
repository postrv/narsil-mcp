//! Query result caching for symbol lookups and search operations
//!
//! Provides specialized caching with smart invalidation that only clears
//! cache entries affected by file changes, rather than invalidating the
//! entire cache when any file changes.
//!
//! # Features
//!
//! - Symbol lookup caching by (repo, symbol_name) tuple
//! - Search result caching by (query, repo, options) tuple
//! - File-to-cache-key dependency tracking
//! - Partial invalidation: only affected entries are cleared on file change
//!
//! # Examples
//!
//! ```rust,ignore
//! use narsil_mcp::cache::query_cache::{QueryCache, QueryCacheKey};
//! use std::time::Duration;
//!
//! let cache = QueryCache::new(1000, Duration::from_secs(1800));
//!
//! // Cache a symbol lookup result
//! let key = QueryCacheKey::symbol_lookup("my-repo", "MyStruct");
//! cache.insert_with_files(key.clone(), "result".to_string(), vec!["src/lib.rs".to_string()]);
//!
//! // Retrieve the cached result
//! assert_eq!(cache.get(&key), Some("result".to_string()));
//!
//! // Invalidate when file changes - only affected entries are cleared
//! cache.invalidate_for_file("src/lib.rs");
//! assert_eq!(cache.get(&key), None);
//! ```

use lru_slab::LruSlab;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Statistics for query cache operations
#[derive(Debug, Clone, Default)]
pub struct QueryCacheStats {
    /// Number of cache hits
    pub hits: u64,
    /// Number of cache misses
    pub misses: u64,
    /// Number of items evicted due to LRU
    pub evictions: u64,
    /// Number of items expired due to TTL
    pub expirations: u64,
    /// Number of items invalidated due to file changes
    pub invalidations: u64,
    /// Current number of items in cache
    pub size: usize,
    /// Maximum cache capacity
    pub capacity: usize,
}

impl QueryCacheStats {
    /// Calculate the cache hit rate as a percentage
    #[must_use]
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            (self.hits as f64 / total as f64) * 100.0
        }
    }
}

/// Types of query cache entries
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueryType {
    /// Symbol lookup (find_symbols, get_symbol_definition, find_references)
    SymbolLookup,
    /// Code search (search_code, semantic_search, hybrid_search)
    CodeSearch,
    /// Similar code search (find_similar_code, find_similar_to_symbol)
    SimilaritySearch,
}

/// A cache key for query results
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QueryCacheKey {
    /// Repository name
    pub repo: String,
    /// Type of query
    pub query_type: QueryType,
    /// Query string or symbol name
    pub query: String,
    /// Optional additional options hash (for search filters, etc.)
    pub options_hash: Option<String>,
}

impl QueryCacheKey {
    /// Create a key for symbol lookup queries
    #[must_use]
    pub fn symbol_lookup(repo: impl Into<String>, symbol: impl Into<String>) -> Self {
        Self {
            repo: repo.into(),
            query_type: QueryType::SymbolLookup,
            query: symbol.into(),
            options_hash: None,
        }
    }

    /// Create a key for symbol lookup with type filter
    #[must_use]
    pub fn symbol_lookup_with_type(
        repo: impl Into<String>,
        symbol: impl Into<String>,
        symbol_type: impl Into<String>,
    ) -> Self {
        Self {
            repo: repo.into(),
            query_type: QueryType::SymbolLookup,
            query: symbol.into(),
            options_hash: Some(symbol_type.into()),
        }
    }

    /// Create a key for code search queries
    #[must_use]
    pub fn code_search(repo: Option<&str>, query: impl Into<String>) -> Self {
        Self {
            repo: repo.unwrap_or("*").to_string(),
            query_type: QueryType::CodeSearch,
            query: query.into(),
            options_hash: None,
        }
    }

    /// Create a key for code search with options
    #[must_use]
    pub fn code_search_with_options(
        repo: Option<&str>,
        query: impl Into<String>,
        options: &SearchOptions,
    ) -> Self {
        Self {
            repo: repo.unwrap_or("*").to_string(),
            query_type: QueryType::CodeSearch,
            query: query.into(),
            options_hash: Some(options.to_hash()),
        }
    }

    /// Create a key for similarity search queries
    #[must_use]
    pub fn similarity_search(repo: Option<&str>, query: impl Into<String>) -> Self {
        Self {
            repo: repo.unwrap_or("*").to_string(),
            query_type: QueryType::SimilaritySearch,
            query: query.into(),
            options_hash: None,
        }
    }
}

/// Search options that affect cache key uniqueness
#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    /// File pattern filter (glob)
    pub file_pattern: Option<String>,
    /// Maximum results to return
    pub max_results: Option<usize>,
    /// Whether to exclude test files
    pub exclude_tests: Option<bool>,
}

impl SearchOptions {
    /// Compute a hash of these options for use in cache keys
    #[must_use]
    pub fn to_hash(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        if let Some(ref fp) = self.file_pattern {
            hasher.update(fp.as_bytes());
        }
        if let Some(mr) = self.max_results {
            hasher.update(mr.to_le_bytes());
        }
        if let Some(et) = self.exclude_tests {
            hasher.update([et as u8]);
        }
        format!("{:x}", hasher.finalize())[..16].to_string()
    }
}

/// The key map, recency list and reverse file index are updated together.
#[derive(Default)]
struct CacheState {
    slots: HashMap<Arc<QueryCacheKey>, u32>,
    entries: LruSlab<QueryCacheEntry>,
    dependents: HashMap<String, HashSet<u32>>,
    stats: QueryCacheStats,
}

struct QueryCacheEntry {
    key: Arc<QueryCacheKey>,
    value: Arc<String>,
    created_at: Instant,
    files: HashSet<String>,
}

impl CacheState {
    fn remove(&mut self, slot: u32) -> Arc<String> {
        let entry = self.entries.remove(slot);
        self.slots.remove(&entry.key);
        for file in entry.files {
            if let Some(slots) = self.dependents.get_mut(&file) {
                slots.remove(&slot);
                if slots.is_empty() {
                    self.dependents.remove(&file);
                }
            }
        }
        entry.value
    }
}

/// Thread-safe query results with constant-time LRU promotion and file invalidation.
pub struct QueryCache {
    state: Mutex<CacheState>,
    capacity: usize,
    ttl: Duration,
}

impl QueryCache {
    /// Create a new query cache with specified capacity and TTL
    ///
    /// # Arguments
    ///
    /// * `capacity` - Maximum number of entries before LRU eviction
    /// * `ttl` - Time-to-live for entries
    ///
    /// # Panics
    ///
    /// Panics if capacity is 0
    #[must_use]
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        assert!(capacity > 0, "Cache capacity must be greater than 0");
        Self {
            state: Mutex::default(),
            capacity,
            ttl,
        }
    }

    /// Create a cache with default settings (1000 entries, 30 min TTL)
    #[must_use]
    pub fn default_settings() -> Self {
        Self::new(1000, Duration::from_secs(1800))
    }

    /// Insert a value with file dependencies for smart invalidation
    ///
    /// The `dependent_files` parameter specifies which files this cache
    /// entry depends on. When any of these files change, the entry will
    /// be invalidated.
    pub fn insert_with_files(
        &self,
        key: QueryCacheKey,
        value: String,
        dependent_files: Vec<String>,
    ) {
        let key = Arc::new(key);
        let files: HashSet<_> = dependent_files.into_iter().collect();
        let mut state = self.state.lock();
        if let Some(slot) = state.slots.get(&key).copied() {
            state.remove(slot);
        } else if state.slots.len() == self.capacity {
            if let Some(oldest) = state.entries.lru() {
                state.remove(oldest);
                state.stats.evictions += 1;
            }
        }
        let slot = state.entries.vacant_key();
        for file in &files {
            state
                .dependents
                .entry(file.clone())
                .or_default()
                .insert(slot);
        }
        state.slots.insert(Arc::clone(&key), slot);
        state.entries.insert(QueryCacheEntry {
            key,
            value: Arc::new(value),
            created_at: Instant::now(),
            files,
        });
    }

    /// Insert a value without file dependencies (repo-wide invalidation)
    pub fn insert(&self, key: QueryCacheKey, value: String) {
        self.insert_with_files(key, value, Vec::new());
    }

    /// Get a value from the cache
    ///
    /// Returns `None` if the key is not found or the entry has expired.
    /// Updates the LRU order on successful retrieval.
    #[must_use]
    pub fn get(&self, key: &QueryCacheKey) -> Option<String> {
        let value = {
            let mut state = self.state.lock();
            let Some(slot) = state.slots.get(key).copied() else {
                state.stats.misses += 1;
                return None;
            };
            let entry = state.entries.get_mut(slot);
            if entry.created_at.elapsed() > self.ttl {
                state.remove(slot);
                state.stats.expirations += 1;
                state.stats.misses += 1;
                return None;
            }
            let value = Arc::clone(&entry.value);
            state.stats.hits += 1;
            value
        };
        Some((*value).clone())
    }

    /// Remove an entry from the cache.
    pub fn remove(&self, key: &QueryCacheKey) -> Option<String> {
        let value = {
            let mut state = self.state.lock();
            let slot = *state.slots.get(key)?;
            state.remove(slot)
        };
        Some(Arc::unwrap_or_clone(value))
    }

    /// Invalidate all cache entries that depend on the given file
    ///
    /// This is the smart invalidation method - it only clears entries
    /// that are affected by the file change, not the entire cache.
    ///
    /// Returns the number of entries invalidated.
    pub fn invalidate_for_file(&self, file_path: &str) -> usize {
        let mut state = self.state.lock();
        let slots = state.dependents.remove(file_path).unwrap_or_default();
        let count = slots.len();
        for slot in slots {
            state.remove(slot);
        }
        state.stats.invalidations += count as u64;
        count
    }

    /// Invalidate all cache entries for a specific repository
    pub fn invalidate_for_repo(&self, repo: &str) {
        self.invalidate_matching(|key| key.repo == repo);
    }

    pub(crate) fn invalidate_matching(&self, matches: impl Fn(&QueryCacheKey) -> bool) {
        let mut state = self.state.lock();
        let slots: Vec<_> = state
            .slots
            .iter()
            .filter_map(|(key, slot)| matches(key).then_some(*slot))
            .collect();
        state.stats.invalidations += slots.len() as u64;
        for slot in slots {
            state.remove(slot);
        }
    }

    /// Clear all entries while retaining cumulative statistics.
    pub fn clear(&self) {
        let mut state = self.state.lock();
        state.slots.clear();
        state.dependents.clear();
        state.entries = LruSlab::new();
    }

    /// Get the current number of entries in the cache
    #[must_use]
    pub fn len(&self) -> usize {
        self.state.lock().slots.len()
    }

    /// Check if the cache is empty
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state.lock().slots.is_empty()
    }

    /// Get cache statistics
    #[must_use]
    pub fn stats(&self) -> QueryCacheStats {
        let state = self.state.lock();
        QueryCacheStats {
            size: state.slots.len(),
            capacity: self.capacity,
            ..state.stats.clone()
        }
    }

    /// Reset statistics counters.
    pub fn reset_stats(&self) {
        self.state.lock().stats = QueryCacheStats::default();
    }

    /// Prune expired entries
    ///
    /// This can be called periodically to clean up expired entries
    /// without waiting for them to be accessed.
    pub fn prune_expired(&self) {
        let mut state = self.state.lock();
        let expired: Vec<_> = state
            .entries
            .iter()
            .filter_map(|(slot, entry)| (entry.created_at.elapsed() > self.ttl).then_some(slot))
            .collect();
        state.stats.expirations += expired.len() as u64;
        for slot in expired {
            state.remove(slot);
        }
    }

    /// Get the number of files being tracked for invalidation
    #[must_use]
    pub fn tracked_files_count(&self) -> usize {
        self.state.lock().dependents.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn test_query_cache_key_symbol_lookup() {
        let key = QueryCacheKey::symbol_lookup("narsil-mcp", "CodeIntelEngine");
        assert_eq!(key.repo, "narsil-mcp");
        assert_eq!(key.query_type, QueryType::SymbolLookup);
        assert_eq!(key.query, "CodeIntelEngine");
        assert!(key.options_hash.is_none());
    }

    #[test]
    fn test_query_cache_key_symbol_lookup_with_type() {
        let key = QueryCacheKey::symbol_lookup_with_type("narsil-mcp", "CodeIntelEngine", "struct");
        assert_eq!(key.options_hash, Some("struct".to_string()));
    }

    #[test]
    fn test_query_cache_key_code_search() {
        let key = QueryCacheKey::code_search(Some("narsil-mcp"), "find_symbols");
        assert_eq!(key.repo, "narsil-mcp");
        assert_eq!(key.query_type, QueryType::CodeSearch);
        assert_eq!(key.query, "find_symbols");
    }

    #[test]
    fn test_query_cache_key_code_search_all_repos() {
        let key = QueryCacheKey::code_search(None, "find_symbols");
        assert_eq!(key.repo, "*");
    }

    #[test]
    fn test_query_cache_key_with_options() {
        let options = SearchOptions {
            file_pattern: Some("*.rs".to_string()),
            max_results: Some(10),
            exclude_tests: Some(true),
        };
        let key = QueryCacheKey::code_search_with_options(Some("repo"), "query", &options);
        assert!(key.options_hash.is_some());
    }

    #[test]
    fn test_search_options_hash_consistency() {
        let options1 = SearchOptions {
            file_pattern: Some("*.rs".to_string()),
            max_results: Some(10),
            exclude_tests: Some(true),
        };
        let options2 = SearchOptions {
            file_pattern: Some("*.rs".to_string()),
            max_results: Some(10),
            exclude_tests: Some(true),
        };
        assert_eq!(options1.to_hash(), options2.to_hash());
    }

    #[test]
    fn test_search_options_hash_differs() {
        let options1 = SearchOptions {
            file_pattern: Some("*.rs".to_string()),
            max_results: Some(10),
            exclude_tests: Some(true),
        };
        let options2 = SearchOptions {
            file_pattern: Some("*.py".to_string()),
            max_results: Some(10),
            exclude_tests: Some(true),
        };
        assert_ne!(options1.to_hash(), options2.to_hash());
    }

    #[test]
    fn test_query_cache_hit_miss() {
        let cache = QueryCache::new(100, Duration::from_secs(60));
        let key = QueryCacheKey::symbol_lookup("repo", "Symbol");

        // Miss on empty cache
        assert!(cache.get(&key).is_none());

        // Insert and hit
        cache.insert(key.clone(), "result".to_string());
        assert_eq!(cache.get(&key), Some("result".to_string()));

        // Verify stats
        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
    }

    #[test]
    fn test_query_cache_with_file_dependencies() {
        let cache = QueryCache::new(100, Duration::from_secs(60));
        let key = QueryCacheKey::symbol_lookup("repo", "Symbol");

        cache.insert_with_files(
            key.clone(),
            "result".to_string(),
            vec!["src/lib.rs".to_string(), "src/main.rs".to_string()],
        );

        assert_eq!(cache.get(&key), Some("result".to_string()));
        assert_eq!(cache.tracked_files_count(), 2);
    }

    #[test]
    fn test_partial_invalidation_single_file() {
        let cache = QueryCache::new(100, Duration::from_secs(60));

        // Insert entries with different file dependencies
        let key1 = QueryCacheKey::symbol_lookup("repo", "Symbol1");
        let key2 = QueryCacheKey::symbol_lookup("repo", "Symbol2");
        let key3 = QueryCacheKey::symbol_lookup("repo", "Symbol3");

        cache.insert_with_files(
            key1.clone(),
            "result1".to_string(),
            vec!["src/a.rs".to_string()],
        );
        cache.insert_with_files(
            key2.clone(),
            "result2".to_string(),
            vec!["src/b.rs".to_string()],
        );
        cache.insert_with_files(
            key3.clone(),
            "result3".to_string(),
            vec!["src/a.rs".to_string(), "src/c.rs".to_string()],
        );

        assert_eq!(cache.len(), 3);

        // Invalidate entries depending on src/a.rs
        let invalidated = cache.invalidate_for_file("src/a.rs");

        // key1 and key3 depend on src/a.rs, key2 doesn't
        assert_eq!(invalidated, 2);
        assert_eq!(cache.len(), 1);
        assert!(cache.get(&key1).is_none());
        assert_eq!(cache.get(&key2), Some("result2".to_string()));
        assert!(cache.get(&key3).is_none());
    }

    #[test]
    fn test_partial_invalidation_multiple_files() {
        let cache = QueryCache::new(100, Duration::from_secs(60));

        let key1 = QueryCacheKey::symbol_lookup("repo", "Symbol1");
        let key2 = QueryCacheKey::symbol_lookup("repo", "Symbol2");

        // key1 depends on files A and B
        cache.insert_with_files(
            key1.clone(),
            "result1".to_string(),
            vec!["src/a.rs".to_string(), "src/b.rs".to_string()],
        );
        // key2 depends on file C
        cache.insert_with_files(
            key2.clone(),
            "result2".to_string(),
            vec!["src/c.rs".to_string()],
        );

        // Invalidating B should only affect key1
        let inv1 = cache.invalidate_for_file("src/b.rs");
        assert_eq!(inv1, 1);
        assert!(cache.get(&key1).is_none());
        assert_eq!(cache.get(&key2), Some("result2".to_string()));

        // Invalidating C should affect key2
        let inv2 = cache.invalidate_for_file("src/c.rs");
        assert_eq!(inv2, 1);
        assert!(cache.get(&key2).is_none());
    }

    #[test]
    fn test_invalidation_nonexistent_file() {
        let cache = QueryCache::new(100, Duration::from_secs(60));
        let key = QueryCacheKey::symbol_lookup("repo", "Symbol");
        cache.insert_with_files(
            key.clone(),
            "result".to_string(),
            vec!["src/a.rs".to_string()],
        );

        // Invalidating a file that no entry depends on
        let invalidated = cache.invalidate_for_file("src/nonexistent.rs");
        assert_eq!(invalidated, 0);
        assert_eq!(cache.get(&key), Some("result".to_string()));
    }

    #[test]
    fn test_invalidate_for_repo() {
        let cache = QueryCache::new(100, Duration::from_secs(60));

        let key1 = QueryCacheKey::symbol_lookup("repo1", "Symbol1");
        let key2 = QueryCacheKey::symbol_lookup("repo1", "Symbol2");
        let key3 = QueryCacheKey::symbol_lookup("repo2", "Symbol1");

        cache.insert(key1.clone(), "result1".to_string());
        cache.insert(key2.clone(), "result2".to_string());
        cache.insert(key3.clone(), "result3".to_string());

        assert_eq!(cache.len(), 3);

        cache.invalidate_for_repo("repo1");

        assert_eq!(cache.len(), 1);
        assert!(cache.get(&key1).is_none());
        assert!(cache.get(&key2).is_none());
        assert_eq!(cache.get(&key3), Some("result3".to_string()));
    }

    #[test]
    fn test_ttl_expiration() {
        let cache = QueryCache::new(100, Duration::from_millis(50));
        let key = QueryCacheKey::symbol_lookup("repo", "Symbol");

        cache.insert(key.clone(), "result".to_string());
        assert_eq!(cache.get(&key), Some("result".to_string()));

        // Wait for TTL to expire
        thread::sleep(Duration::from_millis(60));

        // Should return None and count as expired
        assert!(cache.get(&key).is_none());

        let stats = cache.stats();
        assert_eq!(stats.expirations, 1);
    }

    #[test]
    fn test_lru_eviction() {
        let cache = QueryCache::new(3, Duration::from_secs(60));

        let key1 = QueryCacheKey::symbol_lookup("repo", "Symbol1");
        let key2 = QueryCacheKey::symbol_lookup("repo", "Symbol2");
        let key3 = QueryCacheKey::symbol_lookup("repo", "Symbol3");
        let key4 = QueryCacheKey::symbol_lookup("repo", "Symbol4");

        cache.insert(key1.clone(), "result1".to_string());
        cache.insert(key2.clone(), "result2".to_string());
        cache.insert(key3.clone(), "result3".to_string());

        assert_eq!(cache.len(), 3);

        // Access key1 to make it recently used
        let _ = cache.get(&key1);

        // Insert new key, should evict key2 (least recently used)
        cache.insert(key4.clone(), "result4".to_string());

        assert_eq!(cache.len(), 3);
        assert!(cache.get(&key2).is_none()); // Evicted
        assert!(cache.get(&key1).is_some()); // Still present
        assert!(cache.get(&key3).is_some()); // Still present
        assert!(cache.get(&key4).is_some()); // Newly added

        let stats = cache.stats();
        assert_eq!(stats.evictions, 1);
    }

    #[test]
    fn test_lru_eviction_cleans_file_dependencies() {
        let cache = QueryCache::new(2, Duration::from_secs(60));

        let key1 = QueryCacheKey::symbol_lookup("repo", "Symbol1");
        let key2 = QueryCacheKey::symbol_lookup("repo", "Symbol2");
        let key3 = QueryCacheKey::symbol_lookup("repo", "Symbol3");

        cache.insert_with_files(
            key1.clone(),
            "result1".to_string(),
            vec!["src/a.rs".to_string()],
        );
        cache.insert_with_files(
            key2.clone(),
            "result2".to_string(),
            vec!["src/b.rs".to_string()],
        );

        // key1 should be evicted when we insert key3
        cache.insert_with_files(
            key3.clone(),
            "result3".to_string(),
            vec!["src/c.rs".to_string()],
        );

        // Invalidating src/a.rs shouldn't affect anything since key1 was evicted
        let invalidated = cache.invalidate_for_file("src/a.rs");
        assert_eq!(invalidated, 0);
    }

    #[test]
    fn test_clear() {
        let cache = QueryCache::new(100, Duration::from_secs(60));

        let key1 = QueryCacheKey::symbol_lookup("repo", "Symbol1");
        let key2 = QueryCacheKey::symbol_lookup("repo", "Symbol2");

        cache.insert_with_files(key1, "result1".to_string(), vec!["src/a.rs".to_string()]);
        cache.insert_with_files(key2, "result2".to_string(), vec!["src/b.rs".to_string()]);

        assert_eq!(cache.len(), 2);
        assert_eq!(cache.tracked_files_count(), 2);

        cache.clear();

        assert!(cache.is_empty());
        assert_eq!(cache.tracked_files_count(), 0);
    }

    #[test]
    fn test_prune_expired() {
        let cache = QueryCache::new(100, Duration::from_millis(50));

        let key1 = QueryCacheKey::symbol_lookup("repo", "Symbol1");
        let key2 = QueryCacheKey::symbol_lookup("repo", "Symbol2");

        cache.insert_with_files(key1, "result1".to_string(), vec!["src/a.rs".to_string()]);
        cache.insert_with_files(key2, "result2".to_string(), vec!["src/b.rs".to_string()]);

        thread::sleep(Duration::from_millis(60));

        // Add a fresh entry
        let key3 = QueryCacheKey::symbol_lookup("repo", "Symbol3");
        cache.insert_with_files(
            key3.clone(),
            "result3".to_string(),
            vec!["src/c.rs".to_string()],
        );

        assert_eq!(cache.len(), 3);

        cache.prune_expired();

        // Only key3 should remain
        assert_eq!(cache.len(), 1);
        assert!(cache.get(&key3).is_some());
    }

    #[test]
    fn test_stats_hit_rate() {
        let cache = QueryCache::new(100, Duration::from_secs(60));
        let key = QueryCacheKey::symbol_lookup("repo", "Symbol");

        // 3 misses
        let _ = cache.get(&key);
        let _ = cache.get(&key);
        let _ = cache.get(&key);

        cache.insert(key.clone(), "result".to_string());

        // 1 hit
        let _ = cache.get(&key);

        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 3);
        assert!((stats.hit_rate() - 25.0).abs() < 0.01);
    }

    #[test]
    fn test_invalidation_stats() {
        let cache = QueryCache::new(100, Duration::from_secs(60));
        let key = QueryCacheKey::symbol_lookup("repo", "Symbol");

        cache.insert_with_files(key, "result".to_string(), vec!["src/a.rs".to_string()]);
        cache.invalidate_for_file("src/a.rs");

        let stats = cache.stats();
        assert_eq!(stats.invalidations, 1);
    }

    #[test]
    fn test_update_existing_entry() {
        let cache = QueryCache::new(100, Duration::from_secs(60));
        let key = QueryCacheKey::symbol_lookup("repo", "Symbol");

        cache.insert_with_files(
            key.clone(),
            "result1".to_string(),
            vec!["src/a.rs".to_string()],
        );
        assert_eq!(cache.get(&key), Some("result1".to_string()));

        // Update with new value and different files
        cache.insert_with_files(
            key.clone(),
            "result2".to_string(),
            vec!["src/b.rs".to_string()],
        );
        assert_eq!(cache.get(&key), Some("result2".to_string()));
        assert_eq!(cache.len(), 1);

        // Old file dependency should not affect this entry anymore
        let invalidated = cache.invalidate_for_file("src/a.rs");
        assert_eq!(invalidated, 0);
        assert_eq!(cache.get(&key).as_deref(), Some("result2"));
        assert_eq!(cache.tracked_files_count(), 1);
        assert_eq!(cache.invalidate_for_file("src/b.rs"), 1);
        assert_eq!(cache.tracked_files_count(), 0);
    }

    #[test]
    fn concurrent_writes_keep_capacity_and_file_links_consistent() {
        let cache = QueryCache::new(8, Duration::from_secs(60));
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for worker in 0..8 {
                let cache = &cache;
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for item in 0..32 {
                        let name = format!("{worker}-{item}");
                        let key = QueryCacheKey::symbol_lookup("repo", &name);
                        cache.insert_with_files(key, name.clone(), vec![name]);
                    }
                });
            }
        });
        let stats = cache.stats();
        assert_eq!(stats.size, 8);
        assert_eq!(stats.evictions, 8 * 32 - 8);
        assert_eq!(cache.tracked_files_count(), 8);
    }

    #[test]
    fn test_default_settings() {
        let cache = QueryCache::default_settings();
        assert_eq!(cache.capacity, 1000);
    }

    #[test]
    #[should_panic(expected = "capacity must be greater than 0")]
    fn test_zero_capacity_panics() {
        let _cache = QueryCache::new(0, Duration::from_secs(60));
    }

    #[test]
    fn test_concurrent_access() {
        use std::sync::Arc;

        let cache = Arc::new(QueryCache::new(1000, Duration::from_secs(60)));

        let handles: Vec<_> = (0..10)
            .map(|i| {
                let cache = Arc::clone(&cache);
                thread::spawn(move || {
                    for j in 0..100 {
                        let key = QueryCacheKey::symbol_lookup(
                            format!("repo{}", i),
                            format!("Symbol{}", j),
                        );
                        cache.insert_with_files(
                            key.clone(),
                            format!("result{}", j),
                            vec![format!("src/file{}.rs", j)],
                        );
                        let _ = cache.get(&key);
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap();
        }

        // Should have many entries
        assert!(!cache.is_empty());
    }

    #[test]
    fn test_similarity_search_key() {
        let key = QueryCacheKey::similarity_search(Some("repo"), "code snippet");
        assert_eq!(key.repo, "repo");
        assert_eq!(key.query_type, QueryType::SimilaritySearch);
        assert_eq!(key.query, "code snippet");
    }

    #[test]
    fn test_query_cache_stats_default() {
        let stats = QueryCacheStats::default();
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.misses, 0);
        assert_eq!(stats.evictions, 0);
        assert_eq!(stats.expirations, 0);
        assert_eq!(stats.invalidations, 0);
        assert_eq!(stats.size, 0);
        assert_eq!(stats.capacity, 0);
        assert_eq!(stats.hit_rate(), 0.0);
    }

    #[test]
    fn test_reset_stats() {
        let cache = QueryCache::new(100, Duration::from_secs(60));
        let key = QueryCacheKey::symbol_lookup("repo", "Symbol");

        cache.insert(key.clone(), "result".to_string());
        let _ = cache.get(&key);
        let _ = cache.get(&QueryCacheKey::symbol_lookup("repo", "Missing"));

        let stats = cache.stats();
        assert!(stats.hits > 0 || stats.misses > 0);

        cache.reset_stats();

        let stats_after = cache.stats();
        assert_eq!(stats_after.hits, 0);
        assert_eq!(stats_after.misses, 0);
        assert_eq!(stats_after.evictions, 0);
        assert_eq!(stats_after.expirations, 0);
        assert_eq!(stats_after.invalidations, 0);
    }
}
