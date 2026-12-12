use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CACHE_CONTROL, EXPIRES, HeaderMap, HeaderValue, PRAGMA, SET_COOKIE};
use hyper::{Response, StatusCode};
use uuid::Uuid;

const NUM_SHARDS: usize = 16;
const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB max cached document size

/// Owned key allocated **only** on a cache MISS so [`ResponseCache::get`] remains 0-allocation!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCacheKey {
    hash: u64,
    pub shop_uuid: Uuid,
    pub host: Arc<str>,
    pub path_and_query: Arc<str>,
}

#[derive(Debug, Clone)]
struct CachedEntry {
    shop_uuid: Uuid,
    host: Arc<str>,
    path_and_query: Arc<str>,
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    expires_at: Instant,
}

impl CachedEntry {
    #[inline]
    fn matches(&self, shop_uuid: Uuid, host: &str, path_and_query: &str) -> bool {
        self.shop_uuid == shop_uuid
            && self.host.as_ref() == host
            && self.path_and_query.as_ref() == path_and_query
    }
}

/// Cache-line-aligned shard preventing cross-core false sharing on multi-die CPUs.
#[repr(align(64))]
#[derive(Debug)]
struct CacheShard {
    entries: RwLock<HashMap<u64, CachedEntry>>,
}

impl Default for CacheShard {
    fn default() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }
}

/// Bounded, sharded in-memory short-TTL HTTP response micro-cache.
///
/// Replaces ATS for short-lived dynamic/HTML caches (e.g. 5-minute `facebookexternalhit/1.1`
/// HTML cache). `get()` hashes borrowed `&str` slices on the stack with **zero heap allocations**
/// and clones `Bytes` via atomic reference counting on HIT.
#[derive(Debug)]
pub struct ResponseCache {
    shards: [CacheShard; NUM_SHARDS],
    max_entries_per_shard: usize,
    max_body_bytes: usize,
}

impl Default for ResponseCache {
    fn default() -> Self {
        Self::new(4096, DEFAULT_MAX_BODY_BYTES)
    }
}

impl ResponseCache {
    pub fn new(max_total_entries: usize, max_body_bytes: usize) -> Self {
        let per_shard = (max_total_entries / NUM_SHARDS).max(16);
        Self {
            shards: std::array::from_fn(|_| CacheShard::default()),
            max_entries_per_shard: per_shard,
            max_body_bytes,
        }
    }

    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Zero-allocation lookup by borrowed `(shop_uuid, host, path_and_query)`.
    pub fn get(
        &self,
        shop_uuid: Uuid,
        host: &str,
        path_and_query: &str,
    ) -> Option<Response<Full<Bytes>>> {
        let hash = compute_hash(shop_uuid, host, path_and_query);
        let shard = &self.shards[(hash as usize) & (NUM_SHARDS - 1)];

        let guard = shard.entries.read().ok()?;
        let entry = guard.get(&hash)?;

        if !entry.matches(shop_uuid, host, path_and_query) || Instant::now() >= entry.expires_at {
            return None;
        }

        let mut resp = Response::new(Full::new(entry.body.clone()));
        *resp.status_mut() = entry.status;
        *resp.headers_mut() = entry.headers.clone();
        Some(resp)
    }

    /// Constructs an owned [`PendingCacheKey`] when a cacheable request misses in `ResponseCacheFilter`.
    pub fn prepare_miss_key(
        &self,
        shop_uuid: Uuid,
        host: &str,
        path_and_query: &str,
    ) -> PendingCacheKey {
        let hash = compute_hash(shop_uuid, host, path_and_query);
        PendingCacheKey {
            hash,
            shop_uuid,
            host: Arc::from(host),
            path_and_query: Arc::from(path_and_query),
        }
    }

    /// Sanitizes and stores an upstream `200 OK` response, returning the client-safe response
    /// (`Set-Cookie` stripped and `Cache-Control: private, no-store` enforced for downstream proxies).
    pub fn store_and_sanitize(
        &self,
        key: PendingCacheKey,
        status: StatusCode,
        mut headers: HeaderMap,
        body: Bytes,
        ttl: Duration,
    ) -> Response<Full<Bytes>> {
        // Never leak or cache origin session cookies on bot/public micro-cache routes.
        headers.remove(SET_COOKIE);
        headers.remove(PRAGMA);
        headers.remove(EXPIRES);
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));

        if status == StatusCode::OK && body.len() <= self.max_body_bytes && !ttl.is_zero() {
            let shard = &self.shards[(key.hash as usize) & (NUM_SHARDS - 1)];
            if let Ok(mut guard) = shard.entries.write() {
                if guard.len() >= self.max_entries_per_shard && !guard.contains_key(&key.hash) {
                    let now = Instant::now();
                    guard.retain(|_, v| v.expires_at > now);
                    // Bounded eviction fallback if shard is still full of live entries
                    if guard.len() >= self.max_entries_per_shard
                        && let Some(&victim) = guard.keys().next()
                    {
                        guard.remove(&victim);
                    }
                }

                guard.insert(
                    key.hash,
                    CachedEntry {
                        shop_uuid: key.shop_uuid,
                        host: key.host,
                        path_and_query: key.path_and_query,
                        status,
                        headers: headers.clone(),
                        body: body.clone(),
                        expires_at: Instant::now() + ttl,
                    },
                );
            }
        }

        let mut resp = Response::new(Full::new(body));
        *resp.status_mut() = status;
        *resp.headers_mut() = headers;
        resp
    }
}

#[inline]
fn compute_hash(shop_uuid: Uuid, host: &str, path_and_query: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    shop_uuid.as_u128().hash(&mut hasher);
    host.hash(&mut hasher);
    path_and_query.hash(&mut hasher);
    hasher.finish()
}
