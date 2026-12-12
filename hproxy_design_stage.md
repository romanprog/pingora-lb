# `hproxy` — Architectural State & Design Specification

**Specification Version:** `2026-12-11` | **Component:** L7 Reverse Proxy Engine (Horoshop SaaS Data Plane)

---

## 1. Context & Engineering Principles

- **Purpose:** High-performance L7 HTTP/1.1 & HTTP/2 reverse proxy written in Rust (`tokio` single-threaded `current_thread` runtime per worker + `LocalSet` + `SO_REUSEPORT`, `rustls`, `hyper`, `pingora-ketama`), engineered for 25–50G vRack links behind the `hlb` L4 load balancer (`PROXY` protocol v2 with TLVs: `0x02` `authority`/SNI, `0x05` `unique_id`, `0xE0` `ja4`).
- **Legacy Replacement:**
  - Collapses the multi-hop per-node `HCA` data plane (`HAProxy -> Unix Socket -> Envoy`) into a single Rust process.
  - Decouples Apache Traffic Server (`ATS`) from per-node raw-NVMe sidecars into a **pure static CloudFront CDN cache fleet** balanced via a consistent Ketama hash ring.
  - Moves short-TTL HTML/API micro-caches (such as the 5-minute Facebook crawler HTML cache with request coalescing) out of ATS into `hproxy`'s native in-memory `ResponseCacheFilter` (eliminating ATS `X-Backend-Host` K8s routing hacks and SSRF surface).
- **Core Principle:** Config-time compilation + straight-line zero-allocation hot path, minimal external dependencies (`unsafe_code = "forbid"`), and deliberate rejection of a generic string-interpreted rule engine (avoiding the Inner-Platform Effect). Dynamic configuration from MCP is compiled once on the ingestion thread into flat, phase-separated execution pipelines (`PreTlsPipeline` and `L7Pipeline`) using static `enum` dispatch, while upstream wire preparation lives directly inside each concrete Upstream executor.
- **Control Plane (MCP, Go):** Singleton Management Control Plane with an in-memory cache and SQLite storage on Ceph PVC. Proxy nodes remain fully autonomous once configuration is loaded. Config updates stream over a single unified bidirectional gRPC protocol v2 (replacing both legacy HAProxy `:8082` gRPC and Envoy `:8081` Delta xDS). All heavy canonicalization (CIDR parsing, interval sorting, overlapping/adjacent range merging, and sublist flattening) happens once on MCP.

---

## 2. Implemented & Hardened Foundation

### 2.1 TLS, `PROXY` v2 & HTTP Protocol Hardening

1. **SNI Normalization:** `tlvs.authority` from `PROXY` v2 is normalized to ASCII lowercase once at connection start (zero allocation when already lowercase). `Condition` matcher constructors for SNI also normalize patterns to lowercase at build time.
2. **Parser Differential Protection (`hlb` vs `rustls`):** Immediately after the TLS handshake completes, `tls_conn.server_name()` is compared (`eq_ignore_ascii_case`) against the `sni` extracted by `hlb` in the `PROXY` v2 TLV. Any mismatch logs a `WARN` and drops the connection.
3. **Strict `Host` / `:authority` Validation (`extract_host`):**
   - Rejects requests containing duplicate `Host` headers (`400 Bad Request`, preventing HTTP Request Smuggling per RFC 9112).
   - When both URI `:authority` and `Host` header are present, enforces case-insensitive equality (`400` on mismatch).
   - Rejects empty hosts (`Host: :443`), non-numeric ports, and IPv6 literals.
4. **HTTP/2 Tenant Isolation (`421 Misdirected Request`):**
   - `ConnCtx` stores only `sni_shop_uuid: Option<Uuid>` rather than `Arc<ShopConfig>`. This prevents pinning superseded `ShopConfig` allocations across long-lived HTTP/2 connections and guarantees `handle_request` always evaluates against the freshest `host_shop` from the latest `ConfigSnapshot`.
   - Cross-domain requests within the same tenant (`example.com` <-> `www.example.com`) succeed, while cross-tenant hopping over a shared wildcard certificate is rejected with `421`.

### 2.2 Configuration State Management (`ConfigManager`)

- Traffic workers read active configuration lock-free via `ArcSwap<ConfigSnapshot>`.
- Replaced `std::sync::Mutex<()>` (which risked permanently wedging `is_applying()` on a poisoned mutex) with `AtomicBool` + RAII `ApplyGuard` (`Drop`, guaranteeing flag reset on early `Err` return or panic).
- Concurrent update attempts return `Ok(current_version)` with a local `WARN` log to avoid tripping error counters and full-snapshot storms on MCP.
- **Deferred `TODO(protocol-v2)`:** If MCP restarts while `hproxy` is mid-way through applying a heavy initial snapshot (`active.version == 0`), returning `Ok(0)` immediately causes MCP to re-send snapshots until protocol backoff (up to 24s) or completion of the in-flight apply. To be addressed in protocol v2 via an explicit `APPLYING` / `BUSY` ACK status or a sequential stream apply queue.

---

## 3. IP Lists Architecture (Unified Whitelist & Blacklist)

### 3.1 Single Whitelist & Single Blacklist (No Named List References)

- Rules on `hproxy` never reference external lists by string name (`ListStore` omitted). This eliminates dangling references, type mismatches, and delta ordering races by design.
- **Unified `ip_whitelist` and `ip_blacklist` on Proxy, `list_of_lists` on MCP:**
  - Verified against production: legacy `whitelist` and `bot_whitelist` serve the same purpose and are unified into **one single `ip_whitelist: Arc<IpSet>`** (~3,000 CIDRs covering internal/QA networks and verified crawlers) and **one single `ip_blacklist: Arc<IpSet>`** (multi-million-entry botnet feeds), plus **`cloudflare_ips: Arc<IpSet>`** for the CDN client-IP trust boundary.
  - On the **MCP API**, lists are managed as **named sublists (`list_of_lists`)** with full row-level SQL storage, search, and CRUD.
  - Before pushing to `hproxy`, MCP flattens all whitelist sublists into one canonical `ip_whitelist` and all blacklist sublists into one canonical `ip_blacklist`.

### 3.2 `IpSet` Representation (DB to `hproxy` RAM)

Every single IP and CIDR subnet is represented uniformly as a closed numeric range `[start, end]`:

| System Layer | Data Format | Characteristics & Operation Cost |
| :--- | :--- | :--- |
| **DB / MCP (Go)** | Row-level storage for CRUD | Sorts intervals and merges overlapping/adjacent ranges into a flat, non-overlapping array prior to dispatch. |
| **Protobuf (gRPC)** | `repeated fixed32 v4_ranges`, `bytes v6_ranges` | Packed flat buffers: `[start, end]` pairs for IPv4; 32-byte Big-Endian blocks (`start_16b` + `end_16b`) for IPv6. |
| **Rust (`hproxy`)** | `IpSet { v4: Box<[(u32, u32)]>, v6: Box<[(u128, u128)]> }` | Zero external crates, ~8 bytes per IPv4 range (~20 MB for 2.5M entries in one contiguous allocation). Single `O(N)` monotonicity check (~1.5 ms) on ingest. Lookup via `partition_point` in ~15–25 ns with 0 allocations. |

```rust
pub struct IpSet {
    pub v4: Box<[(u32, u32)]>,
    pub v6: Box<[(u128, u128)]>,
}

impl IpSet {
    #[inline(always)]
    pub fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        let target = u32::from(ip);
        let idx = self.v4.partition_point(|&(_, end)| end < target);
        idx < self.v4.len() && self.v4[idx].0 <= target
    }

    #[inline(always)]
    pub fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        let target = u128::from(ip);
        let idx = self.v6.partition_point(|&(_, end)| end < target);
        idx < self.v6.len() && self.v6[idx].0 <= target
    }
}
```

---

## 4. Pipeline, Filters, Short-TTL Cache & Upstream Architecture

### 4.1 Architectural Separation: Two Filter Pipelines + Direct Upstream Executors

`hproxy` avoids both a catch-all multi-phase `dyn ProxyFilter` trait and over-abstracted "upstream filter pipelines":

1. **Two Strictly Scoped Filter Pipelines (`PreTlsPipeline` and `L7Pipeline`):**
   - **Pre-TLS Phase (`Box<[PreTlsStep]>`)**: Connection-level admission before TLS crypto (`Continue | Reject`).
   - **L7 Request Phase (`Box<[L7Step]>`)**: HTTP security, edge header normalization, per-route header mutation, short-TTL in-memory caching, and **Upstream Route Selection** (`Continue | Respond(Response) | Route(SelectedUpstream)`).
   - Each filter lives in its own isolated module (`src/filters/*.rs`) implementing `trait PreTlsFilter` or `trait L7Filter`, wrapped in a flat sum-type `enum` (`PreTlsStep`, `L7Step`) for single-allocation contiguous storage and static branch dispatch.
   - **Zero Post-Pipeline Header Mutation:** Every filter that terminates with `L7Verdict::Route(...)` ensures `req` is already 100% prepared for the wire. `AtsRouteFilter` sets `(X-project-uuid, X-cache-gen)` and exits via `Route(AtsCdn)` *before* `SetHeadersFilter` runs, so secret MCP `backend_headers` (`X-db-master`, Redis URLs, custom `Variables`) are only ever added to requests continuing toward K8s `ShopBackend` / `CachedBackend` routes.

```rust
pub enum SelectedUpstream {
    /// MCP technical endpoint (`mcp-api:8088`) for `/.well-known/acme-challenge/*`.
    TechMcpApi,
    /// Standalone ATS cache fleet balanced via `pingora-ketama` consistent hash ring.
    AtsCdn {
        shop_uuid: Uuid,
        cache_generation: u32,
    },
    /// K8s tenant backend pod pool (serves both main PHP monolith and `{id}-api-v2` pools).
    Backend {
        pool_id: Arc<str>,
        policy: RoutePolicy, // Standard (600s, 2 connect-reset retries) | LongRunning (3600s idle, 0 retries)
    },
    /// Cache-filling backend wrapper returned by `ResponseCacheFilter` on a cache MISS.
    CachedBackend {
        pool_id: Arc<str>,
        cache: Arc<ResponseCache>,
        cache_key: PendingCacheKey,
        ttl: Duration,
    },
}

pub enum L7Verdict {
    Continue,
    /// Short-circuit at the edge (400, 403, 404, 421, 429, 503, or in-memory cache HIT).
    Respond(Response<Full<Bytes>>),
    /// Filter pipeline complete: `req` headers are ready, dispatch to this Upstream.
    Route(SelectedUpstream),
}
```

### 4.2 Context Separation & Cloudflare Client-IP Trust Boundary

A single HTTP/2 connection from a Cloudflare edge node multiplexes requests from many distinct buyers (`CF-Connecting-IP`). TCP peer metadata (`ConnCtx`) and per-request buyer metadata (`L7Ctx`) are strictly separated:

- **`ConnCtx` (Connection Lifetime, created before TLS):**
  - Holds `trace_id: Arc<str>`, `peer_addr: SocketAddr`, `sni: Arc<str>`, `ja4: Option<Arc<str>>`, `sni_shop_uuid: Option<Uuid>`, `is_trusted_cdn: bool` (`cloudflare_ips.contains(peer_ip)`), `is_tcp_whitelisted: bool`, and `tls_version: &'static str`.
- **`L7Ctx<'a>` (Per-Request Stack Scratchpad, 0 heap allocations):**
  - Holds `conn: &'a ConnCtx`, `shop_uuid: Option<Uuid>`, `host: &'a str`, `real_ip: IpAddr`, `is_whitelisted: bool`, `country: [u8; 2]`, `tier: CountryTier`, `is_static: bool`, `is_api: bool`, and `matched_shadow_rule: Option<Arc<str>>`. *(Zero hidden side-channel state between filters!)*
- **Boolean Flag Exclusion vs. Early-Return `Allow`:**
  - `RealIpFilter` sets `ctx.is_whitelisted = snap.ip_whitelist.contains(ctx.real_ip)` and returns `Continue`.
  - Individual rate-limit, blacklist, captcha, and maintenance filters check `if self.skip_whitelisted && ctx.is_whitelisted { return Continue; }` (allowing specific crawler UA throttles to opt out of `skip_whitelisted` when needed, while guaranteeing whitelisted traffic never skips route selection).

### 4.3 End-to-End Connection & Request Lifecycle

#### Phase 1 — Pre-TLS Pipeline (`snap.pre_tls`, per TCP connection)
1. **`PreTlsIpFlagsFilter`:** Sets `conn.is_trusted_cdn` (`cloudflare_ips`) and `conn.is_tcp_whitelisted` (`ip_whitelist`).
2. **`PreTlsBlacklistFilter`:** When `!is_trusted_cdn && !is_tcp_whitelisted`, drops connections matching `ip_blacklist` before TLS cryptography. *(Trusted CDN peers pass through so `CF-Connecting-IP` can be inspected at L7.)*
3. **`PreTlsRulesFilter`:** Evaluates dynamic `PreTlsRuleSet` (`client_ip`, `sni`, `ja4` in `Enforce` or `Shadow` mode).

#### Phase 2 — TLS Handshake
1. Rewind over-read bytes after `PROXY` v2 via `PrefixedStream` and perform `rustls` handshake (`ResolvesServerCert` lock-free lookup in `CertTable` + shared ticket resumption).
2. Enforce `hlb` TLV SNI vs. `rustls` `ClientHello` SNI equality and negotiate ALPN (`h2` or `http/1.1`).

#### Phase 3a — Global L7 Pipeline (`snap.global_l7`, per HTTP request)
*Protocol validation:* `extract_host` (`400 Bad Request` on missing/duplicate/mismatched `Host` / `:authority`).

1. **`RealIpFilter`:** Enforces Cloudflare trust boundary (`CF-Connecting-IP` if `conn.is_trusted_cdn`, else `conn.peer_addr.ip()`), sets `ctx.real_ip` and `ctx.is_whitelisted`, strips spoofed headers, and writes `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`, `requestid`, and `X-Whitelisted`.
2. **`DeniedPathsFilter`:** Hard edge `403` for internal service prefixes/paths (e.g., `/horoshop_services/`, restricted exports).
3. **`AcmeTechRouteFilter`:** Matches `/.well-known/acme-challenge/*` and immediately returns **`L7Verdict::Route(SelectedUpstream::TechMcpApi)`** — bypassing shop lookup (`404`) and shop `Blocked`/`Maintenance` gates so Let's Encrypt HTTP-01 and `mcp-check-{id}` domain validations always succeed.
4. *(Tenant Resolution Gate)*: Lookup `host_shop = snap.routes.find_by_host(host)` (`404` if unknown) and verify `conn.sni_shop_uuid == Some(host_shop.uuid)` (`421 Misdirected Request` on cross-tenant H2 attempt).
5. **`GeoIpAndClassifyFilter`:** Resolves `ctx.country` (`[u8; 2]`) via flat GeoIP table, writes `X-Country-Code`, maps `ctx.tier` (`Home`, `Trusted`, `Restricted`, `Default`), and classifies `ctx.is_static` and `ctx.is_api`.
6. **`L7BlacklistFilter`:** Unless `ctx.is_whitelisted`: checks `ip_blacklist` for CDN-proxied buyers, `CountrySet` (`[u64; 11]` bitmask), and `Referer` denylist -> `Respond(403)`.
7. **`RateLimitFilter` (Compiled Dynamic MCP Rules):** Evaluates `Enforce`/`Shadow` rules with `when` predicates (`UserAgent`, `CountryIn`/`CountryTier`, `Path`, `Method`, `ExcludeStatic`) against sharded `StickTable`s keyed by `Shop` (`u128`), `ShopIp` (`(u128, IpAddr)`), or `Ip` (`IpAddr`) -> `Respond(429)`.
8. **`TieredRateLimitFilter` (`BaseRateLimit`):** Skips `ctx.is_static` and `ctx.is_whitelisted`. Keyed by `(shop_uuid, real_ip)` across 4 country tiers (`home`, `trusted`, `restricted`, `default`) plus dedicated `POST` / `POST API` limits -> `Respond(429)`.

| Tier | Countries | Purpose & Behavior |
| :--- | :--- | :--- |
| `home` | `[UA]` | Domestic traffic; highest navigation and API thresholds. |
| `trusted` | `[PL, DE, CZ, SK, HU, RO, BG, LT, LV, EE, MD]` | Trusted partner regions with elevated thresholds. |
| `restricted` | `[CN, RU, KP, IR]` | High-risk regions; tight navigation and API thresholds. |
| `default` | All other countries | Baseline rate-limit profile. |

9. **`CaptchaGuardFilter`:** Per-shop (`shop_uuid`) foreign-traffic surge detector on watched paths (e.g., `/filter/`). Dual Schmitt-trigger hysteresis (`on_rate`/`off_rate` soft, `hard_on_rate`/`hard_off_rate` + `badCountries` hard). Strips spoofed challenge headers and writes `X-Horoshop-Challenge: true` (or `X-Horoshop-Challenge-Hard: true`) directly onto `req`.

#### Phase 3b — Per-Shop L7 Pipeline (`host_shop.l7`, compiled per `ShopConfig`)
The ordering of the per-shop pipeline enforces both credential isolation and route precedence without any post-pipeline header mutations:

1. **`StaticPageFilter` *(registered only if `Blocked` or `Maintenance`)*:**
   - `Blocked` -> `Respond(429)` (`Retry-After: 3600`, zero-copy `Bytes` HTML); no further steps compiled for blocked shops.
   - `Maintenance` -> `Respond(503)` (`Retry-After: 120`, zero-copy `Bytes` HTML), skipped when `ctx.is_whitelisted`.
2. **`AtsRouteFilter`:**
   - Matches static CDN image/favicon paths, injects **only** the shop's two fixed protocol headers `(X-project-uuid, X-cache-gen)` directly onto `req`, and exits immediately with **`Route(SelectedUpstream::AtsCdn { ... })`**.
   - Because it returns before Step 3, secret database/Redis headers never touch ATS or CloudFront.
3. **`SetHeadersFilter` (`HeaderAddFilter`):**
   - Safe zone (every surviving request past Step 2 targets a K8s `ShopBackend`). Injects all pre-validated dynamic MCP `backend_headers: Box<[(HeaderName, HeaderValue)]>` (`X-db-master`, `X-db-slave`, Redis URLs, `X-project-uuid`, `X-cache-gen`, custom `Variables` — with reserved edge header names rejected at config-compile time) and returns `Continue`.
4. **`ApiV2BackendRouteFilter` *(compiled only when `shop.api_v2_pool` is active)*:**
   - Matches `path == "/api/v2"` or `path.starts_with("/api/v2/")` -> **`Route(SelectedUpstream::Backend { pool_id: api_v2_pool, policy: Standard })`**.
5. **`LongRunningRouteFilter` *(compiled only when long-running routes are configured)*:**
   - Matches import/feed paths (running before `ResponseCacheFilter` so multi-minute exports are never buffered in RAM) -> **`Route(SelectedUpstream::Backend { pool_id: main_pool, policy: LongRunning })`**.
6. **`ResponseCacheFilter` (In-Memory Short-TTL Micro-Cache & Cache-Aware Backend Route):**
   - Replaces ATS for short-lived dynamic/HTML caches (initially static rules such as `GET`/`HEAD` from `facebookexternalhit/1.1` with `300s` TTL; designed for future dynamic MCP cache rules).
   - **Non-matching request:** Returns `Continue` (falls through to Step 7).
   - **Cache HIT:** Returns **`L7Verdict::Respond(cached_response)`** directly from `hproxy` RAM (`Bytes::clone()`, zero network hop).
   - **Cache MISS:** `req` already carries all `backend_headers` from Step 3; returns **`L7Verdict::Route(SelectedUpstream::CachedBackend { pool_id: main_pool, cache, cache_key, ttl })`**.
7. **`DefaultBackendRouteFilter` *(always final step)*:**
   - Returns **`Route(SelectedUpstream::Backend { pool_id: main_pool, policy: Standard })`**.

#### Phase 4 — Upstream Execution & Response Tail
Because `req` arrives from Phase 3 with all headers finalized, Upstream executors perform pure transport/pool I/O:

1. **`TechMcpApi`:** Forwards `req` directly to `mcp-api:8088` (`5s` timeout).
2. **`AtsCdn`:** Hashes `(shop_uuid, cache_generation, path)` onto the `pingora-ketama` ring across the standalone ATS fleet (`:8090`, `15s` timeout), walking the ring on node failure.
3. **`Backend { pool_id, policy }`:** Picks a pod in `pool_id` (`{id}` or `{id}-api-v2`) via P2C / Round-Robin and executes HTTP/1.1 with `policy` timeouts and safe connection-reset retries.
4. **`CachedBackend { pool_id, cache, cache_key, ttl }`:** Coalesces concurrent identical misses (singleflight / Read-While-Writer), fetches via `Backend`, stores `200 OK` payloads (within max object size, stripping `Set-Cookie` / `Pragma` / `Expires`) into `cache` for `ttl`, and rewrites client `Cache-Control: private, no-store`.
5. **Response Tail:** Stamps mandatory security response headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`) and emits structured access logs to Vector -> ClickHouse.

### 4.4 Rust Stick-Table & Short-Cache Design Requirements

- **Stick Tables:** Fixed pre-allocated bucket capacity, zero heap allocations per lookup/increment, fixed-size stack keys (`u128`, `(u128, IpAddr)`, `IpAddr`), and cache-line-aligned shards (`#[repr(align(64))]`) to eliminate cross-CCD `futex`/spinlock contention on multi-die EPYC CPUs. Active `Arc<StickTable>` instances carry over across `ConfigSnapshot` updates for unchanged rules.
- **In-Memory Short-TTL Response Cache:** Bounded byte/entry capacity (e.g., sharded LRU / TinyLFU or `moka`-style lock-free concurrent cache), storing `(StatusCode, HeaderMap, Bytes)` with strict per-object max size cap and singleflight request coalescing so bursty bot crawls only trigger 1 PHP origin render per key per TTL window.

---

## 5. GeoIP Subsystem (Stateless Data Plane)

- **Zero Disk & Zero External Downloads on `hproxy`:** Proxy pods make no outbound calls to GitHub/CDNs, store no `.mmdb` or `.map` files on disk, require no `local-path` Kubernetes PVCs, and pull no `maxminddb` crate dependency into Rust.
- **Three-Stage Delivery Pipeline (`Go Updater -> MCP -> hproxy`):**
  1. **External Go Updater (Cron Service):** Periodically downloads fresh geo databases (currently daily `iplocate/ip-address-databases` `ip-to-country.mmdb`; extendable to `ip-to-asn` or IPinfo Lite), validates integrity and completeness (prefix count, presence of critical countries like `UA`), and pushes updates to the MCP API. The same updater centrally refreshes scripted whitelists and external blacklist feeds.
  2. **MCP (Predefined System Dictionary):** Stores GeoIP as a built-in system dictionary, optionally overlays manual subnet fixes (`geo_overrides`), and merges adjacent intervals sharing the same country code into a canonical flat array (~450k–600k non-overlapping ranges).
  3. **`hproxy` (In-Memory Flat Interval Array):** Receives the compiled table synchronously across all cluster nodes over the gRPC config stream (`ConfigOp::ReplaceGeoIp`). Stored inside `ConfigSnapshot` using the same range layout as `IpSet` paired with a 2-byte ASCII ISO-2 country code:
     - `v4: Box<[(u32, u32, [u8; 2])]>` (~7–9 MB in a single contiguous allocation)
     - `v6: Box<[(u128, u128, [u8; 2])]>`
     - Lookup via `partition_point` binary search in ~15–20 ns with 0 allocations.

---

## 6. Open Questions & Next Steps

1. **Finalize L7 Filter Roster & Refactor `06-proxy` Skeleton:** Implement 3-variant `L7Verdict::Route(SelectedUpstream)`, move backend/ATS header preparation into Upstream executors, unify single `ip_whitelist`, and add static `ResponseCacheFilter` + `ApiV2RouteFilter` + `AcmeTechRouteFilter`.
2. **Sharded `StickTable` & In-Memory Micro-Cache Implementation:** Design and benchmark the `#[repr(align(64))]` sharded sliding-window counter, Schmitt-trigger `CaptchaGuard`, and singleflight short-TTL response cache.
3. **Dynamic Rate-Limit & Shop Config Schema (`.proto` v2):** Lock down protobuf messages for `PreTlsRule`, dynamic `RateLimitRule`, `ShopSpec` (including optional `api_v2_backend_id` and `cache_generation`), `IpSet`, `GeoIpTable`, and `APPLYING` / `BUSY` ACK status.
4. **Upstream Pooling, Service Discovery & `pingora-ketama` ATS Ring:** Finalize HTTP connection pool architecture toward K8s backend pods and standalone ATS cache nodes.
5. **Team Alignment on Geo & Legacy Edge Headers:** Confirm exact edge headers required by PHP/Nginx/Caddy (`X-Country-Code`, `X-Whitelisted`) vs. `hproxy`-native access-log fields.
