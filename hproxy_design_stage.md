# `hproxy` — Architectural State & Design Specification

**Specification Version:** `2026-12-10` | **Component:** L7 Reverse Proxy Engine (Horoshop SaaS Data Plane)

---

## 1. Context & Engineering Principles

- **Purpose:** High-performance L7 HTTP/1.1 & HTTP/2 reverse proxy written in Rust (`tokio` single-threaded `current_thread` runtime per worker + `LocalSet` + `SO_REUSEPORT`, `rustls`, `hyper`, `pingora-ketama`), engineered for 25–50G vRack links behind the `hlb` L4 load balancer (`PROXY` protocol v2 with TLVs: `0x02` `authority`/SNI, `0x05` `unique_id`, `0xE0` `ja4`).
- **Legacy Replacement:** Collapses the multi-hop per-node `HCA` data plane (`HAProxy -> Unix Socket -> Envoy`) into a single Rust process and decouples Apache Traffic Server (`ATS`) from per-node raw-NVMe sidecars into a standalone cache fleet balanced via a consistent Ketama hash ring.
- **Core Principle:** Config-time compilation + straight-line zero-allocation hot path, minimal external dependencies (`unsafe_code = "forbid"`), and deliberate rejection of a generic string-interpreted rule engine (avoiding the Inner-Platform Effect). Dynamic configuration from MCP is compiled once on the ingestion thread into flat, phase-separated execution pipelines using static `enum` dispatch.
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

## 3. IP Lists Architecture (Whitelist, Bot Whitelist & Blacklist)

### 3.1 No Named Dynamic List References in Rules

- Rules on `hproxy` never reference external lists by string name (`ListStore` omitted). This eliminates dangling references, type mismatches, and delta ordering races by design.
- **Canonical Flat Lists on Proxy, `list_of_lists` on MCP:**
  - On the **MCP API**, whitelists (internal/QA CIDRs, official search/social crawler feeds ~3,000 CIDRs) and blacklists (including multi-million-entry botnet feeds) are managed as **named sublists (`list_of_lists`)** with full row-level SQL storage, search, and CRUD.
  - Before pushing to `hproxy`, MCP flattens sublists into canonical `Arc<IpSet>` snapshots (`ip_whitelist`, `bot_whitelist`, `ip_blacklist`, `cloudflare_ips`). Full immutable replacement avoids incremental map-diff drift.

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

## 4. Phase-Separated Compiled Pipeline & Filter Architecture

### 4.1 Design Rationale: Phase-Specific Traits + Static `enum` Dispatch

`hproxy` separates connection and request processing into distinct, type-safe phases rather than a single multi-hook `dyn ProxyFilter` trait:

1. **No Cross-Phase No-Op Overhead or Dead Filters:** Pre-TLS filters (`PreTlsStep`) and L7 HTTP filters (`L7Step`) are distinct types compiled into separate flat slices. A Pre-TLS filter can never be accidentally registered in a per-shop L7 pipeline, and L7 requests never pay virtual-call overhead skipping Pre-TLS filters.
2. **`trait` for Module Cleanliness + `enum` for Contiguous Static Dispatch:**
   - Each filter lives in its own isolated module (`src/filters/*.rs`) and implements a single-method phase contract (`trait PreTlsFilter` or `trait L7Filter`) for clean unit testing and strict signatures.
   - Instead of `Box<[Box<dyn L7Filter>]>` (which incurs `1 + N` heap allocations per shop and vtable pointer indirection preventing inlining), `L7Pipeline` stores `Box<[L7Step]>` — a closed sum-type `enum` wrapping each filter struct.
   - Across 50,000 tenant shops, each `ShopConfig` holds its compiled `L7Pipeline` in **one single contiguous slice allocation**, walkable in L1 cache with direct static branch dispatch and `#[derive(Debug)]` inspectability.
   - Keep every filter struct compact (16–48 bytes using `Arc<...>`, `Box<[...]>`, `Bytes`); box any future outlier variant (`clippy::large_enum_variant`).
3. **Config-Time Compilation (Cold Path) vs. Execution (Hot Path):**
   - When MCP delivers a config snapshot or delta batch on the gRPC ingestion thread, `hproxy` validates all inputs (pre-parsing `HeaderName`/`HeaderValue`, lowercasing matchers, linking `Arc<StickTable>` instances) and builds immutable `PreTlsPipeline` and `L7Pipeline` instances (`global_l7` + per-shop `shop.l7`).
   - Using persistent maps (`imbl::HashMap<Uuid, Arc<ShopConfig>>`), updating a single shop recompiles **only** that shop's `L7Pipeline` while sharing the other 49,999 `Arc<ShopConfig>` entries lock-free via `ArcSwap<ConfigSnapshot>`.

```rust
pub enum L7Verdict {
    Continue,
    Respond(Response<Full<Bytes>>),
}

pub trait L7Filter: Send + Sync {
    fn apply(&self, req: &mut Request<Incoming>, ctx: &mut L7Ctx<'_>) -> L7Verdict;
}

#[derive(Debug)]
pub enum L7Step {
    RealIpAndFlags(RealIpAndFlagsFilter),
    DeniedPaths(DeniedPathsFilter),
    ClassifyAndGeo(ClassifyAndGeoFilter),
    Blacklist(L7BlacklistFilter),
    RateLimit(RateLimitFilter),
    TieredRateLimit(TieredRateLimitFilter),
    CaptchaGuard(CaptchaGuardFilter),
    AtsRoute(AtsRouteFilter),
    StaticPage(StaticPageFilter),
    ShopRoutes(ShopRoutesFilter),
    SelectBackend(BackendSelectFilter),
    SetHeaders(SetHeadersFilter),
    MandatoryHeaders(MandatoryHeadersFilter),
}

impl L7Step {
    #[inline]
    pub fn apply(&self, req: &mut Request<Incoming>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        match self {
            Self::RealIpAndFlags(f) => f.apply(req, ctx),
            Self::DeniedPaths(f) => f.apply(req, ctx),
            Self::ClassifyAndGeo(f) => f.apply(req, ctx),
            Self::Blacklist(f) => f.apply(req, ctx),
            Self::RateLimit(f) => f.apply(req, ctx),
            Self::TieredRateLimit(f) => f.apply(req, ctx),
            Self::CaptchaGuard(f) => f.apply(req, ctx),
            Self::AtsRoute(f) => f.apply(req, ctx),
            Self::StaticPage(f) => f.apply(req, ctx),
            Self::ShopRoutes(f) => f.apply(req, ctx),
            Self::SelectBackend(f) => f.apply(req, ctx),
            Self::SetHeaders(f) => f.apply(req, ctx),
            Self::MandatoryHeaders(f) => f.apply(req, ctx),
        }
    }
}

#[derive(Debug, Default)]
pub struct L7Pipeline {
    steps: Box<[L7Step]>,
}

impl L7Pipeline {
    #[inline]
    pub fn run(&self, req: &mut Request<Incoming>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        for step in &self.steps {
            if let L7Verdict::Respond(resp) = step.apply(req, ctx) {
                return L7Verdict::Respond(resp);
            }
        }
        L7Verdict::Continue
    }
}
```

### 4.2 Context Separation & Cloudflare Client-IP Trust Boundary

A single HTTP/2 connection from a Cloudflare edge node multiplexes requests from many distinct buyers (`CF-Connecting-IP`). Therefore, TCP peer metadata (`ConnCtx`) and per-request buyer metadata (`L7Ctx`) are strictly separated:

- **`ConnCtx` (Connection Lifetime, created before TLS):**
  - Holds `trace_id: Arc<str>`, `peer_addr: SocketAddr` (from `hlb` `PROXY` v2), `sni: Arc<str>`, `ja4: Option<Arc<str>>`, `sni_shop_uuid: Option<Uuid>`, `is_trusted_cdn: bool` (`cloudflare_ips.contains(peer_ip)`), and `tls_version: &'static str`.
- **`L7Ctx<'a>` (Per-Request Stack Scratchpad, 0 heap allocations):**
  - Holds `conn: &'a ConnCtx`, `shop_uuid: Uuid`, `host: &'a str`, `real_ip: IpAddr`, `flags: ClientFlags` (1-byte bitmask: `WHITELISTED`, `BOT_WHITELISTED`), `country: [u8; 2]`, `tier: CountryTier`, `is_static: bool`, `is_api: bool`, `challenge: ChallengeMode` (`None`, `Soft`, `Hard`), `matched_shadow_rule: Option<Arc<str>>`, and `upstream: UpstreamTarget`.
- **Bitmask Flag Exclusion vs. Early-Return `Allow`:**
  - Whitelist filters **never** early-exit the L7 pipeline; they set `ClientFlags::WHITELISTED` or `ClientFlags::BOT_WHITELISTED` on `L7Ctx` and return `Continue`.
  - Each blocking, rate-limiting, or captcha filter carries a pre-compiled `exclude_mask: ClientFlags` (`if ctx.flags.intersects(self.exclude_mask) { return Continue; }`).
  - This guarantees whitelisted requests still run `AtsRouteFilter`, `SelectBackend`, and mandatory header mutations, while allowing specific UA-agent throttles (e.g., `meta-externalagent` originating from Meta's `BOT_WHITELISTED` ASN) to exclude `WHITELISTED` only without excluding `BOT_WHITELISTED`.

### 4.3 End-to-End Connection & Request Lifecycle

#### Phase A — Pre-TLS Pipeline (`PreTlsPipeline`, per TCP connection)
1. **CDN & TCP Whitelist Check:** Compute `conn.is_trusted_cdn = snap.cloudflare_ips.contains(peer_ip)` and `is_tcp_whitelisted = snap.ip_whitelist.contains(peer_ip)`.
2. **Direct Botnet Drop (`!is_trusted_cdn && !is_tcp_whitelisted`):** Evaluate `snap.ip_blacklist.contains(peer_ip)` and compiled `PreTlsRuleSet` (`peer_ip`, `sni`, `ja4` in `Enforce` or `Shadow` mode). Matched `Enforce` rules drop the TCP socket immediately before allocating TLS buffers or running asymmetric cryptography. *(Trusted CDN peers bypass IP blacklisting here so `CF-Connecting-IP` can be inspected at Phase C.)*

#### Phase B — TLS Handshake (no user filters)
1. Rewind over-read bytes after `PROXY` v2 via `PrefixedStream` and perform `rustls` handshake (with shared ticket resumption + `ResolvesServerCert` lock-free lookup in `CertTable`).
2. Enforce `hlb` TLV SNI vs. `rustls` `ClientHello` SNI equality and negotiate ALPN (`h2` or `http/1.1`).

#### Phase C1 — Global L7 Pipeline (`snap.global_l7`, per HTTP request)
*Pre-pipeline protocol gate:* `extract_host` (`400`) -> `/.well-known/acme-challenge/` tech-endpoint check -> `snap.routes.find_by_host(host)` (`404`) -> verify `conn.sni_shop_uuid == Some(shop.uuid)` (`421`).

1. **`RealIpAndFlagsFilter`:** Strip forgeable identity headers (`X-Real-IP`, `True-Client-IP`; also strip `X-Forwarded-For`, `CF-Connecting-IP`, `CF-IPCountry` unless `conn.is_trusted_cdn`). Set `ctx.real_ip` (`CF-Connecting-IP` if from Cloudflare, else `conn.peer_addr.ip()`). Set `WHITELISTED` and `BOT_WHITELISTED` flags in `ctx.flags`.
2. **`DeniedPathsFilter`:** Hard edge `403` for internal service prefixes/paths (e.g., `/horoshop_services/`, sensitive export paths) before any origin or cache routing.
3. **`ClassifyAndGeoFilter`:** Resolve `ctx.country` (`[u8; 2]`, default `*b"XX"`) via GeoIP table, map country to `ctx.tier` (`Home`, `Trusted`, `Restricted`, `Default`), and classify `ctx.is_static` (static prefixes `/static/`, `/assets/`, `/img/`, `/_widget/`, `/content/`, etc., static extensions `.jpg`, `.webp`, `.css`, `.js`, `.woff2`, etc., or `Sec-Fetch-Mode: no-cors`) and `ctx.is_api` (`/api/`).
4. **`L7BlacklistFilter`:** Unless excluded by `WHITELISTED`: check `snap.ip_blacklist.contains(ctx.real_ip)` (catches blacklisted IPs arriving behind Cloudflare), country blacklist (`CountrySet` `[u64; 11]` stack bitmask — 1 CPU cycle), and `Referer` substring denylist (e.g., `www.pangleglobal.com`) -> `403`.
5. **`RateLimitFilter` (Compiled Dynamic Rules from MCP):**
   - Each rule configured in MCP compiles into a self-contained `RateLimitFilter` supporting `Enforce` and `Shadow` modes.
   - Separates **Match Predicates (`when`, ANDed)** — `UserAgent` (`Exact`/`Prefix`/`Contains`, case-insensitive option), `CountryIn(CountrySet)` / `CountryTier`, `Path`, `Method`, `ExcludeStatic` — from **Stick-Table Key Shape (`key`)**:
     - `StickKey::Shop` (`shop_uuid: u128` — 0 string allocations; throttles crawlers like `Lightpanda`, `ClaudeBot`, `PerplexityBot`, `meta-externalagent` per shop).
     - `StickKey::ShopIp` (`(shop_uuid: u128, real_ip: IpAddr)` — per-shop per-client limit).
     - `StickKey::Ip` (`real_ip: IpAddr` — cross-shop scanner limit).
   - Pre-defined `exclude_mask` (`WHITELISTED` for UA-agent rules; `WHITELISTED | BOT_WHITELISTED` for IP/tier rules) -> `429` on exceed.
6. **`TieredRateLimitFilter` (`BaseRateLimit`):**
   - Skips `ctx.is_static` and `WHITELISTED | BOT_WHITELISTED`. Keyed by `(shop_uuid, real_ip)`.
   - Dedicated tier-independent `POST`/mutation tables (`perWindow: 60`, `apiPerWindow: 200` for `/catalog/load-additional-data/`).
   - 4 country tiers with separate `navigationPerWindow` and `apiPerWindow` thresholds -> immediate `429` on exceed (HAProxy tarpit dropped as ineffective).

| Tier | Countries | Purpose & Behavior |
| :--- | :--- | :--- |
| `home` | `[UA]` | Domestic traffic; highest navigation and API thresholds. |
| `trusted` | `[PL, DE, CZ, SK, HU, RO, BG, LT, LV, EE, MD]` | Trusted partner regions with elevated thresholds. |
| `restricted` | `[CN, RU, KP, IR]` | High-risk regions; tight navigation and API thresholds. |
| `default` | All other countries | Baseline rate-limit profile. |

7. **`CaptchaGuardFilter`:** Per-shop (`shop_uuid`) foreign-traffic surge detector on watched paths (e.g., `/filter/` when `country` not in `excludeCountries` and not `WHITELISTED | BOT_WHITELISTED`). Dual Schmitt-trigger hysteresis thresholds (`on_rate` / `off_rate` for soft challenge; `hard_on_rate` / `hard_off_rate` + `badCountries` `CountrySet` for hard challenge). Sets `ctx.challenge = Soft | Hard`.
8. **`AtsRouteFilter`:** Matches CDN static image/favicon paths (and optional `facebookexternalhit/1.1` `GET`/`HEAD` HTML cache route), setting `ctx.upstream = UpstreamTarget::AtsKetama { fb_bot_backend: Option<...> }`.

#### Phase C2 — Per-Shop L7 Pipeline (`shop.l7`, compiled per `ShopConfig`)
1. **`StaticPageFilter` *(registered only if shop is `Blocked` or `Maintenance`)*:**
   - `Blocked`: short-circuits with `429 Too Many Requests` (`Retry-After: 3600`, zero-copy `Bytes` HTML body); no downstream shop filters are even compiled into `shop.l7`.
   - `Maintenance`: returns `503 Service Unavailable` (`Retry-After: 120`, zero-copy `Bytes` HTML body), bypassing if `ctx.flags` contains `WHITELISTED` so QA/admins can test the live shop.
2. **`ShopRoutesFilter` *(registered only if shop backend has `/api/v2` or long-running route overrides)*:** Assigns `ApiV2` backend pool for `/api/v2` & `/api/v2/*`, or attaches custom timeout/no-retry `RoutePolicy` for long-running import/feed endpoints.
3. **`BackendSelectFilter`:** If `ctx.upstream` is still `Unassigned`, assigns `UpstreamTarget::Backend(shop_backend_handle)`.
4. **`SetHeadersFilter` & `MandatoryHeadersFilter`:**
   - **Dynamic MCP Tenant Headers:** `SetHeadersFilter` (`Box<[(HeaderName, HeaderValue)]>`) injects the arbitrary `map<string, string>` of headers sent by MCP for the shop (validated once via `HeaderName::from_bytes` / `HeaderValue::from_str` on config receive, zero hardcoded tenant header names in `hproxy`). *(If ATS vs. Backend requires distinct header sets, MCP supplies them dynamically without `hproxy` hardcoding header names.)*
   - **Runtime Edge Headers:** `MandatoryHeadersFilter` runs last to inject per-visitor runtime headers (`X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`, `requestid`, `X-Country-Code`, `X-Bot-Whitelisted`, and `X-Horoshop-Challenge*` when `ctx.challenge != None`) so tenant variables cannot spoof client identity.

#### Phase D — Upstream Dispatch & Response Phase
1. **`UpstreamTarget` Execution:**
   - **`UpstreamTarget::Backend`:** Forwards over pooled HTTP/1.1 connections to K8s backend pods (discovered via EndpointSlice / DNS), using P2C / Round-Robin selection, outlier ejection, and safe connection-level retries (`connect-failure`, `reset` during KEDA pod scale-down, disabled on long-running routes).
   - **`UpstreamTarget::AtsKetama`:** Hashes `(shop_uuid, cache_gen, path)` onto a `pingora-ketama` consistent hash ring across the standalone ATS cache fleet (`:8090`), failing over transparently to the shop's `Backend` pool if ATS nodes are unhealthy.
2. **Response Header Mutation & Telemetry:** Applies mandatory security response headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`) and emits structured JSON/OTLP access logs to Vector -> ClickHouse.

### 4.4 Rust Stick-Table Design Requirements

- Fixed pre-allocated bucket capacity, zero heap allocations per lookup/increment, fixed-size stack keys (`u128`, `(u128, IpAddr)`, `IpAddr`), and cache-line-aligned shards (`#[repr(align(64))]`) to eliminate cross-CCD `futex`/spinlock contention on multi-die EPYC CPUs.
- **Counter Survival Across Config Swaps:** `ConfigManager` / pipeline compiler maintains a registry of active `Arc<StickTable>` instances keyed by `(rule_id, window_secs, table_size)`. Unchanged rate-limit and CaptchaGuard rules reuse their existing `Arc<StickTable>` in the newly compiled `L7Pipeline` so active bot counters and hysteresis flags survive routine shop/cert updates.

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

1. **Dynamic Rate-Limit & Shop Config Schema (`.proto` v2):** Lock down exact protobuf messages for `PreTlsRule`, dynamic `RateLimitRule` (`when` predicates + `StickKey` + `RuleMode`), `ShopConfig` DTO, `IpSet`, `GeoIpTable`, and explicit `APPLYING` / `BUSY` ACK status during heavy initial snapshots.
2. **Sharded `StickTable` Implementation:** Design and benchmark the `#[repr(align(64))]` sharded sliding-window counter and Schmitt-trigger hysteresis flags (`CaptchaGuard`) in `06-proxy`.
3. **Upstream Pooling, Service Discovery & `pingora-ketama` ATS Ring:** Finalize HTTP connection pool architecture toward K8s backend pods and standalone ATS cache nodes (including health checks, outlier ejection, and fallback).
4. **Team Alignment on Geo Fields:** Confirm whether ISO-2 country code remains sufficient or if `ASN` / finer-grained geo fields will be needed downstream.
