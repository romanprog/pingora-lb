# `pingora-lb` / `hproxy` — AI Agent Context & Workspace Rules

## 1. Strict Language Rule (Files vs. Chat)
- **All files in this repository MUST be written strictly in English.** This applies to every `.rs` source file, code comment, doc comment, `.md` design/documentation file, `.proto` definition, `Cargo.toml`, `Makefile`, and test fixture. Never write Russian or any non-English text into project files.
- **Chat language**: Conversations with the developer may switch between English and Russian at the developer's preference. Regardless of the chat language, all file writes and code snippets intended for the repository must remain 100% English.

## 2. Educational & Developer Context
- **Background**: The developer is an experienced Go engineer and Cloud/Platform Architect learning Rust from the ground up while designing a production-grade proxy.
- **Teaching style**:
  - Treat every architectural step and code change as a deep-dive learning opportunity.
  - Bridge Rust idioms to Go mental models where helpful (e.g., `trait` vs Go `interface`, `enum` sum types vs Go `interface`/type-switches, `Drop` RAII vs `defer`, `ArcSwap` vs `atomic.Pointer`, `Borrow` / lifetimes vs GC slices, static monomorphization vs dynamic `dyn Trait` vtables).
  - Welcome all questions and explain line-by-line mechanics, memory layout, and compiler behavior patiently and concisely without hand-waving.
  - Do not dump massive multi-file refactors unannounced; align on design first and iterate step by step.

## 3. Project Goal & Architecture (`hproxy`)
- **`hproxy` (Horoshop Proxy)** is the next-generation Rust L7 HTTP/1.1 & HTTP/2 reverse proxy for the Horoshop multi-tenant e-commerce SaaS platform.
- **What it replaces**: Replaces the legacy per-node `HCA` (`haproxy-config-api` + HAProxy + Envoy) data plane defined in [`mgmt-plane/`](mgmt-plane/).
- **Upstream topology**:
  - **Inbound**: Sits behind `hlb` (Rust L4 load balancer) speaking `PROXY` protocol v2 with TLVs (`0x02` SNI/authority, `0x05` trace `unique_id`, `0xE0` `JA4` fingerprint).
  - **Control Plane**: Synchronizes state via bidirectional gRPC from **MCP** (Horoshop Management Control Plane in `mgmt-plane/`, Go + SQLite — *not* Anthropic Model Context Protocol) using an upgraded protocol v2.
  - **Outstreams**:
    1. **Dynamic tenant backends**: Multiple K8s backend versions (`BackendID`, `/api/v2`, long-running routes).
    2. **Standalone ATS cache fleet**: Apache Traffic Server is decoupled from local sidecars into a dedicated cache tier balanced by `hproxy` via a consistent Ketama hash ring.
    3. **Direct / static edge responses**: Blocked (`429`), maintenance (`503`), rate-limit/WAF rejections, ACME/tech endpoints.
- **Reference specification**: [`hproxy_design_stage.md`](hproxy_design_stage.md).

## 4. Core Rust Engineering Constraints
- **Safety**: `unsafe_code = "forbid"` (or workspace `"deny"`).
- **Runtime model**: Thread-per-core worker model (`SO_REUSEPORT` + single-threaded `tokio` `current_thread` runtime + `LocalSet` per OS thread) to avoid cross-core work-stealing overhead on the hot path.
- **Hot-path discipline**: Zero (or near-zero) heap allocations per connection/request; lock-free snapshot reads via `ArcSwap<ConfigSnapshot>`; flat contiguous arrays (`Box<[(u32, u32)]>`) for immutable IP sets and GeoIP tables; cache-line aligned (`#[repr(align(64))]`) sharded atomics for stick tables.
- **`mgmt-plane/` directory**: Contains the production Go Management Control Plane & HCA Helm charts for architectural investigation and future gRPC protocol v2 integration. Treat `mgmt-plane/` as read-only unless explicitly asked to modify it.
