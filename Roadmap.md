# ProtoVCS Roadmap

This roadmap tracks completed milestones on `Dev-build` and `main`, work currently in progress, and upcoming steps toward a secure, fully decentralized VCS.

## Completed

### Core Local VCS
- [x] Initialize repositories with `.protovcs/` layout (`objects/`, `refs/heads/`, `HEAD`, `index`) without clobbering existing `HEAD`
- [x] Content-addressed SHA-256 object storage (`Index`, `Tree`, `Commit`) with deterministic tree hashing
- [x] Atomic object and state-file writes using collision-resistant temporary files and `sync_all()`
- [x] Strict 64-character SHA-256 hex validation (`object_path`) and corruption checks on existing/stored blobs
- [x] Preserve `.protovcs/index` after commit so status stays clean and reject no-op commits
- [x] Directory-aware `add` with deletion staging, streaming SHA-256 hashing, and propagated traversal errors
- [x] Path traversal, `.protovcs/` metadata, and symlink-escape protection across `add`, `restore`, and `checkout`
- [x] `log`, `log --oneline`, and `log --json` (`get_log`, `print_log`, `print_log_json`) with cycle detection, `Serialize` support on `LogEntry`, safe `i64::try_from` timestamp conversion, and safe prefix formatting
- [x] `reset`, `restore`, `branch`, and `checkout` (including detached `HEAD`, dirty-tree guard, untracked-file collision protection, and file/directory transitions)

### Networking & Security
- [x] Ed25519 node identities (`.protovcs/identity.key`) and `whoami`
- [x] Axum HTTP server with `/handshake`, `/join`, `/vote`, `/shutdown`, `/permissions`, and `/push`
- [x] Proper HTTP 4xx/5xx status codes via `HandlerError` across `/join`, `/vote`, `/shutdown`, `/permissions`, and `/push`
- [x] Domain-separation prefixes (`PROTOVCS:JOIN:v1|`, `VOTE:v1|`, `SHUTDOWN:v1|`, `PERMISSIONS:v1|`, `PUSH:v1|`) on all signed protocol messages
- [x] Binary `/push` endpoint (`push_binary_handler`) with `x-protovcs-*` headers, 64-character ASCII hex `pub_key` validation, case-insensitive SHA-256 verification, raw-header signature verification, restored `allow_remote_push` and sender-registration checks, and isolated `received/<lowercase-pubkey>/` writes
- [x] Removed dead `push_handler` and `error_response` helper; reused `MAX_BODY_BYTES` (16 MiB)
- [x] `sync_all()` durability on `NetworkRegistry::save` and `write_file_atomic`
- [x] Server registers local identity as Host when no host exists yet
- [x] Expired handshake challenge pruning, active challenge cap (10,000), and replay rejection
- [x] Strip client-declared role/permissions on `/join` and preserve existing node state on re-join
- [x] Restrict `/permissions` and `/shutdown` to Host (or local node for permissions)
- [x] Reject self-votes and unregistered candidates on `/vote`
- [x] Strict HTTP status checking in CLI clients and error propagation on corrupt `registry.json`

### Testing & CI
- [x] Cross-platform Rust unit and integration tests passing on both `ubuntu-latest` and `windows-latest` (`CI #18`, commit `d36fc83`)
- [x] Updated `tests/network_security.rs` (`push_forged_signature_rejected` and `concurrent_authorized_pushes_succeed_without_corruption`) to match the binary `/push` header protocol
- [x] Complete `README.md` documentation
- [x] GitHub Actions CI workflow (`.github/workflows/ci.yml`) configured for `main` and `Dev-build` pushes/PRs, with `concurrency` cancellation and `Cargo.lock`-aware caching
- [x] `#[allow(clippy::unwrap_used, clippy::expect_used)]` added on `src/network.rs` and `src/log.rs` test modules

## In Progress / Being Started

### Optimization & Cleanup
- [ ] Apply the optimized `src/status.rs` (skip hashing untracked files, `BufReader` for index loading, deterministic sorting of `staged`/`unstaged`/`untracked`) on `Dev-build`
- [ ] Consolidate `write_file_atomic` (with `sync_all()`), `Index::load`/`save`, and `Tree::load`/`save` into `src/objects.rs` and add corruption checks to `write_object`
- [ ] Harden `validate_branch_name` (block `HEAD`, Windows reserved names, trailing dots/spaces, control and forbidden characters)
- [ ] Stream `store_blob` and switch `cmd_checkout_in_repo` to diff-only updates in `src/main.rs`
- [ ] Update `oversized_push_payload_is_rejected` in `tests/network_security.rs` to send `Content-Type: application/octet-stream`
- [ ] Add `cargo clippy --all-targets -- -D warnings` to `.github/workflows/ci.yml` (with `clippy.toml` or test-module allowances for remaining files)
- [ ] Upgrade `actions/checkout` and `actions/cache` when ready to clear the Node.js 20 deprecation warning

### Security & Protocol Hardening
- [ ] Standardize handshake nonce signing representation across client and server
- [ ] Replace full-object permissions replacement with server-side partial patch updates
- [ ] Add per-IP / per-key rate limiting on `/handshake` and other public endpoints
- [ ] Release `RwLock` before writing `registry.json` to disk
- [ ] Add TLS/HTTPS transport encryption so traffic is not sent in plaintext HTTP
- [ ] Support `proto serve 0` printing its assigned ephemeral port for race-free test startup

## Upcoming: VCS Feature Parity
- [ ] Multi-parent merge commits and `proto merge <branch>`
- [ ] Full `proto push` / `proto pull` syncing VCS objects and refs (not just standalone files)
- [ ] Enforce `allow_read` and `allow_write` permissions server-side (or remove unused fields)
- [ ] `proto diff` command for working-tree and staged comparisons
- [ ] Garbage collection / pruning for unreachable objects

## Long-Term Vision
- [ ] Gossip-based peer discovery and decentralized ref replication
- [ ] Consensus-driven node promotion with meaningful Gate privileges
- [ ] Optional anonymity / privacy transport layer
