# ProtoVCS Roadmap

This roadmap tracks completed milestones on `optimize/core-and-tests` and upcoming work toward a secure, fully decentralized VCS.

## Completed

### Core Local VCS
- [x] Initialize repositories with `.protovcs/` layout (`objects/`, `refs/heads/`, `HEAD`, `index`) without clobbering existing `HEAD`
- [x] Content-addressed SHA-256 object storage (`Index`, `Tree`, `Commit`) with deterministic tree hashing
- [x] Atomic object and state-file writes using collision-resistant temporary files and `sync_all()`
- [x] Strict 64-character SHA-256 hex validation (`object_path`) and corruption checks on existing/stored blobs
- [x] Preserve `.protovcs/index` after commit so `status` stays clean and reject no-op commits
- [x] Directory-aware `add` with deletion staging, streaming SHA-256 hashing, and propagated traversal errors
- [x] Path traversal, `.protovcs/` metadata, and symlink-escape protection across `add`, `restore`, and `checkout`
- [x] `log` and `log --oneline` with cycle detection and safe prefix formatting
- [x] `reset`, `restore`, `branch`, and `checkout` (including detached `HEAD`, dirty-tree guard, untracked-file collision protection, and file/directory transitions)

### Networking & Security Basics
- [x] Ed25519 node identities (`.protovcs/identity.key`) and `whoami`
- [x] Axum HTTP server with `/handshake`, `/join`, `/vote`, `/shutdown`, `/permissions`, and `/push`
- [x] Server registers local identity as `Host` when no host exists yet
- [x] Expired handshake challenge pruning, active challenge cap (`10,000`), and replay rejection
- [x] Strip client-declared role/permissions on `/join` and preserve existing node state on re-join
- [x] Restrict `/permissions` and `/shutdown` to `Host` (or local node for permissions)
- [x] Reject self-votes and unregistered candidates on `/vote`
- [x] `16 MiB` request body limit, atomic push writes, and Windows reserved-filename sanitization
- [x] Strict HTTP status checking in CLI clients and error propagation on corrupt `registry.json`

### Testing & CI
- [x] Replace Windows-only PowerShell scripts with cross-platform Rust unit and integration tests (`42` tests passing across `src/`, `tests/cli_workflow.rs`, and `tests/network_security.rs`)
- [x] Complete `README.md` documentation
- [ ] Add GitHub Actions CI workflow (`.github/workflows/ci.yml`) for `ubuntu-latest` and `windows-latest`

## In Progress / Next Up

### Security & Protocol Hardening
- [ ] Return proper HTTP `4xx`/`5xx` status codes from `join`, `vote`, `shutdown`, and `permissions` handlers instead of `Result<String, String>`
- [ ] Standardize handshake nonce signing representation across client and server
- [ ] Add domain-separation prefixes (e.g., `PROTOVCS:JOIN:v1|`) to all signed protocol messages
- [ ] Replace full-object `permissions` replacement with server-side partial patch updates
- [ ] Add per-IP / per-key rate limiting on `/handshake` and other public endpoints
- [ ] Release `RwLock` before writing `registry.json` to disk
- [ ] Add TLS/HTTPS transport encryption so traffic is not sent in plaintext HTTP
- [ ] Support `proto serve 0` printing its assigned ephemeral port for race-free test startup

### VCS Feature Parity
- [ ] Multi-parent merge commits and `proto merge <branch>`
- [ ] Full `proto push` / `proto pull` syncing VCS objects and refs (not just standalone files)
- [ ] Enforce `allow_read` and `allow_write` permissions server-side (or remove unused fields)
- [ ] `proto diff` command for working-tree and staged comparisons
- [ ] Garbage collection / pruning for unreachable objects

## Long-Term Vision
- [ ] Gossip-based peer discovery and decentralized ref replication
- [ ] Consensus-driven node promotion with meaningful `Gate` privileges
- [ ] Optional anonymity / privacy transport layer
