# ProtoVCS Roadmap

**Version control where a community runs its own project and can see for itself who to trust.**

ProtoVCS is Git-like, not Git-compatible. It is a prototype, so formats and protocols may break between versions.

## Principles

- **Does this help someone trust the code?** If not, do what Git does, or skip it.
- **Open to walk into.** Anyone can clone, commit and propose changes. Trust is needed only to change the shared `main`.
- **No company in the middle.** Members, votes and approvals travel with the repository.
- **Light by default.** A solo project needs one Gate, itself.

## Done

- Local workflow: `init`, `add`, `commit`, `status`, `log`, `reset`, `restore`, `branch`, `checkout`
- SHA-256 object storage, Ed25519 identities and signed commits
- Community server: clone, pull, push, vote and merge
- Path traversal and symlink guards, atomic writes, CI on Ubuntu and Windows
- Metadata excluded from tracking
- Lowercase-only public keys, closing the duplicate-identity vote bypass
- Deleted files can be committed
- Faster, deterministic `status`
- Replay protection, full merge hashes, and verify-before-write
- Private identity key files, Gate change rules, and vote timestamp bounds
- Per-route body limits, rate limits, and accurate server status codes
- `.gitignore` / `.protoignore`, secret warnings, and one-way Git import
- `migrate`, branch delete/rename, named remotes, incremental pull
- Streaming blob writes

## Now

- [x] Record the executable bit (patch 4)
- [x] Split `main.rs` into modules, with no change in behavior
- [x] Merge commits and line-level `merge`
- [x] Stability work for a tagged release: trust-model hardening, ignore rules, Git import, migrate, remotes, incremental fetch

## Milestone 1: new object format

- [x] Typed `blob`, `tree` and `commit` objects, hashing exactly the stored bytes
- [x] File mode in each tree entry
- [x] Commit author and committer with name, email and timezone
- [x] Remove compatibility code for older formats
- [x] `migrate` upgrades a format `1` or unmarked repository to format `2`

## Milestone 2: trust lives in the repository

- [x] Signed, versioned member list, started by the repository creator as the first Gate
- [x] Each change to the list approved under the previous one
- [x] Voting that counts only established members
- [x] `verify` checks the whole history against these rules

## Milestone 3: collaborate

Goal: Alice commits, Bob approves as a Gate, `main` moves, and an unapproved commit is rejected.

- [x] Sync commits and branches between nodes (replaces single-file push)
- [x] Proposals that anyone can submit
- [x] Gate approval required to move `main`
- [x] `diff`, so Gates can review
- [x] Merge commits and `merge` (line merging and conflict markers prototyped)
- [x] `log` shows both sides of a merge

## Milestone 4: move over from Git

- [x] `.protoignore`, and reading existing `.gitignore` files
- [x] One-way `import` from Git, keeping original commit IDs, signed as an import
- [x] Symlinks and submodules are refused; ProtoVCS does not store them

## Ongoing hardening

- [x] Warn about likely secrets at `add`
- [x] Rate limits and storage quotas on public endpoints
- [x] TLS
- [ ] Post-quantum signatures for commits, member lists and votes (HTTPS key exchange already is)
- [x] Download only new history on `pull` and `fetch`
- [x] Stricter branch name validation
- [x] Branch delete, rename, and hierarchical names
- [x] Named remotes and `config --list` / `--unset` / `--global`
- [x] Clippy in CI (`cargo clippy --all-targets -- -D warnings` runs in the CI test job on Linux and Windows)
- [x] `scripts/https-check.sh` runs on Linux (LF line endings enforced by `.gitattributes`)

## Later

- [ ] Hybrid signatures: commits (done), votes
- [ ] Hybrid signatures: member-list upgrade records (done), Gate-majority key rotation
- [ ] Hybrid signatures: server `PUSH`/`MERGE` auth
- [ ] Downgrade defence by DAG ancestry: reject a classical commit by member M if it descends from any hybrid commit by M. This replaces the timestamp check, which an attacker can forge.
- [ ] Cache the parsed member state, keyed by the member-list head, to avoid reloading history per commit
- [ ] Peer discovery and replication between nodes
- [ ] Garbage collection
- [ ] Optional privacy transport
