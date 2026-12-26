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
- Signed, replay-protected requests for join, vote, permissions, push and shutdown
- Path traversal and symlink guards, atomic writes, CI on Ubuntu and Windows
- Metadata and `received/` excluded from tracking
- Lowercase-only public keys, closing the duplicate-identity vote bypass
- Deleted files can be committed
- File push keeps non-ASCII names and rejects unsafe ones
- Faster, deterministic `status`

## Now

- [ ] Record the executable bit (patch 4)
- [ ] Split `main.rs` into modules, with no change in behavior

## Milestone 1: new object format

- [ ] Typed `blob`, `tree` and `commit` objects, hashing exactly the stored bytes
- [ ] File mode in each tree entry
- [ ] Commit author and committer with name, email and timezone
- [ ] Remove compatibility code for older formats

## Milestone 2: trust lives in the repository

- [ ] Signed, versioned member list, started by the repository creator as the first Gate
- [ ] Each change to the list approved under the previous one
- [ ] Voting that counts only established members
- [ ] `verify` checks the whole history against these rules

## Milestone 3: collaborate

Goal: Alice commits, Bob approves as a Gate, `main` moves, and an unapproved commit is rejected.

- [ ] Sync commits and branches between nodes (replaces single-file push)
- [ ] Proposals that anyone can submit
- [ ] Gate approval required to move `main`
- [ ] `diff`, so Gates can review
- [ ] Merge commits and `merge`

## Milestone 4: move over from Git

- [ ] `.protoignore`, and reading existing `.gitignore` files
- [ ] One-way `import` from Git, keeping original commit IDs, signed as an import
- [ ] Decide how to handle symlinks and submodules

## Ongoing hardening

- [ ] Block likely secrets at `add`
- [ ] Rate limits and storage quotas on public endpoints
- [ ] TLS, and binding signatures to the server's identity
- [ ] Release the registry lock before writing to disk
- [ ] Stricter branch name validation
- [ ] Clippy in CI

## Later

- [ ] Peer discovery and replication between nodes
- [ ] Garbage collection
- [ ] Optional privacy transport
