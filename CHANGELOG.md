# Unreleased

- `serve` can speak HTTPS with `--tls-cert` and `--tls-key`.
- **Breaking:** plain HTTP on a non-loopback address now needs `--allow-http`.
- `--trusted-proxy` rate-limits by the real client behind a reverse proxy.

This supersedes the 0.1.0-beta.1 note that the server speaks only plain HTTP: `serve` now runs HTTPS with `--tls-cert` and `--tls-key`.

# ProtoVCS 0.1.0-beta.1

First beta of version control where a community decides what reaches `main`.

**What works**

- Local commits, branches, checkout, status and line-by-line `diff`
- Every commit signed with your own key
- A signed list of the Host and Gates, changed only by majority
- Proposals that anyone can send and Gates vote on
- `clone`, `pull` and `push` against a community server
- `--json` and `--markdown` output for scripts and AI agents
- A static Linux download that needs no system libraries

**Before you rely on it**

- This is a beta. Run `proto migrate` on an older format mark. Keep another copy of important work.
- It has not had an independent security review.
- The server speaks plain HTTP. Put it behind a TLS proxy.
- `merge` can combine divergent work, including different lines of one file. Overlapping edits still need a manual fix.
- `pull` and `fetch` ask only for objects this copy does not already have.
- `import-git` copies Git history one way. It does not write back to Git.
