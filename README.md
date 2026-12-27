# ProtoVCS

ProtoVCS is an experimental decentralized version control system (VCS) built in Rust. Inspired by Git and designed around cryptographic identity, it uses Ed25519 keypairs for signed actions, SHA-256 content-addressed object storage, and community-run approval of changes by a `Host` and `Gate`s.

## Key Features

- **Cryptographic Identities:** Every node generates a unique Ed25519 keypair (`.protovcs/identity.key`) for signing commits, member lists, pushes, votes and merge requests.
- **Git-Like Local Workflow:** `init`, `add`, `commit`, `status`, `log`, `reset`, `restore`, `branch`, and `checkout` backed by content-addressed SHA-256 blobs, trees, and commits.
- **Hardened Object & Working-Tree Handling:** Atomic temp-file writes, strict 64-character SHA-256 hash validation, commit/tree hash and signature checks, path-traversal and symlink guards, untracked-file collision checks during `checkout`, and cycle detection during `log`.
- **Community Server:** open reading, signed pushes and votes, Gate-only merging and size limits. Copies verify what they receive.
- **Cross-Platform Rust Tests:** Unit and end-to-end integration test suites under `src/` and `tests/` that run identically on Windows, Linux, and macOS via `cargo test`.

## Project Structure

```text
ProtoVCS/
├── src/
│   ├── main.rs       # CLI entry point
│   ├── objects.rs    # Index, Tree, Commit, SHA-256 hashing, atomic object I/O, HEAD resolution
│   ├── status.rs     # Staged, unstaged, and untracked change detection
│   ├── log.rs        # Cycle-safe commit history traversal and formatting
│   └── server.rs     # Community server
│   └── remote.rs     # Clone, pull, push and remote voting
├── tests/
│   ├── cli_workflow.rs       # End-to-end CLI workflow integration tests
│   └── network.rs            # Live-server clone, push, vote, merge and limit tests
├── Cargo.toml
├── README.md
└── Roadmap.md
```

Runtime metadata is stored inside `.protovcs/` (`objects/`, `refs/`, `proposals/`, `HEAD`, `index`, `config`, `identity.key`).

## Installation

Clone the repository and build with Cargo:

```bash
git clone https://github.com/Moises141/ProtoVCS.git
cd ProtoVCS
cargo build --release
```

The compiled binary will be available at `target/release/ProtoVCS` (or `target\release\ProtoVCS.exe` on Windows).

## Local VCS Usage

```bash
# Initialize a repository
./target/release/ProtoVCS init

# Stage files or directories (including deletions inside a directory)
./target/release/ProtoVCS add .
./target/release/ProtoVCS status

# Commit staged changes
./target/release/ProtoVCS commit -m "Initial commit"

# View history
./target/release/ProtoVCS log
./target/release/ProtoVCS log --oneline

# Unstage or restore files
./target/release/ProtoVCS reset path/to/file
./target/release/ProtoVCS restore path/to/file

# Create, list, and switch branches (or checkout a 64-char commit hash)
./target/release/ProtoVCS branch
./target/release/ProtoVCS branch feature
./target/release/ProtoVCS checkout feature
```

## Excluded Paths

ProtoVCS never stages these:

- `.protovcs/` and `.git/`, at any depth

`restore` and `checkout` refuse to write them. If an earlier version staged any of these, run `add .` and then `commit` to untrack them. The files stay on disk. Commits that already contain them cannot be checked out.

## File Modes

On Linux and macOS, ProtoVCS records each file's executable bit. A `chmod` on its own counts as a change. On Windows the recorded bit is kept as it is.

Commits made before this feature have no modes. After upgrading, scripts that are executable show as modified until you run `add .` and `commit`.

## Object Format

Each object is `<type> <length>\0<content>`, compressed with zlib. Its ID is the SHA-256 of the uncompressed bytes.

- `blob`: the file bytes
- `tree`: one per folder, with a mode, name and ID for each entry
- `commit`: tree, parents, author, committer, signature and message

The committer signs each commit. Names and emails are claims; the key is what can be verified. Print any object with `cat <id>`.

Before your first commit:

```bash
ProtoVCS config user.name "Your Name"
ProtoVCS config user.email you@example.com
```

Repositories from earlier versions are not supported. Move `.protovcs` aside, run `init` again, and copy `identity.key` back to keep your identity.

## Members

The Host creates a signed member list and is its first Gate:

```bash
ProtoVCS members init
ProtoVCS members propose --add <public_key> -o change.txt
ProtoVCS members sign change.txt     # each signing Gate
ProtoVCS members apply change.txt
ProtoVCS members show

# Until syncing exists, share the list as a file
ProtoVCS members export -o members.json
ProtoVCS members import members.json --trust <root_id>   # --trust the first time
```

- Changes need more than half of the current Gates. With exactly one removal and at least two other Gates, the removed Gate is not counted.
- The Host is always a Gate. `propose --host <key>` hands the role over, signed by both.
- In an emergency, `propose --reset-reason "..."` lets the Host alone replace the Gates. Software cannot judge what counts as an emergency, so every reset stays visible in the history.
- `members fork --reason "..."` starts a new root of trust from the same history.

Back up `.protovcs/identity.key` offline: whoever holds the Host key is the Host.

## Proposals

Work and commit offline as much as you like. To get changes into a community's `main`:

```bash
ProtoVCS proposal export my-branch -o change.json   # contributor
ProtoVCS proposal import change.json                # community copy
ProtoVCS proposal show <id>
ProtoVCS proposal vote <id>                         # or --reject --comment "why"
ProtoVCS proposal merge <id>
ProtoVCS proposal verify
```

- A vote covers one exact commit and its history. New commits are a new proposal.
- Anyone may vote. Only Gates are counted, and more than half must approve.
- `proposal create` proposes a branch of the repository you are in.
- Votes travel inside proposal files: export after voting, then import to combine them.
- If something was committed straight to the community `main`, `proposal restore-main` saves it to a backup branch and returns `main` to the approved commit.
- `merge` is fast-forward only. If `main` moved, build on it and propose again.

## Community Server

Anyone can read. Every write is signed, so there are no accounts or logins.

```bash
# The Host, in a repository with a member list
ProtoVCS serve 3333                      # add --bind 0.0.0.0 to accept other machines

# A contributor
ProtoVCS clone http://host:3333 project --trust <root_id>
ProtoVCS push                            # proposes the branch; main does not move
ProtoVCS pull

# A Gate, in their own clone
ProtoVCS proposal list --remote
ProtoVCS proposal fetch <id>
ProtoVCS proposal show <id>
ProtoVCS proposal vote <id> --remote
ProtoVCS proposal merge <id> --remote
```

Get `<root_id>` from somewhere you already trust, such as the project's website. The copy checks member lists, approvals and commits itself.

Server limits: 32 MiB per request, 5 open proposals per key, 100 in total and 1 GiB of storage. The server operator can free places with `proposal drop <id>`.

Traffic is plain HTTP. Signatures stop tampering with approvals and commits, but not eavesdropping, and a server can withhold updates. Put it behind a TLS proxy before exposing it.

## Running Tests

Run all unit and integration tests across platforms:

```bash
cargo test
```

Run an individual integration suite:

```bash
cargo test --test cli_workflow
cargo test --test network
```

## Security Notes

ProtoVCS is an early-stage prototype. Commits, member lists, votes and approvals are signed and checked on every copy. `serve` binds to `127.0.0.1` by default. **Traffic is plaintext HTTP** with no per-IP rate limiting.

## Roadmap

See [Roadmap.md](Roadmap.md) for planned features and future milestones.
