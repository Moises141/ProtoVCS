mod network;
mod objects;
mod status;
mod log;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use sha2::{Sha256, Digest};
use ed25519_dalek::Signer;
use chrono::Utc;
use walkdir::WalkDir;

use objects::{
    object_path, read_verified_commit, read_verified_tree, resolve_head, set_executable, is_executable, validate_branch_name,
    Commit, Index, Tree,
};
use status::{get_status, is_excluded_path};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Parser)]
#[command(name = "proto", about = "ProtoVCS - The Decentralized VCS")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Init,
    Add { paths: Vec<PathBuf> },
    Commit {
        /// The commit message (can be multi-word)
        #[arg(short = 'm', long = "message")]
        message: String,
    },
    Status {
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Unstage file(s) from the index (restore index entry to HEAD)
    Reset {
        paths: Vec<PathBuf>,
    },
    /// Restore working-tree file(s) from the index (or HEAD if not staged)
    Restore {
        paths: Vec<PathBuf>,
    },
    /// List branches or create a new branch at HEAD
    Branch {
        name: Option<String>,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Switch to an existing branch or commit (detached HEAD)
    Checkout {
        target: String,
    },
    Log {
        /// Show a one-line summary per commit
        #[arg(short = '1', long = "oneline")]
        oneline: bool,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Verify a commit's signature, tree hash, and referenced blobs
    Verify {
        /// Commit hash to verify (full 64-char SHA-256)
        commit: String,
    },
    Serve {
        #[arg(default_value = "3333")]
        port: u16,
        /// Address to bind. Defaults to localhost so the node is not exposed on all interfaces.
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
    },
    Join { address: String },
    Vote {
        pub_key: String,
        #[arg(default_value = "http://127.0.0.1:3333")]
        address: String
    },
    Shutdown {
        #[arg(default_value = "http://127.0.0.1:3333")]
        address: String
    },
    Whoami,
    Permissions {
        #[arg(long)]
        allow_push: Option<bool>,
        #[arg(long)]
        allow_read: Option<bool>,
        #[arg(long)]
        allow_write: Option<bool>,
        #[arg(short, long, default_value = "http://127.0.0.1:3333")]
        address: String,
    },
    Push {
        file: PathBuf,
        #[arg(default_value = "http://127.0.0.1:3333")]
        address: String,
        #[arg(long, hide = true, default_value_t = false)]
        tamper: bool,
    },
}

fn unique_tmp_path(dir: &Path, label: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    dir.join(format!(".{}.tmp-{}-{}-{}", label, pid, nanos, seq))
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Target path has no parent directory: {:?}", path))?;
    fs::create_dir_all(parent)?;

    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = unique_tmp_path(parent, label);

    let write_res = (|| -> std::io::Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(bytes)?;
        // Replacing a file must not reset its permissions.
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(path) {
            if meta.is_file() {
                tmp_file.set_permissions(meta.permissions())?;
            }
        }
        tmp_file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

/// Validate a repository-relative path stored in a tree/index.
/// Rejects absolute paths, parent traversal (`..`), `.`, backslashes, NUL bytes, and `.protovcs`.
fn validate_rel_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        anyhow::bail!("Invalid repository path: {:?}", rel);
    }

    let p = Path::new(rel);
    if p.is_absolute() {
        anyhow::bail!("Absolute path not allowed in repository tree: {:?}", rel);
    }

    let mut clean = PathBuf::new();
    let mut first = true;
    for comp in p.components() {
        match comp {
            Component::Normal(part) => {
                if first && part == ".protovcs" {
                    anyhow::bail!("Path inside .protovcs is not allowed: {:?}", rel);
                }
                first = false;
                clean.push(part);
            }
            _ => anyhow::bail!("Unsafe path component in repository path: {:?}", rel),
        }
    }

    if clean.as_os_str().is_empty() {
        anyhow::bail!("Empty repository path is not allowed");
    }
    Ok(clean)
}

/// Validate that `rel` is a safe repo-relative path and that none of its existing
/// components (parents or target) are symlinks or resolve outside `root`.
fn safe_repo_path(root: &Path, rel: &str) -> Result<PathBuf> {
    let clean_rel = validate_rel_path(rel)?;
    let canonical_root = clean_path(fs::canonicalize(root)?);

    let mut cur = canonical_root.clone();
    for comp in clean_rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    anyhow::bail!("Refusing to traverse or overwrite symlink: {:?}", cur);
                }
                let resolved = clean_path(fs::canonicalize(&cur)?);
                if !resolved.starts_with(&canonical_root) {
                    anyhow::bail!("Path escapes repository root: {:?}", rel);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Remaining components do not exist yet; parent chain is already validated.
            }
            Err(e) => return Err(e.into()),
        }
    }

    Ok(canonical_root.join(clean_rel))
}

/// Verify that a stored object exists and its contents match its SHA-256 hash.
fn read_verified_blob(root: &Path, hash: &str) -> Result<Vec<u8>> {
    let blob_path = object_path(root, hash)?;
    if !blob_path.exists() {
        anyhow::bail!("Missing blob object {}", hash);
    }
    let bytes = fs::read(&blob_path)
        .with_context(|| format!("Failed to read blob object {}", hash))?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if actual != hash.to_ascii_lowercase() {
        anyhow::bail!(
            "Corrupt blob object {}: expected SHA-256 {}, got {}",
            hash,
            hash,
            actual
        );
    }
    Ok(bytes)
}

/// Read source file once, hash those exact bytes, verify any existing object, and store atomically.
fn store_blob(root: &Path, src: &Path) -> Result<String> {
    let bytes = fs::read(src)
        .with_context(|| format!("Failed to read file for staging: {:?}", src))?;
    let hash = hex::encode(Sha256::digest(&bytes));
    let obj_path = object_path(root, &hash)?;

    if obj_path.exists() {
        let existing = fs::read(&obj_path)?;
        let existing_hash = hex::encode(Sha256::digest(&existing));
        if existing_hash != hash {
            anyhow::bail!(
                "Corrupt existing object {}: content hash mismatch (got {})",
                hash,
                existing_hash
            );
        }
        return Ok(hash);
    }

    let obj_dir = obj_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Object path has no parent directory: {:?}", obj_path))?;
    fs::create_dir_all(obj_dir)?;

    let tmp_path = unique_tmp_path(obj_dir, &hash);
    let write_res = (|| -> std::io::Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(&bytes)?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    if let Err(err) = fs::rename(&tmp_path, &obj_path) {
        let _ = fs::remove_file(&tmp_path);
        if obj_path.exists() {
            let existing = fs::read(&obj_path)?;
            let existing_hash = hex::encode(Sha256::digest(&existing));
            if existing_hash == hash {
                return Ok(hash);
            }
            anyhow::bail!(
                "Corrupt object {} after concurrent write (got {})",
                hash,
                existing_hash
            );
        }
        return Err(err.into());
    }
    Ok(hash)
}

async fn check_http_response(resp: reqwest::Response, label: &str) -> Result<String> {
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("{} failed (HTTP {}): {}", label, status, body);
    }
    Ok(body)
}

async fn fetch_challenge(client: &reqwest::Client, address: &str) -> Result<String> {
    let challenge_resp = check_http_response(
        client.get(format!("{}/handshake", address)).send().await?,
        "Handshake",
    )
    .await?;

    if !challenge_resp.starts_with("CHALLENGE:") {
        anyhow::bail!("Invalid handshake response from host");
    }

    let nonce_hex = challenge_resp["CHALLENGE:".len()..].trim().to_string();
    let nonce_bytes = hex::decode(&nonce_hex)
        .map_err(|_| anyhow::anyhow!("Invalid nonce hex from host"))?;
    if nonce_bytes.len() != 32 {
        anyhow::bail!("Handshake nonce must be 32 bytes");
    }
    Ok(nonce_hex)
}

fn cmd_commit(message: String) -> Result<()> {
    let root = find_repo_root()?;
    let index_path = root.join(".protovcs/index");

    if !index_path.exists() {
        anyhow::bail!("No index found - run 'proto add' first");
    }

    let index: Index = serde_json::from_reader(fs::File::open(&index_path)?)?;

    // Build and compare tree against HEAD before committing
    let tree = Tree::from_index(index);
    let head_tree = load_head_tree(&root)?;
    if tree.entries == head_tree.entries && tree.executable == head_tree.executable {
        anyhow::bail!("No changes to commit");
    }

    let tree_hash = tree.hash()?;
    tree.store(&root)?;
    println!("Created tree {}", tree_hash);

    // Get identity and sign the commit payload
    let id = network::get_or_create_identity(&root)?;
    let timestamp = Utc::now().timestamp() as u64;

    // Resolve current HEAD (parent commit + active branch, if any)
    let (parent_opt, branch_opt) = resolve_head(&root)?;
    let parents: Vec<String> = parent_opt.into_iter().collect();

    // Create and store commit
    let commit = Commit::create_signed(tree_hash, parents, &id, timestamp, message.clone())?;

    let commit_hash = commit.store(&root)?;
    println!("Created commit {}", commit_hash);

    // Update the active branch ref or detached HEAD without clobbering other branches
    let head_path = root.join(".protovcs/HEAD");
    match branch_opt {
        Some(branch) => {
            let ref_path = root.join(".protovcs/refs/heads").join(&branch);
            write_file_atomic(&ref_path, commit_hash.as_bytes())?;
            let head_val = format!("ref: refs/heads/{}\n", branch);
            write_file_atomic(&head_path, head_val.as_bytes())?;
        }
        None if head_path.exists() => {
            write_file_atomic(&head_path, format!("{}\n", commit_hash).as_bytes())?;
        }
        None => {
            let main_ref = root.join(".protovcs/refs/heads/main");
            write_file_atomic(&main_ref, commit_hash.as_bytes())?;
            write_file_atomic(&head_path, b"ref: refs/heads/main\n")?;
        }
    }

    // Keep .protovcs/index intact so `proto status` reports a clean working tree.
    let short_hash = commit_hash.get(..8).unwrap_or(&commit_hash);
    println!("[{}] {}", short_hash, message);
    Ok(())
}


fn cmd_verify(root: &Path, commit_hash: &str) -> Result<()> {
    let commit = read_verified_commit(root, commit_hash)
        .with_context(|| format!("Failed to load or verify commit {}", commit_hash))?;

    // Signature already verified by read_verified_commit
    println!("Signature valid for author {}", commit.author);

    // Verify tree hash
    let tree = read_verified_tree(root, &commit.tree)
        .with_context(|| format!("Failed to load or verify tree {}", commit.tree))?;
    println!("Tree {} verified", commit.tree);

    // Verify every blob referenced by the tree
    for (path, blob_hash) in &tree.entries {
        let _bytes = read_verified_blob(root, blob_hash)
            .with_context(|| format!("Failed to verify blob {} for path {}", blob_hash, path))?;
        println!("  blob {} ({}) ok", blob_hash, path);
    }

    println!("Commit {} is valid.", commit_hash);
    Ok(())
}

fn clean_path(path: PathBuf) -> PathBuf {
    let path_str = path.to_string_lossy();
    if path_str.starts_with(r"\\?\") {
        PathBuf::from(&path_str[4..])
    } else {
        path
    }
}

fn find_repo_root() -> Result<PathBuf> {
    let mut curr = std::env::current_dir()?;
    loop {
        if curr.join(".protovcs").is_dir() {
            return Ok(clean_path(fs::canonicalize(&curr)?));
        }
        if !curr.pop() {
            anyhow::bail!("fatal: Not a protovcs repository (or any parent directory)");
        }
    }
}

fn normalize_rel_path(root: &Path, input: &Path) -> Result<String> {
    let canonical_root = clean_path(fs::canonicalize(root)?);
    let abs = if input.is_absolute() {
        input.to_path_buf()
    } else {
        std::env::current_dir()?.join(input)
    };

    // Resolve the path relative to `root` without silently accepting symlink escapes.
    let rel = if abs.exists() {
        let meta = fs::symlink_metadata(&abs)?;
        if meta.file_type().is_symlink() {
            anyhow::bail!("Refusing symlink path: {:?}", input);
        }
        let canonical = clean_path(fs::canonicalize(&abs)?);
        canonical
            .strip_prefix(&canonical_root)
            .with_context(|| format!("Path {:?} is outside repository {:?}", input, root))?
            .to_string_lossy()
            .replace('\\', "/")
    } else {
        // A missing path cannot be canonicalized, so resolve its closest
        // existing parent and re-attach the rest. This keeps both sides of the
        // prefix check in the same spelling.
        let mut existing = abs.as_path();
        let mut missing = Vec::new();
        while !existing.exists() {
            let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
                anyhow::bail!("Invalid path: {:?}", input);
            };
            missing.push(name);
            existing = parent;
        }
        let mut resolved = clean_path(fs::canonicalize(existing)?);
        resolved.extend(missing.iter().rev());

        let s = resolved
            .strip_prefix(&canonical_root)
            .with_context(|| format!("Path {:?} is outside repository {:?}", input, root))?
            .to_string_lossy()
            .replace('\\', "/");
        let _ = safe_repo_path(&canonical_root, &s)?;
        s
    };

    validate_rel_path(&rel)?;
    Ok(rel)
}

fn load_index(root: &Path) -> Result<Index> {
    let index_path = root.join(".protovcs/index");
    if !index_path.exists() {
        return Ok(Index::default());
    }
    Ok(serde_json::from_reader(fs::File::open(index_path)?)?)
}

fn save_index(root: &Path, index: &Index) -> Result<()> {
    let encoded = serde_json::to_vec_pretty(index)?;
    write_file_atomic(&root.join(".protovcs/index"), &encoded)
}

fn stage_file(root: &Path, protovcs_dir: &Path, file: &Path, index: &mut Index) -> Result<String> {
    if file.starts_with(protovcs_dir) {
        anyhow::bail!("Refusing to stage file inside .protovcs: {:?}", file);
    }
    let meta = fs::symlink_metadata(file)?;
    if meta.file_type().is_symlink() {
        anyhow::bail!("Refusing to stage symlink: {:?}", file);
    }
    let rel_path = file
        .strip_prefix(root)?
        .to_string_lossy()
        .replace('\\', "/");
    validate_rel_path(&rel_path)?;
    if is_excluded_path(&rel_path) {
        anyhow::bail!("Refusing to stage excluded path: {:?}", rel_path);
    }
    let hash = store_blob(root, file)?;
    index.entries.insert(rel_path.clone(), hash);
    // Without Unix permissions, keep whatever mode is already recorded.
    if cfg!(unix) {
        if is_executable(&meta) {
            index.executable.insert(rel_path.clone());
        } else {
            index.executable.remove(&rel_path);
        }
    }
    Ok(rel_path)
}

fn cmd_add_in_repo(root: &Path, paths: Vec<PathBuf>) -> Result<()> {
    let canonical_root = clean_path(fs::canonicalize(root)?);
    let protovcs_dir = canonical_root.join(".protovcs");
    let mut index = load_index(&canonical_root)?;

    for path in paths {
        let abs_path = if path.is_absolute() {
            path
        } else {
            std::env::current_dir()?.join(path)
        };

        let meta = match fs::symlink_metadata(&abs_path) {
            Ok(meta) => meta,
            // A tracked path that is gone from disk: stage its deletion.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let rel = normalize_rel_path(&canonical_root, &abs_path)?;
                let rel = rel.trim_end_matches('/');
                let prefix = format!("{}/", rel);
                let before = index.entries.len();
                index
                    .entries
                    .retain(|k, _| k != rel && !k.starts_with(&prefix));
                if index.entries.len() == before {
                    anyhow::bail!("Could not find path: {:?}", abs_path);
                }
                continue;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("Could not read path: {:?}", abs_path))
            }
        };
        if meta.file_type().is_symlink() {
            anyhow::bail!("Refusing to add symlink: {:?}", abs_path);
        }

        let canonical = clean_path(
            fs::canonicalize(&abs_path)
                .with_context(|| format!("Could not find path: {:?}", abs_path))?,
        );

        let excluded = canonical
            .strip_prefix(&canonical_root)
            .is_ok_and(|rel| is_excluded_path(&rel.to_string_lossy()));
        if excluded {
            continue;
        }
        if !canonical.starts_with(&canonical_root) {
            anyhow::bail!("Path {:?} is outside repository {:?}", abs_path, canonical_root);
        }

        if canonical.is_dir() {
            let dir_rel = if canonical == canonical_root {
                String::new()
            } else {
                canonical
                    .strip_prefix(&canonical_root)?
                    .to_string_lossy()
                    .replace('\\', "/")
            };

            let mut seen = HashSet::new();
            for entry_res in WalkDir::new(&canonical)
                .into_iter()
                .filter_entry(|e| {
                    e.path()
                        .strip_prefix(&canonical_root)
                        .map_or(true, |rel| !is_excluded_path(&rel.to_string_lossy()))
                })
            {
                let entry = entry_res.with_context(|| {
                    format!("Failed while traversing directory {:?}", canonical)
                })?;
                if entry.file_type().is_symlink() {
                    anyhow::bail!("Refusing to traverse symlink: {:?}", entry.path());
                }
                if entry.file_type().is_file() {
                    let rel = stage_file(&canonical_root, &protovcs_dir, entry.path(), &mut index)?;
                    seen.insert(rel);
                }
            }

            // Stage deletions for tracked entries under this directory that no longer exist on disk.
            let prefix = if dir_rel.is_empty() {
                String::new()
            } else {
                format!("{}/", dir_rel)
            };
            index.entries.retain(|k, _| {
                if prefix.is_empty() || k.starts_with(&prefix) {
                    seen.contains(k)
                } else {
                    true
                }
            });
        } else if canonical.is_file() {
            stage_file(&canonical_root, &protovcs_dir, &canonical, &mut index)?;
        }
    }

    // Untrack excluded paths staged by earlier versions. The files stay on disk.
    index.entries.retain(|k, _| !is_excluded_path(k));
    let entries = &index.entries;
    index.executable.retain(|p| entries.contains_key(p));

    save_index(&canonical_root, &index)?;
    Ok(())
}

fn cmd_add(paths: Vec<PathBuf>) -> Result<()> {
    let root = find_repo_root()?;
    cmd_add_in_repo(&root, paths)?;
    println!("Staged changes.");
    Ok(())
}

fn load_tree(root: &Path, commit_hash: &str) -> Result<Tree> {
    let commit = read_verified_commit(root, commit_hash)?;
    let tree = read_verified_tree(root, &commit.tree)?;

    for (rel_path, blob_hash) in &tree.entries {
        validate_rel_path(rel_path)?;
        let _ = object_path(root, blob_hash)?;
    }
    Ok(tree)
}

fn load_head_tree(root: &Path) -> Result<Tree> {
    let (Some(commit_hash), _) = resolve_head(root)? else {
        return Ok(Tree::default());
    };
    load_tree(root, &commit_hash)
}

fn prune_empty_parents(root: &Path, start: &Path) {
    let mut cur = start.parent();
    while let Some(dir) = cur {
        if dir == root {
            break;
        }
        match fs::remove_dir(dir) {
            Ok(()) => cur = dir.parent(),
            Err(_) => break,
        }
    }
}

fn cmd_reset_in_repo(root: &Path, paths: Vec<PathBuf>) -> Result<()> {
    if paths.is_empty() {
        anyhow::bail!("Specify at least one path to reset");
    }
    let head_tree = load_head_tree(root)?;
    let mut index = load_index(root)?;

    for path in paths {
        let rel = normalize_rel_path(root, &path)?;
        if let Some(head_hash) = head_tree.entries.get(&rel) {
            index.entries.insert(rel.clone(), head_hash.clone());
        } else {
            index.entries.remove(&rel);
        }
        if head_tree.executable.contains(&rel) {
            index.executable.insert(rel.clone());
        } else {
            index.executable.remove(&rel);
        }
        println!("Unstaged: {}", rel);
    }

    save_index(root, &index)?;
    Ok(())
}

fn cmd_restore_in_repo(root: &Path, paths: Vec<PathBuf>) -> Result<()> {
    if paths.is_empty() {
        anyhow::bail!("Specify at least one path to restore");
    }
    let head_tree = load_head_tree(root)?;
    let index = load_index(root)?;

    for path in paths {
        let rel = normalize_rel_path(root, &path)?;
        if is_excluded_path(&rel) {
            anyhow::bail!("Refusing to overwrite excluded path: {}", rel);
        }
        let target_path = safe_repo_path(root, &rel)?;
        // Content and mode both come from the index if tracked there, else HEAD.
        let (hash, executable) = match (index.entries.get(&rel), head_tree.entries.get(&rel)) {
            (Some(hash), _) => (hash, index.executable.contains(&rel)),
            (None, Some(hash)) => (hash, head_tree.executable.contains(&rel)),
            (None, None) => anyhow::bail!("Path not tracked in index or HEAD: {}", rel),
        };

        let bytes = read_verified_blob(root, hash)?;
        write_file_atomic(&target_path, &bytes)?;
        set_executable(&target_path, executable)?;
        println!("Restored: {}", rel);
    }
    Ok(())
}

fn cmd_branch_in_repo(root: &Path, name: Option<String>, json: bool) -> Result<()> {
    let heads_dir = root.join(".protovcs/refs/heads");
    fs::create_dir_all(&heads_dir)?;
    let (head_hash, current_branch) = resolve_head(root)?;

    match name {
        None => {
            let mut branches = Vec::new();
            for entry_res in fs::read_dir(&heads_dir)? {
                let entry = entry_res?;
                if entry.file_type()?.is_file() {
                    if let Some(b) = entry.file_name().to_str() {
                        branches.push(b.to_string());
                    }
                }
            }
            branches.sort();
            if json {
                let current = current_branch.clone();
                let detached = current.is_none();
                let payload = serde_json::json!({
                    "current": current,
                    "detached": detached,
                    "branches": branches
                });
                println!("{}", serde_json::to_string(&payload)?);
                return Ok(());
            }
            if branches.is_empty() {
                println!("No branches yet.");
                return Ok(());
            }
            for b in branches {
                if current_branch.as_deref() == Some(b.as_str()) {
                    println!("* {}", b);
                } else {
                    println!("  {}", b);
                }
            }
            Ok(())
        }
        Some(branch_name) => {
            validate_branch_name(&branch_name)?;
            let commit_hash = head_hash
                .ok_or_else(|| anyhow::anyhow!("Cannot create branch: HEAD has no commits yet"))?;
            let _ = object_path(root, &commit_hash)?;
            let ref_path = heads_dir.join(&branch_name);
            if ref_path.exists() {
                anyhow::bail!("Branch already exists: {}", branch_name);
            }
            write_file_atomic(&ref_path, commit_hash.as_bytes())?;
            println!(
                "Created branch '{}' at {}",
                branch_name,
                commit_hash.get(..8).unwrap_or(&commit_hash)
            );
            Ok(())
        }
    }
}

fn paths_conflict_file_dir(a: &str, b: &str) -> bool {
    a == b || b.starts_with(&format!("{}/", a)) || a.starts_with(&format!("{}/", b))
}

fn cmd_checkout_in_repo(root: &Path, target: &str) -> Result<()> {
    let canonical_root = clean_path(fs::canonicalize(root)?);
    let st = get_status(&canonical_root)?;
    if !st.staged.is_empty() || !st.unstaged.is_empty() {
        anyhow::bail!(
            "Working tree or index has uncommitted changes. Commit or restore them before checkout."
        );
    }

    // 1. Resolve target branch or detached commit and validate its hash format.
    let ref_path = canonical_root.join(".protovcs/refs/heads").join(target);
    let (target_commit, new_head, label) = if ref_path.exists() && validate_branch_name(target).is_ok() {
        let hash = fs::read_to_string(&ref_path)?.trim().to_string();
        if hash.is_empty() {
            anyhow::bail!("Branch '{}' has no commits", target);
        }
        let _ = object_path(&canonical_root, &hash)
            .with_context(|| format!("Corrupt branch reference '{}': invalid hash '{}'", target, hash))?;
        (
            hash,
            format!("ref: refs/heads/{}\n", target),
            format!("Switched to branch '{}'", target),
        )
    } else if object_path(&canonical_root, target)
        .map(|p| p.exists())
        .unwrap_or(false)
    {
        let short = target.get(..8).unwrap_or(target);
        (
            target.to_string(),
            format!("{}\n", target),
            format!("HEAD is now detached at {}", short),
        )
    } else {
        anyhow::bail!("Unknown branch or commit: {}", target);
    };

    // 2. Load & validate old tree and target tree (all paths & hash formats).
    let old_tree = load_head_tree(&canonical_root)?;
    let target_tree = load_tree(&canonical_root, &target_commit)?;

    // 3. Detect untracked-file collisions (including file/directory conflicts).
    for untracked in &st.untracked {
        for target_rel in target_tree.entries.keys() {
            if paths_conflict_file_dir(untracked, target_rel) {
                anyhow::bail!(
                    "Checkout aborted: untracked file '{}' would be overwritten by '{}'",
                    untracked,
                    target_rel
                );
            }
        }
    }

    // 4. Validate every filesystem path (no traversal, no symlinks) and pre-read + verify all target blobs.
    let mut old_paths = Vec::new();
    for old_rel in old_tree.entries.keys() {
        if !target_tree.entries.contains_key(old_rel) && !is_excluded_path(old_rel) {
            let full = safe_repo_path(&canonical_root, old_rel)?;
            old_paths.push(full);
        }
    }

    let mut prepared_writes: Vec<(PathBuf, Vec<u8>, bool)> = Vec::new();
    for (rel_path, hash) in &target_tree.entries {
        if is_excluded_path(rel_path) {
            anyhow::bail!(
                "Checkout aborted: target commit contains excluded path '{}'",
                rel_path
            );
        }
        let dest = safe_repo_path(&canonical_root, rel_path)?;
        if dest.is_dir() {
            // Only allowed if every file underneath belongs to old_tree (checked via untracked above).
            let has_untracked_inside = st
                .untracked
                .iter()
                .any(|u| u.starts_with(&format!("{}/", rel_path)));
            if has_untracked_inside {
                anyhow::bail!(
                    "Checkout aborted: directory '{}' contains untracked files",
                    rel_path
                );
            }
        }
        let executable = target_tree.executable.contains(rel_path);
        // Leave unchanged files alone, so their permissions and timestamps survive.
        if dest.is_file()
            && old_tree.entries.get(rel_path) == Some(hash)
            && old_tree.executable.contains(rel_path) == executable
        {
            continue;
        }
        let bytes = read_verified_blob(&canonical_root, hash)?;
        prepared_writes.push((dest, bytes, executable));
    }

    // 5. Snapshot files, directories, index, and HEAD so a failed checkout can be rolled back.
    enum PathBackup {
        File(PathBuf, Vec<u8>, fs::Permissions),
        Missing(PathBuf),
        Directory(PathBuf),
    }

    let mut backups: Vec<PathBackup> = Vec::new();
    let mut seen = HashSet::new();
    let mut snapshot_path = |path: &Path| -> Result<()> {
        if !seen.insert(path.to_path_buf()) {
            return Ok(());
        }
        if path.is_file() {
            let perms = fs::metadata(path)?.permissions();
            backups.push(PathBackup::File(path.to_path_buf(), fs::read(path)?, perms));
        } else if path.is_dir() {
            backups.push(PathBackup::Directory(path.to_path_buf()));
        } else {
            backups.push(PathBackup::Missing(path.to_path_buf()));
        }
        Ok(())
    };

    for old_path in &old_paths {
        snapshot_path(old_path)?;
    }
    for (dest, _, _) in &prepared_writes {
        snapshot_path(dest)?;
    }

    let head_path = canonical_root.join(".protovcs/HEAD");
    let index_path = canonical_root.join(".protovcs/index");
    let old_head = fs::read(&head_path).ok();
    let old_index = fs::read(&index_path).ok();

    let apply_res = (|| -> Result<()> {
        // Delete files tracked in old HEAD but absent in target first (handles dir -> file transitions).
        for old_path in &old_paths {
            if old_path.is_file() {
                fs::remove_file(old_path)?;
                prune_empty_parents(&canonical_root, old_path);
            }
        }

        // Write all target files.
        for (dest, bytes, executable) in &prepared_writes {
            if dest.is_dir() {
                fs::remove_dir(dest)?;
            }
            write_file_atomic(dest, bytes)?;
            set_executable(dest, *executable)?;
        }

        // Update index and HEAD only after filesystem writes succeed.
        let new_index = Index {
            entries: target_tree.entries,
            executable: target_tree.executable,
        };
        save_index(&canonical_root, &new_index)?;
        write_file_atomic(&head_path, new_head.as_bytes())?;
        Ok(())
    })();

    if let Err(err) = apply_res {
        for backup in backups.into_iter().rev() {
            match backup {
                PathBackup::File(path, bytes, perms) => {
                    if path.is_dir() {
                        let _ = fs::remove_dir(&path);
                    }
                    let _ = write_file_atomic(&path, &bytes);
                    let _ = fs::set_permissions(&path, perms);
                }
                PathBackup::Missing(path) => {
                    if path.is_file() {
                        let _ = fs::remove_file(&path);
                    }
                    prune_empty_parents(&canonical_root, &path);
                }
                PathBackup::Directory(path) => {
                    if path.is_file() {
                        let _ = fs::remove_file(&path);
                    }
                    let _ = fs::create_dir_all(&path);
                }
            }
        }
        match old_index {
            Some(bytes) => {
                let _ = write_file_atomic(&index_path, &bytes);
            }
            None => {
                let _ = fs::remove_file(&index_path);
            }
        }
        if let Some(bytes) = old_head {
            let _ = write_file_atomic(&head_path, &bytes);
        }
        return Err(err);
    }

    println!("{}", label);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init => {
            let root = std::env::current_dir()?;
            let proto_dir = root.join(".protovcs");
            fs::create_dir_all(proto_dir.join("objects"))?;
            fs::create_dir_all(proto_dir.join("refs/heads"))?;
            let head_path = proto_dir.join("HEAD");
            if !head_path.exists() {
                fs::write(&head_path, "ref: refs/heads/main\n")?;
            }
            println!("Initialized empty ProtoVCS repository.");
            Ok(())
        }
        Commands::Add { paths } => cmd_add(paths),
        Commands::Commit { message } => cmd_commit(message),
        Commands::Reset { paths } => {
            let root = find_repo_root()?;
            cmd_reset_in_repo(&root, paths)
        }
        Commands::Restore { paths } => {
            let root = find_repo_root()?;
            cmd_restore_in_repo(&root, paths)
        }
        Commands::Branch { name, json } => {
            let root = find_repo_root()?;
            cmd_branch_in_repo(&root, name, json)
        }
        Commands::Checkout { target } => {
            let root = find_repo_root()?;
            cmd_checkout_in_repo(&root, &target)
        }
        Commands::Log { oneline, json } => {
            let root = find_repo_root()?;
            let entries = log::get_log(&root)?;
            if json {
                log::print_log_json(&entries)?;
            } else {
                log::print_log(&entries, oneline);
            }
            Ok(())
        }
        Commands::Verify { commit } => {
            let root = find_repo_root()?;
            cmd_verify(&root, &commit)
        }
        Commands::Status { json } => {
            let root = find_repo_root()
                .context("Must be inside a ProtoVCS repository to run status")?;

            if json {
                let status = get_status(&root)?;
                let (_head_hash, branch_opt) = resolve_head(&root)?;
                let detached = branch_opt.is_none();
                let to_change = |c: &status::Change| {
                    let change = match c.change_type {
                        status::ChangeType::New => "new",
                        status::ChangeType::Modified => "modified",
                        status::ChangeType::Deleted => "deleted",
                    };
                    serde_json::json!({"path": c.path, "change": change})
                };
                let mut staged: Vec<_> = status.staged.iter().map(to_change).collect();
                let mut unstaged: Vec<_> = status.unstaged.iter().map(to_change).collect();
                staged.sort_by(|a, b| a["path"].as_str().unwrap_or("").cmp(b["path"].as_str().unwrap_or("")));
                unstaged.sort_by(|a, b| a["path"].as_str().unwrap_or("").cmp(b["path"].as_str().unwrap_or("")));
                let mut untracked = status.untracked.clone();
                untracked.sort();
                let payload = serde_json::json!({
                    "branch": branch_opt,
                    "detached": detached,
                    "staged": staged,
                    "unstaged": unstaged,
                    "untracked": untracked
                });
                println!("{}", serde_json::to_string(&payload)?);
                return Ok(());
            }

            let (head_hash, branch_opt) = resolve_head(&root)?;
            match (branch_opt, head_hash) {
                (Some(branch), _) => println!("On branch {}", branch),
                (None, Some(hash)) => {
                    let short = hash.get(..8).unwrap_or(&hash);
                    println!("HEAD detached at {}", short);
                }
                (None, None) => println!("On branch main"),
            }

            let status = get_status(&root)?;
            let mut has_changes = false;

            if !status.staged.is_empty() {
                has_changes = true;
                println!("\nChanges to be committed:");
                println!("  (use \"proto reset <file>...\" to unstage)");
                for change in &status.staged {
                    let prefix = match change.change_type {
                        status::ChangeType::New => "new file:  ",
                        status::ChangeType::Modified => "modified: ",
                        status::ChangeType::Deleted => "deleted:  ",
                    };
                    println!("        {}{}", prefix, change.path);
                }
            }

            if !status.unstaged.is_empty() {
                has_changes = true;
                println!("\nChanges not staged for commit:");
                println!("  (use \"proto add <file>...\" to update what will be committed)");
                println!("  (use \"proto restore <file>...\" to discard changes)");
                for change in &status.unstaged {
                    let prefix = match change.change_type {
                        status::ChangeType::New => "new file:  ",
                        status::ChangeType::Modified => "modified: ",
                        status::ChangeType::Deleted => "deleted:  ",
                    };
                    println!("        {}{}", prefix, change.path);
                }
            }

            if !status.untracked.is_empty() {
                has_changes = true;
                println!("\nUntracked files:");
                println!("  (use \"proto add <file>...\" to include in what will be committed)");
                for path in &status.untracked {
                    println!("        {}", path);
                }
            }

            if !has_changes {
                println!("\nnothing to commit, working tree clean");
            }

            Ok(())
        }
        Commands::Serve { port, bind } => {
            let root = find_repo_root()?;
            network::run_server(root, &bind, port).await
        }
        Commands::Join { address } => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            let client = reqwest::Client::new();

            let nonce_hex = fetch_challenge(&client, &address).await?;
            let pub_key = hex::encode(id.verifying_key().to_bytes());
            let signature = id.sign(&network::join_signing_bytes(&nonce_hex, &pub_key));

            let my_info = network::NodeInfo {
                pub_key,
                role: network::NodeRole::Member,
                address: "127.0.0.1".into(),
                permissions: network::Permissions::default(),
            };

            let payload = network::JoinPayload {
                info: my_info,
                sig_hex: hex::encode(signature.to_bytes()),
                nonce_hex,
            };

            let response_text = check_http_response(
                client
                    .post(format!("{}/join", address))
                    .json(&payload)
                    .send()
                    .await?,
                "Join",
            )
            .await?;
            println!("Host Response: {}", response_text);
            Ok(())
        }
        Commands::Vote { pub_key, address } => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            let client = reqwest::Client::new();
            let nonce_hex = fetch_challenge(&client, &address).await?;
            let voter_pub_key = hex::encode(id.verifying_key().to_bytes());
            let signature = id.sign(&network::vote_signing_bytes(
                &nonce_hex,
                &pub_key,
                &voter_pub_key,
            ));

            let body = check_http_response(
                client
                    .post(format!("{}/vote", address))
                    .json(&network::VotePayload {
                        candidate: pub_key,
                        voter: voter_pub_key,
                        nonce_hex,
                        sig_hex: hex::encode(signature.to_bytes()),
                    })
                    .send()
                    .await?,
                "Vote",
            )
            .await?;
            println!("Vote Response: {}", body);
            Ok(())
        }
        Commands::Shutdown { address } => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            let client = reqwest::Client::new();
            let nonce_hex = fetch_challenge(&client, &address).await?;
            let requester_pub_key = hex::encode(id.verifying_key().to_bytes());
            let signature = id.sign(&network::shutdown_signing_bytes(
                &nonce_hex,
                &requester_pub_key,
            ));

            let body = check_http_response(
                client
                    .post(format!("{}/shutdown", address))
                    .json(&network::ShutdownPayload {
                        requester: requester_pub_key,
                        nonce_hex,
                        sig_hex: hex::encode(signature.to_bytes()),
                    })
                    .send()
                    .await?,
                "Shutdown",
            )
            .await?;
            println!("Server Response: {}", body);
            Ok(())
        }
        Commands::Whoami => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            println!("{}", hex::encode(id.verifying_key().to_bytes()));
            Ok(())
        }
        Commands::Permissions {
            allow_push,
            allow_read,
            allow_write,
            address,
        } => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            let requester_pub_key = hex::encode(id.verifying_key().to_bytes());
            let client = reqwest::Client::new();

            // Preserve the server's current permissions for any flag not explicitly provided.
            let mut perms = check_http_response(
                client
                    .get(format!(
                        "{}/permissions?pub_key={}",
                        address, requester_pub_key
                    ))
                    .send()
                    .await?,
                "Permissions query",
            )
            .await
            .and_then(|body| {
                serde_json::from_str::<network::Permissions>(&body)
                    .context("Invalid permissions response from host")
            })?;

            if let Some(v) = allow_push {
                perms.allow_remote_push = v;
            }
            if let Some(v) = allow_read {
                perms.allow_read = v;
            }
            if let Some(v) = allow_write {
                perms.allow_write = v;
            }

            let nonce_hex = fetch_challenge(&client, &address).await?;
            let signature = id.sign(&network::permissions_signing_bytes(
                &nonce_hex,
                &requester_pub_key,
                &perms,
            ));

            let body = check_http_response(
                client
                    .post(format!("{}/permissions", address))
                    .json(&network::PermissionsPayload {
                        requester: requester_pub_key,
                        permissions: perms,
                        nonce_hex,
                        sig_hex: hex::encode(signature.to_bytes()),
                    })
                    .send()
                    .await?,
                "Permissions",
            )
            .await?;
            println!("Permissions Response: {}", body);
            Ok(())
        }
        Commands::Push {
            file,
            address,
            tamper,
        } => {
            if !file.exists() {
                anyhow::bail!("File not found: {:?}", file);
            }

            let base_dir = find_repo_root()
                .context("Push must be run inside a ProtoVCS repository")?;
            let id = network::get_or_create_identity(&base_dir)?;
            let pub_key_hex = hex::encode(id.verifying_key().to_bytes());

            let content = fs::read(&file)?;
            let content_hash = hex::encode(Sha256::digest(&content));
            let filename = file
                .file_name()
                .context("Invalid filename")?
                .to_str()
                .context("Filename is not valid UTF-8")?
                .to_string();
            network::validate_filename(&filename)
                .map_err(|e| anyhow::anyhow!("Cannot push {:?}: {}", filename, e))?;

            let client = reqwest::Client::new();
            let nonce_hex = fetch_challenge(&client, &address).await?;
            let signature = id.sign(&network::push_signing_bytes(
                &nonce_hex,
                &filename,
                &content_hash,
            ));
            let sig_hex = hex::encode(signature.to_bytes());

            let content_to_send = if tamper {
                b"THIS IS POST-SIGN TAMPERED CONTENT - THE HASH CHECK SHOULD REJECT THIS!".to_vec()
            } else {
                content
            };

            let body = network::encode_push_body(&filename, &content_to_send)
                .map_err(|e| anyhow::anyhow!(e))?;

            let _ = check_http_response(
                client
                    .post(format!("{}/push", address))
                    .header("Content-Type", "application/octet-stream")
                    .header("X-ProtoVCS-PubKey", &pub_key_hex)
                    .header("X-ProtoVCS-Content-Hash", &content_hash)
                    .header("X-ProtoVCS-Nonce", &nonce_hex)
                    .header("X-ProtoVCS-Signature", &sig_hex)
                    .header("Content-Length", body.len().to_string())
                    .body(body)
                    .send()
                    .await?,
                "Push",
            )
            .await?;

            println!("File pushed successfully!");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_repo(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "protovcs-cli-{}-{}-{}",
            label,
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(dir.join(".protovcs/objects")).unwrap();
        fs::create_dir_all(dir.join(".protovcs/refs/heads")).unwrap();
        fs::write(dir.join(".protovcs/HEAD"), "ref: refs/heads/main\n").unwrap();
        dir
    }

    fn commit_snapshot(root: &Path, files: &[(&str, &[u8])], message: &str) -> String {
        let mut index = Index::default();
        for (name, bytes) in files {
            let file_path = root.join(name);
            write_file_atomic(&file_path, bytes).unwrap();
            let hash = store_blob(root, &file_path).unwrap();
            index.entries.insert(name.to_string(), hash);
        }
        save_index(root, &index).unwrap();
        let tree = Tree::from_index(index);
        let tree_hash = tree.store(root).unwrap();
        let (parent, branch) = resolve_head(root).unwrap();
        let id = network::get_or_create_identity(root).unwrap();
        let commit = Commit::create_signed(
            tree_hash,
            parent.into_iter().collect(),
            &id,
            100,
            message.to_string(),
        )
        .unwrap();
        let commit_hash = commit.store(root).unwrap();
        let b = branch.unwrap_or_else(|| "main".to_string());
        write_file_atomic(
            &root.join(".protovcs/refs/heads").join(&b),
            commit_hash.as_bytes(),
        )
        .unwrap();
        commit_hash
    }

    #[test]
    fn validate_rel_path_rejects_traversal_and_metadata() {
        assert!(validate_rel_path("../../outside.txt").is_err());
        assert!(validate_rel_path("/etc/passwd").is_err());
        assert!(validate_rel_path("a/../b").is_err());
        assert!(validate_rel_path(".protovcs/HEAD").is_err());
        assert!(validate_rel_path("sub\\file.txt").is_err());
        assert!(validate_rel_path("sub/file.txt").is_ok());
    }

    #[test]
    fn checkout_blocks_untracked_file_overwrite() {
        let root = make_repo("untracked-collision");
        let c1 = commit_snapshot(&root, &[("a.txt", b"v1")], "c1");
        cmd_branch_in_repo(&root, Some("feature".into()), false).unwrap();
        let _c2 = commit_snapshot(&root, &[("a.txt", b"v1"), ("b.txt", b"tracked")], "c2");

        cmd_checkout_in_repo(&root, "feature").unwrap();
        assert!(!root.join("b.txt").exists());
        fs::write(root.join("b.txt"), b"user untracked data").unwrap();

        let err = cmd_checkout_in_repo(&root, "main").unwrap_err();
        assert!(err.to_string().contains("untracked"));
        assert_eq!(fs::read(root.join("b.txt")).unwrap(), b"user untracked data");
        assert_eq!(resolve_head(&root).unwrap().0, Some(c1));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn checkout_handles_file_dir_transition() {
        let root = make_repo("file-dir");
        let _c1 = commit_snapshot(&root, &[("item", b"file-contents")], "file");
        cmd_branch_in_repo(&root, Some("with-dir".into()), false).unwrap();
        cmd_checkout_in_repo(&root, "with-dir").unwrap();

        fs::remove_file(root.join("item")).unwrap();
        fs::create_dir_all(root.join("item")).unwrap();
        write_file_atomic(&root.join("item/nested.txt"), b"nested").unwrap();
        let h = store_blob(&root, &root.join("item/nested.txt")).unwrap();
        let mut idx = Index::default();
        idx.entries.insert("item/nested.txt".into(), h);
        save_index(&root, &idx).unwrap();
        let tree_hash = Tree::from_index(idx).store(&root).unwrap();
        let (parent, _) = resolve_head(&root).unwrap();
        let id = network::get_or_create_identity(&root).unwrap();
        let c2 = Commit::create_signed(
            tree_hash,
            parent.into_iter().collect(),
            &id,
            101,
            "dir".into(),
        )
        .unwrap()
        .store(&root)
        .unwrap();
        write_file_atomic(&root.join(".protovcs/refs/heads/with-dir"), c2.as_bytes()).unwrap();

        // Switch back from directory to file
        cmd_checkout_in_repo(&root, "main").unwrap();
        assert!(root.join("item").is_file());
        assert_eq!(fs::read(root.join("item")).unwrap(), b"file-contents");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn store_blob_detects_corrupt_existing_object() {
        let root = make_repo("corrupt-blob");
        let file = root.join("hello.txt");
        fs::write(&file, b"hello").unwrap();
        let hash = store_blob(&root, &file).unwrap();
        let obj = object_path(&root, &hash).unwrap();
        fs::write(&obj, b"tampered").unwrap();

        assert!(store_blob(&root, &file).is_err());
        assert!(read_verified_blob(&root, &hash).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cmd_add_directory_stages_deletions() {
        let root = make_repo("dir-delete");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/keep.txt"), b"keep").unwrap();
        fs::write(root.join("sub/gone.txt"), b"gone").unwrap();
        cmd_add_in_repo(&root, vec![root.join("sub")]).unwrap();
        assert_eq!(load_index(&root).unwrap().entries.len(), 2);

        fs::remove_file(root.join("sub/gone.txt")).unwrap();
        cmd_add_in_repo(&root, vec![root.join("sub")]).unwrap();
        let entries = load_index(&root).unwrap().entries;
        assert!(entries.contains_key("sub/keep.txt"));
        assert!(!entries.contains_key("sub/gone.txt"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn checkout_rejects_corrupt_branch_ref() {
        let root = make_repo("bad-ref");
        fs::write(root.join(".protovcs/refs/heads/broken"), "not-a-sha256").unwrap();
        let err = cmd_checkout_in_repo(&root, "broken").unwrap_err();
        assert!(err.to_string().contains("Corrupt branch reference"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn add_skips_nested_metadata_and_untracks_old_entries() {
        let root = make_repo("nested-metadata");
        for dir in ["sub/.protovcs", ".git", "sub/.git"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("sub/.protovcs/identity.key"), b"secret").unwrap();
        fs::write(root.join(".git/config"), b"git").unwrap();
        fs::write(root.join("sub/.git/config"), b"git").unwrap();
        fs::write(root.join("sub/ok.txt"), b"ok").unwrap();

        let mut old = Index::default();
        old.entries.insert("sub/.protovcs/identity.key".into(), "0".repeat(64));
        save_index(&root, &old).unwrap();

        cmd_add_in_repo(&root, vec![root.clone()]).unwrap();
        let entries = load_index(&root).unwrap().entries;
        assert_eq!(entries.keys().collect::<Vec<_>>(), vec!["sub/ok.txt"]);
        assert!(root.join("sub/.protovcs/identity.key").exists());
        assert!(get_status(&root).unwrap().untracked.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn add_and_status_both_ignore_received() {
        let root = make_repo("received");
        fs::create_dir_all(root.join("received/peer")).unwrap();
        fs::create_dir_all(root.join("src/received")).unwrap();
        fs::write(root.join("received/peer/f"), b"pushed").unwrap();
        fs::write(root.join("src/received/mine"), b"mine").unwrap();

        cmd_add_in_repo(&root, vec![root.clone()]).unwrap();
        cmd_add_in_repo(&root, vec![root.join("received")]).unwrap();

        let entries = load_index(&root).unwrap().entries;
        assert_eq!(entries.keys().collect::<Vec<_>>(), vec!["src/received/mine"]);
        let st = get_status(&root).unwrap();
        assert!(st.unstaged.is_empty() && st.untracked.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn add_stages_deleted_files_and_directories() {
        let root = make_repo("deletions");
        fs::create_dir_all(root.join("dir")).unwrap();
        for f in ["a", "dir/b", "dir-keep"] {
            fs::write(root.join(f), b"x").unwrap();
        }
        cmd_add_in_repo(&root, vec![root.clone()]).unwrap();

        fs::remove_file(root.join("a")).unwrap();
        fs::remove_dir_all(root.join("dir")).unwrap();
        cmd_add_in_repo(&root, vec![root.join("a"), root.join("dir")]).unwrap();

        let entries = load_index(&root).unwrap().entries;
        assert_eq!(entries.keys().collect::<Vec<_>>(), vec!["dir-keep"]);
        assert!(cmd_add_in_repo(&root, vec![root.join("never-existed")]).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    /// The same repository reached by another spelling, as with Windows short
    /// names (RUNNER~1) or a symlinked temp directory on macOS.
    #[cfg(unix)]
    #[test]
    fn add_stages_deletion_through_an_aliased_path() {
        let root = make_repo("alias");
        fs::write(root.join("a"), b"x").unwrap();
        cmd_add_in_repo(&root, vec![root.clone()]).unwrap();
        fs::remove_file(root.join("a")).unwrap();

        let alias = root.with_extension("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        cmd_add_in_repo(&root, vec![alias.join("a")]).unwrap();

        assert!(load_index(&root).unwrap().entries.is_empty());
        let _ = fs::remove_file(&alias);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reset_and_restore_roundtrip() {
        let root = make_repo("reset-restore");
        commit_snapshot(&root, &[("a.txt", b"v1")], "initial");

        let a_path = root.join("a.txt");
        fs::write(&a_path, b"v2").unwrap();
        let new_hash = store_blob(&root, &a_path).unwrap();
        let mut idx = load_index(&root).unwrap();
        idx.entries.insert("a.txt".into(), new_hash);
        save_index(&root, &idx).unwrap();

        cmd_reset_in_repo(&root, vec![a_path.clone()]).unwrap();
        let st = get_status(&root).unwrap();
        assert!(st.staged.is_empty());
        assert_eq!(st.unstaged.len(), 1);

        cmd_restore_in_repo(&root, vec![a_path.clone()]).unwrap();
        assert_eq!(fs::read(&a_path).unwrap(), b"v1");
        let st2 = get_status(&root).unwrap();
        assert!(st2.staged.is_empty() && st2.unstaged.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn branch_and_checkout_switch_and_detach() {
        let root = make_repo("branch-checkout");
        let c1 = commit_snapshot(&root, &[("a.txt", b"first")], "c1");
        cmd_branch_in_repo(&root, Some("feature".into()), false).unwrap();
        assert!(cmd_branch_in_repo(&root, Some("../bad".into()), false).is_err());

        let c2 = commit_snapshot(&root, &[("a.txt", b"second"), ("b.txt", b"only-main")], "c2");

        fs::write(root.join("a.txt"), b"dirty").unwrap();
        assert!(cmd_checkout_in_repo(&root, "feature").is_err());
        cmd_restore_in_repo(&root, vec![root.join("a.txt")]).unwrap();

        cmd_checkout_in_repo(&root, "feature").unwrap();
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"first");
        assert!(!root.join("b.txt").exists());
        assert_eq!(
            resolve_head(&root).unwrap(),
            (Some(c1.clone()), Some("feature".into()))
        );

        cmd_checkout_in_repo(&root, &c2).unwrap();
        assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"second");
        assert!(root.join("b.txt").exists());
        assert_eq!(resolve_head(&root).unwrap(), (Some(c2), None));

        let _ = fs::remove_dir_all(&root);
    }
}
