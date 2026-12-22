mod network;
mod objects;
mod status;
mod log;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use sha2::{Sha256, Digest};
use ed25519_dalek::Signer;
use chrono::Utc;
use walkdir::WalkDir;

use objects::{object_path, resolve_head, Commit, Index, Tree};
use status::get_status;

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
    Status,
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
    },
    /// Switch to an existing branch or commit (detached HEAD)
    Checkout {
        target: String,
    },
    Log {
        /// Show a one-line summary per commit
        #[arg(short = '1', long = "oneline")]
        oneline: bool,
    },
    Serve {
        #[arg(default_value = "3333")]
        port: u16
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

fn check_http_response(resp: reqwest::Response, label: &str) -> impl std::future::Future<Output = Result<String>> {
    async move {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!("{} failed (HTTP {}): {}", label, status, body);
        }
        Ok(body)
    }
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
    if tree.is_empty() {
        anyhow::bail!("No changes to commit");
    }
    let head_tree = load_head_tree(&root)?;
    if tree.entries == head_tree {
        anyhow::bail!("No changes to commit");
    }

    let tree_hash = tree.hash();
    tree.store(&root)?;
    println!("Created tree {}", tree_hash);

    // Get identity
    let id = network::get_or_create_identity(&root)?;
    let author = hex::encode(id.verifying_key().to_bytes());
    let timestamp = Utc::now().timestamp() as u64;

    // Resolve current HEAD (parent commit + active branch, if any)
    let (parent_opt, branch_opt) = resolve_head(&root)?;
    let parents: Vec<String> = parent_opt.into_iter().collect();

    // Create and store commit
    let commit = Commit {
        tree: tree_hash,
        parents,
        author,
        timestamp,
        message: message.clone(),
    };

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
        let stripped = abs
            .strip_prefix(&canonical_root)
            .or_else(|_| abs.strip_prefix(root))
            .with_context(|| format!("Path {:?} is outside repository {:?}", input, root))?;
        let s = stripped.to_string_lossy().replace('\\', "/");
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
    let hash = store_blob(root, file)?;
    index.entries.insert(rel_path.clone(), hash);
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

        let meta = fs::symlink_metadata(&abs_path)
            .with_context(|| format!("Could not find path: {:?}", abs_path))?;
        if meta.file_type().is_symlink() {
            anyhow::bail!("Refusing to add symlink: {:?}", abs_path);
        }

        let canonical = clean_path(
            fs::canonicalize(&abs_path)
                .with_context(|| format!("Could not find path: {:?}", abs_path))?,
        );

        if canonical == protovcs_dir || canonical.starts_with(&protovcs_dir) {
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
                .filter_entry(|e| e.path() != protovcs_dir)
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

    save_index(&canonical_root, &index)?;
    Ok(())
}

fn cmd_add(paths: Vec<PathBuf>) -> Result<()> {
    let root = find_repo_root()?;
    cmd_add_in_repo(&root, paths)?;
    println!("Staged changes.");
    Ok(())
}

fn load_tree_entries(root: &Path, commit_hash: &str) -> Result<HashMap<String, String>> {
    let commit_path = object_path(root, commit_hash)?;
    if !commit_path.exists() {
        anyhow::bail!("Missing commit object: {}", commit_hash);
    }
    let commit: Commit = serde_json::from_reader(fs::File::open(&commit_path)?)
        .with_context(|| format!("Corrupt commit object: {}", commit_hash))?;
    let tree_path = object_path(root, &commit.tree)?;
    if !tree_path.exists() {
        anyhow::bail!("Missing tree object: {}", commit.tree);
    }
    let tree: Tree = serde_json::from_reader(fs::File::open(&tree_path)?)
        .with_context(|| format!("Corrupt tree object: {}", commit.tree))?;

    for (rel_path, blob_hash) in &tree.entries {
        validate_rel_path(rel_path)?;
        let _ = object_path(root, blob_hash)?;
    }
    Ok(tree.entries)
}

fn load_head_tree(root: &Path) -> Result<HashMap<String, String>> {
    let (Some(commit_hash), _) = resolve_head(root)? else {
        return Ok(HashMap::new());
    };
    load_tree_entries(root, &commit_hash)
}

fn validate_branch_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.starts_with('.')
        || name.starts_with('-')
        || name.chars().any(|c| c.is_whitespace())
    {
        anyhow::bail!("Invalid branch name: '{}'", name);
    }
    Ok(())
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
        if let Some(head_hash) = head_tree.get(&rel) {
            index.entries.insert(rel.clone(), head_hash.clone());
        } else {
            index.entries.remove(&rel);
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
        let target_path = safe_repo_path(root, &rel)?;
        let hash = index
            .entries
            .get(&rel)
            .or_else(|| head_tree.get(&rel))
            .ok_or_else(|| anyhow::anyhow!("Path not tracked in index or HEAD: {}", rel))?;

        let bytes = read_verified_blob(root, hash)?;
        write_file_atomic(&target_path, &bytes)?;
        println!("Restored: {}", rel);
    }
    Ok(())
}

fn cmd_branch_in_repo(root: &Path, name: Option<String>) -> Result<()> {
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
    let target_tree = load_tree_entries(&canonical_root, &target_commit)?;

    // 3. Detect untracked-file collisions (including file/directory conflicts).
    for untracked in &st.untracked {
        for target_rel in target_tree.keys() {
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
    for old_rel in old_tree.keys() {
        if !target_tree.contains_key(old_rel) {
            let full = safe_repo_path(&canonical_root, old_rel)?;
            old_paths.push(full);
        }
    }

    let mut prepared_writes: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(target_tree.len());
    for (rel_path, hash) in &target_tree {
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
        let bytes = read_verified_blob(&canonical_root, hash)?;
        prepared_writes.push((dest, bytes));
    }

    // 5. Snapshot backups for rollback in case any filesystem operation fails.
    let mut backups: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    for old_path in &old_paths {
        if old_path.is_file() {
            backups.push((old_path.clone(), Some(fs::read(old_path)?)));
        }
    }
    for (dest, _) in &prepared_writes {
        if dest.is_file() {
            backups.push((dest.clone(), Some(fs::read(dest)?)));
        } else if !dest.exists() {
            backups.push((dest.clone(), None));
        }
    }

    let apply_res = (|| -> Result<()> {
        // Delete files tracked in old HEAD but absent in target first (handles dir -> file transitions).
        for old_path in &old_paths {
            if old_path.is_file() {
                fs::remove_file(old_path)?;
                prune_empty_parents(&canonical_root, old_path);
            }
        }

        // Write all target files.
        for (dest, bytes) in &prepared_writes {
            if dest.is_dir() {
                fs::remove_dir(dest)?;
            }
            write_file_atomic(dest, bytes)?;
        }

        // Update index and HEAD only after filesystem writes succeed.
        let new_index = Index {
            entries: target_tree,
        };
        save_index(&canonical_root, &new_index)?;
        write_file_atomic(&canonical_root.join(".protovcs/HEAD"), new_head.as_bytes())?;
        Ok(())
    })();

    if let Err(err) = apply_res {
        // Best-effort rollback.
        for (path, prev) in backups.into_iter().rev() {
            match prev {
                Some(bytes) => {
                    let _ = write_file_atomic(&path, &bytes);
                }
                None => {
                    let _ = fs::remove_file(&path);
                }
            }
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
        Commands::Branch { name } => {
            let root = find_repo_root()?;
            cmd_branch_in_repo(&root, name)
        }
        Commands::Checkout { target } => {
            let root = find_repo_root()?;
            cmd_checkout_in_repo(&root, &target)
        }
        Commands::Log { oneline } => {
            let root = find_repo_root()?;
            let entries = log::get_log(&root)?;
            log::print_log(&entries, oneline);
            Ok(())
        }
        Commands::Status => {
            let root = find_repo_root()
                .context("Must be inside a ProtoVCS repository to run status")?;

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
        Commands::Serve { port } => {
            let root = find_repo_root()?;
            network::run_server(root, port).await
        }
        Commands::Join { address } => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            let client = reqwest::Client::new();

            let challenge_resp = check_http_response(
                client.get(format!("{}/handshake", address)).send().await?,
                "Handshake",
            )
            .await?;

            if !challenge_resp.starts_with("CHALLENGE:") {
                anyhow::bail!("Invalid handshake response from host");
            }

            let nonce_hex = &challenge_resp["CHALLENGE:".len()..];
            let _nonce_bytes = hex::decode(nonce_hex)
                .map_err(|_| anyhow::anyhow!("Invalid nonce hex from host"))?;

            // Wire format kept compatible with current network.rs (signs nonce_hex bytes).
            let signature = id.sign(nonce_hex.as_bytes());

            let my_info = network::NodeInfo {
                pub_key: hex::encode(id.verifying_key().to_bytes()),
                role: network::NodeRole::Member,
                address: "127.0.0.1".into(),
                permissions: network::Permissions::default(),
            };

            let payload = network::JoinPayload {
                info: my_info,
                sig_hex: hex::encode(signature.to_bytes()),
                nonce_hex: nonce_hex.to_string(),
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
            let signature = id.sign(pub_key.as_bytes());
            let voter_pub_key = hex::encode(id.verifying_key().to_bytes());

            let body = check_http_response(
                client
                    .post(format!("{}/vote", address))
                    .json(&(pub_key, voter_pub_key, hex::encode(signature.to_bytes())))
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

            const SHUTDOWN_MSG: &[u8] = b"SHUTDOWN";
            let signature = id.sign(SHUTDOWN_MSG);
            let requester_pub_key = hex::encode(id.verifying_key().to_bytes());

            let body = check_http_response(
                client
                    .post(format!("{}/shutdown", address))
                    .json(&(requester_pub_key, hex::encode(signature.to_bytes())))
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

            // Preserve existing local permissions for any flag not explicitly provided.
            let mut perms = network::NetworkRegistry::load(&root)
                .ok()
                .and_then(|reg| reg.nodes.get(&requester_pub_key).map(|n| n.permissions.clone()))
                .unwrap_or_default();

            if let Some(v) = allow_push {
                perms.allow_remote_push = v;
            }
            if let Some(v) = allow_read {
                perms.allow_read = v;
            }
            if let Some(v) = allow_write {
                perms.allow_write = v;
            }

            let perm_bytes = serde_json::to_vec(&perms)?;
            let signature = id.sign(&perm_bytes);

            let body = check_http_response(
                client
                    .post(format!("{}/permissions", address))
                    .json(&(requester_pub_key, perms, hex::encode(signature.to_bytes())))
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
                .to_string_lossy()
                .to_string();

            let mut to_sign = filename.as_bytes().to_vec();
            to_sign.extend_from_slice(b"|");
            to_sign.extend_from_slice(content_hash.as_bytes());

            let signature = id.sign(&to_sign);
            let sig_hex = hex::encode(signature.to_bytes());

            let content_to_send = if tamper {
                b"THIS IS POST-SIGN TAMPERED CONTENT - THE HASH CHECK SHOULD REJECT THIS!".to_vec()
            } else {
                content
            };

            let payload = network::PushPayload {
                pub_key: pub_key_hex,
                filename,
                content_hex: hex::encode(&content_to_send),
                sig_hex,
                content_hash,
            };

            let client = reqwest::Client::new();
            let _ = check_http_response(
                client
                    .post(format!("{}/push", address))
                    .json(&payload)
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
        let commit = Commit {
            tree: tree_hash,
            parents: parent.into_iter().collect(),
            author: "tester".to_string(),
            timestamp: 100,
            message: message.to_string(),
        };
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
        cmd_branch_in_repo(&root, Some("feature".into())).unwrap();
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
        cmd_branch_in_repo(&root, Some("with-dir".into())).unwrap();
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
        let c2 = Commit {
            tree: tree_hash,
            parents: parent.into_iter().collect(),
            author: "tester".into(),
            timestamp: 101,
            message: "dir".into(),
        }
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
        cmd_branch_in_repo(&root, Some("feature".into())).unwrap();
        assert!(cmd_branch_in_repo(&root, Some("../bad".into())).is_err());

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
