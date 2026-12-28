use anyhow::Context;
use anyhow::Result;
use crate::fsutil::clean_path;
use crate::fsutil::prune_empty_parents;
use crate::fsutil::safe_repo_path;
use crate::fsutil::write_file_atomic;
use crate::objects::Index;
use crate::objects::object_path;
use crate::objects::resolve_id;
use crate::objects::Kind;
use crate::objects::set_executable;
use crate::objects::validate_branch_name;
use crate::repo::load_head_tree;
use crate::repo::load_tree;
use crate::repo::read_verified_blob;
use crate::repo::save_index;
use crate::status::get_status;
use crate::status::is_protected_path;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

pub(crate) fn paths_conflict_file_dir(a: &str, b: &str) -> bool {
    a == b || b.starts_with(&format!("{}/", a)) || a.starts_with(&format!("{}/", b))
}

pub(crate) fn cmd_checkout_in_repo(root: &Path, target: &str) -> Result<()> {
    if crate::merge::state(root)?.is_some() {
        anyhow::bail!("A merge is unfinished. Commit it, or run `merge --abort`.");
    }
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
    } else {
        let id = resolve_id(&canonical_root, target, Some(Kind::Commit))
            .with_context(|| format!("Unknown branch or commit: {}", target))?;
        if !object_path(&canonical_root, &id)?.exists() {
            anyhow::bail!("Unknown branch or commit: {}", target);
        }
        let label = format!("HEAD is now detached at {}", &id[..8]);
        (id.clone(), format!("{}\n", id), label)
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
        if !target_tree.entries.contains_key(old_rel) && !is_protected_path(old_rel) {
            let full = safe_repo_path(&canonical_root, old_rel)?;
            old_paths.push(full);
        }
    }

    let mut prepared_writes: Vec<(PathBuf, Vec<u8>, bool)> = Vec::new();
    for (rel_path, hash) in &target_tree.entries {
        if is_protected_path(rel_path) {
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
