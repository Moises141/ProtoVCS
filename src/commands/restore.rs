use anyhow::Result;
use crate::fsutil::safe_repo_path;
use crate::fsutil::write_file_atomic;
use crate::objects::set_executable;
use crate::repo::load_head_tree;
use crate::repo::load_index;
use crate::repo::normalize_rel_path;
use crate::repo::read_verified_blob;
use crate::repo::save_index;
use crate::status::is_protected_path;
use std::path::Path;
use std::path::PathBuf;

pub(crate) fn cmd_reset_in_repo(root: &Path, paths: Vec<PathBuf>) -> Result<()> {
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

pub(crate) fn cmd_restore_in_repo(root: &Path, paths: Vec<PathBuf>) -> Result<()> {
    if paths.is_empty() {
        anyhow::bail!("Specify at least one path to restore");
    }
    let head_tree = load_head_tree(root)?;
    let index = load_index(root)?;

    for path in paths {
        let rel = normalize_rel_path(root, &path)?;
        if is_protected_path(&rel) {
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
