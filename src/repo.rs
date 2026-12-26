use anyhow::Context;
use anyhow::Result;
use crate::fsutil::clean_path;
use crate::fsutil::safe_repo_path;
use crate::fsutil::unique_tmp_path;
use crate::fsutil::validate_rel_path;
use crate::fsutil::write_file_atomic;
use crate::objects::Index;
use crate::objects::Tree;
use crate::objects::object_path;
use crate::objects::read_verified_commit;
use crate::objects::read_verified_tree;
use crate::objects::resolve_head;
use sha2::Digest;
use sha2::Sha256;
use std::fs::OpenOptions;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

/// Verify that a stored object exists and its contents match its SHA-256 hash.
pub(crate) fn read_verified_blob(root: &Path, hash: &str) -> Result<Vec<u8>> {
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
pub(crate) fn store_blob(root: &Path, src: &Path) -> Result<String> {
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

pub(crate) fn find_repo_root() -> Result<PathBuf> {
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

pub(crate) fn normalize_rel_path(root: &Path, input: &Path) -> Result<String> {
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

pub(crate) fn load_index(root: &Path) -> Result<Index> {
    let index_path = root.join(".protovcs/index");
    if !index_path.exists() {
        return Ok(Index::default());
    }
    Ok(serde_json::from_reader(fs::File::open(index_path)?)?)
}

pub(crate) fn save_index(root: &Path, index: &Index) -> Result<()> {
    let encoded = serde_json::to_vec_pretty(index)?;
    write_file_atomic(&root.join(".protovcs/index"), &encoded)
}

pub(crate) fn load_tree(root: &Path, commit_hash: &str) -> Result<Tree> {
    let commit = read_verified_commit(root, commit_hash)?;
    let tree = read_verified_tree(root, &commit.tree)?;

    for (rel_path, blob_hash) in &tree.entries {
        validate_rel_path(rel_path)?;
        let _ = object_path(root, blob_hash)?;
    }
    Ok(tree)
}

pub(crate) fn load_head_tree(root: &Path) -> Result<Tree> {
    let (Some(commit_hash), _) = resolve_head(root)? else {
        return Ok(Tree::default());
    };
    load_tree(root, &commit_hash)
}
