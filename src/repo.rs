use anyhow::Context;
use anyhow::Result;
use crate::fsutil::clean_path;
use crate::fsutil::safe_repo_path;
use crate::fsutil::validate_rel_path;
use crate::fsutil::write_file_atomic;
use crate::objects::Index;
use crate::objects::Tree;
use crate::objects::object_path;
use crate::objects::read_blob;
use crate::objects::read_verified_commit;
use crate::objects::read_verified_tree;
use crate::objects::resolve_head;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

pub(crate) fn read_verified_blob(root: &Path, hash: &str) -> Result<Vec<u8>> {
    read_blob(root, hash)
}

pub(crate) fn store_blob(root: &Path, src: &Path) -> Result<String> {
    crate::objects::write_blob_from_path(root, src)
}

/// Marks the on-disk format, so older repositories are refused clearly.
pub(crate) const FORMAT: &str = "3\n";

pub(crate) fn check_format(root: &Path) -> Result<()> {
    let found = fs::read_to_string(root.join(".protovcs/format")).unwrap_or_default();
    if found != FORMAT {
        anyhow::bail!(
            "This repository uses a different format. Run `proto migrate` to upgrade it, \
             or move .protovcs aside, run `init` again, and copy identity.key back."
        );
    }
    Ok(())
}

fn find_repo_dir() -> Result<PathBuf> {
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

pub(crate) fn find_repo_root() -> Result<PathBuf> {
    let root = find_repo_dir()?;
    check_format(&root)?;
    Ok(root)
}

/// Upgrade an older on-disk format to the current one.
pub(crate) fn migrate() -> Result<()> {
    let root = find_repo_dir()?;
    let path = root.join(".protovcs/format");
    let found = fs::read_to_string(&path).unwrap_or_default();
    if found == FORMAT {
        println!("Already on format 3.");
        return Ok(());
    }
    // Format 1 and unmarked repositories used the same object layout that
    // format 2 named. If HEAD and objects are readable, record the new mark.
    // Format 3 keeps the same object layout and adds hybrid commit fields, so format 2 upgrades in place.
    if (found.is_empty() || found == "1\n" || found == "1" || found == "2\n" || found == "2")
        && root.join(".protovcs/HEAD").exists()
    {
        fs::write(&path, FORMAT)?;
        println!("Migrated repository format to 3.");
        return Ok(());
    }
    anyhow::bail!(
        "Cannot migrate format {:?}. Move .protovcs aside, run `init` again, and copy identity.key back.",
        found.trim()
    )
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
