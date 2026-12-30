use anyhow::Result;
use crate::fsutil::write_file_atomic;
use crate::objects::branch_ref_path;
use crate::objects::object_path;
use crate::objects::read_verified_commit;
use crate::objects::resolve_head;
use crate::objects::validate_branch_name;
use crate::output::{self, Format};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

fn list_branches(heads_dir: &Path) -> Result<Vec<String>> {
    let mut branches = Vec::new();
    if !heads_dir.exists() {
        return Ok(branches);
    }
    for entry_res in WalkDir::new(heads_dir) {
        let entry = entry_res?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(heads_dir)?
            .to_string_lossy()
            .replace('\\', "/");
        if validate_branch_name(&rel).is_ok() {
            branches.push(rel);
        }
    }
    branches.sort();
    Ok(branches)
}

fn is_ancestor(root: &Path, maybe_ancestor: &str, tip: &str) -> Result<bool> {
    let mut stack = vec![tip.to_string()];
    let mut seen = std::collections::HashSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        if id == maybe_ancestor {
            return Ok(true);
        }
        stack.extend(read_verified_commit(root, &id)?.parents);
    }
    Ok(false)
}

pub(crate) fn cmd_branch_in_repo(root: &Path, name: Option<String>, format: Format) -> Result<()> {
    let heads_dir = root.join(".protovcs/refs/heads");
    fs::create_dir_all(&heads_dir)?;
    let (head_hash, current_branch) = resolve_head(root)?;

    match name {
        None => {
            let branches = list_branches(&heads_dir)?;
            if format == Format::Markdown {
                println!("## Branches\n");
                for b in &branches {
                    let mark = if current_branch.as_deref() == Some(b.as_str()) {
                        " (current)"
                    } else {
                        ""
                    };
                    println!("- {}{}", output::code(b), mark);
                }
                return Ok(());
            }
            if format == Format::Json {
                let current = current_branch.clone();
                let detached = current.is_none();
                let payload = serde_json::json!({
                    "current": current,
                    "detached": detached,
                    "branches": branches
                });
                output::json(&payload)?;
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
            let ref_path = branch_ref_path(root, &branch_name)?;
            if ref_path.exists() {
                anyhow::bail!("Branch already exists: {}", branch_name);
            }
            if let Some(parent) = ref_path.parent() {
                fs::create_dir_all(parent)?;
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

pub(crate) fn cmd_branch_delete(root: &Path, name: &str, force: bool) -> Result<()> {
    validate_branch_name(name)?;
    let (_, current) = resolve_head(root)?;
    if current.as_deref() == Some(name) {
        anyhow::bail!("Cannot delete the current branch");
    }
    let ref_path = branch_ref_path(root, name)?;
    if !ref_path.exists() {
        anyhow::bail!("No branch '{}'", name);
    }
    if !force {
        let tip = fs::read_to_string(&ref_path)?.trim().to_string();
        let head = resolve_head(root)?
            .0
            .ok_or_else(|| anyhow::anyhow!("HEAD has no commits"))?;
        if !is_ancestor(root, &tip, &head)? {
            anyhow::bail!(
                "Branch '{}' is not merged into HEAD. Use -D to delete it anyway.",
                name
            );
        }
    }
    fs::remove_file(&ref_path)?;
    println!("Deleted branch {}", name);
    Ok(())
}

pub(crate) fn cmd_branch_rename(root: &Path, old: Option<&str>, new: &str) -> Result<()> {
    validate_branch_name(new)?;
    let (_, current) = resolve_head(root)?;
    let old = match old {
        Some(name) => name.to_string(),
        None => current
            .clone()
            .ok_or_else(|| anyhow::anyhow!("HEAD is detached; name the branch to rename"))?,
    };
    validate_branch_name(&old)?;
    let from = branch_ref_path(root, &old)?;
    let to = branch_ref_path(root, new)?;
    if !from.exists() {
        anyhow::bail!("No branch '{}'", old);
    }
    if to.exists() {
        anyhow::bail!("Branch already exists: {}", new);
    }
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&from, &to)?;
    if current.as_deref() == Some(old.as_str()) {
        write_file_atomic(
            &root.join(".protovcs/HEAD"),
            format!("ref: refs/heads/{new}\n").as_bytes(),
        )?;
    }
    println!("Renamed branch {} to {}", old, new);
    Ok(())
}
