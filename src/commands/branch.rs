use anyhow::Result;
use crate::output::{self, Format};
use crate::fsutil::write_file_atomic;
use crate::objects::object_path;
use crate::objects::resolve_head;
use crate::objects::validate_branch_name;
use std::fs;
use std::path::Path;

pub(crate) fn cmd_branch_in_repo(root: &Path, name: Option<String>, format: Format) -> Result<()> {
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
