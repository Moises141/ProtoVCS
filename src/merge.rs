//! Merging two lines of history.
//!
//! This first stage works file by file: a change made on one side only is taken,
//! and a file changed differently on both sides is a conflict. Nothing is
//! written to the branch or the working tree unless the whole merge is clean.
//!
//! Still to come: merging lines within a file, and resolving conflicts.

use crate::commands::checkout::cmd_checkout_in_repo;
use crate::config;
use crate::display::safe_line;
use crate::fsutil::write_file_atomic;
use crate::identity::get_or_create_identity;
use crate::objects::{
    read_verified_commit, read_verified_tree, resolve_head, resolve_id, validate_branch_name,
    Commit, Kind, Person, Tree,
};
use crate::proposals::{ancestors, main_tip};
use anyhow::{bail, Context, Result};
use chrono::Local;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// The newest commit both sides share.
fn merge_base(root: &Path, ours: &str, theirs: &str) -> Result<String> {
    let mine = ancestors(root, ours)?;
    let common: Vec<String> = ancestors(root, theirs)?
        .into_iter()
        .filter(|id| mine.contains(id))
        .collect();
    // Drop every shared commit that is older than another shared commit.
    let mut older = BTreeSet::new();
    for id in &common {
        for parent in read_verified_commit(root, id)?.parents {
            older.extend(ancestors(root, &parent)?);
        }
    }
    let best: Vec<&String> = common.iter().filter(|id| !older.contains(*id)).collect();
    match best.as_slice() {
        [base] => Ok((*base).clone()),
        [] => bail!("The two histories share no commit, so they cannot be merged"),
        _ => bail!("These histories have several merge bases, which is not supported yet"),
    }
}

/// Three-way choice: whichever side changed wins. `None` means they disagree.
fn choose<T: PartialEq>(base: T, ours: T, theirs: T) -> Option<T> {
    if ours == theirs || theirs == base {
        Some(ours)
    } else if ours == base {
        Some(theirs)
    } else {
        None
    }
}

/// Combine two snapshots. On failure, returns the conflicting paths.
fn merge_trees(base: &Tree, ours: &Tree, theirs: &Tree) -> Result<Tree, Vec<String>> {
    let paths: BTreeSet<&String> = [base, ours, theirs]
        .iter()
        .flat_map(|t| t.entries.keys())
        .collect();
    let mut merged = Tree::default();
    let mut conflicts = Vec::new();
    for path in paths {
        let content = choose(
            base.entries.get(path),
            ours.entries.get(path),
            theirs.entries.get(path),
        );
        match content {
            None => conflicts.push(path.clone()),
            Some(None) => {}
            Some(Some(id)) => {
                merged.entries.insert(path.clone(), id.clone());
                // A bit has two values, so one side always matches the base
                // or both sides agree.
                let mode = choose(
                    base.executable.contains(path),
                    ours.executable.contains(path),
                    theirs.executable.contains(path),
                );
                if mode.unwrap_or(false) {
                    merged.executable.insert(path.clone());
                }
            }
        }
    }
    // One side may have made a folder where the other made a file.
    for path in merged.entries.keys() {
        for (end, _) in path.match_indices('/') {
            if merged.entries.contains_key(&path[..end]) {
                conflicts.push(path[..end].to_string());
            }
        }
    }
    conflicts.sort();
    conflicts.dedup();
    if conflicts.is_empty() {
        Ok(merged)
    } else {
        Err(conflicts)
    }
}

/// Move the current branch and its files to `commit`.
fn advance(root: &Path, branch: &str, commit: &str) -> Result<()> {
    // Refuses to overwrite uncommitted or untracked work.
    cmd_checkout_in_repo(root, commit)?;
    write_file_atomic(
        &root.join(".protovcs/refs/heads").join(branch),
        commit.as_bytes(),
    )?;
    write_file_atomic(
        &root.join(".protovcs/HEAD"),
        format!("ref: refs/heads/{branch}\n").as_bytes(),
    )
}

fn tree_of(root: &Path, commit: &str) -> Result<Tree> {
    read_verified_tree(root, &read_verified_commit(root, commit)?.tree)
}

/// Merge a branch, a commit, or the community's approved `main` into the
/// current branch.
pub fn run(root: &Path, target: Option<String>, approved: bool) -> Result<()> {
    let (head, branch) = resolve_head(root)?;
    let ours = head.context("Commit something before merging")?;
    let branch = branch.context("Check out a branch before merging")?;

    let (theirs, label) = match target {
        None if approved => (
            main_tip(root)?.context("Nothing has been approved yet")?,
            "the approved main".to_string(),
        ),
        Some(name) if !approved => {
            let path = root.join(".protovcs/refs/heads").join(&name);
            let id = if validate_branch_name(&name).is_ok() && path.is_file() {
                fs::read_to_string(path)?.trim().to_string()
            } else {
                resolve_id(root, &name, Some(Kind::Commit))?
            };
            (id, name)
        }
        _ => bail!("Name a branch or commit, or use --approved"),
    };

    if ancestors(root, &ours)?.contains(&theirs) {
        println!("Already up to date.");
        return Ok(());
    }
    if ancestors(root, &theirs)?.contains(&ours) {
        advance(root, &branch, &theirs)?;
        println!("Fast-forwarded {} to {}.", safe_line(&branch), &theirs[..8]);
        return Ok(());
    }

    let base = merge_base(root, &ours, &theirs)?;
    let merged = merge_trees(
        &tree_of(root, &base)?,
        &tree_of(root, &ours)?,
        &tree_of(root, &theirs)?,
    );
    let tree = match merged {
        Ok(tree) => tree,
        Err(paths) => {
            let list: Vec<String> = paths.iter().map(|p| format!("  {}", safe_line(p))).collect();
            bail!(
                "Both sides changed these, so nothing was merged:\n{}",
                list.join("\n")
            );
        }
    };

    let settings = config::load(root)?;
    let (Some(name), Some(email)) = (settings.user_name, settings.user_email) else {
        bail!("Set user.name and user.email with `config` first");
    };
    let key = get_or_create_identity(root)?;
    let now = Local::now();
    let me = Person {
        name,
        email,
        key: Some(hex::encode(key.verifying_key().to_bytes())),
        time: now.timestamp(),
        offset: now.offset().local_minus_utc() / 60,
    };
    let commit = Commit::create_signed(
        tree.store(root)?,
        vec![ours, theirs],
        me.clone(),
        me,
        &key,
        format!("Merge {label} into {branch}"),
    )?;
    let id = commit.store(root)?;
    advance(root, &branch, &id)?;
    println!("Merged into {}: {}", safe_line(&branch), &id[..8]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_on_one_side_wins_and_two_changes_conflict() {
        assert_eq!(choose(1, 1, 2), Some(2));
        assert_eq!(choose(1, 2, 1), Some(2));
        assert_eq!(choose(1, 2, 2), Some(2));
        assert_eq!(choose(1, 2, 3), None);
    }

    #[test]
    fn a_file_and_a_folder_with_one_name_conflict() {
        let with = |path: &str| {
            let mut tree = Tree::default();
            tree.entries.insert(path.into(), "a".repeat(64));
            tree
        };
        let clash = merge_trees(&Tree::default(), &with("x"), &with("x/y"));
        assert_eq!(clash.err(), Some(vec!["x".to_string()]));
    }
}
