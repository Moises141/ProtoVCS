//! Merging two lines of history.
//!
//! Changes on one side are taken. Text changed on both sides is merged line by
//! line, and overlapping edits get Git-style markers to fix and commit.
//! Conflicts that markers cannot express (binary files, a change against a
//! deletion, a file against a folder) stop the merge before anything changes.

use crate::commands::checkout::cmd_checkout_in_repo;
use crate::config;
use crate::display::safe_line;
use crate::fsutil::{safe_repo_path, write_file_atomic};
use crate::linemerge::{self, has_markers};
use crate::objects::{
    hash_file, read_blob, read_verified_commit, read_verified_tree, resolve_head, resolve_id,
    set_executable, validate_branch_name, write_object, Commit, Index, Kind, Person, Tree,
};
use crate::proposals::{ancestors, main_tip};
use crate::repo::{load_index, save_index};
use serde::{Deserialize, Serialize};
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

/// Combine two snapshots. Returns what could be decided, the files changed on
/// both sides, and names used as both a file and a folder.
fn merge_trees(base: &Tree, ours: &Tree, theirs: &Tree) -> (Tree, Vec<String>, Vec<String>) {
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
    let mut clashes = Vec::new();
    for path in merged.entries.keys() {
        for (end, _) in path.match_indices('/') {
            if merged.entries.contains_key(&path[..end]) {
                clashes.push(path[..end].to_string());
            }
        }
    }
    clashes.sort();
    clashes.dedup();
    (merged, conflicts, clashes)
}

const STATE_FILE: &str = ".protovcs/MERGE_STATE";
const MAX_TEXT_BYTES: usize = 1024 * 1024;

/// A merge that is waiting for conflicts to be fixed.
#[derive(Serialize, Deserialize)]
pub struct State {
    pub theirs: String,
    conflicts: Vec<String>,
    /// Files the merge wrote, so `--abort` can put them back.
    touched: Vec<String>,
}

pub fn state(root: &Path) -> Result<Option<State>> {
    let path = root.join(STATE_FILE);
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_slice(&fs::read(path)?)?))
}

pub fn clear_state(root: &Path) -> Result<()> {
    let path = root.join(STATE_FILE);
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

impl State {
    /// Conflicted files that still hold markers or are not staged as they are.
    pub fn unresolved(&self, root: &Path) -> Result<Vec<String>> {
        let index = load_index(root)?;
        let mut left = Vec::new();
        for path in &self.conflicts {
            let file = root.join(path);
            let done = match index.entries.get(path) {
                Some(id) => {
                    file.is_file() && hash_file(&file)? == *id && !has_markers(&fs::read(&file)?)
                }
                None => !file.exists(),
            };
            if !done {
                left.push(path.clone());
            }
        }
        Ok(left)
    }
}

/// Undo an unfinished merge, returning the files it wrote to `HEAD`.
pub fn abort(root: &Path) -> Result<()> {
    let state = state(root)?.context("There is no merge to abort")?;
    let head = tree_of(root, &resolve_head(root)?.0.context("No commit")?)?;
    for path in &state.touched {
        let target = safe_repo_path(root, path)?;
        match head.entries.get(path) {
            Some(id) => {
                write_file_atomic(&target, &read_blob(root, id)?)?;
                set_executable(&target, head.executable.contains(path))?;
            }
            None if target.is_file() => fs::remove_file(target)?,
            None => {}
        }
    }
    save_index(
        root,
        &Index {
            entries: head.entries,
            executable: head.executable,
        },
    )?;
    clear_state(root)?;
    println!("Merge aborted.");
    Ok(())
}

/// Merge the text of files changed on both sides into `tree`. Returns the paths
/// left with markers, or an error if markers cannot express a conflict.
fn merge_lines(
    root: &Path,
    trees: [&Tree; 3],
    tree: &mut Tree,
    paths: Vec<String>,
    mut hard: Vec<String>,
    label: &str,
) -> Result<Vec<String>> {
    let [base, ours, theirs] = trees;
    let text = |t: &Tree, path: &str| -> Result<Option<String>> {
        let Some(id) = t.entries.get(path) else {
            return Ok(None);
        };
        let bytes = read_blob(root, id)?;
        if bytes.len() > MAX_TEXT_BYTES || bytes.contains(&0) {
            return Ok(None);
        }
        Ok(String::from_utf8(bytes).ok())
    };
    let mut marked = Vec::new();
    for path in paths {
        let sides = (text(ours, &path)?, text(theirs, &path)?);
        let (Some(mine), Some(other)) = sides else {
            hard.push(path);
            continue;
        };
        // Both sides may have added the file, leaving an empty base.
        let original = match base.entries.contains_key(&path) {
            true => match text(base, &path)? {
                Some(original) => original,
                None => {
                    hard.push(path);
                    continue;
                }
            },
            false => String::new(),
        };
        let (merged, conflicted) = linemerge::merge(&original, &mine, &other, &safe_line(label));
        let id = write_object(root, Kind::Blob, merged.as_bytes())?;
        tree.entries.insert(path.clone(), id);
        let executable = base.executable.contains(&path);
        let changed = |t: &Tree| t.executable.contains(&path) != executable;
        if executable != (changed(ours) || changed(theirs)) {
            tree.executable.insert(path.clone());
        }
        if conflicted {
            marked.push(path);
        }
    }
    if !hard.is_empty() {
        let list: Vec<String> = hard.iter().map(|p| format!("  {}", safe_line(p))).collect();
        bail!(
            "These conflicts cannot be marked in a file, so nothing was merged:\n{}",
            list.join("\n")
        );
    }
    Ok(marked)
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
    if state(root)?.is_some() {
        bail!("A merge is unfinished. Commit it, or run `merge --abort`.");
    }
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

    let base = tree_of(root, &merge_base(root, &ours, &theirs)?)?;
    let (our_tree, their_tree) = (tree_of(root, &ours)?, tree_of(root, &theirs)?);
    let (mut tree, both, clashes) = merge_trees(&base, &our_tree, &their_tree);
    let marked = merge_lines(
        root,
        [&base, &our_tree, &their_tree],
        &mut tree,
        both,
        clashes,
        &label,
    )?;

    let settings = config::load(root)?;
    let (Some(name), Some(email)) = (settings.user_name, settings.user_email) else {
        bail!("Set user.name and user.email with `config` first");
    };
    let pair = crate::identity::get_or_create_hybrid_identity(root)?;
    let now = Local::now();
    let me = Person {
        name,
        email,
        key: Some(hex::encode(pair.public().ed)),
        time: now.timestamp(),
        offset: now.offset().local_minus_utc() / 60,
    };
    let bindings = crate::members::pq_bindings(root)?;
    let commit = Commit::create_hybrid(
        tree.store(root)?,
        vec![ours.clone(), theirs.clone()],
        me.clone(),
        me,
        &pair,
        &bindings,
        format!("Merge {label} into {branch}"),
    )?;
    let id = commit.store(root)?;
    if marked.is_empty() {
        advance(root, &branch, &id)?;
        println!("Merged into {}: {}", safe_line(&branch), &id[..8]);
        return Ok(());
    }

    // Lay out the files, then leave the branch where it was.
    cmd_checkout_in_repo(root, &id)?;
    write_file_atomic(
        &root.join(".protovcs/HEAD"),
        format!("ref: refs/heads/{branch}\n").as_bytes(),
    )?;
    let mut index = load_index(root)?;
    for path in &marked {
        match our_tree.entries.get(path) {
            Some(blob) => index.entries.insert(path.clone(), blob.clone()),
            None => index.entries.remove(path),
        };
    }
    save_index(root, &index)?;
    let paths: BTreeSet<&String> = our_tree.entries.keys().chain(tree.entries.keys()).collect();
    let touched = paths
        .into_iter()
        .filter(|p| {
            our_tree.entries.get(*p) != tree.entries.get(*p)
                || our_tree.executable.contains(*p) != tree.executable.contains(*p)
        })
        .cloned()
        .collect();
    let pending = State {
        theirs,
        conflicts: marked.clone(),
        touched,
    };
    write_file_atomic(&root.join(STATE_FILE), &serde_json::to_vec(&pending)?)?;
    println!("Conflicts in:");
    for path in &marked {
        println!("  {}", safe_line(path));
    }
    println!("Fix the markers, `add` each file, then `commit`. Or run `merge --abort`.");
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
        let (_, _, clashes) = merge_trees(&Tree::default(), &with("x"), &with("x/y"));
        assert_eq!(clashes, vec!["x".to_string()]);
    }
}
