// src/status.rs
use anyhow::Result;
use std::collections::HashMap;
use std::path::Path;
use walkdir::WalkDir;
use crate::objects::{hash_file, object_path, resolve_head, Commit, Index, Tree};

#[derive(Debug, Default)]
pub struct Status {
    pub staged: Vec<Change>,
    pub unstaged: Vec<Change>,
    pub untracked: Vec<String>,
}

#[derive(Debug)]
pub enum ChangeType {
    New,
    Modified,
    Deleted,
}

#[derive(Debug)]
pub struct Change {
    pub path: String,
    pub change_type: ChangeType,
}

pub fn get_status(root: &Path) -> Result<Status> {
    let head_tree = get_head_tree(root)?;
    let index = get_index(root)?;
    let working = scan_working_tree(root)?;

    let mut status = Status::default();
    compute_staged(&head_tree, &index, &mut status.staged);
    compute_unstaged(&working, &index, &mut status.unstaged);
    compute_untracked(&working, &index, &head_tree, &mut status.untracked);

    Ok(status)
}

fn get_head_tree(root: &Path) -> Result<HashMap<String, String>> {
    let (Some(commit_hash), _) = resolve_head(root)? else {
        return Ok(HashMap::new());
    };

    let commit_obj_path = object_path(root, &commit_hash)?;
    if !commit_obj_path.exists() {
        return Ok(HashMap::new());
    }

    let commit: Commit = serde_json::from_reader(std::fs::File::open(&commit_obj_path)?)?;

    let tree_obj_path = object_path(root, &commit.tree)?;
    if !tree_obj_path.exists() {
        return Ok(HashMap::new());
    }

    let tree: Tree = serde_json::from_reader(std::fs::File::open(&tree_obj_path)?)?;

    Ok(tree.entries)
}

fn get_index(root: &Path) -> Result<HashMap<String, String>> {
    let index_path = root.join(".protovcs/index");
    if !index_path.exists() {
        return Ok(HashMap::new());
    }
    let index: Index = serde_json::from_reader(std::fs::File::open(index_path)?)?;
    Ok(index.entries)
}

fn scan_working_tree(root: &Path) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    let protovcs_dir = root.join(".protovcs");

    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| e.path() != protovcs_dir)
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }

        let rel_path = entry
            .path()
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");
        let hash = hash_file(entry.path())?;
        map.insert(rel_path, hash);
    }
    Ok(map)
}

fn compute_staged(
    head: &HashMap<String, String>,
    index: &HashMap<String, String>,
    staged: &mut Vec<Change>,
) {
    for (path, index_hash) in index {
        match head.get(path) {
            None => staged.push(Change {
                path: path.clone(),
                change_type: ChangeType::New,
            }),
            Some(head_hash) if head_hash != index_hash => staged.push(Change {
                path: path.clone(),
                change_type: ChangeType::Modified,
            }),
            _ => {}
        }
    }
    for path in head.keys() {
        if !index.contains_key(path) {
            staged.push(Change {
                path: path.clone(),
                change_type: ChangeType::Deleted,
            });
        }
    }
}

fn compute_unstaged(
    working: &HashMap<String, String>,
    index: &HashMap<String, String>,
    unstaged: &mut Vec<Change>,
) {
    for (path, index_hash) in index {
        if let Some(working_hash) = working.get(path) {
            if working_hash != index_hash {
                unstaged.push(Change {
                    path: path.clone(),
                    change_type: ChangeType::Modified,
                });
            }
        } else {
            unstaged.push(Change {
                path: path.clone(),
                change_type: ChangeType::Deleted,
            });
        }
    }
}

fn compute_untracked(
    working: &HashMap<String, String>,
    index: &HashMap<String, String>,
    head: &HashMap<String, String>,
    untracked: &mut Vec<String>,
) {
    for path in working.keys() {
        if !index.contains_key(path) && !head.contains_key(path) {
            untracked.push(path.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_repo(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "protovcs-status-{}-{}-{}",
            label,
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(dir.join(".protovcs/objects")).unwrap();
        dir
    }

    #[test]
    fn protovcs_directory_is_excluded_from_untracked() {
        let root = make_repo("exclude-meta");
        fs::write(root.join(".protovcs/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(root.join(".protovcs/identity.key"), "secret").unwrap();
        fs::write(root.join("hello.txt"), "hello").unwrap();

        let status = get_status(&root).unwrap();
        assert_eq!(status.untracked, vec!["hello.txt".to_string()]);
        assert!(!status.untracked.iter().any(|p| p.starts_with(".protovcs")));
        let _ = fs::remove_dir_all(&root);
    }
}