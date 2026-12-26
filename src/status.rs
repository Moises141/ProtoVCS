// src/status.rs
use anyhow::Result;
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use walkdir::WalkDir;
use crate::objects::{hash_file, read_verified_commit, read_verified_tree, resolve_head, Index};

/// True if any component is VCS metadata. Case-insensitive for Windows and macOS.
pub fn is_protected_path(rel: &str) -> bool {
    rel.split(['/', '\\'])
        .any(|c| c.eq_ignore_ascii_case(".protovcs") || c.eq_ignore_ascii_case(".git"))
}

/// Paths ProtoVCS never tracks: VCS metadata, and files pushed by peers into
/// the root `received/` directory. `add`, `status`, `restore` and `checkout`
/// all use this, so they cannot disagree.
pub fn is_excluded_path(rel: &str) -> bool {
    let first = rel.split(['/', '\\']).next().unwrap_or("");
    first.eq_ignore_ascii_case("received") || is_protected_path(rel)
}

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
    let (working_tracked, mut untracked) = scan_working_tree(root, &index)?;
    untracked.sort();

    let mut status = Status {
        untracked,
        ..Status::default()
    };
    compute_staged(&head_tree, &index, &mut status.staged);
    compute_unstaged(&working_tracked, &index, &mut status.unstaged);

    Ok(status)
}

fn get_head_tree(root: &Path) -> Result<HashMap<String, String>> {
    let (Some(commit_hash), _) = resolve_head(root)? else {
        return Ok(HashMap::new());
    };

    let commit = read_verified_commit(root, &commit_hash)?;
    let tree = read_verified_tree(root, &commit.tree)?;
    Ok(tree.entries)
}

fn get_index(root: &Path) -> Result<HashMap<String, String>> {
    let index_path = root.join(".protovcs/index");
    if !index_path.exists() {
        return Ok(HashMap::new());
    }
    let reader = BufReader::new(File::open(index_path)?);
    let index: Index = serde_json::from_reader(reader)?;
    Ok(index.entries)
}

fn scan_working_tree(
    root: &Path,
    index: &HashMap<String, String>,
) -> Result<(HashMap<String, String>, Vec<String>)> {
    let mut tracked_hashes = HashMap::with_capacity(index.len());
    let mut untracked = Vec::new();
    let protovcs_dir = root.join(".protovcs");

    for entry_res in WalkDir::new(root).into_iter().filter_entry(|e| {
        let path = e.path();
        path != protovcs_dir
    }) {
        let entry = entry_res?;
        if !entry.file_type().is_file() {
            continue;
        }

        let rel_path = entry
            .path()
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");

        if index.contains_key(&rel_path) {
            let hash = hash_file(entry.path())?;
            tracked_hashes.insert(rel_path, hash);
        } else if !is_excluded_path(&rel_path) {
            // Files removed from the index but still on disk are untracked,
            // including staged deletions. No need to read or hash them.
            untracked.push(rel_path);
        }
    }

    Ok((tracked_hashes, untracked))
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
    staged.sort_by(|a, b| a.path.cmp(&b.path));
}

fn compute_unstaged(
    working_tracked: &HashMap<String, String>,
    index: &HashMap<String, String>,
    unstaged: &mut Vec<Change>,
) {
    for (path, index_hash) in index {
        if let Some(working_hash) = working_tracked.get(path) {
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
    unstaged.sort_by(|a, b| a.path.cmp(&b.path));
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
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

    #[test]
    fn staged_unstaged_and_untracked_are_sorted_deterministically() {
        let root = make_repo("sorted-output");
        fs::write(root.join("c.txt"), "c").unwrap();
        fs::write(root.join("a.txt"), "a").unwrap();
        fs::write(root.join("z.txt"), "z").unwrap();
        fs::write(root.join("m.txt"), "m").unwrap();

        let mut entries = HashMap::new();
        entries.insert("c.txt".to_string(), "0".repeat(64));
        entries.insert("a.txt".to_string(), "0".repeat(64));
        let index = Index { entries };
        fs::write(
            root.join(".protovcs/index"),
            serde_json::to_vec(&index).unwrap(),
        )
        .unwrap();

        let status = get_status(&root).unwrap();
        let staged_paths: Vec<_> = status.staged.iter().map(|c| c.path.as_str()).collect();
        let unstaged_paths: Vec<_> = status.unstaged.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(staged_paths, vec!["a.txt", "c.txt"]);
        assert_eq!(unstaged_paths, vec!["a.txt", "c.txt"]);
        assert_eq!(
            status.untracked,
            vec!["m.txt".to_string(), "z.txt".to_string()]
        );
        let _ = fs::remove_dir_all(&root);
    }
}
