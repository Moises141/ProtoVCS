// src/status.rs
use anyhow::Result;
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
// src/log.rs
use anyhow::{bail, Result};
use chrono::{DateTime, Local, TimeZone};
use std::collections::HashSet;
use std::path::Path;
use walkdir::WalkDir;
use crate::objects::{hash_file, read_verified_commit, read_verified_tree, resolve_head, Index};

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
use crate::objects::{read_verified_commit, resolve_head, Commit};

/// A resolved commit record ready for display.
#[derive(Debug)]
pub struct Change {
    pub path: String,
    pub change_type: ChangeType,
pub struct LogEntry {
    pub hash: String,
    pub commit: Commit,
    /// True only for the tip commit (the one HEAD currently points to).
    pub is_head: bool,
    /// Branch name HEAD resolves through, if any (e.g. "main").
    pub branch: Option<String>,
}

pub fn get_status(root: &Path) -> Result<Status> {
    let head_tree = get_head_tree(root)?;
    let index = get_index(root)?;
    let (working_tracked, mut untracked) = scan_working_tree(root, &index)?;
    untracked.sort();
/// Walk commit history from HEAD backward, following first-parent links.
/// Returns entries in reverse-chronological order (newest first).
pub fn get_log(root: &Path) -> Result<Vec<LogEntry>> {
    let (start_hash, branch) = resolve_head(root)?;

    let mut status = Status {
        untracked,
        ..Status::default()
    let start_hash = match start_hash {
        Some(h) => h,
        None => return Ok(Vec::new()), // no commits yet
    };
    compute_staged(&head_tree, &index, &mut status.staged);
    compute_unstaged(&working_tracked, &index, &mut status.unstaged);

    Ok(status)
}
    let mut entries = Vec::new();
    let mut visited = HashSet::new();
    let mut current_hash = start_hash;
    let mut first = true;

    loop {
        if !visited.insert(current_hash.clone()) {
            bail!(
                "Corrupt commit history: cycle detected at commit {}",
                current_hash
            );
        }

fn get_head_tree(root: &Path) -> Result<HashMap<String, String>> {
    let (Some(commit_hash), _) = resolve_head(root)? else {
        return Ok(HashMap::new());
    };
        let commit = read_verified_commit(root, &current_hash)?;

    let commit = read_verified_commit(root, &commit_hash)?;
    let tree = read_verified_tree(root, &commit.tree)?;
    Ok(tree.entries)
}
        // Peek at the first parent before we move current_hash.
        let next_hash = commit.parents.first().cloned();

fn get_index(root: &Path) -> Result<HashMap<String, String>> {
    let index_path = root.join(".protovcs/index");
    if !index_path.exists() {
        return Ok(HashMap::new());
    }
    let reader = BufReader::new(File::open(index_path)?);
    let index: Index = serde_json::from_reader(reader)?;
    Ok(index.entries)
}
        entries.push(LogEntry {
            hash: current_hash,
            is_head: first,
            branch: if first { branch.clone() } else { None },
            commit,
        });

fn scan_working_tree(
    root: &Path,
    index: &HashMap<String, String>,
) -> Result<(HashMap<String, String>, Vec<String>)> {
    let mut tracked_hashes = HashMap::with_capacity(index.len());
    let mut untracked = Vec::new();
    let protovcs_dir = root.join(".protovcs");
    let received_dir = root.join("received");

    for entry_res in WalkDir::new(root).into_iter().filter_entry(|e| {
        let path = e.path();
        path != protovcs_dir && path != received_dir
    }) {
        let entry = entry_res?;
        if !entry.file_type().is_file() {
            continue;
        }
        first = false;

        let rel_path = entry
            .path()
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");

        if index.contains_key(&rel_path) {
            let hash = hash_file(entry.path())?;
            tracked_hashes.insert(rel_path, hash);
        } else {
            // Files removed from the index but still on disk are untracked,
            // including staged deletions. No need to read or hash them.
            untracked.push(rel_path);
        match next_hash {
            Some(h) => current_hash = h,
            None => break, // root commit — we're done
        }
    }

    Ok((tracked_hashes, untracked))
    Ok(entries)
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
/// Pretty-print the log to stdout in a git-like format.
pub fn print_log(entries: &[LogEntry], oneline: bool) {
    if entries.is_empty() {
        println!("No commits yet.");
        return;
    }
    for path in head.keys() {
        if !index.contains_key(path) {
            staged.push(Change {
                path: path.clone(),
                change_type: ChangeType::Deleted,
            });

    if oneline {
        for entry in entries {
            let short = entry.hash.get(..8).unwrap_or(&entry.hash);
            let msg = entry.commit.message.lines().next().unwrap_or("").trim();
            let dec = match (&entry.branch, entry.is_head) {
                (Some(branch), true) => format!(" [HEAD -> {}]", branch),
                _ => String::new(),
            };
            // No ANSI codes in oneline — output is compact and script-friendly.
            println!("{}{} {}", short, dec, msg);
        }
    } else {
        for entry in entries {
            print_entry(entry);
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
fn print_entry(entry: &LogEntry) {
    let decoration = match (&entry.branch, entry.is_head) {
        (Some(branch), true) => format!(" [HEAD -> {}]", branch),
        _ => String::new(),
    };

    println!("\x1b[33mcommit {}{}\x1b[0m", entry.hash, decoration);
    println!("Author: {}", entry.commit.author);
    let formatted = format_timestamp(entry.commit.timestamp);
    println!("Date:   {}", formatted);
    println!();
    for line in entry.commit.message.lines() {
        println!("    {}", line);
    }
    println!();
}

fn format_timestamp(unix_secs: u64) -> String {
    match Local.timestamp_opt(unix_secs as i64, 0) {
        chrono::LocalResult::Single(dt) => {
            let dt: DateTime<Local> = dt;
            dt.format("%Y-%m-%d %H:%M:%S %z").to_string()
        }
        _ => format!("<invalid timestamp: {}>", unix_secs),
    }
    unstaged.sort_by(|a, b| a.path.cmp(&b.path));
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::objects::object_path;
    use ed25519_dalek::SigningKey;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_repo(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "protovcs-status-{}-{}-{}",
            "protovcs-log-{}-{}-{}",
            label,
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(dir.join(".protovcs/objects")).unwrap();
        fs::create_dir_all(dir.join(".protovcs/refs/heads")).unwrap();
        dir
    }

    #[test]
    fn protovcs_directory_is_excluded_from_untracked() {
        let root = make_repo("exclude-meta");
    fn missing_branch_ref_returns_empty_history() {
        let root = make_repo("missing-ref");
        fs::write(root.join(".protovcs/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(root.join(".protovcs/identity.key"), "secret").unwrap();
        fs::write(root.join("hello.txt"), "hello").unwrap();

        let status = get_status(&root).unwrap();
        assert_eq!(status.untracked, vec!["hello.txt".to_string()]);
        assert!(!status.untracked.iter().any(|p| p.starts_with(".protovcs")));
        assert!(get_log(&root).unwrap().is_empty());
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
    fn tampered_commit_history_returns_corruption_error() {
        let root = make_repo("tamper");
        let key = test_key();
        let commit = Commit::create_signed("0".repeat(64), vec![], &key, 1, "A".into()).unwrap();
        let hash = commit.store(&root).unwrap();
        let path = object_path(&root, &hash).unwrap();
        let mut tampered = commit;
        tampered.message = "TAMPERED".into();
        fs::write(path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        fs::write(root.join(".protovcs/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(root.join(".protovcs/refs/heads/main"), &hash).unwrap();

        let err = get_log(&root).unwrap_err();
        assert!(
            err.to_string().contains("Corrupt commit object")
                || err.to_string().contains("signature"),
            "unexpected error: {err}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}

    #[test]
    fn detached_head_returns_correct_history() {
        let root = make_repo("detached");
        let key = test_key();
        let c1 = Commit::create_signed("0".repeat(64), vec![], &key, 1, "first".into()).unwrap();
        let h1 = c1.store(&root).unwrap();
        let c2 =
            Commit::create_signed("0".repeat(64), vec![h1.clone()], &key, 2, "second".into()).unwrap();
        let h2 = c2.store(&root).unwrap();
        fs::write(root.join(".protovcs/HEAD"), &h2).unwrap();

        let entries = get_log(&root).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].hash, h2);
        assert!(entries[0].is_head);
        assert!(entries[0].branch.is_none());
        assert_eq!(entries[1].hash, h1);
        assert!(!entries[1].is_head);
        let _ = fs::remove_dir_all(&root);
    }
}
