// src/log.rs
use anyhow::{bail, Result};
use chrono::{DateTime, Local, TimeZone};
use std::collections::HashSet;
use std::path::Path;

use crate::objects::{object_path, resolve_head, Commit};

/// A resolved commit record ready for display.
#[derive(Debug)]
pub struct LogEntry {
    pub hash: String,
    pub commit: Commit,
    /// True only for the tip commit (the one HEAD currently points to).
    pub is_head: bool,
    /// Branch name HEAD resolves through, if any (e.g. "main").
    pub branch: Option<String>,
}

/// Walk commit history from HEAD backward, following first-parent links.
/// Returns entries in reverse-chronological order (newest first).
pub fn get_log(root: &Path) -> Result<Vec<LogEntry>> {
    let (start_hash, branch) = resolve_head(root)?;

    let start_hash = match start_hash {
        Some(h) => h,
        None => return Ok(Vec::new()), // no commits yet
    };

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

        let commit = load_commit(root, &current_hash)?;

        // Peek at the first parent before we move current_hash.
        let next_hash = commit.parents.first().cloned();

        entries.push(LogEntry {
            hash: current_hash,
            is_head: first,
            branch: if first { branch.clone() } else { None },
            commit,
        });

        first = false;

        match next_hash {
            Some(h) => current_hash = h,
            None => break, // root commit — we're done
        }
    }

    Ok(entries)
}

/// Pretty-print the log to stdout in a git-like format.
pub fn print_log(entries: &[LogEntry], oneline: bool) {
    if entries.is_empty() {
        println!("No commits yet.");
        return;
    }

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
}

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

fn load_commit(root: &Path, hash: &str) -> Result<Commit> {
    let obj_path = object_path(root, hash)?;

    if !obj_path.exists() {
        bail!(
            "Missing commit object: {} (expected at {:?})",
            hash,
            obj_path
        );
    }

    let commit: Commit = serde_json::from_reader(std::fs::File::open(&obj_path)?)?;
    Ok(commit)
}

fn format_timestamp(unix_secs: u64) -> String {
    match Local.timestamp_opt(unix_secs as i64, 0) {
        chrono::LocalResult::Single(dt) => {
            let dt: DateTime<Local> = dt;
            dt.format("%Y-%m-%d %H:%M:%S %z").to_string()
        }
        _ => format!("<invalid timestamp: {}>", unix_secs),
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
            "protovcs-log-{}-{}-{}",
            label,
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(dir.join(".protovcs/refs/heads")).unwrap();
        dir
    }

    fn write_raw_commit(root: &Path, hash: &str, commit: &Commit) {
        let p = object_path(root, hash).unwrap();
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, serde_json::to_vec(commit).unwrap()).unwrap();
    }

    #[test]
    fn missing_branch_ref_returns_empty_history() {
        let root = make_repo("missing-ref");
        fs::write(root.join(".protovcs/HEAD"), "ref: refs/heads/main\n").unwrap();
        assert!(get_log(&root).unwrap().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cyclic_commit_history_returns_corruption_error() {
        let root = make_repo("cycle");
        let a_hash = "1".repeat(64);
        let b_hash = "2".repeat(64);
        let commit_a = Commit {
            tree: "0".repeat(64),
            parents: vec![b_hash.clone()],
            author: "tester".to_string(),
            timestamp: 1,
            message: "A".to_string(),
        };
        let commit_b = Commit {
            tree: "0".repeat(64),
            parents: vec![a_hash.clone()],
            author: "tester".to_string(),
            timestamp: 2,
            message: "B".to_string(),
        };
        write_raw_commit(&root, &a_hash, &commit_a);
        write_raw_commit(&root, &b_hash, &commit_b);
        fs::write(root.join(".protovcs/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(root.join(".protovcs/refs/heads/main"), &b_hash).unwrap();

        let err = get_log(&root).unwrap_err();
        assert!(err.to_string().contains("cycle detected"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detached_head_returns_correct_history() {
        let root = make_repo("detached");
        let c1 = Commit {
            tree: "0".repeat(64),
            parents: vec![],
            author: "tester".to_string(),
            timestamp: 1,
            message: "first".to_string(),
        };
        let h1 = c1.store(&root).unwrap();
        let c2 = Commit {
            tree: "0".repeat(64),
            parents: vec![h1.clone()],
            author: "tester".to_string(),
            timestamp: 2,
            message: "second".to_string(),
        };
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