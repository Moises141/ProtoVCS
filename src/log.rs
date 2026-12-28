// src/log.rs
use anyhow::{bail, Result};
use crate::display::safe_line;
use crate::output;
use chrono::{FixedOffset, TimeZone};
use serde::Serialize;
use std::collections::{BinaryHeap, HashMap};
use std::path::Path;

use crate::objects::{read_verified_commit, resolve_head, Commit};

/// A resolved commit record ready for display.
#[derive(Debug, Serialize)]
pub struct LogEntry {
    pub hash: String,
    pub commit: Commit,
    /// True only for the tip commit (the one HEAD currently points to).
    pub is_head: bool,
    /// Branch name HEAD resolves through, if any (e.g. "main").
    pub branch: Option<String>,
}

/// Commit history from HEAD, newest first, including both sides of every
/// merge. A commit is never listed before one that builds on it, even when
/// clocks disagree. With `first_parent`, merged-in history is left out.
pub fn get_log(root: &Path, first_parent: bool) -> Result<Vec<LogEntry>> {
    let (start, branch) = resolve_head(root)?;
    let Some(start) = start else {
        return Ok(Vec::new()); // no commits yet
    };
    let followed = |commit: &Commit| {
        let limit = if first_parent { 1 } else { commit.parents.len() };
        commit.parents.iter().take(limit).cloned().collect::<Vec<_>>()
    };

    // Load the history, counting how many listed commits build on each one.
    let mut commits = HashMap::new();
    let mut children: HashMap<String, usize> = HashMap::new();
    let mut pending = vec![start.clone()];
    while let Some(id) = pending.pop() {
        if commits.contains_key(&id) {
            continue;
        }
        let commit = read_verified_commit(root, &id)?;
        for parent in followed(&commit) {
            *children.entry(parent.clone()).or_default() += 1;
            pending.push(parent);
        }
        commits.insert(id, commit);
    }

    // Among the commits whose children are all listed, take the newest.
    let mut ready = BinaryHeap::new();
    if let Some(commit) = commits.get(&start) {
        ready.push((commit.committer.time, start.clone()));
    }
    let mut entries: Vec<LogEntry> = Vec::new();
    while let Some((_, hash)) = ready.pop() {
        let Some(commit) = commits.remove(&hash) else {
            continue;
        };
        for parent in followed(&commit) {
            if let Some(count) = children.get_mut(&parent) {
                *count -= 1;
                if *count == 0 && let Some(next) = commits.get(&parent) {
                    ready.push((next.committer.time, parent));
                }
            }
        }
        let is_head = entries.is_empty();
        entries.push(LogEntry {
            hash,
            is_head,
            branch: if is_head { branch.clone() } else { None },
            commit,
        });
    }
    if !commits.is_empty() {
        bail!("Corrupt commit history: cycle detected");
    }
    Ok(entries)
}

/// The "Merge: aaaa bbbb" line, for commits with more than one parent.
fn merge_line(commit: &Commit) -> Option<String> {
    let short: Vec<&str> = commit
        .parents
        .iter()
        .map(|p| p.get(..8).unwrap_or(p))
        .collect();
    (short.len() > 1).then(|| short.join(" "))
}

/// Print commit history as JSON.
pub fn print_log_json(entries: &[LogEntry]) -> Result<()> {
    output::json(&entries)
}

pub fn print_log_markdown(entries: &[LogEntry]) {
    println!("## Log\n");
    if entries.is_empty() {
        println!("No commits yet.");
    }
    for entry in entries {
        let author = &entry.commit.author;
        println!("### {}\n", output::code(&entry.hash));
        if let Some(parents) = merge_line(&entry.commit) {
            println!("- Merge of: {}", output::code(&parents));
        }
        println!("- Author: {}", output::code(&author.name));
        println!("- Date: {}", format_timestamp(author.time, author.offset));
        println!("\n{}", output::block("text", &entry.commit.message));
    }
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
            println!("{}{} {}", short, dec, safe_line(msg));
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
    if let Some(parents) = merge_line(&entry.commit) {
        println!("Merge:  {}", parents);
    }
    let author = &entry.commit.author;
    println!(
        "Author: {} <{}>",
        safe_line(&author.name),
        safe_line(&author.email)
    );
    let key = entry.commit.committer.key.as_deref().unwrap_or_default();
    println!("Signed: {}", key);
    let formatted = format_timestamp(author.time, author.offset);
    println!("Date:   {}", formatted);
    println!();
    for line in entry.commit.message.lines() {
        println!("    {}", safe_line(line));
    }
    println!();
}

fn format_timestamp(unix_secs: i64, offset_minutes: i32) -> String {
    let zone = FixedOffset::east_opt(offset_minutes.saturating_mul(60));
    match zone.and_then(|z| z.timestamp_opt(unix_secs, 0).single()) {
        Some(date) => date.format("%Y-%m-%d %H:%M:%S %z").to_string(),
        None => format!("<invalid timestamp: {}>", unix_secs),
    }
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
            "protovcs-log-{}-{}-{}",
            label,
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(dir.join(".protovcs/refs/heads")).unwrap();
        dir
    }

    #[test]
    fn missing_branch_ref_returns_empty_history() {
        let root = make_repo("missing-ref");
        fs::write(root.join(".protovcs/HEAD"), "ref: refs/heads/main\n").unwrap();
        assert!(get_log(&root, false).unwrap().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tampered_commit_history_returns_corruption_error() {
        let root = make_repo("tamper");
        let key = test_key();
        let commit = Commit::for_test("0".repeat(64), vec![], &key, 1, "A".into()).unwrap();
        let hash = commit.store(&root).unwrap();
        let path = object_path(&root, &hash).unwrap();
        let mut tampered = commit;
        tampered.message = "TAMPERED".into();
        fs::write(path, tampered.message.as_bytes()).unwrap();
        fs::write(root.join(".protovcs/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(root.join(".protovcs/refs/heads/main"), &hash).unwrap();

        let err = get_log(&root, false).unwrap_err();
        assert!(
            err.to_string().contains("Corrupt object"),
            "unexpected error: {err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detached_head_returns_correct_history() {
        let root = make_repo("detached");
        let key = test_key();
        let c1 = Commit::for_test("0".repeat(64), vec![], &key, 1, "first".into()).unwrap();
        let h1 = c1.store(&root).unwrap();
        let c2 = Commit::for_test("0".repeat(64), vec![h1.clone()], &key, 2, "second".into())
            .unwrap();
        let h2 = c2.store(&root).unwrap();
        fs::write(root.join(".protovcs/HEAD"), &h2).unwrap();

        let entries = get_log(&root, false).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].hash, h2);
        assert!(entries[0].is_head);
        assert!(entries[0].branch.is_none());
        assert_eq!(entries[1].hash, h1);
        assert!(!entries[1].is_head);
        let _ = fs::remove_dir_all(&root);
    }
}
