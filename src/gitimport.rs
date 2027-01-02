//! One-way import from Git. Original Git IDs are kept in `.protovcs/git-map`
//! so anyone can check which Git commit a ProtoVCS commit came from.

use crate::config;
use crate::fsutil::write_file_atomic;
use crate::objects::{read_blob, read_verified_commit, read_verified_tree, resolve_head};
use crate::objects::{validate_branch_name, Commit, Index, Person, Tree};
use crate::repo::{load_index, save_index, store_blob};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::process::Command;

const MAP_FILE: &str = ".protovcs/git-map";

fn git(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .context("Could not run git. Install Git to import a repository.")?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

fn git_text(repo: &Path, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(git(repo, args)?)
        .context("git output is not UTF-8")?
        .trim()
        .to_string())
}

struct GitCommit {
    id: String,
    parents: Vec<String>,
    author_name: String,
    author_email: String,
    author_time: i64,
    message: String,
}

fn clean_claim(value: &str, fallback: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|c| *c != '<' && *c != '>' && *c != '\n' && *c != '\r' && *c != '\0')
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn parse_git_commit(id: &str, raw: &str) -> Result<GitCommit> {
    let (headers, message) = raw.split_once("\n\n").unwrap_or((raw, ""));
    let mut parents = Vec::new();
    let mut author_name = "Unknown".to_string();
    let mut author_email = "unknown@example.com".to_string();
    let mut author_time = 0;
    for line in headers.lines() {
        if let Some(parent) = line.strip_prefix("parent ") {
            parents.push(parent.to_string());
        } else if let Some(rest) = line.strip_prefix("author ") {
            // `Name <email> timestamp zone`
            if let Some((who, stamp)) = rest.rsplit_once(' ') {
                if let Some((who, time)) = who.rsplit_once(' ') {
                    author_time = time.parse().unwrap_or(0);
                    if let Some((name, email)) = who.rsplit_once(" <") {
                        author_name = name.to_string();
                        author_email = email.trim_end_matches('>').to_string();
                    }
                }
                let _ = stamp;
            }
        }
    }
    Ok(GitCommit {
        id: id.to_string(),
        parents,
        author_name,
        author_email,
        author_time,
        message: message.to_string(),
    })
}

fn import_tree(proto: &Path, git_repo: &Path, git_commit: &str) -> Result<String> {
    let listing = git(git_repo, &["ls-tree", "-r", "-z", git_commit])?;
    let listing = String::from_utf8_lossy(&listing);
    let mut index = Index::default();
    for entry in listing.split('\0').filter(|s| !s.is_empty()) {
        let (meta, path) = entry
            .split_once('\t')
            .with_context(|| format!("Bad git ls-tree line: {entry}"))?;
        let mut parts = meta.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let kind = parts.next().unwrap_or("");
        let oid = parts.next().unwrap_or("");
        if kind != "blob" {
            continue;
        }
        if mode == "120000" || mode == "160000" {
            eprintln!("Skipping {path}: ProtoVCS does not store symbolic links or submodules.");
            continue;
        }
        if path
            .split('/')
            .any(|c| c.eq_ignore_ascii_case(".git") || c.eq_ignore_ascii_case(".protovcs"))
        {
            continue;
        }
        let bytes = git(git_repo, &["cat-file", "blob", oid])?;
        let tmp = proto.join(".protovcs").join("import-tmp");
        fs::write(&tmp, &bytes)?;
        let hash = store_blob(proto, &tmp)?;
        let _ = fs::remove_file(&tmp);
        let path = path.replace('\\', "/");
        if mode == "100755" {
            index.executable.insert(path.clone());
        }
        index.entries.insert(path, hash);
    }
    Tree::from_index(index).store(proto)
}

/// Import Git history into this ProtoVCS repository. One way only.
pub fn import(proto: &Path, git_repo: &Path) -> Result<()> {
    git_text(git_repo, &["rev-parse", "--git-dir"])
        .with_context(|| format!("{:?} is not a Git repository", git_repo))?;
    if resolve_head(proto)?.0.is_some() {
        bail!("Import into an empty ProtoVCS repository, before the first commit.");
    }
    let config = config::load(proto)?;
    let (Some(name), Some(email)) = (config.user_name, config.user_email) else {
        bail!("Set user.name and user.email before importing.");
    };
    let pair = crate::identity::get_or_create_hybrid_identity(proto)?;
    let bindings = crate::members::pq_bindings(proto)?;
    let key_hex = hex::encode(pair.public().ed);

    let order = git_text(
        git_repo,
        &[
            "rev-list",
            "--reverse",
            "--topo-order",
            "--branches",
            "--tags",
        ],
    )?;
    if order.is_empty() {
        bail!("The Git repository has no commits");
    }

    let mut mapped: HashMap<String, String> = HashMap::new();
    let mut map_text = String::new();
    let mut last_proto = None;
    for git_id in order.lines() {
        let raw = String::from_utf8(git(git_repo, &["cat-file", "commit", git_id])?)
            .context("Git commit is not UTF-8")?;
        let parsed = parse_git_commit(git_id, &raw)?;
        let tree = import_tree(proto, git_repo, git_id)?;
        let mut parents = Vec::new();
        for parent in &parsed.parents {
            let mapped_parent = mapped
                .get(parent)
                .with_context(|| format!("Missing imported parent {parent}"))?;
            parents.push(mapped_parent.clone());
        }
        let author = Person {
            name: clean_claim(&parsed.author_name, &name),
            email: clean_claim(&parsed.author_email, &email),
            // The Git author did not sign this, so no key is claimed for them.
            key: None,
            time: parsed.author_time,
            offset: 0,
        };
        let committer = Person {
            name: name.clone(),
            email: email.clone(),
            key: Some(key_hex.clone()),
            time: parsed.author_time,
            offset: 0,
        };
        let message = format!(
            "{}\n\nGit-Commit: {}\nImported-From: git",
            parsed.message.trim_end(),
            parsed.id
        );
        let commit = Commit::create_hybrid(tree, parents, author, committer, &pair, &bindings, message)?;
        let proto_id = commit.store(proto)?;
        mapped.insert(parsed.id.clone(), proto_id.clone());
        map_text.push_str(&format!("{} {}\n", parsed.id, proto_id));
        last_proto = Some(proto_id);
    }

    write_file_atomic(&proto.join(MAP_FILE), map_text.as_bytes())?;

    let branches = git_text(
        git_repo,
        &[
            "for-each-ref",
            "--format=%(refname:short) %(objectname)",
            "refs/heads",
        ],
    )?;
    let mut heads = BTreeMap::new();
    for line in branches.lines() {
        let Some((branch, git_id)) = line.split_once(' ') else {
            continue;
        };
        if validate_branch_name(branch).is_err() {
            eprintln!("Skipping Git branch {branch}: not a valid ProtoVCS branch name.");
            continue;
        }
        if let Some(proto_id) = mapped.get(git_id) {
            let ref_path = proto.join(".protovcs/refs/heads").join(branch);
            if let Some(parent) = ref_path.parent() {
                fs::create_dir_all(parent)?;
            }
            write_file_atomic(&ref_path, proto_id.as_bytes())?;
            heads.insert(branch.to_string(), proto_id.clone());
        }
    }

    let tip = heads
        .get("main")
        .cloned()
        .or_else(|| heads.get("master").cloned())
        .or(last_proto)
        .context("Nothing was imported")?;
    if !proto.join(".protovcs/refs/heads/main").exists() {
        write_file_atomic(&proto.join(".protovcs/refs/heads/main"), tip.as_bytes())?;
    }
    write_file_atomic(&proto.join(".protovcs/HEAD"), b"ref: refs/heads/main\n")?;

    let main_tip = fs::read_to_string(proto.join(".protovcs/refs/heads/main"))?
        .trim()
        .to_string();
    let commit = read_verified_commit(proto, &main_tip)?;
    let tree = read_verified_tree(proto, &commit.tree)?;
    let mut index = load_index(proto)?;
    index.entries = tree.entries.clone();
    index.executable = tree.executable.clone();
    for (path, id) in &tree.entries {
        let dest = proto.join(path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, read_blob(proto, id)?)?;
    }
    save_index(proto, &index)?;
    println!(
        "Imported {} Git commit(s). Mapping is in {}.",
        mapped.len(),
        MAP_FILE
    );
    Ok(())
}
