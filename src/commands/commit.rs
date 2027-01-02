use anyhow::Context;
use anyhow::Result;
use chrono::Local;
use crate::config;
use crate::merge;
use crate::output::{self, Format};
use crate::objects::{resolve_id, Kind};
use crate::display::{safe, safe_line};
use crate::objects::Person;
use crate::fsutil::write_file_atomic;
use crate::identity;
use crate::objects::Commit;
use crate::objects::Index;
use crate::objects::Tree;
use crate::objects::read_verified_tree;
use crate::objects::resolve_head;
use crate::repo::find_repo_root;
use crate::repo::load_head_tree;
use crate::repo::read_verified_blob;
use std::fs;
use std::path::Path;

pub(crate) fn cmd_commit(message: String) -> Result<()> {
    let root = find_repo_root()?;
    let index_path = root.join(".protovcs/index");

    if !index_path.exists() {
        anyhow::bail!("No index found - run 'proto add' first");
    }

    let index: Index = serde_json::from_reader(fs::File::open(&index_path)?)?;

    let config = config::load(&root)?;
    let (Some(name), Some(email)) = (config.user_name, config.user_email) else {
        anyhow::bail!(
            "Set who you are first:\n  proto config user.name \"Your Name\"\n  proto config user.email you@example.com"
        );
    };

    // Build and compare tree against HEAD before committing
    let tree = Tree::from_index(index);
    let head_tree = load_head_tree(&root)?;
    let merging = merge::state(&root)?;
    if let Some(merging) = &merging {
        let left = merging.unresolved(&root)?;
        if !left.is_empty() {
            let list: Vec<String> = left.iter().map(|p| safe_line(p)).collect();
            anyhow::bail!("Fix and `add` these before committing: {}", list.join(", "));
        }
    }
    if merging.is_none()
        && tree.entries == head_tree.entries
        && tree.executable == head_tree.executable
    {
        anyhow::bail!("No changes to commit");
    }

    let tree_hash = tree.store(&root)?;
    println!("Created tree {}", tree_hash);

    // Get identity and sign the commit payload
    let pair = identity::get_or_create_hybrid_identity(&root)?;
    let now = Local::now();
    let me = Person {
        name,
        email,
        key: Some(hex::encode(pair.public().ed)),
        time: now.timestamp(),
        offset: now.offset().local_minus_utc() / 60,
    };

    // Resolve current HEAD (parent commit + active branch, if any)
    let (parent_opt, branch_opt) = resolve_head(&root)?;
    let mut parents: Vec<String> = parent_opt.into_iter().collect();
    parents.extend(merging.map(|m| m.theirs));

    // Create and store commit
    let bindings = crate::members::pq_bindings(&root)?;
    let commit = Commit::create_hybrid(tree_hash, parents, me.clone(), me, &pair, &bindings, message.clone())?;

    let commit_hash = commit.store(&root)?;
    println!("Created commit {}", commit_hash);

    // Update the active branch ref or detached HEAD without clobbering other branches
    let head_path = root.join(".protovcs/HEAD");
    match branch_opt {
        Some(branch) => {
            let ref_path = root.join(".protovcs/refs/heads").join(&branch);
            write_file_atomic(&ref_path, commit_hash.as_bytes())?;
            let head_val = format!("ref: refs/heads/{}\n", branch);
            write_file_atomic(&head_path, head_val.as_bytes())?;
        }
        None if head_path.exists() => {
            write_file_atomic(&head_path, format!("{}\n", commit_hash).as_bytes())?;
        }
        None => {
            let main_ref = root.join(".protovcs/refs/heads/main");
            write_file_atomic(&main_ref, commit_hash.as_bytes())?;
            write_file_atomic(&head_path, b"ref: refs/heads/main\n")?;
        }
    }

    merge::clear_state(&root)?;

    // Keep .protovcs/index intact so `proto status` reports a clean working tree.
    let short_hash = commit_hash.get(..8).unwrap_or(&commit_hash);
    println!("[{}] {}", short_hash, safe(&message));
    Ok(())
}

pub(crate) fn cmd_verify(root: &Path, commit_hash: &str, format: Format) -> Result<()> {
    let commit_hash = &resolve_id(root, commit_hash, Some(Kind::Commit))?;
    let (commit, assurance) = crate::objects::read_verified_commit_assured(root, commit_hash)
        .with_context(|| format!("Failed to load or verify commit {}", commit_hash))?;

    // Signature already verified by read_verified_commit
    let signer = commit.committer.key.as_deref().unwrap_or_default();
    let author_proven = commit.author.key.is_some();

    // Verify tree hash
    let tree = read_verified_tree(root, &commit.tree)
        .with_context(|| format!("Failed to load or verify tree {}", commit.tree))?;

    // Verify every blob referenced by the tree, before reporting anything
    let files: std::collections::BTreeMap<_, _> = tree.entries.iter().collect();
    for (path, blob_hash) in &files {
        read_verified_blob(root, blob_hash)
            .with_context(|| format!("Failed to verify blob {} for path {}", blob_hash, path))?;
    }

    match format {
        Format::Json => output::json(&serde_json::json!({
            "valid": true,
            "commit": commit_hash,
            "signer": signer,
            "author_proven": author_proven,
            "assurance": assurance.label(),
            "tree": commit.tree,
            "files": files,
        }))?,
        Format::Markdown => println!(
            "## Commit is valid\n\n- Commit: {}\n- Signer: {}\n- Author proven by key: {}\n- Key status: {}\n- Files checked: {}",
            output::code(commit_hash),
            output::code(signer),
            author_proven,
            assurance.label(),
            files.len()
        ),
        Format::Text => {
            println!("Signature valid for key {}", signer);
            println!("Key status: {}", assurance.label());
            if !author_proven {
                println!("The author has no key: authorship is the signer's claim.");
            }
            println!("Tree {} verified", commit.tree);
            for (path, blob_hash) in &files {
                println!("  blob {} ({}) ok", blob_hash, safe_line(path));
            }
            println!("Commit {} is valid.", commit_hash);
        }
    }
    Ok(())
}
