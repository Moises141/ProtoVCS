use anyhow::Context;
use anyhow::Result;
use chrono::Utc;
use crate::fsutil::write_file_atomic;
use crate::network;
use crate::objects::Commit;
use crate::objects::Index;
use crate::objects::Tree;
use crate::objects::read_verified_commit;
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

    // Build and compare tree against HEAD before committing
    let tree = Tree::from_index(index);
    let head_tree = load_head_tree(&root)?;
    if tree.entries == head_tree.entries && tree.executable == head_tree.executable {
        anyhow::bail!("No changes to commit");
    }

    let tree_hash = tree.hash()?;
    tree.store(&root)?;
    println!("Created tree {}", tree_hash);

    // Get identity and sign the commit payload
    let id = network::get_or_create_identity(&root)?;
    let timestamp = Utc::now().timestamp() as u64;

    // Resolve current HEAD (parent commit + active branch, if any)
    let (parent_opt, branch_opt) = resolve_head(&root)?;
    let parents: Vec<String> = parent_opt.into_iter().collect();

    // Create and store commit
    let commit = Commit::create_signed(tree_hash, parents, &id, timestamp, message.clone())?;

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

    // Keep .protovcs/index intact so `proto status` reports a clean working tree.
    let short_hash = commit_hash.get(..8).unwrap_or(&commit_hash);
    println!("[{}] {}", short_hash, message);
    Ok(())
}

pub(crate) fn cmd_verify(root: &Path, commit_hash: &str) -> Result<()> {
    let commit = read_verified_commit(root, commit_hash)
        .with_context(|| format!("Failed to load or verify commit {}", commit_hash))?;

    // Signature already verified by read_verified_commit
    println!("Signature valid for author {}", commit.author);

    // Verify tree hash
    let tree = read_verified_tree(root, &commit.tree)
        .with_context(|| format!("Failed to load or verify tree {}", commit.tree))?;
    println!("Tree {} verified", commit.tree);

    // Verify every blob referenced by the tree
    for (path, blob_hash) in &tree.entries {
        let _bytes = read_verified_blob(root, blob_hash)
            .with_context(|| format!("Failed to verify blob {} for path {}", blob_hash, path))?;
        println!("  blob {} ({}) ok", blob_hash, path);
    }

    println!("Commit {} is valid.", commit_hash);
    Ok(())
}
