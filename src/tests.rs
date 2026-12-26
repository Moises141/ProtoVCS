use crate::commands::add::cmd_add_in_repo;
use crate::commands::branch::cmd_branch_in_repo;
use crate::commands::checkout::cmd_checkout_in_repo;
use crate::commands::restore::cmd_reset_in_repo;
use crate::commands::restore::cmd_restore_in_repo;
use crate::fsutil::TMP_COUNTER;
use crate::fsutil::validate_rel_path;
use crate::fsutil::write_file_atomic;
use crate::network;
use crate::objects::Commit;
use crate::objects::Index;
use crate::objects::Tree;
use crate::objects::object_path;
use crate::objects::resolve_head;
use crate::repo::load_index;
use crate::repo::read_verified_blob;
use crate::repo::save_index;
use crate::repo::store_blob;
use crate::status::get_status;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

fn make_repo(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "protovcs-cli-{}-{}-{}",
        label,
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(dir.join(".protovcs/objects")).unwrap();
    fs::create_dir_all(dir.join(".protovcs/refs/heads")).unwrap();
    fs::write(dir.join(".protovcs/HEAD"), "ref: refs/heads/main\n").unwrap();
    dir
}

fn commit_snapshot(root: &Path, files: &[(&str, &[u8])], message: &str) -> String {
    let mut index = Index::default();
    for (name, bytes) in files {
        let file_path = root.join(name);
        write_file_atomic(&file_path, bytes).unwrap();
        let hash = store_blob(root, &file_path).unwrap();
        index.entries.insert(name.to_string(), hash);
    }
    save_index(root, &index).unwrap();
    let tree = Tree::from_index(index);
    let tree_hash = tree.store(root).unwrap();
    let (parent, branch) = resolve_head(root).unwrap();
    let id = network::get_or_create_identity(root).unwrap();
    let commit = Commit::create_signed(
        tree_hash,
        parent.into_iter().collect(),
        &id,
        100,
        message.to_string(),
    )
    .unwrap();
    let commit_hash = commit.store(root).unwrap();
    let b = branch.unwrap_or_else(|| "main".to_string());
    write_file_atomic(
        &root.join(".protovcs/refs/heads").join(&b),
        commit_hash.as_bytes(),
    )
    .unwrap();
    commit_hash
}

#[test]
fn validate_rel_path_rejects_traversal_and_metadata() {
    assert!(validate_rel_path("../../outside.txt").is_err());
    assert!(validate_rel_path("/etc/passwd").is_err());
    assert!(validate_rel_path("a/../b").is_err());
    assert!(validate_rel_path(".protovcs/HEAD").is_err());
    assert!(validate_rel_path("sub\\file.txt").is_err());
    assert!(validate_rel_path("sub/file.txt").is_ok());
}

#[test]
fn checkout_blocks_untracked_file_overwrite() {
    let root = make_repo("untracked-collision");
    let c1 = commit_snapshot(&root, &[("a.txt", b"v1")], "c1");
    cmd_branch_in_repo(&root, Some("feature".into()), false).unwrap();
    let _c2 = commit_snapshot(&root, &[("a.txt", b"v1"), ("b.txt", b"tracked")], "c2");

    cmd_checkout_in_repo(&root, "feature").unwrap();
    assert!(!root.join("b.txt").exists());
    fs::write(root.join("b.txt"), b"user untracked data").unwrap();

    let err = cmd_checkout_in_repo(&root, "main").unwrap_err();
    assert!(err.to_string().contains("untracked"));
    assert_eq!(fs::read(root.join("b.txt")).unwrap(), b"user untracked data");
    assert_eq!(resolve_head(&root).unwrap().0, Some(c1));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn checkout_handles_file_dir_transition() {
    let root = make_repo("file-dir");
    let _c1 = commit_snapshot(&root, &[("item", b"file-contents")], "file");
    cmd_branch_in_repo(&root, Some("with-dir".into()), false).unwrap();
    cmd_checkout_in_repo(&root, "with-dir").unwrap();

    fs::remove_file(root.join("item")).unwrap();
    fs::create_dir_all(root.join("item")).unwrap();
    write_file_atomic(&root.join("item/nested.txt"), b"nested").unwrap();
    let h = store_blob(&root, &root.join("item/nested.txt")).unwrap();
    let mut idx = Index::default();
    idx.entries.insert("item/nested.txt".into(), h);
    save_index(&root, &idx).unwrap();
    let tree_hash = Tree::from_index(idx).store(&root).unwrap();
    let (parent, _) = resolve_head(&root).unwrap();
    let id = network::get_or_create_identity(&root).unwrap();
    let c2 = Commit::create_signed(
        tree_hash,
        parent.into_iter().collect(),
        &id,
        101,
        "dir".into(),
    )
    .unwrap()
    .store(&root)
    .unwrap();
    write_file_atomic(&root.join(".protovcs/refs/heads/with-dir"), c2.as_bytes()).unwrap();

    // Switch back from directory to file
    cmd_checkout_in_repo(&root, "main").unwrap();
    assert!(root.join("item").is_file());
    assert_eq!(fs::read(root.join("item")).unwrap(), b"file-contents");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn store_blob_detects_corrupt_existing_object() {
    let root = make_repo("corrupt-blob");
    let file = root.join("hello.txt");
    fs::write(&file, b"hello").unwrap();
    let hash = store_blob(&root, &file).unwrap();
    let obj = object_path(&root, &hash).unwrap();
    fs::write(&obj, b"tampered").unwrap();

    assert!(store_blob(&root, &file).is_err());
    assert!(read_verified_blob(&root, &hash).is_err());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cmd_add_directory_stages_deletions() {
    let root = make_repo("dir-delete");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/keep.txt"), b"keep").unwrap();
    fs::write(root.join("sub/gone.txt"), b"gone").unwrap();
    cmd_add_in_repo(&root, vec![root.join("sub")]).unwrap();
    assert_eq!(load_index(&root).unwrap().entries.len(), 2);

    fs::remove_file(root.join("sub/gone.txt")).unwrap();
    cmd_add_in_repo(&root, vec![root.join("sub")]).unwrap();
    let entries = load_index(&root).unwrap().entries;
    assert!(entries.contains_key("sub/keep.txt"));
    assert!(!entries.contains_key("sub/gone.txt"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn checkout_rejects_corrupt_branch_ref() {
    let root = make_repo("bad-ref");
    fs::write(root.join(".protovcs/refs/heads/broken"), "not-a-sha256").unwrap();
    let err = cmd_checkout_in_repo(&root, "broken").unwrap_err();
    assert!(err.to_string().contains("Corrupt branch reference"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn add_skips_nested_metadata_and_untracks_old_entries() {
    let root = make_repo("nested-metadata");
    for dir in ["sub/.protovcs", ".git", "sub/.git"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    fs::write(root.join("sub/.protovcs/identity.key"), b"secret").unwrap();
    fs::write(root.join(".git/config"), b"git").unwrap();
    fs::write(root.join("sub/.git/config"), b"git").unwrap();
    fs::write(root.join("sub/ok.txt"), b"ok").unwrap();

    let mut old = Index::default();
    old.entries.insert("sub/.protovcs/identity.key".into(), "0".repeat(64));
    save_index(&root, &old).unwrap();

    cmd_add_in_repo(&root, vec![root.clone()]).unwrap();
    let entries = load_index(&root).unwrap().entries;
    assert_eq!(entries.keys().collect::<Vec<_>>(), vec!["sub/ok.txt"]);
    assert!(root.join("sub/.protovcs/identity.key").exists());
    assert!(get_status(&root).unwrap().untracked.is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn add_and_status_both_ignore_received() {
    let root = make_repo("received");
    fs::create_dir_all(root.join("received/peer")).unwrap();
    fs::create_dir_all(root.join("src/received")).unwrap();
    fs::write(root.join("received/peer/f"), b"pushed").unwrap();
    fs::write(root.join("src/received/mine"), b"mine").unwrap();

    cmd_add_in_repo(&root, vec![root.clone()]).unwrap();
    cmd_add_in_repo(&root, vec![root.join("received")]).unwrap();

    let entries = load_index(&root).unwrap().entries;
    assert_eq!(entries.keys().collect::<Vec<_>>(), vec!["src/received/mine"]);
    let st = get_status(&root).unwrap();
    assert!(st.unstaged.is_empty() && st.untracked.is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn add_stages_deleted_files_and_directories() {
    let root = make_repo("deletions");
    fs::create_dir_all(root.join("dir")).unwrap();
    for f in ["a", "dir/b", "dir-keep"] {
        fs::write(root.join(f), b"x").unwrap();
    }
    cmd_add_in_repo(&root, vec![root.clone()]).unwrap();

    fs::remove_file(root.join("a")).unwrap();
    fs::remove_dir_all(root.join("dir")).unwrap();
    cmd_add_in_repo(&root, vec![root.join("a"), root.join("dir")]).unwrap();

    let entries = load_index(&root).unwrap().entries;
    assert_eq!(entries.keys().collect::<Vec<_>>(), vec!["dir-keep"]);
    assert!(cmd_add_in_repo(&root, vec![root.join("never-existed")]).is_err());
    let _ = fs::remove_dir_all(&root);
}

/// The same repository reached by another spelling, as with Windows short
/// names (RUNNER~1) or a symlinked temp directory on macOS.
#[cfg(unix)]
#[test]
fn add_stages_deletion_through_an_aliased_path() {
    let root = make_repo("alias");
    fs::write(root.join("a"), b"x").unwrap();
    cmd_add_in_repo(&root, vec![root.clone()]).unwrap();
    fs::remove_file(root.join("a")).unwrap();

    let alias = root.with_extension("alias");
    std::os::unix::fs::symlink(&root, &alias).unwrap();
    cmd_add_in_repo(&root, vec![alias.join("a")]).unwrap();

    assert!(load_index(&root).unwrap().entries.is_empty());
    let _ = fs::remove_file(&alias);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reset_and_restore_roundtrip() {
    let root = make_repo("reset-restore");
    commit_snapshot(&root, &[("a.txt", b"v1")], "initial");

    let a_path = root.join("a.txt");
    fs::write(&a_path, b"v2").unwrap();
    let new_hash = store_blob(&root, &a_path).unwrap();
    let mut idx = load_index(&root).unwrap();
    idx.entries.insert("a.txt".into(), new_hash);
    save_index(&root, &idx).unwrap();

    cmd_reset_in_repo(&root, vec![a_path.clone()]).unwrap();
    let st = get_status(&root).unwrap();
    assert!(st.staged.is_empty());
    assert_eq!(st.unstaged.len(), 1);

    cmd_restore_in_repo(&root, vec![a_path.clone()]).unwrap();
    assert_eq!(fs::read(&a_path).unwrap(), b"v1");
    let st2 = get_status(&root).unwrap();
    assert!(st2.staged.is_empty() && st2.unstaged.is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn branch_and_checkout_switch_and_detach() {
    let root = make_repo("branch-checkout");
    let c1 = commit_snapshot(&root, &[("a.txt", b"first")], "c1");
    cmd_branch_in_repo(&root, Some("feature".into()), false).unwrap();
    assert!(cmd_branch_in_repo(&root, Some("../bad".into()), false).is_err());

    let c2 = commit_snapshot(&root, &[("a.txt", b"second"), ("b.txt", b"only-main")], "c2");

    fs::write(root.join("a.txt"), b"dirty").unwrap();
    assert!(cmd_checkout_in_repo(&root, "feature").is_err());
    cmd_restore_in_repo(&root, vec![root.join("a.txt")]).unwrap();

    cmd_checkout_in_repo(&root, "feature").unwrap();
    assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"first");
    assert!(!root.join("b.txt").exists());
    assert_eq!(
        resolve_head(&root).unwrap(),
        (Some(c1.clone()), Some("feature".into()))
    );

    cmd_checkout_in_repo(&root, &c2).unwrap();
    assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"second");
    assert!(root.join("b.txt").exists());
    assert_eq!(resolve_head(&root).unwrap(), (Some(c2), None));

    let _ = fs::remove_dir_all(&root);
}
