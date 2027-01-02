#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_proto");
static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temporary repository directory that cleans up even on panic.
struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "protovcs-it-{}-{}-{}",
            label,
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("failed to create temp repo dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .current_dir(&self.path)
            .args(args)
            .output()
            .expect("failed to spawn ProtoVCS binary")
    }

    /// A new repository with the identity that commits require.
    fn init(&self) {
        self.run_ok(&["init"]);
        self.run_ok(&["config", "user.name", "Test User"]);
        self.run_ok(&["config", "user.email", "test@example.com"]);
    }

    fn run_ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "command `proto {:?}` failed (status {:?})\nstdout: {}\nstderr: {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    fn run_err(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            !out.status.success(),
            "expected `proto {:?}` to fail, but it succeeded\nstdout: {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        );
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn write(&self, rel: &str, contents: &[u8]) {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("failed to create parent dirs");
        }
        fs::write(full, contents).expect("failed to write test file");
    }

    fn read(&self, rel: &str) -> Vec<u8> {
        fs::read(self.path.join(rel)).expect("failed to read test file")
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn init_is_idempotent_and_preserves_head() {
    let repo = TempRepo::new("init-idempotent");
    repo.init();
    assert!(repo.path().join(".protovcs/objects").is_dir());
    assert!(repo.path().join(".protovcs/refs/heads").is_dir());
    assert_eq!(
        fs::read_to_string(repo.path().join(".protovcs/HEAD"))
            .unwrap()
            .trim(),
        "ref: refs/heads/main"
    );

    // Point HEAD to a custom branch and confirm re-running init does not clobber it.
    let custom_head = "ref: refs/heads/custom\n";
    fs::write(repo.path().join(".protovcs/HEAD"), custom_head).unwrap();
    repo.init();
    assert_eq!(
        fs::read_to_string(repo.path().join(".protovcs/HEAD")).unwrap(),
        custom_head
    );
}

#[test]
fn status_and_commit_lifecycle_stay_clean() {
    let repo = TempRepo::new("status-commit");
    repo.init();

    let empty_status = repo.run_ok(&["status"]);
    assert!(empty_status.contains("On branch main"));
    assert!(empty_status.contains("nothing to commit, working tree clean"));

    let empty_log = repo.run_ok(&["log"]);
    assert!(empty_log.contains("No commits yet."));

    repo.write("hello.txt", b"hello protovcs");
    let untracked_status = repo.run_ok(&["status"]);
    assert!(untracked_status.contains("Untracked files:"));
    assert!(untracked_status.contains("hello.txt"));
    assert!(!untracked_status.contains(".protovcs"));

    repo.run_ok(&["add", "hello.txt"]);
    let staged_status = repo.run_ok(&["status"]);
    assert!(staged_status.contains("Changes to be committed:"));
    assert!(staged_status.contains("new file:"));
    assert!(staged_status.contains("hello.txt"));

    repo.run_ok(&["commit", "-m", "initial commit"]);
    let clean_after_commit = repo.run_ok(&["status"]);
    assert!(
        clean_after_commit.contains("nothing to commit, working tree clean"),
        "expected clean working tree after commit, got:\n{}",
        clean_after_commit
    );

    // Committing again with no staged changes must fail.
    let err = repo.run_err(&["commit", "-m", "noop"]);
    assert!(err.contains("No changes to commit"));
}

#[test]
fn log_shows_reverse_chronological_history_and_oneline() {
    let repo = TempRepo::new("log-history");
    repo.init();

    repo.write("a.txt", b"v1");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "first commit"]);

    repo.write("a.txt", b"v2");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "second commit"]);

    let full_log = repo.run_ok(&["log"]);
    let first_pos = full_log.find("first commit").expect("missing first commit");
    let second_pos = full_log.find("second commit").expect("missing second commit");
    assert!(second_pos < first_pos, "newest commit should appear first");
    assert!(full_log.contains("[HEAD -> main]"));

    let oneline = repo.run_ok(&["log", "--oneline"]);
    let lines: Vec<&str> = oneline.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("[HEAD -> main]") && lines[0].contains("second commit"));
    assert!(lines[1].contains("first commit"));
}

#[test]
fn reset_restore_and_directory_deletion_staging() {
    let repo = TempRepo::new("reset-restore-dir");
    repo.init();

    repo.write("sub/keep.txt", b"keep-v1");
    repo.write("sub/drop.txt", b"drop-v1");
    repo.run_ok(&["add", "sub"]);
    repo.run_ok(&["commit", "-m", "add sub dir"]);

    // Modify and stage keep.txt, then reset + restore back to v1.
    repo.write("sub/keep.txt", b"keep-v2");
    repo.run_ok(&["add", "sub/keep.txt"]);
    assert!(repo.run_ok(&["status"]).contains("modified:"));

    repo.run_ok(&["reset", "sub/keep.txt"]);
    let after_reset = repo.run_ok(&["status"]);
    assert!(!after_reset.contains("Changes to be committed:"));
    assert!(after_reset.contains("Changes not staged for commit:"));

    repo.run_ok(&["restore", "sub/keep.txt"]);
    assert_eq!(repo.read("sub/keep.txt"), b"keep-v1");
    assert!(repo.run_ok(&["status"]).contains("nothing to commit, working tree clean"));

    // Delete drop.txt and re-stage the directory; commit should reflect deletion.
    fs::remove_file(repo.path().join("sub/drop.txt")).unwrap();
    repo.run_ok(&["add", "sub"]);
    let staged_del = repo.run_ok(&["status"]);
    assert!(staged_del.contains("deleted:") && staged_del.contains("sub/drop.txt"));
    repo.write("sub/drop.txt", b"drop-back");
    let restored_untracked = repo.run_ok(&["status"]);
    assert!(restored_untracked.contains("deleted:") && restored_untracked.contains("sub/drop.txt"));
    assert!(
        restored_untracked.contains("Untracked files:") && restored_untracked.contains("sub/drop.txt"),
        "staged deletion that reappears on disk must be untracked, got:\n{restored_untracked}"
    );
    fs::remove_file(repo.path().join("sub/drop.txt")).unwrap();
    repo.run_ok(&["commit", "-m", "remove drop.txt"]);
    assert!(repo.run_ok(&["status"]).contains("nothing to commit, working tree clean"));
}

#[test]
fn branch_checkout_dirty_guard_and_untracked_protection() {
    let repo = TempRepo::new("branch-checkout");
    repo.init();

    repo.write("a.txt", b"base");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "c1"]);

    let c1_hash = fs::read_to_string(repo.path().join(".protovcs/refs/heads/main"))
        .unwrap()
        .trim()
        .to_string();

    repo.run_ok(&["branch", "feature"]);
    let branch_err = repo.run_err(&["branch", "../invalid"]);
    assert!(branch_err.contains("Invalid branch name"));
    assert!(repo.run_ok(&["branch"]).contains("* main"));
    assert!(repo.run_ok(&["branch"]).contains("feature"));

    // Advance main with a second file.
    repo.write("a.txt", b"main-v2");
    repo.write("only-main.txt", b"secret");
    repo.run_ok(&["add", "a.txt", "only-main.txt"]);
    repo.run_ok(&["commit", "-m", "c2"]);

    // Dirty tree blocks checkout.
    repo.write("a.txt", b"uncommitted");
    assert!(repo.run_err(&["checkout", "feature"]).contains("uncommitted"));
    repo.run_ok(&["restore", "a.txt"]);

    // Switching to feature removes only-main.txt and restores a.txt.
    repo.run_ok(&["checkout", "feature"]);
    assert_eq!(repo.read("a.txt"), b"base");
    assert!(!repo.path().join("only-main.txt").exists());
    assert!(repo.run_ok(&["status"]).contains("On branch feature"));

    // Untracked file colliding with main's only-main.txt blocks checkout back to main.
    repo.write("only-main.txt", b"user untracked");
    let collision_err = repo.run_err(&["checkout", "main"]);
    assert!(collision_err.contains("untracked"));
    assert_eq!(repo.read("only-main.txt"), b"user untracked");

    // Removing the untracked file lets checkout to main succeed cleanly.
    fs::remove_file(repo.path().join("only-main.txt")).unwrap();
    repo.run_ok(&["checkout", "main"]);
    assert_eq!(repo.read("a.txt"), b"main-v2");
    assert_eq!(repo.read("only-main.txt"), b"secret");

    // Detached HEAD checkout works for a 64-char commit hash.
    repo.run_ok(&["checkout", &c1_hash]);
    assert_eq!(repo.read("a.txt"), b"base");
    assert!(repo.run_ok(&["status"]).contains("HEAD detached at"));
}

#[test]
fn tampered_commit_missing_object_and_head_escape_are_errors() {
    let repo = TempRepo::new("integrity");
    repo.init();
    repo.write("a.txt", b"hello");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "one"]);

    let hash = fs::read_to_string(repo.path().join(".protovcs/refs/heads/main"))
        .unwrap()
        .trim()
        .to_string();
    let obj = repo
        .path()
        .join(".protovcs/objects")
        .join(&hash[..2])
        .join(&hash[2..]);
    fs::write(&obj, b"TAMPERED").unwrap();
    let tamper_err = repo.run_err(&["log", "--oneline"]);
    assert!(
        tamper_err.contains("Corrupt object"),
        "tampered commit must fail log, got: {tamper_err}"
    );

    fs::remove_file(&obj).unwrap();
    let missing_err = repo.run_err(&["status"]);
    assert!(
        missing_err.contains("Missing object") || missing_err.contains("Missing commit"),
        "missing HEAD commit must fail status, got: {missing_err}"
    );

    fs::write(repo.path().join("secret-ref"), &hash).unwrap();
    fs::write(repo.path().join(".protovcs/HEAD"), "ref: ../secret-ref\n").unwrap();
    let head_err = repo.run_err(&["log", "--oneline"]);
    assert!(
        head_err.contains("HEAD ref must be under refs/heads")
            || head_err.contains("Invalid branch name"),
        "HEAD escape must be rejected, got: {head_err}"
    );
}

#[test]
fn whoami_prints_deterministic_ed25519_pubkey() {
    let repo = TempRepo::new("whoami");
    repo.init();

    let key1 = repo.run_ok(&["whoami"]).trim().to_string();
    let key2 = repo.run_ok(&["whoami"]).trim().to_string();
    assert_eq!(key1.len(), 64);
    assert!(key1.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(key1, key2);
}
#[test]
fn deleting_every_file_can_be_committed() {
    let repo = TempRepo::new("delete-all");
    repo.init();
    repo.run_err(&["commit", "-m", "empty"]);

    repo.write("a.txt", b"1");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "one"]);
    repo.run_ok(&["branch", "keep"]);

    fs::remove_file(repo.path().join("a.txt")).expect("failed to delete");
    repo.run_ok(&["add", "./a.txt"]);
    repo.run_ok(&["commit", "-m", "delete all"]);
    repo.run_err(&["commit", "-m", "nothing"]);

    repo.run_ok(&["checkout", "keep"]);
    assert_eq!(repo.read("a.txt"), b"1");
    repo.run_ok(&["checkout", "main"]);
    assert!(!repo.path().join("a.txt").exists());
}

#[cfg(unix)]
#[test]
fn executable_bit_is_committed_and_survives_checkout() {
    use std::os::unix::fs::PermissionsExt;
    let repo = TempRepo::new("exec-bit");
    let script = repo.path().join("run.sh");
    let mode = || fs::metadata(&script).expect("stat").permissions().mode() & 0o777;
    let chmod = |m| fs::set_permissions(&script, fs::Permissions::from_mode(m)).expect("chmod");

    repo.init();
    repo.write("run.sh", b"#!/bin/sh\n");
    repo.write("private", b"p");
    chmod(0o644);
    repo.run_ok(&["add", "."]);
    repo.run_ok(&["commit", "-m", "plain"]);
    repo.run_ok(&["branch", "plain"]);
    fs::set_permissions(repo.path().join("private"), fs::Permissions::from_mode(0o600))
        .expect("chmod");

    // A mode-only change is visible, blocks checkout and can be committed.
    chmod(0o755);
    assert!(repo.run_ok(&["status"]).contains("run.sh"));
    repo.run_err(&["checkout", "plain"]);
    repo.run_ok(&["add", "."]);
    repo.run_ok(&["commit", "-m", "executable"]);

    repo.run_ok(&["checkout", "plain"]);
    assert_eq!(mode() & 0o111, 0);
    repo.run_ok(&["checkout", "main"]);
    assert_ne!(mode() & 0o100, 0);

    fs::remove_file(&script).expect("delete");
    repo.run_ok(&["restore", "run.sh"]);
    assert_ne!(mode() & 0o100, 0);

    // An unchanged file keeps its own permissions across checkouts.
    let other = fs::metadata(repo.path().join("private")).expect("stat");
    assert_eq!(other.permissions().mode() & 0o777, 0o600);
}

#[test]
fn commit_needs_identity_and_cat_reads_objects() {
    let repo = TempRepo::new("identity-cat");
    repo.run_ok(&["init"]);
    repo.write("dir/a.txt", b"hello\n");
    repo.run_ok(&["add", "."]);
    assert!(repo.run_err(&["commit", "-m", "x"]).contains("user.name"));
    repo.run_err(&["config", "user.name", "bad<name"]);
    repo.init();
    repo.run_ok(&["commit", "-m", "first"]);

    let log = repo.run_ok(&["log"]);
    assert!(log.contains("Test User <test@example.com>"));
    let id = String::from_utf8_lossy(&repo.read(".protovcs/refs/heads/main")).trim().to_string();
    let commit = repo.run_ok(&["cat", &id]);
    let tree = commit.lines().next().and_then(|l| l.strip_prefix("tree ")).expect("tree line");
    let listing = repo.run_ok(&["cat", tree]);
    assert!(listing.contains("40000") && listing.contains("dir"));
}

#[test]
fn repository_in_another_format_is_refused() {
    let repo = TempRepo::new("old-format");
    repo.write(".protovcs/HEAD", b"ref: refs/heads/main\n");
    assert!(repo.run_err(&["status"]).contains("format"));
    assert!(repo.run_err(&["init"]).contains("format"));
}

#[test]
fn gates_change_by_majority_across_copies() {
    let host = TempRepo::new("members-host");
    let other = TempRepo::new("members-other");
    host.init();
    other.init();
    host.run_ok(&["members", "init"]);
    let key = |r: &TempRepo| r.run_ok(&["whoami"]).trim().to_string();
    let draft = host.path().join("change.txt");
    let draft = draft.to_str().expect("utf-8 path");

    host.run_ok(&["members", "propose", "--add", &key(&other), "-o", draft]);
    host.run_err(&["members", "apply", draft]);
    host.run_ok(&["members", "sign", draft]);
    host.run_ok(&["members", "apply", draft]);
    // The same proposal cannot be replayed.
    host.run_err(&["members", "apply", draft]);

    let shown = host.run_ok(&["members", "show"]);
    assert!(shown.contains(&key(&other)) && shown.contains("two Gates"));

    // The second Gate joins from an exported copy, pinning the root ID.
    let bundle = host.path().join("members.json");
    let bundle = bundle.to_str().expect("utf-8 path");
    let exported = host.run_ok(&["members", "export", "-o", bundle]);
    let root_id = exported.trim().rsplit(' ').next().expect("root id").to_string();
    other.run_err(&["members", "import", bundle]);
    other.run_err(&["members", "import", bundle, "--trust", &"0".repeat(64)]);
    other.run_ok(&["members", "import", bundle, "--trust", &root_id]);

    // With two Gates, the Host alone is not enough.
    let third = "6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1";
    host.run_ok(&["members", "propose", "--add", third, "-o", draft]);
    host.run_ok(&["members", "sign", draft]);
    assert!(host.run_err(&["members", "apply", draft]).contains("signatures"));
    other.run_ok(&["members", "sign", draft]);
    other.run_ok(&["members", "apply", draft]);

    let newer = other.path().join("newer.json");
    let newer = newer.to_str().expect("utf-8 path");
    other.run_ok(&["members", "export", "-o", newer]);
    host.run_ok(&["members", "import", newer]);
    assert!(host.run_ok(&["members", "show"]).contains(third));
    // An older copy cannot roll the list back.
    assert!(host.run_err(&["members", "import", bundle]).contains("older"));

    // The emergency reset works, and stays visible in the history.
    host.run_ok(&["members", "propose", "--reset-reason", "key lost", "--remove", third, "-o", draft]);
    host.run_ok(&["members", "sign", draft]);
    host.run_ok(&["members", "apply", draft]);
    assert!(host.run_ok(&["members", "show"]).contains("reset key lost"));

    host.run_ok(&["members", "fork", "--reason", "new direction"]);
    assert!(host.run_ok(&["members", "show"]).contains("fork new direction"));
}

#[test]
fn community_votes_on_work_done_offline() {
    let host = TempRepo::new("vote-host");
    let dev = TempRepo::new("vote-dev");
    host.init();
    dev.init();
    host.run_ok(&["members", "init"]);
    let head = |r: &TempRepo, b: &str| {
        String::from_utf8_lossy(&r.read(&format!(".protovcs/refs/heads/{b}"))).trim().to_string()
    };
    let file = |r: &TempRepo, n: &str| r.path().join(n).to_str().expect("utf-8").to_string();

    // The first version of main also needs approval.
    host.write("a.txt", b"one\n");
    host.run_ok(&["add", "a.txt"]);
    host.run_ok(&["commit", "-m", "base"]);
    let base = head(&host, "main");
    host.run_ok(&["proposal", "create"]);
    assert!(host.run_err(&["proposal", "merge", &base]).contains("approvals"));
    host.run_ok(&["proposal", "vote", &base]);
    host.run_ok(&["proposal", "merge", &base]);

    // A contributor takes a copy and works freely.
    let base_file = file(&host, "base.json");
    host.run_ok(&["proposal", "export", &base, "-o", &base_file]);
    let members = file(&host, "members.json");
    let out = host.run_ok(&["members", "export", "-o", &members]);
    let root_id = out.trim().rsplit(' ').next().expect("root").to_string();
    dev.run_ok(&["members", "import", &members, "--trust", &root_id]);
    dev.run_ok(&["proposal", "import", &base_file]);
    dev.run_ok(&["checkout", &base]);
    dev.run_ok(&["branch", "work"]);
    dev.run_ok(&["checkout", "work"]);
    for (n, text) in [("first", "two\n"), ("second", "three\n")] {
        dev.write("a.txt", text.as_bytes());
        dev.run_ok(&["add", "a.txt"]);
        dev.run_ok(&["commit", "-m", n]);
    }
    let tip = head(&dev, "work");
    let change = file(&dev, "change.json");
    dev.run_ok(&["proposal", "export", "work", "-o", &change]);

    // Importing changes nothing, and a non-Gate vote does not count.
    host.run_ok(&["proposal", "import", &change]);
    assert_eq!(head(&host, "main"), base);
    dev.run_ok(&["proposal", "import", &change]);
    assert!(dev.run_ok(&["proposal", "vote", &tip]).contains("not counted"));
    let support = file(&dev, "support.json");
    dev.run_ok(&["proposal", "export", &tip, "-o", &support]);
    host.run_ok(&["proposal", "import", &support]);
    host.run_err(&["proposal", "merge", &tip]);

    let shown = host.run_ok(&["proposal", "show", &tip]);
    assert!(shown.contains("first") && shown.contains("second"));
    assert!(shown.contains("modified a.txt") && shown.contains("(community)"));

    host.run_ok(&["proposal", "vote", &tip]);
    host.run_ok(&["proposal", "merge", &tip[..12]]);
    assert_eq!(head(&host, "main"), tip);
    assert_eq!(host.read("a.txt"), b"three\n");
    assert!(host.run_ok(&["proposal", "verify"]).contains("2 approved"));

    // Moving main by hand is detected.
    host.write("a.txt", b"sneaky\n");
    host.run_ok(&["add", "a.txt"]);
    host.run_ok(&["commit", "-m", "unapproved"]);
    assert!(host.run_err(&["proposal", "verify"]).contains("approved"));
}

/// A community repository with one Gate and an approved first commit.
fn community(name: &str) -> TempRepo {
    let repo = TempRepo::new(name);
    repo.init();
    repo.run_ok(&["members", "init"]);
    commit_file(&repo, "a.txt", "base");
    approve_and_merge(&repo, "main");
    repo
}

fn branch_tip(repo: &TempRepo, branch: &str) -> String {
    let bytes = repo.read(&format!(".protovcs/refs/heads/{branch}"));
    String::from_utf8_lossy(&bytes).trim().to_string()
}

fn commit_file(repo: &TempRepo, file: &str, message: &str) {
    repo.write(file, message.as_bytes());
    repo.run_ok(&["add", file]);
    repo.run_ok(&["commit", "-m", message]);
}

fn approve_and_merge(repo: &TempRepo, branch: &str) {
    let tip = branch_tip(repo, branch);
    repo.run_ok(&["proposal", "create", branch]);
    repo.run_ok(&["proposal", "vote", &tip]);
    repo.run_ok(&["proposal", "merge", &tip]);
}

#[test]
fn merging_still_works_after_one_or_more_forks() {
    let repo = community("fork-then-merge");
    for round in ["one", "two"] {
        repo.run_ok(&["members", "fork", "--reason", "key lost"]);
        repo.run_ok(&["proposal", "verify"]);
        commit_file(&repo, "a.txt", round);
        approve_and_merge(&repo, "main");
    }
    assert!(repo.run_ok(&["proposal", "verify"]).contains("3 approved"));

    // An exported list carries the earlier records with it.
    let copy = TempRepo::new("fork-copy");
    copy.init();
    let file = repo.path().join("members.json");
    let file = file.to_str().expect("utf-8");
    let out = repo.run_ok(&["members", "export", "-o", file]);
    let root_id = out.trim().rsplit(' ').next().expect("root").to_string();
    copy.run_ok(&["members", "import", file, "--trust", &root_id]);
    copy.run_ok(&["members", "show"]);
}

#[test]
fn restore_main_recovers_from_a_direct_commit() {
    let repo = community("stuck-main");
    let base = branch_tip(&repo, "main");
    repo.run_ok(&["branch", "work"]);
    repo.run_ok(&["checkout", "work"]);
    commit_file(&repo, "b.txt", "feature");
    let feature = branch_tip(&repo, "work");
    repo.run_ok(&["checkout", "main"]);
    commit_file(&repo, "c.txt", "oops");
    let oops = branch_tip(&repo, "main");

    repo.run_ok(&["proposal", "create", "work"]);
    repo.run_ok(&["proposal", "vote", &feature]);
    assert!(repo.run_err(&["proposal", "merge", &feature]).contains("restore-main"));

    repo.run_ok(&["proposal", "restore-main"]);
    assert_eq!(branch_tip(&repo, "main"), base);
    assert_eq!(branch_tip(&repo, &format!("main-backup-{}", &oops[..12])), oops);
    assert!(!repo.path().join("c.txt").exists());
    repo.run_ok(&["proposal", "merge", &feature]);
    repo.run_ok(&["proposal", "verify"]);
}

#[test]
fn hostile_text_cannot_redraw_the_screen() {
    let repo = community("escapes");
    repo.write("a.txt", b"changed");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "fix\u{1b}[2K\rapprove by 00000000 (Gate)"]);
    let tip = branch_tip(&repo, "main");
    repo.run_ok(&["proposal", "create"]);
    repo.run_ok(&["proposal", "vote", &tip, "--comment", "ok\u{1b}[1A"]);
    for args in [
        &["proposal", "show", tip.as_str()][..],
        &["proposal", "list"],
        &["log", "--oneline"],
        &["cat", tip.as_str()],
    ] {
        let out = repo.run_ok(args);
        assert!(!out.contains(['\r']) && !out.contains("\u{1b}["), "{args:?}: {out:?}");
    }
}

#[test]
fn short_ids_work_like_full_ones() {
    let repo = community("short-ids");
    let base = branch_tip(&repo, "main");
    commit_file(&repo, "a.txt", "next");
    repo.run_ok(&["checkout", &base[..8]]);
    assert_eq!(repo.read("a.txt"), b"base");
    repo.run_ok(&["verify", &base[..8]]);
    repo.run_ok(&["cat", &base[..8]]);
    repo.run_err(&["checkout", &base[..3]]);
    repo.run_err(&["checkout", "zzzzzzzz"]);
}

#[test]
fn unrelated_history_is_explained() {
    let repo = community("unrelated");
    let other = TempRepo::new("unrelated-dev");
    other.init();
    commit_file(&other, "mine.txt", "mine");
    let tip = branch_tip(&other, "main");
    let file = repo.path().join("p.json");
    let file = file.to_str().expect("utf-8");
    other.run_ok(&["proposal", "export", "main", "-o", file]);
    repo.run_ok(&["proposal", "import", file]);
    repo.run_ok(&["proposal", "vote", &tip]);
    let err = repo.run_err(&["proposal", "merge", &tip]);
    assert!(err.contains("shares no history"), "{err}");
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("mkdir");
    for entry in fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else if !target.exists() {
            fs::copy(entry.path(), target).expect("copy");
        }
    }
}

#[test]
fn a_replaced_member_list_cannot_add_approvals() {
    let repo = community("replaced-list");
    // Someone keeps a copy from before the fork and approves more work in it.
    let stale = TempRepo::new("replaced-list-stale");
    copy_dir(repo.path(), stale.path());
    repo.run_ok(&["members", "fork", "--reason", "key stolen"]);
    commit_file(&stale, "a.txt", "thief");
    approve_and_merge(&stale, "main");

    copy_dir(&stale.path().join(".protovcs/objects"), &repo.path().join(".protovcs/objects"));
    repo.write(".protovcs/refs/decisions", &stale.read(".protovcs/refs/decisions"));
    let err = repo.run_err(&["proposal", "verify"]);
    assert!(err.contains("replaced member list"), "{err}");
}

#[test]
fn diff_shows_changed_lines_locally_and_for_proposals() {
    let repo = community("diff");
    repo.write("a.txt", b"base\nadded \x1b[2K line\n");
    let out = repo.run_ok(&["diff"]);
    assert!(out.contains("+added") && !out.contains('\u{1b}'), "{out:?}");
    assert!(repo.run_ok(&["diff", "--staged"]).is_empty());
    repo.run_ok(&["add", "a.txt"]);
    assert!(repo.run_ok(&["diff"]).is_empty());
    assert!(repo.run_ok(&["diff", "--staged"]).contains("+added"));

    repo.write("bin", b"\0\x01");
    repo.run_ok(&["add", "bin"]);
    repo.run_ok(&["commit", "-m", "more"]);
    let tip = branch_tip(&repo, "main");
    repo.run_ok(&["proposal", "create"]);
    let out = repo.run_ok(&["proposal", "diff", &tip[..8]]);
    assert!(out.contains("+added") && out.contains("binary"), "{out}");
    assert!(repo.run_ok(&["--version"]).contains("0.1.0-beta.1"));
}

#[test]
fn inspection_commands_offer_json_and_markdown() {
    let repo = community("agent-output");
    repo.write("a.txt", b"changed\n");
    repo.write("odd`name.txt", b"x");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "```\n## fake heading \u{202e}"]);
    let tip = branch_tip(&repo, "main");
    repo.run_ok(&["proposal", "create"]);

    let commands: [&[&str]; 9] = [
        &["status"],
        &["log"],
        &["branch"],
        &["diff"],
        &["verify", &tip],
        &["members", "show"],
        &["proposal", "list"],
        &["proposal", "show", &tip],
        &["proposal", "diff", &tip],
    ];
    for command in commands {
        let json = repo.run_ok(&[command, &["--json"]].concat());
        assert_eq!(json.trim().lines().count(), 1, "{command:?}: {json}");
        assert!(!json.contains('\u{202e}'), "{command:?}");
        assert!(json.starts_with('{') || json.starts_with('['), "{json}");
        let markdown = repo.run_ok(&[command, &["--markdown"]].concat());
        assert!(!markdown.contains('\u{202e}'), "{command:?}");
    }

    let shown = repo.run_ok(&["--json", "proposal", "show", &tip]);
    assert!(shown.contains("\"builds_on_main\":true") && shown.contains("\\u202e"), "{shown}");
    // The fence grows past the backticks in the message, so it cannot close early.
    assert!(repo.run_ok(&["proposal", "show", &tip, "--markdown"]).contains("````text"));
    repo.run_err(&["status", "--json", "--markdown"]);
    repo.run_err(&["add", "a.txt", "--json"]);
    repo.run_err(&["branch", "new", "--markdown"]);
}

/// `main` and `work` each gain a commit after a shared base.
fn diverged(name: &str, ours: &str, theirs: &str) -> TempRepo {
    let repo = community(name);
    repo.run_ok(&["branch", "work"]);
    repo.run_ok(&["checkout", "work"]);
    commit_file(&repo, theirs, "theirs");
    repo.run_ok(&["checkout", "main"]);
    commit_file(&repo, ours, "ours");
    repo
}

#[test]
fn separate_changes_merge_into_a_commit_with_two_parents() {
    let repo = diverged("merge-clean", "mine.txt", "their.txt");
    repo.run_ok(&["merge", "work"]);
    assert_eq!(repo.read("mine.txt"), b"ours");
    assert_eq!(repo.read("their.txt"), b"theirs");
    let commit = repo.run_ok(&["cat", &branch_tip(&repo, "main")]);
    assert_eq!(commit.lines().filter(|l| l.starts_with("parent ")).count(), 2);
    assert!(repo.run_ok(&["status"]).contains("clean"));
    assert!(repo.run_ok(&["merge", "work"]).contains("up to date"));
    // The other branch can simply move forward.
    repo.run_ok(&["checkout", "work"]);
    assert!(repo.run_ok(&["merge", "main"]).contains("Fast-forwarded"));
    assert_eq!(repo.read("mine.txt"), b"ours");
}

#[test]
fn a_conflict_or_unsaved_work_leaves_everything_alone() {
    let repo = diverged("merge-conflict", "a.txt", "a.txt");
    let before = branch_tip(&repo, "main");
    assert!(repo.run_ok(&["merge", "work"]).contains("a.txt"));
    assert_eq!(branch_tip(&repo, "main"), before, "a conflict must not commit");
    let marked = String::from_utf8_lossy(&repo.read("a.txt")).into_owned();
    assert!(marked.contains("<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> work"));
    repo.run_err(&["checkout", "work"]);
    repo.run_err(&["commit", "-m", "too soon"]);
    repo.run_ok(&["add", "a.txt"]);
    repo.run_err(&["commit", "-m", "markers left"]);
    repo.run_ok(&["merge", "--abort"]);
    assert_eq!(repo.read("a.txt"), b"ours");
    assert!(repo.run_ok(&["status"]).contains("clean"));

    repo.run_ok(&["merge", "work"]);
    repo.write("a.txt", b"both");
    repo.run_err(&["commit", "-m", "not added"]);
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "resolved"]);
    let commit = repo.run_ok(&["cat", &branch_tip(&repo, "main")]);
    assert_eq!(commit.lines().filter(|l| l.starts_with("parent ")).count(), 2);
    repo.run_ok(&["checkout", "work"]);

    let repo = diverged("merge-dirty", "mine.txt", "their.txt");
    let before = branch_tip(&repo, "main");
    repo.write("a.txt", b"draft");
    repo.run_err(&["merge", "work"]);
    assert_eq!(branch_tip(&repo, "main"), before);
    assert_eq!(repo.read("a.txt"), b"draft");
}

#[test]
fn a_contributor_left_behind_can_merge_and_propose_again() {
    let repo = diverged("merge-approved", "approved.txt", "feature.txt");
    // main is approved while `work` is still based on the old commit.
    approve_and_merge(&repo, "main");
    repo.run_ok(&["checkout", "work"]);
    repo.run_ok(&["merge", "--approved"]);
    approve_and_merge(&repo, "work");
    assert!(repo.run_ok(&["proposal", "verify"]).contains("3 approved"));
}

#[test]
fn log_shows_both_sides_of_a_merge() {
    let repo = diverged("merge-log", "mine.txt", "their.txt");
    let ours = branch_tip(&repo, "main");
    let theirs = branch_tip(&repo, "work");
    repo.run_ok(&["merge", "work"]);

    let full = repo.run_ok(&["log", "--oneline"]);
    let lines: Vec<&str> = full.lines().collect();
    assert_eq!(lines.len(), 4, "{full}");
    assert!(lines[0].contains("Merge work into main"));
    assert!(lines[3].ends_with("base"), "the shared commit comes last: {full}");
    assert!(full.contains(&theirs[..8]) && full.contains(&ours[..8]));
    assert!(repo.run_ok(&["log"]).contains(&format!("Merge:  {} {}", &ours[..8], &theirs[..8])));

    let first = repo.run_ok(&["log", "--oneline", "--first-parent"]);
    assert_eq!(first.lines().count(), 3);
    assert!(!first.contains(&theirs[..8]));
}

#[test]
fn add_skips_gitignore_and_protoignore() {
    let repo = TempRepo::new("ignore");
    repo.init();
    repo.write(".gitignore", b"target/\n*.o\n");
    repo.write(".protoignore", b"secret.txt\n");
    repo.write("keep.txt", b"keep");
    repo.write("secret.txt", b"no");
    repo.write("foo.o", b"obj");
    fs::create_dir_all(repo.path().join("target")).unwrap();
    repo.write("target/out", b"bin");
    repo.run_ok(&["add", "."]);
    let status = repo.run_ok(&["status"]);
    assert!(status.contains("keep.txt"), "{status}");
    assert!(status.contains(".gitignore"), "{status}");
    assert!(!status.contains("secret.txt"), "{status}");
    assert!(!status.contains("foo.o"), "{status}");
    assert!(!status.contains("target/out"), "{status}");
}

#[test]
fn add_warns_about_likely_secrets_but_still_stages() {
    let repo = TempRepo::new("secrets");
    repo.init();
    repo.write("id_rsa", b"not-a-real-key");
    let out = repo.run(&["add", "id_rsa"]);
    assert!(out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("secret"), "{err}");
    assert!(repo.run_ok(&["status"]).contains("id_rsa"));
}

#[test]
fn members_upgrade_registers_pq_key_once() {
    let repo = TempRepo::new("pq-upgrade");
    repo.init();
    repo.run_ok(&["members", "init"]);
    // identity is v2 from the start, so the upgrade can run
    assert!(repo.run_ok(&["members", "upgrade"]).contains("Registered"));
    // a second key for the same member is refused
    assert!(repo.run_err(&["members", "upgrade"]).contains("already has a PQ key"));
    repo.run_ok(&["status"]);
}

#[test]
fn hybrid_commits_report_whether_the_pq_key_is_registered() {
    let repo = TempRepo::new("hybrid-commit");
    repo.init();
    repo.write("a.txt", b"a");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "before membership"]);
    let first = branch_tip(&repo, "main");
    let unbound = repo.run_ok(&["verify", &first]);
    assert!(unbound.contains("NOT registered"), "{unbound}");

    repo.run_ok(&["members", "init"]);
    repo.run_ok(&["members", "upgrade"]);
    repo.write("b.txt", b"b");
    repo.run_ok(&["add", "b.txt"]);
    repo.run_ok(&["commit", "-m", "after membership"]);
    let second = branch_tip(&repo, "main");
    let bound = repo.run_ok(&["verify", &second]);
    assert!(bound.contains("key registered in the member list"), "{bound}");
}

#[test]
fn hybrid_member_change_is_signed_by_registered_gates() {
    let host = TempRepo::new("hybrid-change-host");
    let other = TempRepo::new("hybrid-change-other");
    host.init();
    other.init();
    host.run_ok(&["members", "init"]);
    let key = |r: &TempRepo| r.run_ok(&["whoami"]).trim().to_string();
    host.run_ok(&["members", "upgrade"]);

    let draft = host.path().join("hybrid-change.txt");
    let draft = draft.to_str().expect("utf-8 path");
    host.run_ok(&["members", "propose", "--add", &key(&other), "-o", draft]);
    // the host registered its PQ key, so it can sign the hybrid draft
    host.run_ok(&["members", "sign", draft]);
    host.run_ok(&["members", "apply", draft]);
    assert!(host.run_ok(&["members", "show"]).contains("two Gates"));
    // a replay is refused
    host.run_err(&["members", "apply", draft]);
}

#[test]
fn unregistered_identity_cannot_sign_a_hybrid_draft() {
    let host = TempRepo::new("hybrid-draft-host");
    let outsider = TempRepo::new("hybrid-draft-outsider");
    host.init();
    outsider.init();
    host.run_ok(&["members", "init"]);
    host.run_ok(&["members", "upgrade"]);
    let draft = host.path().join("hybrid-draft.txt");
    let draft = draft.to_str().expect("utf-8 path").to_string();
    let other_key = outsider.run_ok(&["whoami"]).trim().to_string();
    host.run_ok(&["members", "propose", "--add", &other_key, "-o", &draft]);
    // the outsider has no member list and no registered key
    outsider.run_err(&["members", "sign", &draft]);
}

#[test]
fn key_rotation_keeps_old_commits_verifiable() {
    let repo = TempRepo::new("rotate");
    repo.init();
    repo.run_ok(&["members", "init"]);
    repo.run_ok(&["members", "upgrade"]);
    repo.write("a.txt", b"a");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "before rotation"]);
    let before = branch_tip(&repo, "main");
    // commit and rotation times have one-second resolution; keep them apart
    std::thread::sleep(std::time::Duration::from_millis(1100));

    let draft = repo.path().join("rotate.txt");
    let draft = draft.to_str().expect("utf-8 path").to_string();
    repo.run_ok(&["members", "rotate", "-o", &draft]);
    repo.run_ok(&["members", "sign", &draft]);
    let applied = repo.run_ok(&["members", "apply", &draft]);
    assert!(applied.contains("rotated ML-DSA-65 key"), "{applied}");

    repo.write("b.txt", b"b");
    repo.run_ok(&["add", "b.txt"]);
    repo.run_ok(&["commit", "-m", "after rotation"]);
    let after = branch_tip(&repo, "main");
    assert!(repo.run_ok(&["verify", &before]).contains("key registered"));
    assert!(repo.run_ok(&["verify", &after]).contains("key registered"));
}

#[test]
fn migrate_upgrades_format_1() {
    let repo = TempRepo::new("migrate");
    repo.init();
    fs::write(repo.path().join(".protovcs/format"), "1\n").unwrap();
    assert!(repo.run_err(&["status"]).contains("migrate"));
    repo.run_ok(&["migrate"]);
    repo.run_ok(&["status"]);
}

#[test]
fn migrate_upgrades_format_2_to_3_and_keeps_history() {
    let repo = TempRepo::new("migrate-3");
    repo.init();
    repo.write("a.txt", b"a");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "base"]);
    let log_before = repo.run_ok(&["log"]);
    fs::write(repo.path().join(".protovcs/format"), "2\n").unwrap();
    assert!(repo.run_err(&["status"]).contains("migrate"));
    repo.run_ok(&["migrate"]);
    assert_eq!(fs::read_to_string(repo.path().join(".protovcs/format")).unwrap(), "3\n");
    assert_eq!(repo.run_ok(&["log"]), log_before);
    assert!(repo.run_ok(&["migrate"]).contains("format 3"));
}

#[test]
fn branch_delete_rename_and_hierarchical_names() {
    let repo = TempRepo::new("branch-mgmt");
    repo.init();
    repo.write("a.txt", b"a");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "base"]);
    repo.run_ok(&["branch", "feature/foo"]);
    assert!(repo.run_ok(&["branch"]).contains("feature/foo"));
    repo.run_err(&["branch", "CON"]);
    repo.run_ok(&["branch", "-m", "feature/foo", "feature/bar"]);
    assert!(repo.run_ok(&["branch"]).contains("feature/bar"));
    repo.run_ok(&["checkout", "feature/bar"]);
    repo.write("a.txt", b"b");
    repo.run_ok(&["add", "a.txt"]);
    repo.run_ok(&["commit", "-m", "more"]);
    repo.run_ok(&["checkout", "main"]);
    repo.run_err(&["branch", "-d", "feature/bar"]);
    repo.run_ok(&["branch", "-D", "feature/bar"]);
    assert!(!repo.run_ok(&["branch"]).contains("feature/bar"));
}

#[test]
fn config_list_unset_and_named_remotes() {
    let repo = TempRepo::new("config-remote");
    repo.init();
    repo.run_ok(&["config", "--list"]);
    repo.run_ok(&["remote", "add", "backup", "http://127.0.0.1:9"]);
    let listed = repo.run_ok(&["remote", "list"]);
    assert!(listed.contains("backup"), "{listed}");
    repo.run_ok(&["remote", "remove", "backup"]);
    repo.run_ok(&["config", "--unset", "user.email"]);
    repo.run_err(&["config", "user.email"]);
}

#[test]
fn import_git_records_a_hash_mapping() {
    // Complete history from https://github.com/Moises141/neuralese-rosetta_stone
    let bundle = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("neuralese-rosetta_stone.bundle");
    let git = TempRepo::new("git-src");
    let clone_dir = git.path().join("repo");
    let clone = Command::new("git")
        .args([
            "clone",
            bundle.to_str().expect("utf-8 bundle path"),
            clone_dir.to_str().expect("utf-8 clone path"),
        ])
        .output()
        .expect("git");
    assert!(
        clone.status.success(),
        "git clone failed: {}",
        String::from_utf8_lossy(&clone.stderr)
    );

    let proto = TempRepo::new("git-dst");
    proto.init();
    proto.run_ok(&[
        "import-git",
        clone_dir.to_str().expect("utf-8 path"),
    ]);
    assert!(
        proto.path().join("README.md").is_file(),
        "imported tree should contain README.md"
    );
    assert!(
        proto
            .path()
            .join("neuralese-rosetta-base")
            .join("Cargo.toml")
            .is_file(),
        "imported tree should contain the crate manifest"
    );
    let map = String::from_utf8(proto.read(".protovcs/git-map")).unwrap();
    assert_eq!(map.lines().filter(|line| !line.is_empty()).count(), 3, "{map}");
    proto.run_ok(&["log", "--oneline"]);
}

#[test]
fn large_file_stages_without_error() {
    let repo = TempRepo::new("stream-blob");
    repo.init();
    repo.write("big.bin", &vec![7u8; 256 * 1024]);
    repo.run_ok(&["add", "big.bin"]);
    repo.run_ok(&["commit", "-m", "big"]);
    repo.run_ok(&["status"]);
}

#[test]
fn imported_git_authors_are_not_tied_to_the_importers_key() {
    let source = TempRepo::new("git-source");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(source.path())
            .args(["-c", "user.name=Original Author", "-c", "user.email=original@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .expect("run git");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    git(&["init", "-q"]);
    source.write("a.txt", b"hello");
    git(&["add", "a.txt"]);
    git(&["commit", "-qm", "first"]);

    let repo = TempRepo::new("git-import");
    repo.init();
    let from = source.path().display().to_string();
    repo.run_ok(&["import-git", &from]);
    let tip = String::from_utf8(repo.read(".protovcs/refs/heads/main")).expect("utf8");
    let report = repo.run_ok(&["verify", tip.trim(), "--json"]);
    let report: serde_json::Value = serde_json::from_str(&report).expect("json");
    assert_eq!(report["valid"], true);
    assert_eq!(report["author_proven"], false);
}
