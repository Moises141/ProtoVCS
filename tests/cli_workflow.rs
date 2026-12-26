use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_ProtoVCS");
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
