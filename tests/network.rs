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

/// A running `serve` process, stopped when dropped.
struct Server {
    child: std::process::Child,
    url: String,
    /// Kept open so the server can go on printing.
    _output: std::io::BufReader<std::process::ChildStdout>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn serve(repo: &TempRepo) -> Server {
    use std::io::{BufRead, BufReader};
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_ProtoVCS"))
        .args(["serve", "0"])
        .current_dir(repo.path())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("failed to start server");
    let mut line = String::new();
    let mut output = BufReader::new(child.stdout.take().expect("stdout"));
    output
        .read_line(&mut line)
        .expect("server address");
    let url = line.trim().rsplit(' ').next().expect("url").to_string();
    Server {
        child,
        url,
        _output: output,
    }
}

/// A community with an approved first commit. Returns it and its root ID.
fn community(name: &str) -> (TempRepo, String) {
    let host = TempRepo::new(name);
    host.init();
    let out = host.run_ok(&["members", "init"]);
    let root_id = out
        .lines()
        .find_map(|l| l.strip_prefix("Trusted root: "))
        .expect("root id")
        .to_string();
    commit_file(&host, "a.txt", "base");
    let tip = tip_of(&host);
    host.run_ok(&["proposal", "create"]);
    host.run_ok(&["proposal", "vote", &tip]);
    host.run_ok(&["proposal", "merge", &tip]);
    (host, root_id)
}

fn commit_file(repo: &TempRepo, file: &str, text: &str) {
    repo.write(file, text.as_bytes());
    repo.run_ok(&["add", file]);
    repo.run_ok(&["commit", "-m", text]);
}

fn tip_of(repo: &TempRepo) -> String {
    String::from_utf8_lossy(&repo.read(".protovcs/refs/heads/main"))
        .trim()
        .to_string()
}

/// Clone into a subfolder of a fresh temporary directory.
fn clone(name: &str, url: &str, root_id: &str) -> TempRepo {
    let repo = TempRepo::new(name);
    repo.run_ok(&["clone", url, ".", "--trust", root_id]);
    repo.run_ok(&["config", "user.name", name]);
    repo.run_ok(&["config", "user.email", "dev@example.com"]);
    repo
}

#[test]
fn clone_push_vote_merge_and_pull() {
    let (host, root_id) = community("net-host");
    let server = serve(&host);
    let dev = clone("net-dev", &server.url, &root_id);
    let other = clone("net-other", &server.url, &root_id);
    assert_eq!(dev.read("a.txt"), b"base");
    dev.run_ok(&["proposal", "verify"]);

    commit_file(&dev, "b.txt", "feature");
    let tip = tip_of(&dev);
    let base = tip_of(&host);
    dev.run_ok(&["push"]);
    assert_eq!(tip_of(&host), base, "a push must not move main");
    assert!(other.run_ok(&["proposal", "list", "--remote"]).contains("feature"));

    // A community vote is recorded but not counted, and cannot merge.
    other.run_ok(&["proposal", "fetch", &tip[..8]]);
    assert!(other
        .run_ok(&["proposal", "vote", &tip[..8], "--remote"])
        .contains("not counted"));
    assert!(other
        .run_err(&["proposal", "merge", &tip[..8], "--remote"])
        .contains("Only a Gate"));

    // The Gate reviews from their own clone, holding the Host key.
    let gate = clone("net-gate", &server.url, &root_id);
    std::fs::copy(
        host.path().join(".protovcs/identity.key"),
        gate.path().join(".protovcs/identity.key"),
    )
    .expect("copy key");
    assert!(gate
        .run_err(&["proposal", "merge", &tip[..8], "--remote"])
        .contains("approvals"));
    gate.run_ok(&["proposal", "fetch", &tip[..8]]);
    assert!(gate.run_ok(&["proposal", "show", &tip[..8]]).contains("added    b.txt"));
    assert!(gate
        .run_ok(&["proposal", "vote", &tip[..8], "--remote"])
        .contains("binding"));
    gate.run_ok(&["proposal", "merge", &tip[..8], "--remote"]);
    assert_eq!(tip_of(&host), tip);
    assert_eq!(tip_of(&gate), tip);

    other.run_ok(&["pull"]);
    assert_eq!(other.read("b.txt"), b"feature");
    assert!(other.run_ok(&["proposal", "verify"]).contains("2 approved"));
}

#[test]
fn clone_refuses_the_wrong_root() {
    let (host, _) = community("wrong-root");
    let server = serve(&host);
    let dev = TempRepo::new("wrong-root-dev");
    let err = dev.run_err(&["clone", &server.url, ".", "--trust", &"0".repeat(64)]);
    assert!(err.contains("trusted root"), "{err}");
    assert!(!dev.path().join(".protovcs").exists());
}

#[test]
fn each_key_has_a_limited_number_of_open_proposals() {
    let (host, root_id) = community("limits");
    let server = serve(&host);
    let dev = clone("limits-dev", &server.url, &root_id);
    for n in 0..5 {
        commit_file(&dev, "a.txt", &format!("change {n}"));
        dev.run_ok(&["push"]);
    }
    commit_file(&dev, "a.txt", "one too many");
    assert!(dev.run_err(&["push"]).contains("open proposals"));

    // Dropping one frees a place.
    let listed = host.run_ok(&["proposal", "list"]);
    let open = listed
        .lines()
        .find(|l| l.ends_with("change 0"))
        .expect("listed");
    host.run_ok(&["proposal", "drop", &open[..8]]);
    dev.run_ok(&["push"]);
}

#[test]
fn pull_keeps_local_commits_and_follows_a_fork_only_when_trusted() {
    let (host, root_id) = community("fork-net");
    let server = serve(&host);
    let dev = clone("fork-net-dev", &server.url, &root_id);
    commit_file(&dev, "mine.txt", "local work");
    let local = tip_of(&dev);

    let out = host.run_ok(&["members", "fork", "--reason", "new keys"]);
    let new_root = out
        .lines()
        .find_map(|l| l.strip_prefix("New trusted root: "))
        .expect("new root")
        .to_string();
    assert!(dev.run_err(&["pull"]).contains("trusted root"));
    dev.run_ok(&["pull", "--trust", &new_root]);
    assert_eq!(tip_of(&dev), local);
}
