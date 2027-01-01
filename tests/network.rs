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
    serve_with(repo, &[])
}

fn serve_with(repo: &TempRepo, extra: &[&str]) -> Server {
    use std::io::{BufRead, BufReader};
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_proto"))
        .args(["serve", "0"])
        .args(extra)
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
    other.run_ok(&["pull"]);
    other.run_ok(&["remote", "list"]);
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

fn http_post(url: &str, path: &str, body: &str) -> String {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let addr = url.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).expect("connect");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write");
    let mut buf = String::new();
    stream.read_to_string(&mut buf).expect("read");
    buf
}

#[test]
fn malformed_vote_payloads_are_rejected() {
    let (host, _) = community("bad-vote");
    let server = serve(&host);
    let reply = http_post(&server.url, "/votes", "{not json");
    assert!(
        reply.contains("400") || reply.contains("422") || reply.contains("415"),
        "{reply}"
    );
}

#[test]
fn concurrent_votes_from_two_clones_are_recorded() {
    let (host, root_id) = community("concurrent-votes");
    let server = serve(&host);
    let a = clone("vote-a", &server.url, &root_id);
    let b = clone("vote-b", &server.url, &root_id);
    commit_file(&a, "c.txt", "feature");
    a.run_ok(&["push"]);
    let tip = tip_of(&a);
    a.run_ok(&["proposal", "fetch", &tip]);
    a.run_ok(&["proposal", "vote", &tip, "--remote", "--comment", "from a"]);
    b.run_ok(&["proposal", "fetch", &tip]);
    b.run_ok(&["proposal", "vote", &tip, "--remote", "--comment", "from b"]);
    let shown = host.run_ok(&["proposal", "show", &tip]);
    assert!(shown.contains("from a") && shown.contains("from b"), "{shown}");
}

#[test]
fn plain_http_on_a_public_address_needs_permission() {
    let (host, _) = community("allow-http");
    let err = host.run_err(&["serve", "0", "--bind", "0.0.0.0"]);
    assert!(err.contains("--allow-http"), "{err}");
    let _server = serve_with(&host, &["--bind", "0.0.0.0", "--allow-http"]);
}

#[test]
fn bad_tls_settings_stop_startup() {
    let (host, _) = community("bad-tls");
    host.run_err(&["serve", "0", "--tls-cert", "a.pem"]);
    host.run_err(&["serve", "0", "--tls-key", "a.pem"]);
    let err = host.run_err(&["serve", "0", "--tls-cert", "a.pem", "--tls-key", "b.pem"]);
    assert!(err.contains("Could not load TLS certificate"), "{err}");
}

// Only here can the client be told to trust a test CA, through SSL_CERT_FILE.
#[cfg(all(unix, not(target_os = "macos")))]
mod https {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use std::sync::Arc;

    /// Write a test CA and a `localhost` certificate it signed into `dir`.
    fn certificates(dir: &TempRepo) -> (rcgen::Certificate, rcgen::Certificate, rcgen::KeyPair) {
        let ca_key = rcgen::KeyPair::generate().expect("ca key");
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("ca params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = params.self_signed(&ca_key).expect("ca");
        let issuer = rcgen::Issuer::new(params, ca_key);
        let key = rcgen::KeyPair::generate().expect("key");
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("params")
            .signed_by(&key, &issuer)
            .expect("leaf");
        dir.write("ca.pem", ca.pem().as_bytes());
        dir.write("leaf.pem", leaf.pem().as_bytes());
        dir.write("leaf.key", key.serialize_pem().as_bytes());
        (ca, leaf, key)
    }

    fn client(dir: &TempRepo, ca: &str, args: &[&str]) -> Output {
        Command::new(BIN)
            .current_dir(dir.path())
            .env("SSL_CERT_FILE", ca)
            .env("NO_PROXY", "localhost,127.0.0.1")
            .args(args)
            .output()
            .expect("run client")
    }

    fn ok(out: Output) {
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn https_clone_push_vote_and_merge() {
        let (host, root_id) = community("tls-host");
        let certs = TempRepo::new("tls-certs");
        certificates(&certs);
        let path = |name: &str| certs.path().join(name).display().to_string();
        let server = serve_with(&host, &["--tls-cert", &path("leaf.pem"), "--tls-key", &path("leaf.key")]);
        assert!(server.url.starts_with("https://"), "{}", server.url);
        let url = server.url.replace("127.0.0.1", "localhost");
        let ca = path("ca.pem");

        // A client that stalls in the handshake must not block the others.
        let address = server.url.trim_start_matches("https://");
        let _stalled = std::net::TcpStream::connect(address).expect("connect");

        let dev = TempRepo::new("tls-dev");
        ok(client(&dev, &ca, &["clone", &url, ".", "--trust", &root_id]));
        dev.run_ok(&["config", "user.name", "Dev"]);
        dev.run_ok(&["config", "user.email", "dev@example.com"]);
        std::fs::copy(
            host.path().join(".protovcs/identity.key"),
            dev.path().join(".protovcs/identity.key"),
        )
        .expect("copy key");
        commit_file(&dev, "b.txt", "over tls");
        let tip = tip_of(&dev);
        ok(client(&dev, &ca, &["push"]));
        ok(client(&dev, &ca, &["proposal", "fetch", &tip]));
        ok(client(&dev, &ca, &["proposal", "vote", &tip, "--remote"]));
        ok(client(&dev, &ca, &["proposal", "merge", &tip, "--remote"]));
        assert_eq!(tip_of(&host), tip);

        // Wrong name, then an authority the client does not know.
        let other = TempRepo::new("tls-refused");
        let by_ip = client(&other, &ca, &["clone", &server.url, "a", "--trust", &root_id]);
        assert!(!by_ip.status.success());
        let strange = TempRepo::new("tls-strange-ca");
        certificates(&strange);
        let wrong = strange.path().join("ca.pem").display().to_string();
        let unknown = client(&other, &wrong, &["clone", &url, "b", "--trust", &root_id]);
        assert!(!unknown.status.success());
    }

    const HYBRID: rustls::NamedGroup = rustls::NamedGroup::X25519MLKEM768;

    #[test]
    fn server_agrees_a_post_quantum_hybrid_key_exchange() {
        let (host, _) = community("pq-server");
        let certs = TempRepo::new("pq-server-certs");
        let (ca, _, _) = certificates(&certs);
        let path = |name: &str| certs.path().join(name).display().to_string();
        let server = serve_with(&host, &["--tls-cert", &path("leaf.pem"), "--tls-key", &path("leaf.key")]);

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).expect("root");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("localhost").expect("name");
        let mut tls = rustls::ClientConnection::new(Arc::new(config), name).expect("tls");
        let mut socket = std::net::TcpStream::connect(server.url.trim_start_matches("https://"))
            .expect("connect");
        while tls.is_handshaking() {
            tls.complete_io(&mut socket).expect("handshake");
        }
        let group = tls.negotiated_key_exchange_group().expect("group").name();
        assert_eq!(group, HYBRID);
    }

    #[test]
    fn client_agrees_a_post_quantum_hybrid_key_exchange() {
        let certs = TempRepo::new("pq-client-certs");
        let (_, leaf, key) = certificates(&certs);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key)
            .expect("config");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let accept = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            let mut tls = rustls::ServerConnection::new(Arc::new(config)).expect("tls");
            while tls.is_handshaking() {
                tls.complete_io(&mut socket).expect("handshake");
            }
            tls.negotiated_key_exchange_group().expect("group").name()
        });
        let dev = TempRepo::new("pq-client");
        let ca = certs.path().join("ca.pem").display().to_string();
        let url = format!("https://localhost:{port}");
        // The fake server drops the connection, so the clone itself fails.
        client(&dev, &ca, &["clone", &url, ".", "--trust", &"0".repeat(64)]);
        assert_eq!(accept.join().expect("server"), HYBRID);
    }
}
