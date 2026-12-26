use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_ProtoVCS");
static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temporary directory that cleans up even on panic.
struct TempNode {
    path: PathBuf,
}

impl TempNode {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "protovcs-net-it-{}-{}-{}",
            label,
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("failed to create temp node dir");
        let node = Self { path: dir };
        node.run_ok(&["init"]);
        node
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
            "expected `proto {:?}` to fail, but it succeeded\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn write(&self, rel: &str, contents: &[u8]) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("failed to create parent dirs");
        }
        fs::write(&full, contents).expect("failed to write test file");
        full
    }

    fn load_signing_key(&self) -> SigningKey {
        let key_bytes = fs::read(self.path.join(".protovcs/identity.key"))
            .expect("expected identity.key to exist");
        let arr: [u8; 32] = key_bytes.try_into().expect("identity.key must be 32 bytes");
        SigningKey::from_bytes(&arr)
    }

    /// Starts `proto serve` with retry on ephemeral-port collision and verifies
    /// application-level readiness via `GET /handshake`.
    fn start_server(&self) -> RunningServer {
        let mut last_err = String::new();
        for _ in 0..5 {
            let port = pick_free_port();
            let mut child = Command::new(BIN)
                .current_dir(&self.path)
                .args(["serve", &port.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("failed to spawn proto serve");

            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(5) {
                if let Ok(Some(status)) = child.try_wait() {
                    last_err = format!("server exited early with status {:?} on port {}", status, port);
                    break;
                }
                if let Ok((code, body)) = raw_http(port, "GET", "/handshake", None) {
                    if code == 200 && body.starts_with("CHALLENGE:") {
                        return RunningServer { child, port };
                    }
                }
                thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("ProtoVCS server failed to become ready: {}", last_err);
    }
}

impl Drop for TempNode {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct RunningServer {
    child: Child,
    port: u16,
}

impl RunningServer {
    fn addr(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn wait_exit(&mut self, timeout: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if let Ok(Some(_)) = self.child.try_wait() {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind ephemeral port");
    listener.local_addr().unwrap().port()
}

/// Minimal synchronous HTTP/1.1 client over std::net::TcpStream (zero extra dependencies).
fn raw_http(
    port: u16,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let body = json_body.unwrap_or("");
    let req = if json_body.is_some() {
        format!(
            "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            method, path, port, body.len(), body
        )
    } else {
        format!(
            "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            method, path, port
        )
    };

    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    let (head, resp_body) = resp.split_once("\r\n\r\n").unwrap_or((resp.as_str(), ""));
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status_code, resp_body.to_string()))
}

/// Sends a raw binary HTTP/1.1 request with custom headers.
fn raw_http_binary(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        method,
        path,
        port,
        body.len()
    );
    for (name, value) in headers {
        req.push_str(&format!("{}: {}\r\n", name, value));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    let (head, resp_body) = resp.split_once("\r\n\r\n").unwrap_or((resp.as_str(), ""));
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status_code, resp_body.to_string()))
}

fn send_signed_binary_push(
    port: u16,
    key: &SigningKey,
    filename: &str,
    content: &[u8],
) -> std::io::Result<(u16, String)> {
    let nonce = fetch_challenge(port);
    let pub_key = hex::encode(key.verifying_key().to_bytes());
    let content_hash = hex::encode(Sha256::digest(content));
    let sig_hex = hex::encode(
        key.sign(&push_signing_bytes(&nonce, filename, &content_hash))
            .to_bytes(),
    );

    let headers = [
        ("x-protovcs-pubkey", pub_key.as_str()),
        ("x-protovcs-content-hash", content_hash.as_str()),
        ("x-protovcs-nonce", nonce.as_str()),
        ("x-protovcs-signature", sig_hex.as_str()),
    ];
    raw_http_binary(port, "POST", "/push", &headers, &push_body(filename, content))
}

fn push_body(filename: &str, content: &[u8]) -> Vec<u8> {
    let mut body = (filename.len() as u16).to_be_bytes().to_vec();
    body.extend_from_slice(filename.as_bytes());
    body.extend_from_slice(content);
    body
}

fn fetch_challenge(port: u16) -> String {
    let (code, body) = raw_http(port, "GET", "/handshake", None).expect("handshake request failed");
    assert_eq!(code, 200, "unexpected handshake status {}: {}", code, body);
    body.strip_prefix("CHALLENGE:")
        .expect("handshake response missing CHALLENGE: prefix")
        .trim()
        .to_string()
}

fn push_signing_bytes(nonce_hex: &str, filename: &str, content_hash: &str) -> Vec<u8> {
    format!("PROTOVCS:PUSH:v1|{nonce_hex}|{filename}|{content_hash}").into_bytes()
}

fn join_signing_bytes(nonce_hex: &str, pub_key: &str) -> Vec<u8> {
    format!("PROTOVCS:JOIN:v1|{nonce_hex}|{pub_key}").into_bytes()
}

#[test]
fn push_rejected_without_remote_push_permission() {
    let host = TempNode::new("push-no-perm-host");
    let peer = TempNode::new("push-no-perm-peer");
    let server = host.start_server();
    let addr = server.addr();

    let join_text = peer.run_ok(&["join", &addr]);
    assert!(join_text.contains("Accepted"), "join output: {}", join_text);

    let file = peer.write("secret.txt", b"should not arrive");
    let push_err = peer.run_err(&["push", file.to_str().unwrap(), &addr]);
    assert!(
        push_err.contains("Remote push not allowed"),
        "unexpected push error: {}",
        push_err
    );
    assert!(!host.path().join("received/secret.txt").exists());
}

#[test]
fn push_rejected_for_non_registered_sender() {
    let host = TempNode::new("push-unreg-host");
    let outsider = TempNode::new("push-unreg-outsider");
    let server = host.start_server();
    let addr = server.addr();

    let perm_out = host.run_ok(&["permissions", "--allow-push", "true", "--address", &addr]);
    assert!(perm_out.contains("Permissions updated"));

    let file = outsider.write("intruder.txt", b"hello");
    let push_err = outsider.run_err(&["push", file.to_str().unwrap(), &addr]);
    assert!(
        push_err.contains("Sender not registered"),
        "unexpected push error: {}",
        push_err
    );
    assert!(!host.path().join("received/intruder.txt").exists());
}

#[test]
fn authorized_push_succeeds_and_writes_file() {
    let host = TempNode::new("push-auth-host");
    let peer = TempNode::new("push-auth-peer");
    let server = host.start_server();
    let addr = server.addr();

    host.run_ok(&["permissions", "--allow-push", "true", "--address", &addr]);
    let join_text = peer.run_ok(&["join", &addr]);
    assert!(join_text.contains("Accepted"), "join output: {}", join_text);

    let payload = b"verified decentralized payload";
    let file = peer.write("payload.txt", payload);
    let push_out = peer.run_ok(&["push", file.to_str().unwrap(), &addr]);
    assert!(push_out.contains("File pushed successfully!"));

    let peer_pub = peer.run_ok(&["whoami"]).trim().to_string();
    let received = host.path().join("received").join(&peer_pub).join("payload.txt");
    assert!(received.exists(), "expected received file at {:?}", received);
    assert_eq!(fs::read(received).unwrap(), payload);
}

#[test]
fn push_tamper_rejected_and_not_written() {
    let host = TempNode::new("push-tamper-host");
    let peer = TempNode::new("push-tamper-peer");
    let server = host.start_server();
    let addr = server.addr();

    host.run_ok(&["permissions", "--allow-push", "true", "--address", &addr]);
    let join_text = peer.run_ok(&["join", &addr]);
    assert!(join_text.contains("Accepted"), "join output: {}", join_text);

    let file = peer.write("clean.txt", b"original signed content");
    let push_err = peer.run_err(&["push", file.to_str().unwrap(), &addr, "--tamper"]);
    assert!(
        push_err.contains("hash mismatch") || push_err.contains("tampering"),
        "unexpected tamper error: {}",
        push_err
    );
    assert!(!host.path().join("received/clean.txt").exists());
}

#[test]
fn push_keeps_non_ascii_and_spaced_names() {
    let host = TempNode::new("push-names-host");
    let peer = TempNode::new("push-names-peer");
    let server = host.start_server();
    let addr = server.addr();

    host.run_ok(&["permissions", "--allow-push", "true", "--address", &addr]);
    peer.run_ok(&["join", &addr]);
    let peer_pub = hex::encode(peer.load_signing_key().verifying_key().to_bytes());
    let dir = host.path().join("received").join(peer_pub);

    let long = "n".repeat(250);
    for name in ["résumé.txt", "日本語.md", "100%.txt", "a b.txt", "a_b.txt", &long] {
        let file = peer.write(name, name.as_bytes());
        peer.run_ok(&["push", file.to_str().unwrap(), &addr]);
        assert_eq!(std::fs::read(dir.join(name)).unwrap(), name.as_bytes());
    }
}

#[test]
fn push_forged_signature_rejected() {
    let host = TempNode::new("push-forged-host");
    let peer = TempNode::new("push-forged-peer");
    let server = host.start_server();
    let addr = server.addr();

    host.run_ok(&["permissions", "--allow-push", "true", "--address", &addr]);
    peer.run_ok(&["join", &addr]);

    // Claim peer's registered pubkey, but sign with an attacker key.
    let peer_key = peer.load_signing_key();
    let peer_pub = hex::encode(peer_key.verifying_key().to_bytes());
    let attacker_key = SigningKey::from_bytes(&[99u8; 32]);
    let content = b"forged message";
    let content_hash = hex::encode(Sha256::digest(content));
    let nonce = fetch_challenge(server.port);
    let forged_sig = hex::encode(
        attacker_key
            .sign(&push_signing_bytes(&nonce, "forged.txt", &content_hash))
            .to_bytes(),
    );

    let headers = [
        ("x-protovcs-pubkey", peer_pub.as_str()),
        ("x-protovcs-content-hash", content_hash.as_str()),
        ("x-protovcs-nonce", nonce.as_str()),
        ("x-protovcs-signature", forged_sig.as_str()),
    ];

    let (code, body) =
        raw_http_binary(
            server.port,
            "POST",
            "/push",
            &headers,
            &push_body("forged.txt", content),
        )
        .unwrap();
    assert_eq!(code, 401, "expected 401 Unauthorized, got {}: {}", code, body);
    assert!(!host.path().join("received/forged.txt").exists());
    assert!(!host
        .path()
        .join("received")
        .join(&peer_pub)
        .join("forged.txt")
        .exists());
}

#[test]
fn push_path_traversal_does_not_escape_received_dir() {
    let host = TempNode::new("push-traversal-host");
    let peer = TempNode::new("push-traversal-peer");
    let server = host.start_server();
    let addr = server.addr();

    host.run_ok(&["permissions", "--allow-push", "true", "--address", &addr]);
    peer.run_ok(&["join", &addr]);

    let peer_key = peer.load_signing_key();
    let (code, body) = send_signed_binary_push(
        server.port,
        &peer_key,
        "../../escaped.txt",
        b"escape attempt",
    )
    .unwrap();

    assert_eq!(code, 400, "expected rejection, got {}: {}", code, body);
    assert!(!host.path().join("escaped.txt").exists());
    if let Some(parent) = host.path().parent() {
        assert!(!parent.join("escaped.txt").exists());
    }
}

#[test]
fn join_replay_nonce_rejected() {
    let host = TempNode::new("join-replay-host");
    let peer = TempNode::new("join-replay-peer");
    let server = host.start_server();

    peer.run_ok(&["whoami"]); // ensure identity.key exists
    let peer_key = peer.load_signing_key();
    let nonce = fetch_challenge(server.port);
    let peer_pub = hex::encode(peer_key.verifying_key().to_bytes());
    let sig_hex = hex::encode(peer_key.sign(&join_signing_bytes(&nonce, &peer_pub)).to_bytes());

    let join_json = serde_json::json!({
        "info": {
            "pub_key": peer_pub,
            "role": "Member",
            "address": "127.0.0.1",
            "permissions": {
                "allow_read": false,
                "allow_write": false,
                "allow_remote_push": false
            }
        },
        "sig_hex": sig_hex,
        "nonce_hex": nonce
    })
    .to_string();

    let (code1, body1) = raw_http(server.port, "POST", "/join", Some(&join_json)).unwrap();
    assert_eq!(code1, 200, "first join failed: {}", body1);
    assert!(body1.contains("Accepted"), "unexpected first join body: {}", body1);

    let (code2, body2) = raw_http(server.port, "POST", "/join", Some(&join_json)).unwrap();
    assert_eq!(code2, 401, "replayed join must be unauthorized, got {}: {}", code2, body2);
    assert!(
        body2.contains("Invalid or reused handshake challenge"),
        "expected replay rejection, got: {}",
        body2
    );
}

#[test]
fn concurrent_authorized_pushes_succeed_without_corruption() {
    let host = TempNode::new("push-concurrent-host");
    let peer = TempNode::new("push-concurrent-peer");
    let server = host.start_server();
    let addr = server.addr();

    host.run_ok(&["permissions", "--allow-push", "true", "--address", &addr]);
    peer.run_ok(&["join", &addr]);

    let peer_key = peer.load_signing_key();
    let port = server.port;

    let handles: Vec<_> = (0..4)
        .map(|i| {
            let key_bytes = peer_key.to_bytes();
            thread::spawn(move || {
                let key = SigningKey::from_bytes(&key_bytes);
                let name = format!("file_{}.txt", i);
                let content = format!("concurrent-payload-{}", i).into_bytes();
                let (code, body) = send_signed_binary_push(port, &key, &name, &content).unwrap();
                assert_eq!(code, 200, "push {} failed: {}", i, body);
                (name, content)
            })
        })
        .collect();

    let peer_pub = hex::encode(peer_key.verifying_key().to_bytes());
    for h in handles {
        let (name, expected) = h.join().unwrap();
        let actual = fs::read(host.path().join("received").join(&peer_pub).join(&name)).unwrap();
        assert_eq!(actual, expected, "corrupted file {}", name);
    }
}

#[test]
fn oversized_push_payload_is_rejected() {
    let host = TempNode::new("push-oversize-host");
    let server = host.start_server();

    // Send a Content-Length header larger than the 16 MiB server limit.
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let fake_len = 17 * 1024 * 1024;
    let req = format!(
        "POST /push HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{{",
        server.port, fake_len
    );
    let _ = stream.write_all(req.as_bytes());
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("");
    assert_ne!(status, "200", "oversized payload must not succeed: {}", resp);
}

#[test]
fn member_cannot_modify_permissions_or_shutdown_host() {
    let host = TempNode::new("member-auth-host");
    let member = TempNode::new("member-auth-peer");
    let server = host.start_server();
    let addr = server.addr();

    let join_text = member.run_ok(&["join", &addr]);
    assert!(
        join_text.contains("Joined as Member"),
        "first remote joiner must be Member when server is Host, got: {}",
        join_text
    );

    let perm_text = member.run_err(&[
        "permissions",
        "--allow-push",
        "true",
        "--address",
        &addr,
    ]);
    assert!(
        perm_text.contains("Only the Host"),
        "member must not modify permissions, got: {}",
        perm_text
    );

    let shut_text = member.run_err(&["shutdown", &addr]);
    assert!(
        shut_text.contains("Only the Host"),
        "member must not shut down host, got: {}",
        shut_text
    );
}

#[test]
fn host_shutdown_stops_server_cleanly() {
    let host = TempNode::new("host-shutdown");
    let mut server = host.start_server();
    let addr = server.addr();

    let shut_text = host.run_ok(&["shutdown", &addr]);
    assert!(
        shut_text.contains("shutting down"),
        "unexpected shutdown response: {}",
        shut_text
    );
    assert!(
        server.wait_exit(Duration::from_secs(5)),
        "expected server to exit after host shutdown"
    );
}

#[test]
fn member_permissions_and_shutdown_return_http_403() {
    let host = TempNode::new("http-403-host");
    let member = TempNode::new("http-403-member");
    let server = host.start_server();
    let addr = server.addr();
    member.run_ok(&["join", &addr]);

    let member_key = member.load_signing_key();
    let member_pub = hex::encode(member_key.verifying_key().to_bytes());
    let nonce = fetch_challenge(server.port);
    let perms = serde_json::json!({
        "allow_read": false,
        "allow_write": false,
        "allow_remote_push": true
    });
    let perm_msg = format!(
        "PROTOVCS:PERMISSIONS:v1|{nonce}|{member_pub}|false|false|true"
    );
    let perm_payload = serde_json::json!({
        "requester": member_pub,
        "permissions": perms,
        "nonce_hex": nonce,
        "sig_hex": hex::encode(member_key.sign(perm_msg.as_bytes()).to_bytes()),
    })
    .to_string();
    let (perm_code, perm_body) = raw_http(server.port, "POST", "/permissions", Some(&perm_payload)).unwrap();
    assert_eq!(perm_code, 403, "expected 403, got {perm_code}: {perm_body}");

    let nonce = fetch_challenge(server.port);
    let shut_msg = format!("PROTOVCS:SHUTDOWN:v1|{nonce}|{member_pub}");
    let shut_payload = serde_json::json!({
        "requester": member_pub,
        "nonce_hex": nonce,
        "sig_hex": hex::encode(member_key.sign(shut_msg.as_bytes()).to_bytes()),
    })
    .to_string();
    let (shut_code, shut_body) = raw_http(server.port, "POST", "/shutdown", Some(&shut_payload)).unwrap();
    assert_eq!(shut_code, 403, "expected 403, got {shut_code}: {shut_body}");
}

#[test]
fn permissions_replay_is_rejected() {
    let host = TempNode::new("perm-replay");
    let server = host.start_server();
    host.run_ok(&["whoami"]);
    let host_key = host.load_signing_key();
    let host_pub = hex::encode(host_key.verifying_key().to_bytes());
    let nonce = fetch_challenge(server.port);
    let perm_msg = format!("PROTOVCS:PERMISSIONS:v1|{nonce}|{host_pub}|false|false|true");
    let payload = serde_json::json!({
        "requester": host_pub,
        "permissions": {
            "allow_read": false,
            "allow_write": false,
            "allow_remote_push": true
        },
        "nonce_hex": nonce,
        "sig_hex": hex::encode(host_key.sign(perm_msg.as_bytes()).to_bytes()),
    })
    .to_string();

    let (code1, body1) = raw_http(server.port, "POST", "/permissions", Some(&payload)).unwrap();
    assert_eq!(code1, 200, "first permissions update failed: {body1}");

    let (code2, body2) = raw_http(server.port, "POST", "/permissions", Some(&payload)).unwrap();
    assert_eq!(code2, 401, "replayed permissions must be unauthorized, got {code2}: {body2}");
    assert!(
        body2.contains("Invalid or reused handshake challenge"),
        "expected replay rejection, got: {body2}"
    );
}

#[test]
fn permissions_cli_preserves_unspecified_server_flags() {
    let host = TempNode::new("perm-merge");
    let server = host.start_server();
    let addr = server.addr();
    let host_pub = host.run_ok(&["whoami"]).trim().to_string();

    host.run_ok(&["permissions", "--allow-push", "true", "--address", &addr]);
    host.run_ok(&["permissions", "--allow-read", "true", "--address", &addr]);

    let (code, body) = raw_http(
        server.port,
        "GET",
        &format!("/permissions?pub_key={host_pub}"),
        None,
    )
    .unwrap();
    assert_eq!(code, 200, "permissions query failed: {body}");
    let perms: serde_json::Value = serde_json::from_str(&body).expect("permissions JSON");
    assert_eq!(perms["allow_remote_push"], true);
    assert_eq!(perms["allow_read"], true);
}