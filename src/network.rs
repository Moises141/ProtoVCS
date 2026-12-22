use anyhow::{Context, Result};
use axum::{
    extract::{DefaultBodyLimit, Json, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use hex;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const CHALLENGE_EXPIRY_SECS: u64 = 60;
const MAX_ACTIVE_CHALLENGES: usize = 10_000;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024; // 16 MiB

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Permissions {
    pub allow_read: bool,
    pub allow_write: bool,
    pub allow_remote_push: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum NodeRole {
    Host,
    Gate,
    Member,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NodeInfo {
    pub pub_key: String,
    pub role: NodeRole,
    pub address: String,
    #[serde(default)]
    pub permissions: Permissions,
}

#[derive(Serialize, Deserialize)]
pub struct JoinPayload {
    pub info: NodeInfo,
    pub sig_hex: String,
    pub nonce_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct PushPayload {
    pub pub_key: String,
    pub filename: String,
    pub content_hex: String,
    pub sig_hex: String,
    pub content_hash: String,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct NetworkRegistry {
    pub nodes: HashMap<String, NodeInfo>,
    pub votes: HashMap<String, HashSet<String>>,
    #[serde(skip)]
    pub challenges: HashMap<String, u64>,
}

impl NetworkRegistry {
    pub fn load(root: &Path) -> Result<Self> {
        let path = root.join(".protovcs/registry.json");
        if !path.exists() {
            return Ok(Self::default());
        }
        let file = fs::File::open(&path)
            .with_context(|| format!("Failed to open registry at {:?}", path))?;
        serde_json::from_reader(file)
            .with_context(|| format!("Corrupt registry JSON at {:?}", path))
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        let path = root.join(".protovcs/registry.json");
        let dir = path
            .parent()
            .expect("registry path always has a parent directory");
        fs::create_dir_all(dir)?;

        let bytes = serde_json::to_vec_pretty(self)?;
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(
            ".registry.json.tmp-{}-{}",
            std::process::id(),
            seq
        ));

        let write_res = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.flush()?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        if let Err(err) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(())
    }

    /// Remove expired handshake challenges so memory stays bounded.
    pub fn prune_expired_challenges(&mut self, now: u64) {
        self.challenges.retain(|_, &mut expiry| expiry > now);
    }
}

pub struct AppState {
    pub root: PathBuf,
    pub registry: RwLock<NetworkRegistry>,
    pub shutdown_tx: tokio::sync::broadcast::Sender<()>,
    pub identity: SigningKey,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn read_registry(state: &AppState) -> RwLockReadGuard<'_, NetworkRegistry> {
    state
        .registry
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_registry(state: &AppState) -> RwLockWriteGuard<'_, NetworkRegistry> {
    state
        .registry
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// --- Identity Management ---

pub fn get_or_create_identity(root: &Path) -> Result<SigningKey> {
    let id_path = root.join(".protovcs/identity.key");

    if id_path.exists() {
        let bytes = fs::read(id_path)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid key length"))?;
        Ok(SigningKey::from_bytes(&array))
    } else {
        let mut rng = StdRng::from_entropy();
        let signing_key = SigningKey::generate(&mut rng);

        if let Some(parent) = id_path.parent() {
            fs::create_dir_all(parent)?;
        }

        fs::write(id_path, signing_key.to_bytes())?;
        Ok(signing_key)
    }
}

// --- Handshake ---

async fn handshake_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let now = now_secs();
    let mut nonce = [0u8; 32];
    rand::thread_rng().fill(&mut nonce);
    let nonce_hex = hex::encode(nonce);
    let expiry = now + CHALLENGE_EXPIRY_SECS;

    let mut registry = write_registry(&state);
    registry.prune_expired_challenges(now);

    if registry.challenges.len() >= MAX_ACTIVE_CHALLENGES {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many pending handshake challenges".to_string(),
        );
    }

    registry.challenges.insert(nonce_hex.clone(), expiry);
    (StatusCode::OK, format!("CHALLENGE:{}", nonce_hex))
}

async fn join_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<JoinPayload>,
) -> Result<String, String> {
    // 1. Verify challenge first (needs write lock)
    {
        let mut registry = write_registry(&state);
        let now = now_secs();

        let check: Result<(), String> = match registry.challenges.remove(&payload.nonce_hex) {
            Some(expiry) if now > expiry => Err("Handshake challenge expired".into()),
            None => Err("Invalid or reused handshake challenge".into()),
            Some(_) => Ok(()),
        };
        registry.prune_expired_challenges(now);
        check?;
    }

    // 2. Verify signature (no lock needed)
    let verifying_key = decode_pubkey(&payload.info.pub_key)?;
    let signature = decode_signature(&payload.sig_hex)?;

    verifying_key
        .verify(payload.nonce_hex.as_bytes(), &signature)
        .map_err(|_| "Signature verification failed".to_string())?;

    // 3. Update registry without trusting client-declared role/permissions or resetting existing nodes
    let mut registry = write_registry(&state);
    let msg = if let Some(existing) = registry.nodes.get_mut(&payload.info.pub_key) {
        existing.address = payload.info.address;
        "Already registered; address updated."
    } else {
        let host_exists = registry.nodes.values().any(|n| n.role == NodeRole::Host);
        let (role, accepted_msg) = if !host_exists {
            (NodeRole::Host, "Accepted: You are the Host.")
        } else {
            (NodeRole::Member, "Accepted: Joined as Member.")
        };

        let mut info = payload.info;
        info.role = role;
        info.permissions = Permissions::default();
        registry.nodes.insert(info.pub_key.clone(), info);
        accepted_msg
    };

    registry.save(&state.root).map_err(|e| e.to_string())?;
    Ok(msg.into())
}

// --- Vote ---

async fn vote_handler(
    State(state): State<Arc<AppState>>,
    Json((candidate, voter, sig_hex)): Json<(String, String, String)>,
) -> Result<String, String> {
    if candidate == voter {
        return Err("Cannot vote for yourself".into());
    }

    // 1. Check voter and candidate exist (read lock)
    {
        let registry = read_registry(&state);

        if !registry.nodes.contains_key(&voter) {
            return Err("Voter is not a member of the network".into());
        }
        if !registry.nodes.contains_key(&candidate) {
            return Err("Candidate is not a member of the network".into());
        }
    }

    let voter_key = decode_pubkey(&voter)?;
    let signature = decode_signature(&sig_hex)?;

    voter_key
        .verify(candidate.as_bytes(), &signature)
        .map_err(|_| "Invalid Vote Signature".to_string())?;

    // 2. Record vote (write lock)
    let mut registry = write_registry(&state);
    let votes = registry.votes.entry(candidate.clone()).or_default();
    votes.insert(voter);

    let vote_count = votes.len();
    let mut promoted = false;

    if vote_count > 1 {
        if let Some(node) = registry.nodes.get_mut(&candidate) {
            if node.role == NodeRole::Member {
                node.role = NodeRole::Gate;
                promoted = true;
            }
        }
    }

    registry.save(&state.root).map_err(|e| e.to_string())?;
    if promoted {
        Ok(format!(
            "Vote recorded. Node promoted to Gate ({} votes)",
            vote_count
        ))
    } else {
        Ok(format!("Vote recorded. Total votes: {}", vote_count))
    }
}

// --- Shutdown ---

async fn shutdown_handler(
    State(state): State<Arc<AppState>>,
    Json((requester, sig_hex)): Json<(String, String)>,
) -> Result<String, String> {
    // 1. Check role (read lock)
    {
        let registry = read_registry(&state);
        let node = registry.nodes.get(&requester).ok_or("Requester not found")?;

        if node.role != NodeRole::Host {
            return Err("Only the Host can shut down the server".into());
        }
    }

    // 2. Verify signature (no lock)
    let req_key = decode_pubkey(&requester)?;
    let signature = decode_signature(&sig_hex)?;

    req_key
        .verify(b"SHUTDOWN", &signature)
        .map_err(|_| "Invalid Shutdown Signature".to_string())?;

    // 3. Send shutdown
    let _ = state.shutdown_tx.send(());
    Ok("Server shutting down in 5 seconds...".into())
}

// --- Permissions ---

async fn permissions_handler(
    State(state): State<Arc<AppState>>,
    Json((requester, new_perms, sig_hex)): Json<(String, Permissions, String)>,
) -> Result<String, String> {
    let local_pub_key = hex::encode(state.identity.verifying_key().to_bytes());

    // 1. Check authorization: only the Host or the local server identity may update permissions.
    {
        let registry = read_registry(&state);
        let node = registry
            .nodes
            .get(&requester)
            .ok_or_else(|| "Node not found in registry".to_string())?;

        if node.role != NodeRole::Host && requester != local_pub_key {
            return Err("Only the Host or local node can update permissions".into());
        }
    }

    // 2. Verify signature (no lock needed)
    let req_key = decode_pubkey(&requester)?;
    let signature = decode_signature(&sig_hex)?;

    let perm_bytes = serde_json::to_vec(&new_perms).map_err(|_| "Serialization Error")?;
    req_key
        .verify(&perm_bytes, &signature)
        .map_err(|_| "Invalid Permission Signature".to_string())?;

    // 3. Update permissions (write lock)
    let mut registry = write_registry(&state);
    let node = registry
        .nodes
        .get_mut(&requester)
        .ok_or_else(|| "Node not found in registry".to_string())?;

    node.permissions = new_perms;
    registry.save(&state.root).map_err(|e| e.to_string())?;
    Ok("Permissions updated.".into())
}

// --- Push ---

async fn push_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PushPayload>,
) -> impl IntoResponse {
    // 1. Check permissions (read lock)
    {
        let registry = read_registry(&state);
        let my_pub_key = hex::encode(state.identity.verifying_key().to_bytes());

        let my_node = match registry.nodes.get(&my_pub_key) {
            Some(n) => n,
            None => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Receiver not in registry",
                )
            }
        };

        if !my_node.permissions.allow_remote_push {
            return error_response(StatusCode::FORBIDDEN, "Remote push not allowed");
        }

        if !registry.nodes.contains_key(&payload.pub_key) {
            return error_response(StatusCode::FORBIDDEN, "Sender not registered");
        }
    }

    // 2. Verify signature (no lock)
    let verifying_key = match decode_pubkey(&payload.pub_key) {
        Ok(vk) => vk,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, &e),
    };

    let signature = match decode_signature(&payload.sig_hex) {
        Ok(sig) => sig,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, &e),
    };

    let mut to_verify = payload.filename.as_bytes().to_vec();
    to_verify.extend_from_slice(b"|");
    to_verify.extend_from_slice(payload.content_hash.as_bytes());

    if verifying_key.verify(&to_verify, &signature).is_err() {
        return error_response(StatusCode::UNAUTHORIZED, "Invalid signature");
    }

    // 3. Verify content and save (no lock)
    let content = match hex::decode(&payload.content_hex) {
        Ok(c) => c,
        Err(e) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                &format!("Invalid content hex: {}", e),
            )
        }
    };

    let actual_hash = hex::encode(Sha256::digest(&content));
    if actual_hash != payload.content_hash {
        return error_response(
            StatusCode::BAD_REQUEST,
            "Content hash mismatch - possible tampering",
        );
    }

    let recv_dir = state.root.join("received");
    if let Err(e) = fs::create_dir_all(&recv_dir) {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to create dir: {}", e),
        );
    }

    let safe_name = sanitize_filename(&payload.filename);
    let target = recv_dir.join(&safe_name);

    if let Err(e) = write_file_atomic(&target, &content) {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to write file: {}", e),
        );
    }

    let short_key = &payload.pub_key[..16.min(payload.pub_key.len())];
    let msg = format!("File received: {} (from {})", payload.filename, short_key);

    (StatusCode::OK, msg).into_response()
}

// --- Helper functions ---

fn error_response(status: StatusCode, msg: &str) -> axum::response::Response {
    (status, msg.to_string()).into_response()
}

fn decode_pubkey(pub_key: &str) -> Result<VerifyingKey, String> {
    let bytes = hex::decode(pub_key).map_err(|_| "Invalid pubkey hex".to_string())?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Pubkey must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&array).map_err(|_| "Invalid Ed25519 public key".to_string())
}

fn decode_signature(sig_hex: &str) -> Result<Signature, String> {
    let bytes = hex::decode(sig_hex).map_err(|_| "Invalid signature hex".to_string())?;
    let array: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "Signature must be 64 bytes".to_string())?;
    Ok(Signature::from_bytes(&array))
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .expect("target path always has a parent directory");
    fs::create_dir_all(dir)?;

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp-{}-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id(),
        seq
    );
    let tmp_path = dir.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn sanitize_filename(filename: &str) -> String {
    let cleaned: String = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| {
            s.chars()
                .map(|c| {
                    if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect()
        })
        .unwrap_or_else(|| "unnamed_file".to_string());

    let stem = cleaned.split('.').next().unwrap_or("").to_ascii_uppercase();
    let is_reserved = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    );

    if is_reserved {
        format!("_{}", cleaned)
    } else {
        cleaned
    }
}

// --- Server startup ---

pub async fn run_server(root: PathBuf, port: u16) -> Result<()> {
    let mut registry = NetworkRegistry::load(&root)?;
    let id = get_or_create_identity(&root)?;
    let pub_key = hex::encode(id.verifying_key().to_bytes());

    if !registry.nodes.contains_key(&pub_key) {
        let host_exists = registry.nodes.values().any(|n| n.role == NodeRole::Host);
        let my_info = NodeInfo {
            pub_key: pub_key.clone(),
            role: if host_exists {
                NodeRole::Member
            } else {
                NodeRole::Host
            },
            address: format!("127.0.0.1:{}", port),
            permissions: Permissions::default(),
        };
        registry.nodes.insert(pub_key, my_info);
        registry.save(&root)?;
    }

    let (tx, mut rx) = tokio::sync::broadcast::channel(1);

    let shared_state = Arc::new(AppState {
        root: root.clone(),
        registry: RwLock::new(registry),
        shutdown_tx: tx,
        identity: id,
    });

    let app = Router::new()
        .route("/handshake", get(handshake_handler))
        .route("/join", post(join_handler))
        .route("/vote", post(vote_handler))
        .route("/shutdown", post(shutdown_handler))
        .route("/permissions", post(permissions_handler))
        .route("/push", post(push_handler))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(shared_state);

    let addr = format!("0.0.0.0:{}", port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    println!("ProtoVCS Node online at {}", addr);

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = rx.recv() => println!("Remote shutdown signal received."),
                _ = tokio::signal::ctrl_c() => println!("Ctrl+C received."),
            }
            println!("Stopping server...");
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "protovcs-net-{}-{}-{}",
            label,
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(dir.join(".protovcs")).unwrap();
        dir
    }

    fn make_test_state(root: PathBuf, local_key: SigningKey, registry: NetworkRegistry) -> Arc<AppState> {
        let (tx, _) = tokio::sync::broadcast::channel(1);
        Arc::new(AppState {
            root,
            registry: RwLock::new(registry),
            shutdown_tx: tx,
            identity: local_key,
        })
    }

    #[test]
    fn corrupt_registry_returns_error() {
        let dir = make_temp_dir("corrupt-reg");
        fs::write(dir.join(".protovcs/registry.json"), "{not valid json").unwrap();
        assert!(NetworkRegistry::load(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_expired_challenges_removes_only_expired() {
        let mut reg = NetworkRegistry::default();
        reg.challenges.insert("expired".to_string(), 100);
        reg.challenges.insert("boundary".to_string(), 200);
        reg.challenges.insert("active".to_string(), 201);

        reg.prune_expired_challenges(200);
        assert!(!reg.challenges.contains_key("expired"));
        assert!(!reg.challenges.contains_key("boundary"));
        assert!(reg.challenges.contains_key("active"));
    }

    #[tokio::test]
    async fn member_cannot_self_update_permissions() {
        let dir = make_temp_dir("perm-auth");
        let host_key = SigningKey::from_bytes(&[1u8; 32]);
        let member_key = SigningKey::from_bytes(&[2u8; 32]);
        let member_pub = hex::encode(member_key.verifying_key().to_bytes());

        let mut reg = NetworkRegistry::default();
        reg.nodes.insert(
            member_pub.clone(),
            NodeInfo {
                pub_key: member_pub.clone(),
                role: NodeRole::Member,
                address: "127.0.0.1:4444".into(),
                permissions: Permissions::default(),
            },
        );

        let perms = Permissions {
            allow_read: true,
            allow_write: true,
            allow_remote_push: true,
        };
        let sig_hex = hex::encode(member_key.sign(&serde_json::to_vec(&perms).unwrap()).to_bytes());
        let state = make_test_state(dir.clone(), host_key, reg);

        let res = permissions_handler(State(state), Json((member_pub, perms, sig_hex))).await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Only the Host"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn vote_rejects_self_vote_and_unregistered_candidate() {
        let dir = make_temp_dir("vote-guards");
        let local_key = SigningKey::from_bytes(&[1u8; 32]);
        let voter_key = SigningKey::from_bytes(&[2u8; 32]);
        let voter_pub = hex::encode(voter_key.verifying_key().to_bytes());

        let mut reg = NetworkRegistry::default();
        reg.nodes.insert(
            voter_pub.clone(),
            NodeInfo {
                pub_key: voter_pub.clone(),
                role: NodeRole::Member,
                address: "127.0.0.1:4444".into(),
                permissions: Permissions::default(),
            },
        );

        let state = make_test_state(dir.clone(), local_key, reg);

        let self_sig = hex::encode(voter_key.sign(voter_pub.as_bytes()).to_bytes());
        let self_res = vote_handler(
            State(Arc::clone(&state)),
            Json((voter_pub.clone(), voter_pub.clone(), self_sig)),
        )
        .await;
        assert!(self_res.unwrap_err().contains("yourself"));

        let unknown = "f".repeat(64);
        let unk_sig = hex::encode(voter_key.sign(unknown.as_bytes()).to_bytes());
        let unk_res = vote_handler(State(state), Json((unknown, voter_pub, unk_sig))).await;
        assert!(unk_res.unwrap_err().contains("not a member"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_filename_handles_windows_reserved_names() {
        assert_eq!(sanitize_filename("CON"), "_CON");
        assert_eq!(sanitize_filename("nul.txt"), "_nul.txt");
        assert_eq!(sanitize_filename("../COM1.log"), "_COM1.log");
        assert_eq!(sanitize_filename("normal_file.rs"), "normal_file.rs");
    }

    #[tokio::test]
    async fn join_strips_client_permissions_and_preserves_existing_node() {
        let dir = make_temp_dir("join-hardening");
        let host_key = SigningKey::from_bytes(&[1u8; 32]);
        let host_pub = hex::encode(host_key.verifying_key().to_bytes());
        let client_key = SigningKey::from_bytes(&[3u8; 32]);
        let client_pub = hex::encode(client_key.verifying_key().to_bytes());

        let mut reg = NetworkRegistry::default();
        reg.nodes.insert(
            host_pub.clone(),
            NodeInfo {
                pub_key: host_pub,
                role: NodeRole::Host,
                address: "127.0.0.1:3333".into(),
                permissions: Permissions::default(),
            },
        );
        let nonce1 = "aa".repeat(32);
        let nonce2 = "bb".repeat(32);
        let nonce_exp = "cc".repeat(32);
        let now = now_secs();
        reg.challenges.insert(nonce1.clone(), now + 60);
        reg.challenges.insert(nonce2.clone(), now + 60);
        reg.challenges.insert(nonce_exp.clone(), now.saturating_sub(5));

        let state = make_test_state(dir.clone(), host_key, reg);

        // Expired challenge reports expired (not "invalid or reused")
        let exp_sig = hex::encode(client_key.sign(nonce_exp.as_bytes()).to_bytes());
        let exp_res = join_handler(
            State(Arc::clone(&state)),
            Json(JoinPayload {
                info: NodeInfo {
                    pub_key: client_pub.clone(),
                    role: NodeRole::Host,
                    address: "127.0.0.1:5555".into(),
                    permissions: Permissions {
                        allow_read: true,
                        allow_write: true,
                        allow_remote_push: true,
                    },
                },
                sig_hex: exp_sig,
                nonce_hex: nonce_exp,
            }),
        )
        .await;
        assert!(exp_res.unwrap_err().contains("expired"));

        // First join strips claimed Host role & permissions
        let sig1 = hex::encode(client_key.sign(nonce1.as_bytes()).to_bytes());
        let res1 = join_handler(
            State(Arc::clone(&state)),
            Json(JoinPayload {
                info: NodeInfo {
                    pub_key: client_pub.clone(),
                    role: NodeRole::Host,
                    address: "127.0.0.1:5555".into(),
                    permissions: Permissions {
                        allow_read: true,
                        allow_write: true,
                        allow_remote_push: true,
                    },
                },
                sig_hex: sig1,
                nonce_hex: nonce1,
            }),
        )
        .await;
        assert!(res1.unwrap().contains("Member"));
        {
            let mut r = write_registry(&state);
            let n = r.nodes.get_mut(&client_pub).unwrap();
            assert_eq!(n.role, NodeRole::Member);
            assert_eq!(n.permissions, Permissions::default());
            // Grant a permission locally, then ensure re-join does not wipe it
            n.permissions.allow_remote_push = true;
        }

        // Re-join updates address only without resetting permissions
        let sig2 = hex::encode(client_key.sign(nonce2.as_bytes()).to_bytes());
        let res2 = join_handler(
            State(Arc::clone(&state)),
            Json(JoinPayload {
                info: NodeInfo {
                    pub_key: client_pub.clone(),
                    role: NodeRole::Member,
                    address: "127.0.0.1:6666".into(),
                    permissions: Permissions::default(),
                },
                sig_hex: sig2,
                nonce_hex: nonce2,
            }),
        )
        .await;
        assert!(res2.unwrap().contains("Already registered"));
        let r = read_registry(&state);
        let n = r.nodes.get(&client_pub).unwrap();
        assert_eq!(n.address, "127.0.0.1:6666");
        assert!(n.permissions.allow_remote_push);

        let _ = fs::remove_dir_all(&dir);
    }
}
