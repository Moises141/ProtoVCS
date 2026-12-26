use anyhow::{Context, Result};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Json, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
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
pub struct VotePayload {
    pub candidate: String,
    pub voter: String,
    pub nonce_hex: String,
    pub sig_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct ShutdownPayload {
    pub requester: String,
    pub nonce_hex: String,
    pub sig_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct PermissionsPayload {
    pub requester: String,
    pub permissions: Permissions,
    pub nonce_hex: String,
    pub sig_hex: String,
}

#[derive(Deserialize)]
struct PermissionsQuery {
    pub_key: Option<String>,
}

#[derive(Debug)]
pub struct HandlerError {
    status: StatusCode,
    message: String,
}

impl HandlerError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
}

impl std::fmt::Display for HandlerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl IntoResponse for HandlerError {
    fn into_response(self) -> axum::response::Response {
        (self.status, self.message).into_response()
    }
}

pub fn join_signing_bytes(nonce_hex: &str, pub_key: &str) -> Vec<u8> {
    format!("PROTOVCS:JOIN:v1|{nonce_hex}|{pub_key}").into_bytes()
}

pub fn vote_signing_bytes(nonce_hex: &str, candidate: &str, voter: &str) -> Vec<u8> {
    format!("PROTOVCS:VOTE:v1|{nonce_hex}|{candidate}|{voter}").into_bytes()
}

pub fn shutdown_signing_bytes(nonce_hex: &str, requester: &str) -> Vec<u8> {
    format!("PROTOVCS:SHUTDOWN:v1|{nonce_hex}|{requester}").into_bytes()
}

pub fn permissions_signing_bytes(
    nonce_hex: &str,
    requester: &str,
    perms: &Permissions,
) -> Vec<u8> {
    format!(
        "PROTOVCS:PERMISSIONS:v1|{nonce_hex}|{requester}|{}|{}|{}",
        perms.allow_read, perms.allow_write, perms.allow_remote_push
    )
    .into_bytes()
}

pub fn push_signing_bytes(nonce_hex: &str, filename: &str, content_hash: &str) -> Vec<u8> {
    format!("PROTOVCS:PUSH:v1|{nonce_hex}|{filename}|{content_hash}").into_bytes()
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
        let mut registry: Self = serde_json::from_reader(file)
            .with_context(|| format!("Corrupt registry JSON at {:?}", path))?;
        registry.drop_non_canonical_keys();
        Ok(registry)
    }

    /// Remove alias identities and undo promotions that depended on their votes.
    fn drop_non_canonical_keys(&mut self) {
        self.nodes.retain(|key, _| is_canonical_pubkey(key));
        self.votes.retain(|key, _| is_canonical_pubkey(key));
        for voters in self.votes.values_mut() {
            voters.retain(|key| is_canonical_pubkey(key));
        }
        for (key, node) in &mut self.nodes {
            let count = self.votes.get(key).map_or(0, HashSet::len);
            if node.role == NodeRole::Gate && count < 2 {
                node.role = NodeRole::Member;
            }
        }
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        let path = root.join(".protovcs/registry.json");
        let dir = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("registry path has no parent directory"))?;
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
            file.sync_all()?;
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

fn restrict_private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        if let (Some(path_str), Ok(user)) = (path.to_str(), std::env::var("USERNAME")) {
            let grant = format!("{user}:(R,W)");
            let _ = std::process::Command::new("icacls")
                .args([path_str, "/inheritance:r", "/grant:r", &grant])
                .output();
        }
    }
    Ok(())
}

fn write_identity_key(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("identity.key has no parent directory"))?;
    fs::create_dir_all(parent)?;

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".identity.key.tmp-{}-{}",
        std::process::id(),
        seq
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        if path.exists() {
            return Ok(());
        }
        return Err(err.into());
    }

    restrict_private_file(path)?;
    Ok(())
}

pub fn get_or_create_identity(root: &Path) -> Result<SigningKey> {
    let id_path = root.join(".protovcs/identity.key");

    if id_path.exists() {
        #[cfg(unix)]
        restrict_private_file(&id_path)?;
        let bytes = fs::read(&id_path)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid key length"))?;
        Ok(SigningKey::from_bytes(&array))
    } else {
        let mut rng = StdRng::from_entropy();
        let signing_key = SigningKey::generate(&mut rng);
        write_identity_key(&id_path, &signing_key.to_bytes())?;
        let bytes = fs::read(&id_path)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid key length"))?;
        Ok(SigningKey::from_bytes(&array))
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

fn peek_challenge(state: &AppState, nonce_hex: &str) -> Result<(), HandlerError> {
    let registry = read_registry(state);
    let now = now_secs();
    match registry.challenges.get(nonce_hex) {
        Some(expiry) if now > *expiry => {
            Err(HandlerError::unauthorized("Handshake challenge expired"))
        }
        None => Err(HandlerError::unauthorized(
            "Invalid or reused handshake challenge",
        )),
        Some(_) => Ok(()),
    }
}

fn consume_challenge(state: &AppState, nonce_hex: &str) -> Result<(), HandlerError> {
    let mut registry = write_registry(state);
    let now = now_secs();
    let check = match registry.challenges.remove(nonce_hex) {
        Some(expiry) if now > expiry => {
            Err(HandlerError::unauthorized("Handshake challenge expired"))
        }
        None => Err(HandlerError::unauthorized(
            "Invalid or reused handshake challenge",
        )),
        Some(_) => Ok(()),
    };
    registry.prune_expired_challenges(now);
    check
}

fn verify_signed_nonce(
    state: &AppState,
    nonce_hex: &str,
    pub_key: &str,
    sig_hex: &str,
    message: &[u8],
) -> Result<(), HandlerError> {
    peek_challenge(state, nonce_hex)?;
    let verifying_key = decode_pubkey(pub_key).map_err(HandlerError::bad_request)?;
    let signature = decode_signature(sig_hex).map_err(HandlerError::bad_request)?;
    verifying_key
        .verify(message, &signature)
        .map_err(|_| HandlerError::unauthorized("Signature verification failed"))?;
    consume_challenge(state, nonce_hex)
}

async fn join_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<JoinPayload>,
) -> Result<String, HandlerError> {
    // Verify the signature before consuming the nonce so a bad signature cannot burn a challenge.
    verify_signed_nonce(
        &state,
        &payload.nonce_hex,
        &payload.info.pub_key,
        &payload.sig_hex,
        &join_signing_bytes(&payload.nonce_hex, &payload.info.pub_key),
    )?;

    // Update registry without trusting client-declared role/permissions or resetting existing nodes.
    // Remote joiners are never promoted to Host.
    let mut registry = write_registry(&state);
    let msg = if let Some(existing) = registry.nodes.get_mut(&payload.info.pub_key) {
        existing.address = payload.info.address;
        "Already registered; address updated."
    } else {
        let host_exists = registry.nodes.values().any(|n| n.role == NodeRole::Host);
        if !host_exists {
            return Err(HandlerError::internal(
                "No Host registered; start the server with proto serve",
            ));
        }

        let mut info = payload.info;
        info.role = NodeRole::Member;
        info.permissions = Permissions::default();
        registry.nodes.insert(info.pub_key.clone(), info);
        "Accepted: Joined as Member."
    };

    registry
        .save(&state.root)
        .map_err(|e| HandlerError::internal(e.to_string()))?;
    Ok(msg.into())
}

// --- Vote ---

async fn vote_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<VotePayload>,
) -> Result<String, HandlerError> {
    if payload.candidate == payload.voter {
        return Err(HandlerError::bad_request("Cannot vote for yourself"));
    }

    // 1. Check voter and candidate exist (read lock)
    {
        let registry = read_registry(&state);

        if !registry.nodes.contains_key(&payload.voter) {
            return Err(HandlerError::forbidden(
                "Voter is not a member of the network",
            ));
        }
        if !registry.nodes.contains_key(&payload.candidate) {
            return Err(HandlerError::forbidden(
                "Candidate is not a member of the network",
            ));
        }
    }

    verify_signed_nonce(
        &state,
        &payload.nonce_hex,
        &payload.voter,
        &payload.sig_hex,
        &vote_signing_bytes(&payload.nonce_hex, &payload.candidate, &payload.voter),
    )?;

    // 2. Record vote (write lock)
    let mut registry = write_registry(&state);
    let votes = registry.votes.entry(payload.candidate.clone()).or_default();
    votes.insert(payload.voter);

    let vote_count = votes.len();
    let mut promoted = false;

    if vote_count > 1 {
        if let Some(node) = registry.nodes.get_mut(&payload.candidate) {
            if node.role == NodeRole::Member {
                node.role = NodeRole::Gate;
                promoted = true;
            }
        }
    }

    registry
        .save(&state.root)
        .map_err(|e| HandlerError::internal(e.to_string()))?;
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
    Json(payload): Json<ShutdownPayload>,
) -> Result<String, HandlerError> {
    // 1. Check role (read lock)
    {
        let registry = read_registry(&state);
        let node = registry
            .nodes
            .get(&payload.requester)
            .ok_or_else(|| HandlerError::not_found("Requester not found"))?;

        if node.role != NodeRole::Host {
            return Err(HandlerError::forbidden(
                "Only the Host can shut down the server",
            ));
        }
    }

    verify_signed_nonce(
        &state,
        &payload.nonce_hex,
        &payload.requester,
        &payload.sig_hex,
        &shutdown_signing_bytes(&payload.nonce_hex, &payload.requester),
    )?;

    // 3. Send shutdown
    let _ = state.shutdown_tx.send(());
    Ok("Server shutting down in 5 seconds...".into())
}

// --- Permissions ---

async fn get_permissions_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<PermissionsQuery>,
) -> Result<Json<Permissions>, HandlerError> {
    let pub_key = query
        .pub_key
        .unwrap_or_else(|| hex::encode(state.identity.verifying_key().to_bytes()));
    let registry = read_registry(&state);
    let node = registry
        .nodes
        .get(&pub_key)
        .ok_or_else(|| HandlerError::not_found("Node not found in registry"))?;
    Ok(Json(node.permissions.clone()))
}

async fn permissions_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<PermissionsPayload>,
) -> Result<String, HandlerError> {
    let local_pub_key = hex::encode(state.identity.verifying_key().to_bytes());

    // 1. Check authorization: only the Host or the local server identity may update permissions.
    {
        let registry = read_registry(&state);
        let node = registry
            .nodes
            .get(&payload.requester)
            .ok_or_else(|| HandlerError::not_found("Node not found in registry"))?;

        if node.role != NodeRole::Host && payload.requester != local_pub_key {
            return Err(HandlerError::forbidden(
                "Only the Host or local node can update permissions",
            ));
        }
    }

    verify_signed_nonce(
        &state,
        &payload.nonce_hex,
        &payload.requester,
        &payload.sig_hex,
        &permissions_signing_bytes(&payload.nonce_hex, &payload.requester, &payload.permissions),
    )?;

    // 3. Update permissions (write lock)
    let mut registry = write_registry(&state);
    let node = registry
        .nodes
        .get_mut(&payload.requester)
        .ok_or_else(|| HandlerError::not_found("Node not found in registry"))?;

    node.permissions = payload.permissions;
    registry
        .save(&state.root)
        .map_err(|e| HandlerError::internal(e.to_string()))?;
    Ok("Permissions updated.".into())
}

// --- Push ---

async fn push_binary_handler(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Result<String, HandlerError> {
    let (filename, content) = decode_push_body(&body).map_err(HandlerError::bad_request)?;
    if content.len() > MAX_BODY_BYTES {
        return Err(HandlerError::bad_request("payload too large"));
    }

    let pub_key = required_header(&headers, "x-protovcs-pubkey")?;
    let content_hash = required_header(&headers, "x-protovcs-content-hash")?;
    let nonce_hex = required_header(&headers, "x-protovcs-nonce")?;
    let sig_hex = required_header(&headers, "x-protovcs-signature")?;

    if pub_key.len() != 64 || !pub_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HandlerError::bad_request("Invalid sender public key"));
    }
    let pub_key_lower = pub_key.to_ascii_lowercase();

    // 1. Check receiver permission and sender registration (read lock)
    {
        let registry = read_registry(&state);
        let my_pub_key = hex::encode(state.identity.verifying_key().to_bytes());
        let my_node = registry
            .nodes
            .get(&my_pub_key)
            .ok_or_else(|| HandlerError::internal("Receiver not in registry"))?;

        if !my_node.permissions.allow_remote_push {
            return Err(HandlerError::forbidden("Remote push not allowed"));
        }

        if !registry.nodes.contains_key(&pub_key_lower) {
            return Err(HandlerError::forbidden("Sender not registered"));
        }
    }

    // 2. Verify hash against the file bytes first
    let actual = hex::encode(Sha256::digest(content));
    if actual != content_hash.to_ascii_lowercase() {
        return Err(HandlerError::bad_request("content-hash mismatch"));
    }

    // 3. Verify the signature over the exact name and hash the client signed
    verify_signed_nonce(
        &state,
        nonce_hex,
        pub_key,
        sig_hex,
        &push_signing_bytes(nonce_hex, filename, content_hash),
    )?;

    // 4. Validate the filename after signature verification
    validate_filename(filename)
        .map_err(|e| HandlerError::bad_request(format!("Invalid filename: {}", e)))?;

    // 5. Isolate each sender under received/<lowercase-pubkey>/ and write atomically
    let dest_dir = state.root.join("received").join(&pub_key_lower);
    fs::create_dir_all(&dest_dir).map_err(|e| HandlerError::internal(e.to_string()))?;
    let dest = dest_dir.join(filename);
    write_file_atomic(&dest, content).map_err(|e| HandlerError::internal(e.to_string()))?;

    Ok(format!("Received {}", filename))
}

fn required_header<'a>(
    headers: &'a axum::http::HeaderMap,
    name: &str,
) -> Result<&'a str, HandlerError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| HandlerError::bad_request(format!("missing or invalid header: {}", name)))
}

// --- Helper functions ---

/// One key must have exactly one spelling, or it can register as several nodes.
fn is_canonical_pubkey(pub_key: &str) -> bool {
    pub_key.len() == 64
        && pub_key
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_pubkey(pub_key: &str) -> Result<VerifyingKey, String> {
    if !is_canonical_pubkey(pub_key) {
        return Err("Pubkey must be 64 lowercase hex characters".to_string());
    }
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
        .ok_or_else(|| anyhow::anyhow!("target path has no parent directory"))?;
    fs::create_dir_all(dir)?;

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".tmp-{}-{}",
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
        file.sync_all()?;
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

const MAX_NAME_BYTES: usize = 255;

/// Accept a name exactly as sent, or reject it. Names are never rewritten, so
/// two different files cannot silently end up as one.
pub fn validate_filename(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name == "." || name == ".." {
        return Err("name is empty, '.' or '..'");
    }
    if name.len() > MAX_NAME_BYTES {
        return Err("name is longer than 255 bytes");
    }
    if name
        .chars()
        .any(|c| c.is_control() || "/\\<>:\"|?*".contains(c))
    {
        return Err("name contains a path separator or a reserved character");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err("name ends with a dot or a space");
    }
    let stem = name.split('.').next().unwrap_or("");
    let stem = stem.trim_end().to_ascii_uppercase();
    let numbered_device = stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && matches!(stem.as_bytes()[3], b'1'..=b'9');
    if numbered_device || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return Err("name is reserved on Windows");
    }
    Ok(())
}

/// Push body layout: [name length: u16 big-endian][UTF-8 name][file bytes]
pub fn encode_push_body(name: &str, content: &[u8]) -> Result<Vec<u8>, &'static str> {
    let len = u16::try_from(name.len()).map_err(|_| "name is too long")?;
    let mut body = Vec::with_capacity(2 + name.len() + content.len());
    body.extend_from_slice(&len.to_be_bytes());
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(content);
    Ok(body)
}

fn decode_push_body(body: &[u8]) -> Result<(&str, &[u8]), &'static str> {
    let (len, rest) = body.split_first_chunk::<2>().ok_or("truncated push body")?;
    let len = usize::from(u16::from_be_bytes(*len));
    let (name, content) = rest.split_at_checked(len).ok_or("truncated push body")?;
    let name = std::str::from_utf8(name).map_err(|_| "filename is not valid UTF-8")?;
    Ok((name, content))
}

// --- Server startup ---

pub async fn run_server(root: PathBuf, bind: &str, port: u16) -> Result<()> {
    let mut registry = NetworkRegistry::load(&root)?;
    let id = get_or_create_identity(&root)?;
    let pub_key = hex::encode(id.verifying_key().to_bytes());

    let host_exists = registry.nodes.values().any(|n| n.role == NodeRole::Host);
    if !registry.nodes.contains_key(&pub_key) {
        let my_info = NodeInfo {
            pub_key: pub_key.clone(),
            role: if host_exists {
                NodeRole::Member
            } else {
                NodeRole::Host
            },
            address: format!("{}:{}", bind, port),
            permissions: Permissions::default(),
        };
        registry.nodes.insert(pub_key.clone(), my_info);
        registry.save(&root)?;
    } else if !host_exists {
        if let Some(local) = registry.nodes.get_mut(&pub_key) {
            local.role = NodeRole::Host;
            local.address = format!("{}:{}", bind, port);
        }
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
        .route(
            "/permissions",
            get(get_permissions_handler).post(permissions_handler),
        )
        .route("/push", post(push_binary_handler))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES + 2 + MAX_NAME_BYTES))
        .with_state(shared_state);

    let addr = format!("{}:{}", bind, port);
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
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

    fn make_test_state(
        root: PathBuf,
        local_key: SigningKey,
        registry: NetworkRegistry,
    ) -> Arc<AppState> {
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
    fn uppercase_key_alias_is_rejected_and_cleaned_up() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let lower = hex::encode(key.verifying_key().to_bytes());
        let upper = lower.to_ascii_uppercase();
        assert!(decode_pubkey(&lower).is_ok());
        assert!(decode_pubkey(&upper).is_err());

        let mut registry = NetworkRegistry::default();
        for k in [&lower, &upper] {
            let info = NodeInfo {
                pub_key: k.clone(),
                role: NodeRole::Gate,
                address: "x".into(),
                permissions: Permissions::default(),
            };
            registry.nodes.insert(k.clone(), info);
        }
        registry
            .votes
            .insert(lower.clone(), HashSet::from([upper.clone()]));
        registry.drop_non_canonical_keys();

        assert_eq!(registry.nodes.len(), 1);
        assert_eq!(registry.nodes[&lower].role, NodeRole::Member);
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
        let nonce = "dd".repeat(32);
        let sig_hex = hex::encode(
            member_key
                .sign(&permissions_signing_bytes(&nonce, &member_pub, &perms))
                .to_bytes(),
        );
        let state = make_test_state(dir.clone(), host_key, reg);

        let res = permissions_handler(
            State(state),
            Json(PermissionsPayload {
                requester: member_pub,
                permissions: perms,
                nonce_hex: nonce,
                sig_hex,
            }),
        )
        .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("Only the Host"));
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

        let nonce = "ee".repeat(32);
        let self_sig = hex::encode(
            voter_key
                .sign(&vote_signing_bytes(&nonce, &voter_pub, &voter_pub))
                .to_bytes(),
        );
        let self_res = vote_handler(
            State(Arc::clone(&state)),
            Json(VotePayload {
                candidate: voter_pub.clone(),
                voter: voter_pub.clone(),
                nonce_hex: nonce.clone(),
                sig_hex: self_sig,
            }),
        )
        .await;
        assert!(self_res.unwrap_err().to_string().contains("yourself"));

        let unknown = "f".repeat(64);
        let unk_sig = hex::encode(
            voter_key
                .sign(&vote_signing_bytes(&nonce, &unknown, &voter_pub))
                .to_bytes(),
        );
        let unk_res = vote_handler(
            State(state),
            Json(VotePayload {
                candidate: unknown,
                voter: voter_pub,
                nonce_hex: nonce,
                sig_hex: unk_sig,
            }),
        )
        .await;
        assert!(unk_res.unwrap_err().to_string().contains("not a member"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn filenames_are_kept_or_rejected() {
        for ok in ["résumé.txt", "日本語.md", "a b (1).txt", "100%.txt", ".env"] {
            assert!(validate_filename(ok).is_ok(), "{ok}");
        }
        for bad in ["", "..", "../x", "a\\b", "a:b", "CON", "nul.txt", "com1.log", "x.", "a\nb"] {
            assert!(validate_filename(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn push_body_roundtrips_and_rejects_truncation() {
        let body = encode_push_body("é.txt", b"data").unwrap();
        assert_eq!(decode_push_body(&body), Ok(("é.txt", &b"data"[..])));
        assert!(decode_push_body(&body[..4]).is_err());
        assert!(decode_push_body(&[0]).is_err());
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
        let exp_sig = hex::encode(
            client_key
                .sign(&join_signing_bytes(&nonce_exp, &client_pub))
                .to_bytes(),
        );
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
        assert!(exp_res.unwrap_err().to_string().contains("expired"));

        // First join strips claimed Host role & permissions
        let sig1 = hex::encode(
            client_key
                .sign(&join_signing_bytes(&nonce1, &client_pub))
                .to_bytes(),
        );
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
        let sig2 = hex::encode(
            client_key
                .sign(&join_signing_bytes(&nonce2, &client_pub))
                .to_bytes(),
        );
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

    #[tokio::test]
    async fn join_bad_signature_does_not_consume_nonce() {
        let dir = make_temp_dir("join-bad-sig");
        let host_key = SigningKey::from_bytes(&[1u8; 32]);
        let host_pub = hex::encode(host_key.verifying_key().to_bytes());
        let client_key = SigningKey::from_bytes(&[3u8; 32]);
        let client_pub = hex::encode(client_key.verifying_key().to_bytes());
        let attacker = SigningKey::from_bytes(&[4u8; 32]);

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
        let nonce = "ab".repeat(32);
        reg.challenges.insert(nonce.clone(), now_secs() + 60);
        let state = make_test_state(dir.clone(), host_key, reg);

        let bad_sig = hex::encode(
            attacker
                .sign(&join_signing_bytes(&nonce, &client_pub))
                .to_bytes(),
        );
        let bad_res = join_handler(
            State(Arc::clone(&state)),
            Json(JoinPayload {
                info: NodeInfo {
                    pub_key: client_pub.clone(),
                    role: NodeRole::Member,
                    address: "127.0.0.1:5555".into(),
                    permissions: Permissions::default(),
                },
                sig_hex: bad_sig,
                nonce_hex: nonce.clone(),
            }),
        )
        .await;
        assert!(bad_res
            .unwrap_err()
            .to_string()
            .contains("Signature verification failed"));

        let good_sig = hex::encode(
            client_key
                .sign(&join_signing_bytes(&nonce, &client_pub))
                .to_bytes(),
        );
        let good_res = join_handler(
            State(state),
            Json(JoinPayload {
                info: NodeInfo {
                    pub_key: client_pub,
                    role: NodeRole::Member,
                    address: "127.0.0.1:5555".into(),
                    permissions: Permissions::default(),
                },
                sig_hex: good_sig,
                nonce_hex: nonce,
            }),
        )
        .await;
        assert!(good_res.unwrap().contains("Member"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn join_without_host_is_rejected() {
        let dir = make_temp_dir("join-no-host");
        let local_key = SigningKey::from_bytes(&[1u8; 32]);
        let client_key = SigningKey::from_bytes(&[3u8; 32]);
        let client_pub = hex::encode(client_key.verifying_key().to_bytes());
        let nonce = "cd".repeat(32);
        let mut reg = NetworkRegistry::default();
        reg.challenges.insert(nonce.clone(), now_secs() + 60);
        let state = make_test_state(dir.clone(), local_key, reg);

        let sig = hex::encode(
            client_key
                .sign(&join_signing_bytes(&nonce, &client_pub))
                .to_bytes(),
        );
        let res = join_handler(
            State(state),
            Json(JoinPayload {
                info: NodeInfo {
                    pub_key: client_pub,
                    role: NodeRole::Host,
                    address: "127.0.0.1:5555".into(),
                    permissions: Permissions::default(),
                },
                sig_hex: sig,
                nonce_hex: nonce,
            }),
        )
        .await;
        assert!(res.unwrap_err().to_string().contains("No Host registered"));
        let _ = fs::remove_dir_all(&dir);
    }
}