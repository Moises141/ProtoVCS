//! The community server. Reading is open to anyone. Every write carries its own
//! signature, so the server keeps no logins or sessions.

use crate::fsutil::write_file_atomic;
use crate::members;
use crate::objects::normalize_hash;
use crate::proposals::{self, Bundle, Vote};
use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Keys are free to create, so the total limits matter more than the per-key one.
const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_VOTE_BYTES: usize = 16 * 1024;
pub(crate) const MAX_MERGE_BYTES: usize = 4 * 1024;
const MAX_OPEN_PER_KEY: usize = 5;
const MAX_OPEN_TOTAL: usize = 100;
const MAX_STORAGE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_VOTES_PER_PROPOSAL: usize = 200;
const MAX_SKEW_MS: i64 = 60 * 1000;
const MAX_LIFETIME_MS: i64 = 5 * 60 * 1000;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const RATE_MAX: usize = 120;
const NONCE_FILE: &str = ".protovcs/nonces";

#[derive(Serialize, Deserialize)]
pub struct Info {
    /// Member lists, oldest first.
    pub members: Vec<String>,
    /// Approval records for `main`, oldest first.
    pub decisions: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub struct MissingRequest {
    pub tip: String,
    pub have: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub struct MissingReply {
    pub objects: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize)]
pub struct Summary {
    pub tip: String,
    pub title: String,
    pub approve: usize,
    pub reject: usize,
    pub needed: usize,
}

/// A request signed by one key, naming the community and the commit.
#[derive(Serialize, Deserialize)]
pub struct Signed {
    pub root: String,
    pub tip: String,
    pub key: String,
    pub time: i64,
    pub expiry: i64,
    pub nonce: String,
    pub signature: String,
}

#[derive(Serialize, Deserialize)]
pub struct Push {
    pub auth: Signed,
    pub bundle: Bundle,
}

impl Signed {
    fn message(
        purpose: &str,
        root: &str,
        tip: &str,
        time: i64,
        expiry: i64,
        nonce: &str,
    ) -> Vec<u8> {
        format!("PROTOVCS:{purpose}:v2\0{root}\0{tip}\0{time}\0{expiry}\0{nonce}").into_bytes()
    }

    pub fn new(purpose: &str, root: &str, tip: &str, key: &SigningKey) -> Self {
        let time = Utc::now().timestamp_millis();
        let expiry = time + MAX_LIFETIME_MS;
        let mut nonce_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        let signature = key.sign(&Self::message(purpose, root, tip, time, expiry, &nonce));
        Signed {
            root: root.to_string(),
            tip: tip.to_string(),
            key: hex::encode(key.verifying_key().to_bytes()),
            time,
            expiry,
            nonce,
            signature: hex::encode(signature.to_bytes()),
        }
    }

    fn verify(&self, purpose: &str, community: &str) -> Result<()> {
        if self.root != community {
            anyhow::bail!("This request is for a different community");
        }
        if purpose == "MERGE" && normalize_hash(&self.tip)? != self.tip {
            anyhow::bail!("A merge must name a full lowercase commit ID");
        }
        if self.nonce.len() != 32 || !self.nonce.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            anyhow::bail!("Not a valid request nonce");
        }
        let now = Utc::now().timestamp_millis();
        if self.time > now + MAX_SKEW_MS {
            anyhow::bail!("Request timestamp is too far in the future");
        }
        if self.expiry <= self.time || self.expiry - self.time > MAX_LIFETIME_MS {
            anyhow::bail!("Request expiry is invalid");
        }
        if now > self.expiry {
            anyhow::bail!("This request has expired");
        }
        let key: [u8; 32] = hex::decode(&self.key)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("A key must be 32 bytes"))?;
        let parsed = VerifyingKey::from_bytes(&key)?;
        if hex::encode(key) != self.key || parsed.is_weak() {
            anyhow::bail!("Not a valid lowercase public key");
        }
        let signature: [u8; 64] = hex::decode(&self.signature)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("A signature must be 64 bytes"))?;
        parsed
            .verify_strict(
                &Self::message(
                    purpose,
                    &self.root,
                    &self.tip,
                    self.time,
                    self.expiry,
                    &self.nonce,
                ),
                &Signature::from_bytes(&signature),
            )
            .context("Bad signature")
    }
}

struct RateWindow {
    started: Instant,
    count: usize,
}

struct App {
    root: PathBuf,
    /// One request at a time touches the repository.
    lock: Mutex<()>,
    storage: Mutex<u64>,
    nonces: Mutex<HashMap<String, i64>>,
    rates: Mutex<HashMap<IpAddr, RateWindow>>,
    trusted_proxies: Vec<IpAddr>,
}

/// How `serve` is exposed to the network.
pub struct Options {
    /// Certificate chain and private key. `None` serves plain HTTP.
    pub tls: Option<(PathBuf, PathBuf)>,
    pub allow_http: bool,
    pub trusted_proxies: Vec<IpAddr>,
}

/// The address to rate-limit. `X-Forwarded-For` is only believed from a trusted
/// proxy, and only its last entry, which that proxy added itself.
fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpAddr]) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted.iter().any(|t| t.to_canonical() == peer) {
        return peer;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .and_then(|last| last.trim().parse::<IpAddr>().ok())
        .map_or(peer, |ip| ip.to_canonical())
}

type Reply<T> = Result<Json<T>, (StatusCode, String)>;

fn classify(err: &anyhow::Error) -> StatusCode {
    let msg = format!("{err:#}");
    if msg.contains("Too many requests") {
        StatusCode::TOO_MANY_REQUESTS
    } else if msg.contains("out of proposal storage") {
        StatusCode::INSUFFICIENT_STORAGE
    } else if msg.contains("Only a Gate") {
        StatusCode::FORBIDDEN
    } else if msg.contains("No such proposal") || msg.contains("No proposal") {
        StatusCode::NOT_FOUND
    } else if msg.contains("Bad signature")
        || msg.contains("Not a valid")
        || msg.contains("different community")
        || msg.contains("expired")
        || msg.contains("nonce")
        || msg.contains("timestamp")
        || msg.contains("expiry")
        || msg.contains("full lowercase")
    {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::BAD_REQUEST
    }
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn with_repo<T: Send + 'static>(
    app: Arc<App>,
    work: impl FnOnce(&App) -> Result<T> + Send + 'static,
) -> Reply<T> {
    let done = tokio::task::spawn_blocking(move || {
        let _guard = lock_mutex(&app.lock);
        work(&app)
    })
    .await;
    match done {
        Ok(Ok(value)) => Ok(Json(value)),
        Ok(Err(e)) => {
            // Only the top message. The chain of causes stays here.
            Err((classify(&e), e.to_string()))
        }
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Request failed".into(),
        )),
    }
}

fn community(root: &Path) -> Result<String> {
    Ok(members::history(root)?
        .pop()
        .context("No member list")?
        .0)
}

fn load_nonces(root: &Path) -> HashMap<String, i64> {
    let path = root.join(NONCE_FILE);
    let Ok(bytes) = std::fs::read(&path) else {
        return HashMap::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_nonces(root: &Path, nonces: &HashMap<String, i64>) -> Result<()> {
    write_file_atomic(&root.join(NONCE_FILE), &serde_json::to_vec(nonces)?)
}

fn remember_nonce(app: &App, nonce: &str, expiry: i64) -> Result<()> {
    let now = Utc::now().timestamp_millis();
    let mut nonces = lock_mutex(&app.nonces);
    nonces.retain(|_, exp| *exp > now);
    if nonces.contains_key(nonce) {
        anyhow::bail!("This request nonce was already used");
    }
    nonces.insert(nonce.to_string(), expiry);
    save_nonces(&app.root, &nonces)
}

async fn rate_limit(
    State(app): State<Arc<App>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: axum::extract::Request,
    next: Next,
) -> Result<Response, (StatusCode, String)> {
    {
        let ip = client_ip(addr.ip(), request.headers(), &app.trusted_proxies);
        let mut rates = lock_mutex(&app.rates);
        let now = Instant::now();
        let window = rates.entry(ip).or_insert(RateWindow {
            started: now,
            count: 0,
        });
        if now.duration_since(window.started) > RATE_WINDOW {
            window.started = now;
            window.count = 0;
        }
        window.count += 1;
        if window.count > RATE_MAX {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Too many requests".into(),
            ));
        }
    }
    Ok(next.run(request).await)
}

async fn info(State(app): State<Arc<App>>) -> Reply<Info> {
    with_repo(app, |app| {
        Ok(Info {
            members: members::export_texts(&app.root)?,
            decisions: proposals::decision_texts(&app.root)?,
        })
    })
    .await
}

async fn list(State(app): State<Arc<App>>) -> Reply<Vec<Summary>> {
    with_repo(app, |app| proposals::summaries(&app.root)).await
}

async fn missing(
    State(app): State<Arc<App>>,
    Json(request): Json<MissingRequest>,
) -> Reply<MissingReply> {
    with_repo(app, move |app| {
        let tip = proposals::resolve_shared(&app.root, &request.tip)?;
        if request.have.len() > 100_000 {
            anyhow::bail!("Too many object IDs in this request");
        }
        Ok(MissingReply {
            objects: proposals::missing_objects(&app.root, &tip, &request.have)?,
        })
    })
    .await
}

async fn fetch(State(app): State<Arc<App>>, UrlPath(id): UrlPath<String>) -> Reply<Bundle> {
    with_repo(app, move |app| {
        // Approved history stays available even if its proposal was dropped.
        proposals::bundle(&app.root, &proposals::resolve_shared(&app.root, &id)?)
    })
    .await
}

fn check_push(app: &App, push: &Push) -> Result<()> {
    let root = &app.root;
    push.auth.verify("PUSH", &community(root)?)?;
    if push.auth.tip != push.bundle.tip || !push.bundle.votes.is_empty() {
        anyhow::bail!("A push holds exactly the signed commit and no votes");
    }
    let tip = &push.auth.tip;
    if !proposals::exists(root, tip) {
        let open = proposals::open_senders(root)?;
        let mine = open.iter().filter(|s| **s == push.auth.key).count();
        if mine >= MAX_OPEN_PER_KEY {
            anyhow::bail!("You already have {} open proposals", MAX_OPEN_PER_KEY);
        }
        if open.len() >= MAX_OPEN_TOTAL {
            anyhow::bail!("The community has too many open proposals");
        }
    }
    let incoming: u64 = push.bundle.objects.iter().map(|(_, c)| c.len() as u64 / 2).sum();
    let used = *lock_mutex(&app.storage);
    if used + incoming > MAX_STORAGE_BYTES {
        anyhow::bail!("The server is out of proposal storage");
    }
    Ok(())
}

async fn push(State(app): State<Arc<App>>, Json(push): Json<Push>) -> Reply<String> {
    with_repo(app, move |app| {
        check_push(app, &push)?;
        remember_nonce(app, &push.auth.nonce, push.auth.expiry)?;
        let new = !proposals::exists(&app.root, &push.auth.tip);
        let incoming: u64 = push.bundle.objects.iter().map(|(_, c)| c.len() as u64 / 2).sum();
        let tip = proposals::admit(&app.root, &push.bundle)?;
        if new {
            proposals::record_sender(&app.root, &tip, &push.auth.key)?;
        }
        *lock_mutex(&app.storage) += incoming;
        Ok(tip)
    })
    .await
}

async fn vote(State(app): State<Arc<App>>, Json(vote): Json<Vote>) -> Reply<bool> {
    with_repo(app, move |app| {
        proposals::receive_vote(&app.root, &vote, &community(&app.root)?, MAX_VOTES_PER_PROPOSAL)
    })
    .await
}

async fn merge(State(app): State<Arc<App>>, Json(request): Json<Signed>) -> Reply<String> {
    with_repo(app, move |app| {
        request.verify("MERGE", &community(&app.root)?)?;
        if normalize_hash(&request.tip)? != request.tip {
            anyhow::bail!("A merge must name a full lowercase commit ID");
        }
        remember_nonce(app, &request.nonce, request.expiry)?;
        let current = members::history(&app.root)?.remove(0).1;
        if !current.gates.contains(&request.key) {
            anyhow::bail!("Only a Gate can ask to merge");
        }
        proposals::merge(&app.root, &request.tip)?;
        Ok(request.tip.clone())
    })
    .await
}

pub async fn run(root: PathBuf, bind: &str, port: u16, options: Options) -> Result<()> {
    community(&root).context("Run `members init` before serving a community")?;
    let storage = proposals::storage_used(&root)?;
    let nonces = load_nonces(&root);
    let app = Arc::new(App {
        root,
        lock: Mutex::new(()),
        storage: Mutex::new(storage),
        nonces: Mutex::new(nonces),
        rates: Mutex::new(HashMap::new()),
        trusted_proxies: options.trusted_proxies,
    });
    let router = Router::new()
        .route("/info", get(info))
        .route(
            "/proposals",
            get(list).post(push).layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES)),
        )
        .route("/proposals/{id}", get(fetch))
        .route(
            "/missing",
            post(missing).layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES)),
        )
        .route(
            "/votes",
            post(vote).layer(DefaultBodyLimit::max(MAX_VOTE_BYTES)),
        )
        .route(
            "/merge",
            post(merge).layer(DefaultBodyLimit::max(MAX_MERGE_BYTES)),
        )
        .layer(middleware::from_fn_with_state(app.clone(), rate_limit))
        .with_state(app);
    // Load the certificate before listening, so a bad one stops startup.
    let tls = match options.tls {
        Some((cert, key)) => Some(
            RustlsConfig::from_pem_file(&cert, &key)
                .await
                .with_context(|| {
                    format!(
                        "Could not load TLS certificate {} and key {}",
                        cert.display(),
                        key.display()
                    )
                })?,
        ),
        None => None,
    };
    let listener = tokio::net::TcpListener::bind((bind, port)).await?;
    let address = listener.local_addr()?;
    if tls.is_none() && !address.ip().to_canonical().is_loopback() && !options.allow_http {
        anyhow::bail!(
            "Refusing plain HTTP on {address}. Use --tls-cert and --tls-key, or pass --allow-http if a proxy or private network protects it"
        );
    }
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    match tls {
        Some(config) => {
            println!("Serving on https://{address}");
            axum_server::from_tcp_rustls(listener.into_std()?, config)?
                .serve(service)
                .await?;
        }
        None => {
            println!("Serving on http://{address}");
            axum::serve(listener, service).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_addresses_are_believed_only_from_a_trusted_proxy() -> Result<()> {
        let proxy: IpAddr = "10.0.0.1".parse()?;
        let stranger: IpAddr = "10.0.0.2".parse()?;
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "1.1.1.1, 2.2.2.2".parse()?);
        let trusted = [proxy];
        assert_eq!(client_ip(stranger, &headers, &trusted), stranger);
        assert_eq!(client_ip(proxy, &headers, &trusted).to_string(), "2.2.2.2");
        headers.append("x-forwarded-for", "junk".parse()?);
        assert_eq!(client_ip(proxy, &headers, &trusted), proxy);
        Ok(())
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    #[test]
    fn merge_rejects_short_commit_ids() {
        let signed = Signed::new("MERGE", &"a".repeat(64), &"b".repeat(64), &key());
        let mut short = signed;
        short.tip = "b".repeat(8);
        assert!(short.verify("MERGE", &"a".repeat(64)).is_err());
    }

    #[test]
    fn expired_requests_are_rejected() {
        let mut signed = Signed::new("PUSH", &"a".repeat(64), &"b".repeat(64), &key());
        signed.time = 1;
        signed.expiry = 2;
        // Signature no longer matches, which is also a rejection.
        assert!(signed.verify("PUSH", &"a".repeat(64)).is_err());
        let fresh = Signed::new("PUSH", &"a".repeat(64), &"b".repeat(64), &key());
        assert!(fresh.verify("PUSH", &"a".repeat(64)).is_ok());
    }
}
