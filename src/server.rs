//! The community server. Reading is open to anyone. Every write carries its own
//! signature, so the server keeps no logins or sessions.

use crate::members;
use crate::proposals::{self, Bundle, Vote};
use anyhow::{Context, Result};
use axum::extract::{DefaultBodyLimit, Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

/// Keys are free to create, so the total limits matter more than the per-key one.
const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
const MAX_OPEN_PER_KEY: usize = 5;
const MAX_OPEN_TOTAL: usize = 100;
const MAX_STORAGE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_VOTES_PER_PROPOSAL: usize = 200;

#[derive(Serialize, Deserialize)]
pub struct Info {
    /// Member lists, oldest first.
    pub members: Vec<String>,
    /// Approval records for `main`, oldest first.
    pub decisions: Vec<String>,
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
    pub signature: String,
}

#[derive(Serialize, Deserialize)]
pub struct Push {
    pub auth: Signed,
    pub bundle: Bundle,
}

impl Signed {
    fn message(purpose: &str, root: &str, tip: &str) -> Vec<u8> {
        format!("PROTOVCS:{purpose}:v1\0{root}\0{tip}").into_bytes()
    }

    pub fn new(purpose: &str, root: &str, tip: &str, key: &SigningKey) -> Self {
        let signature = key.sign(&Self::message(purpose, root, tip));
        Signed {
            root: root.to_string(),
            tip: tip.to_string(),
            key: hex::encode(key.verifying_key().to_bytes()),
            signature: hex::encode(signature.to_bytes()),
        }
    }

    fn verify(&self, purpose: &str, community: &str) -> Result<()> {
        if self.root != community {
            anyhow::bail!("This request is for a different community");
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
                &Self::message(purpose, &self.root, &self.tip),
                &Signature::from_bytes(&signature),
            )
            .context("Bad signature")
    }
}

struct App {
    root: PathBuf,
    /// One request at a time touches the repository.
    lock: Mutex<()>,
}

type Reply<T> = Result<Json<T>, (StatusCode, String)>;

async fn with_repo<T: Send + 'static>(
    app: Arc<App>,
    work: impl FnOnce(&Path) -> Result<T> + Send + 'static,
) -> Reply<T> {
    let done = tokio::task::spawn_blocking(move || {
        let _guard = app.lock.lock().unwrap_or_else(PoisonError::into_inner);
        work(&app.root)
    })
    .await;
    match done {
        Ok(Ok(value)) => Ok(Json(value)),
        Ok(Err(e)) => {
            // Only the top message. The chain of causes stays here.
            Err((StatusCode::BAD_REQUEST, e.to_string()))
        }
        Err(_) => Err((StatusCode::INTERNAL_SERVER_ERROR, "Request failed".into())),
    }
}

fn community(root: &Path) -> Result<String> {
    Ok(members::history(root)?
        .pop()
        .context("No member list")?
        .0)
}

async fn info(State(app): State<Arc<App>>) -> Reply<Info> {
    with_repo(app, |root| {
        Ok(Info {
            members: members::export_texts(root)?,
            decisions: proposals::decision_texts(root)?,
        })
    })
    .await
}

async fn list(State(app): State<Arc<App>>) -> Reply<Vec<Summary>> {
    with_repo(app, proposals::summaries).await
}

async fn fetch(State(app): State<Arc<App>>, UrlPath(id): UrlPath<String>) -> Reply<Bundle> {
    with_repo(app, move |root| {
        // Approved history stays available even if its proposal was dropped.
        proposals::bundle(root, &proposals::resolve_shared(root, &id)?)
    })
    .await
}

fn check_push(root: &Path, push: &Push) -> Result<()> {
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
    if proposals::storage_used(root)? + incoming > MAX_STORAGE_BYTES {
        anyhow::bail!("The server is out of proposal storage");
    }
    Ok(())
}

async fn push(State(app): State<Arc<App>>, Json(push): Json<Push>) -> Reply<String> {
    with_repo(app, move |root| {
        check_push(root, &push)?;
        let new = !proposals::exists(root, &push.auth.tip);
        let tip = proposals::admit(root, &push.bundle)?;
        if new {
            proposals::record_sender(root, &tip, &push.auth.key)?;
        }
        Ok(tip)
    })
    .await
}

async fn vote(State(app): State<Arc<App>>, Json(vote): Json<Vote>) -> Reply<bool> {
    with_repo(app, move |root| {
        proposals::receive_vote(root, &vote, &community(root)?, MAX_VOTES_PER_PROPOSAL)
    })
    .await
}

async fn merge(State(app): State<Arc<App>>, Json(request): Json<Signed>) -> Reply<String> {
    with_repo(app, move |root| {
        request.verify("MERGE", &community(root)?)?;
        let current = members::history(root)?.remove(0).1;
        if !current.gates.contains(&request.key) {
            anyhow::bail!("Only a Gate can ask to merge");
        }
        proposals::merge(root, &request.tip)?;
        Ok(request.tip.clone())
    })
    .await
}

pub async fn run(root: PathBuf, bind: &str, port: u16) -> Result<()> {
    community(&root).context("Run `members init` before serving a community")?;
    let app = Arc::new(App {
        root,
        lock: Mutex::new(()),
    });
    let router = Router::new()
        .route("/info", get(info))
        .route("/proposals", get(list).post(push))
        .route("/proposals/{id}", get(fetch))
        .route("/votes", post(vote))
        .route("/merge", post(merge))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind((bind, port)).await?;
    println!("Serving on http://{}", listener.local_addr()?);
    axum::serve(listener, router).await?;
    Ok(())
}
