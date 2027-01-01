//! Talking to a community server. Nothing the server says is taken on trust:
//! member lists, approvals and commits are all checked locally.

use crate::display::safe;
use crate::fsutil::write_file_atomic;
use crate::identity::get_or_create_identity;
use crate::members;
use crate::output::Format;
use crate::proposals::{self, Vote};
use crate::repo::FORMAT;
use crate::server::{Info, MissingReply, MissingRequest, Push, Signed, Summary};
use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const REMOTE_FILE: &str = ".protovcs/remote";
const REMOTES_FILE: &str = ".protovcs/remotes";

#[derive(Default, Serialize, Deserialize)]
struct Remotes {
    #[serde(flatten)]
    urls: BTreeMap<String, String>,
}

fn load_remotes(root: &Path) -> Result<Remotes> {
    let path = root.join(REMOTES_FILE);
    if path.exists() {
        return Ok(serde_json::from_slice(&fs::read(path)?)?);
    }
    let mut remotes = Remotes::default();
    if let Ok(url) = fs::read_to_string(root.join(REMOTE_FILE)) {
        remotes.urls.insert("origin".into(), url.trim().to_string());
    }
    Ok(remotes)
}

fn save_remotes(root: &Path, remotes: &Remotes) -> Result<()> {
    write_file_atomic(&root.join(REMOTES_FILE), &serde_json::to_vec_pretty(remotes)?)?;
    if let Some(origin) = remotes.urls.get("origin") {
        write_file_atomic(&root.join(REMOTE_FILE), origin.as_bytes())?;
    }
    Ok(())
}

fn address(root: &Path) -> Result<String> {
    address_named(root, "origin")
}

fn address_named(root: &Path, name: &str) -> Result<String> {
    let remotes = load_remotes(root)?;
    remotes
        .urls
        .get(name)
        .cloned()
        .with_context(|| format!("No remote named '{name}'. Use `clone` or `remote add`."))
}

pub fn add_remote(root: &Path, name: &str, url: &str) -> Result<()> {
    if name.is_empty() || name.contains(['/', '\\', ' ']) {
        anyhow::bail!("Invalid remote name");
    }
    let mut remotes = load_remotes(root)?;
    if remotes.urls.contains_key(name) {
        anyhow::bail!("Remote '{name}' already exists");
    }
    remotes
        .urls
        .insert(name.to_string(), url.trim_end_matches('/').to_string());
    save_remotes(root, &remotes)?;
    println!("Added remote {name}");
    Ok(())
}

pub fn list_remotes(root: &Path) -> Result<()> {
    let remotes = load_remotes(root)?;
    if remotes.urls.is_empty() {
        println!("No remotes.");
        return Ok(());
    }
    for (name, url) in remotes.urls {
        println!("{name}\t{url}");
    }
    Ok(())
}

pub fn remove_remote(root: &Path, name: &str) -> Result<()> {
    let mut remotes = load_remotes(root)?;
    if remotes.urls.remove(name).is_none() {
        anyhow::bail!("No remote named '{name}'");
    }
    save_remotes(root, &remotes)?;
    if name == "origin" {
        let _ = fs::remove_file(root.join(REMOTE_FILE));
    }
    println!("Removed remote {name}");
    Ok(())
}

pub(crate) const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()
        .context("Could not build the HTTP client")
}

async fn read<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    let status = response.status();
    if !status.is_success() {
        let text = response.text().await.unwrap_or_default();
        anyhow::bail!("Server refused ({}): {}", status, safe(&text));
    }
    let bytes = response.bytes().await.context("Unreadable reply from server")?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        anyhow::bail!("Server reply is larger than {} bytes", MAX_RESPONSE_BYTES);
    }
    serde_json::from_slice(&bytes).context("Unreadable reply from server")
}

async fn get<T: DeserializeOwned>(base: &str, path: &str) -> Result<T> {
    let mut last = None;
    for attempt in 0..3 {
        match client()?
            .get(format!("{base}{path}"))
            .header("X-ProtoVCS-API", "2")
            .send()
            .await
        {
            Ok(response) => return read(response).await,
            Err(err) => {
                last = Some(err);
                if attempt < 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(200 * (attempt + 1))).await;
                }
            }
        }
    }
    Err(last.context("Server did not reply")?).context("Could not reach the community server")
}

async fn send<T: DeserializeOwned>(base: &str, path: &str, body: &impl Serialize) -> Result<T> {
    read(
        client()?
            .post(format!("{base}{path}"))
            .header("X-ProtoVCS-API", "2")
            .json(body)
            .send()
            .await?,
    )
    .await
}

fn community(root: &Path) -> Result<String> {
    Ok(members::history(root)?
        .pop()
        .context("No member list")?
        .0)
}

async fn download_tip(root: &Path, base: &str, tip: &str) -> Result<()> {
    let have = proposals::local_object_ids(root)?;
    match send::<MissingReply>(
        base,
        "/missing",
        &MissingRequest {
            tip: tip.to_string(),
            have,
        },
    )
    .await
    {
        Ok(reply) => {
            proposals::store_received(root, &reply.objects)?;
            // Confirm the tip and its history are complete and signed.
            proposals::admit(
                root,
                &proposals::Bundle {
                    tip: tip.to_string(),
                    objects: Vec::new(),
                    votes: Vec::new(),
                },
            )?;
            Ok(())
        }
        Err(err) => {
            let text = format!("{err:#}");
            if !text.contains("404") && !text.contains("405") {
                return Err(err);
            }
            let bundle = get(base, &format!("/proposals/{tip}")).await?;
            proposals::admit(root, &bundle)?;
            Ok(())
        }
    }
}

/// Get the member list, approvals and approved `main`, checking all of it.
pub async fn pull(root: &Path, trust: Option<String>) -> Result<()> {
    pull_from(root, "origin", trust).await
}

pub async fn pull_from(root: &Path, remote: &str, trust: Option<String>) -> Result<()> {
    let base = address_named(root, remote)?;
    let info: Info = get(&base, "/info").await?;
    members::import_texts(root, &info.members, trust)?;
    if let Some(main) = proposals::latest_tip(&info.decisions)? {
        download_tip(root, &base, &main).await?;
    }
    proposals::adopt_decisions(root, &info.decisions)
}

pub async fn clone(url: &str, dir: &Path, trust: String) -> Result<()> {
    if dir.exists() && fs::read_dir(dir)?.next().is_some() {
        anyhow::bail!("{:?} is not empty", dir);
    }
    let meta = dir.join(".protovcs");
    fs::create_dir_all(meta.join("objects"))?;
    fs::create_dir_all(meta.join("refs/heads"))?;
    fs::write(meta.join("HEAD"), "ref: refs/heads/main\n")?;
    fs::write(meta.join("format"), FORMAT)?;
    let url = url.trim_end_matches('/');
    let mut remotes = Remotes::default();
    remotes.urls.insert("origin".into(), url.to_string());
    save_remotes(dir, &remotes)?;
    if let Err(e) = pull(dir, Some(trust)).await {
        // Leave nothing half-made behind, so the clone can be retried.
        let _ = fs::remove_dir_all(&meta);
        return Err(e);
    }
    println!("Cloned into {:?}. Set user.name and user.email before committing.", dir);
    Ok(())
}

/// Send a branch to the community as a proposal. `main` there does not move.
pub async fn push(root: &Path, branch: Option<String>) -> Result<()> {
    let base = address(root)?;
    let bundle = proposals::unmerged_bundle(root, branch)?;
    let key = get_or_create_identity(root)?;
    let auth = Signed::new("PUSH", &community(root)?, &bundle.tip, &key);
    let tip: String = send(&base, "/proposals", &Push { auth, bundle }).await?;
    println!("Proposed {tip}. It waits for the Gates to vote.");
    Ok(())
}

pub async fn list(root: &Path, format: Format) -> Result<()> {
    let found: Vec<Summary> = get(&address(root)?, "/proposals").await?;
    proposals::print_summaries(&found, format)
}

/// Turn a short proposal ID from the server's list into the full one.
async fn full_id(base: &str, prefix: &str) -> Result<String> {
    let proposals: Vec<Summary> = get(base, "/proposals").await?;
    let mut found = proposals
        .into_iter()
        .filter(|p| prefix.len() >= 4 && p.tip.starts_with(prefix));
    let first = found.next().context("No such proposal on the server")?;
    if found.next().is_some() {
        anyhow::bail!("That ID matches more than one proposal");
    }
    Ok(first.tip)
}

/// Download a proposal so it can be reviewed with `proposal show`.
pub async fn fetch(root: &Path, prefix: &str) -> Result<()> {
    let base = address(root)?;
    pull(root, None).await?;
    let id = full_id(&base, prefix).await?;
    download_tip(root, &base, &id).await?;
    let bundle = get(&base, &format!("/proposals/{id}")).await?;
    proposals::admit(root, &bundle)?;
    println!("Fetched {id}. Review it with `proposal show`.");
    Ok(())
}

/// Vote on a proposal you have fetched, so you only vote on what you hold.
pub async fn vote(root: &Path, prefix: &str, approve: bool, comment: String) -> Result<()> {
    let base = address(root)?;
    let vote: Vote = proposals::make_vote(root, prefix, approve, comment)?;
    let binding: bool = send(&base, "/votes", &vote).await?;
    println!(
        "Vote sent ({}).",
        if binding { "binding" } else { "community, not counted" }
    );
    Ok(())
}

pub async fn merge(root: &Path, prefix: &str) -> Result<()> {
    let base = address(root)?;
    let tip = full_id(&base, prefix).await?;
    let key = get_or_create_identity(root)?;
    let request = Signed::new("MERGE", &community(root)?, &tip, &key);
    let _: String = send(&base, "/merge", &request).await?;
    println!("Merged on the server.");
    pull(root, None).await
}
