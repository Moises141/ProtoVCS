//! Talking to a community server. Nothing the server says is taken on trust:
//! member lists, approvals and commits are all checked locally.

use crate::display::{safe, safe_line};
use crate::fsutil::write_file_atomic;
use crate::identity::get_or_create_identity;
use crate::members;
use crate::proposals::{self, Vote};
use crate::repo::FORMAT;
use crate::server::{Info, Push, Signed, Summary};
use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs;
use std::path::Path;

const REMOTE_FILE: &str = ".protovcs/remote";

fn address(root: &Path) -> Result<String> {
    fs::read_to_string(root.join(REMOTE_FILE))
        .context("No community server is set. Use `clone` to get a copy.")
}

async fn read<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    let status = response.status();
    if !status.is_success() {
        let text = response.text().await.unwrap_or_default();
        anyhow::bail!("Server refused ({}): {}", status, safe(&text));
    }
    response.json().await.context("Unreadable reply from server")
}

async fn get<T: DeserializeOwned>(base: &str, path: &str) -> Result<T> {
    read(reqwest::get(format!("{base}{path}")).await?).await
}

async fn send<T: DeserializeOwned>(base: &str, path: &str, body: &impl Serialize) -> Result<T> {
    let client = reqwest::Client::new();
    read(client.post(format!("{base}{path}")).json(body).send().await?).await
}

fn community(root: &Path) -> Result<String> {
    Ok(members::history(root)?
        .pop()
        .context("No member list")?
        .0)
}

/// Get the member list, approvals and approved `main`, checking all of it.
pub async fn pull(root: &Path, trust: Option<String>) -> Result<()> {
    let base = address(root)?;
    let info: Info = get(&base, "/info").await?;
    members::import_texts(root, &info.members, trust)?;
    if let Some(main) = proposals::latest_tip(&info.decisions)? {
        let bundle = get(&base, &format!("/proposals/{main}")).await?;
        proposals::admit(root, &bundle)?;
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
    write_file_atomic(&dir.join(REMOTE_FILE), url.as_bytes())?;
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

pub async fn list(root: &Path) -> Result<()> {
    let proposals: Vec<Summary> = get(&address(root)?, "/proposals").await?;
    for p in proposals {
        println!(
            "{} {}/{} approve, {} reject  {}",
            safe_line(p.tip.get(..8).unwrap_or(&p.tip)),
            p.approve,
            p.needed,
            p.reject,
            safe_line(&p.title)
        );
    }
    Ok(())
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
