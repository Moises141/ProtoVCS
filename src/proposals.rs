//! Proposals, votes and the record of how `main` moved.
//!
//! A proposal is identified by its tip commit, so a vote covers exactly that
//! commit and its history. Anyone may vote; only current Gates are binding.
//! `main` moves when more than half of the Gates approve, and each move is
//! stored as a `decision` object that anyone can check later.

use crate::commands::checkout::cmd_checkout_in_repo;
use crate::display::safe_line;
use crate::fsutil::write_file_atomic;
use crate::members;
use crate::network::get_or_create_identity;
use crate::objects::{
    normalize_hash, read_object, read_verified_commit, read_verified_tree, resolve_head,
    validate_branch_name, write_object, Kind, Tree,
};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

const PROPOSALS: &str = ".protovcs/proposals";
const DECISIONS: &str = ".protovcs/refs/decisions";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Vote {
    pub tip: String,
    /// The trusted root, so a vote does not carry over to a fork.
    pub root: String,
    pub approve: bool,
    pub time: i64,
    pub voter: String,
    pub comment: String,
    pub signature: String,
}

impl Vote {
    fn message(&self) -> Result<Vec<u8>> {
        let fields = (&self.tip, &self.root, self.approve, self.time, &self.voter, &self.comment);
        let mut message = b"PROTOVCS:PROPOSAL-VOTE:v1\0".to_vec();
        message.extend(serde_json::to_vec(&fields)?);
        Ok(message)
    }

    fn new(tip: &str, root: &str, approve: bool, comment: String, key: &SigningKey) -> Result<Self> {
        let mut vote = Vote {
            tip: tip.to_string(),
            root: root.to_string(),
            approve,
            time: Utc::now().timestamp_millis(),
            voter: hex::encode(key.verifying_key().to_bytes()),
            comment,
            signature: String::new(),
        };
        vote.signature = hex::encode(key.sign(&vote.message()?).to_bytes());
        Ok(vote)
    }

    fn verify(&self) -> Result<()> {
        if normalize_hash(&self.tip)? != self.tip {
            bail!("A vote must name a lowercase commit ID");
        }
        let key: [u8; 32] = hex::decode(&self.voter)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("A voter key must be 32 bytes"))?;
        let parsed = VerifyingKey::from_bytes(&key)?;
        if hex::encode(key) != self.voter || parsed.is_weak() {
            bail!("Not a valid lowercase voter key");
        }
        let signature: [u8; 64] = hex::decode(&self.signature)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("A signature must be 64 bytes"))?;
        parsed
            .verify_strict(&self.message()?, &Signature::from_bytes(&signature))
            .map_err(|_| anyhow::anyhow!("Bad vote signature from {}", self.voter))
    }
}

/// Why `main` moved: the votes, and the member list that made them binding.
#[derive(Debug, Serialize, Deserialize)]
struct Decision {
    previous: Option<String>,
    tip: String,
    members: String,
    votes: Vec<Vote>,
}

/// Every commit reachable from `tip`, including `tip` itself.
fn ancestors(root: &Path, tip: &str) -> Result<HashSet<String>> {
    let mut seen = HashSet::new();
    let mut queue = VecDeque::from([tip.to_string()]);
    while let Some(id) = queue.pop_front() {
        if seen.insert(id.clone()) {
            queue.extend(read_verified_commit(root, &id)?.parents);
        }
    }
    Ok(seen)
}

fn vote_dir(root: &Path, tip: &str) -> Result<PathBuf> {
    Ok(root.join(PROPOSALS).join(normalize_hash(tip)?))
}

/// Accept a full ID or an unambiguous start of one.
fn find_proposal(root: &Path, prefix: &str) -> Result<String> {
    let mut found = list_ids(root)?
        .into_iter()
        .filter(|id| !prefix.is_empty() && id.starts_with(prefix));
    let id = found.next().with_context(|| format!("No proposal '{}'", prefix))?;
    if found.next().is_some() {
        bail!("'{}' matches more than one proposal", prefix);
    }
    Ok(id)
}

fn list_ids(root: &Path) -> Result<Vec<String>> {
    let dir = root.join(PROPOSALS);
    let mut ids = Vec::new();
    if dir.exists() {
        for entry in fs::read_dir(dir)? {
            ids.push(entry?.file_name().to_string_lossy().into_owned());
        }
    }
    ids.sort();
    Ok(ids)
}

fn load_votes(root: &Path, tip: &str) -> Result<BTreeMap<String, Vote>> {
    let mut votes = BTreeMap::new();
    for entry in fs::read_dir(vote_dir(root, tip)?)? {
        let vote: Vote = serde_json::from_slice(&fs::read(entry?.path())?)?;
        vote.verify()?;
        if vote.tip == tip {
            votes.insert(vote.voter.clone(), vote);
        }
    }
    Ok(votes)
}

/// Keep only each voter's newest vote.
fn save_vote(root: &Path, vote: &Vote) -> Result<()> {
    vote.verify()?;
    let path = vote_dir(root, &vote.tip)?.join(&vote.voter);
    if path.exists() {
        let old: Vote = serde_json::from_slice(&fs::read(&path)?)?;
        if old.time >= vote.time {
            return Ok(());
        }
    }
    write_file_atomic(&path, &serde_json::to_vec_pretty(vote)?)
}

fn read_decision(root: &Path, id: &str) -> Result<Decision> {
    let (kind, content) = read_object(root, id)?;
    if kind != Kind::Decision {
        bail!("Object {} is not a decision", id);
    }
    Ok(serde_json::from_slice(&content)?)
}

fn decision_head(root: &Path) -> Result<Option<String>> {
    let path = root.join(DECISIONS);
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(normalize_hash(fs::read_to_string(path)?.trim())?))
}

/// Check every move of `main` against the member list of its time.
/// Returns the decisions, newest first.
fn verified_decisions(root: &Path) -> Result<Vec<(String, String)>> {
    // Includes lists from before any fork, so older approvals stay checkable.
    let lists = members::lineage(root)?;

    let mut chain = Vec::new();
    let mut next = decision_head(root)?;
    while let Some(id) = next {
        let decision = read_decision(root, &id)?;
        next = decision.previous.clone();
        chain.push((id, decision));
    }

    let mut list_index = 0;
    let mut previous_tip: Option<String> = None;
    for (id, decision) in chain.iter().rev() {
        let position = lists
            .iter()
            .position(|list| list.id == decision.members)
            .with_context(|| format!("Decision {} uses an unknown member list", id))?;
        if position < list_index {
            bail!("Decision {} goes back to an older member list", id);
        }
        list_index = position;
        let list = &lists[position];
        let gates = &list.record.gates;

        let mut approvals = HashSet::new();
        for vote in &decision.votes {
            vote.verify()?;
            if vote.approve
                && vote.tip == decision.tip
                && vote.root == list.root
                && gates.contains(&vote.voter)
            {
                approvals.insert(&vote.voter);
            }
        }
        if approvals.len() <= gates.len() / 2 {
            bail!("Decision {} lacks a majority of Gates", id);
        }
        let history = ancestors(root, &decision.tip)?;
        if previous_tip.as_ref().is_some_and(|p| !history.contains(p)) {
            bail!("Decision {} rewrites the history of main", id);
        }
        previous_tip = Some(decision.tip.clone());
    }
    Ok(chain.into_iter().map(|(id, d)| (id, d.tip)).collect())
}

#[derive(Serialize, Deserialize)]
struct Bundle {
    tip: String,
    /// (type, content in hex) for every commit, tree and blob.
    objects: Vec<(String, String)>,
    votes: Vec<Vote>,
}

/// Every object needed to rebuild `tip` and its whole history.
fn closure(root: &Path, tip: &str) -> Result<BTreeMap<String, (Kind, Vec<u8>)>> {
    let mut objects = BTreeMap::new();
    let mut trees = VecDeque::new();
    for id in ancestors(root, tip)? {
        trees.push_back(read_verified_commit(root, &id)?.tree);
        objects.insert(id.clone(), read_object(root, &id)?);
    }
    while let Some(id) = trees.pop_front() {
        if objects.contains_key(&id) {
            continue;
        }
        let (kind, content) = read_object(root, &id)?;
        if kind == Kind::Tree {
            for entry in crate::objects::parse_tree(&content)? {
                trees.push_back(entry.id);
            }
        }
        objects.insert(id, (kind, content));
    }
    Ok(objects)
}

/// Propose a local branch (or the current commit) in this repository.
pub fn create(root: &Path, branch: Option<String>) -> Result<()> {
    let tip = match branch {
        Some(name) => {
            validate_branch_name(&name)?;
            let text = fs::read_to_string(root.join(".protovcs/refs/heads").join(&name))
                .with_context(|| format!("No branch '{}'", name))?;
            normalize_hash(text.trim())?
        }
        None => resolve_head(root)?.0.context("Nothing committed yet")?,
    };
    closure(root, &tip)?;
    fs::create_dir_all(vote_dir(root, &tip)?)?;
    println!("Proposed {}", tip);
    Ok(())
}

/// Write a branch, or an existing proposal and its votes, to a file.
pub fn export(root: &Path, target: Option<String>, output: &Path) -> Result<()> {
    let tip = match target {
        Some(name) if validate_branch_name(&name).is_ok()
            && root.join(".protovcs/refs/heads").join(&name).exists() =>
        {
            let text = fs::read_to_string(root.join(".protovcs/refs/heads").join(&name))?;
            normalize_hash(text.trim())?
        }
        Some(prefix) => find_proposal(root, &prefix)?,
        None => resolve_head(root)?.0.context("Nothing committed yet")?,
    };
    let votes = if vote_dir(root, &tip)?.exists() {
        load_votes(root, &tip)?.into_values().collect()
    } else {
        Vec::new()
    };
    let objects = closure(root, &tip)?
        .into_values()
        .map(|(kind, content)| (kind.name().to_string(), hex::encode(content)))
        .collect();
    let bundle = Bundle { tip: tip.clone(), objects, votes };
    fs::write(output, serde_json::to_vec(&bundle)?)?;
    println!("Exported proposal {}", tip);
    Ok(())
}

/// Store a proposal from a file. This never changes any branch.
pub fn import(root: &Path, file: &Path) -> Result<()> {
    let bundle: Bundle = serde_json::from_slice(&fs::read(file)?)?;
    let tip = normalize_hash(&bundle.tip)?;
    for (kind, content) in &bundle.objects {
        let kind = match kind.as_str() {
            "blob" => Kind::Blob,
            "tree" => Kind::Tree,
            "commit" => Kind::Commit,
            other => bail!("A proposal cannot carry a '{}' object", other),
        };
        write_object(root, kind, &hex::decode(content)?)?;
    }
    // Fails if anything is missing, altered or unsigned.
    for id in ancestors(root, &tip)? {
        let tree = read_verified_commit(root, &id)?.tree;
        read_verified_tree(root, &tree)?;
    }
    closure(root, &tip)?;
    fs::create_dir_all(vote_dir(root, &tip)?)?;
    for vote in bundle.votes.iter().filter(|v| v.tip == tip) {
        save_vote(root, vote)?;
    }
    println!("Imported proposal {}", tip);
    Ok(())
}

/// (approvals, rejections, approvals needed) counting current Gates only.
fn tally(root: &Path, tip: &str) -> Result<(usize, usize, usize)> {
    let lists = members::history(root)?;
    let gates = &lists[0].1.gates;
    let root_id = &lists[lists.len() - 1].0;
    let votes = load_votes(root, tip)?;
    let binding = |approve| {
        votes
            .values()
            .filter(|v| v.approve == approve && v.root == *root_id && gates.contains(&v.voter))
            .count()
    };
    Ok((binding(true), binding(false), gates.len() / 2 + 1))
}

pub fn list(root: &Path) -> Result<()> {
    for tip in list_ids(root)? {
        let commit = read_verified_commit(root, &tip)?;
        let (yes, no, needed) = tally(root, &tip)?;
        let title = commit.message.lines().next().unwrap_or("");
        println!(
            "{} {}/{} approve, {} reject  {}",
            &tip[..8],
            yes,
            needed,
            no,
            safe_line(title)
        );
    }
    Ok(())
}

fn main_tip(root: &Path) -> Result<Option<String>> {
    Ok(verified_decisions(root)?.first().map(|(_, tip)| tip.clone()))
}

fn print_changes(old: &Tree, new: &Tree) {
    let mut paths: Vec<&String> = old.entries.keys().chain(new.entries.keys()).collect();
    paths.sort();
    paths.dedup();
    for path in paths {
        let mark = match (old.entries.get(path), new.entries.get(path)) {
            (None, _) => "added",
            (_, None) => "deleted",
            (a, b) if a != b || old.executable.contains(path) != new.executable.contains(path) => {
                "modified"
            }
            _ => continue,
        };
        println!("  {:8} {}", mark, safe_line(path));
    }
}

/// The new commits, their signers, the changed files and the votes.
pub fn show(root: &Path, prefix: &str) -> Result<()> {
    let tip = find_proposal(root, prefix)?;
    let base = main_tip(root)?;
    let merged = match &base {
        Some(base) => ancestors(root, base)?,
        None => HashSet::new(),
    };
    println!("Proposal {}", tip);
    let mut commits = Vec::new();
    for id in ancestors(root, &tip)? {
        if !merged.contains(&id) {
            commits.push((read_verified_commit(root, &id)?, id));
        }
    }
    commits.sort_by_key(|(c, _)| c.committer.time);
    for (commit, id) in &commits {
        let title = commit.message.lines().next().unwrap_or("");
        let key = commit.committer.key.as_deref().unwrap_or("");
        let name = safe_line(&commit.author.name);
        println!("commit {} by {} (key {})", &id[..8], name, key);
        println!("  {}", safe_line(title));
    }
    let old = match &base {
        Some(base) => read_verified_tree(root, &read_verified_commit(root, base)?.tree)?,
        None => Tree::default(),
    };
    println!("Files compared with main:");
    let new = read_verified_tree(root, &read_verified_commit(root, &tip)?.tree)?;
    print_changes(&old, &new);

    let gates = members::history(root)?.remove(0).1.gates;
    for vote in load_votes(root, &tip)?.values() {
        println!(
            "{} by {} {} {}",
            if vote.approve { "approve" } else { "reject" },
            &vote.voter[..8],
            if gates.contains(&vote.voter) { "(Gate)" } else { "(community)" },
            safe_line(&vote.comment)
        );
    }
    Ok(())
}

pub fn vote(root: &Path, prefix: &str, approve: bool, comment: String) -> Result<()> {
    let tip = find_proposal(root, prefix)?;
    let lists = members::history(root)?;
    let key = get_or_create_identity(root)?;
    let vote = Vote::new(&tip, &lists[lists.len() - 1].0, approve, comment, &key)?;
    save_vote(root, &vote)?;
    let binding = lists[0].1.gates.contains(&vote.voter);
    println!(
        "Vote recorded ({}).",
        if binding { "binding" } else { "community, not counted" }
    );
    Ok(())
}

/// Move `main` to an approved proposal.
pub fn merge(root: &Path, prefix: &str) -> Result<()> {
    let tip = find_proposal(root, prefix)?;
    let base = main_tip(root)?;
    let (yes, _, needed) = tally(root, &tip)?;
    if yes < needed {
        bail!("Needs {} Gate approvals, has {}", needed, yes);
    }
    if let Some(base) = &base {
        let history = ancestors(root, &tip)?;
        if !history.contains(base) {
            if ancestors(root, base)?.is_disjoint(&history) {
                bail!("This proposal shares no history with main. Import main, check it out, and commit your changes on top of it.");
            }
            bail!("main has moved on. The author must build on the new main and propose again.");
        }
        if *base == tip {
            bail!("Already merged");
        }
    }

    let main_ref = root.join(".protovcs/refs/heads/main");
    if main_ref.exists() {
        let local = normalize_hash(fs::read_to_string(&main_ref)?.trim())?;
        if !ancestors(root, &tip)?.contains(&local) {
            bail!("Your local main has commits this would drop. Run `proposal restore-main` to save them to a backup branch.");
        }
    }
    let on_main = resolve_head(root)?.1.as_deref() == Some("main");
    if on_main {
        // Update the files too. This refuses to overwrite uncommitted work.
        cmd_checkout_in_repo(root, &tip)?;
    }
    let decision = Decision {
        previous: decision_head(root)?,
        tip: tip.clone(),
        members: members::history(root)?.remove(0).0,
        votes: load_votes(root, &tip)?.into_values().collect(),
    };
    let id = write_object(root, Kind::Decision, &serde_json::to_vec(&decision)?)?;
    write_file_atomic(&root.join(DECISIONS), id.as_bytes())?;
    write_file_atomic(&main_ref, tip.as_bytes())?;
    if on_main {
        write_file_atomic(&root.join(".protovcs/HEAD"), b"ref: refs/heads/main\n")?;
    }
    println!("main is now {}", tip);
    Ok(())
}

/// Put `main` back on the last approved commit, keeping anything that was
/// committed to it directly on a backup branch.
pub fn restore_main(root: &Path) -> Result<()> {
    let approved = main_tip(root)?.context("Nothing has been approved yet")?;
    let main_ref = root.join(".protovcs/refs/heads/main");
    let local = normalize_hash(fs::read_to_string(&main_ref)?.trim())?;
    if local == approved {
        println!("main is already on the approved commit.");
        return Ok(());
    }
    let backup = format!("main-backup-{}", &local[..12]);
    write_file_atomic(&root.join(".protovcs/refs/heads").join(&backup), local.as_bytes())?;

    let on_main = resolve_head(root)?.1.as_deref() == Some("main");
    if on_main {
        // Refuses to overwrite uncommitted work.
        cmd_checkout_in_repo(root, &approved)?;
    }
    write_file_atomic(&main_ref, approved.as_bytes())?;
    if on_main {
        write_file_atomic(&root.join(".protovcs/HEAD"), b"ref: refs/heads/main\n")?;
    }
    println!("Saved your commits on '{}'. main is back at {}", backup, approved);
    Ok(())
}

/// Verify every merge, and that `main` is exactly what was approved.
pub fn verify_main(root: &Path) -> Result<()> {
    let decisions = verified_decisions(root)?;
    let approved = &decisions.first().context("Nothing has been approved yet")?.1;
    let actual = fs::read_to_string(root.join(".protovcs/refs/heads/main"))?;
    if actual.trim() != approved {
        bail!("main is at {}, but the Gates approved {}", actual.trim(), approved);
    }
    println!("main is verified: {} approved merge(s).", decisions.len());
    Ok(())
}
