//! The signed member list. Each version is a `members` object that points to
//! the one before it, and is checked against the rules of that earlier version.
//!
//! - `genesis`: signed by the Host, who is also the first Gate.
//! - `change`: signed by more than half of the previous Gates. When exactly one
//!   Gate is removed and at least two others remain, the removed Gate is not
//!   counted, but the number of signatures must still be more than half of the
//!   previous Gates. Adding and removing Gates in the same step is refused.
//!   The Host cannot be removed.
//! - `handover`: the Host passes the role on. Both the old and new Host sign.
//! - `reset`: the emergency override. The Host alone replaces the Gates and
//!   must give a reason.
//! - `fork`: a new Host starts over from an existing history. It becomes a new
//!   root of trust, and people choose whether to follow it.

use crate::display::safe_line;
use crate::fsutil::write_file_atomic;
use crate::identity::{
    get_or_create_identity, load_hybrid_identity, promote_staged_identity, stage_next_identity,
};
use zeroize::Zeroize;
use crate::hybrid::{
    DOMAIN_MEMBERS, HybridKeyPair, MLDSA65_PUBLIC_LEN, MLDSA65_SIG_LEN, TAG_MLDSA65,
    decode_tagged, encode_tagged, verify_mldsa65,
};
use crate::objects::{normalize_hash, object_id, read_object, write_object, Kind};
use crate::output::{self, Format};
use serde::Serialize;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const HEAD_FILE: &str = ".protovcs/refs/members";
/// The genesis or fork record this copy of the repository trusts.
const ROOT_FILE: &str = ".protovcs/trust_root";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Genesis,
    Change,
    Handover,
    Reset,
    Fork,
    Upgrade,
    Rotate,
}

impl Action {
    const ALL: [Action; 7] = [
        Action::Genesis,
        Action::Change,
        Action::Handover,
        Action::Reset,
        Action::Fork,
        Action::Upgrade,
        Action::Rotate,
    ];

    fn name(self) -> &'static str {
        match self {
            Action::Genesis => "genesis",
            Action::Change => "change",
            Action::Handover => "handover",
            Action::Reset => "reset",
            Action::Fork => "fork",
            Action::Upgrade => "upgrade",
            Action::Rotate => "rotate",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Record {
    pub previous: Option<String>,
    pub action: Action,
    pub time: i64,
    pub host: String,
    pub gates: BTreeSet<String>,
    pub reason: Option<String>,
    /// The last approval of `main` made under the previous list. Approvals
    /// after it must use this list or a newer one.
    pub decisions: Option<String>,
    pub signatures: BTreeMap<String, String>,
    /// Upgrade records only: the member's ML-DSA-65 public key, `mldsa65:<base64>`, by Ed25519 key.
    pub pq_keys: BTreeMap<String, String>,
    /// Upgrade records only: the member's ML-DSA-65 signature over the same message as its Ed25519 signature.
    pub pq_signatures: BTreeMap<String, String>,
    /// Hybrid records carry an ML-DSA-65 signature for every Ed25519 signature. Signed as part of the body.
    pub hybrid: bool,
}

fn verifying_key(key: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = hex::decode(key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("A key must be 32 bytes"))?;
    let parsed = VerifyingKey::from_bytes(&bytes)?;
    if hex::encode(bytes) != key || parsed.is_weak() {
        bail!("Not a valid lowercase public key: {}", key);
    }
    Ok(parsed)
}

fn public_hex(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

impl Record {
    fn body(&self) -> String {
        let mut text = format!(
            "previous {}\naction {}\ntime {}\nhost {}\n",
            self.previous.as_deref().unwrap_or("none"),
            self.action.name(),
            self.time,
            self.host
        );
        for gate in &self.gates {
            text.push_str(&format!("gate {}\n", gate));
        }
        for (member, pq_key) in &self.pq_keys {
            text.push_str(&format!("pq-key {} {}\n", member, pq_key));
        }
        if let Some(reason) = &self.reason {
            text.push_str(&format!("reason {}\n", reason));
        }
        if self.action != Action::Genesis {
            let boundary = self.decisions.as_deref().unwrap_or("none");
            text.push_str(&format!("decisions {}\n", boundary));
        }
        if self.hybrid {
            text.push_str("hybrid yes\n");
        }
        text
    }

    pub fn encode(&self) -> String {
        let mut text = self.body();
        for (key, signature) in &self.signatures {
            text.push_str(&format!("signature {} {}\n", key, signature));
        }
        for (key, signature) in &self.pq_signatures {
            text.push_str(&format!("pq-signature {} {}\n", key, signature));
        }
        text
    }

    /// Parse a record, accepting only the exact form `encode` writes.
    pub fn parse(text: &str) -> Result<Self> {
        let mut previous = None;
        let (mut action, mut time, mut host, mut reason) = (None, None, None, None);
        let mut gates = BTreeSet::new();
        let mut decisions = None;
        let mut signatures = BTreeMap::new();
        let mut pq_keys = BTreeMap::new();
        let mut pq_signatures = BTreeMap::new();
        let mut hybrid = false;
        for line in text.lines() {
            let (field, value) = line.split_once(' ').context("Malformed member list")?;
            match field {
                "previous" if value == "none" => previous = None,
                "previous" => previous = Some(normalize_hash(value)?),
                "action" => action = Action::ALL.into_iter().find(|a| a.name() == value),
                "time" => time = value.parse().ok(),
                "host" => host = Some(value.to_string()),
                "gate" => {
                    gates.insert(value.to_string());
                }
                "reason" => reason = Some(value.to_string()),
                "decisions" if value == "none" => decisions = None,
                "decisions" => decisions = Some(normalize_hash(value)?),
                "signature" => {
                    let (key, sig) = value.split_once(' ').context("Malformed signature")?;
                    signatures.insert(key.to_string(), sig.to_string());
                }
                "hybrid" => hybrid = value == "yes",
                "pq-key" => {
                    let (key, pq) = value.split_once(' ').context("Malformed PQ key")?;
                    pq_keys.insert(key.to_string(), pq.to_string());
                }
                "pq-signature" => {
                    let (key, sig) = value.split_once(' ').context("Malformed PQ signature")?;
                    pq_signatures.insert(key.to_string(), sig.to_string());
                }
                _ => bail!("Unknown field in member list: {}", field),
            }
        }
        let record = Record {
            previous,
            action: action.context("Member list has no valid action")?,
            time: time.context("Member list has no valid time")?,
            host: host.context("Member list has no host")?,
            gates,
            reason,
            decisions,
            signatures,
            pq_keys,
            pq_signatures,
            hybrid,
        };
        if record.encode() != text {
            bail!("Member list is not in canonical form");
        }
        Ok(record)
    }

    fn message(&self) -> Vec<u8> {
        // Hybrid records use the v3 domain. Classical records keep their v1 tag.
        let tag = if self.hybrid {
            DOMAIN_MEMBERS
        } else {
            "PROTOVCS:MEMBERS:v1"
        };
        format!("{tag}\0{}", self.body()).into_bytes()
    }

    /// Sign a hybrid record with both keys of one identity.
    pub fn sign_hybrid(&mut self, pair: &HybridKeyPair) -> Result<()> {
        if !self.hybrid {
            bail!("Only hybrid records take PQ signatures");
        }
        let sig = pair.sign(DOMAIN_MEMBERS, self.body().as_bytes())?;
        let me = hex::encode(pair.public().ed);
        self.signatures.insert(me.clone(), hex::encode(sig.ed));
        self.pq_signatures.insert(me, encode_tagged(TAG_MLDSA65, &sig.pq));
        Ok(())
    }

    pub fn sign(&mut self, key: &SigningKey) {
        let signature = hex::encode(key.sign(&self.message()).to_bytes());
        self.signatures.insert(public_hex(key), signature);
    }

    /// Keys with a valid signature. Any invalid signature rejects the record.
    fn signers(&self) -> Result<BTreeSet<&str>> {
        let message = self.message();
        self.signatures
            .iter()
            .map(|(key, signature)| {
                let bytes: [u8; 64] = hex::decode(signature)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("A signature must be 64 bytes"))?;
                verifying_key(key)?
                    .verify_strict(&message, &Signature::from_bytes(&bytes))
                    .map_err(|_| anyhow::anyhow!("Bad signature from {}", key))?;
                Ok(key.as_str())
            })
            .collect()
    }

    /// The Gates who vote on this change, and how many of them must sign.
    pub fn electorate<'a>(&self, previous: &'a Record) -> (BTreeSet<&'a str>, usize) {
        let mut voters: BTreeSet<&str> = previous.gates.iter().map(String::as_str).collect();
        let removed: Vec<&String> = previous.gates.difference(&self.gates).collect();
        if removed.len() == 1 && voters.len() >= 3 {
            voters.remove(removed[0].as_str());
        }
        // Majority of whoever may vote, and never less than a majority of the
        // previous Gates. Otherwise removing one Gate from 2k >= 4 could pass
        // with exactly half of the old electorate.
        let needed = (voters.len() / 2 + 1).max(previous.gates.len() / 2 + 1);
        (voters, needed)
    }

    /// Check this record against the one it replaces.
    pub fn check(&self, previous: Option<&Record>) -> Result<()> {
        for key in self.gates.iter().chain([&self.host]) {
            verifying_key(key)?;
        }
        if !self.gates.contains(&self.host) {
            bail!("The Host is always a Gate and cannot be removed");
        }
        if self.reason.as_ref().is_some_and(|r| r.trim().is_empty() || r.contains(['\r', '\n'])) {
            bail!("A reason must be a single line of text");
        }
        if matches!(self.action, Action::Reset | Action::Fork) && self.reason.is_none() {
            bail!("A {} needs a reason", self.action.name());
        }
        if !matches!(self.action, Action::Upgrade | Action::Rotate) && !self.pq_keys.is_empty() {
            bail!("Only an upgrade or rotation record may carry PQ keys");
        }
        if !self.hybrid && !self.pq_signatures.is_empty() {
            bail!("PQ signatures need a hybrid record");
        }
        if matches!(self.action, Action::Upgrade | Action::Rotate) && !self.hybrid {
            bail!("Upgrade and rotation records must be hybrid");
        }
        if self.hybrid {
            let ed: BTreeSet<&str> = self.signatures.keys().map(String::as_str).collect();
            let pq: BTreeSet<&str> = self.pq_signatures.keys().map(String::as_str).collect();
            if ed != pq {
                bail!("Every signature on a hybrid record needs a matching PQ signature");
            }
        }
        if matches!(self.action, Action::Genesis | Action::Fork) && self.hybrid {
            bail!("Genesis and Fork records are classical");
        }
        let signers = self.signers()?;
        let signed_by_host = signers.contains(self.host.as_str());

        if matches!(self.action, Action::Genesis | Action::Fork) {
            let linked = self.previous.is_some();
            if linked != (self.action == Action::Fork) || !signed_by_host {
                bail!("Invalid {} record", self.action.name());
            }
            return Ok(());
        }

        let previous = previous.context("Missing the previous member list")?;
        if previous.hybrid && !self.hybrid {
            bail!("A record after a hybrid record must be hybrid");
        }
        match self.action {
            Action::Change => {
                if self.host != previous.host {
                    bail!("Changing the Host needs a handover");
                }
                let added = self.gates.difference(&previous.gates).next().is_some();
                let removed = previous.gates.difference(&self.gates).next().is_some();
                if added && removed {
                    bail!("A change cannot add and remove Gates in the same step");
                }
                let (voters, needed) = self.electorate(previous);
                let votes = signers.iter().filter(|k| voters.contains(*k)).count();
                if votes < needed {
                    bail!("Needs {} Gate signatures, has {}", needed, votes);
                }
            }
            Action::Handover => {
                let mut expected = previous.gates.clone();
                expected.remove(&previous.host);
                expected.insert(self.host.clone());
                if self.host == previous.host || self.gates != expected {
                    bail!("A handover may only replace the Host");
                }
                if !signed_by_host || !signers.contains(previous.host.as_str()) {
                    bail!("A handover needs both the old and new Host to sign");
                }
            }
            Action::Reset => {
                if self.host != previous.host || !signed_by_host {
                    bail!("Only the Host can reset the Gates");
                }
            }
            Action::Upgrade => self.check_upgrade(previous, &signers)?,
            Action::Rotate => self.check_rotate(previous, &signers)?,
            Action::Genesis | Action::Fork => {}
        }
        Ok(())
    }

    /// A rotation replaces one Gate's ML-DSA-65 key. The Gate signs with the new key, and a majority
    /// of the Gates sign it. Nothing else may change.
    fn check_rotate(&self, previous: &Record, signers: &BTreeSet<&str>) -> Result<()> {
        if self.gates != previous.gates || self.host != previous.host {
            bail!("A key rotation may not change the Gates or the Host");
        }
        if self.pq_keys.len() != 1 {
            bail!("A rotation names exactly one member and one new PQ key");
        }
        let member = self.pq_keys.keys().next().context("A rotation needs a member")?.as_str();
        if !previous.gates.contains(member) {
            bail!("Only a Gate can rotate its key");
        }
        if !signers.contains(member) {
            bail!("A rotation must be signed by the member with the new key");
        }
        let (voters, needed) = self.electorate(previous);
        let votes = signers.iter().filter(|k| voters.contains(*k)).count();
        if votes < needed {
            bail!("Needs {} Gate signatures, has {}", needed, votes);
        }
        Ok(())
    }

    /// An upgrade binds one ML-DSA-65 key to a Gate. It changes nothing else, and the
    /// member must sign it with both keys. A member may register only one key.
    fn check_upgrade(&self, previous: &Record, signers: &BTreeSet<&str>) -> Result<()> {
        if self.gates != previous.gates || self.host != previous.host {
            bail!("An upgrade may not change the Gates or the Host");
        }
        if self.pq_keys.len() != 1 || self.pq_signatures.len() != 1 {
            bail!("An upgrade binds exactly one PQ key and carries one PQ signature");
        }
        let member = self.pq_keys.keys().next().context("An upgrade needs a member")?.as_str();
        if !previous.gates.contains(member) {
            bail!("Only a Gate can upgrade its key");
        }
        if signers.len() != 1 || !signers.contains(member) {
            bail!("An upgrade must be signed by the member it binds, and by no one else");
        }
        if previous.pq_keys.contains_key(member) {
            bail!("This member already has a PQ key; changing it needs a rotation");
        }
        let pq_key = &self.pq_keys[member];
        let pq_sig = self
            .pq_signatures
            .get(member)
            .context("An upgrade needs a PQ signature from the same member")?;
        let public = decode_tagged(TAG_MLDSA65, pq_key, MLDSA65_PUBLIC_LEN)?;
        let sig = decode_tagged(TAG_MLDSA65, pq_sig, MLDSA65_SIG_LEN)?;
        verify_mldsa65(&public, &self.message(), &sig)
            .context("Bad ML-DSA-65 signature on upgrade")
    }
}

/// A registered ML-DSA-65 key, and when it was registered (the upgrade record's time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqBinding {
    pub public: Vec<u8>,
    pub since: i64,
}

/// Each member's ML-DSA-65 keys, oldest first. A rotation adds an entry; an upgrade is the first.
pub type PqTimeline = BTreeMap<String, Vec<PqBinding>>;

/// The key a member had at `time`: the latest binding that had taken effect by then.
pub fn active_at<'a>(timeline: &'a PqTimeline, member: &str, time: i64) -> Option<&'a PqBinding> {
    timeline.get(member)?.iter().rev().find(|b| b.since <= time)
}

/// Each member's ML-DSA-65 keys, from verified records. An upgrade may register a first key only,
/// and a rotation must replace a registered key.
fn bindings_from(records: &[(String, Record)]) -> Result<PqTimeline> {
    let mut out: PqTimeline = BTreeMap::new();
    for (id, record) in records.iter().rev() {
        for (member, pq_key) in &record.pq_keys {
            let public = decode_tagged(TAG_MLDSA65, pq_key, MLDSA65_PUBLIC_LEN)?;
            let entries = out.entry(member.clone()).or_default();
            match record.action {
                Action::Upgrade if entries.is_empty() => {}
                Action::Rotate if !entries.is_empty() => {}
                Action::Upgrade => bail!("Member {} has more than one PQ key (in {})", member, id),
                _ => bail!("Member {} rotates a key it never registered (in {})", member, id),
            }
            entries.push(PqBinding { public, since: record.time });
        }
    }
    Ok(out)
}

/// Check the ML-DSA-65 signatures on hybrid records. `records` is newest first. A signer's key must
/// have been registered by an older record. A rotating member signs with the new key it names.
fn verify_pq(records: &[(String, Record)]) -> Result<()> {
    let mut registry: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (id, record) in records.iter().rev() {
        if record.hybrid && record.action != Action::Upgrade {
            for (signer, sig_text) in &record.pq_signatures {
                let public = match (record.action, record.pq_keys.get(signer)) {
                    (Action::Rotate, Some(new_key)) => decode_tagged(TAG_MLDSA65, new_key, MLDSA65_PUBLIC_LEN)?,
                    _ => registry.get(signer).cloned().with_context(|| {
                        format!("{} has no PQ key registered before member list {}", signer, id)
                    })?,
                };
                let sig = decode_tagged(TAG_MLDSA65, sig_text, MLDSA65_SIG_LEN)?;
                verify_mldsa65(&public, &record.message(), &sig)
                    .with_context(|| format!("Bad PQ signature in member list {}", id))?;
            }
        }
        match record.action {
            Action::Upgrade => {
                for (member, pq_key) in &record.pq_keys {
                    let public = decode_tagged(TAG_MLDSA65, pq_key, MLDSA65_PUBLIC_LEN)?;
                    if registry.insert(member.clone(), public).is_some() {
                        bail!("Member {} registers a second PQ key in {}", member, id);
                    }
                }
            }
            Action::Rotate => {
                for (member, pq_key) in &record.pq_keys {
                    let public = decode_tagged(TAG_MLDSA65, pq_key, MLDSA65_PUBLIC_LEN)?;
                    match registry.get(member) {
                        None => bail!("{} has no PQ key to rotate in {}", member, id),
                        Some(current) if *current == public => {
                            bail!("Rotation to the same PQ key in {}", id)
                        }
                        Some(_) => {}
                    }
                    registry.insert(member.clone(), public);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// The registered ML-DSA-65 key of every member in the current member list.
pub fn pq_bindings(root: &Path) -> Result<PqTimeline> {
    if read_ref(root, HEAD_FILE)?.is_none() {
        return Ok(BTreeMap::new());
    }
    bindings_from(&history(root)?)
}

/// Register this identity's ML-DSA-65 key. Needs identity.key v2.
pub fn upgrade(root: &Path) -> Result<()> {
    let (previous_id, previous) = history(root)?.remove(0);
    let pair = load_hybrid_identity(root)?;
    let member = hex::encode(pair.public().ed);
    let mut record = new_record(Some(previous_id), Action::Upgrade, previous.host.clone());
    record.gates = previous.gates.clone();
    record.decisions = decision_head(root)?;
    record.hybrid = true;
    record
        .pq_keys
        .insert(member.clone(), encode_tagged(TAG_MLDSA65, &pair.public().pq));
    let sig = pair.sign(DOMAIN_MEMBERS, record.body().as_bytes())?;
    record.signatures.insert(member.clone(), hex::encode(sig.ed));
    record
        .pq_signatures
        .insert(member, encode_tagged(TAG_MLDSA65, &sig.pq));
    record.check(Some(&previous))?;
    let id = store(root, &record)?;
    println!("Registered your ML-DSA-65 key. Member list: {}", id);
    Ok(())
}

/// Draft a rotation to a fresh ML-DSA-65 key. The new key is staged, and becomes this identity's
/// key only when the rotation is applied, so a draft that never goes through leaves nothing broken.
pub fn rotate(root: &Path, output: PathBuf) -> Result<()> {
    let (id, current) = history(root)?.remove(0);
    let pair = load_hybrid_identity(root)?;
    let me = hex::encode(pair.public().ed);
    if !current.gates.contains(&me) {
        bail!("Only a Gate can rotate its key");
    }
    if !pq_bindings(root)?.contains_key(&me) {
        bail!("Register your ML-DSA-65 key first with `proto members upgrade`");
    }
    let mut seed = pair.ed25519_signing_key().to_bytes();
    let next = HybridKeyPair::with_ed25519_seed(&seed);
    seed.zeroize();
    let next = next?;
    stage_next_identity(root, &next)?;
    let mut record = new_record(Some(id), Action::Rotate, current.host.clone());
    record.gates = current.gates.clone();
    record.hybrid = true;
    record.decisions = decision_head(root)?;
    record
        .pq_keys
        .insert(me, encode_tagged(TAG_MLDSA65, &next.public().pq));
    record.sign_hybrid(&next)?;
    fs::write(&output, record.encode())?;
    println!("Rotation drafted. Gates sign it with `members sign`, then `members apply`. Your new key takes effect when it is applied.");
    Ok(())
}

fn read_record(root: &Path, id: &str) -> Result<Record> {
    let (kind, content) = read_object(root, id)?;
    if kind != Kind::Members {
        bail!("Object {} is not a member list", id);
    }
    Record::parse(std::str::from_utf8(&content)?)
}

fn read_ref(root: &Path, file: &str) -> Result<Option<String>> {
    let path = root.join(file);
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(normalize_hash(fs::read_to_string(path)?.trim())?))
}

/// The verified history, newest first, ending at the trusted root.
pub fn history(root: &Path) -> Result<Vec<(String, Record)>> {
    let head = read_ref(root, HEAD_FILE)?
        .context("No member list yet. Run `members init`, or `members import` to join one.")?;
    let trusted = read_ref(root, ROOT_FILE)?.context("No trusted root is recorded")?;
    history_from(root, head, Some(&trusted))
}

/// A member list together with the root of trust it belongs to.
pub struct Listed {
    pub id: String,
    pub record: Record,
    pub root: String,
}

/// The current history plus what came before any forks, oldest first. The
/// trusted root links to the earlier records by ID, so they cannot be swapped.
pub fn lineage(root: &Path) -> Result<Vec<Listed>> {
    with_earlier(root, history(root)?)
}

fn with_earlier(root: &Path, mut segment: Vec<(String, Record)>) -> Result<Vec<Listed>> {
    let mut lists = Vec::new();
    loop {
        let (segment_root, first) = segment.last().context("Empty member list history")?;
        let (segment_root, earlier) = (segment_root.clone(), first.previous.clone());
        lists.extend(segment.into_iter().map(|(id, record)| Listed {
            id,
            record,
            root: segment_root.clone(),
        }));
        let Some(id) = earlier else {
            lists.reverse();
            return Ok(lists);
        };
        segment = history_from(root, id, None)?;
    }
}

/// Verify every record from `id` back to the trusted root.
fn history_from(root: &Path, mut id: String, trusted: Option<&str>) -> Result<Vec<(String, Record)>> {
    let mut records = Vec::new();
    loop {
        let record = read_record(root, &id)?;
        let previous = match (&record.previous, record.action) {
            (Some(p), action) if action != Action::Fork => Some(read_record(root, p)?),
            _ => None,
        };
        record
            .check(previous.as_ref())
            .with_context(|| format!("Invalid member list {}", id))?;
        let next = record.previous.clone();
        let is_root = matches!(record.action, Action::Genesis | Action::Fork);
        records.push((id.clone(), record));
        if is_root {
            if let Some(trusted) = trusted.filter(|t| *t != id) {
                bail!("The member list does not start at the trusted root {}", trusted);
            }
            verify_pq(&records)?;
            return Ok(records);
        }
        id = next.context("Member list history is broken")?;
    }
}

fn store(root: &Path, record: &Record) -> Result<String> {
    let id = write_object(root, Kind::Members, record.encode().as_bytes())?;
    write_file_atomic(&root.join(HEAD_FILE), id.as_bytes())?;
    if matches!(record.action, Action::Genesis | Action::Fork) {
        write_file_atomic(&root.join(ROOT_FILE), id.as_bytes())?;
    }
    Ok(id)
}

/// The verified history as text, oldest first.
pub fn export_texts(root: &Path) -> Result<Vec<String>> {
    Ok(lineage(root)?.iter().map(|l| l.record.encode()).collect())
}

/// Write the history to a file for another copy.
pub fn export(root: &Path, output: &Path) -> Result<()> {
    fs::write(output, serde_json::to_vec_pretty(&export_texts(root)?)?)?;
    let current = history(root)?.pop().context("Empty member list history")?.0;
    println!("Exported. Trusted root: {}", current);
    Ok(())
}

fn read_record_from(
    root: &Path,
    pending: &BTreeMap<String, Record>,
    id: &str,
) -> Result<Record> {
    if let Some(record) = pending.get(id) {
        return Ok(record.clone());
    }
    read_record(root, id)
}

/// Verify a chain using records that are not yet written, falling back to disk.
fn history_from_pending(
    root: &Path,
    pending: &BTreeMap<String, Record>,
    mut id: String,
    trusted: Option<&str>,
) -> Result<Vec<(String, Record)>> {
    let mut records = Vec::new();
    loop {
        let record = read_record_from(root, pending, &id)?;
        let previous = match (&record.previous, record.action) {
            (Some(p), action) if action != Action::Fork => {
                Some(read_record_from(root, pending, p)?)
            }
            _ => None,
        };
        record
            .check(previous.as_ref())
            .with_context(|| format!("Invalid member list {}", id))?;
        let next = record.previous.clone();
        let is_root = matches!(record.action, Action::Genesis | Action::Fork);
        records.push((id.clone(), record));
        if is_root {
            if let Some(trusted) = trusted.filter(|t| *t != id) {
                bail!("The member list does not start at the trusted root {}", trusted);
            }
            verify_pq(&records)?;
            return Ok(records);
        }
        id = next.context("Member list history is broken")?;
    }
}

fn lineage_from_pending(
    root: &Path,
    pending: &BTreeMap<String, Record>,
    mut segment: Vec<(String, Record)>,
) -> Result<()> {
    loop {
        let earlier = segment
            .last()
            .context("Empty member list history")?
            .1
            .previous
            .clone();
        let Some(id) = earlier else {
            return Ok(());
        };
        segment = history_from_pending(root, pending, id, None)?;
    }
}

/// Take in a history. The first time, `trust` must be the root ID, obtained
/// from someone you trust rather than from the history itself.
pub fn import_texts(root: &Path, texts: &[String], trust: Option<String>) -> Result<()> {
    let mut pending = BTreeMap::new();
    let mut head = None;
    for text in texts {
        let record = Record::parse(text)?;
        let id = object_id(Kind::Members, text.as_bytes());
        pending.insert(id.clone(), record);
        head = Some(id);
    }
    let head = head.context("There is no member list")?;

    let pinned = read_ref(root, ROOT_FILE)?;
    let trusted = match &trust {
        Some(id) => normalize_hash(id)?,
        None => pinned
            .clone()
            .context("First import: pass --trust <root ID>, confirmed with the Host")?,
    };
    let records = history_from_pending(root, &pending, head.clone(), Some(&trusted))?;
    lineage_from_pending(root, &pending, records.clone())?; // the history must be complete

    // Under the same root, a list may only move forward.
    if let Some(current) = read_ref(root, HEAD_FILE)?
        && pinned.as_ref() == Some(&trusted)
        && !records.iter().any(|(id, _)| *id == current)
    {
        bail!("This is older than, or diverges from, your member list");
    }

    for text in texts {
        write_object(root, Kind::Members, text.as_bytes())?;
    }
    write_file_atomic(&root.join(ROOT_FILE), trusted.as_bytes())?;
    write_file_atomic(&root.join(HEAD_FILE), head.as_bytes())
}

pub fn import(root: &Path, file: &Path, trust: Option<String>) -> Result<()> {
    let texts: Vec<String> = serde_json::from_slice(&fs::read(file)?)?;
    import_texts(root, &texts, trust)?;
    println!("Member list imported and verified.");
    Ok(())
}

fn decision_head(root: &Path) -> Result<Option<String>> {
    read_ref(root, ".protovcs/refs/decisions")
}

fn new_record(previous: Option<String>, action: Action, host: String) -> Record {
    Record {
        previous,
        action,
        time: Utc::now().timestamp(),
        gates: BTreeSet::from([host.clone()]),
        host,
        reason: None,
        decisions: None,
        signatures: BTreeMap::new(),
        pq_keys: BTreeMap::new(),
        pq_signatures: BTreeMap::new(),
        hybrid: false,
    }
}

const BACKUP_NOTE: &str = "Back up .protovcs/identity.key somewhere offline. \
Whoever holds it is the Host, and it cannot be recovered if lost.";

pub fn init(root: &Path) -> Result<()> {
    if read_ref(root, HEAD_FILE)?.is_some() {
        bail!("This repository already has a member list");
    }
    let key = get_or_create_identity(root)?;
    let mut record = new_record(None, Action::Genesis, public_hex(&key));
    record.sign(&key);
    record.check(None)?;
    let id = store(root, &record)?;
    println!("You are the Host and first Gate.\nTrusted root: {}\n{}", id, BACKUP_NOTE);
    Ok(())
}

pub fn fork(root: &Path, reason: String) -> Result<()> {
    let previous = history(root)?.remove(0).0;
    let key = get_or_create_identity(root)?;
    let mut record = new_record(Some(previous), Action::Fork, public_hex(&key));
    record.reason = Some(reason);
    record.decisions = decision_head(root)?;
    record.sign(&key);
    record.check(None)?;
    let id = store(root, &record)?;
    println!("Forked. You are the Host.\nNew trusted root: {}\n{}", id, BACKUP_NOTE);
    Ok(())
}

pub struct Proposal {
    pub add: Vec<String>,
    pub remove: Vec<String>,
    pub host: Option<String>,
    pub reset_reason: Option<String>,
}

/// Write an unsigned change to a file, to be passed around for signatures.
pub fn propose(root: &Path, proposal: Proposal, output: PathBuf) -> Result<()> {
    let (id, current) = history(root)?.remove(0);
    let action = match (&proposal.host, &proposal.reset_reason) {
        (Some(_), Some(_)) => bail!("A handover and a reset are separate changes"),
        (Some(_), None) if !proposal.add.is_empty() || !proposal.remove.is_empty() => {
            bail!("A handover may only replace the Host")
        }
        (Some(_), None) => Action::Handover,
        (None, Some(_)) => Action::Reset,
        (None, None) => Action::Change,
    };
    let mut record = new_record(Some(id), action, current.host.clone());
    record.gates = current.gates.clone();
    record.reason = proposal.reset_reason;
    record.decisions = decision_head(root)?;
    record.hybrid = !pq_bindings(root)?.is_empty();
    if let Some(host) = proposal.host {
        verifying_key(&host)?;
        record.gates.remove(&current.host);
        record.gates.insert(host.clone());
        record.host = host;
    }
    for key in proposal.add {
        verifying_key(&key)?;
        record.gates.insert(key);
    }
    for key in proposal.remove {
        if !record.gates.remove(&key) {
            bail!("Not a Gate: {}", key);
        }
    }
    if !record.gates.contains(&record.host) {
        bail!("The Host cannot be removed");
    }
    if record.gates == current.gates && action != Action::Reset {
        bail!("Nothing would change");
    }
    fs::write(&output, record.encode())?;
    println!("Wrote {:?}. Each signer runs `members sign`, then `members apply`.", output);
    Ok(())
}

fn load_draft(root: &Path, file: &Path) -> Result<(Record, Record)> {
    let record = Record::parse(&fs::read_to_string(file)?)?;
    let (id, current) = history(root)?.remove(0);
    if record.previous.as_deref() != Some(id.as_str())
        || matches!(record.action, Action::Genesis | Action::Fork)
    {
        bail!("This proposal is not based on the current member list");
    }
    Ok((record, current))
}

/// Show what a proposal does, then add this node's signature to it.
pub fn sign(root: &Path, file: &Path) -> Result<()> {
    let (mut record, current) = load_draft(root, file)?;
    println!("Action: {}", record.action.name());
    for key in record.gates.difference(&current.gates) {
        println!("  + gate {}", key);
    }
    for key in current.gates.difference(&record.gates) {
        println!("  - gate {}", key);
    }
    if record.host != current.host {
        println!("  new host {}", record.host);
    }
    if let Some(reason) = &record.reason {
        println!("  reason: {}", safe_line(reason));
    }
    let (me, hybrid_pair, classical_key) = if record.hybrid {
        let pair = load_hybrid_identity(root)?;
        let me = hex::encode(pair.public().ed);
        if !pq_bindings(root)?.contains_key(&me) {
            bail!("Register your ML-DSA-65 key first with `proto members upgrade`");
        }
        (me, Some(pair), None)
    } else {
        let key = get_or_create_identity(root)?;
        (public_hex(&key), None, Some(key))
    };
    if !current.gates.contains(&me) && record.host != me {
        bail!("Only a Gate or an incoming Host can sign this");
    }
    if record.signatures.contains_key(&me) {
        println!("You have already signed this.");
        return Ok(());
    }
    if let Some(pair) = hybrid_pair {
        record.sign_hybrid(&pair)?;
    } else if let Some(key) = classical_key {
        record.sign(&key);
    }
    fs::write(file, record.encode())?;
    println!("Signed. {} signature(s) so far.", record.signatures.len());
    Ok(())
}

pub fn apply(root: &Path, file: &Path) -> Result<()> {
    let (record, current) = load_draft(root, file)?;
    record.check(Some(&current))?;
    if record.decisions != decision_head(root)? {
        anyhow::bail!("main has moved since this proposal. Pull and propose it again.");
    }
    let id = store(root, &record)?;
    if record.action == Action::Rotate
        && let Some(expected) = record.pq_keys.values().next()
        && promote_staged_identity(root, expected)?
    {
        println!("This identity now uses the rotated ML-DSA-65 key.");
    }
    println!("Member list updated: {}", id);
    Ok(())
}

#[derive(Serialize)]
struct Change {
    id: String,
    action: &'static str,
    time: i64,
    reason: Option<String>,
}

#[derive(Serialize)]
struct View {
    trusted_root: String,
    host: String,
    gates: Vec<String>,
    /// Newest first. Every entry has been verified.
    history: Vec<Change>,
}

pub fn show(root: &Path, format: Format) -> Result<()> {
    let records = history(root)?;
    let (_, current) = records.first().context("Empty member list history")?;
    let view = View {
        trusted_root: records[records.len() - 1].0.clone(),
        host: current.host.clone(),
        gates: current.gates.iter().cloned().collect(),
        history: records
            .iter()
            .map(|(id, r)| Change {
                id: id.clone(),
                action: r.action.name(),
                time: r.time,
                reason: r.reason.clone(),
            })
            .collect(),
    };
    match format {
        Format::Json => output::json(&view)?,
        Format::Markdown => {
            println!("## Members\n");
            println!("- Trusted root: {}", output::code(&view.trusted_root));
            println!("- Host: {}", output::code(&view.host));
            for gate in &view.gates {
                println!("- Gate: {}", output::code(gate));
            }
            println!("\n### History (verified)\n");
            for c in &view.history {
                let reason = c.reason.as_deref().unwrap_or("");
                println!("- {} {} {}", output::code(&c.id), c.action, output::code(reason));
            }
        }
        Format::Text => {
            println!("Trusted root: {}", view.trusted_root);
            println!("Host: {}", view.host);
            for gate in &view.gates {
                println!("Gate: {}", gate);
            }
            if view.gates.len() == 2 {
                println!("Warning: with two Gates both must agree. Consider adding a third.");
            }
            println!("History (verified):");
            for c in &view.history {
                let reason = c.reason.as_deref().unwrap_or("");
                println!("  {} {} {}", &c.id[..8], c.action, safe_line(reason));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn record(action: Action, gates: &[u8], signers: &[u8]) -> Record {
        let previous = (action != Action::Genesis).then(|| "0".repeat(64));
        let mut r = new_record(previous, action, public_hex(&key(1)));
        r.gates = gates.iter().map(|&n| public_hex(&key(n))).collect();
        for &n in signers {
            r.sign(&key(n));
        }
        r
    }

    /// An upgrade for `member` (Ed25519 seed `[member; 32]`), signed with both keys from `pair`.
    fn upgrade_for(previous: &Record, member: u8, pair: &crate::hybrid::HybridKeyPair) -> Record {
        let mut r = new_record(
            Some("0".repeat(64)),
            Action::Upgrade,
            previous.host.clone(),
        );
        r.gates = previous.gates.clone();
        r.hybrid = true;
        let member_hex = public_hex(&key(member));
        r.pq_keys
            .insert(member_hex.clone(), encode_tagged(TAG_MLDSA65, &pair.public().pq));
        let sig = pair.sign(DOMAIN_MEMBERS, r.body().as_bytes()).unwrap();
        r.signatures.insert(member_hex.clone(), hex::encode(sig.ed));
        r.pq_signatures
            .insert(member_hex, encode_tagged(TAG_MLDSA65, &sig.pq));
        r
    }

    fn pair(member: u8, pq_seed: u8) -> crate::hybrid::HybridKeyPair {
        crate::hybrid::HybridKeyPair::from_seeds(&[member; 32], &[pq_seed; 32]).unwrap()
    }

    #[test]
    fn upgrade_with_both_signatures_is_accepted() {
        let g = record(Action::Genesis, &[1], &[1]);
        let r = upgrade_for(&g, 1, &pair(1, 77));
        r.check(Some(&g)).unwrap();
        let text = r.encode();
        assert_eq!(Record::parse(&text).unwrap().encode(), text);
    }

    #[test]
    fn upgrade_with_a_forged_pq_signature_is_rejected() {
        let g = record(Action::Genesis, &[1], &[1]);
        let mut r = upgrade_for(&g, 1, &pair(1, 77));
        let forged = pair(1, 78).sign(DOMAIN_MEMBERS, r.body().as_bytes()).unwrap();
        r.pq_signatures
            .insert(public_hex(&key(1)), encode_tagged(TAG_MLDSA65, &forged.pq));
        assert!(r.check(Some(&g)).is_err());
    }

    #[test]
    fn upgrade_by_a_non_gate_is_rejected() {
        let g = record(Action::Genesis, &[1], &[1]);
        assert!(upgrade_for(&g, 9, &pair(9, 77)).check(Some(&g)).is_err());
    }

    #[test]
    fn upgrade_cannot_change_gates_or_add_a_second_key() {
        let g = record(Action::Genesis, &[1], &[1]);
        let mut changed = upgrade_for(&g, 1, &pair(1, 77));
        changed.gates.insert(public_hex(&key(2)));
        assert!(changed.check(Some(&g)).is_err());

        let first = upgrade_for(&g, 1, &pair(1, 77));
        first.check(Some(&g)).unwrap();
        let second = upgrade_for(&first, 1, &pair(1, 79));
        assert!(second.check(Some(&first)).is_err());
    }

    #[test]
    fn pq_fields_are_only_allowed_on_upgrades() {
        let mut change = record(Action::Change, &[1], &[1]);
        change.pq_keys.insert(public_hex(&key(1)), "mldsa65:AAAA".into());
        let g = record(Action::Genesis, &[1], &[1]);
        assert!(change.check(Some(&g)).is_err());
    }

    #[test]
    fn a_member_with_two_registered_keys_is_an_error() {
        let g = record(Action::Genesis, &[1], &[1]);
        let a = upgrade_for(&g, 1, &pair(1, 77));
        let b = upgrade_for(&g, 1, &pair(1, 78));
        let history = vec![("b".to_string(), b), ("a".to_string(), a)];
        assert!(bindings_from(&history).is_err());
    }

    /// A hybrid change to `gates`, signed with both keys of each (member, pair) in `signers`.
    fn hybrid_change(previous: &Record, gates: &[u8], signers: &[(u8, &crate::hybrid::HybridKeyPair)]) -> Record {
        let mut r = new_record(Some("0".repeat(64)), Action::Change, previous.host.clone());
        r.gates = gates.iter().map(|&n| public_hex(&key(n))).collect();
        r.hybrid = true;
        for (_, pair) in signers {
            r.sign_hybrid(pair).unwrap();
        }
        r
    }

    /// A chain given oldest first, returned newest first as `history` returns it.
    fn newest_first(oldest_first: &[Record]) -> Vec<(String, Record)> {
        let mut chain: Vec<(String, Record)> = oldest_first
            .iter()
            .enumerate()
            .map(|(i, r)| (format!("{i:064}"), r.clone()))
            .collect();
        chain.reverse();
        chain
    }

    #[test]
    fn hybrid_change_signed_by_registered_gates_verifies() {
        let g = record(Action::Genesis, &[1, 2], &[1]);
        let u1 = upgrade_for(&g, 1, &pair(1, 77));
        let u2 = upgrade_for(&g, 2, &pair(2, 78));
        let c = hybrid_change(&u2, &[1, 2, 3], &[(1, &pair(1, 77)), (2, &pair(2, 78))]);
        c.check(Some(&u2)).unwrap();
        verify_pq(&newest_first(&[g, u1, u2, c.clone()])).unwrap();
        let text = c.encode();
        assert_eq!(Record::parse(&text).unwrap().encode(), text);
    }

    #[test]
    fn hybrid_change_with_a_forged_pq_signature_is_rejected() {
        let g = record(Action::Genesis, &[1, 2], &[1]);
        let u1 = upgrade_for(&g, 1, &pair(1, 77));
        let u2 = upgrade_for(&g, 2, &pair(2, 78));
        let mut c = hybrid_change(&u2, &[1, 2, 3], &[(1, &pair(1, 77)), (2, &pair(2, 78))]);
        let forged = pair(1, 99).sign(DOMAIN_MEMBERS, c.body().as_bytes()).unwrap();
        c.pq_signatures
            .insert(public_hex(&key(1)), encode_tagged(TAG_MLDSA65, &forged.pq));
        assert!(verify_pq(&newest_first(&[g, u1, u2, c])).is_err());
    }

    #[test]
    fn a_signer_must_have_registered_before_the_record() {
        let g = record(Action::Genesis, &[1, 2], &[1]);
        let u1 = upgrade_for(&g, 1, &pair(1, 77));
        let u2 = upgrade_for(&g, 2, &pair(2, 78));
        let c = hybrid_change(&g, &[1, 2, 3], &[(1, &pair(1, 77)), (2, &pair(2, 78))]);
        // no upgrades at all
        assert!(verify_pq(&newest_first(&[g.clone(), c.clone()])).is_err());
        // upgrades that come after the change do not count
        assert!(verify_pq(&newest_first(&[g, c, u1, u2])).is_err());
    }

    #[test]
    fn a_classical_record_after_a_hybrid_record_is_rejected() {
        let g = record(Action::Genesis, &[1, 2], &[1]);
        let u1 = upgrade_for(&g, 1, &pair(1, 77));
        let u2 = upgrade_for(&g, 2, &pair(2, 78));
        let classical = record(Action::Change, &[1, 2, 3], &[1, 2]);
        assert!(classical.check(Some(&u2)).is_err());
        assert!(u1.check(Some(&g)).is_ok());
    }

    #[test]
    fn hybrid_records_need_a_pq_signature_for_every_signature() {
        let g = record(Action::Genesis, &[1, 2], &[1]);
        let u2 = upgrade_for(&g, 2, &pair(2, 78));
        let mut c = hybrid_change(&u2, &[1, 2, 3], &[(1, &pair(1, 77)), (2, &pair(2, 78))]);
        c.pq_signatures.clear();
        assert!(c.check(Some(&u2)).is_err());
    }

    #[test]
    fn pq_signatures_need_a_hybrid_record() {
        let g = record(Action::Genesis, &[1, 2], &[1]);
        let mut c = record(Action::Change, &[1, 2, 3], &[1, 2]);
        c.pq_signatures
            .insert(public_hex(&key(1)), "mldsa65:AAAA".into());
        assert!(c.check(Some(&g)).is_err());
    }

    /// A rotation of `member` to `new_pair`, signed by each (member, pair) in `signers`.
    fn rotation(previous: &Record, member: u8, new_pair: &crate::hybrid::HybridKeyPair, signers: &[(u8, &crate::hybrid::HybridKeyPair)]) -> Record {
        let mut r = new_record(Some("0".repeat(64)), Action::Rotate, previous.host.clone());
        r.gates = previous.gates.clone();
        r.hybrid = true;
        r.pq_keys
            .insert(public_hex(&key(member)), encode_tagged(TAG_MLDSA65, &new_pair.public().pq));
        for (_, pair) in signers {
            r.sign_hybrid(pair).unwrap();
        }
        r
    }

    fn three_gates() -> (Record, Record, Record, Record) {
        let g = record(Action::Genesis, &[1, 2, 3], &[1]);
        let u1 = upgrade_for(&g, 1, &pair(1, 77));
        let u2 = upgrade_for(&g, 2, &pair(2, 78));
        let u3 = upgrade_for(&g, 3, &pair(3, 79));
        (g, u1, u2, u3)
    }

    #[test]
    fn rotation_signed_by_the_member_and_a_majority_verifies() {
        let (g, u1, u2, u3) = three_gates();
        let rot = rotation(&u3, 1, &pair(1, 80), &[(1, &pair(1, 80)), (2, &pair(2, 78))]);
        rot.check(Some(&u3)).unwrap();
        verify_pq(&newest_first(&[g, u1, u2, u3, rot])).unwrap();
    }

    #[test]
    fn rotation_without_a_majority_is_rejected() {
        let (_, _, _, u3) = three_gates();
        let rot = rotation(&u3, 1, &pair(1, 80), &[(1, &pair(1, 80))]);
        assert!(rot.check(Some(&u3)).is_err());
    }

    #[test]
    fn rotation_must_be_signed_by_the_member_with_the_new_key() {
        let (_, _, _, u3) = three_gates();
        let rot = rotation(&u3, 1, &pair(1, 80), &[(2, &pair(2, 78)), (3, &pair(3, 79))]);
        assert!(rot.check(Some(&u3)).is_err());
    }

    #[test]
    fn rotation_signed_with_the_old_key_is_rejected() {
        let (g, u1, u2, u3) = three_gates();
        let rot = rotation(&u3, 1, &pair(1, 80), &[(1, &pair(1, 77)), (2, &pair(2, 78))]);
        assert!(verify_pq(&newest_first(&[g, u1, u2, u3, rot])).is_err());
    }

    #[test]
    fn rotation_to_the_same_key_or_of_an_unregistered_member_is_rejected() {
        let (g, u1, u2, u3) = three_gates();
        let same = rotation(&u3, 1, &pair(1, 77), &[(1, &pair(1, 77)), (2, &pair(2, 78))]);
        assert!(verify_pq(&newest_first(&[g.clone(), u1.clone(), u2.clone(), u3.clone(), same])).is_err());
        let unregistered = rotation(&g, 2, &pair(2, 81), &[(2, &pair(2, 81)), (1, &pair(1, 77))]);
        assert!(verify_pq(&newest_first(&[g, unregistered])).is_err());
    }

    #[test]
    fn key_at_a_time_follows_the_rotation_timeline() {
        let (g, mut u1, u2, u3) = three_gates();
        u1.time = 10;
        let mut rot = rotation(&u3, 1, &pair(1, 80), &[(1, &pair(1, 80)), (2, &pair(2, 78))]);
        rot.time = 20;
        let timeline = bindings_from(&newest_first(&[g, u1, u2, u3, rot])).unwrap();
        let old = pair(1, 77).public().pq;
        let new = pair(1, 80).public().pq;
        assert_eq!(active_at(&timeline, &public_hex(&key(1)), 5), None);
        assert_eq!(active_at(&timeline, &public_hex(&key(1)), 15).unwrap().public, old);
        assert_eq!(active_at(&timeline, &public_hex(&key(1)), 25).unwrap().public, new);
    }

    #[test]
    fn changes_need_a_majority_of_previous_gates() {
        let three = record(Action::Genesis, &[1, 2, 3], &[1]);
        let add = |signers: &[u8]| record(Action::Change, &[1, 2, 3, 4], signers).check(Some(&three));
        assert!(add(&[1]).is_err());
        assert!(add(&[1, 4]).is_err(), "a new Gate cannot vote itself in");
        assert!(add(&[2, 3]).is_ok());
    }

    #[test]
    fn a_removed_gate_is_not_counted_only_when_two_others_remain() {
        let two = record(Action::Genesis, &[1, 2], &[1]);
        assert!(record(Action::Change, &[1], &[1]).check(Some(&two)).is_err());
        let three = record(Action::Genesis, &[1, 2, 3], &[1]);
        assert!(record(Action::Change, &[1, 2], &[1, 2]).check(Some(&three)).is_ok());
        assert!(record(Action::Change, &[1, 2], &[1, 3]).check(Some(&three)).is_err());
    }

    #[test]
    fn removing_one_gate_from_four_needs_more_than_half_of_the_previous_gates() {
        let four = record(Action::Genesis, &[1, 2, 3, 4], &[1]);
        assert!(
            record(Action::Change, &[1, 2, 3], &[1, 2])
                .check(Some(&four))
                .is_err(),
            "two of four is not a majority of the previous Gates"
        );
        assert!(record(Action::Change, &[1, 2, 3], &[1, 2, 3])
            .check(Some(&four))
            .is_ok());
    }

    #[test]
    fn a_change_cannot_add_and_remove_gates_together() {
        let three = record(Action::Genesis, &[1, 2, 3], &[1]);
        assert!(record(Action::Change, &[1, 2, 4], &[1, 2])
            .check(Some(&three))
            .is_err());
    }

    #[test]
    fn host_cannot_be_removed_and_only_host_can_reset() {
        let three = record(Action::Genesis, &[1, 2, 3], &[1]);
        assert!(record(Action::Change, &[2, 3], &[2, 3]).check(Some(&three)).is_err());

        let mut reset = record(Action::Reset, &[1], &[2, 3]);
        reset.reason = Some("Gates are gone".into());
        reset.signatures.clear();
        reset.sign(&key(2));
        assert!(reset.check(Some(&three)).is_err());
        reset.sign(&key(1));
        assert!(reset.check(Some(&three)).is_ok());
        reset.reason = None;
        assert!(reset.check(Some(&three)).is_err());
    }

    #[test]
    fn handover_needs_both_hosts() {
        let old = record(Action::Genesis, &[1, 2], &[1]);
        let mut next = record(Action::Handover, &[2, 5], &[]);
        next.host = public_hex(&key(5));
        next.sign(&key(1));
        assert!(next.check(Some(&old)).is_err());
        next.sign(&key(5));
        assert!(next.check(Some(&old)).is_ok());
    }

    #[test]
    fn edited_records_and_non_canonical_text_are_rejected() {
        let good = record(Action::Genesis, &[1], &[1]);
        assert_eq!(Record::parse(&good.encode()).unwrap().encode(), good.encode());
        assert!(good.check(None).is_ok());
        let mut edited = good.clone();
        edited.time += 1;
        assert!(edited.check(None).is_err());
        assert!(Record::parse(&format!("{}extra 1\n", good.encode())).is_err());
    }
}
