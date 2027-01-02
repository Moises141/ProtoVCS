//! Objects are stored as zlib(`<type> <length>\0<content>`). The ID is the
//! SHA-256 of the bytes before compression, so it covers type and length.
use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use crate::fsutil::unique_tmp_path;

/// Limits recursion when reading trees.
pub const MAX_TREE_DEPTH: usize = 256;
const MODE_FILE: &str = "100644";
const MODE_EXEC: &str = "100755";
const MODE_DIR: &str = "40000";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Blob,
    Tree,
    Commit,
    Members,
    Decision,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Blob => "blob",
            Kind::Tree => "tree",
            Kind::Commit => "commit",
            Kind::Members => "members",
            Kind::Decision => "decision",
        }
    }
}

/// Normalize a 64-character SHA-256 hex digest to lowercase.
pub fn normalize_hash(hash: &str) -> Result<String> {
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Invalid SHA-256 object hash: {}", hash);
    }
    Ok(hash.to_ascii_lowercase())
}

/// Validate a 64-character SHA-256 hex digest and resolve its path under `.protovcs/objects/<xx>/<rest>`.
pub fn object_path(root: &Path, hash: &str) -> Result<PathBuf> {
    let hash = normalize_hash(hash)?;
    Ok(root
        .join(".protovcs/objects")
        .join(&hash[..2])
        .join(&hash[2..]))
}

fn windows_reserved(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Reject branch names that could escape `refs/heads/` or confuse ref parsing.
/// Hierarchical names such as `feature/foo` are allowed.
pub fn validate_branch_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains("..")
        || name.contains('\\')
        || name.starts_with('.')
        || name.starts_with('-')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("//")
        || name.ends_with(".lock")
        || name.chars().any(|c| {
            c.is_whitespace()
                || c == '\0'
                || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | ']' | '@' | '{' | '}')
        })
    {
        bail!("Invalid branch name: '{}'", name);
    }
    for part in name.split('/') {
        if part.is_empty()
            || part.starts_with('.')
            || part.ends_with('.')
            || windows_reserved(part)
        {
            bail!("Invalid branch name: '{}'", name);
        }
    }
    Ok(())
}

pub fn branch_ref_path(root: &Path, branch: &str) -> Result<PathBuf> {
    validate_branch_name(branch)?;
    Ok(root.join(".protovcs/refs/heads").join(branch))
}

/// Resolve `.protovcs/HEAD` into `(commit_hash, branch_name)`.
/// Only `ref: refs/heads/<branch>` or a detached 64-char commit hash are accepted.
pub fn resolve_head(root: &Path) -> Result<(Option<String>, Option<String>)> {
    let head_path = root.join(".protovcs/HEAD");

    if !head_path.exists() {
        return Ok((None, None));
    }

    let head_content = fs::read_to_string(&head_path)?.trim().to_string();

    if let Some(ref_name) = head_content.strip_prefix("ref: ") {
        let branch = ref_name
            .strip_prefix("refs/heads/")
            .ok_or_else(|| anyhow::anyhow!("HEAD ref must be under refs/heads/: {:?}", ref_name))?;
        let ref_path = branch_ref_path(root, branch)?;

        if !ref_path.exists() {
            return Ok((None, Some(branch.to_string())));
        }

        let hash = fs::read_to_string(&ref_path)?.trim().to_string();
        if hash.is_empty() {
            return Ok((None, Some(branch.to_string())));
        }

        Ok((Some(normalize_hash(&hash)?), Some(branch.to_string())))
    } else if !head_content.is_empty() {
        Ok((Some(normalize_hash(&head_content)?), None))
    } else {
        Ok((None, None))
    }
}

fn frame(kind: Kind, content: &[u8]) -> Vec<u8> {
    let mut raw = format!("{} {}\0", kind.name(), content.len()).into_bytes();
    raw.extend_from_slice(content);
    raw
}

pub fn object_id(kind: Kind, content: &[u8]) -> String {
    hex::encode(Sha256::digest(frame(kind, content)))
}

/// The blob ID a file would have, computed without loading it all into memory.
pub fn hash_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut hasher = Sha256::new();
    hasher.update(format!("blob {}\0", len));
    io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

/// Turn a full ID, or an unambiguous start of at least 4 characters, into a
/// full ID. With `kind`, a shortened ID only matches objects of that type.
pub fn resolve_id(root: &Path, text: &str, kind: Option<Kind>) -> Result<String> {
    let text = text.to_ascii_lowercase();
    if text.len() == 64 {
        return normalize_hash(&text);
    }
    if !(4..64).contains(&text.len()) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("'{}' is not an object ID (use at least 4 characters)", text);
    }
    let (folder, rest) = text.split_at(2);
    let mut found = Vec::new();
    let dir = root.join(".protovcs/objects").join(folder);
    if dir.exists() {
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            let id = format!("{}{}", folder, name);
            if name.starts_with(rest)
                && normalize_hash(&id).is_ok()
                && kind.is_none_or(|k| read_object(root, &id).is_ok_and(|(found, _)| found == k))
            {
                found.push(id);
            }
        }
    }
    match found.as_slice() {
        [id] => Ok(id.clone()),
        [] => bail!("No object starts with '{}'", text),
        _ => bail!("'{}' is ambiguous. Use more characters.", text),
    }
}

/// Read any object, checking its ID, type header and length.
pub fn read_object(root: &Path, hash: &str) -> Result<(Kind, Vec<u8>)> {
    let hash = normalize_hash(hash)?;
    let path = object_path(root, &hash)?;
    if !path.exists() {
        bail!("Missing object {}", hash);
    }
    let compressed = fs::read(&path).with_context(|| format!("Failed to read object {}", hash))?;
    let mut raw = Vec::new();
    ZlibDecoder::new(compressed.as_slice())
        .read_to_end(&mut raw)
        .with_context(|| format!("Corrupt object {}: cannot decompress", hash))?;
    if hex::encode(Sha256::digest(&raw)) != hash {
        bail!("Corrupt object {}: content does not match its ID", hash);
    }
    let nul = raw
        .iter()
        .position(|&b| b == 0)
        .with_context(|| format!("Corrupt object {}: no header", hash))?;
    let content = raw.split_off(nul + 1);
    let kind = [Kind::Blob, Kind::Tree, Kind::Commit, Kind::Members, Kind::Decision]
        .into_iter()
        .find(|k| raw == format!("{} {}\0", k.name(), content.len()).as_bytes())
        .with_context(|| format!("Corrupt object {}: bad header", hash))?;
    Ok((kind, content))
}

fn read_typed(root: &Path, hash: &str, expected: Kind) -> Result<Vec<u8>> {
    let (kind, content) = read_object(root, hash)?;
    if kind != expected {
        bail!(
            "Corrupt {} object {}: it is a {}",
            expected.name(),
            hash,
            kind.name()
        );
    }
    Ok(content)
}

pub fn read_blob(root: &Path, hash: &str) -> Result<Vec<u8>> {
    read_typed(root, hash, Kind::Blob)
}

/// Compress and store an object atomically. An existing copy is verified.
pub fn write_object(root: &Path, kind: Kind, content: &[u8]) -> Result<String> {
    let hash = object_id(kind, content);
    let path = object_path(root, &hash)?;
    if path.exists() {
        read_typed(root, &hash, kind)?;
        return Ok(hash);
    }

    let obj_dir = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("object path has no parent directory"))?;
    fs::create_dir_all(obj_dir)?;

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&frame(kind, content))?;
    let bytes = encoder.finish()?;

    let tmp_path = unique_tmp_path(obj_dir, "object");

    let write_res = (|| -> io::Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(&bytes)?;
        tmp_file.sync_all()
    })();

    if let Err(err) = write_res.and_then(|()| fs::rename(&tmp_path, &path)) {
        let _ = fs::remove_file(&tmp_path);
        // Another writer may have stored the same object first.
        if !path.exists() {
            return Err(err.into());
        }
        read_typed(root, &hash, kind)?;
    }
    Ok(hash)
}

/// Store a blob by streaming the file, without loading it all into memory.
pub fn write_blob_from_path(root: &Path, src: &Path) -> Result<String> {
    let len = fs::metadata(src)
        .with_context(|| format!("Failed to read file for staging: {:?}", src))?
        .len();
    let header = format!("blob {}\0", len);
    let mut hasher = Sha256::new();
    hasher.update(header.as_bytes());

    let tmp_dir = root.join(".protovcs/objects");
    fs::create_dir_all(&tmp_dir)?;
    let tmp_path = unique_tmp_path(&tmp_dir, "blob");
    let write_res = (|| -> Result<()> {
        let mut input = File::open(src)
            .with_context(|| format!("Failed to read file for staging: {:?}", src))?;
        let out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let mut encoder = ZlibEncoder::new(out, Compression::default());
        encoder.write_all(header.as_bytes())?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            encoder.write_all(&buf[..n])?;
        }
        let out = encoder.finish()?;
        out.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let hash = hex::encode(hasher.finalize());
    let path = object_path(root, &hash)?;
    if path.exists() {
        let _ = fs::remove_file(&tmp_path);
        read_typed(root, &hash, Kind::Blob)?;
        return Ok(hash);
    }
    let obj_dir = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("object path has no parent directory"))?;
    fs::create_dir_all(obj_dir)?;
    if let Err(err) = fs::rename(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        if !path.exists() {
            return Err(err.into());
        }
        read_typed(root, &hash, Kind::Blob)?;
    }
    Ok(hash)
}

/// The staging area: maps relative file paths to their SHA-256 object hashes.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Index {
    pub entries: HashMap<String, String>,
    /// Paths with the executable bit. Left out of the JSON when empty, so
    /// files written by earlier versions read back unchanged.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub executable: BTreeSet<String>,
}

/// Git's rule: a file is executable if its owner can execute it.
/// Always false on platforms without Unix permissions.
pub fn is_executable(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o100 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

/// Add or remove the executable bits. Does nothing on non-Unix platforms.
pub fn set_executable(path: &Path, executable: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        let mode = perms.mode();
        perms.set_mode(if executable {
            mode | 0o100 | ((mode & 0o444) >> 2)
        } else {
            mode & !0o111
        });
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, executable);
    }
    Ok(())
}

/// A snapshot as a flat list of paths. On disk it is one tree object per folder.
#[derive(Debug, Default)]
pub struct Tree {
    pub entries: HashMap<String, String>,
    pub executable: BTreeSet<String>,
}

/// One line of a stored tree object.
pub struct TreeEntry {
    pub mode: &'static str,
    pub name: String,
    pub id: String,
}

enum Node {
    File(&'static str, String),
    Dir(BTreeMap<String, Node>),
}

fn encode_dir(
    dir: &BTreeMap<String, Node>,
    save: &mut dyn FnMut(&[u8]) -> Result<String>,
) -> Result<String> {
    let mut content = Vec::new();
    for (name, node) in dir {
        let (mode, id) = match node {
            Node::File(mode, id) => (*mode, id.clone()),
            Node::Dir(children) => (MODE_DIR, encode_dir(children, save)?),
        };
        content.extend_from_slice(format!("{} {}\0", mode, name).as_bytes());
        content.extend_from_slice(&hex::decode(normalize_hash(&id)?)?);
    }
    save(&content)
}

/// Parse one tree object, accepting only the form `encode_dir` writes.
pub fn parse_tree(content: &[u8]) -> Result<Vec<TreeEntry>> {
    let mut entries: Vec<TreeEntry> = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let nul = rest.iter().position(|&b| b == 0).context("truncated entry")?;
        let text = std::str::from_utf8(&rest[..nul]).context("name is not UTF-8")?;
        let (mode, name) = text.split_once(' ').context("entry has no mode")?;
        let mode = [MODE_FILE, MODE_EXEC, MODE_DIR]
            .into_iter()
            .find(|m| *m == mode)
            .context("unknown file mode")?;
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\']) {
            bail!("invalid name {:?}", name);
        }
        if entries.last().is_some_and(|e| e.name.as_str() >= name) {
            bail!("entries are not sorted and unique");
        }
        let id = rest.get(nul + 1..nul + 33).context("truncated ID")?;
        entries.push(TreeEntry {
            mode,
            name: name.to_string(),
            id: hex::encode(id),
        });
        rest = &rest[nul + 33..];
    }
    Ok(entries)
}

fn flatten(root: &Path, hash: &str, prefix: &str, depth: usize, tree: &mut Tree) -> Result<()> {
    if depth > MAX_TREE_DEPTH {
        bail!("Tree is nested too deeply");
    }
    let content = read_typed(root, hash, Kind::Tree)?;
    let entries =
        parse_tree(&content).with_context(|| format!("Corrupt tree object {}", hash))?;
    if depth > 0 && entries.is_empty() {
        bail!("Corrupt tree object {}: empty folder", hash);
    }
    for entry in entries {
        let path = format!("{}{}", prefix, entry.name);
        if entry.mode == MODE_DIR {
            flatten(root, &entry.id, &format!("{}/", path), depth + 1, tree)?;
        } else {
            if entry.mode == MODE_EXEC {
                tree.executable.insert(path.clone());
            }
            tree.entries.insert(path, entry.id);
        }
    }
    Ok(())
}

pub fn read_verified_tree(root: &Path, hash: &str) -> Result<Tree> {
    let mut tree = Tree::default();
    flatten(root, hash, "", 0, &mut tree)?;
    Ok(tree)
}

impl Tree {
    pub fn from_index(index: Index) -> Self {
        let mut executable = index.executable;
        executable.retain(|p| index.entries.contains_key(p));
        Tree {
            entries: index.entries,
            executable,
        }
    }

    fn folders(&self) -> Result<BTreeMap<String, Node>> {
        let mut top = BTreeMap::new();
        for (path, id) in &self.entries {
            let mut parts: Vec<&str> = path.split('/').collect();
            let name = parts.pop().unwrap_or_default();
            let mut dir = &mut top;
            for part in parts {
                let node = dir
                    .entry(part.to_string())
                    .or_insert_with(|| Node::Dir(BTreeMap::new()));
                dir = match node {
                    Node::Dir(children) => children,
                    Node::File(..) => bail!("'{}' is both a file and a folder", part),
                };
            }
            let mode = if self.executable.contains(path) {
                MODE_EXEC
            } else {
                MODE_FILE
            };
            if dir
                .insert(name.to_string(), Node::File(mode, id.clone()))
                .is_some()
            {
                bail!("'{}' is both a file and a folder", path);
            }
        }
        Ok(top)
    }

    /// The ID of the top-level tree object, without writing anything.
    #[cfg(test)]
    pub fn hash(&self) -> Result<String> {
        encode_dir(&self.folders()?, &mut |c| Ok(object_id(Kind::Tree, c)))
    }

    /// Write one tree object per folder and return the top-level ID.
    pub fn store(&self, root: &Path) -> Result<String> {
        encode_dir(&self.folders()?, &mut |c| write_object(root, Kind::Tree, c))
    }
}

/// Who wrote or committed a change. Name and email are claims made by the
/// signer. Only the key can be proven.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Person {
    pub name: String,
    pub email: String,
    /// Absent for authors imported from elsewhere, who have no ProtoVCS key.
    pub key: Option<String>,
    /// Unix time in seconds.
    pub time: i64,
    /// Time zone as minutes east of UTC.
    pub offset: i32,
}

/// Names and emails must not be able to break the commit format.
pub fn validate_identity_field(value: &str) -> Result<()> {
    if value.trim() != value || value.is_empty() || value.contains(['<', '>', '\n', '\r', '\0']) {
        bail!("Invalid name or email: {:?}", value);
    }
    Ok(())
}

impl Person {
    fn encode(&self) -> String {
        let sign = if self.offset < 0 { '-' } else { '+' };
        let minutes = self.offset.unsigned_abs();
        format!(
            "{} <{}> key={} {} {}{:02}{:02}",
            self.name,
            self.email,
            self.key.as_deref().unwrap_or("-"),
            self.time,
            sign,
            minutes / 60,
            minutes % 60
        )
    }

    fn parse(line: &str) -> Result<Self> {
        let mut parts = line.rsplitn(4, ' ');
        let mut next = || parts.next().context("incomplete identity line");
        let zone = next()?;
        let time = next()?.parse().context("bad time")?;
        let key = next()?.strip_prefix("key=").context("missing key")?;
        let (name, email) = next()?
            .strip_suffix('>')
            .and_then(|s| s.split_once(" <"))
            .context("missing email")?;
        let number: i32 = zone.get(1..).context("bad time zone")?.parse()?;
        let minutes = number / 100 * 60 + number % 100;
        let offset = if zone.starts_with('-') { -minutes } else { minutes };
        validate_identity_field(name)?;
        validate_identity_field(email)?;
        if offset.abs() >= 24 * 60 {
            bail!("bad time zone");
        }
        Ok(Person {
            name: name.to_string(),
            email: email.to_string(),
            key: (key != "-").then(|| key.to_string()),
            time,
            offset,
        })
    }
}

use crate::members::PqBinding;
use crate::hybrid::{
    DOMAIN_COMMIT, HybridKeyPair, MLDSA65_PUBLIC_LEN, MLDSA65_SIG_LEN, TAG_MLDSA65, decode_tagged,
    encode_tagged, verify_mldsa65,
};

/// What a commit's signatures prove about its committer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assurance {
    /// Ed25519 only. Commits made before hybrid signatures.
    Classical,
    /// Hybrid, and the ML-DSA-65 key is the one registered for this member in the member list.
    HybridBound,
    /// Hybrid, but the ML-DSA-65 key is not registered. The committer chose it, so it gives no post-quantum protection.
    HybridUnbound,
}

impl Assurance {
    pub fn label(self) -> &'static str {
        match self {
            Assurance::Classical => "classical (Ed25519 only)",
            Assurance::HybridBound => "hybrid (Ed25519 + ML-DSA-65, key registered in the member list)",
            Assurance::HybridUnbound => {
                "hybrid, but the ML-DSA-65 key is NOT registered: it is self-chosen and gives no post-quantum protection"
            }
        }
    }
}

/// SHA-256 of an ML-DSA-65 public key, as 64 lowercase hex characters.
fn fingerprint_of(public: &[u8]) -> String {
    hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, public))
}

/// A commit links a snapshot to its history. The committer signs it.
/// Hybrid commits add an ML-DSA-65 signature and the committer's key fingerprint.
#[derive(Debug, Clone, Serialize)]
pub struct Commit {
    pub tree: String,
    pub parents: Vec<String>,
    pub author: Person,
    pub committer: Person,
    pub message: String,
    pub signature: String,
    /// Hybrid commits only: SHA-256 of the committer's ML-DSA-65 public key.
    pub pq_key_id: Option<String>,
    /// Hybrid commits only: the ML-DSA-65 key, `mldsa65:<base64>`. Omitted for registered members.
    pub pq_key: Option<String>,
    /// Hybrid commits only: the ML-DSA-65 signature over the same bytes as the Ed25519 signature.
    pub pq_signature: Option<String>,
}

impl Commit {
    fn headers(&self) -> String {
        let mut text = format!("tree {}\n", self.tree);
        for parent in &self.parents {
            text.push_str(&format!("parent {}\n", parent));
        }
        text.push_str(&format!("author {}\n", self.author.encode()));
        text.push_str(&format!("committer {}\n", self.committer.encode()));
        text
    }

    /// What a hybrid commit's signatures cover, without the domain tag.
    fn hybrid_payload(&self) -> Vec<u8> {
        let mut text = self.headers();
        if let Some(id) = &self.pq_key_id {
            text.push_str(&format!("pq-key-id {}\n", id));
        }
        if let Some(key) = &self.pq_key {
            text.push_str(&format!("pq-key {}\n", key));
        }
        text.push('\n');
        text.push_str(&self.message);
        text.into_bytes()
    }

    pub(crate) fn signing_bytes(&self) -> Vec<u8> {
        match self.pq_key_id {
            None => format!("PROTOVCS:COMMIT:v2\0{}\n{}", self.headers(), self.message).into_bytes(),
            Some(_) => {
                let mut bytes = DOMAIN_COMMIT.as_bytes().to_vec();
                bytes.push(0);
                bytes.extend(self.hybrid_payload());
                bytes
            }
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut text = format!("{}signature {}\n", self.headers(), self.signature);
        if let Some(id) = &self.pq_key_id {
            text.push_str(&format!("pq-key-id {}\n", id));
        }
        if let Some(key) = &self.pq_key {
            text.push_str(&format!("pq-key {}\n", key));
        }
        if let Some(sig) = &self.pq_signature {
            text.push_str(&format!("pq-signature {}\n", sig));
        }
        text.push('\n');
        text.push_str(&self.message);
        text.into_bytes()
    }

    /// Parse a commit, accepting only the exact form `encode` writes.
    pub(crate) fn parse(content: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(content).context("commit is not UTF-8")?;
        let (headers, message) = text.split_once("\n\n").context("no message")?;
        let mut lines = headers.lines();
        let mut field = |name: &str| {
            lines
                .next()
                .and_then(|l| l.strip_prefix(name))
                .map(str::to_string)
                .with_context(|| format!("missing {}", name.trim()))
        };
        let tree = field("tree ")?;
        let mut parents = Vec::new();
        let mut line = field("")?;
        while let Some(parent) = line.strip_prefix("parent ") {
            parents.push(parent.to_string());
            line = field("")?;
        }
        let author = Person::parse(line.strip_prefix("author ").context("missing author")?)?;
        let committer = Person::parse(&field("committer ")?)?;
        let signature = field("signature ")?;
        let (mut pq_key_id, mut pq_key, mut pq_signature) = (None, None, None);
        for line in lines {
            if let Some(v) = line.strip_prefix("pq-key-id ") {
                pq_key_id = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("pq-key ") {
                pq_key = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("pq-signature ") {
                pq_signature = Some(v.to_string());
            } else {
                bail!("unexpected line in commit header");
            }
        }
        let commit = Commit {
            tree,
            parents,
            author,
            committer,
            message: message.to_string(),
            signature,
            pq_key_id,
            pq_key,
            pq_signature,
        };
        if commit.encode() != content {
            bail!("commit is not in canonical form");
        }
        Ok(commit)
    }

    /// A classical commit, for tests and for history that predates hybrid signatures.
    #[cfg(test)]
    pub fn create_signed(
        tree: String,
        parents: Vec<String>,
        author: Person,
        committer: Person,
        signing_key: &SigningKey,
        message: String,
    ) -> Result<Self> {
        let mut commit = Commit {
            tree,
            parents,
            author,
            committer,
            message,
            signature: String::new(),
            pq_key_id: None,
            pq_key: None,
            pq_signature: None,
        };
        commit.signature = hex::encode(signing_key.sign(&commit.signing_bytes()).to_bytes());
        commit.verify_with(&std::collections::BTreeMap::new())?;
        Ok(commit)
    }

    /// A hybrid commit signed by the committer's identity. A registered member's ML-DSA-65 key
    /// is left out, because verifiers look it up. Any other key is included and reported as unbound.
    pub fn create_hybrid(
        tree: String,
        parents: Vec<String>,
        author: Person,
        committer: Person,
        pair: &HybridKeyPair,
        bindings: &std::collections::BTreeMap<String, PqBinding>,
        message: String,
    ) -> Result<Self> {
        let ed_hex = hex::encode(pair.public().ed);
        let public = pair.public().pq;
        if bindings.get(&ed_hex).is_some_and(|registered| registered.public != public) {
            bail!("Your ML-DSA-65 key does not match the one registered in the member list");
        }
        let mut commit = Commit {
            tree,
            parents,
            author,
            committer,
            message,
            signature: String::new(),
            pq_key_id: Some(fingerprint_of(&public)),
            pq_key: (!bindings.contains_key(&ed_hex)).then(|| encode_tagged(TAG_MLDSA65, &public)),
            pq_signature: None,
        };
        let sig = pair.sign(DOMAIN_COMMIT, &commit.hybrid_payload())?;
        commit.signature = hex::encode(sig.ed);
        commit.pq_signature = Some(encode_tagged(TAG_MLDSA65, &sig.pq));
        commit.verify_with(bindings)?;
        Ok(commit)
    }

    #[cfg(test)]
    pub fn for_test(
        tree: String,
        parents: Vec<String>,
        key: &SigningKey,
        time: i64,
        message: String,
    ) -> Result<Self> {
        let person = Person {
            name: "Test".into(),
            email: "test@example.com".into(),
            key: Some(hex::encode(key.verifying_key().to_bytes())),
            time,
            offset: 0,
        };
        Self::create_signed(tree, parents, person.clone(), person, key, message)
    }

    /// Verify the committer's signatures. `bindings` are the ML-DSA-65 keys registered in the member list.
    pub fn verify_with(
        &self,
        bindings: &std::collections::BTreeMap<String, PqBinding>,
    ) -> Result<Assurance> {
        for id in std::iter::once(&self.tree).chain(&self.parents) {
            if normalize_hash(id)? != *id {
                bail!("Object IDs in commits must be lowercase");
            }
        }
        let key = self
            .committer
            .key
            .as_deref()
            .context("Commit has no committer key")?;
        if self.author.key.as_deref().is_some_and(|a| a != key) {
            bail!("Commit signature cannot vouch for another author's key");
        }
        let bytes: [u8; 32] = hex::decode(key)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("Committer key must be 32 bytes"))?;
        if hex::encode(bytes) != key {
            bail!("Committer key must be lowercase");
        }
        let signature: [u8; 64] = hex::decode(&self.signature)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("Commit signature must be 64 bytes"))?;
        let registered = bindings.get(key);

        if self.pq_key_id.is_none() {
            if self.pq_key.is_some() || self.pq_signature.is_some() {
                bail!("Classical commit carries PQ fields");
            }
            // Commits made before the member registered a key stay valid. Newer classical commits are refused.
            if registered.is_some_and(|binding| self.committer.time >= binding.since) {
                bail!("This member registered a PQ key before this commit, so it must be hybrid");
            }
            VerifyingKey::from_bytes(&bytes)?
                .verify_strict(&self.signing_bytes(), &Signature::from_bytes(&signature))
                .map_err(|_| anyhow::anyhow!("Commit signature verification failed"))?;
            return Ok(Assurance::Classical);
        }

        let id = self.pq_key_id.as_deref().unwrap_or_default();
        let public = match registered {
            Some(binding) => {
                let registered = &binding.public;
                if let Some(text) = &self.pq_key
                    && decode_tagged(TAG_MLDSA65, text, MLDSA65_PUBLIC_LEN)? != *registered
                {
                    bail!("PQ key does not match the one registered for this member");
                }
                registered.clone()
            }
            None => {
                let text = self
                    .pq_key
                    .as_deref()
                    .context("A hybrid commit from an unregistered key must include its PQ key")?;
                decode_tagged(TAG_MLDSA65, text, MLDSA65_PUBLIC_LEN)?
            }
        };
        if fingerprint_of(&public) != id {
            bail!("PQ key does not match its fingerprint");
        }
        VerifyingKey::from_bytes(&bytes)?
            .verify_strict(&self.signing_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow::anyhow!("Commit signature verification failed"))?;
        let pq_sig = decode_tagged(
            TAG_MLDSA65,
            self.pq_signature.as_deref().context("Hybrid commit has no PQ signature")?,
            MLDSA65_SIG_LEN,
        )?;
        verify_mldsa65(&public, &self.signing_bytes(), &pq_sig)
            .context("Commit PQ signature verification failed")?;
        Ok(if registered.is_some() {
            Assurance::HybridBound
        } else {
            Assurance::HybridUnbound
        })
    }

    #[cfg(test)]
    pub fn hash(&self) -> String {
        object_id(Kind::Commit, &self.encode())
    }

    pub fn store(&self, root: &Path) -> Result<String> {
        self.verify_with(&crate::members::pq_bindings(root)?)?;
        write_object(root, Kind::Commit, &self.encode())
    }
}

/// Parse commit content received from elsewhere and check its signatures.
pub fn parse_commit(root: &Path, content: &[u8]) -> Result<Commit> {
    let commit = Commit::parse(content)?;
    commit.verify_with(&crate::members::pq_bindings(root)?)?;
    Ok(commit)
}

/// Load a commit, checking its ID and signatures.
pub fn read_verified_commit(root: &Path, hash: &str) -> Result<Commit> {
    read_verified_commit_assured(root, hash).map(|(commit, _)| commit)
}

/// Like `read_verified_commit`, also returning what the signatures prove about the committer.
pub fn read_verified_commit_assured(root: &Path, hash: &str) -> Result<(Commit, Assurance)> {
    let content = read_typed(root, hash, Kind::Commit)?;
    let commit =
        Commit::parse(&content).with_context(|| format!("Corrupt commit object {}", hash))?;
    let assurance = commit.verify_with(&crate::members::pq_bindings(root)?)?;
    Ok((commit, assurance))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "protovcs-objects-{}-{}-{}",
            label,
            std::process::id(),
            crate::fsutil::TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn invalid_object_hash_rejected() {
        let root = Path::new("/repo");
        assert!(object_path(root, "").is_err());
        assert!(object_path(root, "ab").is_err());
        assert!(object_path(root, "zz").is_err());
        let non_hex = format!("{}g", "a".repeat(63));
        assert!(object_path(root, &non_hex).is_err());
    }

    #[test]
    fn hash_63_chars_rejected() {
        let root = Path::new("/repo");
        let h63 = "a".repeat(63);
        assert!(object_path(root, &h63).is_err());
    }

    #[test]
    fn hash_64_chars_accepted() {
        let root = Path::new("/repo");
        let h64 = "a".repeat(64);
        let p = object_path(root, &h64).expect("64-char hex hash should be accepted");
        assert_eq!(p, root.join(".protovcs/objects/aa").join("a".repeat(62)));
    }

    #[test]
    fn file_hash_is_the_blob_id() {
        let dir = make_temp_dir("blob-id");
        for data in [Vec::new(), vec![0x5Au8; 2 * 1024 * 1024]] {
            let file = dir.join("f");
            fs::write(&file, &data).unwrap();
            let id = write_object(&dir, Kind::Blob, &data).unwrap();
            assert_eq!(hash_file(&file).unwrap(), id);
            assert_eq!(read_blob(&dir, &id).unwrap(), data);
            let header = format!("blob {}\0", data.len());
            let framed = [header.as_bytes(), &data].concat();
            assert_eq!(id, hex::encode(Sha256::digest(framed)));
        }
        assert_ne!(object_id(Kind::Blob, b""), object_id(Kind::Tree, b""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nested_tree_roundtrips_and_reuses_folders() {
        let dir = make_temp_dir("nested");
        let mut tree = Tree::default();
        for path in ["a", "sub/b", "sub/deep/c"] {
            tree.entries.insert(path.into(), "b".repeat(64));
        }
        tree.executable.insert("sub/b".into());
        let id = tree.store(&dir).unwrap();
        assert_eq!(id, tree.hash().unwrap());
        let read = read_verified_tree(&dir, &id).unwrap();
        assert_eq!(read.entries, tree.entries);
        assert_eq!(read.executable, tree.executable);

        let top = |id: &str| parse_tree(&read_typed(&dir, id, Kind::Tree).unwrap()).unwrap();
        let before = top(&id);
        tree.entries.insert("a".into(), "c".repeat(64));
        let after = top(&tree.store(&dir).unwrap());
        assert_eq!(before[1].name, "sub");
        assert_eq!(before[1].id, after[1].id);

        tree.entries.insert("a/clash".into(), "c".repeat(64));
        assert!(tree.hash().is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_canonical_trees_are_rejected() {
        let id = [1u8; 32];
        let entry = |text: &str| [text.as_bytes(), &[0], &id].concat();
        assert!(parse_tree(&entry("100644 ok")).is_ok());
        for bad in ["100600 a", "100644 ..", "100644 a/b", "100644 "] {
            assert!(parse_tree(&entry(bad)).is_err(), "{bad}");
        }
        let unsorted = [entry("100644 b"), entry("100644 a")].concat();
        assert!(parse_tree(&unsorted).is_err());
        assert!(parse_tree(&entry("100644 a")[..20]).is_err());
    }

    #[test]
    fn commits_roundtrip_and_cannot_claim_another_key() {
        let dir = make_temp_dir("commit");
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let commit = Commit::for_test(
            "a".repeat(64),
            vec!["b".repeat(64), "c".repeat(64)],
            &key,
            5,
            "title\n\nbody\n".into(),
        )
        .unwrap();
        let id = commit.store(&dir).unwrap();
        let read = read_verified_commit(&dir, &id).unwrap();
        assert_eq!(read.encode(), commit.encode());
        assert_eq!(read.hash(), id);

        let mut imported = commit.author.clone();
        imported.key = None;
        imported.offset = -330;
        let mut forged = commit.author.clone();
        forged.key = Some("d".repeat(64));
        let sign = |author: Person| {
            Commit::create_signed(
                "a".repeat(64),
                vec![],
                author,
                commit.committer.clone(),
                &key,
                "m".into(),
            )
        };
        let imported_id = sign(imported.clone()).unwrap().store(&dir).unwrap();
        assert_eq!(read_verified_commit(&dir, &imported_id).unwrap().author, imported);
        assert!(sign(forged).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_object_writes_produce_valid_object() {
        let dir = Arc::new(make_temp_dir("concurrent"));
        let mut entries = HashMap::new();
        entries.insert("file.txt".to_string(), "a".repeat(64));
        let tree = Arc::new(Tree { entries, ..Default::default() });
        let expected_hash = tree.hash().unwrap();

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let d = Arc::clone(&dir);
                let t = Arc::clone(&tree);
                thread::spawn(move || t.store(&d).unwrap())
            })
            .collect();

        for h in handles {
            assert_eq!(h.join().unwrap(), expected_hash);
        }

        assert_eq!(read_verified_tree(&dir, &expected_hash).unwrap().entries.len(), 1);
        let _ = fs::remove_dir_all(&*dir);
    }

    #[test]
    fn existing_object_overwrite_is_idempotent() {
        let dir = make_temp_dir("overwrite");
        let mut entries = HashMap::new();
        entries.insert("a.txt".to_string(), "b".repeat(64));
        let tree = Tree { entries, ..Default::default() };
        let hash = tree.store(&dir).unwrap();
        let obj_path = object_path(&dir, &hash).unwrap();
        let first_bytes = fs::read(&obj_path).unwrap();

        // Storing the same object again should succeed without corrupting or failing on Windows.
        assert_eq!(tree.store(&dir).unwrap(), hash);
        assert_eq!(fs::read(&obj_path).unwrap(), first_bytes);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_head_rejects_refs_outside_heads() {
        let dir = make_temp_dir("head-escape");
        fs::create_dir_all(dir.join(".protovcs/refs/heads")).unwrap();
        fs::write(dir.join(".protovcs/HEAD"), "ref: ../secret-ref\n").unwrap();
        assert!(resolve_head(&dir).is_err());
        fs::write(dir.join(".protovcs/HEAD"), "ref: refs/heads/../../outside\n").unwrap();
        assert!(resolve_head(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_commit_and_tree_are_rejected() {
        let dir = make_temp_dir("tamper-objects");
        fs::create_dir_all(dir.join(".protovcs/objects")).unwrap();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut entries = HashMap::new();
        entries.insert("a.txt".to_string(), "b".repeat(64));
        let tree = Tree { entries, ..Default::default() };
        let tree_hash = tree.store(&dir).unwrap();
        let commit = Commit::for_test(tree_hash.clone(), vec![], &key, 1, "ok".into()).unwrap();
        let commit_hash = commit.store(&dir).unwrap();

        // Replacing either file on disk must be detected.
        for id in [&commit_hash, &tree_hash] {
            fs::write(object_path(&dir, id).unwrap(), b"tampered").unwrap();
        }
        assert!(read_verified_commit(&dir, &commit_hash).is_err());
        assert!(read_verified_tree(&dir, &tree_hash).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}


#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod hybrid_commit_tests {
    use super::*;
    use crate::hybrid::{DOMAIN_COMMIT, TAG_MLDSA65, encode_tagged};
    use std::collections::BTreeMap;

    fn pair(ed: u8, pq: u8) -> HybridKeyPair {
        HybridKeyPair::from_seeds(&[ed; 32], &[pq; 32]).unwrap()
    }

    fn person(pair: &HybridKeyPair) -> Person {
        Person {
            name: "T".into(),
            email: "t@example.com".into(),
            key: Some(hex::encode(pair.public().ed)),
            time: 1,
            offset: 0,
        }
    }

    fn hybrid(pair: &HybridKeyPair, bindings: &BTreeMap<String, PqBinding>) -> Commit {
        Commit::create_hybrid(
            object_id(Kind::Tree, b"tree"),
            vec![],
            person(pair),
            person(pair),
            pair,
            bindings,
            "message".into(),
        )
        .unwrap()
    }

    fn registry(pair: &HybridKeyPair) -> BTreeMap<String, PqBinding> {
        BTreeMap::from([(
            hex::encode(pair.public().ed),
            PqBinding { public: pair.public().pq, since: 0 },
        )])
    }

    #[test]
    fn unregistered_hybrid_commit_round_trips_and_is_unbound() {
        let p = pair(1, 2);
        let none = BTreeMap::new();
        let c = hybrid(&p, &none);
        let text = c.encode();
        let parsed = Commit::parse(&text).unwrap();
        assert_eq!(parsed.encode(), text);
        assert_eq!(parsed.verify_with(&none).unwrap(), Assurance::HybridUnbound);
    }

    #[test]
    fn registered_member_commit_omits_its_key_and_is_bound() {
        let p = pair(1, 2);
        let b = registry(&p);
        let c = hybrid(&p, &b);
        assert!(c.pq_key.is_none());
        assert_eq!(c.verify_with(&b).unwrap(), Assurance::HybridBound);
    }

    #[test]
    fn forged_pq_signature_is_rejected() {
        let p = pair(1, 2);
        let none = BTreeMap::new();
        let mut c = hybrid(&p, &none);
        let other = pair(1, 9).sign(DOMAIN_COMMIT, &c.hybrid_payload()).unwrap();
        c.pq_signature = Some(encode_tagged(TAG_MLDSA65, &other.pq));
        assert!(c.verify_with(&none).is_err());
    }

    #[test]
    fn member_commit_with_a_different_registered_key_is_rejected() {
        let p = pair(1, 2);
        let none = BTreeMap::new();
        let c = hybrid(&p, &none);
        assert!(c.verify_with(&registry(&pair(1, 9))).is_err());
    }

    #[test]
    fn classical_commit_from_a_registered_member_is_rejected() {
        let p = pair(1, 2);
        let classical = Commit::create_signed(
            object_id(Kind::Tree, b"tree"),
            vec![],
            person(&p),
            person(&p),
            &SigningKey::from_bytes(&[1u8; 32]),
            "message".into(),
        )
        .unwrap();
        assert!(classical.verify_with(&registry(&p)).is_err());
        assert_eq!(classical.verify_with(&BTreeMap::new()).unwrap(), Assurance::Classical);
    }

    #[test]
    fn tampering_with_the_message_or_fingerprint_is_rejected() {
        let p = pair(1, 2);
        let none = BTreeMap::new();
        let mut changed = hybrid(&p, &none);
        changed.message = "changed".into();
        assert!(changed.verify_with(&none).is_err());

        let mut wrong_id = hybrid(&p, &none);
        wrong_id.pq_key_id = Some("0".repeat(64));
        assert!(wrong_id.verify_with(&none).is_err());
    }

    #[test]
    fn classical_commit_from_before_registration_is_still_valid() {
        let p = pair(1, 2);
        let classical = Commit::create_signed(
            object_id(Kind::Tree, b"tree"),
            vec![],
            person(&p),
            person(&p),
            &SigningKey::from_bytes(&[1u8; 32]),
            "message".into(),
        )
        .unwrap();
        // the commit's time is 1; the key was registered later, at time 100
        let later = BTreeMap::from([(
            hex::encode(p.public().ed),
            PqBinding { public: p.public().pq, since: 100 },
        )]);
        assert_eq!(classical.verify_with(&later).unwrap(), Assurance::Classical);
    }

    #[test]
    fn pq_fields_on_a_classical_commit_are_rejected() {
        let p = pair(1, 2);
        let mut classical = Commit::create_signed(
            object_id(Kind::Tree, b"tree"),
            vec![],
            person(&p),
            person(&p),
            &SigningKey::from_bytes(&[1u8; 32]),
            "message".into(),
        )
        .unwrap();
        classical.pq_signature = Some("mldsa65:AAAA".into());
        assert!(classical.verify_with(&BTreeMap::new()).is_err());
    }
}
