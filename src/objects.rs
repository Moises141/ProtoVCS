use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

/// Reject branch names that could escape `refs/heads/` or confuse ref parsing.
pub fn validate_branch_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.starts_with('.')
        || name.starts_with('-')
        || name.chars().any(|c| c.is_whitespace() || c == '\0')
    {
        bail!("Invalid branch name: '{}'", name);
    }
    Ok(())
}

fn branch_ref_path(root: &Path, branch: &str) -> Result<PathBuf> {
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

fn read_object_bytes(root: &Path, hash: &str) -> Result<Vec<u8>> {
    let hash = normalize_hash(hash)?;
    let path = object_path(root, &hash)?;
    if !path.exists() {
        bail!("Missing object {}", hash);
    }
    fs::read(&path).with_context(|| format!("Failed to read object {}", hash))
}

/// Load a tree object and confirm its canonical hash matches `hash`.
pub fn read_verified_tree(root: &Path, hash: &str) -> Result<Tree> {
    let hash = normalize_hash(hash)?;
    let bytes = read_object_bytes(root, &hash)?;
    let tree: Tree = serde_json::from_slice(&bytes)
        .with_context(|| format!("Corrupt tree object: {}", hash))?;
    let actual = tree.hash()?;
    if actual != hash {
        bail!(
            "Corrupt tree object {}: expected hash {}, got {}",
            hash,
            hash,
            actual
        );
    }
    Ok(tree)
}

/// Load a commit object, confirm its hash, and verify the author signature.
pub fn read_verified_commit(root: &Path, hash: &str) -> Result<Commit> {
    let hash = normalize_hash(hash)?;
    let bytes = read_object_bytes(root, &hash)?;
    let commit: Commit = serde_json::from_slice(&bytes)
        .with_context(|| format!("Corrupt commit object: {}", hash))?;
    let actual = commit.hash()?;
    if actual != hash {
        bail!(
            "Corrupt commit object {}: expected hash {}, got {}",
            hash,
            hash,
            actual
        );
    }
    commit.verify_signature()?;
    Ok(commit)
}

/// Compute the SHA-256 hex digest of a file using streaming I/O.
pub fn hash_file(path: &Path) -> Result<String> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut hasher = Sha256::new();
    io::copy(&mut reader, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

/// Persist a serializable content-addressed object safely across threads and platforms.
/// Uses a unique temporary file per write and skips overwriting an already-present object.
fn write_object<T: Serialize>(root: &Path, hash: &str, value: &T) -> Result<()> {
    let path = object_path(root, hash)?;
    if path.exists() {
        return Ok(());
    }

    let obj_dir = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("object path has no parent directory"))?;
    fs::create_dir_all(obj_dir)?;

    let bytes = serde_json::to_vec(value)?;
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = obj_dir.join(format!(".tmp-{}-{}-{}-{}", hash, pid, nanos, seq));

    let write_res = (|| -> io::Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(&bytes)?;
        tmp_file.flush()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    match fs::rename(&tmp_path, &path) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            // Content-addressed objects are immutable; if another writer won the race
            // (including on platforms where rename does not overwrite), treat it as success.
            if path.exists() {
                Ok(())
            } else {
                Err(err.into())
            }
        }
    }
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

/// A tree object records a snapshot of the index (path → blob hash).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Tree {
    pub entries: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub executable: BTreeSet<String>,
}

impl Tree {
    /// Build a Tree from the current index.
    pub fn from_index(index: Index) -> Self {
        let mut executable = index.executable;
        executable.retain(|p| index.entries.contains_key(p));
        Tree {
            entries: index.entries,
            executable,
        }
    }

    /// Compute the deterministic SHA-256 hash of this tree's canonical JSON.
    pub fn hash(&self) -> Result<String> {
        // Sort keys so the hash is deterministic regardless of insertion order.
        let mut sorted: Vec<(&String, &String)> = self.entries.iter().collect();
        sorted.sort_by_key(|(k, _)| *k);
        // Trees without executables hash exactly as they did before modes existed.
        let canonical = if self.executable.is_empty() {
            serde_json::to_string(&sorted)
        } else {
            serde_json::to_string(&(&sorted, &self.executable))
        }
            .map_err(|e| anyhow::anyhow!("tree serialization failed: {}", e))?;
        Ok(hex::encode(Sha256::digest(canonical.as_bytes())))
    }

    /// Persist the tree as a loose object under `.protovcs/objects/<hash[..2]>/<hash[2..]>`.
    pub fn store(&self, root: &Path) -> Result<String> {
        let hash = self.hash()?;
        write_object(root, &hash, self)?;
        Ok(hash)
    }
}

/// A commit object links a tree snapshot to its history and metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Commit {
    /// Hash of the root Tree object.
    pub tree: String,
    /// Zero or more parent commit hashes.
    pub parents: Vec<String>,
    /// Hex-encoded ed25519 public key of the author.
    pub author: String,
    /// Unix timestamp (seconds since epoch).
    pub timestamp: u64,
    /// Human-readable commit message.
    pub message: String,
    /// Hex-encoded Ed25519 signature over the unsigned commit payload.
    pub signature: String,
}

#[derive(Serialize)]
struct CommitSigningBody<'a> {
    tree: &'a str,
    parents: &'a [String],
    author: &'a str,
    timestamp: u64,
    message: &'a str,
}

impl Commit {
    /// Bytes signed by the author. The stored object hash also covers `signature`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let body = CommitSigningBody {
            tree: &self.tree,
            parents: &self.parents,
            author: &self.author,
            timestamp: self.timestamp,
            message: &self.message,
        };
        let mut bytes = b"PROTOVCS:COMMIT:v1|".to_vec();
        let serialized = serde_json::to_string(&body)
            .map_err(|e| anyhow::anyhow!("commit signing serialization failed: {}", e))?;
        bytes.extend_from_slice(serialized.as_bytes());
        Ok(bytes)
    }

    /// Create a commit authored and signed by `signing_key`.
    pub fn create_signed(
        tree: String,
        parents: Vec<String>,
        signing_key: &SigningKey,
        timestamp: u64,
        message: String,
    ) -> Result<Self> {
        let _ = normalize_hash(&tree)?;
        for parent in &parents {
            let _ = normalize_hash(parent)?;
        }
        let mut commit = Commit {
            tree,
            parents,
            author: hex::encode(signing_key.verifying_key().to_bytes()),
            timestamp,
            message,
            signature: String::new(),
        };
        let signing = commit.signing_bytes()?;
        commit.signature = hex::encode(signing_key.sign(&signing).to_bytes());
        Ok(commit)
    }

    /// Verify that `signature` was produced by `author` over the unsigned payload.
    pub fn verify_signature(&self) -> Result<()> {
        let author_bytes = hex::decode(&self.author)
            .map_err(|_| anyhow::anyhow!("Invalid commit author hex"))?;
        let author_array: [u8; 32] = author_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Commit author must be a 32-byte Ed25519 public key"))?;
        let verifying_key = VerifyingKey::from_bytes(&author_array)
            .map_err(|_| anyhow::anyhow!("Invalid commit author public key"))?;

        let sig_bytes = hex::decode(&self.signature)
            .map_err(|_| anyhow::anyhow!("Invalid commit signature hex"))?;
        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Commit signature must be 64 bytes"))?;
        let signature = Signature::from_bytes(&sig_array);

        let signing = self.signing_bytes()?;
        verifying_key
            .verify(&signing, &signature)
            .map_err(|_| anyhow::anyhow!("Commit signature verification failed"))?;
        let _ = normalize_hash(&self.tree)?;
        for parent in &self.parents {
            let _ = normalize_hash(parent)?;
        }
        Ok(())
    }

    /// Compute the deterministic SHA-256 hash of this commit's canonical JSON.
    pub fn hash(&self) -> Result<String> {
        let canonical = serde_json::to_string(self)
            .map_err(|e| anyhow::anyhow!("commit serialization failed: {}", e))?;
        Ok(hex::encode(Sha256::digest(canonical.as_bytes())))
    }

    /// Persist the commit as a loose object and return its hash.
    pub fn store(&self, root: &Path) -> Result<String> {
        self.verify_signature()?;
        let hash = self.hash()?;
        write_object(root, &hash, self)?;
        Ok(hash)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tree_hash_is_unchanged_without_executables() {
        let mut tree = super::Tree::default();
        tree.entries.insert("a".into(), "0".repeat(64));
        let legacy = format!("[[\"a\",\"{}\"]]", "0".repeat(64));
        let expected = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(legacy.as_bytes()));
        assert_eq!(tree.hash().unwrap(), expected);
        tree.executable.insert("a".into());
        assert_ne!(tree.hash().unwrap(), expected);
    }

    use super::*;
    use std::sync::Arc;
    use std::thread;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "protovcs-objects-{}-{}-{}",
            label,
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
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
    fn empty_file_hash_matches_sha256() {
        let dir = make_temp_dir("empty-hash");
        let file = dir.join("empty.bin");
        fs::write(&file, b"").unwrap();
        assert_eq!(
            hash_file(&file).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_file_hash_matches_sha256() {
        let dir = make_temp_dir("large-hash");
        let file = dir.join("large.bin");
        let data = vec![0x5Au8; 2 * 1024 * 1024]; // 2 MiB
        fs::write(&file, &data).unwrap();
        let expected = hex::encode(Sha256::digest(&data));
        assert_eq!(hash_file(&file).unwrap(), expected);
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

        let obj_path = object_path(&dir, &expected_hash).unwrap();
        let parsed: Tree = serde_json::from_slice(&fs::read(obj_path).unwrap()).unwrap();
        assert_eq!(parsed.hash().unwrap(), expected_hash);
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
        let commit = Commit::create_signed(tree_hash.clone(), vec![], &key, 1, "ok".into()).unwrap();
        let commit_hash = commit.store(&dir).unwrap();

        let commit_path = object_path(&dir, &commit_hash).unwrap();
        let mut tampered = commit.clone();
        tampered.message = "TAMPERED".into();
        fs::write(&commit_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert!(read_verified_commit(&dir, &commit_hash).is_err());

        let tree_path = object_path(&dir, &tree_hash).unwrap();
        fs::write(&tree_path, br#"{"entries":{"a.txt":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}"#).unwrap();
        assert!(read_verified_tree(&dir, &tree_hash).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
