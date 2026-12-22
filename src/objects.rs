use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Validate a 64-character SHA-256 hex digest and resolve its path under `.protovcs/objects/<xx>/<rest>`.
pub fn object_path(root: &Path, hash: &str) -> Result<PathBuf> {
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Invalid SHA-256 object hash: {}", hash);
    }
    Ok(root
        .join(".protovcs/objects")
        .join(&hash[..2])
        .join(&hash[2..]))
}

/// Resolve `.protovcs/HEAD` into `(commit_hash, branch_name)`.
pub fn resolve_head(root: &Path) -> Result<(Option<String>, Option<String>)> {
    let head_path = root.join(".protovcs/HEAD");

    if !head_path.exists() {
        return Ok((None, None));
    }

    let head_content = fs::read_to_string(&head_path)?.trim().to_string();

    if let Some(ref_name) = head_content.strip_prefix("ref: ") {
        let ref_path = root.join(".protovcs").join(ref_name);
        let branch = ref_name
            .strip_prefix("refs/heads/")
            .unwrap_or(ref_name)
            .to_string();

        if !ref_path.exists() {
            return Ok((None, Some(branch)));
        }

        let hash = fs::read_to_string(&ref_path)?.trim().to_string();
        if hash.is_empty() {
            return Ok((None, Some(branch)));
        }

        Ok((Some(hash), Some(branch)))
    } else if !head_content.is_empty() {
        Ok((Some(head_content), None))
    } else {
        Ok((None, None))
    }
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
        .expect("object path always has a parent directory");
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
}

/// A tree object records a snapshot of the index (path → blob hash).
#[derive(Debug, Serialize, Deserialize)]
pub struct Tree {
    pub entries: HashMap<String, String>,
}

impl Tree {
    /// Build a Tree from the current index.
    pub fn from_index(index: Index) -> Self {
        Tree {
            entries: index.entries,
        }
    }

    /// Returns true when the tree contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Compute the deterministic SHA-256 hash of this tree's canonical JSON.
    pub fn hash(&self) -> String {
        // Sort keys so the hash is deterministic regardless of insertion order.
        let mut sorted: Vec<(&String, &String)> = self.entries.iter().collect();
        sorted.sort_by_key(|(k, _)| *k);
        let canonical = serde_json::to_string(&sorted).expect("tree serialization failed");
        hex::encode(Sha256::digest(canonical.as_bytes()))
    }

    /// Persist the tree as a loose object under `.protovcs/objects/<hash[..2]>/<hash[2..]>`.
    pub fn store(&self, root: &Path) -> Result<String> {
        let hash = self.hash();
        write_object(root, &hash, self)?;
        Ok(hash)
    }
}

/// A commit object links a tree snapshot to its history and metadata.
#[derive(Debug, Serialize, Deserialize)]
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
}

impl Commit {
    /// Compute the deterministic SHA-256 hash of this commit's canonical JSON.
    pub fn hash(&self) -> String {
        let canonical = serde_json::to_string(self).expect("commit serialization failed");
        hex::encode(Sha256::digest(canonical.as_bytes()))
    }

    /// Persist the commit as a loose object and return its hash.
    pub fn store(&self, root: &Path) -> Result<String> {
        let hash = self.hash();
        write_object(root, &hash, self)?;
        Ok(hash)
    }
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
        let tree = Arc::new(Tree { entries });
        let expected_hash = tree.hash();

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
        assert_eq!(parsed.hash(), expected_hash);
        let _ = fs::remove_dir_all(&*dir);
    }

    #[test]
    fn existing_object_overwrite_is_idempotent() {
        let dir = make_temp_dir("overwrite");
        let mut entries = HashMap::new();
        entries.insert("a.txt".to_string(), "b".repeat(64));
        let tree = Tree { entries };
        let hash = tree.store(&dir).unwrap();
        let obj_path = object_path(&dir, &hash).unwrap();
        let first_bytes = fs::read(&obj_path).unwrap();

        // Storing the same object again should succeed without corrupting or failing on Windows.
        assert_eq!(tree.store(&dir).unwrap(), hash);
        assert_eq!(fs::read(&obj_path).unwrap(), first_bytes);
        let _ = fs::remove_dir_all(&dir);
    }
}