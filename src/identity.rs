use anyhow::Result;
#[cfg(windows)]
use anyhow::Context;
use crate::hybrid::{ED25519_SEED_LEN, HybridKeyPair, KEY_FILE_LEN, TAG_MLDSA65, encode_tagged};
use ed25519_dalek::SigningKey;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroize;
use crate::fsutil::unique_tmp_path;

fn restrict_private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        let path_str = path
            .to_str()
            .context("identity.key path is not valid Unicode")?;
        let user = std::env::var("USERNAME").context("USERNAME is not set")?;
        let grant = format!("{user}:(R,W)");
        let output = std::process::Command::new("icacls")
            .args([path_str, "/inheritance:r", "/grant:r", &grant])
            .output()
            .context("Could not run icacls to restrict identity.key")?;
        if !output.status.success() {
            anyhow::bail!(
                "Could not restrict identity.key: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    }
    Ok(())
}

fn open_private_tmp(path: &Path) -> std::io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Install `tmp_path` as `path` without replacing an existing key.
fn install_key_file(tmp_path: &Path, path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        // link() fails if the destination already exists, unlike rename().
        match fs::hard_link(tmp_path, path) {
            Ok(()) => {
                let _ = fs::remove_file(tmp_path);
                Ok(())
            }
            Err(err) if path.exists() => {
                let _ = fs::remove_file(tmp_path);
                let _ = err;
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(tmp_path);
                Err(err.into())
            }
        }
    }
    #[cfg(not(unix))]
    {
        if path.exists() {
            let _ = fs::remove_file(tmp_path);
            return Ok(());
        }
        if let Err(err) = fs::rename(tmp_path, path) {
            let _ = fs::remove_file(tmp_path);
            if path.exists() {
                return Ok(());
            }
            return Err(err.into());
        }
        Ok(())
    }
}

fn write_identity_key(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("identity.key has no parent directory"))?;
    fs::create_dir_all(parent)?;

    let tmp_path = unique_tmp_path(parent, "identity.key");

    let write_res = (|| -> std::io::Result<()> {
        let mut file = open_private_tmp(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    restrict_private_file(&tmp_path)?;
    install_key_file(&tmp_path, path)?;
    restrict_private_file(path)?;
    Ok(())
}

fn key_from_bytes(mut bytes: Vec<u8>) -> Result<SigningKey> {
    let parsed: Result<[u8; 32], _> = bytes.as_slice().try_into();
    bytes.zeroize();
    let mut array = parsed.map_err(|_| anyhow::anyhow!("Invalid key length"))?;
    let key = SigningKey::from_bytes(&array);
    array.zeroize();
    Ok(key)
}

/// Ed25519 signing key from either identity.key format. Existing callers keep
/// signing with Ed25519 until hybrid signatures are wired in.
fn ed25519_from_file_bytes(mut bytes: Vec<u8>) -> Result<SigningKey> {
    let key = if bytes.len() == KEY_FILE_LEN {
        HybridKeyPair::from_key_file(&bytes).map(|pair| pair.ed25519_signing_key())
    } else {
        key_from_bytes(bytes.clone())
    };
    bytes.zeroize();
    key
}

pub fn get_or_create_identity(root: &Path) -> Result<SigningKey> {
    let id_path = root.join(".protovcs/identity.key");

    if id_path.exists() {
        restrict_private_file(&id_path)?;
        ed25519_from_file_bytes(fs::read(&id_path)?)
    } else {
        // New identities are written as identity.key v2.
        let file = HybridKeyPair::generate()?.to_key_file()?;
        write_identity_key(&id_path, &file)?;
        // Another process may have installed a key first, so read back what is on disk.
        restrict_private_file(&id_path)?;
        ed25519_from_file_bytes(fs::read(&id_path)?)
    }
}

/// The identity as a hybrid key pair. Needs identity.key v2; a legacy key must be migrated first.
pub fn load_hybrid_identity(root: &Path) -> Result<HybridKeyPair> {
    let id_path = root.join(".protovcs/identity.key");
    restrict_private_file(&id_path)?;
    let mut bytes = fs::read(&id_path)?;
    let pair = if bytes.len() == KEY_FILE_LEN {
        HybridKeyPair::from_key_file(&bytes)
    } else {
        Err(anyhow::anyhow!("identity.key is not v2; run `proto migrate` first"))
    };
    bytes.zeroize();
    pair
}

/// The identity as a hybrid key pair, creating a v2 identity if there is none.
pub fn get_or_create_hybrid_identity(root: &Path) -> Result<HybridKeyPair> {
    let id_path = root.join(".protovcs/identity.key");
    if !id_path.exists() {
        let file = HybridKeyPair::generate()?.to_key_file()?;
        write_identity_key(&id_path, &file)?;
    }
    load_hybrid_identity(root)
}

/// Stage a rotated key beside the identity. It replaces identity.key only when the rotation is applied.
pub fn stage_next_identity(root: &Path, next: &HybridKeyPair) -> Result<()> {
    let file = next.to_key_file()?;
    replace_identity_key(&root.join(".protovcs/identity.key.next"), &file)
}

/// If the staged key is the one the member list now records, make it the identity.
pub fn promote_staged_identity(root: &Path, expected_pq_key: &str) -> Result<bool> {
    let staged = root.join(".protovcs/identity.key.next");
    if !staged.exists() {
        return Ok(false);
    }
    let mut bytes = fs::read(&staged)?;
    let pair = HybridKeyPair::from_key_file(&bytes);
    bytes.zeroize();
    let pair = pair?;
    if encode_tagged(TAG_MLDSA65, &pair.public().pq) != expected_pq_key {
        return Ok(false);
    }
    let mut bytes = fs::read(&staged)?;
    let installed = replace_identity_key(&root.join(".protovcs/identity.key"), &bytes);
    bytes.zeroize();
    installed?;
    fs::remove_file(&staged)?;
    Ok(true)
}

/// Result of `proto migrate` for the identity key.
#[derive(Debug, PartialEq, Eq)]
pub enum IdentityUpgrade {
    NoIdentity,
    AlreadyCurrent,
    Upgraded,
}

/// Replace a legacy 32-byte identity.key with identity.key v2. The Ed25519 seed is
/// kept, so the Ed25519 public key and existing member records stay valid.
/// Unlike `write_identity_key`, this replaces the existing file atomically.
pub fn upgrade_identity_key(root: &Path) -> Result<IdentityUpgrade> {
    let id_path = root.join(".protovcs/identity.key");
    if !id_path.exists() {
        return Ok(IdentityUpgrade::NoIdentity);
    }
    restrict_private_file(&id_path)?;
    let mut bytes = fs::read(&id_path)?;
    if bytes.len() == KEY_FILE_LEN {
        HybridKeyPair::from_key_file(&bytes)?; // must be a valid v2 file
        bytes.zeroize();
        return Ok(IdentityUpgrade::AlreadyCurrent);
    }
    if bytes.len() != ED25519_SEED_LEN {
        bytes.zeroize();
        anyhow::bail!("identity.key is neither a legacy 32-byte key nor identity.key v2");
    }
    let mut seed = [0u8; ED25519_SEED_LEN];
    seed.copy_from_slice(&bytes);
    let pair = HybridKeyPair::with_ed25519_seed(&seed);
    seed.zeroize();
    bytes.zeroize();
    let file = pair?.to_key_file()?;
    replace_identity_key(&id_path, &file)?;
    Ok(IdentityUpgrade::Upgraded)
}

/// Atomic replace: write a private temp file, then rename it over the target.
fn replace_identity_key(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("identity.key has no parent directory"))?;
    let tmp_path = unique_tmp_path(parent, "identity.key");
    let write_res = (|| -> std::io::Result<()> {
        let mut file = open_private_tmp(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    restrict_private_file(&tmp_path)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    restrict_private_file(path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "proto-identity-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join(".protovcs")).unwrap();
        dir
    }

    #[test]
    fn new_identity_is_written_as_v2_and_is_stable() {
        let root = temp_root("new");
        let first = get_or_create_identity(&root).unwrap();
        assert_eq!(fs::read(root.join(".protovcs/identity.key")).unwrap().len(), KEY_FILE_LEN);
        let again = get_or_create_identity(&root).unwrap();
        assert_eq!(first.verifying_key(), again.verifying_key());
        fs::remove_dir_all(root).ok();
    }

    #[test]
    fn legacy_identity_still_loads_with_the_same_ed25519_key() {
        let root = temp_root("legacy");
        let seed = [42u8; 32];
        fs::write(root.join(".protovcs/identity.key"), seed).unwrap();
        let key = get_or_create_identity(&root).unwrap();
        assert_eq!(key.verifying_key(), SigningKey::from_bytes(&seed).verifying_key());
        fs::remove_dir_all(root).ok();
    }

    #[test]
    fn upgrade_keeps_the_ed25519_identity() {
        let root = temp_root("upgrade");
        let seed = [42u8; 32];
        fs::write(root.join(".protovcs/identity.key"), seed).unwrap();
        let before = SigningKey::from_bytes(&seed).verifying_key();

        assert_eq!(upgrade_identity_key(&root).unwrap(), IdentityUpgrade::Upgraded);
        let bytes = fs::read(root.join(".protovcs/identity.key")).unwrap();
        assert_eq!(bytes.len(), KEY_FILE_LEN);
        assert_eq!(get_or_create_identity(&root).unwrap().verifying_key(), before);

        assert_eq!(upgrade_identity_key(&root).unwrap(), IdentityUpgrade::AlreadyCurrent);
        fs::remove_dir_all(root).ok();
    }

    #[test]
    fn upgrade_reports_missing_identity_and_rejects_unknown_files() {
        let root = temp_root("edge");
        assert_eq!(upgrade_identity_key(&root).unwrap(), IdentityUpgrade::NoIdentity);
        fs::write(root.join(".protovcs/identity.key"), b"not a key").unwrap();
        assert!(upgrade_identity_key(&root).is_err());
        fs::remove_dir_all(root).ok();
    }
}
