use anyhow::Result;
#[cfg(windows)]
use anyhow::Context;
use ed25519_dalek::SigningKey;
use rand::rngs::StdRng;
use rand::SeedableRng;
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

pub fn get_or_create_identity(root: &Path) -> Result<SigningKey> {
    let id_path = root.join(".protovcs/identity.key");

    if id_path.exists() {
        restrict_private_file(&id_path)?;
        key_from_bytes(fs::read(&id_path)?)
    } else {
        let mut rng = StdRng::from_entropy();
        let signing_key = SigningKey::generate(&mut rng);
        let mut secret = signing_key.to_bytes();
        let write_res = write_identity_key(&id_path, &secret);
        secret.zeroize();
        write_res?;
        // Another process may have installed a key first.
        restrict_private_file(&id_path)?;
        key_from_bytes(fs::read(&id_path)?)
    }
}
