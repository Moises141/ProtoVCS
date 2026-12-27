use anyhow::Result;
use ed25519_dalek::SigningKey;
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn restrict_private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        if let (Some(path_str), Ok(user)) = (path.to_str(), std::env::var("USERNAME")) {
            let grant = format!("{user}:(R,W)");
            let _ = std::process::Command::new("icacls")
                .args([path_str, "/inheritance:r", "/grant:r", &grant])
                .output();
        }
    }
    Ok(())
}

fn write_identity_key(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("identity.key has no parent directory"))?;
    fs::create_dir_all(parent)?;

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".identity.key.tmp-{}-{}",
        std::process::id(),
        seq
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        if path.exists() {
            return Ok(());
        }
        return Err(err.into());
    }

    restrict_private_file(path)?;
    Ok(())
}

pub fn get_or_create_identity(root: &Path) -> Result<SigningKey> {
    let id_path = root.join(".protovcs/identity.key");

    if id_path.exists() {
        #[cfg(unix)]
        restrict_private_file(&id_path)?;
        let bytes = fs::read(&id_path)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid key length"))?;
        Ok(SigningKey::from_bytes(&array))
    } else {
        let mut rng = StdRng::from_entropy();
        let signing_key = SigningKey::generate(&mut rng);
        write_identity_key(&id_path, &signing_key.to_bytes())?;
        let bytes = fs::read(&id_path)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid key length"))?;
        Ok(SigningKey::from_bytes(&array))
    }
}
