use crate::fsutil::write_file_atomic;
use crate::objects::validate_identity_field;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Per-repository settings, stored in `.protovcs/config`.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Config {
    pub user_name: Option<String>,
    pub user_email: Option<String>,
}

pub fn load(root: &Path) -> Result<Config> {
    let path = root.join(".protovcs/config");
    if !path.exists() {
        return Ok(Config::default());
    }
    serde_json::from_slice(&fs::read(path)?).context("Corrupt .protovcs/config")
}

/// Print a setting, or change it when a value is given.
pub fn command(root: &Path, key: &str, value: Option<String>) -> Result<()> {
    let mut config = load(root)?;
    let slot = match key {
        "user.name" => &mut config.user_name,
        "user.email" => &mut config.user_email,
        _ => anyhow::bail!("Unknown setting '{}'. Use user.name or user.email.", key),
    };
    match value {
        Some(value) => {
            validate_identity_field(&value)?;
            *slot = Some(value);
            let encoded = serde_json::to_vec_pretty(&config)?;
            write_file_atomic(&root.join(".protovcs/config"), &encoded)?;
        }
        None => println!("{}", slot.as_deref().context("Not set")?),
    }
    Ok(())
}
