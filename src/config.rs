use crate::fsutil::write_file_atomic;
use crate::objects::validate_identity_field;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Per-repository settings, stored in `.protovcs/config`.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Config {
    pub user_name: Option<String>,
    pub user_email: Option<String>,
}

fn global_path() -> Result<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .context("Could not find the home directory for global config")?;
    Ok(PathBuf::from(home).join(".protovcsconfig"))
}

fn read_config(path: &Path) -> Result<Config> {
    if !path.exists() {
        return Ok(Config::default());
    }
    serde_json::from_slice(&fs::read(path)?).with_context(|| format!("Corrupt {}", path.display()))
}

fn merge(base: Config, overlay: Config) -> Config {
    Config {
        user_name: overlay.user_name.or(base.user_name),
        user_email: overlay.user_email.or(base.user_email),
    }
}

pub fn load(root: &Path) -> Result<Config> {
    let global = read_config(&global_path()?)?;
    let local = read_config(&root.join(".protovcs/config"))?;
    Ok(merge(global, local))
}

fn slot<'a>(config: &'a mut Config, key: &str) -> Result<&'a mut Option<String>> {
    match key {
        "user.name" => Ok(&mut config.user_name),
        "user.email" => Ok(&mut config.user_email),
        _ => anyhow::bail!("Unknown setting '{}'. Use user.name or user.email.", key),
    }
}

fn write_config(path: &Path, config: &Config) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_file_atomic(path, &serde_json::to_vec_pretty(config)?)
}

/// Print a setting, change it, list, or unset. `--global` uses the home file.
pub fn command(
    root: Option<&Path>,
    key: Option<&str>,
    value: Option<String>,
    list: bool,
    unset: bool,
    global: bool,
) -> Result<()> {
    let path = if global {
        global_path()?
    } else {
        root.context("Not a ProtoVCS repository")?
            .join(".protovcs/config")
    };
    let mut config = read_config(&path)?;
    if list {
        if let Some(name) = &config.user_name {
            println!("user.name={name}");
        }
        if let Some(email) = &config.user_email {
            println!("user.email={email}");
        }
        return Ok(());
    }
    let key = key.context("Give a setting name, or use --list")?;
    if unset {
        *slot(&mut config, key)? = None;
        write_config(&path, &config)?;
        return Ok(());
    }
    match value {
        Some(value) => {
            validate_identity_field(&value)?;
            *slot(&mut config, key)? = Some(value);
            write_config(&path, &config)?;
        }
        None => {
            let loaded = if global {
                config
            } else {
                load(root.context("Not a ProtoVCS repository")?)?
            };
            let mut loaded = loaded;
            println!("{}", slot(&mut loaded, key)?.as_deref().context("Not set")?);
        }
    }
    Ok(())
}
