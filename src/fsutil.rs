use std::path::Component;
use anyhow::Result;
use std::fs::OpenOptions;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

pub(crate) static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn unique_tmp_path(dir: &Path, label: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    dir.join(format!(".{}.tmp-{}-{}-{}", label, pid, nanos, seq))
}

pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Target path has no parent directory: {:?}", path))?;
    fs::create_dir_all(parent)?;

    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = unique_tmp_path(parent, label);

    let write_res = (|| -> std::io::Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(bytes)?;
        // Replacing a file must not reset its permissions.
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(path) {
            if meta.is_file() {
                tmp_file.set_permissions(meta.permissions())?;
            }
        }
        tmp_file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

pub(crate) fn clean_path(path: PathBuf) -> PathBuf {
    let path_str = path.to_string_lossy();
    if let Some(stripped) = path_str.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path
    }
}

/// True if any component is VCS metadata. Case-insensitive for Windows and macOS.
pub fn is_protected_path(rel: &str) -> bool {
    rel.split(['/', '\\'])
        .any(|c| c.eq_ignore_ascii_case(".protovcs") || c.eq_ignore_ascii_case(".git"))
}

/// Validate a repository-relative path stored in a tree/index.
/// Rejects absolute paths, parent traversal (`..`), `.`, backslashes, NUL bytes,
/// and `.protovcs` / `.git` at any depth.
pub(crate) fn validate_rel_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        anyhow::bail!("Invalid repository path: {:?}", rel);
    }
    if is_protected_path(rel) {
        anyhow::bail!("Path inside VCS metadata is not allowed: {:?}", rel);
    }

    let p = Path::new(rel);
    if p.is_absolute() {
        anyhow::bail!("Absolute path not allowed in repository tree: {:?}", rel);
    }

    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(part) => {
                clean.push(part);
            }
            _ => anyhow::bail!("Unsafe path component in repository path: {:?}", rel),
        }
    }

    if clean.as_os_str().is_empty() {
        anyhow::bail!("Empty repository path is not allowed");
    }
    Ok(clean)
}

/// Validate that `rel` is a safe repo-relative path and that none of its existing
/// components (parents or target) are symlinks or resolve outside `root`.
pub(crate) fn safe_repo_path(root: &Path, rel: &str) -> Result<PathBuf> {
    let clean_rel = validate_rel_path(rel)?;
    let canonical_root = clean_path(fs::canonicalize(root)?);

    let mut cur = canonical_root.clone();
    for comp in clean_rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    anyhow::bail!("Refusing to traverse or overwrite symlink: {:?}", cur);
                }
                let resolved = clean_path(fs::canonicalize(&cur)?);
                if !resolved.starts_with(&canonical_root) {
                    anyhow::bail!("Path escapes repository root: {:?}", rel);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Remaining components do not exist yet; parent chain is already validated.
            }
            Err(e) => return Err(e.into()),
        }
    }

    Ok(canonical_root.join(clean_rel))
}

pub(crate) fn prune_empty_parents(root: &Path, start: &Path) {
    let mut cur = start.parent();
    while let Some(dir) = cur {
        if dir == root {
            break;
        }
        match fs::remove_dir(dir) {
            Ok(()) => cur = dir.parent(),
            Err(_) => break,
        }
    }
}
