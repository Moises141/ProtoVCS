use anyhow::Context;
use anyhow::Result;
use crate::fsutil::clean_path;
use crate::fsutil::validate_rel_path;
use crate::ignore::Ignore;
use crate::objects::Index;
use crate::objects::is_executable;
use crate::repo::find_repo_root;
use crate::repo::load_index;
use crate::repo::normalize_rel_path;
use crate::repo::save_index;
use crate::repo::store_blob;
use crate::status::is_protected_path;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use walkdir::WalkDir;

pub(crate) fn stage_file(root: &Path, protovcs_dir: &Path, file: &Path, index: &mut Index) -> Result<String> {
    if file.starts_with(protovcs_dir) {
        anyhow::bail!("Refusing to stage file inside .protovcs: {:?}", file);
    }
    let meta = fs::symlink_metadata(file)?;
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "Refusing to stage symlink: {:?}. ProtoVCS does not store symbolic links.",
            file
        );
    }
    let rel_path = file
        .strip_prefix(root)?
        .to_string_lossy()
        .replace('\\', "/");
    validate_rel_path(&rel_path)?;
    if is_protected_path(&rel_path) {
        anyhow::bail!("Refusing to stage excluded path: {:?}", rel_path);
    }
    let mut sample = Vec::new();
    {
        use std::io::Read;
        let mut file_in = fs::File::open(file)?;
        file_in.by_ref().take(2 * 1024 * 1024).read_to_end(&mut sample)?;
    }
    crate::secrets::warn_if_secret(&rel_path, &sample);
    let hash = store_blob(root, file)?;
    index.entries.insert(rel_path.clone(), hash);
    // Without Unix permissions, keep whatever mode is already recorded.
    if cfg!(unix) {
        if is_executable(&meta) {
            index.executable.insert(rel_path.clone());
        } else {
            index.executable.remove(&rel_path);
        }
    }
    Ok(rel_path)
}

pub(crate) fn cmd_add_in_repo(root: &Path, paths: Vec<PathBuf>) -> Result<()> {
    let canonical_root = clean_path(fs::canonicalize(root)?);
    let protovcs_dir = canonical_root.join(".protovcs");
    let mut index = load_index(&canonical_root)?;
    let ignore = Ignore::load(&canonical_root)?;

    for path in paths {
        let abs_path = if path.is_absolute() {
            path
        } else {
            std::env::current_dir()?.join(path)
        };

        let meta = match fs::symlink_metadata(&abs_path) {
            Ok(meta) => meta,
            // A tracked path that is gone from disk: stage its deletion.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let rel = normalize_rel_path(&canonical_root, &abs_path)?;
                let rel = rel.trim_end_matches('/');
                let prefix = format!("{}/", rel);
                let before = index.entries.len();
                index
                    .entries
                    .retain(|k, _| k != rel && !k.starts_with(&prefix));
                if index.entries.len() == before {
                    anyhow::bail!("Could not find path: {:?}", abs_path);
                }
                continue;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("Could not read path: {:?}", abs_path))
            }
        };
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "Refusing to add symlink: {:?}. ProtoVCS does not store symbolic links.",
                abs_path
            );
        }

        let canonical = clean_path(
            fs::canonicalize(&abs_path)
                .with_context(|| format!("Could not find path: {:?}", abs_path))?,
        );

        let excluded = canonical
            .strip_prefix(&canonical_root)
            .is_ok_and(|rel| is_protected_path(&rel.to_string_lossy()));
        if excluded {
            continue;
        }
        if !canonical.starts_with(&canonical_root) {
            anyhow::bail!("Path {:?} is outside repository {:?}", abs_path, canonical_root);
        }

        if canonical.is_dir() {
            let dir_rel = if canonical == canonical_root {
                String::new()
            } else {
                canonical
                    .strip_prefix(&canonical_root)?
                    .to_string_lossy()
                    .replace('\\', "/")
            };

            let mut seen = HashSet::new();
            let tracked: HashSet<String> = index.entries.keys().cloned().collect();
            for entry_res in WalkDir::new(&canonical)
                .into_iter()
                .filter_entry(|e| {
                    let Ok(rel) = e.path().strip_prefix(&canonical_root) else {
                        return true;
                    };
                    let rel = rel.to_string_lossy().replace('\\', "/");
                    if is_protected_path(&rel) {
                        return false;
                    }
                    if ignore.ignored(&rel, e.file_type().is_dir())
                        && !tracked_or_parent(&tracked, &rel)
                    {
                        return false;
                    }
                    true
                })
            {
                let entry = entry_res.with_context(|| {
                    format!("Failed while traversing directory {:?}", canonical)
                })?;
                if entry.file_type().is_symlink() {
                    anyhow::bail!(
                        "Refusing to traverse symlink: {:?}. ProtoVCS does not store symbolic links.",
                        entry.path()
                    );
                }
                if entry.file_type().is_file() {
                    let rel_path = entry
                        .path()
                        .strip_prefix(&canonical_root)?
                        .to_string_lossy()
                        .replace('\\', "/");
                    if ignore.ignored(&rel_path, false) && !index.entries.contains_key(&rel_path) {
                        continue;
                    }
                    let rel = stage_file(&canonical_root, &protovcs_dir, entry.path(), &mut index)?;
                    seen.insert(rel);
                }
            }

            // Stage deletions for tracked entries under this directory that no longer exist on disk.
            let prefix = if dir_rel.is_empty() {
                String::new()
            } else {
                format!("{}/", dir_rel)
            };
            index.entries.retain(|k, _| {
                if prefix.is_empty() || k.starts_with(&prefix) {
                    seen.contains(k)
                } else {
                    true
                }
            });
        } else if canonical.is_file() {
            let rel = canonical
                .strip_prefix(&canonical_root)?
                .to_string_lossy()
                .replace('\\', "/");
            if ignore.ignored(&rel, false) && !index.entries.contains_key(&rel) {
                anyhow::bail!(
                    "Refusing to stage ignored path {:?}. Track it first or change the ignore rules.",
                    rel
                );
            }
            stage_file(&canonical_root, &protovcs_dir, &canonical, &mut index)?;
        }
    }

    // Untrack excluded paths staged by earlier versions. The files stay on disk.
    index.entries.retain(|k, _| !is_protected_path(k));
    let entries = &index.entries;
    index.executable.retain(|p| entries.contains_key(p));

    save_index(&canonical_root, &index)?;
    Ok(())
}

fn tracked_or_parent(tracked: &HashSet<String>, rel: &str) -> bool {
    if tracked.contains(rel) {
        return true;
    }
    let prefix = format!("{}/", rel);
    tracked.iter().any(|k| k.starts_with(&prefix))
}

pub(crate) fn cmd_add(paths: Vec<PathBuf>) -> Result<()> {
    let root = find_repo_root()?;
    cmd_add_in_repo(&root, paths)?;
    println!("Staged changes.");
    Ok(())
}
