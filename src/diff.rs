//! Line-by-line differences between two snapshots, or against the working tree.

use crate::display::{safe, safe_line};
use crate::objects::{is_executable, Tree};
use crate::repo::{load_head_tree, load_index, read_verified_blob};
use crate::status::get_status;
use anyhow::Result;
use similar::TextDiff;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

/// Larger files are only reported as changed.
const MAX_DIFF_BYTES: usize = 1024 * 1024;

/// One side of a file: its bytes and executable bit.
type Version = Option<(Vec<u8>, bool)>;

fn render(path: &str, old: &Version, new: &Version) -> String {
    let name = safe_line(path);
    let mut out = format!("diff {name}\n");
    match (old, new) {
        (None, Some(_)) => out.push_str("new file\n"),
        (Some(_), None) => out.push_str("deleted file\n"),
        (Some((_, a)), Some((_, b))) if a != b => {
            let mode = |x: &bool| if *x { "100755" } else { "100644" };
            out.push_str(&format!("mode {} -> {}\n", mode(a), mode(b)));
        }
        _ => {}
    }
    let bytes = |v: &Version| v.as_ref().map(|(b, _)| b.clone()).unwrap_or_default();
    let (a, b) = (bytes(old), bytes(new));
    if a == b {
        return out;
    }
    let text = |x: &[u8]| {
        (x.len() <= MAX_DIFF_BYTES && !x.contains(&0))
            .then(|| std::str::from_utf8(x).ok())
            .flatten()
            .map(str::to_string)
    };
    let (Some(a), Some(b)) = (text(&a), text(&b)) else {
        out.push_str("binary or very large file changed\n");
        return out;
    };
    let (plain_a, plain_b) = (a.replace("\r\n", "\n"), b.replace("\r\n", "\n"));
    if plain_a == plain_b {
        out.push_str("only line endings changed\n");
        return out;
    }
    let changes = TextDiff::configure()
        .timeout(Duration::from_secs(2))
        .diff_lines(&plain_a, &plain_b);
    let unified = changes
        .unified_diff()
        .context_radius(3)
        .header(&format!("a/{name}"), &format!("b/{name}"))
        .to_string();
    out.push_str(&safe(&unified));
    out
}

fn stored(root: &Path, tree: &Tree, path: &str) -> Result<Version> {
    match tree.entries.get(path) {
        Some(id) => Ok(Some((
            read_verified_blob(root, id)?,
            tree.executable.contains(path),
        ))),
        None => Ok(None),
    }
}

/// Print every file that differs between two snapshots.
pub fn trees(root: &Path, old: &Tree, new: &Tree) -> Result<()> {
    let paths: BTreeSet<&String> = old.entries.keys().chain(new.entries.keys()).collect();
    for path in paths {
        if old.entries.get(path) == new.entries.get(path)
            && old.executable.contains(path) == new.executable.contains(path)
        {
            continue;
        }
        let before = stored(root, old, path)?;
        let after = stored(root, new, path)?;
        print!("{}", render(path, &before, &after));
    }
    Ok(())
}

/// Unstaged changes, or with `staged` what the next commit would hold.
pub fn working(root: &Path, staged: bool) -> Result<()> {
    let index = Tree::from_index(load_index(root)?);
    if staged {
        return trees(root, &load_head_tree(root)?, &index);
    }
    for change in get_status(root)?.unstaged {
        let file = root.join(&change.path);
        let after = match fs::symlink_metadata(&file) {
            Ok(meta) if meta.is_file() => {
                // Without Unix permissions the recorded bit is kept.
                let executable = if cfg!(unix) {
                    is_executable(&meta)
                } else {
                    index.executable.contains(&change.path)
                };
                Some((fs::read(&file)?, executable))
            }
            _ => None,
        };
        let before = stored(root, &index, &change.path)?;
        print!("{}", render(&change.path, &before, &after));
    }
    Ok(())
}
