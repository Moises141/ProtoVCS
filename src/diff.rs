//! Line-by-line differences between two snapshots, or against the working tree.

use crate::display::{safe, safe_line};
use crate::objects::{is_executable, Tree};
use crate::output::{self, Format};
use crate::repo::{load_head_tree, load_index, read_verified_blob};
use crate::status::get_status;
use anyhow::Result;
use serde::Serialize;
use similar::TextDiff;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

/// Larger files are only reported as changed.
const MAX_DIFF_BYTES: usize = 1024 * 1024;

/// One side of a file: its bytes and executable bit.
type Version = Option<(Vec<u8>, bool)>;

/// One changed file.
#[derive(Serialize)]
pub struct FileDiff {
    pub path: String,
    /// "added", "deleted" or "modified"
    pub change: &'static str,
    pub old_mode: Option<&'static str>,
    pub new_mode: Option<&'static str>,
    pub binary: bool,
    pub line_endings_only: bool,
    /// Unified diff, absent when there are no lines to show.
    pub patch: Option<String>,
}

fn compare(path: &str, old: &Version, new: &Version) -> FileDiff {
    let mode = |v: &Version| v.as_ref().map(|(_, x)| if *x { "100755" } else { "100644" });
    let mut diff = FileDiff {
        path: path.to_string(),
        change: match (old, new) {
            (None, _) => "added",
            (_, None) => "deleted",
            _ => "modified",
        },
        old_mode: mode(old),
        new_mode: mode(new),
        binary: false,
        line_endings_only: false,
        patch: None,
    };
    let bytes = |v: &Version| v.as_ref().map(|(b, _)| b.clone()).unwrap_or_default();
    let (a, b) = (bytes(old), bytes(new));
    if a == b {
        return diff;
    }
    let text = |x: &[u8]| {
        (x.len() <= MAX_DIFF_BYTES && !x.contains(&0))
            .then(|| std::str::from_utf8(x).ok())
            .flatten()
            .map(str::to_string)
    };
    let (Some(a), Some(b)) = (text(&a), text(&b)) else {
        diff.binary = true;
        return diff;
    };
    let (plain_a, plain_b) = (a.replace("\r\n", "\n"), b.replace("\r\n", "\n"));
    if plain_a == plain_b {
        diff.line_endings_only = true;
        return diff;
    }
    let name = safe_line(path);
    let changes = TextDiff::configure()
        .timeout(Duration::from_secs(2))
        .diff_lines(&plain_a, &plain_b);
    diff.patch = Some(
        changes
            .unified_diff()
            .context_radius(3)
            .header(&format!("a/{name}"), &format!("b/{name}"))
            .to_string(),
    );
    diff
}

impl FileDiff {
    /// What to say about the file besides its changed lines.
    fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        match (self.old_mode, self.new_mode) {
            (None, _) => notes.push("new file".to_string()),
            (_, None) => notes.push("deleted file".to_string()),
            (Some(a), Some(b)) if a != b => notes.push(format!("mode {a} -> {b}")),
            _ => {}
        }
        if self.binary {
            notes.push("binary or very large file changed".to_string());
        }
        if self.line_endings_only {
            notes.push("only line endings changed".to_string());
        }
        notes
    }
}

pub fn print(files: &[FileDiff], format: Format) -> Result<()> {
    match format {
        Format::Json => output::json(&files)?,
        Format::Markdown if files.is_empty() => println!("No changes."),
        Format::Markdown => {
            for file in files {
                println!("### {} {}\n", file.change, output::code(&file.path));
                for note in file.notes() {
                    println!("- {note}");
                }
                if let Some(patch) = &file.patch {
                    println!("\n{}", output::block("diff", patch));
                }
            }
        }
        Format::Text => {
            for file in files {
                println!("diff {}", safe_line(&file.path));
                for note in file.notes() {
                    println!("{note}");
                }
                if let Some(patch) = &file.patch {
                    print!("{}", safe(patch));
                }
            }
        }
    }
    Ok(())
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

/// Every file that differs between two snapshots.
pub fn trees(root: &Path, old: &Tree, new: &Tree) -> Result<Vec<FileDiff>> {
    let paths: BTreeSet<&String> = old.entries.keys().chain(new.entries.keys()).collect();
    let mut files = Vec::new();
    for path in paths {
        if old.entries.get(path) == new.entries.get(path)
            && old.executable.contains(path) == new.executable.contains(path)
        {
            continue;
        }
        let before = stored(root, old, path)?;
        let after = stored(root, new, path)?;
        files.push(compare(path, &before, &after));
    }
    Ok(files)
}

/// Unstaged changes, or with `staged` what the next commit would hold.
pub fn working(root: &Path, staged: bool) -> Result<Vec<FileDiff>> {
    let index = Tree::from_index(load_index(root)?);
    if staged {
        return trees(root, &load_head_tree(root)?, &index);
    }
    let mut files = Vec::new();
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
        files.push(compare(&change.path, &before, &after));
    }
    Ok(files)
}
