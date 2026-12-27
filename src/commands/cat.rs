use crate::display::{safe, safe_line};
use crate::objects::{parse_tree, read_object, resolve_id, Kind};
use anyhow::Result;
use std::io::Write;
use std::path::Path;

pub(crate) fn cmd_cat(root: &Path, id: &str) -> Result<()> {
    let (kind, content) = read_object(root, &resolve_id(root, id, None)?)?;
    let mut out = std::io::stdout().lock();
    if kind == Kind::Tree {
        for entry in parse_tree(&content)? {
            writeln!(out, "{:>6} {}  {}", entry.mode, entry.id, safe_line(&entry.name))?;
        }
    } else if kind == Kind::Blob {
        // File contents are printed exactly as stored.
        out.write_all(&content)?;
    } else {
        out.write_all(safe(&String::from_utf8_lossy(&content)).as_bytes())?;
    }
    Ok(())
}
