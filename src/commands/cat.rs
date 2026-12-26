use crate::objects::{parse_tree, read_object, Kind};
use anyhow::Result;
use std::io::Write;
use std::path::Path;

pub(crate) fn cmd_cat(root: &Path, id: &str) -> Result<()> {
    let (kind, content) = read_object(root, id)?;
    let mut out = std::io::stdout().lock();
    if kind == Kind::Tree {
        for entry in parse_tree(&content)? {
            writeln!(out, "{:>6} {}  {}", entry.mode, entry.id, entry.name)?;
        }
    } else {
        out.write_all(&content)?;
    }
    Ok(())
}
