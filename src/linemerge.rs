//! Three-way merge of text, line by line.

use similar::{Algorithm, DiffTag, capture_diff_slices};
use std::ops::Range;

/// A run of base lines that one side replaced.
struct Edit<'a> {
    base: Range<usize>,
    lines: &'a [&'a str],
}

fn edits<'a>(base: &'a [&'a str], side: &'a [&'a str]) -> Vec<Edit<'a>> {
    capture_diff_slices(Algorithm::Myers, base, side)
        .into_iter()
        .filter(|op| op.tag() != DiffTag::Equal)
        .map(|op| Edit {
            base: op.old_range(),
            lines: &side[op.new_range()],
        })
        .collect()
}

/// What one side holds in place of `base[region]`.
fn version(base: &[&str], edits: &[Edit], region: Range<usize>) -> String {
    let mut out = String::new();
    let mut at = region.start;
    for edit in edits {
        out.extend(base[at..edit.base.start].iter().copied());
        out.extend(edit.lines.iter().copied());
        at = edit.base.end;
    }
    out.extend(base[at..region.end].iter().copied());
    out
}

fn push_line(out: &mut String, text: &str) {
    out.push_str(text);
    if !text.is_empty() && !text.ends_with('\n') {
        out.push('\n');
    }
}

/// Returns the merged text and whether it holds conflict markers.
pub fn merge(base: &str, ours: &str, theirs: &str, their_name: &str) -> (String, bool) {
    let lines = |t: &str| t.split_inclusive('\n').map(str::to_string).collect::<Vec<_>>();
    let (b, o, t) = (lines(base), lines(ours), lines(theirs));
    let b: Vec<&str> = b.iter().map(String::as_str).collect();
    let o: Vec<&str> = o.iter().map(String::as_str).collect();
    let t: Vec<&str> = t.iter().map(String::as_str).collect();
    let (ours, theirs) = (edits(&b, &o), edits(&b, &t));

    let mut out = String::new();
    let mut conflicted = false;
    let (mut i, mut j, mut done) = (0, 0, 0);
    while i < ours.len() || j < theirs.len() {
        let next = |e: &[Edit], n: usize| e.get(n).map_or(usize::MAX, |e| e.base.start);
        let start = next(&ours, i).min(next(&theirs, j));
        let mut end = start;
        let (first_i, first_j) = (i, j);
        // Gather every edit from either side that overlaps or touches.
        loop {
            if next(&ours, i) <= end {
                end = end.max(ours[i].base.end);
                i += 1;
            } else if next(&theirs, j) <= end {
                end = end.max(theirs[j].base.end);
                j += 1;
            } else {
                break;
            }
        }
        out.extend(b[done..start].iter().copied());
        let mine = version(&b, &ours[first_i..i], start..end);
        let other = version(&b, &theirs[first_j..j], start..end);
        if j == first_j || mine == other {
            out.push_str(&mine);
        } else if i == first_i {
            out.push_str(&other);
        } else {
            conflicted = true;
            out.push_str("<<<<<<< HEAD\n");
            push_line(&mut out, &mine);
            out.push_str("=======\n");
            push_line(&mut out, &other);
            out.push_str(&format!(">>>>>>> {their_name}\n"));
        }
        done = end;
    }
    out.extend(b[done..].iter().copied());
    (out, conflicted)
}

pub fn has_markers(content: &[u8]) -> bool {
    content
        .split(|&c| c == b'\n')
        .any(|l| l.starts_with(b"<<<<<<< ") || l.starts_with(b">>>>>>> "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_edits_combine_and_overlapping_ones_are_marked() {
        let base = "a\nb\nc\nd\ne\n";
        let (text, conflict) = merge(base, "A\nb\nc\nd\ne\n", "a\nb\nc\nd\nE\n", "work");
        assert_eq!((text.as_str(), conflict), ("A\nb\nc\nd\nE\n", false));

        let (text, conflict) = merge(base, "a\nX\nc\nd\ne\n", "a\nY\nc\nd\ne\n", "work");
        assert!(conflict);
        assert_eq!(text, "a\n<<<<<<< HEAD\nX\n=======\nY\n>>>>>>> work\nc\nd\ne\n");

        let same = merge(base, "a\nc\nd\ne\nf", "a\nc\nd\ne\nf", "work");
        assert_eq!(same, ("a\nc\nd\ne\nf".to_string(), false));
        assert!(merge("", "x", "y", "work").1);
    }
}
