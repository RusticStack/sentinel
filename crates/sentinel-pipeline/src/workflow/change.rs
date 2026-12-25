//! The label change as text: the bytes of the chosen labels, and nothing else.

use std::fmt;

use super::{Job, Standing, line_at, line_starts, load};
use crate::yaml::Node;

/// Lines of context a hunk shows on each side.
const CONTEXT: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relabelled {
    pub text: String,
    /// The same change as a unified diff.
    pub diff: String,
}

/// The edited text does not read back as the same workflow with exactly the chosen labels changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unproven;

impl fmt::Display for Unproven {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the edit would change more than the labels it names")
    }
}
impl std::error::Error for Unproven {}

/// `text` with the label of each of `jobs` replaced by its Sentinel class. `jobs` are those of the
/// analysis of this same text; one that is not movable is left as it is.
pub fn relabel(path: &str, text: &str, jobs: &[&Job]) -> Result<Relabelled, Unproven> {
    let mut edits: Vec<Edit<'_>> = jobs
        .iter()
        .filter_map(|job| match &job.standing {
            Standing::Movable(to) => Some(Edit {
                job: &job.id,
                start: to.span.start,
                end: to.span.end,
                label: to.to.class.to_string(),
            }),
            _ => None,
        })
        .collect();
    edits.sort_unstable_by_key(|edit| edit.start);
    edits.dedup_by_key(|edit| edit.start);

    let mut after = String::with_capacity(text.len() + edits.len() * 16);
    let mut copied = 0;
    for edit in &edits {
        after.push_str(text.get(copied..edit.start).ok_or(Unproven)?);
        after.push_str(&edit.label);
        copied = edit.end;
    }
    after.push_str(text.get(copied..).ok_or(Unproven)?);

    let mut expected = load(text).map_err(|_| Unproven)?;
    for edit in &edits {
        let label = member_mut(&mut expected, "jobs")
            .and_then(|jobs| member_mut(jobs, edit.job))
            .and_then(|job| member_mut(job, "runs-on"))
            .ok_or(Unproven)?;
        set_label(label, &edit.label);
    }
    if load(&after).ok() != Some(expected) {
        return Err(Unproven);
    }
    Ok(Relabelled {
        diff: diff(path, text, &edits),
        text: after,
    })
}

struct Edit<'a> {
    job: &'a str,
    start: usize,
    end: usize,
    label: String,
}

fn member_mut<'a>(node: &'a mut Node, key: &str) -> Option<&'a mut Node> {
    let Node::Map(entries) = node else {
        return None;
    };
    entries
        .iter_mut()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn set_label(node: &mut Node, label: &str) {
    match node {
        Node::Seq(items) => {
            items.clear();
            items.push(Node::Str(label.to_owned()));
        }
        Node::Map(_) => {
            if let Some(labels) = member_mut(node, "labels") {
                set_label(labels, label);
            }
        }
        _ => *node = Node::Str(label.to_owned()),
    }
}

/// Whole lines a hunk replaces, by index, and what they become.
struct Block {
    first: usize,
    end: usize,
    after: String,
}

fn diff(path: &str, text: &str, edits: &[Edit<'_>]) -> String {
    let starts = line_starts(text);
    // The offset past the last byte starts a line only when the text does not end one.
    let count = starts.len() - usize::from(text.is_empty() || text.ends_with('\n'));
    let offset = |line: usize| starts.get(line).copied().unwrap_or(text.len());
    let line = |index: usize| &text[offset(index)..offset(index + 1)];

    let mut blocks: Vec<Block> = Vec::with_capacity(edits.len());
    let mut copied = 0;
    for edit in edits {
        let first = line_at(&starts, edit.start) - 1;
        let end = line_at(&starts, edit.end);
        match blocks.last_mut() {
            // Two jobs written on one line are one change of it.
            Some(block) if first < block.end => {
                block.after.push_str(&text[copied..edit.start]);
                block.end = end.max(block.end);
            }
            last => {
                if let Some(block) = last {
                    block.after.push_str(&text[copied..offset(block.end)]);
                }
                blocks.push(Block {
                    first,
                    end,
                    after: text[offset(first)..edit.start].to_owned(),
                });
            }
        }
        if let Some(block) = blocks.last_mut() {
            block.after.push_str(&edit.label);
        }
        copied = edit.end;
    }
    let Some(block) = blocks.last_mut() else {
        return String::new();
    };
    block.after.push_str(&text[copied..offset(block.end)]);

    let mut out = format!("--- a/{path}\n+++ b/{path}\n");
    let mut removed = 0;
    let mut rest = blocks.as_slice();
    while !rest.is_empty() {
        let near = rest
            .windows(2)
            .take_while(|pair| pair[1].first - pair[0].end <= 2 * CONTEXT)
            .count()
            + 1;
        let (hunk, later) = rest.split_at(near);
        rest = later;
        let from = hunk[0].first.saturating_sub(CONTEXT);
        let to = (hunk[near - 1].end + CONTEXT).min(count);
        let shrunk: usize = hunk
            .iter()
            .map(|block| block.end - block.first - block.after.split_inclusive('\n').count())
            .sum();
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            from + 1,
            to - from,
            from + 1 - removed,
            to - from - shrunk,
        ));
        removed += shrunk;
        let mut at = from;
        for block in hunk {
            (at..block.first).for_each(|index| push(&mut out, ' ', line(index)));
            (block.first..block.end).for_each(|index| push(&mut out, '-', line(index)));
            for added in block.after.split_inclusive('\n') {
                push(&mut out, '+', added);
            }
            at = block.end;
        }
        (at..to).for_each(|index| push(&mut out, ' ', line(index)));
    }
    out
}

fn push(out: &mut String, sign: char, line: &str) {
    out.push(sign);
    out.push_str(line);
    if !line.ends_with('\n') {
        out.push_str("\n\\ No newline at end of file\n");
    }
}
