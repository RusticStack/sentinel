//! What started a run, as expressions read it.

use serde::{Deserialize, Serialize};

use crate::expr::Value;

/// The `event.*` values of one run except the commit, which the run's source pins. A value the event does not have is
/// absent: most of them are text a stranger can choose, so an empty or guessed one would pass for a real one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventValues {
    pub name: String,
    pub ref_name: String,
    /// A short name for the event's stream: the branch, `tag:v1`, `pr-7`, `manual`. No branch can have a colon in its name.
    pub key: String,
    /// The branch whose own commit is built. Not set for a pull request, whose head may carry any branch's name.
    pub branch: Option<String>,
    pub tag: Option<String>,
    /// The branch a pull request asks to merge.
    pub head_ref: Option<String>,
    pub base_ref: Option<String>,
    pub pr_number: Option<u64>,
    /// The commit of the base branch a pull request or merge group is built on.
    pub base_sha: Option<String>,
    /// Where the pushed branch, or the deleted ref, stood before.
    pub previous_sha: Option<String>,
    /// The branch or tag that was deleted, as a full ref. The run itself builds the default branch.
    pub deleted_ref: Option<String>,
    /// The account that started a manual run. A webhook names people too, but as text their author chose.
    pub actor: Option<String>,
}

/// Whether `event.FIELD` can be absent; `None` for a field that does not exist.
pub(crate) fn nullable(field: &str) -> Option<bool> {
    match field {
        "name" | "ref" | "sha" | "key" => Some(false),
        "branch" | "tag" | "head_ref" | "base_ref" | "pr_number" | "base_sha" | "previous_sha"
        | "deleted_ref" | "actor" => Some(true),
        _ => None,
    }
}

impl EventValues {
    /// `event.FIELD`, for a run of the commit `sha`.
    pub fn lookup(&self, field: &str, sha: &str) -> Option<Value> {
        let text = |value: &Option<String>| value.clone().map_or(Value::Null, Value::Str);
        Some(match field {
            "sha" => Value::Str(sha.to_owned()),
            "name" => Value::Str(self.name.clone()),
            "ref" => Value::Str(self.ref_name.clone()),
            "key" => Value::Str(self.key.clone()),
            "branch" => text(&self.branch),
            "tag" => text(&self.tag),
            "head_ref" => text(&self.head_ref),
            "base_ref" => text(&self.base_ref),
            "pr_number" => self
                .pr_number
                .and_then(|n| i64::try_from(n).ok())
                .map_or(Value::Null, Value::Int),
            "base_sha" => text(&self.base_sha),
            "previous_sha" => text(&self.previous_sha),
            "deleted_ref" => text(&self.deleted_ref),
            "actor" => text(&self.actor),
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_an_expression_may_name_has_a_value_or_is_known_to_be_absent() {
        let fields = [
            "name",
            "ref",
            "sha",
            "key",
            "branch",
            "tag",
            "head_ref",
            "base_ref",
            "pr_number",
            "base_sha",
            "previous_sha",
            "deleted_ref",
            "actor",
            "sender",
        ];
        let event = EventValues::default();
        for field in fields {
            let value = event.lookup(field, "abc");
            assert_eq!(
                value.map(|v| v == Value::Null),
                nullable(field),
                "event.{field}"
            );
        }
    }
}
