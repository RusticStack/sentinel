//! The classes that artifacts are kept by.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::{DAY_MS, Deployment, MIN_RETENTION_MS};
use crate::{Error, Result};

/// An artifact class's longest retention and how heavily its bytes count against the repository quota.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Class {
    pub name: String,
    pub max_age_ms: i64,
    pub weight: u32,
}

/// The deployment's artifact class map and the class an undeclared artifact takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classes {
    pub default_class: String,
    pub classes: Vec<Class>,
}

pub const CLASS_NAME_MAX: usize = 32;
pub const CLASS_WEIGHT_MAX: u32 = 100;

impl Default for Classes {
    fn default() -> Self {
        let class = |name: &str, days: i64, weight: u32| Class {
            name: name.to_owned(),
            max_age_ms: days * DAY_MS,
            weight,
        };
        Classes {
            default_class: "standard".to_owned(),
            classes: vec![
                class("debug", 7, 1),
                class("standard", 30, 1),
                class("evidence", 90, 1),
                class("release", 90, 2),
            ],
        }
    }
}

/// The one name rule: a pipeline's `artifacts[].class` and a class row are the same shape.
fn valid_class_name(name: &str) -> bool {
    name.len() <= CLASS_NAME_MAX && sentinel_pipeline::schema::valid_class_name(name)
}

impl Classes {
    /// Bounds a class map the way the other storage limits are: a name, an age within the
    /// deployment's artifact retention, a weight, and a default that names a defined class.
    pub fn validate(&self, d: &Deployment) -> Result<()> {
        if self.classes.is_empty() || !valid_class_name(&self.default_class) {
            return Err(Error::InvalidInput("artifact class"));
        }
        for class in &self.classes {
            if !valid_class_name(&class.name)
                || !(MIN_RETENTION_MS..=d.artifact_retention_ms).contains(&class.max_age_ms)
                || !(1..=CLASS_WEIGHT_MAX).contains(&class.weight)
            {
                return Err(Error::InvalidInput("artifact class"));
            }
        }
        if !self.classes.iter().any(|c| c.name == self.default_class) {
            return Err(Error::InvalidInput("default artifact class"));
        }
        Ok(())
    }
}

/// Writes the deployment's class map and default, and returns the classes whose age or weight
/// changed (or which are new), so the caller re-applies exactly those rows.
pub fn install_classes(
    tx: &Transaction<'_>,
    d: &Deployment,
    classes: &Classes,
) -> Result<Vec<String>> {
    classes.validate(d)?;
    let mut known: Vec<(String, i64, i64)> = tx
        .prepare_cached("SELECT name, max_age_ms, weight FROM artifact_classes")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<std::result::Result<_, _>>()?;
    let mut changed = Vec::new();
    for class in &classes.classes {
        let kept = known.iter().position(|(name, _, _)| *name == class.name);
        let weight = i64::from(class.weight);
        match kept {
            Some(at) => {
                let (_, age, prior) = known.remove(at);
                if age != class.max_age_ms || prior != weight {
                    changed.push(class.name.clone());
                }
            }
            None => changed.push(class.name.clone()),
        }
        tx.prepare_cached(
            "INSERT INTO artifact_classes(name, max_age_ms, weight) VALUES (?1, ?2, ?3)
             ON CONFLICT(name) DO UPDATE SET max_age_ms = excluded.max_age_ms,
                 weight = excluded.weight",
        )?
        .execute(params![class.name, class.max_age_ms, weight])?;
    }
    for (name, _, _) in known {
        tx.prepare_cached("DELETE FROM artifact_classes WHERE name = ?1")?
            .execute([name])?;
    }
    tx.prepare_cached("UPDATE storage_defaults SET default_class = ?1 WHERE id = 1")?
        .execute([&classes.default_class])?;
    Ok(changed)
}

/// The names the deployment defines, for a caller that refuses a pipeline naming another.
pub fn artifact_classes(conn: &Connection) -> Result<Vec<String>> {
    Ok(conn
        .prepare_cached("SELECT name FROM artifact_classes ORDER BY name")?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?)
}

/// The first class a pipeline declares that the deployment does not define, if any. `defined` is
/// [`artifact_classes`]; the loader accepts any well-formed name and the deployment decides which exist.
pub fn unknown_class<'a>(
    defined: &[String],
    declared: impl Iterator<Item = &'a str>,
) -> Option<&'a str> {
    declared
        .into_iter()
        .find(|name| !defined.iter().any(|known| known == name))
}

/// The default class and the weight and maximum age of every defined class.
pub fn classes(conn: &Connection) -> Result<Classes> {
    let default_class = conn
        .prepare_cached("SELECT default_class FROM storage_defaults WHERE id = 1")?
        .query_row([], |r| r.get(0))
        .optional()?
        .unwrap_or_else(|| Classes::default().default_class);
    let classes = conn
        .prepare_cached("SELECT name, max_age_ms, weight FROM artifact_classes ORDER BY name")?
        .query_map([], |r| {
            Ok(Class {
                name: r.get(0)?,
                max_age_ms: r.get(1)?,
                weight: r.get::<_, i64>(2)?.max(0) as u32,
            })
        })?
        .collect::<std::result::Result<_, _>>()?;
    Ok(Classes {
        default_class,
        classes,
    })
}
