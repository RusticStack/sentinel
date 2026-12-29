//! How long a run and its jobs usually take: the median of the runs it can be compared with, fixed when it is created.

use std::collections::HashMap;

use rusqlite::{Transaction, params};
use sentinel_core::RunId;

use crate::Result;

/// Runs a median is taken over.
pub(crate) const SAMPLES: usize = 20;
/// Below this there is no usual time.
pub(crate) const ENOUGH: usize = 3;

pub(crate) fn median(lengths: &mut [i64]) -> Option<i64> {
    if lengths.len() < ENOUGH {
        return None;
    }
    lengths.sort_unstable();
    let middle = lengths.len() / 2;
    Some(if lengths.len() % 2 == 1 {
        lengths[middle]
    } else {
        lengths[middle - 1].midpoint(lengths[middle])
    })
}

pub(crate) const COMPARED_SQL: &str =
    "SELECT id, CASE held WHEN 0 THEN finished_ms - created_ms END FROM runs INDEXED BY runs_usual
    WHERE tenant_id = ?1 AND repo_id = ?2 AND trigger = ?3 AND pipeline IS ?4
      AND state IN (16, 18) AND rerun_ms IS NULL AND reuse_fresh = 0
    ORDER BY finished_ms DESC LIMIT ?5";

/// Records what started the run, and the median of the newest passed runs of the same repository, pipeline and trigger.
pub(crate) fn fix(tx: &Transaction<'_>, run: RunId, trigger: &str) -> Result<()> {
    type Of = ([u8; 16], [u8; 16], Option<String>);
    let (tenant, repo, pipeline): Of = tx
        .prepare_cached(
            "UPDATE runs SET trigger = ?2 WHERE id = ?1 RETURNING tenant_id, repo_id, pipeline",
        )?
        .query_row(params![run.as_bytes(), trigger], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    let mut runs: Vec<[u8; 16]> = Vec::with_capacity(SAMPLES);
    let mut lengths: Vec<i64> = Vec::with_capacity(SAMPLES);
    let mut stmt = tx.prepare_cached(COMPARED_SQL)?;
    let mut rows = stmt.query(params![tenant, repo, trigger, pipeline, SAMPLES as i64])?;
    while let Some(row) = rows.next()? {
        // Of a run that waited for a person the jobs still say how long they take.
        runs.push(row.get(0)?);
        if let Some(length) = row.get::<_, Option<i64>>(1)? {
            lengths.push(length.max(0));
        }
    }
    if runs.len() < ENOUGH {
        return Ok(());
    }
    if let Some(usual) = median(&mut lengths) {
        tx.prepare_cached("UPDATE runs SET usual_ms = ?2 WHERE id = ?1 AND held = 0")?
            .execute(params![run.as_bytes(), usual])?;
    }

    let mut names = tx.prepare_cached("SELECT id, name FROM jobs WHERE run_id = ?1")?;
    let mut jobs: HashMap<String, ([u8; 16], Vec<i64>)> = names
        .query_map([run.as_bytes()], |r| {
            Ok((r.get(1)?, (r.get(0)?, Vec::with_capacity(SAMPLES))))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut lengths = tx.prepare_cached(
        "SELECT name, terminal_ms - leased_ms FROM jobs
         WHERE run_id = ?1 AND state_code = 16 AND terminal_ms IS NOT NULL AND leased_ms IS NOT NULL",
    )?;
    for run in &runs {
        let mut rows = lengths.query([run])?;
        while let Some(row) = rows.next()? {
            if let Some((_, lengths)) = jobs.get_mut(row.get_ref(0)?.as_str().unwrap_or_default()) {
                lengths.push(row.get::<_, i64>(1)?.max(0));
            }
        }
    }
    let mut set = tx.prepare_cached("UPDATE jobs SET usual_ms = ?2 WHERE id = ?1")?;
    for (job, lengths) in jobs.values_mut() {
        if let Some(usual) = median(lengths) {
            set.execute(params![&*job, usual])?;
        }
    }
    Ok(())
}
