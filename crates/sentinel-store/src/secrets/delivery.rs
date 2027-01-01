use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_auth::sealed::{Key, secret_context};
use sentinel_core::{
    AttemptId, FailureClass, Fence, RepoId, SecretId, TenantId, UnixMillis, WorkerId,
};

use super::{
    Guard, MAX_VALUE, Resolved, Scope, resolve,
    resolve::{Refused, declared_targets, for_all, resolve_detail},
};
use crate::{Error, Result, Store, approvals, dispatch, job_tokens::Issued};

pub struct PreparedDelivery {
    pub fence: Fence,
    pub encoded: sentinel_protocol::secrets::SecretBytes,
}

pub fn audit_use(
    tx: &Transaction<'_>,
    attempt: AttemptId,
    step: &str,
    resolved: &Resolved,
    now: UnixMillis,
) -> Result<()> {
    let (tenant, repo, job): ([u8; 16], [u8; 16], String) = tx
        .prepare_cached(
            "SELECT a.tenant_id,r.repo_id,j.name FROM attempts a
             JOIN jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id
             JOIN runs r ON r.id=j.run_id AND r.tenant_id=j.tenant_id WHERE a.id=?1",
        )?
        .query_row([attempt.as_bytes()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("attempt tenant"))?;
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("attempt repo"))?;
    if resolve(tx, repo, &job, step, &resolved.name)? != *resolved {
        return Err(Error::Conflict);
    }
    record_use(tx, tenant, repo, Some(attempt), step, resolved, now)
}

fn record_use(
    tx: &Transaction<'_>,
    tenant: TenantId,
    repo: RepoId,
    attempt: Option<AttemptId>,
    step: &str,
    resolved: &Resolved,
    now: UnixMillis,
) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO secret_audit(tenant_id,repo_id,secret_id,version,actor,attempt_id,step,action,result,at_ms)
         VALUES(?1,?2,?3,?4,NULL,?5,?6,'use','ok',?7)",
    )?
    .execute(params![
        tenant.as_bytes(),
        repo.as_bytes(),
        resolved.secret.as_bytes(),
        resolved.version as i64,
        attempt.map(|attempt| *attempt.as_bytes()),
        step,
        now.0
    ])?;
    Ok(())
}

struct AuditedRefusal {
    tenant: TenantId,
    repo: RepoId,
    step: String,
    name: String,
    refused: Refused,
}

// The writer transaction serializes this check with revocation, rebinding, rotation and the use audit.
pub fn prepare_delivery(
    tx: &Transaction<'_>,
    key: &Key,
    worker: WorkerId,
    attempt: AttemptId,
    now: UnixMillis,
) -> Result<PreparedDelivery> {
    prepare_recorded(tx, key, worker, attempt, None, now)?
}

pub fn deliver(
    store: &Store,
    key: Arc<Key>,
    worker: WorkerId,
    attempt: AttemptId,
    token: Option<Issued>,
    now: UnixMillis,
) -> Result<PreparedDelivery> {
    store
        .writer()
        .write(move |tx| prepare_recorded(tx, &key, worker, attempt, token.as_ref(), now))?
}

fn prepare_recorded(
    tx: &Transaction<'_>,
    key: &Key,
    worker: WorkerId,
    attempt: AttemptId,
    token: Option<&Issued>,
    now: UnixMillis,
) -> Result<Result<PreparedDelivery>> {
    tx.execute_batch("SAVEPOINT secret_delivery")?;
    let mut refusal = None;
    match prepare(tx, key, worker, attempt, token, now, &mut refusal) {
        Ok(prepared) => {
            tx.execute_batch("RELEASE secret_delivery")?;
            Ok(Ok(prepared))
        }
        Err(error) => {
            tx.execute_batch("ROLLBACK TO secret_delivery; RELEASE secret_delivery")?;
            if let Some(refusal) = refusal {
                tx.prepare_cached(
                    "INSERT INTO secret_audit(tenant_id,repo_id,secret_id,name,version,actor,attempt_id,step,action,result,at_ms)
                     VALUES(?1,?2,?3,?4,?5,NULL,?6,?7,'use',?8,?9)",
                )?
                .execute(params![
                    refusal.tenant.as_bytes(),
                    refusal.repo.as_bytes(),
                    refusal.refused.secret.as_ref().map(SecretId::as_bytes),
                    refusal.name,
                    refusal.refused.version as i64,
                    attempt.as_bytes(),
                    refusal.step,
                    if refusal.refused.denied {
                        "denied"
                    } else {
                        "missing"
                    },
                    now.0
                ])?;
            }
            Ok(Err(error))
        }
    }
}

fn encoded(
    bundle: &sentinel_protocol::secrets::DeliveryBundle,
) -> Result<sentinel_protocol::secrets::SecretBytes> {
    bundle
        .encode()
        .ok_or(Error::InvalidInput("secret delivery size"))
}

fn prepare(
    tx: &Transaction<'_>,
    key: &Key,
    worker: WorkerId,
    attempt: AttemptId,
    token: Option<&Issued>,
    now: UnixMillis,
    refusal: &mut Option<AuditedRefusal>,
) -> Result<PreparedDelivery> {
    use sentinel_protocol::secrets::{
        DeliveryBundle, DeliveryTarget, DeliveryValue, TOKEN_NAME, TargetKind,
    };

    if dispatch::spec_gate(tx, worker, attempt)? != dispatch::SpecGate::Ready {
        return Err(Error::NotFound);
    }
    let (tenant, run, job, job_index) = dispatch::attempt_scope(tx, worker, attempt)?;
    let fence: i64 = tx
        .prepare_cached(
            "SELECT a.fence FROM attempts a JOIN workers w ON w.id=a.worker_id
             WHERE a.id=?1 AND a.worker_id=?2 AND a.acked_ms IS NOT NULL
               AND a.released_ms IS NULL AND w.revoked_ms IS NULL",
        )?
        .query_row(params![attempt.as_bytes(), worker.as_bytes()], |row| {
            row.get(0)
        })
        .optional()?
        .ok_or(Error::NotFound)?;
    let (repo, job_name): ([u8; 16], String) = tx
        .prepare_cached(
            "SELECT r.repo_id,j.name FROM jobs j JOIN runs r ON r.id=j.run_id
             WHERE j.id=?1 AND j.tenant_id=?2 AND r.tenant_id=?2 AND r.id=?3",
        )?
        .query_row(
            params![job.as_bytes(), tenant.as_bytes(), run.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("attempt repo"))?;
    let bytes = dispatch::spec_bytes(tx, worker, attempt)?;
    let spec =
        sentinel_pipeline::RunSpec::decode(&bytes).map_err(|_| Error::Corrupt("run spec"))?;
    let compiled = spec
        .pipeline
        .jobs
        .get(job_index as usize)
        .filter(|compiled| compiled.name == job_name)
        .ok_or(Error::Corrupt("job spec index"))?;
    if !compiled.spec.requires_secret_delivery() {
        return Ok(PreparedDelivery {
            fence: Fence(fence as u64),
            encoded: encoded(&DeliveryBundle::empty())?,
        });
    }
    // Bindings match any job and step, so nothing else keeps a pipeline of the caller's from the repository's secrets.
    if let Some((step, name)) = declared_targets(compiled).next()
        && !crate::provenance::basis(tx, run)?.word.of_repository()
    {
        *refusal = Some(AuditedRefusal {
            tenant,
            repo,
            step: step.to_owned(),
            name: name.to_owned(),
            refused: Refused {
                secret: None,
                version: 0,
                denied: true,
            },
        });
        return Err(Error::Forbidden);
    }
    let permissions = &compiled.spec.permissions;
    if permissions.is_empty() != token.is_none()
        || (token.is_some() && crate::job_tokens::withheld(tx, run, repo, permissions)?.is_some())
    {
        return Err(Error::Forbidden);
    }
    let mut resolve_target = |step: &str, name: &str| -> Result<Resolved> {
        let found = match resolve_detail(tx, repo, &job_name, step, name)? {
            Ok(resolved) if approvals::withholds(tx, tenant, job, resolved.guard)?.is_some() => {
                Err(Refused {
                    secret: Some(resolved.secret),
                    version: resolved.version,
                    denied: true,
                })
            }
            found => found,
        };
        match found {
            Ok(resolved) => Ok(resolved),
            Err(refused) => {
                let error = refused.error();
                *refusal = Some(AuditedRefusal {
                    tenant,
                    repo,
                    step: step.to_owned(),
                    name: name.to_owned(),
                    refused,
                });
                Err(error)
            }
        }
    };

    let mut bundle = DeliveryBundle {
        values: Vec::with_capacity(compiled.spec.secrets.len().min(16)),
        targets: Vec::new(),
    };
    let mut value_indices: std::collections::HashMap<(SecretId, u64), u16> =
        std::collections::HashMap::with_capacity(compiled.spec.secrets.len().min(16));
    if let Some(name) = &compiled.spec.registry_auth {
        let resolved = resolve_target("", name)?;
        let identity = (resolved.secret, resolved.version);
        let value_index = match value_indices.get(&identity) {
            Some(index) => *index,
            None => {
                if bundle.values.len() >= sentinel_protocol::secrets::MAX_DELIVERY_VALUES {
                    return Err(Error::InvalidInput("secret delivery values"));
                }
                let value = open_value(tx, key, &resolved)?;
                let index = u16::try_from(bundle.values.len())
                    .map_err(|_| Error::InvalidInput("secret delivery values"))?;
                bundle.values.push(DeliveryValue::new(value));
                if !bundle.within_wire_limit() {
                    return Err(Error::InvalidInput("secret delivery size"));
                }
                value_indices.insert(identity, index);
                index
            }
        };
        record_use(tx, tenant, repo, Some(attempt), "", &resolved, now)?;
        bundle.targets.push(DeliveryTarget {
            step: 0,
            name: name.clone(),
            value: value_index,
            target: TargetKind::RegistryAuth,
        });
        if !bundle.within_wire_limit() {
            return Err(Error::InvalidInput("secret delivery size"));
        }
    }
    for (step_index, step) in compiled.spec.steps.iter().enumerate() {
        let mut step_values: Vec<(String, u16)> = Vec::new();
        let mut target = |name: &str, kind: TargetKind| -> Result<()> {
            let cached = step_values.iter().find(|(existing, _)| existing == name);
            let value_index = if let Some((_, index)) = cached {
                *index
            } else {
                let resolved = resolve_target(&step.id, name)?;
                let identity = (resolved.secret, resolved.version);
                let value_index = match value_indices.get(&identity) {
                    Some(index) => *index,
                    None => {
                        if bundle.values.len() >= sentinel_protocol::secrets::MAX_DELIVERY_VALUES {
                            return Err(Error::InvalidInput("secret delivery values"));
                        }
                        let value = open_value(tx, key, &resolved)?;
                        let index = u16::try_from(bundle.values.len())
                            .map_err(|_| Error::InvalidInput("secret delivery values"))?;
                        bundle.values.push(DeliveryValue::new(value));
                        if !bundle.within_wire_limit() {
                            return Err(Error::InvalidInput("secret delivery size"));
                        }
                        value_indices.insert(identity, index);
                        index
                    }
                };
                record_use(tx, tenant, repo, Some(attempt), &step.id, &resolved, now)?;
                step_values.push((name.to_owned(), value_index));
                value_index
            };
            if bundle.targets.len() >= sentinel_protocol::secrets::MAX_DELIVERY_TARGETS {
                return Err(Error::InvalidInput("secret delivery targets"));
            }
            bundle.targets.push(DeliveryTarget {
                step: step_index as u16,
                name: name.to_owned(),
                value: value_index,
                target: kind,
            });
            if !bundle.within_wire_limit() {
                return Err(Error::InvalidInput("secret delivery size"));
            }
            Ok(())
        };
        for name in &step.secrets {
            target(name, TargetKind::Environment)?;
        }
        for file in &step.secret_files {
            target(
                &file.name,
                TargetKind::File {
                    path: file.path.clone(),
                },
            )?;
        }
    }
    if let Some(token) = token {
        let value = u16::try_from(bundle.values.len())
            .map_err(|_| Error::InvalidInput("secret delivery values"))?;
        bundle
            .values
            .push(DeliveryValue::new(token.secret.as_slice().to_vec()));
        bundle.targets.push(DeliveryTarget {
            step: 0,
            name: TOKEN_NAME.to_owned(),
            value,
            target: TargetKind::Token,
        });
        crate::job_tokens::record(tx, key, tenant, attempt, token)?;
    }
    if !bundle.valid() {
        return Err(Error::Corrupt("secret delivery bundle"));
    }
    Ok(PreparedDelivery {
        fence: Fence(fence as u64),
        encoded: encoded(&bundle)?,
    })
}

/// What a job's `registry_auth` holds before the job exists.
pub enum Login {
    /// No binding gives the job that secret.
    Missing,
    /// Only an approved job gets it, and nobody can have approved this one yet.
    Guarded,
    Given(Vec<u8>),
}

/// Why no registry is asked about the image of a job whose login is [`Login::Guarded`].
pub fn guarded_login(job: &str, name: &str) -> String {
    format!(
        "jobs.{job}.registry_auth: {name} is given only to a job that was approved, and the image is looked up before that, when the run is made; name it by its digest"
    )
}

/// The registry credential the job names, for asking the registry which image its tag means before the job exists. The
/// caller has proved that the event may use secrets.
pub fn registry_auth(
    tx: &Transaction<'_>,
    key: &Key,
    repo: RepoId,
    job: &str,
    name: &str,
    now: UnixMillis,
) -> Result<Login> {
    let Ok(resolved) = resolve_detail(tx, repo, job, "", name)? else {
        return Ok(Login::Missing);
    };
    if resolved.guard != Guard::None {
        return Ok(Login::Guarded);
    }
    let value = open_value(tx, key, &resolved)?;
    let tenant = crate::sources::repo_tenant(tx, repo)?;
    record_use(tx, tenant, repo, None, "", &resolved, now)?;
    Ok(Login::Given(value))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub fence: Fence,
    pub class: FailureClass,
    pub detail: String,
}

/// What keeps the attempt from its secrets and its token, in words for the job's author. `seen` is what the caller met
/// outside the store, told when nothing here is at fault.
pub fn refuse_delivery(
    tx: &Transaction<'_>,
    worker: WorkerId,
    attempt: AttemptId,
    seen: Option<String>,
) -> Result<Option<Refusal>> {
    if dispatch::spec_gate(tx, worker, attempt)? != dispatch::SpecGate::Ready {
        return Ok(None);
    }
    let (tenant, run, job, job_index) = dispatch::attempt_scope(tx, worker, attempt)?;
    let Some(fence) = tx
        .prepare_cached(
            "SELECT a.fence FROM attempts a JOIN workers w ON w.id=a.worker_id
             WHERE a.id=?1 AND a.worker_id=?2 AND a.acked_ms IS NOT NULL
               AND a.released_ms IS NULL AND w.revoked_ms IS NULL",
        )?
        .query_row(params![attempt.as_bytes(), worker.as_bytes()], |row| {
            row.get::<_, i64>(0)
        })
        .optional()?
    else {
        return Ok(None);
    };
    let (repo, job_name): ([u8; 16], String) = tx
        .prepare_cached(
            "SELECT r.repo_id,j.name FROM jobs j JOIN runs r ON r.id=j.run_id
         WHERE j.id=?1 AND j.tenant_id=?2 AND r.tenant_id=?2 AND r.id=?3",
        )?
        .query_row(
            params![job.as_bytes(), tenant.as_bytes(), run.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
    let repo = RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("attempt repo"))?;
    let bytes = dispatch::spec_bytes(tx, worker, attempt)?;
    let spec =
        sentinel_pipeline::RunSpec::decode(&bytes).map_err(|_| Error::Corrupt("run spec"))?;
    let Some(compiled) = spec
        .pipeline
        .jobs
        .get(job_index as usize)
        .filter(|compiled| compiled.name == job_name)
    else {
        return Err(Error::Corrupt("job spec index"));
    };
    if let Some((_, name)) = declared_targets(compiled).next()
        && !crate::provenance::basis(tx, run)?.word.of_repository()
    {
        return Ok(Some(Refusal {
            fence: Fence(fence as u64),
            class: FailureClass::Preparation,
            detail: format!("secret {name}: {}", crate::job_tokens::SENT_ALONG),
        }));
    }
    for (step, name) in declared_targets(compiled) {
        let reason = match resolve(tx, repo, &job_name, step, name) {
            Ok(resolved) => match approvals::withholds(tx, tenant, job, resolved.guard)? {
                None => continue,
                // The pipeline's own fault, and not the machine's.
                Some(why) => {
                    return Ok(Some(Refusal {
                        fence: Fence(fence as u64),
                        class: FailureClass::CommandFailed,
                        detail: format!("secret {name}: {why}"),
                    }));
                }
            },
            Err(Error::NotFound) => None,
            Err(Error::Conflict) => Some(
                "the repository and the organization both have it, and its binding does not say which",
            ),
            Err(e) => return Err(e),
        };
        let bound: Option<(bool, bool)> = tx
            .prepare_cached(
                "SELECT s.active,
                        EXISTS(SELECT 1 FROM secret_versions v WHERE v.secret_id=s.id
                               AND v.version=s.current_version AND v.revoked=0)
                 FROM secret_bindings b JOIN secrets s ON s.id=b.secret_id
                 WHERE b.repo_id=?1 AND b.name=?2 AND (b.job=?3 OR b.job='')
                   AND (b.step=?4 OR b.step='')
                 ORDER BY (b.job=?3) DESC,(b.step=?4 AND b.step!='') DESC LIMIT 1",
            )?
            .query_row(params![repo.as_bytes(), name, job_name, step], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        let reason = match (reason, bound) {
            (Some(reason), _) => reason,
            (None, Some((false, _))) => "deleted",
            (None, Some((true, false))) => "revoked",
            (None, _) if for_all(tx, repo, name)?.is_some() => "revoked",
            (None, _) => "not set for this job",
        };
        return Ok(Some(Refusal {
            fence: Fence(fence as u64),
            class: FailureClass::Preparation,
            detail: format!("secret {name}: {reason}"),
        }));
    }
    let permissions = &compiled.spec.permissions;
    let detail = if permissions.is_empty() {
        seen
    } else {
        crate::job_tokens::withheld(tx, run, repo, permissions)?.or(seen)
    };
    Ok(detail.map(|detail| Refusal {
        fence: Fence(fence as u64),
        class: FailureClass::Preparation,
        detail,
    }))
}

type StoredSecretVersion = ([u8; 16], Option<[u8; 16]>, String, i64, bool, Vec<u8>, bool);

fn open_value(conn: &Connection, key: &Key, resolved: &Resolved) -> Result<Vec<u8>> {
    let row: Option<StoredSecretVersion> = conn
        .prepare_cached(
            "SELECT s.tenant_id,s.scope_repo_id,s.name,s.current_version,s.active,
                    v.sealed,v.revoked
             FROM secrets s JOIN secret_versions v ON v.secret_id=s.id
             WHERE s.id=?1 AND v.version=?2",
        )?
        .query_row(
            params![resolved.secret.as_bytes(), resolved.version as i64],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((tenant, repo, name, current, active, sealed, revoked)) = row else {
        return Err(Error::NotFound);
    };
    let tenant = TenantId::from_bytes(tenant).map_err(|_| Error::Corrupt("secret tenant"))?;
    let scope = match repo {
        Some(repo) => {
            Scope::Repo(RepoId::from_bytes(repo).map_err(|_| Error::Corrupt("secret repo"))?)
        }
        None => Scope::Tenant(tenant),
    };
    if !active
        || revoked
        || current != resolved.version as i64
        || name != resolved.name
        || scope != resolved.scope
    {
        return Err(Error::NotFound);
    }
    let scope_repo = match resolved.scope {
        Scope::Tenant(_) => None,
        Scope::Repo(repo) => Some(*repo.as_bytes()),
    };
    let context = secret_context(
        tenant.as_bytes(),
        scope_repo.as_ref(),
        &name,
        resolved.version,
    );
    let mut plaintext = key
        .open(&context, &sealed)
        .map_err(|_| Error::Corrupt("sealed secret"))?;
    if !(1..=MAX_VALUE).contains(&plaintext.len()) {
        plaintext.fill(0);
        core::hint::black_box(&mut plaintext);
        return Err(Error::Corrupt("secret value length"));
    }
    Ok(plaintext)
}
