//! Pending and rejected accounts are not `active`, the predicate every authorization query joins on, so they hold no session or tenant data.

mod accounts;
mod installations;
mod invitations;

use rusqlite::{Connection, Transaction, params};
use sentinel_core::{UnixMillis, UserId};

use crate::{
    Error, Result,
    local_auth::{Event, audit},
};

pub use crate::auth::Authority;
pub use accounts::{
    Admission, Applicant, Application, Refusal, approve, pending, register, register_with, reject,
};
pub(crate) use accounts::{admit_identity, generated_username};
pub(crate) use installations::release_installation;
pub use installations::{
    InstallationRecord, bind_installation, bind_installation_trusted, installation_tenant,
    installations, record_installation, unbind_installation_trusted,
};
pub use invitations::{
    Accepted, DEFAULT_INVITATION_MS, EMAIL_INVITES_PER_HOUR, INVITATION_RETAIN_MS, Invitation,
    InvitationRecord, Invited, MAX_INVITATION_MS, MAX_INVITED_REPOS, Opened, Opens, Terms,
    accept_invitation, invitations, invite, invite_by_email, next_email_invite,
    open_with_invitation, purge_expired_invitations, revoke_invitation, revoke_tenant_invitation,
    tenant_slug,
};
pub(crate) use invitations::{enter, redeem_verified};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Registration {
    Closed = 0,
    InviteOnly = 1,
    ApprovalRequired = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum InstallationBinding {
    SuperAdminOnly = 0,
    TenantAdmins = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentPolicy {
    pub registration: Registration,
    pub installation_binding: InstallationBinding,
}

pub fn policy(conn: &Connection) -> Result<DeploymentPolicy> {
    let row = conn
        .prepare_cached("SELECT registration, installation_binding FROM deployment_policy")?
        .query_row([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
    Ok(DeploymentPolicy {
        registration: match row.0 {
            0 => Registration::Closed,
            1 => Registration::InviteOnly,
            2 => Registration::ApprovalRequired,
            _ => return Err(Error::Corrupt("deployment_policy.registration")),
        },
        installation_binding: match row.1 {
            0 => InstallationBinding::SuperAdminOnly,
            1 => InstallationBinding::TenantAdmins,
            _ => return Err(Error::Corrupt("deployment_policy.installation_binding")),
        },
    })
}

pub fn set_policy(
    tx: &Transaction<'_>,
    authority: Authority,
    policy: DeploymentPolicy,
    now: UnixMillis,
) -> Result<()> {
    authority.require_privileged(tx)?;
    tx.execute(
        "UPDATE deployment_policy SET registration = ?1, installation_binding = ?2,
         updated_ms = ?3, updated_by = ?4 WHERE id = 1",
        params![
            policy.registration as u8,
            policy.installation_binding as u8,
            now.0,
            authority.actor().as_ref().map(UserId::as_bytes)
        ],
    )?;
    let detail = format!(
        "registration={:?} installations={:?}",
        policy.registration, policy.installation_binding
    );
    audit(
        tx,
        Event::PolicyChanged,
        authority.actor(),
        None,
        authority.host_local(),
        Some(&detail),
    )
}
