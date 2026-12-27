use rusqlite::{Connection, params};
use sentinel_core::{
    TenantId,
    auth::{Namespace, Principal, Role},
};

use crate::{Error, Result};

pub const RESERVED_SLUGS: &[&str] = &[
    "about",
    "account",
    "admin",
    "administrator",
    "api",
    "assets",
    "attempts",
    "auth",
    "billing",
    "callback",
    "dashboard",
    "device",
    "docs",
    "email",
    "grants",
    "health",
    "help",
    "hooks",
    "intake",
    "invitations",
    "invite",
    "login",
    "logout",
    "mcp",
    "me",
    "metrics",
    "new",
    "null",
    "oauth",
    "onboarding",
    "organizations",
    "orgs",
    "pricing",
    "queue",
    "ready",
    "register",
    "root",
    "runs",
    "security",
    "sentinel",
    "settings",
    "setup",
    "signin",
    "signup",
    "static",
    "status",
    "support",
    "system",
    "tenants",
    "undefined",
    "users",
    "verify-email",
    "version",
    "workers",
    "www",
];

pub fn slug(value: &str) -> Result<Namespace<'_>> {
    let parsed = Namespace::parse(value).ok_or(Error::InvalidInput("organization name"))?;
    if value.len() < 2 || RESERVED_SLUGS.binary_search(&value).is_ok() {
        return Err(Error::InvalidInput("organization name"));
    }
    Ok(parsed)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub tenant: TenantId,
    pub slug: String,
    pub personal: bool,
    pub github_backed: bool,
    pub installation_bound: bool,
    pub role: Option<Role>,
    pub created_ms: i64,
    pub github_confirmed_ms: Option<i64>,
    pub github_check_failures: Option<u32>,
    pub github_check_next_ms: Option<i64>,
}

/// Absent, suspended and foreign tenants all return NotFound so existence does not leak.
pub fn settings(conn: &Connection, principal: Principal, slug: &str) -> Result<Settings> {
    let tenant = crate::auth::member_tenant_by_slug(conn, principal, slug)?;
    let (mut settings, role) = conn
        .prepare_cached(
            "SELECT t.slug, t.kind, t.membership_source, t.created_ms, m.role,
                    EXISTS(SELECT 1 FROM installations i
                           WHERE i.tenant_id = t.id AND i.provider = 'github'),
                    m.synced_ms, c.attempts, NULLIF(c.next_ms, 9223372036854775807)
             FROM tenants t
             LEFT JOIN memberships m ON m.tenant_id = t.id AND m.user_id = ?2
             LEFT JOIN github_member_checks c ON c.tenant_id = t.id AND c.user_id = ?2
             WHERE t.id = ?1",
        )?
        .query_row(params![tenant.as_bytes(), principal.user.as_bytes()], |r| {
            let settings = Settings {
                tenant,
                slug: r.get(0)?,
                personal: r.get::<_, i64>(1)? == 1,
                github_backed: r.get::<_, i64>(2)? == 1,
                created_ms: r.get(3)?,
                role: None,
                installation_bound: r.get(5)?,
                github_confirmed_ms: r.get(6)?,
                github_check_failures: r
                    .get::<_, Option<i64>>(7)?
                    .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
                github_check_next_ms: r.get(8)?,
            };
            Ok((settings, r.get::<_, Option<i64>>(4)?))
        })?;
    settings.role = match role {
        None => None,
        Some(1) => Some(Role::Reader),
        Some(2) => Some(Role::Operator),
        Some(3) => Some(Role::TenantAdmin),
        Some(_) => return Err(Error::Corrupt("memberships.role")),
    };
    Ok(settings)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_names_are_sorted_for_binary_search() {
        assert!(RESERVED_SLUGS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn slugs_refuse_reserved_short_and_malformed_names() {
        assert!(slug("acme").is_ok());
        assert!(slug("a1").is_ok());
        for bad in [
            "a", "api", "settings", "Acme", "-acme", "acme-", "ac me", "",
        ] {
            assert!(slug(bad).is_err(), "{bad}");
        }
        assert!(slug(&"a".repeat(64)).is_err());
    }
}
