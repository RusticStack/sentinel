use sentinel_auth::{
    cookie,
    oauth::{self, Bearer},
    secret::Secret,
};
use sentinel_core::{
    GrantId, TokenId, UnixMillis, UserId,
    auth::{Audience, Permissions, Principal, Scopes},
};
use sentinel_protocol::error::{ApiError, ErrorCode};
use sentinel_store::{Error as StoreError, Store, auth::Authority, local_auth, tokens};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Bearer,
    Session,
    OAuth,
}

#[derive(Clone, Copy, Debug)]
pub struct Identity {
    pub principal: Principal,
    pub user: UserId,
    pub super_admin: bool,
    pub via: Via,
    pub csrf: Option<sentinel_auth::secret::Digest>,
    pub scopes: Scopes,
    pub grant: Option<GrantId>,
    /// The `sntl_` credential this identity presented, when it presented one. It is what a request's
    /// delegation is recognised by: an AI request binds the one credential it minted.
    pub credential: Option<TokenId>,
    pub expires: Option<UnixMillis>,
    /// Display only: privileged changes are authorized through `authority`, not this flag.
    pub stepped_up: bool,
    authority: Authority,
}

impl Identity {
    pub fn authority(&self) -> Authority {
        self.authority
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Unauthenticated,
    Csrf,
    /// Not Unauthenticated: an OAuth client answers a 401 by spending its refresh token.
    Busy,
    Fault,
}

fn refused(e: StoreError) -> Refusal {
    match e {
        StoreError::NotFound => Refusal::Unauthenticated,
        StoreError::Overloaded | StoreError::WriterUnavailable | StoreError::WriteAmbiguous => {
            Refusal::Busy
        }
        _ => Refusal::Fault,
    }
}

/// A present Authorization header that is not a Sentinel bearer is refused, never falling back to the cookie.
pub fn identify(
    store: &Store,
    sessions: local_auth::Policy,
    authorization: Option<&str>,
    cookie_header: Option<&str>,
    csrf: Option<&str>,
    mutation: bool,
    now: UnixMillis,
) -> Result<Identity, Refusal> {
    if let Some(header) = authorization {
        return match oauth::bearer(header).ok_or(Refusal::Unauthenticated)? {
            Bearer::Credential(secret) => {
                let authenticated = store
                    .read(|c| tokens::authenticate(c, &secret, now))
                    .map_err(refused)?;
                if authenticated.record_use_due(now) {
                    let _ = tokens::record_use(store, authenticated.token, now);
                }
                let principal = authenticated.principal;
                Ok(Identity {
                    principal,
                    user: principal.user,
                    super_admin: principal.permissions.contains(Permissions::PLATFORM_ADMIN),
                    via: Via::Bearer,
                    csrf: None,
                    scopes: Scopes::from_permissions(principal.permissions),
                    grant: None,
                    credential: Some(authenticated.token),
                    expires: None,
                    stepped_up: false,
                    authority: Authority::credential(principal),
                })
            }
            Bearer::Access(secret) => {
                let authenticated = store
                    .read(|c| {
                        sentinel_store::oauth::authenticate_access(c, &secret, Audience::Api, now)
                    })
                    .map_err(refused)?;
                Ok(oauth_identity(authenticated))
            }
        };
    }
    let header = cookie_header.ok_or(Refusal::Unauthenticated)?;
    let secret: Secret =
        cookie::read(cookie::SESSION_COOKIE, header).ok_or(Refusal::Unauthenticated)?;
    let session = store
        .read(|c| local_auth::authenticate(c, &secret, now))
        .map_err(refused)?;
    if mutation && !cookie::csrf_accepted(&session.csrf, csrf) {
        return Err(Refusal::Csrf);
    }
    if local_auth::refresh_due(&session, sessions, now) {
        let _ = local_auth::refresh(store, &secret, sessions, now);
    }
    let principal = session.principal();
    Ok(Identity {
        principal,
        user: session.user,
        super_admin: session.super_admin,
        via: Via::Session,
        csrf: Some(session.csrf),
        scopes: Scopes::from_permissions(principal.permissions),
        grant: None,
        credential: None,
        expires: None,
        stepped_up: session.stepped_up_within(sessions, now),
        authority: Authority::live_session(&session, secret.digest(), sessions),
    })
}

/// The credential an open stream was admitted with, kept to ask again whether it still stands. Asking neither counts as
/// use nor extends a session: a page left open does not keep its reader signed in.
pub(crate) enum Presented {
    Token(Secret),
    Access(Secret),
    Session(Secret),
}

impl Presented {
    pub(crate) fn of(
        authorization: Option<&str>,
        cookie_header: Option<&str>,
    ) -> Option<Presented> {
        match authorization {
            Some(header) => Some(match oauth::bearer(header)? {
                Bearer::Credential(secret) => Presented::Token(secret),
                Bearer::Access(secret) => Presented::Access(secret),
            }),
            None => cookie::read(cookie::SESSION_COOKIE, cookie_header?).map(Presented::Session),
        }
    }

    /// Who the credential names and what it may do now; `NotFound` once it no longer stands.
    pub(crate) fn principal(
        &self,
        conn: &sentinel_store::Connection,
        now: UnixMillis,
    ) -> Result<(Principal, Scopes), StoreError> {
        let principal = match self {
            Presented::Token(secret) => tokens::authenticate(conn, secret, now)?.principal,
            Presented::Session(secret) => local_auth::authenticate(conn, secret, now)?.principal(),
            Presented::Access(secret) => {
                let found =
                    sentinel_store::oauth::authenticate_access(conn, secret, Audience::Api, now)?;
                return Ok((found.principal, found.scopes));
            }
        };
        Ok((principal, Scopes::from_permissions(principal.permissions)))
    }
}

pub(crate) fn identify_mcp(
    store: &Store,
    authorization: Option<&str>,
    now: UnixMillis,
) -> Result<Identity, Refusal> {
    let header = authorization.ok_or(Refusal::Unauthenticated)?;
    let Bearer::Access(secret) = oauth::bearer(header).ok_or(Refusal::Unauthenticated)? else {
        return Err(Refusal::Unauthenticated);
    };
    let authenticated = store
        .read(|c| sentinel_store::oauth::authenticate_access(c, &secret, Audience::Mcp, now))
        .map_err(refused)?;
    Ok(oauth_identity(authenticated))
}

fn oauth_identity(authenticated: sentinel_store::oauth::Authenticated) -> Identity {
    let principal = authenticated.principal;
    Identity {
        principal,
        user: principal.user,
        super_admin: principal.permissions.contains(Permissions::PLATFORM_ADMIN),
        via: Via::OAuth,
        csrf: None,
        scopes: authenticated.scopes,
        grant: Some(authenticated.grant),
        credential: None,
        expires: Some(authenticated.expires),
        stepped_up: false,
        authority: Authority::credential(principal),
    }
}

pub fn require_scope(identity: &Identity, required: Scopes) -> Result<(), ApiError> {
    if identity.scopes.contains(required) {
        return Ok(());
    }
    Err(ApiError::new(
        ErrorCode::Forbidden,
        "the credential lacks a required scope",
    )
    .with_detail("scope", required.difference(identity.scopes).to_names()))
}
