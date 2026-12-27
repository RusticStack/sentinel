//! The GitHub Apps in force. Each belongs to one organization, or is shared by all of them on purpose, and everything
//! that speaks to GitHub names the one it speaks as.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, PoisonError, RwLock},
};

use sentinel_core::{GithubAppId, TenantId};

use crate::{app::App, oauth::Endpoints};

/// One App with its credentials opened. A credential that did not open is absent, and only what needs it stops.
pub struct Registered {
    pub id: GithubAppId,
    /// The organization it belongs to; `None` for the shared one.
    pub tenant: Option<TenantId>,
    pub app: Option<Arc<App>>,
    pub webhook_secret: Option<Box<[u8]>>,
    pub sign_in: Option<SignIn>,
}

/// The App's OAuth client.
pub struct SignIn {
    pub client_id: String,
    pub client_secret: String,
    pub endpoints: Endpoints,
}

impl Drop for SignIn {
    fn drop(&mut self) {
        sentinel_auth::secret::wipe_string(&mut self.client_secret);
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.webhook_secret {
            sentinel_auth::secret::wipe(secret);
        }
    }
}

/// Shared by every component that acts as an App. The lock is held for the length of a lookup, which precedes a request
/// to GitHub or the check of a signature.
#[derive(Clone, Default)]
pub struct Apps(Arc<RwLock<HashMap<GithubAppId, Arc<Registered>>>>);

impl fmt::Debug for Apps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Apps({})", self.held().len())
    }
}

impl Apps {
    fn held(&self) -> std::sync::RwLockReadGuard<'_, HashMap<GithubAppId, Arc<Registered>>> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn get(&self, id: GithubAppId) -> Option<Arc<Registered>> {
        self.held().get(&id).cloned()
    }

    /// The App to call GitHub as; `None` when it was removed or its key does not open.
    pub fn app(&self, id: GithubAppId) -> Option<Arc<App>> {
        self.held().get(&id)?.app.clone()
    }

    /// The App of exactly this organization, or the shared one.
    pub fn of(&self, tenant: Option<TenantId>) -> Option<Arc<Registered>> {
        self.held()
            .values()
            .find(|app| app.tenant == tenant)
            .cloned()
    }

    pub fn all(&self) -> Vec<Arc<Registered>> {
        self.held().values().cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.held().is_empty()
    }

    /// Puts an App in force, or its new credentials.
    pub fn put(&self, app: Registered) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(app.id, Arc::new(app));
    }

    pub fn remove(&self, id: GithubAppId) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
    }
}

#[cfg(any(test, feature = "fake"))]
impl Apps {
    /// One shared App under `id` that has a key and nothing else.
    pub fn only(id: GithubAppId, app: Arc<App>) -> Apps {
        let apps = Apps::default();
        apps.put(Registered {
            id,
            tenant: None,
            app: Some(app),
            webhook_secret: None,
            sign_in: None,
        });
        apps
    }
}
