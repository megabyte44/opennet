//! The app-wide auth context: the active account's sastrakit handle, the
//! account list, and session flags. Several accounts can be signed in; one is
//! active at a time (see [`super::accounts`]).

use dioxus::prelude::*;
use sastrakit::{Event, Sastrakit, SyncOptions};
use tokio::sync::broadcast::error::RecvError;

use super::accounts::{self, AccountEntry, Registry};
use super::logic::LoginFailure;
use super::service::{self, KitHandle};

/// Provided once by `AppRoot`. `Copy`: it is a bundle of signals.
#[derive(Clone, Copy)]
pub struct AuthState {
    /// The open handle; replaced on switch and after sign-out.
    handle: Signal<Option<KitHandle>>,
    /// Why opening failed, when it did (shown as a full-screen error).
    open_error: Signal<Option<String>>,
    logged_in: Signal<bool>,
    /// sastrakit reported the stored password was rejected (hard failure).
    credentials_invalid: Signal<bool>,
    /// Account list + active slot, mirrored to `accounts.json`.
    registry: Signal<Registry>,
    /// While adding an account: the slot to go back to on cancel.
    return_to: Signal<Option<String>>,
}

/// Opens sastrakit once and provides the context. Call in `AppRoot`.
pub fn use_auth_provider() -> AuthState {
    let state = use_context_provider(|| {
        let mut registry = accounts::load();
        // Killed during "Add account": reopen a real account, drop the slot.
        if registry.get(&registry.active).is_none() {
            if let Some(first) = registry.accounts.first().map(|a| a.id.clone()) {
                service::delete_slot(&registry.active);
                registry.active = first;
                accounts::save(&registry);
            }
        }
        let (handle, error) = match service::open_kit(&registry.active) {
            Ok(h) => (Some(h), None),
            Err(e) => (None, Some(e)),
        };
        let logged_in = handle.as_ref().is_some_and(|h| h.kit.is_logged_in());
        // Owned by the root scope, not AppRoot's: app-wide state that
        // `spawn_forever` tasks (background sync) also write.
        let root = ScopeId::ROOT;
        AuthState {
            handle: Signal::new_in_scope(handle, root),
            open_error: Signal::new_in_scope(error, root),
            logged_in: Signal::new_in_scope(logged_in, root),
            credentials_invalid: Signal::new_in_scope(false, root),
            registry: Signal::new_in_scope(registry, root),
            return_to: Signal::new_in_scope(None, root),
        }
    });
    // Accounts signed in before multi-account support aren't listed yet.
    use_hook(move || state.remember_active());
    // Follows the current handle, so it re-subscribes after a switch/sign-out.
    use_resource(move || async move {
        let Some(kit) = state.kit() else { return };
        let mut events = kit.subscribe();
        let mut flag = state.credentials_invalid;
        loop {
            match events.recv().await {
                Ok(Event::CredentialsInvalid) => flag.set(true),
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => break,
            }
        }
    });
    state
}

/// The auth context. Panics outside `AppRoot`.
pub fn use_auth() -> AuthState {
    use_context::<AuthState>()
}

impl AuthState {
    /// The current sastrakit handle, or `None` if opening failed.
    pub fn kit(&self) -> Option<Sastrakit> {
        self.handle.read().as_ref().map(|h| h.kit.clone())
    }

    pub fn open_error(&self) -> Option<String> {
        self.open_error.read().clone()
    }

    pub fn logged_in(&self) -> bool {
        *self.logged_in.read()
    }

    /// True while the "your password changed" dialog should be shown.
    pub fn credentials_invalid(&self) -> bool {
        *self.credentials_invalid.read() && self.logged_in()
    }

    /// Active slot id. Changes on every switch, so it keys the router.
    pub fn active_id(&self) -> String {
        self.registry.read().active.clone()
    }

    /// Signed-in accounts, in the order they were added.
    pub fn accounts(&self) -> Vec<AccountEntry> {
        self.registry.read().accounts.clone()
    }

    /// True while Login is shown for "Add account" (it offers Cancel).
    pub fn adding_account(&self) -> bool {
        self.return_to.read().is_some()
    }

    /// Signs in (captcha solved on-device), records the account and starts a
    /// background sync. Never logs the password.
    pub async fn sign_in(mut self, reg_no: &str, password: &str) -> Result<(), LoginFailure> {
        let Some(kit) = self.kit() else {
            return Err(LoginFailure::Other("the app storage is not open".into()));
        };
        let active = self.active_id();
        if let Some(existing) = self.registry.read().slot_with_reg(reg_no, &active) {
            return Err(LoginFailure::Other(format!(
                "{} is already added. Switch to it from the profile menu.",
                existing.reg_no
            )));
        }
        kit.login(reg_no, password)
            .await
            .map_err(|e| LoginFailure::from_error(&e))?;
        service::save_last_reg_no(reg_no);
        self.registry
            .with_mut(|r| r.upsert(&active, reg_no.trim(), None));
        accounts::save(&self.registry.peek());
        self.return_to.set(None);
        self.credentials_invalid.set(false);
        self.logged_in.set(true);
        self.start_sync();
        Ok(())
    }

    /// Syncs in the background without blocking navigation. A hard failure
    /// reaches the UI through the `CredentialsInvalid` event (and is re-checked
    /// here as a backstop); everything else is already stored per resource.
    /// Afterwards the account's display name is refreshed from the profile.
    pub fn start_sync(mut self) {
        let Some(kit) = self.kit() else { return };
        // Not tied to the calling screen: Login unmounts right after sign-in.
        dioxus::core::spawn_forever(async move {
            if let Err(e) = kit.sync(SyncOptions::default()).await {
                log::warn!("auth: background sync failed: {e}");
            }
            if kit.credentials_invalid() {
                self.credentials_invalid.set(true);
            }
            self.remember_active();
        });
    }

    /// Records the active slot's register number and name in the account
    /// list (no-op when not signed in or the profile is not synced yet).
    pub fn remember_active(mut self) {
        let Some(kit) = self.kit() else { return };
        if !kit.is_logged_in() {
            return;
        }
        let active = self.active_id();
        let (reg_no, name) = match kit.profile().ok().flatten() {
            Some(p) => (p.reg_number, p.name),
            // Profile not synced yet: the pre-multi-account slot was the last
            // sign-in, so its register number is the remembered one.
            None if active == accounts::LEGACY_SLOT => (service::load_last_reg_no(), None),
            None => return,
        };
        if reg_no.is_empty() {
            return;
        }
        let before = self.registry.peek().clone();
        self.registry.with_mut(|r| r.upsert(&active, &reg_no, name));
        if *self.registry.peek() != before {
            accounts::save(&self.registry.peek());
        }
    }

    /// Makes `slot` the active account. Everything below the router remounts
    /// (it is keyed by [`Self::active_id`]), so screens reload for it.
    pub fn switch_to(mut self, slot: &str) -> Result<(), String> {
        if slot == self.active_id() {
            return Ok(());
        }
        let handle = service::open_kit(slot)?;
        let logged_in = handle.kit.is_logged_in();
        self.handle.set(Some(handle));
        self.open_error.set(None);
        self.logged_in.set(logged_in);
        self.credentials_invalid.set(false);
        self.registry.with_mut(|r| slot.clone_into(&mut r.active));
        accounts::save(&self.registry.peek());
        Ok(())
    }

    /// Opens a fresh, empty slot; the shell then shows Login. Cancel returns
    /// to the account that was active.
    pub fn add_account(mut self) -> Result<(), String> {
        let previous = self.active_id();
        let slot = accounts::new_slot_id();
        self.switch_to(&slot)?;
        self.return_to.set(Some(previous));
        Ok(())
    }

    /// Leaves "Add account" without signing in: back to the previous account,
    /// and the unused slot is deleted.
    pub fn cancel_add_account(mut self) -> Result<(), String> {
        let Some(previous) = self.return_to.peek().clone() else {
            return Ok(());
        };
        let abandoned = self.active_id();
        self.switch_to(&previous)?;
        self.return_to.set(None);
        if abandoned != previous && self.registry.peek().get(&abandoned).is_none() {
            service::delete_slot(&abandoned);
        }
        Ok(())
    }

    /// Signs the active account out: wipes its data and vault key and removes
    /// it from the list. Switches to another signed-in account if there is
    /// one; otherwise a fresh slot is opened and the caller shows Login.
    pub async fn sign_out(mut self) -> Result<(), String> {
        let current = self.handle.read().clone();
        if let Some(handle) = current {
            service::wipe(&handle).await?;
        }
        let removed = self.active_id();
        self.registry.with_mut(|r| r.remove(&removed));
        let next = self.registry.peek().accounts.first().map(|a| a.id.clone());
        // The legacy slot is reusable once wiped; others get a new folder.
        let target = next.unwrap_or_else(|| {
            if removed == accounts::LEGACY_SLOT {
                accounts::LEGACY_SLOT.to_owned()
            } else {
                accounts::new_slot_id()
            }
        });
        self.handle.set(None);
        self.registry.with_mut(|r| r.active = String::new());
        if let Err(e) = self.switch_to(&target) {
            self.open_error.set(Some(e));
        }
        if removed != target {
            service::delete_slot(&removed);
        }
        self.return_to.set(None);
        Ok(())
    }
}
