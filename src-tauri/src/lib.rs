//! shush — offline-first, zero-knowledge password manager core.
//!
//! - [`crypto`]: Argon2id KDF, keyfiles, AEAD envelope (Phase 1).
//! - [`vault`]: `vault.shush` container, data model, in-memory state (Phase 3).
//!
//! OS integration, sync and TOTP modules land in later phases (spec §12).

#![deny(unsafe_code)] // OS modules opt in locally with a SAFETY comment.
#![warn(missing_docs)]

pub mod bridge;
pub mod crypto;
pub mod net;
pub mod os;
pub mod sync;
pub mod totp;
pub mod update;
pub mod vault;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};
use zeroize::Zeroizing;

use crypto::{CipherSuite, CryptoError, KdfParams, KeyfileDigest};
use vault::container::Header;
use vault::items::{ItemDetail, ItemDraft, ItemError, ItemKind, ItemSummary, SecretField};
use vault::registry::{DeleteThrottle, Registry, RegistryError, VaultEntry, VAULT_COLORS};
use vault::state::{Unlocked, VaultState};
use vault::{CreateOptions, OpenVault, VaultData, VaultError};

/// File name of the primary vault inside the app data directory.
const VAULT_FILE_NAME: &str = "vault.shush";
/// Global hotkey for the Spotlight overlay (owner decision on #14: avoids the
/// Windows `Alt+Shift` input-language switch).
pub const SPOTLIGHT_HOTKEY: &str = "Ctrl+Alt+Space";
/// Whether the hotkey was registered (another app may already own it).
static HOTKEY_REGISTERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Event sent to the Spotlight window each time it opens.
const EVENT_SPOTLIGHT_OPEN: &str = "spotlight-open";
/// Event broadcast when a secret is copied (drives the status-bar countdown).
const EVENT_CLIPBOARD: &str = "clipboard-copied";

/// Minimum master password length (characters, after NFC) for new vaults.
const MIN_PASSWORD_CHARS: usize = 8;

/// Error returned to the UI: a stable machine-readable code plus a message.
/// Never contains secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CmdError {
    code: &'static str,
    message: String,
}

impl CmdError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<VaultError> for CmdError {
    fn from(e: VaultError) -> Self {
        use CryptoError as C;
        use VaultError as V;
        match e {
            V::Crypto(C::WrongCredentials) => {
                Self::new("WRONG_CREDENTIALS", "Wrong master password or keyfile.")
            }
            V::Crypto(C::AuthenticationFailed) => Self::new(
                "VAULT_TAMPERED",
                "The vault failed its integrity check: it is corrupt or was modified. \
                 The previous version is kept next to it as vault.shush.bak.",
            ),
            V::Crypto(C::EmptyCredentials) => {
                Self::new("EMPTY_CREDENTIALS", "Enter your master password.")
            }
            V::Crypto(C::InvalidPasswordEncoding) => {
                Self::new("INVALID_PASSWORD", "Password is not valid text.")
            }
            V::KeyfileRequired => Self::new(
                "KEYFILE_REQUIRED",
                "This vault needs its keyfile. Attach it to unlock.",
            ),
            V::KeyfileNotExpected => Self::new(
                "KEYFILE_NOT_EXPECTED",
                "This vault does not use a keyfile. Remove it and try again.",
            ),
            V::NotFound => Self::new(
                "NO_VAULT",
                "No vault exists yet. Create one to get started.",
            ),
            V::AlreadyExists => Self::new(
                "VAULT_EXISTS",
                "A vault already exists. It will not be overwritten.",
            ),
            V::Io(kind) => Self::new(
                "IO_ERROR",
                format!("Could not access the vault file ({kind})."),
            ),
            V::WriteVerifyFailed => Self::new("WRITE_FAILED", e.to_string()),
            V::InUse => Self::new(
                "VAULT_IN_USE",
                "This vault is open in another shush window or program. Close it there first.",
            ),
            V::ChangedOnDisk => Self::new(
                "VAULT_CHANGED_ON_DISK",
                "The vault file was changed by another program since you unlocked it. Your change was not saved. Reload to load the current version from disk.",
            ),
            V::PasswordRequired => Self::new(
                "PASSWORD_REQUIRED",
                "The vault credentials or parameters changed on disk. Enter your password to reload.",
            ),
            V::DuressWithAttachments => Self::new(
                "DURESS_WITH_ATTACHMENTS",
                "Remove every attachment before setting a duress password: attachment files                  beside the vault would give the decoy away.",
            ),
            V::AttachmentsDisabled => Self::new(
                "ATTACHMENTS_DISABLED",
                "Attachments are turned off while a duress password is set.",
            ),
            V::DuressSameAsMaster => Self::new(
                "DURESS_SAME_AS_MASTER",
                "The duress password must be different from the master password.",
            ),
            V::RekeyWithDuress => Self::new(
                "REKEY_WITH_DURESS",
                "Remove the duress password before changing the vault's credentials.",
            ),
            V::AttachmentUnreadable(_) => Self::new("ATTACHMENT_UNREADABLE", e.to_string()),
            V::RecoveryNeedsKeyfile => Self::new("RECOVERY_NEEDS_KEYFILE", e.to_string()),
            V::RecoveryUnavailable => Self::new("RECOVERY_UNAVAILABLE", e.to_string()),
            V::RecoveryCodeMismatch => Self::new("RECOVERY_CODE_MISMATCH", e.to_string()),
            V::Crypto(C::InvalidRecoveryCode) => {
                Self::new("RECOVERY_CODE_INVALID", C::InvalidRecoveryCode.to_string())
            }
            // Not damage: a newer shush wrote it (issue #362).
            V::UnsupportedVersion(v) if v > vault::container::FORMAT_VERSION => Self::new(
                "VAULT_UNREADABLE",
                format!(
                    "This vault was saved by a newer version of shush (file format {v}). Update shush to open it; it is not damaged."
                ),
            ),
            V::NotAVault
            | V::WrongKind(_)
            | V::UnsupportedVersion(_)
            | V::Truncated
            | V::Malformed(_)
            | V::TooLarge
            | V::CorruptPayload(_)
            | V::Crypto(C::InvalidKdfParams(_) | C::UnsupportedCipherSuite(_)) => {
                Self::new("VAULT_UNREADABLE", e.to_string())
            }
            other => Self::new("INTERNAL", other.to_string()),
        }
    }
}

impl From<ItemError> for CmdError {
    fn from(e: ItemError) -> Self {
        match e {
            ItemError::NotFound => Self::new("ITEM_NOT_FOUND", "That item no longer exists."),
            ItemError::Invalid(m) => Self::new("INVALID_INPUT", m),
        }
    }
}

fn locked() -> CmdError {
    CmdError::new("VAULT_LOCKED", "The vault is locked.")
}

#[derive(Debug, Serialize)]
struct CipherInfo {
    id: u8,
    name: &'static str,
}

fn cipher_info(s: CipherSuite) -> CipherInfo {
    CipherInfo {
        id: s.id(),
        name: s.display_name(),
    }
}

/// Static, non-sensitive build information for the UI status bar.
#[derive(Debug, Serialize)]
struct AppInfo {
    version: &'static str,
    default_cipher: CipherInfo,
    supported_ciphers: Vec<CipherInfo>,
    default_kdf: KdfParams,
    min_password_chars: usize,
    /// The Spotlight hotkey, or `None` if it could not be registered.
    spotlight_hotkey: Option<&'static str>,
}

#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        default_cipher: cipher_info(CipherSuite::default()),
        supported_ciphers: CipherSuite::ALL.into_iter().map(cipher_info).collect(),
        default_kdf: KdfParams::default(),
        min_password_chars: MIN_PASSWORD_CHARS,
        spotlight_hotkey: HOTKEY_REGISTERED
            .load(std::sync::atomic::Ordering::Relaxed)
            .then_some(SPOTLIGHT_HOTKEY),
    }
}

/// The registry folder and the default vault path.
fn vault_home(app: &tauri::AppHandle) -> Result<(PathBuf, PathBuf), CmdError> {
    // Debug builds only: point the app at a scratch vault (and keep the vault
    // list next to it) for testing without touching the real one. Compiled
    // out of release builds.
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("SHUSH_VAULT_PATH") {
        let p = PathBuf::from(p);
        let dir = p.parent().map(Path::to_path_buf).unwrap_or_default();
        return Ok((dir, p));
    }
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| CmdError::new("APP_DATA_UNAVAILABLE", e.to_string()))?;
    let def = dir.join(VAULT_FILE_NAME);
    Ok((dir, def))
}

impl From<RegistryError> for CmdError {
    fn from(e: RegistryError) -> Self {
        let code = match e {
            RegistryError::BadName => "BAD_VAULT_NAME",
            RegistryError::DuplicateName => "DUPLICATE_VAULT_NAME",
            RegistryError::BadColor => "BAD_VAULT_COLOR",
            RegistryError::AlreadyListed => "VAULT_ALREADY_LISTED",
            RegistryError::UnknownVault => "UNKNOWN_VAULT",
            RegistryError::NoSuchFolder => "NO_SUCH_FOLDER",
            RegistryError::LocationTaken => "LOCATION_TAKEN",
            RegistryError::NotAbsolute => "BAD_LOCATION",
            RegistryError::DefaultPinned => "DEFAULT_VAULT_PINNED",
            RegistryError::Io(_) => "REGISTRY_IO",
        };
        Self::new(code, e.to_string())
    }
}

/// Serialises every read-modify-write of `vaults.json`.
static REGISTRY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Loads the vault list, applies `f`, and saves it if `f` succeeded.
fn edit_registry<R>(
    app: &tauri::AppHandle,
    f: impl FnOnce(&mut Registry, &Path) -> Result<R, CmdError>,
) -> Result<R, CmdError> {
    let (dir, def) = vault_home(app)?;
    let _g = REGISTRY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut reg = Registry::load_persisted(&dir, &def)?;
    let before = reg.clone();
    let out = f(&mut reg, &def)?;
    if reg != before {
        reg.save(&dir)?;
    }
    Ok(out)
}

/// The vault the unlock / create screens act on: the selected entry, or the
/// default location on first run.
fn selected_vault(app: &tauri::AppHandle) -> Result<(Option<VaultEntry>, PathBuf), CmdError> {
    edit_registry(app, |reg, def| {
        Ok(match reg.selected_entry() {
            Some(e) => (Some(e.clone()), e.path.clone()),
            None => (None, def.to_path_buf()),
        })
    })
}

/// Refuses vault-list changes that would pull the rug from an open vault.
fn require_locked(app: &tauri::AppHandle) -> Result<(), CmdError> {
    if app.state::<VaultState>().is_unlocked() {
        return Err(CmdError::new(
            "VAULT_UNLOCKED",
            "Lock the open vault first.",
        ));
    }
    Ok(())
}

/// What the unlock/create screens need to know before any credentials.
#[derive(Debug, Serialize)]
struct VaultStatus {
    /// Registry id; `None` on first run before any vault exists.
    id: Option<String>,
    name: Option<String>,
    color: String,
    path: String,
    exists: bool,
    unlocked: bool,
    read_only: bool,
    /// From the (authenticated) header; `None` if there is no readable vault.
    keyfile_required: Option<bool>,
    /// The file is format v4 and uses a keyfile, so a recovery code may stand
    /// in for the keyfile (issue #243). Public header facts: a vault that set
    /// no code looks the same.
    recovery_available: bool,
    /// On-disk format version from the header (4 has the recovery envelope);
    /// a rekey moves an older file to the newest one (issue #243).
    format_version: Option<u16>,
    cipher: Option<CipherInfo>,
    kdf: Option<KdfParams>,
    /// Set when a file exists but its header is unreadable.
    error: Option<CmdError>,
    /// Whether vault names and paths are hidden on the lock screen.
    hide_names: bool,
    /// Whether the vault can be deleted (header or .bak decrypts).
    can_delete: bool,
    /// Probable cloud-sync conflicted copies next to the vault (issue #80).
    conflicted_copies: Vec<String>,
    /// A stale `.tmp` from an interrupted save (name), while the vault is intact.
    stale_tmp: Option<String>,
    /// Damaged files a recovery from `.bak` set aside (issue #170).
    quarantined: Vec<String>,
    /// The main file is damaged but `.bak` is readable: offer recovery.
    can_recover: bool,
}

/// Fills the header-derived fields of a status (public header facts) from
/// the header `h` of the file at `src`.
fn fill_from_header(status: &mut VaultStatus, src: &Path, h: &vault::container::Header) {
    status.keyfile_required = Some(h.keyfile_required);
    status.recovery_available = h.envelope.is_some() && h.keyfile_required;
    status.format_version = vault::read_format_version(src).ok();
    status.cipher = Some(cipher_info(h.suite));
    status.kdf = Some(h.kdf);
}

fn status_for(
    entry: Option<&VaultEntry>,
    path: &Path,
    unlocked: bool,
    read_only: bool,
    hide_names: bool,
) -> VaultStatus {
    let exists = path.is_file();
    let file_ro = std::fs::metadata(path)
        .map(|m| m.permissions().readonly())
        .unwrap_or(false);
    let mut status = VaultStatus {
        id: entry.map(|e| e.id.clone()),
        name: entry.map(|e| e.name.clone()),
        color: entry
            .map_or(VAULT_COLORS[0], |e| e.color.as_str())
            .to_string(),
        path: path.display().to_string(),
        exists,
        unlocked,
        read_only: if unlocked { read_only } else { file_ro },
        keyfile_required: None,
        recovery_available: false,
        format_version: None,
        cipher: None,
        kdf: None,
        error: None,
        hide_names,
        can_delete: false,
        conflicted_copies: Vec::new(),
        stale_tmp: None,
        quarantined: Vec::new(),
        can_recover: false,
    };
    if entry.is_some() && !status.exists {
        status.error = Some(CmdError::new(
            "VAULT_MISSING",
            "The vault file is not there. Was it moved, or is its drive disconnected? If it was removed, use Edit to remove it from this list.",
        ));
    }
    if status.exists {
        // Header and layout only: the whole file is not read for a status.
        // `.bak` is only looked at when the main file is damaged.
        match vault::check_structure_file(path) {
            Err(e)
                if !unlocked
                    && vault::recover::is_damage(&e)
                    && vault::recover::backup_intact(path) =>
            {
                // Damaged, but `.bak` stands in: its header says what the
                // recovery dialog must ask for (a damaged one may lie).
                let bak = vault::container::sibling(path, "bak");
                if let Ok(bh) = vault::read_header(&bak) {
                    fill_from_header(&mut status, &bak, &bh);
                }
                status.can_delete = true;
                status.can_recover = true;
                status.error = Some(CmdError::new(
                    "VAULT_UNREADABLE",
                    "The vault file is damaged, but its backup (.bak) is intact. You can recover it from the backup or delete this vault, using its master password.",
                ));
            }
            Err(e) if !unlocked => {
                // Report what is really wrong: a vault made by a newer shush
                // is not damaged, and must not be offered for deletion.
                if let Ok(h) = vault::read_header(path) {
                    fill_from_header(&mut status, path, &h);
                }
                status.error = Some(e.into());
            }
            _ => {
                if let Ok(h) = vault::read_header(path) {
                    fill_from_header(&mut status, path, &h);
                    status.can_delete = true;
                }
            }
        }
    }
    status
}

#[tauri::command]
fn vault_status(app: tauri::AppHandle) -> Result<VaultStatus, CmdError> {
    let state = app.state::<VaultState>();
    let unlocked = state.is_unlocked();
    let read_only = state.with(|u| u.read_only).unwrap_or(false);
    let (entry, path, hide_names, known) = edit_registry(&app, |reg, def| {
        let known: Vec<PathBuf> = reg.vaults.iter().map(|v| v.path.clone()).collect();
        Ok(match reg.selected_entry() {
            Some(e) => (Some(e.clone()), e.path.clone(), reg.hide_names, known),
            None => (None, def.to_path_buf(), reg.hide_names, known),
        })
    })?;
    let mut status = status_for(entry.as_ref(), &path, unlocked, read_only, hide_names);
    if !unlocked {
        let found = vault::siblings::scan(&path, &known);
        status.conflicted_copies = found.conflicted_copies;
        status.stale_tmp = found.stale_tmp;
        status.quarantined = found.quarantined;
    }
    Ok(status)
}

/// Deletes a conflicted copy or stale `.tmp` that `vault_status` reported next
/// to the selected vault. Any other name is refused (issue #80).
#[tauri::command]
fn discard_vault_sibling(app: tauri::AppHandle, file: String) -> Result<(), CmdError> {
    let (path, known) = edit_registry(&app, |reg, def| {
        let known: Vec<PathBuf> = reg.vaults.iter().map(|v| v.path.clone()).collect();
        let path = reg
            .selected_entry()
            .map_or_else(|| def.to_path_buf(), |e| e.path.clone());
        Ok((path, known))
    })?;
    match vault::siblings::discard(&path, &known, &file) {
        Ok(true) => Ok(()),
        Ok(false) => Err(CmdError::new(
            "SIBLING_NOT_FOUND",
            "That file is no longer next to the vault.",
        )),
        Err(e) => Err(CmdError::new(
            "SIBLING_REMOVE_FAILED",
            format!("Could not remove the file: {e}"),
        )),
    }
}

// ---- Vault list: switch, add, create elsewhere, delete ----------------------

/// One vault on the unlock screen's shelf. No secrets, no item data.
#[derive(Debug, Serialize)]
struct VaultCard {
    id: String,
    name: String,
    path: String,
    color: String,
    /// The vault in the app data folder (created on first run).
    is_default: bool,
    selected: bool,
    exists: bool,
    keyfile_required: Option<bool>,
    /// Set when the file is missing or unreadable.
    error: Option<CmdError>,
    /// Whether the vault can be deleted (header or .bak decrypts).
    can_delete: bool,
    /// Whether the damaged file can be replaced from `.bak` (issue #170).
    can_recover: bool,
}

#[derive(Debug, Serialize)]
struct VaultList {
    vaults: Vec<VaultCard>,
    colors: Vec<&'static str>,
    max_name_chars: usize,
    hide_names: bool,
    /// The default vault file exists but is hidden from the shelf (issue #106).
    default_hidden: bool,
}

#[tauri::command]
fn list_vaults(app: tauri::AppHandle) -> Result<VaultList, CmdError> {
    let (reg, def) = edit_registry(&app, |reg, def| Ok((reg.clone(), def.to_path_buf())))?;
    let hide_names = reg.hide_names;
    let vaults = reg
        .vaults
        .iter()
        .map(|e| {
            let s = status_for(Some(e), &e.path, false, false, hide_names);
            VaultCard {
                id: e.id.clone(),
                name: e.name.clone(),
                path: s.path,
                color: e.color.clone(),
                is_default: vault::registry::same_file(&e.path, &def),
                selected: reg.selected.as_deref() == Some(e.id.as_str()),
                exists: s.exists,
                keyfile_required: s.keyfile_required,
                error: s.error,
                can_delete: s.can_delete,
                can_recover: s.can_recover,
            }
        })
        .collect();
    Ok(VaultList {
        vaults,
        colors: VAULT_COLORS.to_vec(),
        max_name_chars: vault::registry::MAX_NAME_CHARS,
        hide_names,
        default_hidden: reg.hide_default && def.is_file(),
    })
}

/// Puts a hidden default vault back on the shelf and selects it (issue #106).
#[tauri::command]
fn restore_default_vault(app: tauri::AppHandle) -> Result<VaultStatus, CmdError> {
    require_locked(&app)?;
    let (entry, hide_names) = edit_registry(&app, |reg, def| {
        if !def.is_file() {
            return Err(CmdError::new(
                "VAULT_MISSING",
                "The default vault file is no longer there, so it cannot be restored.",
            ));
        }
        let e = reg.restore_default(def)?;
        Ok((e, reg.hide_names))
    })?;
    // A Hello session is bound to one vault (windows-hello.md section 7).
    app.state::<vault::hello::HelloState>()
        .evict_unless_vault(&hello_vault_id(&entry.path));
    Ok(status_for(
        Some(&entry),
        &entry.path,
        false,
        false,
        hide_names,
    ))
}

/// Switches the unlock screen to another vault.
#[tauri::command]
fn select_vault(app: tauri::AppHandle, id: String) -> Result<VaultStatus, CmdError> {
    require_locked(&app)?;
    let (entry, hide_names) = edit_registry(&app, |reg, _| {
        reg.select(&id)?;
        Ok((
            reg.get(&id).cloned().expect("just selected"),
            reg.hide_names,
        ))
    })?;
    // A Hello session is bound to one vault (windows-hello.md section 7).
    app.state::<vault::hello::HelloState>()
        .evict_unless_vault(&hello_vault_id(&entry.path));
    Ok(status_for(
        Some(&entry),
        &entry.path,
        false,
        false,
        hide_names,
    ))
}

/// Validates a location and name for a new vault before the user sets a
/// password. Returns the final path (`.shush` added when missing).
#[tauri::command]
fn check_new_vault(app: tauri::AppHandle, path: String, name: String) -> Result<String, CmdError> {
    edit_registry(&app, |reg, _| {
        let (p, _) = reg.check_new(Path::new(&path), &name)?;
        Ok(p.display().to_string())
    })
}

/// Adds an existing `.shush` file (another folder, a USB drive) to the list
/// and selects it. Only a readable vault header is accepted.
#[tauri::command]
async fn add_existing_vault(
    app: tauri::AppHandle,
    path: String,
    name: String,
    color: Option<String>,
) -> Result<VaultStatus, CmdError> {
    require_locked(&app)?;
    blocking(move || {
        let p = PathBuf::from(&path);
        vault::read_header(&p)?;
        let (entry, hide_names) = edit_registry(&app, |reg, def| {
            if def.is_file() && vault::registry::same_file(&p, def) {
                reg.hide_default = false;
            }
            let entry = reg.add(p.clone(), &name, color.as_deref())?;
            Ok((entry, reg.hide_names))
        })?;
        Ok(status_for(
            Some(&entry),
            &entry.path,
            false,
            false,
            hide_names,
        ))
    })
    .await
}

/// Renames or recolours a vault. Only the list changes; the file does not.
#[tauri::command]
fn update_vault(
    app: tauri::AppHandle,
    id: String,
    name: String,
    color: String,
) -> Result<(), CmdError> {
    edit_registry(&app, |reg, _| Ok(reg.update(&id, &name, &color)?))
}

/// Removes a vault from the list without touching its file.
#[tauri::command]
fn forget_vault(app: tauri::AppHandle, id: String) -> Result<(), CmdError> {
    require_locked(&app)?;
    let forgotten = edit_registry(&app, |reg, _| {
        Ok(reg
            .get(&id)
            .ok_or(RegistryError::UnknownVault)?
            .path
            .clone())
    })?;
    edit_registry(&app, |reg, def| {
        let e = reg.get(&id).ok_or(RegistryError::UnknownVault)?;
        let is_default = def.is_file() && vault::registry::same_file(&e.path, def);
        if is_default {
            if !reg.has_other_reachable_vault(def) {
                return Err(RegistryError::DefaultPinned.into());
            }
            reg.hide_default = true;
        }
        reg.remove(&id)?;
        reg.ensure_safety_net(def);
        Ok(())
    })?;
    app.state::<vault::hello::HelloState>()
        .evict_vault(&hello_vault_id(&forgotten));
    app.state::<std::sync::Mutex<DeleteThrottle>>()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .succeed(&id);
    Ok(())
}

/// Toggles or sets whether vault names and paths are hidden on the lock screen.
#[tauri::command]
fn set_hide_vault_names(app: tauri::AppHandle, hide: bool) -> Result<VaultStatus, CmdError> {
    require_locked(&app)?;
    let (entry, path) = edit_registry(&app, |reg, def| {
        reg.hide_names = hide;
        let (entry, path) = match reg.selected_entry() {
            Some(e) => (Some(e.clone()), e.path.clone()),
            None => (None, def.to_path_buf()),
        };
        Ok((entry, path))
    })?;
    Ok(status_for(entry.as_ref(), &path, false, false, hide))
}

/// Deletes a vault: its file, backup generation, temp file and attachments
/// go to the Recycle Bin. Guarded against accidents and pranks:
///
/// - only while every vault is locked;
/// - the vault's name must be typed exactly;
/// - the master password (and keyfile, if the vault uses one) must actually
///   decrypt the vault: a full Argon2id unlock, not a header check;
/// - wrong passwords are throttled with a doubling wait;
/// - only the vault's own known files are touched, and only after the file
///   has been verified as a shush vault;
/// - nothing is destroyed outright: Windows asks first if the drive has no
///   Recycle Bin.
fn authenticate_for_delete_blocking(
    path: &Path,
    password: &[u8],
    keyfile_path: Option<&str>,
) -> Result<(), CmdError> {
    let bak = vault::container::sibling(path, "bak");
    match vault::check_structure_file(path) {
        Ok(()) => match unlock_blocking(path, password, keyfile_path) {
            Ok(v) => drop(v),
            // Bit rot in the payload: the credentials were proven by the
            // header, so the intact `.bak` may stand in (issue #362).
            Err(e) if e.code == "VAULT_TAMPERED" && vault::recover::backup_intact(path) => {
                drop(unlock_blocking(&bak, password, keyfile_path)?);
            }
            Err(e) => return Err(e),
        },
        // A truncated or broken file: its `.bak` stands in. Anything else
        // (a newer format, a busy file) keeps its own error.
        Err(e) if vault::recover::is_damage(&e) && vault::recover::backup_intact(path) => {
            drop(unlock_blocking(&bak, password, keyfile_path)?);
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn delete_vault_files_blocking(path: &Path) -> Result<(), CmdError> {
    let files: Vec<PathBuf> = vault::registry::vault_files(path)
        .into_iter()
        .filter(|p| p.exists())
        .collect();
    let refs: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
    os::recycle::recycle(&refs).map_err(|e| match e {
        os::recycle::RecycleError::Cancelled => {
            CmdError::new("DELETE_CANCELLED", "Deletion cancelled. The vault was kept.")
        }
        os::recycle::RecycleError::Failed(code) => CmdError::new(
            "DELETE_FAILED",
            format!("Windows could not move the vault to the Recycle Bin (error {code}). Is a file open elsewhere?"),
        ),
    })
}

/// Splits a secret-carrying IPC body into its non-secret JSON metadata and
/// `n` secrets (issue #115). Frame, all lengths u32 LE:
/// `[meta_len][meta JSON][secret_len][secret] x n`.
///
/// Each secret is copied into locked memory and the incoming buffer is
/// wiped in place, so no password passes through a serde `String` or stays
/// in Tauri's intermediate heap (same scheme as `unlock`, issue #59). Only
/// raw bodies are accepted: a JSON body would put the password back in a
/// heap string.
fn parse_secret_frame<M: serde::de::DeserializeOwned>(
    body: &tauri::ipc::InvokeBody,
    n: usize,
) -> Result<(M, Vec<os::memory::LockedBytes>), CmdError> {
    let tauri::ipc::InvokeBody::Raw(bytes) = body else {
        return Err(CmdError::new(
            "INVALID_INPUT",
            "Secrets must be sent as a raw binary payload.",
        ));
    };
    let result = split_secret_frame::<M>(bytes.as_slice(), n);
    // SAFETY: `result` owns its data (locked copies and `DeserializeOwned`
    // metadata), and only this command reads its request body.
    #[allow(unsafe_code)] // Caller contract of the wipe; see SAFETY above.
    unsafe {
        os::memory::wipe_ipc_buffer(bytes)
    };
    result
}

fn split_secret_frame<M: serde::de::DeserializeOwned>(
    slice: &[u8],
    n: usize,
) -> Result<(M, Vec<os::memory::LockedBytes>), CmdError> {
    let bad = || CmdError::new("INVALID_INPUT", "Malformed secret payload.");
    let take = |off: &mut usize| -> Result<&[u8], CmdError> {
        let end = off
            .checked_add(4)
            .filter(|e| *e <= slice.len())
            .ok_or_else(bad)?;
        let len = u32::from_le_bytes(slice[*off..end].try_into().unwrap()) as usize;
        let stop = end
            .checked_add(len)
            .filter(|e| *e <= slice.len())
            .ok_or_else(bad)?;
        *off = stop;
        Ok(&slice[end..stop])
    };
    let mut off = 0usize;
    let meta: M = serde_json::from_slice(take(&mut off)?)
        .map_err(|e| CmdError::new("INVALID_INPUT", e.to_string()))?;
    let mut secrets = Vec::with_capacity(n);
    for _ in 0..n {
        secrets.push(os::memory::LockedBytes::from_slice(take(&mut off)?));
    }
    if off != slice.len() {
        return Err(bad());
    }
    Ok((meta, secrets))
}

#[tauri::command]
async fn delete_vault(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<(), CmdError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        id: String,
        keyfile_path: Option<String>,
        confirm_name: String,
    }
    let (meta, mut secrets) = parse_secret_frame::<Meta>(request.body(), 1)?;
    let Meta {
        id,
        keyfile_path,
        confirm_name,
    } = meta;
    let password = secrets.remove(0);
    require_locked(&app)?;
    let entry = edit_registry(&app, |reg, _| {
        Ok(reg.get(&id).cloned().ok_or(RegistryError::UnknownVault)?)
    })?;
    if confirm_name.trim() != entry.name {
        return Err(CmdError::new(
            "CONFIRM_MISMATCH",
            "Type the vault's name exactly as shown to confirm.",
        ));
    }
    let (dir, _) = vault_home(&app)?;
    let throttle = app.state::<std::sync::Mutex<DeleteThrottle>>();
    let wait = {
        let mut t = throttle.lock().unwrap_or_else(|e| e.into_inner());
        t.set_dir_if_none(&dir);
        t.wait_secs(&id)
    };
    if let Some(s) = wait {
        return Err(wait_error(s));
    }

    blocking(move || {
        let path = entry.path.clone();
        let throttle = app.state::<std::sync::Mutex<DeleteThrottle>>();
        match authenticate_for_delete_blocking(&path, password.as_slice(), keyfile_path.as_deref())
        {
            Ok(()) => {
                throttle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .succeed(&id);
            }
            Err(e) if e.code == "WRONG_CREDENTIALS" => {
                let wait = throttle.lock().unwrap_or_else(|e| e.into_inner()).fail(&id);
                return Err(match wait {
                    Some(s) => CmdError::new(
                        "WRONG_CREDENTIALS",
                        format!(
                            "Wrong master password or keyfile. Try again in {}.",
                            human_secs(s)
                        ),
                    ),
                    None => e,
                });
            }
            Err(e) => return Err(e),
        }
        // Someone may have unlocked during the slow KDF.
        require_locked(&app)?;

        // The id canonicalizes the path, so take it while the file still exists.
        let hello_id = hello_vault_id(&path);
        delete_vault_files_blocking(&path)?;
        app.state::<vault::hello::HelloState>()
            .evict_vault(&hello_id);
        edit_registry(&app, |reg, def| {
            reg.remove(&id)?;
            reg.ensure_safety_net(def);
            Ok(())
        })
    })
    .await
}

/// Replaces a damaged vault file with its `.bak` (issue #170).
///
/// Only offered when the main file is unreadable but `.bak` is not. The
/// credentials must fully decrypt `.bak` first; the damaged file is renamed
/// to `vault.shush.corrupt-<UTC>`, never deleted. The UI then unlocks
/// normally, whose refresh re-seals the file (the #8 invariant).
#[tauri::command]
async fn recover_vault_from_backup(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<(), CmdError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        id: String,
        keyfile_path: Option<String>,
    }
    let (Meta { id, keyfile_path }, mut secrets) = parse_secret_frame::<Meta>(request.body(), 1)?;
    let password = secrets.remove(0);
    require_locked(&app)?;
    let entry = edit_registry(&app, |reg, _| {
        Ok(reg.get(&id).cloned().ok_or(RegistryError::UnknownVault)?)
    })?;
    blocking(move || {
        let digest = keyfile_path
            .as_deref()
            .map(|p| crypto::keyfile::digest_file(Path::new(p)).map_err(keyfile_error))
            .transpose()?;
        let lock = vault::lock::VaultLock::try_acquire(&entry.path)?;
        if lock.is_none() {
            return Err(VaultError::Io(std::io::ErrorKind::PermissionDenied).into());
        }
        vault::recover::recover_from_backup(
            &entry.path,
            // Bit rot in the payload (issue #362): only these credentials,
            // which open the header, can say the payload alone is broken.
            // Wrong credentials are reported as such, not as "not damaged".
            |main| -> Result<bool, CmdError> {
                match OpenVault::unlock(main, password.as_slice(), digest.as_ref()) {
                    Ok(_) => Ok(false),
                    Err(VaultError::Crypto(CryptoError::AuthenticationFailed)) => Ok(true),
                    Err(e) => Err(e.into()),
                }
            },
            |bytes| -> Result<(), CmdError> {
                OpenVault::unlock(bytes, password.as_slice(), digest.as_ref()).map(drop)?;
                // Someone may have unlocked during the slow KDF.
                require_locked(&app)
            },
        )?;
        Ok(())
    })
    .await
}

/// Opens Windows Explorer to reveal the vault file (or its containing folder).
#[tauri::command]
fn show_in_explorer(app: tauri::AppHandle, id: String) -> Result<(), CmdError> {
    let (reg, def) = edit_registry(&app, |reg, def| Ok((reg.clone(), def.to_path_buf())))?;
    let path = if let Some(e) = reg.get(&id) {
        e.path.clone()
    } else if def.exists() {
        def
    } else {
        return Err(RegistryError::UnknownVault.into());
    };

    reveal_path_in_explorer(&path)
}

fn reveal_path_in_explorer(path: &Path) -> Result<(), CmdError> {
    #[cfg(windows)]
    {
        use std::process::Command;
        if path.exists() {
            Command::new("explorer")
                .arg(format!("/select,{}", path.display()))
                .spawn()
                .map_err(|e| {
                    CmdError::new("EXPLORER_ERROR", format!("Could not open Explorer: {e}"))
                })?;
        } else if let Some(parent) = path.parent().filter(|p| p.exists()) {
            Command::new("explorer")
                .arg(parent.display().to_string())
                .spawn()
                .map_err(|e| {
                    CmdError::new("EXPLORER_ERROR", format!("Could not open Explorer: {e}"))
                })?;
        } else {
            return Err(CmdError::new(
                "PATH_NOT_FOUND",
                "Neither the vault file nor its folder could be found on disk.",
            ));
        }
    }
    #[cfg(not(windows))]
    {
        if !path.exists() && !path.parent().map_or(false, |p| p.exists()) {
            return Err(CmdError::new(
                "PATH_NOT_FOUND",
                "Neither the vault file nor its folder could be found on disk.",
            ));
        }
    }
    Ok(())
}

fn human_secs(s: u64) -> String {
    if s < 90 {
        format!("{s} seconds")
    } else {
        format!("{} minutes", s.div_ceil(60))
    }
}

fn wait_error(s: u64) -> CmdError {
    CmdError::new(
        "DELETE_COOLDOWN",
        format!("Too many wrong passwords. Try again in {}.", human_secs(s)),
    )
}

/// Non-secret facts about a candidate keyfile. The digest itself never
/// crosses the IPC boundary.
#[derive(Debug, Serialize)]
struct KeyfileInfo {
    file_name: String,
    size_bytes: u64,
    /// `true` for a shush-generated keyfile with a verified checksum; `false`
    /// for an arbitrary file, where any changed byte locks the vault.
    generated: bool,
}

fn inspect_keyfile_blocking(path: &Path) -> Result<KeyfileInfo, CmdError> {
    let meta =
        std::fs::metadata(path).map_err(|e| keyfile_error(CryptoError::KeyfileIo(e.kind())))?;
    if meta.is_dir() {
        return Err(CmdError::new(
            "KEYFILE_IS_DIRECTORY",
            "That is a folder, not a keyfile.",
        ));
    }
    // Hash it now so unreadable/empty files are rejected at selection time,
    // not after a slow KDF run. The digest is wiped on drop.
    let _digest = crypto::keyfile::digest_file(path).map_err(keyfile_error)?;
    let kind = crypto::keyfile::inspect_file(path).map_err(keyfile_error)?;
    Ok(KeyfileInfo {
        generated: kind == crypto::keyfile::KeyfileKind::Generated,
        file_name: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        size_bytes: meta.len(),
    })
}

fn keyfile_error(e: CryptoError) -> CmdError {
    use std::io::ErrorKind;
    match e {
        CryptoError::EmptyKeyfile => CmdError::new("KEYFILE_EMPTY", "Keyfile is empty."),
        CryptoError::KeyfileCorrupt => CmdError::new(
            "KEYFILE_CORRUPT",
            "This keyfile is damaged (its checksum does not match). Use an intact copy of the keyfile.",
        ),
        CryptoError::KeyfileIo(ErrorKind::NotFound) => CmdError::new(
            "KEYFILE_NOT_FOUND",
            "Keyfile not found. Is the USB drive connected?",
        ),
        CryptoError::KeyfileIo(ErrorKind::AlreadyExists) => CmdError::new(
            "KEYFILE_EXISTS",
            "A file with that name already exists. Choose a new name for the keyfile.",
        ),
        CryptoError::KeyfileIo(ErrorKind::PermissionDenied) => {
            CmdError::new("KEYFILE_ACCESS_DENIED", "Access to the keyfile was denied.")
        }
        other => CmdError::new("KEYFILE_UNREADABLE", other.to_string()),
    }
}

/// Runs blocking work (KDF, file I/O) off the async runtime.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, CmdError> + Send + 'static,
) -> Result<T, CmdError> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| CmdError::new("INTERNAL", e.to_string()))?
}

#[tauri::command]
async fn inspect_keyfile(path: String) -> Result<KeyfileInfo, CmdError> {
    blocking(move || inspect_keyfile_blocking(Path::new(&path))).await
}

/// Summary of an unlocked vault. Counts only; never item contents.
#[derive(Debug, Serialize)]
struct VaultSummary {
    path: String,
    cipher: CipherInfo,
    kdf: KdfParams,
    keyfile_required: bool,
    item_count: usize,
    folder_count: usize,
    read_only: bool,
}

fn summary(path: &Path, v: &OpenVault, read_only: bool) -> VaultSummary {
    let h: &Header = v.header();
    VaultSummary {
        path: path.display().to_string(),
        cipher: cipher_info(h.suite),
        kdf: h.kdf,
        keyfile_required: h.keyfile_required,
        item_count: v.data().items.len(),
        folder_count: v.data().folders.len(),
        read_only,
    }
}

/// How the user wants to use a keyfile for a new vault.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum KeyfileChoice {
    /// Password only.
    None,
    /// Use an existing file.
    Existing { path: String },
    /// Generate 32 random bytes into a new file.
    Generate { path: String },
}

#[cfg(test)]
fn create_vault_blocking(
    vault_file: &Path,
    password: &[u8],
    keyfile: &KeyfileChoice,
    cipher_id: u8,
    kdf: KdfParams,
) -> Result<OpenVault, CmdError> {
    create_vault_with_recovery_blocking(vault_file, password, keyfile, cipher_id, kdf, None)
}

fn create_vault_with_recovery_blocking(
    vault_file: &Path,
    password: &[u8],
    keyfile: &KeyfileChoice,
    cipher_id: u8,
    kdf: KdfParams,
    recovery: Option<&crypto::RecoveryCode>,
) -> Result<OpenVault, CmdError> {
    let suite = CipherSuite::from_id(cipher_id).map_err(VaultError::from)?;
    if !kdf.meets_policy() {
        return Err(CmdError::new(
            "WEAK_KDF",
            "Key derivation parameters are below the safety floor.",
        ));
    }
    let normalized = crypto::kdf::normalize_password(password).map_err(VaultError::from)?;
    if normalized.chars().count() < MIN_PASSWORD_CHARS {
        return Err(CmdError::new(
            "WEAK_PASSWORD",
            format!("Use a master password of at least {MIN_PASSWORD_CHARS} characters."),
        ));
    }
    if vault_file.exists() {
        return Err(VaultError::AlreadyExists.into());
    }

    let mut generated: Option<PathBuf> = None;
    let digest: Option<KeyfileDigest> = match keyfile {
        KeyfileChoice::None => None,
        KeyfileChoice::Existing { path } => {
            Some(crypto::keyfile::digest_file(Path::new(path)).map_err(keyfile_error)?)
        }
        KeyfileChoice::Generate { path } => {
            let p = PathBuf::from(path);
            let d = crypto::keyfile::create_keyfile(&p).map_err(keyfile_error)?;
            generated = Some(p);
            Some(d)
        }
    };

    let result = vault::create_vault_file_with_recovery(
        vault_file,
        password,
        digest.as_ref(),
        CreateOptions { suite, kdf },
        recovery,
    );
    if result.is_err() {
        // A freshly generated keyfile for a vault that was never written is
        // useless and confusing; remove it.
        if let Some(p) = generated {
            let _ = std::fs::remove_file(p);
        }
    }
    Ok(result?)
}

/// Where and under which name to create an additional vault.
#[derive(Debug, Clone, Deserialize)]
struct NewVaultTarget {
    path: String,
    name: String,
    color: Option<String>,
}

/// The new vault's summary, plus the recovery code when one was asked for.
/// The code is shown once by the screen that asked; nothing stores it
/// (issue #243).
#[derive(Serialize)]
struct CreateResult {
    #[serde(flatten)]
    summary: VaultSummary,
    recovery_code: Option<String>,
}

impl std::fmt::Debug for CreateResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateResult")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

#[tauri::command]
async fn create_vault(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<CreateResult, CmdError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        keyfile: KeyfileChoice,
        cipher_id: u8,
        target: Option<NewVaultTarget>,
        /// Issue a recovery code for the keyfile (needs a keyfile).
        #[serde(default)]
        recovery_code: bool,
    }
    // The password arrives as raw bytes, copied to locked memory and the IPC
    // buffer wiped at once (issues #6, #115).
    let (meta, mut secrets) = parse_secret_frame::<Meta>(request.body(), 1)?;
    let Meta {
        keyfile,
        cipher_id,
        target,
        recovery_code,
    } = meta;
    let password = secrets.remove(0);
    require_locked(&app)?;
    // A chosen location is validated now; without one, this is the first-run
    // vault at the selected (default) location.
    let (path, name) = match &target {
        Some(t) => edit_registry(&app, |reg, _| {
            Ok(reg.check_new(Path::new(&t.path), &t.name)?)
        })?,
        None => {
            let (entry, path) = selected_vault(&app)?;
            (path, entry.map(|e| e.name).unwrap_or_default())
        }
    };
    let color = target.as_ref().and_then(|t| t.color.clone());
    blocking(move || {
        let state = app.state::<VaultState>();
        let ticket = state.begin_unlock();
        let lock = vault::lock::VaultLock::acquire(&path)?;
        let code = recovery_code
            .then(crypto::RecoveryCode::generate)
            .transpose()
            .map_err(VaultError::from)?;
        let vault = create_vault_with_recovery_blocking(
            &path,
            password.as_slice(),
            &keyfile,
            cipher_id,
            KdfParams::default(),
            code.as_ref(),
        )?;
        // List the new vault (first run: the default one) and select it.
        edit_registry(&app, |reg, def| {
            if let Some(e) = reg.find_path(&path) {
                let id = e.id.clone();
                reg.select(&id)?;
            } else {
                let is_default = vault::registry::same_file(&path, def);
                if is_default {
                    reg.hide_default = false;
                }
                let name = if name.is_empty() {
                    reg.unique_name("Personal")
                } else {
                    name
                };
                let color = color.as_deref().or(is_default.then_some(VAULT_COLORS[0]));
                reg.add(path.clone(), &name, color)?;
            }
            Ok(())
        })?;
        // A new vault is selected: no Hello session carries over (windows-hello.md section 7).
        app.state::<vault::hello::HelloState>()
            .evict(vault::hello::EvictReason::VaultChanged);
        let s = summary(&path, &vault, false);
        state
            .finish_unlock(
                ticket,
                Unlocked {
                    path,
                    vault,
                    lock: Some(lock),
                    read_only: false,
                },
            )
            .map_err(|_| {
                CmdError::new("LOCKED_DURING_UNLOCK", "Vault was locked while opening.")
            })?;
        Ok(CreateResult {
            summary: s,
            recovery_code: code.map(|c| c.display().to_string()),
        })
    })
    .await
}

fn unlock_blocking(
    path: &Path,
    password: &[u8],
    keyfile_path: Option<&str>,
) -> Result<OpenVault, CmdError> {
    let digest = keyfile_path
        .map(|p| crypto::keyfile::digest_file(Path::new(p)).map_err(keyfile_error))
        .transpose()?;
    let bytes = vault::read_vault_file(path)?;
    Ok(OpenVault::unlock(&bytes, password, digest.as_ref())?)
}

struct ParsedUnlockRequest {
    password: os::memory::LockedBytes,
    keyfile_path: Option<String>,
    vault_id: Option<String>,
}

fn split_unlock_frame(slice: &[u8]) -> Result<ParsedUnlockRequest, CmdError> {
    if slice.is_empty() {
        return Err(CmdError::new("INVALID_INPUT", "Unlock payload is empty."));
    }
    let flags = slice[0];
    let mut off = 1;

    let vault_id = if (flags & 1) != 0 {
        if slice.len() < off + 2 {
            return Err(CmdError::new(
                "INVALID_INPUT",
                "Truncated vault_id in unlock payload.",
            ));
        }
        let len = u16::from_le_bytes([slice[off], slice[off + 1]]) as usize;
        off += 2;
        if slice.len() < off + len {
            return Err(CmdError::new(
                "INVALID_INPUT",
                "Truncated vault_id string in unlock payload.",
            ));
        }
        let s = std::str::from_utf8(&slice[off..off + len])
            .map_err(|_| CmdError::new("INVALID_INPUT", "Invalid UTF-8 in vault_id."))?
            .to_string();
        off += len;
        Some(s)
    } else {
        None
    };

    let keyfile_path = if (flags & 2) != 0 {
        if slice.len() < off + 2 {
            return Err(CmdError::new(
                "INVALID_INPUT",
                "Truncated keyfile_path in unlock payload.",
            ));
        }
        let len = u16::from_le_bytes([slice[off], slice[off + 1]]) as usize;
        off += 2;
        if slice.len() < off + len {
            return Err(CmdError::new(
                "INVALID_INPUT",
                "Truncated keyfile_path string in unlock payload.",
            ));
        }
        let s = std::str::from_utf8(&slice[off..off + len])
            .map_err(|_| CmdError::new("INVALID_INPUT", "Invalid UTF-8 in keyfile_path."))?
            .to_string();
        off += len;
        Some(s)
    } else {
        None
    };

    let pw_slice = &slice[off..];
    let password = os::memory::LockedBytes::from_slice(pw_slice);

    Ok(ParsedUnlockRequest {
        password,
        keyfile_path,
        vault_id,
    })
}

fn parse_unlock_request(body: &tauri::ipc::InvokeBody) -> Result<ParsedUnlockRequest, CmdError> {
    match body {
        tauri::ipc::InvokeBody::Raw(bytes) => {
            let result = split_unlock_frame(bytes.as_slice());
            // Wiped on every outcome, so a rejected frame leaves no password
            // behind either (issue #59).
            // SAFETY: `result` owns its data, and only this command reads its
            // request body.
            #[allow(unsafe_code)] // Caller contract of the wipe; see SAFETY above.
            unsafe {
                os::memory::wipe_ipc_buffer(bytes)
            };
            result
        }
        tauri::ipc::InvokeBody::Json(val) => {
            #[derive(serde::Deserialize)]
            struct JsonUnlock {
                password: String,
                keyfile_path: Option<String>,
                vault_id: Option<String>,
            }
            let parsed: JsonUnlock = serde_json::from_value(val.clone())
                .map_err(|e| CmdError::new("INVALID_INPUT", e.to_string()))?;
            let password = os::memory::LockedBytes::from_slice(parsed.password.as_bytes());
            Ok(ParsedUnlockRequest {
                password,
                keyfile_path: parsed.keyfile_path,
                vault_id: parsed.vault_id,
            })
        }
    }
}

#[tauri::command]
async fn unlock(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<VaultSummary, CmdError> {
    let parsed = parse_unlock_request(request.body())?;
    let password = parsed.password;
    let keyfile_path = parsed.keyfile_path;
    let vault_id = parsed.vault_id;

    // The UI names the vault it shows, so a switch in another window can
    // never make this unlock a different vault than the one on screen.
    let path = match vault_id {
        Some(id) => edit_registry(&app, |reg, _| {
            let p = reg
                .get(&id)
                .ok_or(RegistryError::UnknownVault)?
                .path
                .clone();
            reg.select(&id)?;
            Ok(p)
        })?,
        None => selected_vault(&app)?.1,
    };
    // Selecting another vault here is a vault switch (windows-hello.md section 7).
    app.state::<vault::hello::HelloState>()
        .evict_unless_vault(&hello_vault_id(&path));
    blocking(move || {
        unlock_into_state(&app, path, |p| {
            unlock_blocking(p, &password, keyfile_path.as_deref())
        })
    })
    .await
}

/// Opens the vault at `path` with `open` (a password unlock or a recovery
/// unlock, issue #243) and makes it the unlocked vault. The steps after the
/// credentials are checked are the same for both.
fn unlock_into_state(
    app: &tauri::AppHandle,
    path: PathBuf,
    open: impl FnOnce(&Path) -> Result<OpenVault, CmdError>,
) -> Result<VaultSummary, CmdError> {
    let s = install_unlocked(app, path.clone(), |p| {
        let v = open(p)?;
        // The password opened a slot: drop any session now, before the vault is
        // installed, so a later step that fails cannot leave a session armed for
        // another slot of this file (#358). Re-armed below if Hello is on.
        app.state::<vault::hello::HelloState>()
            .evict_for_password_unlock();
        Ok(v)
    })?;
    // Best effort: a cancelled Hello prompt only means no quick unlock.
    hello_arm_after_password_unlock(app, &path);
    Ok(s)
}

/// The steps every unlock shares: ticket, lock or read-only mode, open,
/// refresh, orphan gc, install. Does not arm Hello (a Hello unlock must not).
fn install_unlocked(
    app: &tauri::AppHandle,
    path: PathBuf,
    open: impl FnOnce(&Path) -> Result<OpenVault, CmdError>,
) -> Result<VaultSummary, CmdError> {
    let state = app.state::<VaultState>();
    let ticket = state.begin_unlock();
    // Taken before reading the file, so the snapshot we load cannot be
    // replaced by another process while we hold it (issue #9).
    // If the lock cannot be taken because the location or media is
    // read-only or access is denied (not a sharing violation), unlock in
    // read-only mode without a lock (issue #48).
    let (lock, read_only) = {
        let file_ro = std::fs::metadata(&path)
            .map(|m| m.permissions().readonly())
            .unwrap_or(false);
        if file_ro {
            (None, true)
        } else {
            match vault::lock::VaultLock::try_acquire(&path)? {
                Some(lock) => (Some(lock), false),
                None => (None, true),
            }
        }
    };
    let mut vault = open(&path)?;
    // Re-seal a v3 vault so `.bak` and the file differ only in the slot
    // opened last (issue #8). Best effort: read-only media still unlock.
    // A failed refresh leaves `.bak` unrotated; it may still reference
    // blobs the current data does not (kept after a rekey, issue #325).
    let mut bak_current = true;
    if !read_only && vault.is_current_format() {
        bak_current = vault.refresh(&path).is_ok();
    }
    // Remove attachment blobs left behind by an interrupted add/delete.
    if !read_only && bak_current {
        vault::attachments::gc_orphans(&path, vault.data());
    }
    let s = summary(&path, &vault, read_only);
    state
        .finish_unlock(
            ticket,
            Unlocked {
                path: path.clone(),
                vault,
                lock,
                read_only,
            },
        )
        .map_err(|_| CmdError::new("LOCKED_DURING_UNLOCK", "Vault was locked while opening."))?;
    Ok(s)
}

/// Unlocks with the master password and a recovery code in place of the
/// keyfile (issue #243). Frame secrets: password, recovery code. Two Argon2id
/// runs whatever the outcome; every failure is `WRONG_CREDENTIALS`.
#[tauri::command]
async fn unlock_with_recovery(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<VaultSummary, CmdError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        vault_id: Option<String>,
    }
    let (meta, mut secrets) = parse_secret_frame::<Meta>(request.body(), 2)?;
    let code = secrets.pop().expect("two secrets");
    let password = secrets.pop().expect("two secrets");
    // A malformed code (bad character, wrong length, checksum) is a typing
    // mistake, reported before any KDF runs; it says nothing about a vault.
    let code = crypto::RecoveryCode::parse(
        std::str::from_utf8(code.as_slice())
            .map_err(|_| VaultError::from(CryptoError::InvalidRecoveryCode))?,
    )
    .map_err(VaultError::from)?;
    let path = match meta.vault_id {
        Some(id) => edit_registry(&app, |reg, _| {
            let p = reg
                .get(&id)
                .ok_or(RegistryError::UnknownVault)?
                .path
                .clone();
            reg.select(&id)?;
            Ok(p)
        })?,
        None => selected_vault(&app)?.1,
    };
    app.state::<vault::hello::HelloState>()
        .evict_unless_vault(&hello_vault_id(&path));
    blocking(move || {
        unlock_into_state(&app, path, |p| {
            let bytes = vault::read_vault_file(p)?;
            Ok(OpenVault::recover(&bytes, password.as_slice(), &code)?)
        })
    })
    .await
}

/// Reloads the active vault from disk (issue #49).
///
/// Uses the existing derived keys in memory if salt and KDF are unchanged;
/// otherwise uses the password if credentials changed on disk. The frame
/// always carries one secret; `hasPassword` says whether it is one, because
/// an empty password is not the same as none.
///
/// `keep_orphans` skips deleting unreferenced attachment blobs. The reload
/// after a sync client replaced the file (issue #113) sets it: the client may
/// deliver a newer item's attachment before the vault version that uses it,
/// and deleting it then would sync the deletion back to the other machine.
#[tauri::command]
async fn reload_vault(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<VaultSummary, CmdError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        has_password: bool,
        keyfile_path: Option<String>,
        keep_orphans: bool,
    }
    let (meta, mut secrets) = parse_secret_frame::<Meta>(request.body(), 1)?;
    let Meta {
        has_password,
        keyfile_path,
        keep_orphans,
    } = meta;
    let secret = secrets.remove(0);
    let password = has_password.then_some(secret);
    blocking(move || {
        let digest = keyfile_path
            .as_deref()
            .map(|p| crypto::keyfile::digest_file(Path::new(p)).map_err(keyfile_error))
            .transpose()?;
        let s = app
            .state::<VaultState>()
            .with_mut(|u| {
                let pw_bytes = password.as_ref().map(|p| p.as_slice());
                u.vault.reload(&u.path, pw_bytes, digest.as_ref())?;
                if pw_bytes.is_some() {
                    // Credentials changed on disk: the wrapped sub-keys are stale.
                    app.state::<vault::hello::HelloState>()
                        .evict(vault::hello::EvictReason::KeysChanged);
                }
                // reload() does not save, so an existing `.bak` was not
                // rotated and may reference blobs the reloaded data does not
                // (kept after a rekey, issue #325): leave gc to a later save.
                let bak = vault::container::sibling(&u.path, "bak");
                if !u.read_only && !keep_orphans && !bak.exists() {
                    vault::attachments::gc_orphans(&u.path, u.vault.data());
                }
                Ok(summary(&u.path, &u.vault, u.read_only))
            })
            .unwrap_or_else(|| Err(locked()))?;
        Ok(s)
    })
    .await
}

/// Whether the unlocked vault has a duress password (issue #8).
#[tauri::command]
fn duress_status(app: tauri::AppHandle) -> Result<bool, CmdError> {
    app.state::<VaultState>()
        .with(|u| u.vault.duress_enabled())
        .ok_or_else(locked)
}

/// Whether the unlocked vault file sits inside a known cloud-sync or backup
/// folder, whose version history could reveal that two slots change
/// independently (issue #68).
#[tauri::command]
fn vault_in_sync_folder(app: tauri::AppHandle) -> Result<bool, CmdError> {
    app.state::<VaultState>()
        .with(|u| path_in_sync_folder(&u.path))
        .ok_or_else(locked)
}

fn path_in_sync_folder(path: &Path) -> bool {
    const MARKERS: [&str; 9] = [
        "onedrive",
        "dropbox",
        "google drive",
        "googledrive",
        "icloud",
        "box sync",
        "nextcloud",
        "pcloud",
        "sync.com",
    ];
    path.components().any(|c| {
        let c = c.as_os_str().to_string_lossy().to_lowercase();
        MARKERS.iter().any(|m| c.contains(m))
    })
}

/// Seals an empty decoy vault into the other slot under `password` (and the
/// vault's keyfile, if it has one), replacing any previous decoy. The vault's
/// own current password must be re-entered first: a decoy cannot tell it is
/// one, so this must not be a one-click way to destroy the real vault.
#[tauri::command]
async fn set_duress_password(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<(), CmdError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        keyfile_path: Option<String>,
    }
    let (meta, mut secrets) = parse_secret_frame::<Meta>(request.body(), 2)?;
    let keyfile_path = meta.keyfile_path;
    // Frame order: current password, then the new duress password.
    let password = secrets.pop().expect("two secrets");
    let current_password = secrets.pop().expect("two secrets");
    blocking(move || {
        let normalized =
            crypto::kdf::normalize_password(password.as_slice()).map_err(VaultError::from)?;
        if normalized.chars().count() < MIN_PASSWORD_CHARS {
            return Err(CmdError::new(
                "WEAK_PASSWORD",
                format!("Use a duress password of at least {MIN_PASSWORD_CHARS} characters."),
            ));
        }
        let digest = keyfile_path
            .map(|p| crypto::keyfile::digest_file(Path::new(&p)).map_err(keyfile_error))
            .transpose()?;
        app.state::<VaultState>()
            .with_mut(|u| {
                if u.read_only {
                    return Err(read_only_err());
                }
                let path = u.path.clone();
                Ok(u.vault.set_duress(
                    &path,
                    current_password.as_slice(),
                    password.as_slice(),
                    digest.as_ref(),
                )?)
            })
            .unwrap_or_else(|| Err(locked()))
    })
    .await
}

/// Checks a backup copy of the keyfile (issue #220): re-derives with the
/// re-entered password and the picked file against the slot that is unlocked
/// right now, and returns only whether it matches. Nothing is stored.
#[tauri::command]
async fn verify_keyfile_backup(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<bool, CmdError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        keyfile_path: String,
    }
    let (meta, mut secrets) = parse_secret_frame::<Meta>(request.body(), 1)?;
    let password = secrets.pop().expect("one secret");
    blocking(move || {
        // Locked check first, so a locked vault never reads the file.
        let header = app
            .state::<VaultState>()
            .with(|u| u.vault.keyfile_check_header())
            .ok_or_else(locked)??;
        let digest =
            crypto::keyfile::digest_file(Path::new(&meta.keyfile_path)).map_err(keyfile_error)?;
        // Argon2id runs outside the vault-state lock (state.rs), so lock,
        // idle and suspend never wait for it.
        let master = vault::derive_keyfile_check(&header, password.as_slice(), &digest)?;
        app.state::<VaultState>()
            .with(|u| u.vault.keyfile_check_matches(&header, &master))
            .ok_or_else(locked)
    })
    .await
}

/// Destroys the decoy vault (its slot becomes random bytes again).
#[tauri::command]
async fn clear_duress_password(app: tauri::AppHandle) -> Result<(), CmdError> {
    blocking(move || {
        app.state::<VaultState>()
            .with_mut(|u| {
                if u.read_only {
                    return Err(read_only_err());
                }
                let path = u.path.clone();
                Ok(u.vault.clear_duress(&path)?)
            })
            .unwrap_or_else(|| Err(locked()))
    })
    .await
}

/// Result of a rekey: the new summary plus the old backup copies that were
/// asked to go but could not be deleted (issue #331).
#[derive(Serialize)]
struct RekeyResult {
    summary: VaultSummary,
    /// Full paths of copies that still open with the old credentials.
    undeleted_copies: Vec<String>,
    /// A newly issued recovery code, shown once (issue #243).
    recovery_code: Option<String>,
}

// Hand-written so the one-time recovery code never reaches a log.
impl std::fmt::Debug for RekeyResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RekeyResult")
            .field("summary", &self.summary)
            .field("undeleted_copies", &self.undeleted_copies)
            .finish_non_exhaustive()
    }
}

/// What a rekey does with the recovery envelope (issue #243).
#[derive(Debug, Default, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RecoveryAction {
    /// No recovery code (the envelope becomes random bytes).
    #[default]
    None,
    /// Carry the current code over (sent as the third secret).
    Keep,
    /// Issue a new code; the old one stops working.
    New,
}

/// Rekey (issue #149, docs/FORMAT.md "Vault lifecycle"): change the master
/// password, add / remove the keyfile, change the cipher or the KDF parameters.
/// Frame secrets: current password, new password (empty keeps the current one).
#[tauri::command]
async fn rekey_vault(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<RekeyResult, CmdError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        current_keyfile_path: Option<String>,
        new_keyfile: KeyfileChoice,
        cipher_id: u8,
        kdf: KdfParams,
        /// Remove `vault.shush.bak` and the pre-migration copies `vault.shush.v<N>.bak`
        /// (they hold the vault under the old credentials).
        delete_bak: bool,
        /// What happens to the recovery envelope (issue #243).
        #[serde(default)]
        recovery: RecoveryAction,
        /// The keyfile is lost: the current factor is the recovery code (third
        /// secret) in place of the keyfile (issue #336).
        #[serde(default)]
        current_via_recovery: bool,
    }
    // Frame secrets: current password, new password, and the current
    // recovery code (empty unless `recovery` is `keep` or `current_via_recovery`).
    let (meta, mut secrets) = parse_secret_frame::<Meta>(request.body(), 3)?;
    let carried_code = secrets.pop().expect("three secrets");
    let new_password = secrets.pop().expect("three secrets");
    let current_password = secrets.pop().expect("three secrets");
    blocking(move || {
        let suite = CipherSuite::from_id(meta.cipher_id).map_err(VaultError::from)?;
        let mut current_digest = if meta.current_via_recovery {
            None
        } else {
            meta.current_keyfile_path
                .as_deref()
                .map(|p| crypto::keyfile::digest_file(Path::new(p)).map_err(keyfile_error))
                .transpose()?
        };
        // The vault is opened with a keyfile: a file, or `K` unsealed from the
        // envelope further down.
        let have_current_keyfile = current_digest.is_some() || meta.current_via_recovery;
        // The current recovery code is parsed first (typos are reported before
        // any KDF). It carries over for `keep` and stands in for the lost
        // keyfile with `current_via_recovery`. A new code is generated here
        // and shown once.
        let current_code = if meta.recovery == RecoveryAction::Keep || meta.current_via_recovery {
            Some(
                crypto::RecoveryCode::parse(
                    std::str::from_utf8(carried_code.as_slice())
                        .map_err(|_| VaultError::from(CryptoError::InvalidRecoveryCode))?,
                )
                .map_err(VaultError::from)?,
            )
        } else {
            None
        };
        let carried = match meta.recovery {
            RecoveryAction::Keep => current_code.as_ref(),
            _ => None,
        };
        let issued = match meta.recovery {
            RecoveryAction::New => {
                Some(crypto::RecoveryCode::generate().map_err(VaultError::from)?)
            }
            _ => None,
        };
        let choice = match (carried, &issued) {
            (Some(c), _) => vault::RecoveryChoice::Keep(c),
            (_, Some(c)) => vault::RecoveryChoice::New(c),
            _ => vault::RecoveryChoice::None,
        };
        let keep_password = new_password.as_slice().is_empty();
        let effective: &[u8] = if keep_password {
            current_password.as_slice()
        } else {
            new_password.as_slice()
        };
        let mut generated: Option<PathBuf> = None;
        let new_digest: Option<KeyfileDigest> = match &meta.new_keyfile {
            KeyfileChoice::None => None,
            KeyfileChoice::Existing { path } => {
                Some(crypto::keyfile::digest_file(Path::new(path)).map_err(keyfile_error)?)
            }
            KeyfileChoice::Generate { path } => {
                let p = PathBuf::from(path);
                let d = crypto::keyfile::create_keyfile(&p).map_err(keyfile_error)?;
                generated = Some(p);
                Some(d)
            }
        };
        let cleanup = |g: &Option<PathBuf>| {
            if let Some(p) = g {
                let _ = std::fs::remove_file(p);
            }
        };
        // Policy checks run before anything is written. A new password meets
        // the same floor as at creation; a kept password must meet it only
        // when the keyfile is being removed (it then protects the vault alone).
        // A vault keeping its parameters is not forced up to the KDF floor.
        let removing_keyfile = have_current_keyfile && new_digest.is_none();
        let checks = (|| -> Result<(), CmdError> {
            let normalized =
                crypto::kdf::normalize_password(effective).map_err(VaultError::from)?;
            if (!keep_password || removing_keyfile)
                && normalized.chars().count() < MIN_PASSWORD_CHARS
            {
                return Err(CmdError::new(
                    "WEAK_PASSWORD",
                    format!("Use a master password of at least {MIN_PASSWORD_CHARS} characters."),
                ));
            }
            Ok(())
        })();
        if let Err(e) = checks {
            cleanup(&generated);
            return Err(e);
        }
        // Read-only and policy refusals first, then the two Argon2id runs
        // outside the vault-state lock (lock / auto-lock never wait for them),
        // then a short critical section that re-checks and commits.
        let target = vault::RekeyTarget {
            password: (!keep_password).then_some(effective),
            keyfile: new_digest.as_ref(),
            suite,
            kdf: meta.kdf,
            recovery: choice,
        };
        let result = (|| {
            let (session, before) = app
                .state::<VaultState>()
                .with_session(|u| {
                    if u.read_only {
                        return Err(read_only_err());
                    }
                    if meta.kdf != u.vault.header().kdf && !meta.kdf.meets_policy() {
                        return Err(CmdError::new(
                            "WEAK_KDF",
                            "Key derivation parameters are below the safety floor.",
                        ));
                    }
                    Ok(u.vault.rekey_header(have_current_keyfile)?)
                })
                .ok_or_else(locked)?;
            let before = before?;
            if let Some(code) = current_code.as_ref().filter(|_| meta.current_via_recovery) {
                // Unseal `K` from the envelope (one Argon2id run, outside the
                // lock). A wrong password or code, a random envelope or a v3
                // file all fail here; `rekey_with` still checks the result
                // against this session's own keys.
                current_digest = Some(vault::envelope::open(
                    &before,
                    current_password.as_slice(),
                    code,
                )?);
            }
            let derived = vault::derive_rekey(
                &before,
                current_password.as_slice(),
                current_digest.as_ref(),
                &target,
            )?;
            // Commit only into the session that started the rekey: a lock and
            // re-unlock meanwhile would send the new recovery code and the
            // undeleted-copies warning to an unmounted card (issue #348).
            app.state::<VaultState>()
                .with_mut_in(session, |u| {
                    if u.read_only {
                        return Err(read_only_err());
                    }
                    let path = u.path.clone();
                    let undeleted = u.vault.rekey_with(&path, derived, meta.delete_bak)?;
                    Ok(RekeyResult {
                        summary: summary(&path, &u.vault, u.read_only),
                        undeleted_copies: undeleted
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect(),
                        recovery_code: issued.as_ref().map(|c| c.display().to_string()),
                    })
                })
                .map_err(|_| {
                    CmdError::new(
                        "LOCKED_DURING_UNLOCK",
                        "Vault was locked while changing credentials; nothing was changed.",
                    )
                })?
                .unwrap_or_else(|| Err(locked()))
        })();
        match &result {
            Ok(_) => {
                // The wrapped Hello sub-keys belong to the old credentials.
                app.state::<vault::hello::HelloState>()
                    .evict(vault::hello::EvictReason::KeysChanged);
            }
            Err(_) => cleanup(&generated),
        }
        result
    })
    .await
}

// ---- Windows Hello quick unlock (issue #66, docs/spec/windows-hello.md) ----------

/// Identity a Hello session is bound to: the vault file path, case-folded.
fn hello_vault_id(path: &Path) -> String {
    let p = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    p.to_string_lossy().to_lowercase()
}

/// SHA-256 of the vault header as it is on disk right now.
fn file_header_hash(path: &Path) -> Result<[u8; 32], CmdError> {
    use std::io::Read;
    let mut head = Vec::with_capacity(vault::container::HEADER_LEN);
    std::fs::File::open(path)
        .and_then(|f| {
            f.take(vault::container::HEADER_LEN as u64)
                .read_to_end(&mut head)
        })
        .map_err(io_err)?;
    Ok(vault::hello::header_hash(&head))
}

fn hello_error(e: vault::hello::HelloError) -> CmdError {
    use vault::hello::HelloError as H;
    let (code, msg) = match e {
        H::NoSession => (
            "HELLO_NO_SESSION",
            "Windows Hello is not active. Use your master password.",
        ),
        H::Prompt => (
            "HELLO_PROMPT",
            "Windows Hello did not confirm. Try again or use your master password.",
        ),
        H::TooManyFailures => (
            "HELLO_TOO_MANY",
            "Windows Hello was dismissed too many times. Use your master password.",
        ),
        H::KeyMissing => (
            "HELLO_KEY_MISSING",
            "The Windows Hello key is gone. Use your master password and turn Hello on again.",
        ),
        H::BadSignature | H::NonDeterministic | H::Crypto => (
            "HELLO_FAILED",
            "Windows Hello could not unlock this vault. Use your master password.",
        ),
        H::HeaderChanged => (
            "HELLO_VAULT_CHANGED",
            "The vault file changed since Hello was set up. Use your master password.",
        ),
        H::Expired => (
            "HELLO_EXPIRED",
            "The Windows Hello session ended. Use your master password.",
        ),
    };
    CmdError::new(code, msg)
}

/// A positive Hello check is cached (a blocking WinRT call, polled by the
/// unlock screen, issue #247). A negative one is not: it may be a transient
/// error or Hello may be set up while the app runs.
fn hello_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if SUPPORTED.get().is_some() {
        return true;
    }
    let ok = os::win_hello::is_supported();
    if ok {
        let _ = SUPPORTED.set(());
    }
    ok
}

/// Arms a Hello session right after a successful password unlock when the
/// vault has Hello turned on (spec section 6). Never after a Hello unlock.
fn hello_arm_after_password_unlock(app: &tauri::AppHandle, path: &Path) {
    let vault_id = hello_vault_id(path);
    // Every password unlock drops the old session: another vault is a switch, and a
    // duress unlock of the same file opens a different slot (spec: the session is
    // bound to the slot opened by password). `after_password_unlock` evicts first
    // and re-arms only when the opened slot has Hello on.
    let state = app.state::<VaultState>();
    let settings = state.with(|u| {
        let s = &u.vault.data().settings;
        (s.enable_windows_hello, s.hello_session_max_hours)
    });
    let keys = match settings {
        Some((true, _)) if hello_supported() => state.with(|u| u.vault.keys().export()),
        _ => None,
    };
    let hh = keys.as_ref().and_then(|_| file_header_hash(path).ok());
    let arm = match (settings, &keys, hh) {
        (Some((_, hours)), Some(k), Some(hh)) => Some((hh, k.as_slice(), hours)),
        _ => None,
    };
    let _ = app
        .state::<vault::hello::HelloState>()
        .after_password_unlock(
            &os::win_hello::WinHelloSigner,
            &vault::hello::SystemClock,
            &vault_id,
            arm,
        );
}

#[derive(Debug, Serialize)]
struct HelloStatus {
    /// Windows Hello can be used on this machine; false hides the setting.
    supported: bool,
    /// For the open vault: Hello is turned on. `None` while locked.
    enabled: Option<bool>,
    /// For the open vault: session length setting in hours. `None` while locked.
    max_hours: Option<u32>,
    /// A session is armed for the selected vault: the unlock screen may show the button.
    armed: bool,
    /// Seconds left on that session.
    seconds_left: Option<u64>,
}

#[tauri::command]
async fn hello_status(app: tauri::AppHandle) -> Result<HelloStatus, CmdError> {
    blocking(move || {
        let hello = app.state::<vault::hello::HelloState>();
        let (_, path) = selected_vault(&app)?;
        let info = hello.info(&vault::hello::SystemClock, &hello_vault_id(&path));
        let open = app.state::<VaultState>().with(|u| {
            let s = &u.vault.data().settings;
            (s.enable_windows_hello, s.hello_session_max_hours)
        });
        Ok(HelloStatus {
            supported: hello_supported(),
            enabled: open.map(|o| o.0),
            max_hours: open.map(|o| o.1),
            armed: info.is_some(),
            seconds_left: info.map(|i| i.seconds_left),
        })
    })
    .await
}

/// Turns Hello on (creates the key pair if no usable one exists) or off (wipes the
/// session; the shared key pair stays). Needs the vault open and writable.
#[tauri::command]
async fn hello_set_enabled(app: tauri::AppHandle, enabled: bool) -> Result<(), CmdError> {
    blocking(move || {
        let hello = app.state::<vault::hello::HelloState>();
        if enabled {
            // Fresh check: the cache cannot see Hello removed while the app runs.
            if !os::win_hello::is_supported() {
                return Err(CmdError::new(
                    "HELLO_UNSUPPORTED",
                    "Windows Hello is not set up on this PC.",
                ));
            }
            os::win_hello::create_key().map_err(|e| match e {
                vault::hello::SignError::Cancelled => hello_error(vault::hello::HelloError::Prompt),
                _ => hello_error(vault::hello::HelloError::Crypto),
            })?;
            // The session is armed at the next password unlock (spec section 6).
            write(&app, |d| {
                d.settings.enable_windows_hello = true;
                Ok(())
            })
        } else {
            hello.evict(vault::hello::EvictReason::HelloOff);
            write(&app, |d| {
                d.settings.enable_windows_hello = false;
                Ok(())
            })?;
            // The key pair is shared by every vault, so it is kept: another vault
            // may still have Hello on (spec section 7).
            Ok(())
        }
    })
    .await
}

/// Sets how long a Hello session may last (1-8 hours; 8 is the hard cap).
#[tauri::command]
fn hello_set_max_hours(app: tauri::AppHandle, hours: u32) -> Result<(), CmdError> {
    write(&app, |d| {
        d.settings.hello_session_max_hours = vault::hello::clamp_hours(hours);
        Ok(())
    })?;
    // A shorter setting applies to the armed session at once.
    app.state::<vault::hello::HelloState>()
        .limit_hours(&vault::hello::SystemClock, hours);
    Ok(())
}

/// Unlocks the selected vault with Windows Hello. Called only from the unlock
/// screen's own button or key (spec section 8).
#[tauri::command]
async fn hello_unlock(
    app: tauri::AppHandle,
    vault_id: Option<String>,
) -> Result<VaultSummary, CmdError> {
    require_locked(&app)?;
    let path = match vault_id {
        Some(id) => edit_registry(&app, |reg, _| {
            let p = reg
                .get(&id)
                .ok_or(RegistryError::UnknownVault)?
                .path
                .clone();
            reg.select(&id)?;
            Ok(p)
        })?,
        None => selected_vault(&app)?.1,
    };
    // Selecting another vault here is a vault switch (windows-hello.md section 7).
    app.state::<vault::hello::HelloState>()
        .evict_unless_vault(&hello_vault_id(&path));
    blocking(move || {
        install_unlocked(&app, path, |path| {
            // The file we check and open is the one we hold the lock on.
            let bytes = vault::read_vault_file(path)?;
            let hh = vault::hello::header_hash(&bytes);
            let keys = app
                .state::<vault::hello::HelloState>()
                .unlock_keys(
                    &os::win_hello::WinHelloSigner,
                    &vault::hello::SystemClock,
                    &hello_vault_id(path),
                    &hh,
                )
                .map_err(hello_error)?;
            Ok(OpenVault::unlock_with_keys(&bytes, keys)?)
        })
    })
    .await
}

/// Lock & forget: locks the vault and wipes the Hello session, so the next
/// unlock needs the master password.
fn lock_and_forget_vault(app: &tauri::AppHandle) {
    app.state::<vault::hello::HelloState>()
        .evict(vault::hello::EvictReason::LockAndForget);
    lock_vault(app);
    os::clipboard::clear_if_ours();
}

#[tauri::command]
fn lock_and_forget(app: tauri::AppHandle) {
    lock_and_forget_vault(&app);
}

/// Locks the vault and everything derived from it: the bridge drops its
/// pairing keys and wipes queued plaintext passwords (issue #52).
fn lock_vault(app: &tauri::AppHandle) {
    // The pairing window and its code never outlive the unlocked vault (lan-sync.md §3, §9).
    app.state::<sync::runtime::SyncRuntime>().cancel();
    app.state::<VaultState>().lock();
    // After the lock: a join that began earlier is aborted here, and one that
    // begins later finds the vault locked in `sync_preflight`.
    app.state::<sync::runtime::SyncRuntime>().abort_join();
    app.state::<bridge::state::BridgeState>()
        .bridge()
        .on_vault_locked();
}

#[tauri::command]
fn lock(app: tauri::AppHandle) {
    lock_vault(&app);
    // Never leave a copied secret behind on the clipboard after locking.
    os::clipboard::clear_if_ours();
}

/// Event sent to the UI when the vault locks without the user clicking Lock.
const EVENT_AUTO_LOCKED: &str = "vault-auto-locked";

/// Event sent to the UI when the unlocked vault file changed on disk (issue #113).
const EVENT_VAULT_DISK_CHANGED: &str = "vault-disk-changed";

/// Polls the unlocked vault file and tells the UI when another program (a
/// cloud sync client, another machine's copy) replaced it. See
/// [`vault::watch`]; each distinct change is announced once.
fn spawn_vault_watcher(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        let mut watch = vault::watch::DiskWatch::default();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            // The 8 h cap holds even while the app sits locked.
            app.state::<vault::hello::HelloState>()
                .sweep(&vault::hello::SystemClock);
            if watch.poll(&app.state::<VaultState>()) == vault::watch::Poll::Changed {
                let _ = app.emit(EVENT_VAULT_DISK_CHANGED, ());
            }
        }
    });
}

/// Automatic lock from a session / power / idle trigger (issue #15).
fn auto_lock(app: &tauri::AppHandle, reason: os::session::LockReason) {
    // Suspend and log-off end the Hello session, bounding what hiberfil.sys or
    // a stolen sleeping laptop carries. Workstation lock and idle keep it
    // (windows-hello.md section 7). Not governed by `auto_lock_on_sleep`.
    if matches!(
        reason,
        os::session::LockReason::Suspend | os::session::LockReason::Logoff
    ) {
        app.state::<vault::hello::HelloState>()
            .evict(vault::hello::EvictReason::Suspend);
    }
    let state = app.state::<VaultState>();
    // Sleep-related triggers honour the vault's `auto_lock_on_sleep` setting;
    // workstation lock, log-off and disconnect always lock.
    let wanted = state
        .with(|u| !reason.is_sleep_related() || u.vault.data().settings.auto_lock_on_sleep)
        .unwrap_or(false); // already locked: nothing to do
    if wanted {
        lock_vault(app);
        os::clipboard::clear_if_ours();
        let _ = app.emit(EVENT_AUTO_LOCKED, reason);
    }
}

#[derive(Debug, Clone, Serialize)]
struct SpotlightOpen {
    /// Cleaned title of the window that was active when the hotkey was pressed.
    context: Option<String>,
}

/// Hotkey handler: show Spotlight (pre-selecting by window context) or hide it.
fn toggle_spotlight(app: &tauri::AppHandle) {
    let Some(w) = app.get_webview_window("spotlight") else {
        return;
    };
    if w.is_visible().unwrap_or(false) {
        let _ = w.hide();
        return;
    }
    // Read the context *before* Spotlight takes focus.
    let context = os::win_context::foreground_title();
    let _ = w.emit(EVENT_SPOTLIGHT_OPEN, SpotlightOpen { context });
    let _ = w.center();
    let _ = w.show();
    let _ = w.set_focus();
}

/// Opens Spotlight from the main window's "Quick search" button.
#[tauri::command]
fn show_spotlight(app: tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("spotlight") {
        if !w.is_visible().unwrap_or(false) {
            toggle_spotlight(&app);
        }
    }
}

#[tauri::command]
fn hide_spotlight(app: tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("spotlight") {
        let _ = w.hide();
    }
}

/// From Spotlight: open the main window (e.g. to unlock).
#[tauri::command]
fn open_main_window(app: tauri::AppHandle) {
    hide_spotlight(app.clone());
    show_main_window(&app);
}

/// Shows, un-minimizes and focuses the main window (tray click, second launch).
pub fn show_main_window(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Event telling the UI that the bridge has something to show (issue #260).
#[cfg(windows)]
const EVENT_BRIDGE_ATTENTION: &str = "bridge-attention";

/// Puts a bridge request in front of the user. A confirmation was just asked
/// for from the browser, so the window takes focus; an idle notice only shows
/// the window and flashes the taskbar. (A window coming out of the tray may be
/// activated by Windows, but not while the user is typing in another app.)
#[cfg(windows)]
pub(crate) fn surface_bridge_attention(app: &tauri::AppHandle, a: bridge::protocol::Attention) {
    use bridge::protocol::Attention;
    let _ = app.emit(EVENT_BRIDGE_ATTENTION, ());
    match a {
        Attention::Confirm => show_main_window(app),
        Attention::IdleRelease => {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.request_user_attention(Some(tauri::UserAttentionType::Informational));
            }
        }
    }
}

/// True for URLs that serve shush's own bundled frontend (issue #20). Release
/// builds load from Tauri's custom protocol (`http://tauri.localhost` on
/// Windows, `tauri://localhost` elsewhere); debug builds also allow the Vite
/// dev server from `tauri.conf.json` (`devUrl`).
fn is_app_url(url: &tauri::Url) -> bool {
    match (url.scheme(), url.host_str()) {
        ("tauri", Some("localhost")) => true,
        ("http" | "https", Some("tauri.localhost")) => url.port().is_none(),
        ("http", Some("localhost")) if cfg!(debug_assertions) => url.port() == Some(1420),
        _ => false,
    }
}

/// The app identifier for debug builds. Keys on `com.shush.vault.debug`, and
/// when a scratch vault path is set, incorporates a normalized hash of that path
/// so independent test runs do not hand off to each other (issue #56).
pub fn debug_app_identifier(vault_path: Option<&Path>) -> String {
    match vault_path {
        Some(p) => {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            p.to_string_lossy()
                .replace('\\', "/")
                .to_lowercase()
                .hash(&mut hasher);
            format!("com.shush.vault.debug-{:016x}", hasher.finish())
        }
        None => "com.shush.vault.debug".to_string(),
    }
}

/// The WebView2 user data directory for the windows. In debug builds, avoids
/// clashing with an installed shush instance (issue #56).
fn webview_data_dir() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    {
        resolve_webview_data_dir(
            std::env::var_os("WEBVIEW2_USER_DATA_FOLDER"),
            std::env::var_os("SHUSH_VAULT_PATH"),
        )
    }
    #[cfg(not(debug_assertions))]
    {
        None
    }
}

/// Computes the debug WebView2 data directory from environment variables:
/// 1. An explicit `WEBVIEW2_USER_DATA_FOLDER` takes precedence.
/// 2. If `SHUSH_VAULT_PATH` is set, WebView2 uses a `webview2` scratch folder
///    alongside the scratch vault.
/// 3. Otherwise returns `None`, falling back to Tauri's local data directory
///    (which uses the debug identifier in debug builds).
#[cfg(any(debug_assertions, test))]
fn resolve_webview_data_dir(
    wv_env: Option<std::ffi::OsString>,
    vault_env: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if let Some(folder) = wv_env {
        return Some(PathBuf::from(folder));
    }
    if let Some(p) = vault_env {
        let p = PathBuf::from(p);
        let dir = p.parent().map(Path::to_path_buf).unwrap_or_default();
        return Some(dir.join("webview2"));
    }
    None
}

/// Builds the windows declared in `tauri.conf.json` (they have `create: false`)
/// with navigation locked to the app and every popup refused: injected script
/// can neither leave the bundle nor open a page that phishes from inside a
/// trusted shush window (issue #20).
fn create_windows(app: &tauri::App) -> tauri::Result<()> {
    let data_dir = webview_data_dir();
    for cfg in &app.config().app.windows {
        let mut builder = tauri::WebviewWindowBuilder::from_config(app.handle(), cfg)?
            .on_navigation(is_app_url)
            .on_new_window(|_url, _features| tauri::webview::NewWindowResponse::Deny);
        if let Some(ref dir) = data_dir {
            let _ = std::fs::create_dir_all(dir);
            builder = builder.data_directory(dir.clone());
        }
        builder.build()?;
    }
    Ok(())
}

fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let open = MenuItem::with_id(app, "open", "Open shush", true, None::<&str>)?;
    let spotlight = MenuItem::with_id(
        app,
        "spotlight",
        format!("Quick search ({SPOTLIGHT_HOTKEY})"),
        true,
        None::<&str>,
    )?;
    let lock_item = MenuItem::with_id(app, "lock", "Lock vault", true, None::<&str>)?;
    let forget_item = MenuItem::with_id(
        app,
        "lock_forget",
        "Lock && forget Windows Hello",
        true,
        Some("Ctrl+Shift+L"),
    )?;
    let quit = MenuItem::with_id(app, "quit", "Quit shush", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[
            &open,
            &spotlight,
            &lock_item,
            &forget_item,
            &PredefinedMenuItem::separator(app)?,
            &quit,
        ],
    )?;

    let mut tray = TrayIconBuilder::with_id("main")
        .tooltip("shush")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main_window(app),
            "spotlight" => toggle_spotlight(app),
            "lock" => {
                lock_vault(app);
                os::clipboard::clear_if_ours();
                let _ = app.emit(EVENT_AUTO_LOCKED, "tray");
            }
            "lock_forget" => {
                lock_and_forget_vault(app);
                let _ = app.emit(EVENT_AUTO_LOCKED, "tray");
            }
            "quit" => {
                lock_vault(app);
                os::clipboard::clear_if_ours();
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

// ---- Items (roadmap Step 4) -------------------------------------------------

/// Read-only access to the unlocked vault data.
fn read<R>(
    app: &tauri::AppHandle,
    f: impl FnOnce(&VaultData) -> Result<R, CmdError>,
) -> Result<R, CmdError> {
    app.state::<VaultState>()
        .with(|u| f(u.vault.data()))
        .unwrap_or_else(|| Err(locked()))
}

fn read_only_err() -> CmdError {
    CmdError::new("READ_ONLY", "This vault is read-only.")
}

/// Transactional mutation: applied, saved crash-safely, then committed.
fn write<R>(
    app: &tauri::AppHandle,
    f: impl FnOnce(&mut VaultData) -> Result<R, CmdError>,
) -> Result<R, CmdError> {
    app.state::<VaultState>()
        .with_mut(|u| {
            if u.read_only {
                return Err(read_only_err());
            }
            let path = u.path.clone();
            u.vault.modify(&path, f)
        })
        .unwrap_or_else(|| Err(locked()))
}

#[tauri::command]
fn list_items(app: tauri::AppHandle) -> Result<Vec<ItemSummary>, CmdError> {
    read(&app, |d| Ok(d.summaries()))
}

#[tauri::command]
fn get_item(app: tauri::AppHandle, id: String) -> Result<ItemDetail, CmdError> {
    read(&app, |d| Ok(d.detail(&id)?))
}

#[tauri::command]
async fn create_item(
    app: tauri::AppHandle,
    kind: ItemKind,
    draft: ItemDraft,
) -> Result<ItemDetail, CmdError> {
    blocking(move || {
        write(&app, |d| {
            let id = d.create_item(kind, &draft)?;
            Ok(d.detail(&id)?)
        })
    })
    .await
}

#[tauri::command]
async fn update_item(
    app: tauri::AppHandle,
    id: String,
    draft: ItemDraft,
) -> Result<ItemDetail, CmdError> {
    blocking(move || {
        write(&app, |d| {
            d.update_item(&id, &draft)?;
            Ok(d.detail(&id)?)
        })
    })
    .await
}

#[tauri::command]
async fn delete_item(app: tauri::AppHandle, id: String) -> Result<(), CmdError> {
    blocking(move || {
        write(&app, |d| Ok(d.delete_item(&id)?))?;
        // The item's attachment blobs are now unreferenced.
        app.state::<VaultState>()
            .with(|u| vault::attachments::gc_orphans(&u.path, u.vault.data()));
        Ok(())
    })
    .await
}

/// Erases a login's password history (issue #19). Returns the updated item.
#[tauri::command]
async fn purge_history(app: tauri::AppHandle, id: String) -> Result<ItemDetail, CmdError> {
    blocking(move || {
        write(&app, |d| {
            d.purge_history(&id)?;
            Ok(d.detail(&id)?)
        })
    })
    .await
}

// ---- Attachments (roadmap Step 4c) ---------------------------------------------

fn guess_mime(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("txt" | "md") => "text/plain",
        Some("json") => "application/json",
        Some("pem" | "crt" | "cer" | "key") => "application/x-pem-file",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

fn io_err(e: std::io::Error) -> CmdError {
    CmdError::new(
        "IO_ERROR",
        format!("Could not access the file ({}).", e.kind()),
    )
}

#[tauri::command]
async fn add_attachment(
    app: tauri::AppHandle,
    item_id: String,
    path: String,
) -> Result<ItemDetail, CmdError> {
    blocking(move || {
        let src = PathBuf::from(&path);
        let meta = std::fs::metadata(&src).map_err(io_err)?;
        if !meta.is_file() {
            return Err(CmdError::new(
                "INVALID_INPUT",
                "Choose a file, not a folder.",
            ));
        }
        if meta.len() > vault::attachments::MAX_ATTACHMENT_BYTES {
            return Err(CmdError::new(
                "TOO_LARGE",
                "Attachments are limited to 10 MB.",
            ));
        }
        let data = Zeroizing::new(std::fs::read(&src).map_err(io_err)?);
        let name = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("file"));
        app.state::<VaultState>()
            .with_mut(|u| {
                if u.read_only {
                    return Err(read_only_err());
                }
                let path = u.path.clone();
                u.vault
                    .add_attachment(&path, &item_id, &name, guess_mime(&src), &data)?;
                Ok(u.vault.data().detail(&item_id)?)
            })
            .unwrap_or_else(|| Err(locked()))
    })
    .await
}

/// Decrypts an attachment to a file the user chose (explicit export).
#[tauri::command]
async fn save_attachment(
    app: tauri::AppHandle,
    attachment_id: String,
    dest: String,
) -> Result<(), CmdError> {
    blocking(move || {
        let bytes = app
            .state::<VaultState>()
            .with(|u| u.vault.read_attachment(&u.path, &attachment_id))
            .unwrap_or(Err(VaultError::NotFound))?;
        std::fs::write(&dest, bytes.as_slice()).map_err(io_err)
    })
    .await
}

#[tauri::command]
async fn delete_attachment(
    app: tauri::AppHandle,
    item_id: String,
    attachment_id: String,
) -> Result<ItemDetail, CmdError> {
    blocking(move || {
        app.state::<VaultState>()
            .with_mut(|u| {
                if u.read_only {
                    return Err(read_only_err());
                }
                let path = u.path.clone();
                u.vault.delete_attachment(&path, &item_id, &attachment_id)?;
                Ok(u.vault.data().detail(&item_id)?)
            })
            .unwrap_or_else(|| Err(locked()))
    })
    .await
}

#[tauri::command]
async fn set_favorite(app: tauri::AppHandle, id: String, favorite: bool) -> Result<(), CmdError> {
    blocking(move || write(&app, |d| Ok(d.set_favorite(&id, favorite)?))).await
}

/// Copies a field to the clipboard from Rust; the secret never reaches JS.
/// Returns the number of seconds until it is cleared.
#[tauri::command]
fn copy_field(app: tauri::AppHandle, id: String, field: SecretField) -> Result<u32, CmdError> {
    read(&app, |d| {
        let value = d.secret(&id, field)?;
        if value.is_empty() {
            return Err(CmdError::new("EMPTY_FIELD", "Nothing to copy."));
        }
        let secs = d.settings.clipboard_clear_seconds.clamp(5, 600);
        os::clipboard::copy_secret(&value, std::time::Duration::from_secs(u64::from(secs)))
            .map_err(|e| CmdError::new("CLIPBOARD", e.to_string()))?;
        let _ = app.emit(EVENT_CLIPBOARD, secs);
        Ok(secs)
    })
}

/// Explicit, user-initiated reveal of one password (issue #6: this is the
/// only path by which a stored password reaches the WebView).
#[tauri::command]
fn reveal_password(app: tauri::AppHandle, id: String) -> Result<String, CmdError> {
    read(&app, |d| {
        Ok(d.secret(&id, SecretField::Password)?.to_string())
    })
}

#[tauri::command]
fn totp_code(app: tauri::AppHandle, id: String) -> Result<totp::TotpCode, CmdError> {
    read(&app, |d| {
        let secret = d.totp_secret(&id)?;
        totp::current_code(&secret).map_err(|e| CmdError::new("TOTP", e.to_string()))
    })
}

// ---- Backup / import (roadmap Step 6) ----------------------------------------

/// Credentials for a new backup, as chosen in the UI.
#[derive(Debug, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum BackupCredentialChoice {
    /// Same password / keyfile as the vault.
    SameAsVault,
    /// Dedicated password (the frame's secret) and optional keyfile (fresh salt).
    Dedicated { keyfile_path: Option<String> },
}

#[tauri::command]
async fn export_backup(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<usize, CmdError> {
    use vault::backup::{export_to, BackupCredentials};
    #[derive(Deserialize)]
    struct Meta {
        path: String,
        credentials: BackupCredentialChoice,
    }
    // One secret: the dedicated password, empty for `same_as_vault`.
    let (Meta { path, credentials }, mut secrets) = parse_secret_frame::<Meta>(request.body(), 1)?;
    let password = secrets.remove(0);
    blocking(move || {
        let path = PathBuf::from(path);
        if path.extension().and_then(|e| e.to_str()) != Some(vault::backup::EXTENSION) {
            return Err(CmdError::new("INVALID_INPUT", "Backups must use the .shushbackup extension."));
        }
        let state = app.state::<VaultState>();
        let result = state.with(|u| {
            if path == u.path {
                return Err(CmdError::new("INVALID_INPUT", "Choose a different file than the vault itself."));
            }
            match &credentials {
                BackupCredentialChoice::SameAsVault => {
                    // Backups are self-contained: attachment files are embedded.
                    let data = u.vault.data_with_embedded_attachments(&u.path)?;
                    Ok(export_to(&path, &u.vault, &data, BackupCredentials::SameAsVault)?)
                }
                BackupCredentialChoice::Dedicated { keyfile_path } => {
                    let normalized = crypto::kdf::normalize_password(password.as_slice()).map_err(VaultError::from)?;
                    if normalized.chars().count() < MIN_PASSWORD_CHARS {
                        return Err(CmdError::new(
                            "WEAK_PASSWORD",
                            format!("Use a backup password of at least {MIN_PASSWORD_CHARS} characters."),
                        ));
                    }
                    let digest = keyfile_path
                        .as_deref()
                        .map(|p| crypto::keyfile::digest_file(Path::new(p)).map_err(keyfile_error))
                        .transpose()?;
                    let creds = BackupCredentials::Dedicated {
                        password: password.as_slice(),
                        keyfile: digest.as_ref(),
                        suite: u.vault.header().suite,
                        kdf: u.vault.header().kdf,
                    };
                    let data = u.vault.data_with_embedded_attachments(&u.path)?;
                    Ok(export_to(&path, &u.vault, &data, creds)?)
                }
            }
        });
        result.unwrap_or_else(|| Err(locked()))
    })
    .await
}

/// Non-secret facts about a backup file, read from its header.
#[derive(Debug, Serialize)]
struct BackupInfo {
    keyfile_required: bool,
    cipher: CipherInfo,
}

#[tauri::command]
async fn inspect_backup(path: String) -> Result<BackupInfo, CmdError> {
    blocking(move || {
        let h = vault::backup::read_backup_header(Path::new(&path))?;
        Ok(BackupInfo {
            keyfile_required: h.keyfile_required,
            cipher: cipher_info(h.suite),
        })
    })
    .await
}

fn open_backup(
    path: &str,
    password: &[u8],
    keyfile_path: Option<&str>,
) -> Result<vault::backup::Manifest, CmdError> {
    let digest = keyfile_path
        .map(|p| crypto::keyfile::digest_file(Path::new(p)).map_err(keyfile_error))
        .transpose()?;
    Ok(vault::backup::open_file(
        Path::new(path),
        password,
        digest.as_ref(),
    )?)
}

#[tauri::command]
async fn preview_import(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<vault::backup::ImportPreview, CmdError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        path: String,
        keyfile_path: Option<String>,
    }
    let (Meta { path, keyfile_path }, mut secrets) = parse_secret_frame::<Meta>(request.body(), 1)?;
    let password = secrets.remove(0);
    blocking(move || {
        let manifest = open_backup(&path, password.as_slice(), keyfile_path.as_deref())?;
        read(&app, |d| Ok(vault::backup::preview(d, &manifest)))
    })
    .await
}

#[tauri::command]
async fn apply_import(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<usize, CmdError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        path: String,
        keyfile_path: Option<String>,
        mode: vault::backup::ImportMode,
    }
    let (meta, mut secrets) = parse_secret_frame::<Meta>(request.body(), 1)?;
    let Meta {
        path,
        keyfile_path,
        mode,
    } = meta;
    let password = secrets.remove(0);
    blocking(move || {
        // Decrypt (slow KDF) before taking the vault lock.
        let mut manifest = open_backup(&path, password.as_slice(), keyfile_path.as_deref())?;
        app.state::<VaultState>()
            .with_mut(|u| {
                if u.read_only {
                    return Err(read_only_err());
                }
                let path = u.path.clone();
                // Embedded files become this vault's blobs first; unreferenced
                // ones (e.g. merge conflicts) are cleaned up afterwards.
                u.vault
                    .materialize_embedded(&path, &mut manifest.vault_data)?;
                let n = u.vault.modify(&path, |d| {
                    Ok::<_, CmdError>(vault::backup::apply(d, &manifest, mode))
                })?;
                vault::attachments::gc_orphans(&path, u.vault.data());
                Ok(n)
            })
            .unwrap_or_else(|| Err(locked()))
    })
    .await
}

// ---- Folders (roadmap Step 4b) -----------------------------------------------

#[derive(Debug, Serialize)]
struct FolderInfo {
    id: String,
    name: String,
    item_count: usize,
}

#[tauri::command]
fn list_folders(app: tauri::AppHandle) -> Result<Vec<FolderInfo>, CmdError> {
    read(&app, |d| {
        let summaries = d.summaries();
        Ok(d.folders
            .iter()
            .map(|f| FolderInfo {
                id: f.id.clone(),
                name: f.name.clone(),
                item_count: summaries
                    .iter()
                    .filter(|s| s.folder_id.as_deref() == Some(f.id.as_str()))
                    .count(),
            })
            .collect())
    })
}

#[tauri::command]
async fn create_folder(app: tauri::AppHandle, name: String) -> Result<String, CmdError> {
    blocking(move || write(&app, |d| Ok(d.create_folder(&name)?))).await
}

#[tauri::command]
async fn rename_folder(app: tauri::AppHandle, id: String, name: String) -> Result<(), CmdError> {
    blocking(move || write(&app, |d| Ok(d.rename_folder(&id, &name)?))).await
}

/// Deletes a folder; its items are kept. Returns how many were moved out.
#[tauri::command]
async fn delete_folder(app: tauri::AppHandle, id: String) -> Result<usize, CmdError> {
    blocking(move || write(&app, |d| Ok(d.delete_folder(&id)?))).await
}

// ---- First-run onboarding (roadmap Step 7a) ----------------------------------

/// Browsers installed for this user (profile folder exists; nothing is read).
#[tauri::command]
fn detect_browsers() -> Vec<os::browsers::Browser> {
    os::browsers::detect()
}

// ---- CSV migration (roadmap Step 6b) -----------------------------------------

impl From<vault::importer::ImportError> for CmdError {
    fn from(e: vault::importer::ImportError) -> Self {
        Self::new("CSV_IMPORT", e.to_string())
    }
}

#[tauri::command]
async fn preview_csv(
    app: tauri::AppHandle,
    path: String,
    readd_deleted: Option<bool>,
) -> Result<vault::importer::CsvSummary, CmdError> {
    let readd = readd_deleted.unwrap_or(false);
    blocking(move || {
        let bytes = vault::importer::read_csv(Path::new(&path))?;
        // Preview runs on a copy: nothing is changed or saved.
        read(&app, |d| {
            Ok(vault::importer::import(
                &mut d.clone(),
                &bytes,
                false,
                readd,
            )?)
        })
    })
    .await
}

#[tauri::command]
async fn import_csv(
    app: tauri::AppHandle,
    path: String,
    readd_deleted: Option<bool>,
) -> Result<vault::importer::CsvSummary, CmdError> {
    let readd = readd_deleted.unwrap_or(false);
    blocking(move || {
        let bytes = vault::importer::read_csv(Path::new(&path))?;
        write(&app, |d| {
            Ok(vault::importer::import(d, &bytes, true, readd)?)
        })
    })
    .await
}

/// Best-effort overwrite + delete of the plaintext CSV after import (#17).
#[tauri::command]
async fn shred_csv(path: String) -> Result<(), CmdError> {
    blocking(move || Ok(vault::importer::shred_csv(Path::new(&path))?)).await
}

#[derive(Debug, Serialize)]
struct GeneratedPassword {
    password: String,
    entropy_bits: f64,
}

#[tauri::command]
fn generate_password(
    options: crypto::generator::GeneratorOptions,
) -> Result<GeneratedPassword, CmdError> {
    let g = crypto::generator::generate(&options)
        .map_err(|e| CmdError::new("INVALID_INPUT", e.to_string()))?;
    Ok(GeneratedPassword {
        password: g.password.to_string(),
        entropy_bits: g.entropy_bits,
    })
}

// ---- Browser bridge (issue #52) ---------------------------------------------

/// A paired browser, as listed in Settings. Never includes the key.
#[derive(Serialize)]
struct PairedBrowser {
    id: String,
    /// When a login was last released to this browser (RFC 3339).
    last_used_at: Option<String>,
    /// Paused by the bulk-fill throttle until the user confirms (issue #159).
    paused: bool,
    /// Every fill is confirmed in shush (issue #260).
    ask_before_fill: bool,
    /// Unread notice: a login released while shush had been idle (RFC 3339).
    idle_release_at: Option<String>,
}

/// A fill waiting for the user's answer. Never includes the password.
#[derive(Serialize)]
struct PendingFill {
    ticket: u64,
    pair_id: String,
    origin: String,
    title: String,
    username: String,
    seconds_left: u64,
}

/// A save the extension offered, waiting for approval. Never includes the password.
#[derive(Serialize)]
struct PendingSaveInfo {
    origin: String,
    username: String,
}

/// The pairing code on screen.
#[derive(Serialize)]
struct PairingCode {
    code: String,
    seconds_left: u64,
}

/// Everything the Settings -> Browser panel shows.
#[derive(Serialize)]
struct BridgeInfo {
    /// Whether the pipe listener is serving.
    serving: bool,
    /// Why not, in plain words (a squatted pipe name is the notable case).
    warning: Option<String>,
    pairings: Vec<PairedBrowser>,
    pending: Vec<PendingSaveInfo>,
    confirms: Vec<PendingFill>,
    code: Option<PairingCode>,
}

fn serving_warning(s: bridge::state::Serving) -> (bool, Option<String>) {
    use bridge::state::Serving;
    match s {
        Serving::Yes => (true, None),
        Serving::Starting => (false, None),
        Serving::NameTaken => (
            false,
            Some(
                "Another program is using shush's browser pipe, so the browser extension is \
                 disabled. Close the other program and restart shush."
                    .into(),
            ),
        ),
        Serving::Failed(e) => (
            false,
            Some(format!("The browser bridge could not start: {e}")),
        ),
    }
}

/// Loads the unlocked vault's pairings into the bridge if that has not happened yet.
/// Call it without holding the bridge lock: it takes the vault lock, then the
/// bridge lock, the same order as the pipe server (`bridge::server::process`).
/// The reverse order can deadlock against a browser request.
fn sync_pairings(app: &tauri::AppHandle) {
    let bridge = app.state::<bridge::state::BridgeState>();
    app.state::<VaultState>().with(|u| {
        bridge
            .bridge()
            .load_pairings(&u.vault.data().browser_pairings);
    });
}

/// Writes the bridge's pairings into the vault when they changed (revocation).
fn persist_pairings(app: &tauri::AppHandle) {
    let bridge = app.state::<bridge::state::BridgeState>();
    app.state::<VaultState>().with_mut(|u| {
        let mut b = bridge.bridge();
        if b.take_dirty() {
            persist_into(&mut b, u);
        }
    });
}

#[cfg(windows)]
fn persist_into(b: &mut bridge::protocol::Bridge, u: &mut vault::state::Unlocked) {
    bridge::server::persist(b, u);
}

#[cfg(not(windows))]
fn persist_into(_: &mut bridge::protocol::Bridge, _: &mut vault::state::Unlocked) {}

#[tauri::command]
fn bridge_state(app: tauri::AppHandle) -> Result<BridgeInfo, CmdError> {
    if !app.state::<VaultState>().is_unlocked() {
        return Err(locked());
    }
    let bridge = app.state::<bridge::state::BridgeState>();
    let (serving, warning) = serving_warning(bridge.serving());
    sync_pairings(&app);
    // Vault lock first, then the bridge: the pipe server's order.
    let confirms = app
        .state::<VaultState>()
        .with(|u| {
            let pending = bridge.bridge().pending_confirms(std::time::Instant::now());
            pending
                .into_iter()
                .filter_map(|c| {
                    u.vault.data().items.iter().find_map(|i| match i {
                        vault::models::VaultItem::Login(l) if l.base.id == c.item_id => {
                            Some(PendingFill {
                                ticket: c.ticket,
                                pair_id: c.pair_id.clone(),
                                origin: c.origin.clone(),
                                title: l.base.title.clone(),
                                username: l.username.clone(),
                                seconds_left: c.seconds_left,
                            })
                        }
                        _ => None,
                    })
                })
                .collect()
        })
        .ok_or_else(locked)?;
    let b = bridge.bridge();
    Ok(BridgeInfo {
        serving,
        warning,
        confirms,
        pairings: b
            .pairings()
            .iter()
            .map(|p| PairedBrowser {
                id: p.id().to_string(),
                last_used_at: p.last_used_at().map(str::to_string),
                paused: p.is_paused(),
                ask_before_fill: p.asks_before_fill(),
                idle_release_at: p.idle_release_at().map(str::to_string),
            })
            .collect(),
        pending: b
            .pending_saves()
            .iter()
            .map(|p| PendingSaveInfo {
                origin: p.origin.clone(),
                username: p.username.clone(),
            })
            .collect(),
        code: b
            .live_offer(std::time::Instant::now())
            .map(|(code, seconds_left)| PairingCode { code, seconds_left }),
    })
}

#[tauri::command]
fn bridge_start_pairing(app: tauri::AppHandle) -> Result<PairingCode, CmdError> {
    let read_only = app
        .state::<VaultState>()
        .with(|u| u.read_only)
        .ok_or_else(locked)?;
    if read_only {
        return Err(CmdError::new(
            "READ_ONLY",
            "A read-only vault cannot remember paired browsers.",
        ));
    }
    let bridge = app.state::<bridge::state::BridgeState>();
    sync_pairings(&app);
    let mut b = bridge.bridge();
    let now = std::time::Instant::now();
    let code = b
        .start_pairing(now)
        .map_err(|_| CmdError::new("INTERNAL", "Could not create a pairing code. Try again."))?;
    let seconds_left = b.live_offer(now).map_or(0, |(_, s)| s);
    Ok(PairingCode { code, seconds_left })
}

#[tauri::command]
fn bridge_cancel_pairing(app: tauri::AppHandle) {
    app.state::<bridge::state::BridgeState>()
        .bridge()
        .cancel_pairing();
}

#[tauri::command]
fn bridge_revoke(app: tauri::AppHandle, id: String) -> Result<(), CmdError> {
    if !app.state::<VaultState>().is_unlocked() {
        return Err(locked());
    }
    app.state::<bridge::state::BridgeState>()
        .bridge()
        .revoke(&id);
    persist_pairings(&app);
    Ok(())
}

/// The user confirmed in shush that a pairing paused by the bulk-fill throttle may fill again.
#[tauri::command]
fn bridge_resume_pairing(app: tauri::AppHandle, id: String) -> Result<(), CmdError> {
    if !app.state::<VaultState>().is_unlocked() {
        return Err(locked());
    }
    app.state::<bridge::state::BridgeState>()
        .bridge()
        .resume(&id);
    persist_pairings(&app);
    Ok(())
}

/// Turns "ask before every fill" on or off for one paired browser (issue #260).
#[tauri::command]
fn bridge_set_ask_before_fill(
    app: tauri::AppHandle,
    id: String,
    ask: bool,
) -> Result<(), CmdError> {
    let bridge = app.state::<bridge::state::BridgeState>();
    app.state::<VaultState>()
        .with_mut(|u| {
            if u.read_only {
                return Err(CmdError::new(
                    "READ_ONLY",
                    "A read-only vault cannot remember this setting.",
                ));
            }
            let mut b = bridge.bridge();
            b.load_pairings(&u.vault.data().browser_pairings);
            let was = b
                .pairings()
                .iter()
                .any(|p| p.id() == id && p.asks_before_fill());
            b.set_ask_before_fill(&id, ask);
            if b.take_dirty() {
                persist_into(&mut b, u);
            }
            // Still unsaved: a lock would silently undo the choice.
            if b.take_dirty() {
                b.set_ask_before_fill(&id, was);
                b.mark_dirty();
                return Err(CmdError::new(
                    "SAVE_FAILED",
                    "The vault could not be saved, so the setting was not changed.",
                ));
            }
            Ok(())
        })
        .ok_or_else(locked)?
}

/// The user's answer to an "ask before every fill" prompt.
#[tauri::command]
fn bridge_answer_confirm(app: tauri::AppHandle, ticket: u64, allow: bool) -> Result<(), CmdError> {
    if !app.state::<VaultState>().is_unlocked() {
        return Err(locked());
    }
    let answered = app
        .state::<bridge::state::BridgeState>()
        .bridge()
        .answer_confirm(ticket, allow, std::time::Instant::now());
    if answered {
        Ok(())
    } else {
        Err(CmdError::new(
            "NOT_FOUND",
            "That request is no longer waiting.",
        ))
    }
}

/// The user read the notice about a release while shush had been idle.
#[tauri::command]
fn bridge_dismiss_idle_notice(app: tauri::AppHandle, id: String) -> Result<(), CmdError> {
    if !app.state::<VaultState>().is_unlocked() {
        return Err(locked());
    }
    app.state::<bridge::state::BridgeState>()
        .bridge()
        .dismiss_idle_notice(&id);
    persist_pairings(&app);
    Ok(())
}

#[tauri::command]
async fn bridge_approve_save(
    app: tauri::AppHandle,
    origin: String,
    username: String,
) -> Result<String, CmdError> {
    blocking(move || {
        let bridge = app.state::<bridge::state::BridgeState>();
        let pending = bridge
            .bridge()
            .take_pending_for(&origin, &username)
            .ok_or_else(|| CmdError::new("NOT_FOUND", "That save is no longer waiting."))?;
        // Through the normal transactional path; the bridge is not held across it.
        match write(&app, |d| Ok(bridge::protocol::apply_save(d, &pending)?)) {
            Ok(id) => Ok(id),
            Err(e) => {
                bridge.bridge().requeue(pending);
                Err(e)
            }
        }
    })
    .await
}

#[tauri::command]
fn bridge_reject_save(app: tauri::AppHandle, origin: String, username: String) {
    // Dropping the pending save wipes its password.
    let _ = app
        .state::<bridge::state::BridgeState>()
        .bridge()
        .take_pending_for(&origin, &username);
}

/// Quick search `Ctrl+Shift+Enter` (issue #155): asks the paired extension to
/// fill `id` into its active tab. Never types anything itself (no `SendInput`);
/// the extension reports the tab's origin and shush decides. Resolves to
/// `filled`, or why nothing was typed: `not_paired`, `paused`, `mismatch`,
/// `refused`, `locked` or `no_extension`.
#[tauri::command]
async fn bridge_autotype(app: tauri::AppHandle, id: String) -> Result<&'static str, CmdError> {
    use bridge::protocol::AutotypeOutcome;
    blocking(move || {
        let exists = app
            .state::<VaultState>()
            .with(|u| {
                u.vault
                    .data()
                    .items
                    .iter()
                    .any(|i| matches!(i, vault::models::VaultItem::Login(l) if l.base.id == id))
            })
            .ok_or_else(locked)?;
        if !exists {
            return Err(CmdError::new("NOT_FOUND", "That login no longer exists."));
        }
        let bridge = app.state::<bridge::state::BridgeState>();
        sync_pairings(&app);
        let ticket = {
            let mut b = bridge.bridge();
            if !b.has_pairings() {
                return Ok("not_paired");
            }
            // No paused pairing may take it (#360): say why now instead of
            // timing out as `no_extension`.
            if b.all_paused() {
                return Ok("paused");
            }
            b.request_autotype(&id, std::time::Instant::now())
        };
        let result = loop {
            std::thread::sleep(std::time::Duration::from_millis(100));
            // The bridge guard is a temporary: it is released before the
            // vault lock below is taken (lock order: vault, then bridge).
            let outcome = bridge
                .bridge()
                .autotype_outcome(ticket, std::time::Instant::now());
            match outcome {
                Some(AutotypeOutcome::Waiting) => continue,
                Some(AutotypeOutcome::Filled) => break "filled",
                Some(AutotypeOutcome::Mismatch) => break "mismatch",
                Some(AutotypeOutcome::Refused) => break "refused",
                Some(AutotypeOutcome::NoExtension) => break "no_extension",
                // Dropped by a lock, or replaced by a newer request.
                None if !app.state::<VaultState>().is_unlocked() => break "locked",
                None => break "refused",
            }
        };
        bridge.bridge().clear_autotype(ticket);
        Ok(result)
    })
    .await
}

// ---- Browser support registration (issue #53) -------------------------------

/// Whether the native-messaging host is registered with the browsers.
#[derive(Serialize)]
struct BrowserSupport {
    /// All supported browsers are registered.
    enabled: bool,
    /// Names of the browsers currently registered.
    browsers: Vec<&'static str>,
    /// Whether `shush-host.exe` was found next to the app (it is what browsers launch).
    host_found: bool,
}

/// Registry root and manifest folder for the registration. Debug builds can
/// redirect the registry root (`SHUSH_NMH_REGISTRY_ROOT`) so tests never touch
/// the real browser keys.
#[cfg(windows)]
fn browser_support_paths(app: &tauri::AppHandle) -> Result<(String, PathBuf), CmdError> {
    let root = os::native_host::HKCU_SOFTWARE.to_string();
    #[cfg(debug_assertions)]
    let root = std::env::var("SHUSH_NMH_REGISTRY_ROOT").unwrap_or(root);
    let dir = vault_home(app)?.0.join("native-messaging");
    Ok((root, dir))
}

#[cfg(windows)]
fn browser_support_info(app: &tauri::AppHandle) -> Result<BrowserSupport, CmdError> {
    let (root, dir) = browser_support_paths(app)?;
    let on = os::native_host::is_registered(&root, &dir);
    Ok(BrowserSupport {
        enabled: on.len() == os::native_host::ALL.len(),
        browsers: on.iter().map(|b| b.name()).collect(),
        host_found: os::native_host::host_exe_beside_app().is_ok_and(|p| p.is_file()),
    })
}

#[cfg(not(windows))]
fn browser_support_info(_: &tauri::AppHandle) -> Result<BrowserSupport, CmdError> {
    Err(CmdError::new(
        "UNSUPPORTED",
        "Browser support is only available on Windows.",
    ))
}

#[tauri::command]
fn browser_support_status(app: tauri::AppHandle) -> Result<BrowserSupport, CmdError> {
    browser_support_info(&app)
}

/// Settings toggle: writes or removes the per-user (`HKCU`) host registration.
#[tauri::command]
fn set_browser_support(app: tauri::AppHandle, enabled: bool) -> Result<BrowserSupport, CmdError> {
    #[cfg(windows)]
    {
        let (root, dir) = browser_support_paths(&app)?;
        if enabled {
            let host = os::native_host::host_exe_beside_app()
                .ok()
                .filter(|p| p.is_file())
                .ok_or_else(|| {
                    CmdError::new(
                        "HOST_NOT_FOUND",
                        "shush-host.exe was not found next to shush. Reinstall shush.",
                    )
                })?;
            os::native_host::register(&root, &dir, &host).map_err(|e| {
                // Do not leave a half-written registration behind.
                let _ = os::native_host::unregister(&root, &dir);
                CmdError::new(
                    "REGISTRY_FAILED",
                    format!("Could not register the browser host: {e}"),
                )
            })?;
        } else {
            os::native_host::unregister(&root, &dir).map_err(|e| {
                CmdError::new(
                    "REGISTRY_FAILED",
                    format!("Could not remove the browser host: {e}"),
                )
            })?;
        }
    }
    #[cfg(not(windows))]
    let _ = enabled;
    browser_support_info(&app)
}

/// What Settings -> Network shows (issue #157).
#[derive(serde::Serialize)]
struct NetworkStatus {
    /// True while the network gate is closed (the default).
    air_gapped: bool,
    /// False in a build made without the `network` cargo feature.
    available: bool,
}

fn network_info(app: &tauri::AppHandle) -> NetworkStatus {
    NetworkStatus {
        air_gapped: app.state::<net::NetGate>().is_air_gapped(),
        available: net::NetGate::compiled_in(),
    }
}

#[tauri::command]
fn network_status(app: tauri::AppHandle) -> NetworkStatus {
    network_info(&app)
}

/// Settings toggle for air-gapped mode. Saved before it takes effect.
#[tauri::command]
fn set_air_gapped(app: tauri::AppHandle, enabled: bool) -> Result<NetworkStatus, CmdError> {
    // A build without network support is always air-gapped; never record a
    // "network on" choice there that a later network build would pick up.
    if !enabled && !net::NetGate::compiled_in() {
        return Err(CmdError::new(
            "NETWORK_NOT_COMPILED_IN",
            net::NetError::NotCompiledIn.to_string(),
        ));
    }
    let (dir, _) = vault_home(&app)?;
    app.state::<net::NetGate>()
        .save_and_set(&dir, enabled)
        .map_err(|e| {
            CmdError::new(
                "NETWORK_SETTING_FAILED",
                format!("Could not save the network setting: {e}"),
            )
        })?;
    Ok(network_info(&app))
}

/// What Settings -> Updates shows (issue #78, notify-only).
#[derive(serde::Serialize)]
struct UpdateInfo {
    /// The user's choice (`off`, `notify` or `download_then_ask`).
    mode: update::client::UpdateMode,
    /// True while the network gate is closed: nothing is checked.
    air_gapped: bool,
    /// Last check result.
    status: update::client::UpdateStatus,
    /// Unix seconds of the last check, if any.
    checked_at: Option<i64>,
    /// Version of this build.
    installed: &'static str,
    /// Version of a verified installer ready for "Install and restart" (#197).
    staged: Option<String>,
    /// Security / format-change / support warnings of the staged release itself, so they show
    /// whatever the check mode and whatever a later check found (#355).
    staged_notes: Option<update::client::ReleaseNotes>,
    /// True while a download runs.
    downloading: bool,
    /// How this copy was installed (#198).
    install_kind: update::kind::InstallKind,
    /// Only a per-user installer may download and install updates.
    can_self_update: bool,
}

fn update_info(app: &tauri::AppHandle) -> UpdateInfo {
    let st = app.state::<update::client::UpdateState>();
    let (status, checked_at) = st.snapshot();
    let (staged, staged_notes) = st.staged_with_notes(env!("CARGO_PKG_VERSION")).unzip();
    UpdateInfo {
        mode: st.mode(),
        // Also true in a build without network support: no check can run there either.
        air_gapped: app.state::<net::NetGate>().check().is_err(),
        status,
        checked_at,
        installed: env!("CARGO_PKG_VERSION"),
        staged,
        staged_notes,
        downloading: st.is_downloading(),
        install_kind: st.kind(),
        can_self_update: st.kind().can_self_update(),
    }
}

fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Runs one check through the network gate and records the result. Blocking; checks run one at
/// a time. Returns whether the check reached a verified answer (false: retry sooner).
fn run_update_check(app: &tauri::AppHandle) -> bool {
    let state = app.state::<update::client::UpdateState>();
    let _running = state.running.lock().unwrap_or_else(|e| e.into_inner());
    let gate = app.state::<net::NetGate>();
    let now = unix_now();
    let highest_seen = vault_home(app)
        .ok()
        .and_then(|(dir, _)| update::install::load_highest_seen(&dir));
    let status = update::client::check(
        &update::client::GateFetch(&gate),
        &update::client::pinned_anchors(),
        env!("CARGO_PKG_VERSION"),
        highest_seen.as_deref(),
        now,
    );
    state.record_check(status, now)
}

/// Background checker: first check shortly after start, then every 24 h plus up to 2 h of
/// jitter; after a fetch failure (offline at boot, say) it retries in 1 h plus jitter instead.
/// Does nothing while air-gapped or when updates are off, and re-arms when that changes.
fn spawn_update_checker(app: tauri::AppHandle) {
    use rand::Rng;
    std::thread::spawn(move || {
        let mut sched = update::schedule::Schedule::default();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            let eligible = {
                let st = app.state::<update::client::UpdateState>();
                st.mode() != update::client::UpdateMode::Off && st.kind().may_check()
            } && app.state::<net::NetGate>().check().is_ok();
            if sched.tick(std::time::Instant::now(), eligible) == update::schedule::Tick::Check {
                let settled = run_update_check(&app);
                background_download(&app);
                let jitter = rand::thread_rng().gen_range(0..update::schedule::JITTER_SECS);
                sched.done(std::time::Instant::now(), settled, jitter);
            }
        }
    });
}

#[tauri::command]
fn update_status(app: tauri::AppHandle) -> UpdateInfo {
    update_info(&app)
}

/// Error for a download or install on a copy that must not update itself (#198).
fn not_self_updatable(app: &tauri::AppHandle) -> CmdError {
    use update::kind::InstallKind;
    match app.state::<update::client::UpdateState>().kind() {
        InstallKind::Managed => CmdError::new(
            "UPDATE_MANAGED",
            "Managed by your organization: your administrator updates shush.",
        ),
        InstallKind::Unknown => CmdError::new(
            "UPDATE_NOTIFY_ONLY",
            "shush could not tell how this copy was installed, so it will not update itself. Download the new version from the release page.",
        ),
        _ => CmdError::new(
            "UPDATE_NOTIFY_ONLY",
            "This copy of shush was not installed by the installer, so it cannot update itself. Download the new version from the release page.",
        ),
    }
}

/// "Download then ask": after a check found a newer version, fetches and verifies it in the
/// background so only the install confirmation is left. Never installs. Does nothing unless the
/// mode asks for it, this copy may self-update, the gate is open and the version is not staged.
fn background_download(app: &tauri::AppHandle) {
    let st = app.state::<update::client::UpdateState>();
    if st.mode() != update::client::UpdateMode::DownloadThenAsk
        || !st.kind().can_self_update()
        || app.state::<net::NetGate>().check().is_err()
    {
        return;
    }
    let (status, _) = st.snapshot();
    if let update::client::UpdateStatus::Available { version, .. } = status {
        if st.staged_version().as_deref() != Some(version.as_str()) {
            if let Err(e) = do_download(app, &version) {
                eprintln!(
                    "shush: background update download: [{}] {}",
                    e.code, e.message
                );
            }
        }
    }
}

/// Settings choice for update checks. Saved before it takes effect.
#[tauri::command]
fn set_update_mode(
    app: tauri::AppHandle,
    mode: update::client::UpdateMode,
) -> Result<UpdateInfo, CmdError> {
    let (dir, _) = vault_home(&app)?;
    mode.save(&dir).map_err(|e| {
        CmdError::new(
            "UPDATE_SETTING_FAILED",
            format!("Could not save the update setting: {e}"),
        )
    })?;
    *app.state::<update::client::UpdateState>()
        .mode
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = mode;
    // Switching to "download then ask" while a newer version is already shown fetches it now
    // rather than after the next scheduled check.
    if mode == update::client::UpdateMode::DownloadThenAsk {
        let b = app.clone();
        tauri::async_runtime::spawn_blocking(move || background_download(&b));
    }
    Ok(update_info(&app))
}

/// "Check now": one gated check, run off the UI thread. Refused while updates are off.
#[tauri::command]
async fn check_for_update(app: tauri::AppHandle) -> Result<UpdateInfo, CmdError> {
    if app.state::<update::client::UpdateState>().mode() == update::client::UpdateMode::Off {
        return Err(CmdError::new(
            "UPDATE_OFF",
            "Update checks are off. Turn them on first.",
        ));
    }
    if !app
        .state::<update::client::UpdateState>()
        .kind()
        .may_check()
    {
        return Err(not_self_updatable(&app));
    }
    if let Err(e) = app.state::<net::NetGate>().check() {
        return Err(CmdError::new("UPDATE_AIR_GAPPED", e.to_string()));
    }
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        run_update_check(&a);
    })
    .await
    .map_err(|_| CmdError::new("UPDATE_CHECK_FAILED", "The update check did not finish."))?;
    // "Download then ask" fetches in the background: the check returns now and the card shows
    // the download running instead of a spinning Check now button.
    let b = app.clone();
    tauri::async_runtime::spawn_blocking(move || background_download(&b));
    Ok(update_info(&app))
}

/// Private per-user folder for downloaded installers (#197): `%LOCALAPPDATA%\<id>\updates`,
/// never `%TEMP%` and never the roaming profile. Debug builds with `SHUSH_VAULT_PATH` keep it
/// beside the scratch vault.
fn update_dir(app: &tauri::AppHandle) -> Result<PathBuf, CmdError> {
    #[cfg(debug_assertions)]
    if std::env::var_os("SHUSH_VAULT_PATH").is_some() {
        return Ok(vault_home(app)?.0.join("updates"));
    }
    app.path()
        .app_local_data_dir()
        .map(|d| d.join("updates"))
        .map_err(|e| CmdError::new("APP_DATA_UNAVAILABLE", e.to_string()))
}

/// The second staging folder, beside the first, so a new download can finish before the old one
/// is dropped (#206).
fn alt_update_dir(dir: &std::path::Path) -> PathBuf {
    dir.with_file_name("updates-next")
}

fn from_update_fail(f: update::install::Fail) -> CmdError {
    CmdError::new(f.code, f.message)
}

/// Blocking body of a download (user click or "download then ask"): re-verifies the feed,
/// downloads through the gate into the private folder, verifies, and stages the installer.
/// Every network call goes through the gate, so turning air-gapped mode on stops it at the next
/// call. Refuses copies that must not update themselves.
fn do_download(a: &tauri::AppHandle, version: &str) -> Result<(), CmdError> {
    let st = a.state::<update::client::UpdateState>();
    if st.mode() == update::client::UpdateMode::Off {
        return Err(CmdError::new(
            "UPDATE_OFF",
            "Update checks are off. Turn them on first.",
        ));
    }
    if !st.kind().can_self_update() {
        return Err(not_self_updatable(a));
    }
    if let Err(e) = a.state::<net::NetGate>().check() {
        return Err(CmdError::new("UPDATE_AIR_GAPPED", e.to_string()));
    }
    let _one = st
        .downloading
        .try_lock()
        .map_err(|_| CmdError::new("UPDATE_BUSY", "A download is already running."))?;
    let (home, _) = vault_home(a)?;
    let dir = update_dir(a)?;
    // A staged, verified installer stays until the new one verifies (#206): download into the
    // other of the two sibling folders when it holds the old one.
    let dir = {
        let staged = st.staged.lock().unwrap_or_else(|e| e.into_inner());
        match staged.as_ref().and_then(|s| s.path().parent()) {
            Some(p) if p == dir => alt_update_dir(&dir),
            _ => dir,
        }
    };
    let gate = a.state::<net::NetGate>();
    let now = unix_now();
    let r = update::install::download(
        &update::client::GateFetch(&gate),
        &update::install::Request {
            anchors: &update::client::pinned_anchors(),
            installed: env!("CARGO_PKG_VERSION"),
            expected: version,
            now_unix: now,
            dir: &dir,
            state_dir: &home,
        },
    );
    match r {
        Ok(staged) => {
            let old = st
                .staged
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .replace(staged);
            if let Some(old) = old {
                let old_dir = old.path().parent().map(std::path::Path::to_path_buf);
                old.discard();
                if let Some(d) = old_dir {
                    let _ = os::private_dir::remove(&d);
                }
            }
            Ok(())
        }
        Err(f) => {
            if let Some(s) = f.status.clone() {
                st.record(s, now);
            }
            Err(from_update_fail(f))
        }
    }
}

/// "Download": fetches and verifies the installer the user agreed to (`version`; a different
/// one in the feed is refused) (#197). Installs nothing.
#[tauri::command]
async fn download_update(app: tauri::AppHandle, version: String) -> Result<UpdateInfo, CmdError> {
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || do_download(&a, &version))
        .await
        .map_err(|_| CmdError::new("UPDATE_DOWNLOAD_FAILED", "The download did not finish."))??;
    Ok(update_info(&app))
}

/// Blocking body of "Install update from file..." (#202): verifies a `.shushupdate` bundle with
/// the same rules as the online path and stages its installer for "Install and restart". Makes
/// no network call, so it works air-gapped and with update checks off: the user chose the file.
fn do_stage_update_file(a: &tauri::AppHandle, path: &str) -> Result<(), CmdError> {
    let st = a.state::<update::client::UpdateState>();
    if !st.kind().can_self_update() {
        return Err(not_self_updatable(a));
    }
    // Shares the download lock: one staging at a time, never beside a download.
    let _one = st.downloading.try_lock().map_err(|_| {
        CmdError::new(
            "UPDATE_BUSY",
            "An update is already being downloaded or checked.",
        )
    })?;
    let (home, _) = vault_home(a)?;
    let dir = update_dir(a)?;
    let now = unix_now();
    let (staged, status) = update::bundle::stage_with_status(
        std::path::Path::new(path),
        &update::bundle::BundleRequest {
            anchors: &update::client::pinned_anchors(),
            installed: env!("CARGO_PKG_VERSION"),
            now_unix: now,
            dir: &dir,
            state_dir: &home,
        },
        // Only once the file's manifests verified: a wrong or stale file keeps what is staged
        // (an air-gapped user may have no way to fetch it again). Its folder is recreated next.
        || {
            if let Some(old) = st.staged.lock().unwrap_or_else(|e| e.into_inner()).take() {
                old.discard();
            }
        },
    )
    .map_err(from_update_fail)?;
    // Show the bundle's release like a checked one, so its notes (security, a newer vault
    // format) reach the update prompt even air-gapped, where no online check ever ran.
    st.record(status, now);
    *st.staged.lock().unwrap_or_else(|e| e.into_inner()) = Some(staged);
    Ok(())
}

/// "Install update from file...": verifies an offline update file the user picked (#202).
/// Installs nothing; the user still confirms with "Install and restart".
#[tauri::command]
async fn stage_update_file(app: tauri::AppHandle, path: String) -> Result<UpdateInfo, CmdError> {
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || do_stage_update_file(&a, &path))
        .await
        .map_err(|_| {
            CmdError::new(
                "UPDATE_BUNDLE_INVALID",
                "The update file check did not finish.",
            )
        })??;
    Ok(update_info(&app))
}

/// "Install and restart" (#197): re-checks the staged bytes, locks the vault (waiting for any
/// in-flight save, wiping keys, dropping bridge keys, clearing the clipboard and closing quick
/// search), then starts the installer in passive update mode and exits. The installer relaunches
/// shush, which always starts locked. If the installer cannot start, the vault stays locked and
/// the error is returned.
#[tauri::command]
async fn install_update(app: tauri::AppHandle, version: String) -> Result<(), CmdError> {
    if !app
        .state::<update::client::UpdateState>()
        .kind()
        .can_self_update()
    {
        return Err(not_self_updatable(&app));
    }
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<(), CmdError> {
        let st = a.state::<update::client::UpdateState>();
        let mut staged = st.staged.lock().unwrap_or_else(|e| e.into_inner());
        let not_ready = || {
            CmdError::new(
                "UPDATE_NOT_DOWNLOADED",
                "This update has not been downloaded and verified yet.",
            )
        };
        if staged.as_ref().map(|s| s.version()) != Some(version.as_str()) {
            return Err(not_ready());
        }
        let s = staged.as_mut().ok_or_else(not_ready)?;
        if let Err(f) = s.recheck(&update::client::pinned_anchors()) {
            if let Some(bad) = staged.take() {
                bad.discard();
            }
            return Err(from_update_fail(f));
        }
        if let Some(w) = a.get_webview_window("spotlight") {
            let _ = w.hide();
        }
        lock_vault(&a);
        os::clipboard::clear_if_ours();
        if let Err(f) = s.launch() {
            // The vault stays locked, and the lock screen replaces the Updates card, so the
            // error would be lost: say why on the lock screen and keep it in the update status
            // for after unlock.
            st.record(
                update::client::UpdateStatus::Failed {
                    code: f.code,
                    message: f.message.clone(),
                },
                unix_now(),
            );
            let _ = a.emit(EVENT_AUTO_LOCKED, "update_failed");
            return Err(from_update_fail(f));
        }
        let _ = a.emit(EVENT_AUTO_LOCKED, "update");
        // Let the command answer, then quit so the installer can replace the executable.
        let quit = a.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            quit.exit(0);
        });
        Ok(())
    })
    .await
    .map_err(|_| CmdError::new("UPDATE_INSTALL_FAILED", "The install did not start."))?
}

// --- LAN sync pairing (issue #156, docs/spec/lan-sync.md) ---

/// A pinned peer as the Sync card lists it (no key material).
#[derive(Serialize)]
struct SyncPeerView {
    id: String,
    name: String,
    paired_at: String,
    last_sync_at: Option<String>,
    last_address: Option<String>,
}

/// What the Sync card shows.
#[derive(Serialize)]
struct SyncStatus {
    /// False in a build without the `network` feature.
    available: bool,
    /// True while the network gate is closed: every sync control is disabled.
    air_gapped: bool,
    /// A read-only vault cannot store peers.
    read_only: bool,
    /// This vault's device fingerprint, once it has a sync identity.
    fingerprint: Option<String>,
    /// Advertise pairing windows on the local network.
    advertise: bool,
    /// The name this device sends when pairing.
    device_name: String,
    peers: Vec<SyncPeerView>,
    /// The pairing window shown on this device, if any.
    window: Option<sync::runtime::WindowView>,
}

/// Name this device sends inside the encrypted pairing confirmation.
fn sync_device_name() -> String {
    sync::clean_name(&std::env::var("COMPUTERNAME").unwrap_or_default())
}

fn sync_window_view(app: &tauri::AppHandle) -> Option<sync::runtime::WindowView> {
    app.state::<sync::runtime::SyncRuntime>().view()
}

fn sync_status_of(app: &tauri::AppHandle) -> Result<SyncStatus, CmdError> {
    let (read_only, fingerprint, advertise, peers) = app
        .state::<VaultState>()
        .with(|u| {
            let s = &u.vault.data().sync;
            let fp = s
                .identity
                .as_ref()
                .and_then(sync::identity::Identity::from_record)
                .map(|i| i.fingerprint());
            let peers = s
                .peers
                .iter()
                .map(|p| SyncPeerView {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    paired_at: p.paired_at.clone(),
                    last_sync_at: p.last_sync_at.clone(),
                    last_address: p.last_address.clone(),
                })
                .collect();
            (u.read_only, fp, s.advertise, peers)
        })
        .ok_or_else(locked)?;
    Ok(SyncStatus {
        available: net::NetGate::compiled_in(),
        air_gapped: app.state::<net::NetGate>().is_air_gapped(),
        read_only,
        fingerprint,
        advertise,
        device_name: sync_device_name(),
        peers,
        window: sync_window_view(app),
    })
}

/// Refuses while air-gapped (or without network support) or read-only.
fn sync_preflight(app: &tauri::AppHandle) -> Result<(), CmdError> {
    if let Err(e) = app.state::<net::NetGate>().check() {
        return Err(CmdError::new("SYNC_AIR_GAPPED", e.to_string()));
    }
    let read_only = app
        .state::<VaultState>()
        .with(|u| u.read_only)
        .ok_or_else(locked)?;
    if read_only {
        return Err(CmdError::new(
            "READ_ONLY",
            "A read-only vault cannot remember paired devices.",
        ));
    }
    Ok(())
}

/// This vault's sync identity, created (and saved) on first use (§2).
#[cfg_attr(not(feature = "network"), allow(dead_code))]
fn sync_identity(app: &tauri::AppHandle) -> Result<sync::identity::Identity, CmdError> {
    let existing = app
        .state::<VaultState>()
        .with(|u| {
            u.vault
                .data()
                .sync
                .identity
                .as_ref()
                .and_then(sync::identity::Identity::from_record)
        })
        .ok_or_else(locked)?;
    if let Some(id) = existing {
        return Ok(id);
    }
    let fresh = sync::identity::Identity::generate()
        .map_err(|_| CmdError::new("INTERNAL", "Could not create a sync identity."))?;
    let rec = fresh.to_record();
    write(app, |d| {
        d.sync.identity = Some(rec.clone());
        Ok(())
    })?;
    Ok(fresh)
}

/// Saves a freshly paired device, provided the vault still has the identity
/// the pairing ran with (it may have been locked, switched or reset since).
#[cfg_attr(not(feature = "network"), allow(dead_code))]
fn sync_store_peer(
    app: &tauri::AppHandle,
    expected: &[u8; 32],
    p: &sync::pairing::Paired,
    address: &str,
) -> Result<(), sync::pairing::PairError> {
    write(app, |d| {
        let same = d
            .sync
            .identity
            .as_ref()
            .and_then(sync::identity::Identity::from_record)
            .is_some_and(|i| i.public() == expected);
        if !same {
            return Err(CmdError::new("SYNC_IDENTITY_CHANGED", "identity changed"));
        }
        sync::upsert_peer(
            &mut d.sync,
            &p.public_key,
            &p.name,
            Some(address.to_owned()),
        );
        Ok(())
    })
    .map_err(|_| sync::pairing::PairError::StoreFailed)
}

fn pair_error(e: sync::pairing::PairError) -> CmdError {
    use sync::pairing::PairError as P;
    match e {
        P::WrongCode => CmdError::new(
            "WRONG_CODE",
            "Wrong code. Check the code on the other device and try again.",
        ),
        P::InvalidCode => CmdError::new("INVALID_CODE", e.to_string()),
        P::SelfPair => CmdError::new("SELF_PAIR", "This is the same vault on the same device."),
        P::StoreFailed => CmdError::new(
            "PAIR_NOT_SAVED",
            "The pairing could not be saved. Unlock the vault and pair again.",
        ),
        P::Protocol | P::Rng => CmdError::new(
            "PAIR_FAILED",
            "The other device did not complete pairing. Try again.",
        ),
    }
}

#[tauri::command]
fn sync_status(app: tauri::AppHandle) -> Result<SyncStatus, CmdError> {
    sync_status_of(&app)
}

/// *Sync → Pair device*: opens a 2-minute pairing window on this device and
/// shows its one-time code and address (`lan-sync.md` §3).
#[tauri::command]
async fn sync_start_pairing(
    app: tauri::AppHandle,
    accept_public: Option<bool>,
) -> Result<SyncStatus, CmdError> {
    let a = app.clone();
    let accept = accept_public.unwrap_or(false);
    blocking(move || sync_open_window(&a, accept)).await?;
    sync_status_of(&app)
}

/// Without network support the preflight always refuses.
#[cfg(not(feature = "network"))]
fn sync_open_window(app: &tauri::AppHandle, _accept_public: bool) -> Result<(), CmdError> {
    sync_preflight(app)?;
    Err(CmdError::new(
        "SYNC_AIR_GAPPED",
        net::NetError::NotCompiledIn.to_string(),
    ))
}

#[cfg(feature = "network")]
fn sync_open_window(app: &tauri::AppHandle, accept_public: bool) -> Result<(), CmdError> {
    sync_preflight(app)?;
    // lan-sync.md §5: on a Public profile warn first and never advertise.
    let public = sync_network_is_public();
    if public && !accept_public {
        return Err(CmdError::new(
            "SYNC_PUBLIC_NETWORK",
            "Windows reports this network as Public (a cafe, hotel or other shared network). \
             A pairing window will not be announced here: the other device must type this \
             device's address. \
             Continue only if you trust the people on this network.",
        ));
    }
    let identity = sync_identity(app)?;
    let advertise = read(app, |d| Ok(d.sync.advertise))? && !public;
    let code = sync::pairing::new_code().map_err(pair_error)?;
    let gate = app.state::<net::NetGate>();
    let listener = gate
        .lan_listen(false)
        .map_err(|e| CmdError::new("SYNC_LISTEN_FAILED", e.to_string()))?;
    let port = listener.port();
    let addresses = net::lan_addresses()
        .into_iter()
        .map(|ip| format!("{ip}:{port}"))
        .collect();
    // Fresh random instance and host names per window; TXT `v=1` only.
    let ad = if advertise {
        let names = (
            sync::identity::random_base32(8),
            sync::identity::random_base32(8),
        );
        match names {
            (Ok(i), Ok(h)) => gate
                .advertise_sync(port, &i.to_lowercase(), &h.to_lowercase())
                .ok(),
            _ => None,
        }
    } else {
        None
    };
    let handles =
        app.state::<sync::runtime::SyncRuntime>()
            .begin(code.clone(), addresses, ad.is_some());
    let a = app.clone();
    let name = sync_device_name();
    std::thread::spawn(move || {
        let expected = *identity.public();
        let gate = a.state::<net::NetGate>();
        sync::runtime::run_pairing_window(
            &gate,
            listener,
            &handles,
            &code,
            &identity,
            &name,
            |p, addr| sync_store_peer(&a, &expected, p, addr),
        );
        // Goodbye (TTL 0) and daemon stop as soon as the window closes.
        drop(ad);
    });
    Ok(())
}

/// Whether the active network profile is Public. Debug builds honour
/// `SHUSH_TEST_PUBLIC_NETWORK=1|0` so tests need no real Public network.
#[cfg(feature = "network")]
fn sync_network_is_public() -> bool {
    #[cfg(debug_assertions)]
    if let Ok(v) = std::env::var("SHUSH_TEST_PUBLIC_NETWORK") {
        return v == "1";
    }
    net::network_is_public()
}

#[tauri::command]
fn sync_cancel_pairing(app: tauri::AppHandle) {
    app.state::<sync::runtime::SyncRuntime>().cancel();
}

/// What *Join device* reports on success.
#[derive(Serialize)]
struct SyncJoined {
    name: String,
    fingerprint: String,
}

/// *Sync → Join device*: dials a pairing window and runs the initiator side
/// with the code the user typed (`lan-sync.md` §3).
#[tauri::command]
async fn sync_join(
    app: tauri::AppHandle,
    address: String,
    code: String,
) -> Result<SyncJoined, CmdError> {
    let code = Zeroizing::new(code);
    blocking(move || {
        sync::pairing::parse_code(&code).map_err(pair_error)?;
        // Before the preflight, so a vault lock from here on aborts this join.
        let join = app.state::<sync::runtime::SyncRuntime>().begin_join();
        sync_preflight(&app)?;
        sync_join_blocking(&app, &join, &address, &code)
    })
    .await
}

#[cfg(not(feature = "network"))]
fn sync_join_blocking(
    _app: &tauri::AppHandle,
    _join: &sync::runtime::JoinGuard,
    _address: &str,
    _code: &str,
) -> Result<SyncJoined, CmdError> {
    Err(CmdError::new(
        "SYNC_AIR_GAPPED",
        net::NetError::NotCompiledIn.to_string(),
    ))
}

#[cfg(feature = "network")]
fn sync_join_blocking(
    app: &tauri::AppHandle,
    join: &sync::runtime::JoinGuard,
    address: &str,
    code: &str,
) -> Result<SyncJoined, CmdError> {
    let identity = sync_identity(app)?;
    let gate = app.state::<net::NetGate>();
    let mut stream = gate
        .lan_connect(address, std::time::Duration::from_secs(5))
        .map_err(|e| {
            CmdError::new(
                "SYNC_CONNECT_FAILED",
                format!("Could not reach {}: {e}", address.trim()),
            )
        })?;
    stream
        .set_timeout(std::time::Duration::from_secs(30))
        .map_err(|e| CmdError::new("SYNC_CONNECT_FAILED", e.to_string()))?;
    let expected = *identity.public();
    let peer = stream.peer().to_owned();
    // A vault lock shuts this connection down and bars the store below.
    // `register` shuts it down at once if the vault was locked meanwhile.
    let rt = app.state::<sync::runtime::SyncRuntime>();
    let closer = stream
        .closer()
        .map_err(|e| CmdError::new("SYNC_CONNECT_FAILED", e.to_string()))?;
    join.conn.register(closer);
    let result = sync::pairing::initiate(&mut stream, code, &identity, &sync_device_name(), |p| {
        if !rt.join_is_current(join) {
            return Err(sync::pairing::PairError::StoreFailed);
        }
        sync_store_peer(app, &expected, p, &peer)
    });
    join.conn.clear();
    if result.is_err() && !rt.join_is_current(join) {
        // Aborted by a vault lock: say so, not "wrong code".
        return Err(locked());
    }
    let p = result.map_err(pair_error)?;
    Ok(SyncJoined {
        fingerprint: sync::identity::fingerprint(&p.public_key),
        name: p.name,
    })
}

/// Looks for open pairing windows on the local network for 3 seconds, then
/// stops (no background browsing).
#[tauri::command]
async fn sync_discover(app: tauri::AppHandle) -> Result<Vec<serde_json::Value>, CmdError> {
    blocking(move || {
        if !app.state::<VaultState>().is_unlocked() {
            return Err(locked());
        }
        if let Err(e) = app.state::<net::NetGate>().check() {
            return Err(CmdError::new("SYNC_AIR_GAPPED", e.to_string()));
        }
        #[cfg(not(feature = "network"))]
        return Ok(Vec::new());
        #[cfg(feature = "network")]
        app.state::<net::NetGate>()
            .discover_sync(std::time::Duration::from_secs(3))
            .map(|v| {
                v.into_iter()
                    .filter_map(|d| serde_json::to_value(d).ok())
                    .collect()
            })
            .map_err(|e| CmdError::new("SYNC_DISCOVER_FAILED", e.to_string()))
    })
    .await
}

/// *Forget device* (§7): its next handshake fails the pin check.
#[tauri::command]
fn sync_forget(app: tauri::AppHandle, id: String) -> Result<SyncStatus, CmdError> {
    write(&app, |d| {
        if !sync::forget_peer(&mut d.sync, &id) {
            return Err(CmdError::new("NOT_FOUND", "That device is not paired."));
        }
        Ok(())
    })?;
    sync_status_of(&app)
}

/// *Reset sync identity* (§7): a new key pair on next pairing, every peer cut off.
#[tauri::command]
fn sync_reset_identity(app: tauri::AppHandle) -> Result<SyncStatus, CmdError> {
    app.state::<sync::runtime::SyncRuntime>().cancel();
    write(&app, |d| {
        sync::reset_identity(&mut d.sync);
        Ok(())
    })?;
    sync_status_of(&app)
}

/// *Advertise on the local network* (§5). Off: manual address entry only.
#[tauri::command]
fn sync_set_advertise(app: tauri::AppHandle, enabled: bool) -> Result<SyncStatus, CmdError> {
    write(&app, |d| {
        d.sync.advertise = enabled;
        Ok(())
    })?;
    sync_status_of(&app)
}

/// Tauri builder with every shush command and the vault state registered.
///
/// GUI plugins (e.g. the native file dialog) are attached in `main.rs`, not
/// here: on Windows they import Common Controls v6 symbols that only resolve
/// in a binary carrying the app manifest. Keeping them out of the library lets
/// `cargo test --lib` run without that manifest.
pub fn builder() -> tauri::Builder<tauri::Wry> {
    use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

    tauri::Builder::default()
        .manage(VaultState::default())
        .manage(vault::hello::HelloState::default())
        .manage(bridge::state::BridgeState::default())
        .manage(net::NetGate::default())
        .manage(sync::runtime::SyncRuntime::default())
        .manage(update::client::UpdateState::default())
        .manage(std::sync::Mutex::new(DeleteThrottle::default()))
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state == ShortcutState::Pressed {
                        toggle_spotlight(app);
                    }
                })
                .build(),
        )
        .setup(|app| {
            // Keep the unlocked vault out of crash reports (issue #6).
            os::memory::harden_process();
            create_windows(app)?;
            setup_tray(app)?;
            #[cfg(windows)]
            bridge::server::start(app.handle().clone());
            if let Ok((dir, _)) = vault_home(app.handle()) {
                *app.state::<std::sync::Mutex<DeleteThrottle>>()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = DeleteThrottle::load(&dir);
                app.state::<net::NetGate>().load(&dir);
                *app.state::<update::client::UpdateState>()
                    .mode
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = update::client::UpdateMode::load(&dir);
            }
            *app.state::<update::client::UpdateState>()
                .kind
                .lock()
                .unwrap_or_else(|e| e.into_inner()) =
                update::kind::detect_current(&app.package_info().name);
            // Installers left by a killed download or a finished install are never reused.
            if let Ok(dir) = update_dir(app.handle()) {
                let alt = alt_update_dir(&dir);
                let clean = move || {
                    let a = os::private_dir::remove(&dir);
                    let b = os::private_dir::remove(&alt);
                    a.is_ok() && b.is_ok()
                };
                // The NSIS installer that relaunched shush may still run from the folder, so the
                // delete can fail (#206): retry later, only while no download is in progress.
                if !clean() {
                    let h = app.handle().clone();
                    std::thread::spawn(move || {
                        for secs in [5u64, 30, 120] {
                            std::thread::sleep(std::time::Duration::from_secs(secs));
                            let st = h.state::<update::client::UpdateState>();
                            // A download running now: try again at the next step.
                            let Ok(_idle) = st.downloading.try_lock() else {
                                continue;
                            };
                            if st
                                .staged
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .is_some()
                                || clean()
                            {
                                return;
                            }
                        }
                    });
                }
            }
            spawn_update_checker(app.handle().clone());
            spawn_vault_watcher(app.handle().clone());
            // Another application may own the combination; Spotlight then stays
            // reachable from the tray and app_info reports it (issue #14).
            let ok = app.global_shortcut().register(SPOTLIGHT_HOTKEY).is_ok();
            HOTKEY_REGISTERED.store(ok, std::sync::atomic::Ordering::Relaxed);
            let handle = app.handle().clone();
            os::session::watch_session(move |reason| auto_lock(&handle, reason));
            let handle = app.handle().clone();
            let idle_handle = app.handle().clone();
            os::session::watch_idle(
                move || {
                    idle_handle
                        .state::<VaultState>()
                        .with(|u| u.vault.data().settings.auto_lock_idle_minutes)
                        .unwrap_or(0)
                },
                move || auto_lock(&handle, os::session::LockReason::Idle),
            );
            Ok(())
        })
        // Spec §1: tray persistence. Closing the window hides it; the idle /
        // session auto-lock keeps an unattended vault from staying open.
        .on_window_event(|window, event| match event {
            // Focus gained or lost: the user is using shush (the idle notice
            // for browser fills counts from here, issue #260).
            tauri::WindowEvent::Focused(focused) => {
                window
                    .state::<bridge::state::BridgeState>()
                    .bridge()
                    .note_activity(std::time::Instant::now());
                // Spotlight is transient: clicking elsewhere dismisses it.
                if !focused && window.label() == "spotlight" {
                    let _ = window.hide();
                }
            }
            tauri::WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                let _ = window.hide();
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            vault_status,
            discard_vault_sibling,
            recover_vault_from_backup,
            list_vaults,
            select_vault,
            check_new_vault,
            add_existing_vault,
            restore_default_vault,
            update_vault,
            forget_vault,
            set_hide_vault_names,
            delete_vault,
            show_in_explorer,
            inspect_keyfile,
            create_vault,
            unlock,
            unlock_with_recovery,
            reload_vault,
            lock,
            lock_and_forget,
            hello_status,
            hello_set_enabled,
            hello_set_max_hours,
            hello_unlock,
            list_items,
            get_item,
            create_item,
            update_item,
            delete_item,
            purge_history,
            set_favorite,
            copy_field,
            reveal_password,
            totp_code,
            generate_password,
            export_backup,
            inspect_backup,
            preview_import,
            apply_import,
            preview_csv,
            import_csv,
            shred_csv,
            detect_browsers,
            list_folders,
            create_folder,
            rename_folder,
            delete_folder,
            show_spotlight,
            hide_spotlight,
            open_main_window,
            add_attachment,
            save_attachment,
            delete_attachment,
            duress_status,
            set_duress_password,
            verify_keyfile_backup,
            vault_in_sync_folder,
            clear_duress_password,
            rekey_vault,
            bridge_state,
            bridge_start_pairing,
            bridge_cancel_pairing,
            bridge_revoke,
            bridge_resume_pairing,
            bridge_set_ask_before_fill,
            bridge_answer_confirm,
            bridge_dismiss_idle_notice,
            bridge_approve_save,
            bridge_reject_save,
            bridge_autotype,
            browser_support_status,
            set_browser_support,
            network_status,
            set_air_gapped,
            update_status,
            set_update_mode,
            check_for_update,
            download_update,
            install_update,
            stage_update_file,
            sync_status,
            sync_start_pairing,
            sync_cancel_pairing,
            sync_join,
            sync_discover,
            sync_forget,
            sync_reset_identity,
            sync_set_advertise
        ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(meta: &str, secrets: &[&[u8]]) -> Vec<u8> {
        let mut v = (meta.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(meta.as_bytes());
        for s in secrets {
            v.extend_from_slice(&(s.len() as u32).to_le_bytes());
            v.extend_from_slice(s);
        }
        v
    }

    #[test]
    fn secret_frame_roundtrip_and_wipe() {
        #[derive(Deserialize)]
        struct M {
            a: u8,
        }
        let raw = frame(r#"{"a":7}"#, &[b"one", "pässword".as_bytes()]);
        let len = raw.len();
        let body = tauri::ipc::InvokeBody::Raw(raw);
        let (m, s) = parse_secret_frame::<M>(&body, 2).unwrap();
        assert_eq!(m.a, 7);
        assert_eq!(s[0].as_slice(), b"one");
        assert_eq!(s[1].as_slice(), "pässword".as_bytes());
        assert_wiped(&body, len);
    }

    /// Checks the length too, so an emptied buffer cannot pass as wiped.
    fn assert_wiped(body: &tauri::ipc::InvokeBody, len: usize) {
        let tauri::ipc::InvokeBody::Raw(raw) = body else {
            panic!("Expected Raw body")
        };
        assert_eq!(raw.len(), len);
        assert!(raw.iter().all(|b| *b == 0), "IPC buffer must be wiped");
    }

    #[test]
    fn secret_frame_rejects_malformed() {
        #[derive(Deserialize)]
        struct M {}
        let ok = frame("{}", &[b"x"]);
        let mut trailing = ok.clone();
        trailing.push(0);
        let truncated = ok[..ok.len() - 1].to_vec();
        for raw in [trailing, truncated, vec![], vec![9, 9, 9, 9, 1]] {
            let len = raw.len();
            let body = tauri::ipc::InvokeBody::Raw(raw);
            assert!(parse_secret_frame::<M>(&body, 1).is_err());
            assert_wiped(&body, len);
        }
        let json = tauri::ipc::InvokeBody::Json(serde_json::json!({"password": "x"}));
        assert!(parse_secret_frame::<M>(&json, 1).is_err());
        // Too few secrets in the frame.
        let len = ok.len();
        let body = tauri::ipc::InvokeBody::Raw(ok);
        assert!(parse_secret_frame::<M>(&body, 2).is_err());
        assert_wiped(&body, len);
    }

    /// Passwords reach commands only through a raw frame (issues #115, #252):
    /// a `password` argument would arrive as an unwiped JSON string.
    #[test]
    fn no_command_takes_a_password_argument() {
        let source = include_str!("lib.rs");
        let code = source.split("\nmod tests {").next().unwrap();
        let mut names = Vec::new();
        for command in code.split("\n#[tauri::command").skip(1) {
            let signature = command.split('{').next().unwrap();
            assert!(!signature.contains("password:"), "{signature}");
            names.push(signature);
        }
        for name in [
            "recover_vault_from_backup",
            "reload_vault",
            "export_backup",
            "preview_import",
            "apply_import",
        ] {
            let signature = names
                .iter()
                .find(|s| s.contains(&format!("fn {name}(")))
                .unwrap();
            assert!(signature.contains("tauri::ipc::Request<"), "{name}");
        }
    }

    #[test]
    fn sync_folder_detection() {
        assert!(path_in_sync_folder(Path::new(
            r"C:\Users\a\OneDrive\Docs\vault.shush"
        )));
        assert!(path_in_sync_folder(Path::new(
            "/home/a/Dropbox/vault.shush"
        )));
        assert!(!path_in_sync_folder(Path::new(
            r"C:\Users\a\AppData\vault.shush"
        )));
    }

    /// Production default is too slow for many test cases; this still meets policy.
    const POLICY_MIN: KdfParams = KdfParams {
        mem_kib: KdfParams::POLICY_MIN_MEM_KIB,
        iterations: KdfParams::POLICY_MIN_ITERATIONS,
        parallelism: 1,
    };

    #[test]
    fn inspect_keyfile_reports_metadata_and_rejects_bad_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let kf = dir.path().join("vault.key");
        std::fs::write(&kf, [7u8; 32]).unwrap();
        let info = inspect_keyfile_blocking(&kf).unwrap();
        assert_eq!(info.file_name, "vault.key");
        assert_eq!(info.size_bytes, 32);
        assert!(!info.generated);

        let gen = dir.path().join("gen.key");
        crypto::keyfile::create_keyfile(&gen).unwrap();
        assert!(inspect_keyfile_blocking(&gen).unwrap().generated);
        let mut bytes = std::fs::read(&gen).unwrap();
        bytes[20] ^= 1;
        std::fs::write(&gen, bytes).unwrap();
        assert_eq!(
            inspect_keyfile_blocking(&gen).unwrap_err().code,
            "KEYFILE_CORRUPT"
        );

        let empty = dir.path().join("empty.key");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(
            inspect_keyfile_blocking(&empty).unwrap_err().code,
            "KEYFILE_EMPTY"
        );
        assert_eq!(
            inspect_keyfile_blocking(dir.path()).unwrap_err().code,
            "KEYFILE_IS_DIRECTORY"
        );
        assert_eq!(
            inspect_keyfile_blocking(&dir.path().join("nope"))
                .unwrap_err()
                .code,
            "KEYFILE_NOT_FOUND"
        );
    }

    #[test]
    fn create_then_unlock_with_generated_keyfile() {
        let dir = tempfile::tempdir().unwrap();
        let vault_file = dir.path().join("vault.shush");
        let key = dir.path().join("usb").join("vault.key");
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        let choice = KeyfileChoice::Generate {
            path: key.display().to_string(),
        };

        let v = create_vault_blocking(&vault_file, b"correct horse", &choice, 0x02, POLICY_MIN)
            .unwrap();
        assert_eq!(v.header().suite, CipherSuite::XChaCha20Poly1305);
        assert_eq!(
            std::fs::metadata(&key).unwrap().len(),
            crypto::keyfile::GENERATED_FILE_LEN as u64
        );

        let status = status_for(None, &vault_file, false, false, false);
        assert!(status.exists);
        assert!(!status.hide_names);
        assert!(status_for(None, &vault_file, false, false, true).hide_names);
        assert_eq!(status.keyfile_required, Some(true));
        assert!(status.error.is_none());

        let k = key.to_str();
        assert!(unlock_blocking(&vault_file, b"correct horse", k).is_ok());
        assert_eq!(
            unlock_blocking(&vault_file, b"correct horse", None)
                .unwrap_err()
                .code,
            "KEYFILE_REQUIRED"
        );
        assert_eq!(
            unlock_blocking(&vault_file, b"wrong horse", k)
                .unwrap_err()
                .code,
            "WRONG_CREDENTIALS"
        );
    }

    #[test]
    fn create_validations() {
        let dir = tempfile::tempdir().unwrap();
        let vault_file = dir.path().join("vault.shush");
        let none = KeyfileChoice::None;

        assert_eq!(
            create_vault_blocking(&vault_file, b"short", &none, 1, POLICY_MIN)
                .unwrap_err()
                .code,
            "WEAK_PASSWORD"
        );
        assert_eq!(
            create_vault_blocking(&vault_file, b"long enough", &none, 9, POLICY_MIN)
                .unwrap_err()
                .code,
            "VAULT_UNREADABLE"
        );
        let weak_kdf = KdfParams {
            mem_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        assert_eq!(
            create_vault_blocking(&vault_file, b"long enough", &none, 1, weak_kdf)
                .unwrap_err()
                .code,
            "WEAK_KDF"
        );
        assert!(!vault_file.exists());

        create_vault_blocking(&vault_file, b"long enough", &none, 1, POLICY_MIN).unwrap();
        assert_eq!(
            create_vault_blocking(&vault_file, b"long enough", &none, 1, POLICY_MIN)
                .unwrap_err()
                .code,
            "VAULT_EXISTS"
        );
    }

    #[test]
    fn generated_keyfile_is_removed_if_vault_creation_fails() {
        let dir = tempfile::tempdir().unwrap();
        let vault_file = dir.path().join("vault.shush");
        std::fs::write(&vault_file, b"existing").unwrap(); // forces VAULT_EXISTS
        let key = dir.path().join("new.key");
        let choice = KeyfileChoice::Generate {
            path: key.display().to_string(),
        };
        assert!(
            create_vault_blocking(&vault_file, b"long enough", &choice, 1, POLICY_MIN).is_err()
        );
        assert!(!key.exists());
    }

    #[test]
    fn unreadable_vault_reports_error_in_status() {
        let dir = tempfile::tempdir().unwrap();
        let vault_file = dir.path().join("vault.shush");
        std::fs::write(
            &vault_file,
            b"definitely not a vault, just text of some length",
        )
        .unwrap();
        let status = status_for(None, &vault_file, false, false, false);
        assert!(status.exists);
        assert!(!status.hide_names);
        assert!(status_for(None, &vault_file, false, false, true).hide_names);
        assert!(!status.can_delete);
        assert_eq!(status.error.unwrap().code, "VAULT_UNREADABLE");
        assert_eq!(
            unlock_blocking(&vault_file, b"pw", None).unwrap_err().code,
            "VAULT_UNREADABLE"
        );
        assert_eq!(
            authenticate_for_delete_blocking(&vault_file, b"pw", None)
                .unwrap_err()
                .code,
            "VAULT_UNREADABLE"
        );
    }

    #[test]
    fn corrupt_vault_with_valid_backup_can_authenticate_for_delete() {
        let dir = tempfile::tempdir().unwrap();
        let vault_file = dir.path().join("vault.shush");
        let bak_file = dir.path().join("vault.shush.bak");

        // Create a valid vault, then copy it to .bak and corrupt the main file.
        create_vault_blocking(
            &vault_file,
            b"correct horse",
            &KeyfileChoice::None,
            1,
            POLICY_MIN,
        )
        .unwrap();
        std::fs::copy(&vault_file, &bak_file).unwrap();
        std::fs::write(&vault_file, b"corrupted header content").unwrap();

        let status = status_for(None, &vault_file, false, false, false);
        assert!(status.exists);
        assert!(status.can_delete);
        let err = status.error.unwrap();
        assert_eq!(err.code, "VAULT_UNREADABLE");
        assert!(err.message.contains(".bak"));
        assert!(status.can_recover);

        // Header intact but the file cut short (issue #170): still offered.
        let good = std::fs::read(&bak_file).unwrap();
        std::fs::write(&vault_file, &good[..good.len() - 1]).unwrap();
        let cut = status_for(None, &vault_file, false, false, false);
        assert!(cut.can_recover);
        assert_eq!(cut.error.unwrap().code, "VAULT_UNREADABLE");
        std::fs::write(&vault_file, b"corrupted header content").unwrap();

        // Authenticating for delete with wrong password fails and returns WRONG_CREDENTIALS
        assert_eq!(
            authenticate_for_delete_blocking(&vault_file, b"wrong horse", None)
                .unwrap_err()
                .code,
            "WRONG_CREDENTIALS"
        );

        // Authenticating for delete with correct password succeeds against .bak
        assert!(authenticate_for_delete_blocking(&vault_file, b"correct horse", None).is_ok());
    }

    #[test]
    fn missing_vault_reports_missing_and_cannot_delete() {
        let dir = tempfile::tempdir().unwrap();
        let vault_file = dir.path().join("nonexistent.shush");
        let entry = vault::registry::VaultEntry {
            id: "v1".into(),
            name: "Missing".into(),
            path: vault_file.clone(),
            color: "crimson".into(),
        };
        let status = status_for(Some(&entry), &vault_file, false, false, false);
        assert!(!status.exists);
        assert!(!status.can_delete);
        let err = status.error.unwrap();
        assert_eq!(err.code, "VAULT_MISSING");
        assert!(err.message.contains("remove"));
    }

    #[test]
    fn reveal_path_in_explorer_returns_not_found_for_missing_path() {
        let dir = tempfile::tempdir().unwrap();
        let ghost = dir.path().join("ghost_dir").join("ghost.shush");
        let res = reveal_path_in_explorer(&ghost);
        assert_eq!(res.unwrap_err().code, "PATH_NOT_FOUND");
    }

    #[test]
    fn tampered_vault_reports_integrity_failure() {
        let dir = tempfile::tempdir().unwrap();
        let vault_file = dir.path().join("vault.shush");
        create_vault_blocking(
            &vault_file,
            b"long enough",
            &KeyfileChoice::None,
            1,
            POLICY_MIN,
        )
        .unwrap();
        let mut bytes = std::fs::read(&vault_file).unwrap();
        // A payload byte in both slots (the end of a slot is random fill).
        let fixed = vault::container::FIXED_LEN_V4;
        let slot_len = (bytes.len() - fixed) / vault::slots::SLOT_COUNT;
        let in_payload = CipherSuite::Aes256Gcm.nonce_len() + vault::slots::SLOT_HEADER_CT_LEN + 10;
        for i in 0..vault::slots::SLOT_COUNT {
            bytes[fixed + i * slot_len + in_payload] ^= 1;
        }
        std::fs::write(&vault_file, &bytes).unwrap();
        assert_eq!(
            unlock_blocking(&vault_file, b"long enough", None)
                .unwrap_err()
                .code,
            "VAULT_TAMPERED"
        );
    }

    fn vault_with_bak(dir: &Path) -> (PathBuf, PathBuf) {
        let vault_file = dir.join("vault.shush");
        let bak_file = dir.join("vault.shush.bak");
        create_vault_blocking(
            &vault_file,
            b"long enough",
            &KeyfileChoice::None,
            1,
            POLICY_MIN,
        )
        .unwrap();
        std::fs::copy(&vault_file, &bak_file).unwrap();
        (vault_file, bak_file)
    }

    #[test]
    fn newer_format_is_not_called_damaged_nor_deletable() {
        let dir = tempfile::tempdir().unwrap();
        let (vault_file, _bak) = vault_with_bak(dir.path());
        let mut bytes = std::fs::read(&vault_file).unwrap();
        bytes[5] = 0xEE; // a version this build does not know
        std::fs::write(&vault_file, &bytes).unwrap();
        let status = status_for(None, &vault_file, false, false, false);
        let err = status.error.unwrap();
        assert!(err.message.contains("newer version"), "{}", err.message);
        assert!(!err.message.contains("delete"), "{}", err.message);
        assert!(!status.can_recover);
        assert!(!status.can_delete);
        assert_eq!(
            authenticate_for_delete_blocking(&vault_file, b"long enough", None)
                .unwrap_err()
                .code,
            err.code
        );
    }

    #[test]
    fn zeroed_version_is_damage_not_a_newer_format() {
        let dir = tempfile::tempdir().unwrap();
        let (vault_file, _bak) = vault_with_bak(dir.path());
        let mut bytes = std::fs::read(&vault_file).unwrap();
        bytes[5] = 0;
        bytes[6] = 0;
        std::fs::write(&vault_file, &bytes).unwrap();
        let status = status_for(None, &vault_file, false, false, false);
        let err = status.error.unwrap();
        assert!(!err.message.contains("newer version"), "{}", err.message);
        assert!(status.can_recover && status.can_delete);
        assert!(authenticate_for_delete_blocking(&vault_file, b"long enough", None).is_ok());
    }

    #[test]
    fn truncated_body_deletes_through_the_backup_and_takes_its_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let (vault_file, bak_file) = vault_with_bak(dir.path());
        // The damaged main file has a header that still reads but differs
        // from `.bak` (another cipher): the status must describe `.bak`.
        let other = dir.path().join("other.shush");
        create_vault_blocking(&other, b"long enough", &KeyfileChoice::None, 2, POLICY_MIN).unwrap();
        let cut = std::fs::read(&other).unwrap();
        std::fs::write(&vault_file, &cut[..cut.len() - 1]).unwrap();
        assert!(
            vault::read_header(&vault_file).is_ok(),
            "header still reads"
        );
        let status = status_for(None, &vault_file, false, false, false);
        assert!(status.can_delete && status.can_recover);
        assert_eq!(status.cipher.as_ref().map(|c| c.id), Some(1), "from .bak");
        assert!(authenticate_for_delete_blocking(&vault_file, b"long enough", None).is_ok());

        // No usable backup: nothing can authenticate, so no Delete button.
        std::fs::remove_file(&bak_file).unwrap();
        let status = status_for(None, &vault_file, false, false, false);
        assert!(!status.can_delete && !status.can_recover);
        assert!(status.error.is_some());
    }

    #[test]
    fn payload_bit_rot_recovers_from_the_backup_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let (vault_file, bak_file) = vault_with_bak(dir.path());
        let good = std::fs::read(&bak_file).unwrap();
        let mut bytes = good.clone();
        let fixed = vault::container::FIXED_LEN_V4;
        let slot_len = (bytes.len() - fixed) / vault::slots::SLOT_COUNT;
        let in_payload = CipherSuite::Aes256Gcm.nonce_len() + vault::slots::SLOT_HEADER_CT_LEN + 10;
        for i in 0..vault::slots::SLOT_COUNT {
            bytes[fixed + i * slot_len + in_payload] ^= 1;
        }
        std::fs::write(&vault_file, &bytes).unwrap();

        assert!(authenticate_for_delete_blocking(&vault_file, b"long enough", None).is_ok());
        assert_eq!(
            authenticate_for_delete_blocking(&vault_file, b"wrong horse", None)
                .unwrap_err()
                .code,
            "WRONG_CREDENTIALS"
        );
        let rotted = |pw: &'static [u8]| {
            move |b: &[u8]| -> Result<bool, CmdError> {
                match OpenVault::unlock(b, pw, None) {
                    Ok(_) => Ok(false),
                    Err(VaultError::Crypto(CryptoError::AuthenticationFailed)) => Ok(true),
                    Err(e) => Err(e.into()),
                }
            }
        };
        let verify = |pw: &'static [u8]| {
            move |b: &[u8]| -> Result<(), CmdError> {
                OpenVault::unlock(b, pw, None).map(drop).map_err(Into::into)
            }
        };
        assert_eq!(
            vault::recover::recover_from_backup(
                &vault_file,
                rotted(b"wrong horse"),
                verify(b"wrong horse")
            )
            .unwrap_err()
            .code,
            "WRONG_CREDENTIALS"
        );
        assert_eq!(std::fs::read(&vault_file).unwrap(), bytes);
        vault::recover::recover_from_backup(
            &vault_file,
            rotted(b"long enough"),
            verify(b"long enough"),
        )
        .unwrap();
        assert_eq!(std::fs::read(&vault_file).unwrap(), good);
    }

    #[test]
    fn read_only_vault_status_and_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let vault_file = dir.path().join("vault.shush");
        let v = create_vault_blocking(
            &vault_file,
            b"correct horse",
            &KeyfileChoice::None,
            0x01,
            POLICY_MIN,
        )
        .unwrap();

        // Mark the file read-only on disk.
        let mut perms = std::fs::metadata(&vault_file).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&vault_file, perms).unwrap();

        let status = status_for(None, &vault_file, false, false, false);
        assert!(status.exists);
        assert!(status.read_only);

        // Verify summary reports read-only.
        let s = summary(&vault_file, &v, true);
        assert!(s.read_only);

        // Revert permissions so tempdir can clean up cleanly on drop.
        let mut perms = std::fs::metadata(&vault_file).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(&vault_file, perms);
    }

    #[test]
    fn navigation_is_limited_to_the_bundled_frontend() {
        let ok = |u: &str| is_app_url(&u.parse().unwrap());
        assert!(ok("http://tauri.localhost/"));
        assert!(ok("http://tauri.localhost/index.html#x"));
        assert!(ok("https://tauri.localhost/"));
        assert!(ok("tauri://localhost/"));
        assert!(!ok("http://tauri.localhost:8080/"));
        assert!(!ok("https://evil.example/"));
        assert!(!ok("http://tauri.localhost.evil.example/"));
        assert!(!ok("file:///C:/Windows/win.ini"));
        assert!(!ok("javascript:alert(1)"));
        assert!(!ok("data:text/html,<script>1</script>"));
        assert!(!ok("http://localhost:1421/"));
        assert_eq!(ok("http://localhost:1420/"), cfg!(debug_assertions));
    }

    /// Issue #20: every handler command must be declared in build.rs (or the
    /// ACL denies it everywhere), the main window must be granted each one,
    /// and the Spotlight window must stay on a short allowlist with nothing
    /// that returns secrets, exports, imports or manages vaults.
    #[test]
    fn command_permissions_match_handler_and_scope_spotlight() {
        fn quoted(block: &str) -> Vec<String> {
            block
                .split('"')
                .skip(1)
                .step_by(2)
                .map(str::to_owned)
                .collect()
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let lib = std::fs::read_to_string(root.join("src/lib.rs")).unwrap();
        let start = lib.find("generate_handler![").unwrap() + "generate_handler![".len();
        let end = start + lib[start..].find(']').unwrap();
        let mut handler: Vec<String> = lib[start..end]
            .split(',')
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty())
            .collect();
        handler.sort();

        let build = std::fs::read_to_string(root.join("build.rs")).unwrap();
        let start = build.find("COMMANDS: &[&str] = &[").unwrap();
        let end = start + build[start..].find("];").unwrap();
        let mut declared = quoted(&build[start..end]);
        declared.sort();
        assert_eq!(
            handler, declared,
            "build.rs COMMANDS out of sync with generate_handler!"
        );

        let caps = |name: &str| -> Vec<String> {
            let text = std::fs::read_to_string(root.join("capabilities").join(name)).unwrap();
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            v["permissions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap().to_owned())
                .collect()
        };
        let main = caps("main.json");
        for cmd in &handler {
            let perm = format!("allow-{}", cmd.replace('_', "-"));
            assert!(main.contains(&perm), "main window lacks {perm}");
        }

        let mut spotlight = caps("spotlight.json");
        spotlight.sort();
        assert_eq!(
            spotlight,
            [
                "allow-bridge-autotype",
                "allow-copy-field",
                "allow-hide-spotlight",
                "allow-list-items",
                "allow-open-main-window",
                "allow-vault-status",
                "core:event:default",
            ]
        );
        let files: Vec<_> = std::fs::read_dir(root.join("capabilities"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(files.len(), 2, "unexpected capability file: {files:?}");
    }

    #[test]
    fn debug_app_identifier_isolation() {
        assert_eq!(debug_app_identifier(None), "com.shush.vault.debug");
        let p1 = Path::new("C:\\temp\\scratch\\vault.shush");
        let p2 = Path::new("c:/temp/scratch/vault.shush");
        let id1 = debug_app_identifier(Some(p1));
        let id2 = debug_app_identifier(Some(p2));
        assert!(id1.starts_with("com.shush.vault.debug-"));
        assert_eq!(
            id1, id2,
            "path normalization should yield identical identifiers"
        );

        let p3 = Path::new("C:\\temp\\other\\vault.shush");
        let id3 = debug_app_identifier(Some(p3));
        assert_ne!(
            id1, id3,
            "different scratch vaults get distinct identifiers"
        );
    }

    #[test]
    fn resolve_webview_data_dir_precedence() {
        let explicit = resolve_webview_data_dir(
            Some("C:\\custom\\wv2".into()),
            Some("C:\\scratch\\vault.shush".into()),
        );
        assert_eq!(explicit, Some(PathBuf::from("C:\\custom\\wv2")));

        let from_vault = resolve_webview_data_dir(None, Some("C:\\scratch\\vault.shush".into()));
        assert_eq!(from_vault, Some(PathBuf::from("C:\\scratch\\webview2")));

        let none = resolve_webview_data_dir(None, None);
        assert_eq!(none, None);
    }

    #[test]
    fn parse_unlock_request_raw_payload_wipes_buffer() {
        let mut raw = Vec::new();
        let flags: u8 = 1 | 2; // vault_id + keyfile_path
        raw.push(flags);
        let vid = b"test-vault-id-42";
        raw.extend_from_slice(&(vid.len() as u16).to_le_bytes());
        raw.extend_from_slice(vid);
        let kf = b"C:\\path\\to\\key.kf";
        raw.extend_from_slice(&(kf.len() as u16).to_le_bytes());
        raw.extend_from_slice(kf);
        let pw = b"super-secret-password-123";
        raw.extend_from_slice(pw);

        let initial_len = raw.len();
        let body = tauri::ipc::InvokeBody::Raw(raw);
        let parsed = parse_unlock_request(&body).expect("successful parse");

        assert_eq!(parsed.vault_id.as_deref(), Some("test-vault-id-42"));
        assert_eq!(parsed.keyfile_path.as_deref(), Some("C:\\path\\to\\key.kf"));
        assert_eq!(&parsed.password[..], pw);

        // Verify that Tauri's raw buffer has been wiped in place to zeroes
        if let tauri::ipc::InvokeBody::Raw(wiped) = body {
            assert_eq!(wiped.len(), initial_len);
            assert!(
                wiped.iter().all(|&b| b == 0),
                "Raw buffer must be wiped to zeroes"
            );
        } else {
            panic!("Expected Raw body");
        }
    }

    #[test]
    fn parse_unlock_request_rejected_payload_wipes_buffer() {
        // flags: vault_id, with a length that runs past the end of the frame.
        let mut raw = vec![1u8, 0xff, 0xff];
        raw.extend_from_slice(b"super-secret-password-123");
        let len = raw.len();
        let body = tauri::ipc::InvokeBody::Raw(raw);
        assert!(parse_unlock_request(&body).is_err());

        let tauri::ipc::InvokeBody::Raw(wiped) = body else {
            panic!("Expected Raw body");
        };
        assert_eq!(wiped.len(), len);
        assert!(wiped.iter().all(|&b| b == 0), "Raw buffer must be wiped");
    }

    #[test]
    fn parse_unlock_request_json_payload_compat() {
        let val = serde_json::json!({
            "password": "json-secret-password",
            "keyfile_path": "my.key",
            "vault_id": "vid-1",
        });
        let body = tauri::ipc::InvokeBody::Json(val);
        let parsed = parse_unlock_request(&body).expect("successful JSON parse");
        assert_eq!(parsed.vault_id.as_deref(), Some("vid-1"));
        assert_eq!(parsed.keyfile_path.as_deref(), Some("my.key"));
        assert_eq!(&parsed.password[..], b"json-secret-password");
    }

    #[test]
    fn vault_unlock_and_lock_wipes_master_password_from_memory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hygiene.shush");
        // The canary is built at runtime from a reversed literal, so the real byte string
        // appears in no source file and no binary section. Other tests read the .rs sources
        // as text (permissions and network-gate checks); a verbatim literal left those copies
        // in freed heap, and this process-wide scan then counted them (#239, #223). The test
        // owns its copy and wipes it on drop. black_box keeps an optimized build from folding
        // the reversal back into a constant.
        let canary = zeroize::Zeroizing::new(
            std::hint::black_box(b"__66778899_TSET_TERCES_PM_YRANAC__")
                .iter()
                .rev()
                .copied()
                .collect::<Vec<u8>>(),
        );
        let canary_pw: &[u8] = &canary;

        let options = CreateOptions {
            suite: CipherSuite::Aes256Gcm,
            kdf: POLICY_MIN,
        };
        let vault = OpenVault::create(canary_pw, None, options).unwrap();
        std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
        drop(vault);

        // Open the vault
        let bytes = std::fs::read(&path).unwrap();
        let opened = OpenVault::unlock(&bytes, canary_pw, None).unwrap();
        assert_eq!(opened.data().items.len(), 0);

        // Lock the vault (drop OpenVault)
        drop(opened);

        // Memory scan: canary password must not linger in accessible heap memory
        #[cfg(windows)]
        {
            let matches = os::memory::count_occurrences_in_process_memory(canary_pw);
            assert_eq!(matches, 0, "Master password must be zeroized after lock");
        }
    }
}
