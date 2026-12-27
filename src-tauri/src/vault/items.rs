//! Item CRUD on the decrypted vault (roadmap Step 4).
//!
//! The UI only ever receives *redacted* views ([`ItemSummary`], [`ItemDetail`]).
//! Passwords and TOTP secrets stay in Rust: they are acted on via clipboard /
//! TOTP commands, or revealed one at a time on explicit request (issue #6).
//! Edits use `Option` for secrets: `None` means "keep the current value", so an
//! edit form never needs the existing password in JavaScript.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::hlc::{self, Hlc};
use super::models::{
    now_rfc3339, rfc3339_from_unix, BaseItem, Folder, LoginItem, PasswordHistoryEntry,
    SecureNoteItem, Tombstone, VaultData, VaultItem,
};
use crate::crypto::fill_random;

const MAX_TITLE: usize = 256;
const MAX_SHORT: usize = 4096;
const MAX_LONG: usize = 1024 * 1024;
const MAX_TAGS: usize = 32;
const MAX_FOLDER_NAME: usize = 64;
const MAX_FOLDERS: usize = 200;
/// Newest entries kept per login (issue #19: history must be bounded).
pub const MAX_HISTORY: usize = 50;
/// Days a deletion tombstone is kept (issue #19 GC horizon). A backup or
/// peer older than this can resurrect the item; the merge docs say so.
pub const TOMBSTONE_TTL_DAYS: u64 = 365;
/// Most tombstones kept; the oldest are dropped first (bounded payload).
pub const MAX_TOMBSTONES: usize = 10_000;
/// Cap on [`VaultData::foreign_identity_keys`]; see `adopt_identity_keys`.
pub(super) const MAX_FOREIGN_IDENTITY_KEYS: usize = 16;

/// Item type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// A login.
    Login,
    /// A secure note.
    SecureNote,
}

/// What the editor submits.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ItemDraft {
    /// Title (required).
    pub title: String,
    /// Login username.
    #[serde(default)]
    pub username: String,
    /// `None` keeps the current password; `Some("")` clears it.
    #[serde(default)]
    pub password: Option<SecretInput>,
    /// Login URL.
    #[serde(default)]
    pub url: String,
    /// `None` keeps the current TOTP secret; `Some("")` removes it.
    #[serde(default)]
    pub totp: Option<SecretInput>,
    /// Plain notes.
    #[serde(default)]
    pub notes: String,
    /// Secure note body (Markdown).
    #[serde(default)]
    pub content: String,
    /// Favorite flag.
    #[serde(default)]
    pub favorite: bool,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Folder id, or `None` for no folder.
    #[serde(default)]
    pub folder_id: Option<String>,
    /// Browser bridge subdomain opt-in (issue #152). `None` keeps the current value.
    #[serde(default)]
    pub match_subdomains: Option<bool>,
}

/// A secret string received from the UI, wiped when dropped.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct SecretInput(String);

impl SecretInput {
    /// Borrows the value.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretInput {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretInput([REDACTED])")
    }
}

impl From<&str> for SecretInput {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<String> for SecretInput {
    fn from(s: String) -> Self {
        Self(s)
    }
}

/// Validation / lookup failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ItemError {
    /// No item with this id.
    #[error("item not found")]
    NotFound,
    /// A field failed validation.
    #[error("{0}")]
    Invalid(String),
}

/// One row of the item list. No secrets.
#[derive(Debug, Clone, Serialize)]
pub struct ItemSummary {
    /// Item id.
    pub id: String,
    /// Type.
    pub kind: ItemKind,
    /// Title.
    pub title: String,
    /// Username for logins, empty for notes.
    pub subtitle: String,
    /// Host part of the URL (for badges / search).
    pub host: String,
    /// Favorite flag.
    pub favorite: bool,
    /// Folder id, if any.
    pub folder_id: Option<String>,
    /// Whether a TOTP secret is configured.
    pub has_totp: bool,
    /// Last modification time.
    pub updated_at: String,
}

/// Item detail for display / editing. Contains no password or TOTP secret.
#[derive(Debug, Clone, Serialize)]
pub struct ItemDetail {
    /// Item id.
    pub id: String,
    /// Type.
    pub kind: ItemKind,
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
    /// URL.
    pub url: String,
    /// Plain notes.
    pub notes: String,
    /// Secure note body.
    pub content: String,
    /// Tags.
    pub tags: Vec<String>,
    /// Folder id, if any.
    pub folder_id: Option<String>,
    /// Favorite flag.
    pub favorite: bool,
    /// Whether a password is stored.
    pub has_password: bool,
    /// Whether a TOTP secret is stored.
    pub has_totp: bool,
    /// Number of archived passwords.
    pub history_count: usize,
    /// Whether the browser bridge also matches subdomains of the URL.
    pub match_subdomains: bool,
    /// Attached files (metadata only).
    pub attachments: Vec<AttachmentInfo>,
    /// Creation time.
    pub created_at: String,
    /// Last modification time.
    pub updated_at: String,
}

/// Attachment metadata for the UI (never the file contents).
#[derive(Debug, Clone, Serialize)]
pub struct AttachmentInfo {
    /// Attachment id.
    pub id: String,
    /// Original file name.
    pub filename: String,
    /// MIME type.
    pub mime_type: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// RFC 3339 time it was added.
    pub created_at: String,
}

/// A secret field that can be copied / revealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretField {
    /// The login password.
    Password,
    /// The login username (not secret, but copied through the same path).
    Username,
    /// The current TOTP code (computed at copy time).
    Totp,
}

/// Lower-case hex, written into a buffer sized up front so no partial copy
/// is left behind by a reallocation (the identity key goes through here).
fn to_hex(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(HEX[usize::from(x >> 4)] as char);
        s.push(HEX[usize::from(x & 0x0f)] as char);
    }
    s
}

/// Decodes a 32-byte hex key into a wiped fixed buffer; `None` if malformed.
fn key_from_hex(s: &str) -> Option<Zeroizing<[u8; 32]>> {
    let raw = s.as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    for (i, pair) in raw.chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        key[i] = (hi * 16 + lo) as u8;
    }
    Some(key)
}

/// Keyed digest of a login identity (issue #138): hex
/// `HMAC-SHA256(identity_key, host || 0x00 || lower(username))`.
fn identity_digest(key: &[u8; 32], host: &str, username: &str) -> String {
    use hmac::{Hmac, Mac};
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(key).expect("any key length");
    m.update(host.as_bytes());
    m.update(&[0]);
    m.update(username.trim().to_ascii_lowercase().as_bytes());
    to_hex(&m.finalize().into_bytes())
}

/// Random UUID v4 (RFC 9562) from the OS CSPRNG.
pub fn new_id() -> String {
    let mut b = [0u8; 16];
    fill_random(&mut b).expect("OS RNG unavailable");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = |r: std::ops::Range<usize>| b[r].iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        h(0..4),
        h(4..6),
        h(6..8),
        h(8..10),
        h(10..16)
    )
}

fn check(name: &str, value: &str, max: usize) -> Result<(), ItemError> {
    if value.len() > max {
        return Err(ItemError::Invalid(format!("{name} is too long")));
    }
    Ok(())
}

fn validate(kind: ItemKind, d: &ItemDraft) -> Result<(), ItemError> {
    if d.title.trim().is_empty() {
        return Err(ItemError::Invalid("Title is required".into()));
    }
    check("Title", &d.title, MAX_TITLE)?;
    check("Username", &d.username, MAX_SHORT)?;
    check("URL", &d.url, MAX_SHORT)?;
    check("Notes", &d.notes, MAX_LONG)?;
    check("Note", &d.content, MAX_LONG)?;
    if let Some(p) = &d.password {
        check("Password", p.as_str(), MAX_SHORT)?;
    }
    if d.tags.len() > MAX_TAGS || d.tags.iter().any(|t| t.len() > MAX_TITLE) {
        return Err(ItemError::Invalid("Too many or too long tags".into()));
    }
    if let Some(t) = d
        .totp
        .as_ref()
        .map(SecretInput::as_str)
        .filter(|t| !t.trim().is_empty())
    {
        if kind != ItemKind::Login {
            return Err(ItemError::Invalid(
                "Only logins can have a TOTP secret".into(),
            ));
        }
        crate::totp::parse(t).map_err(|e| ItemError::Invalid(format!("TOTP: {e}")))?;
    }
    Ok(())
}

/// Lower-cased host of a URL, without `www.`, port or credentials.
pub(crate) fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = host.split(':').next().unwrap_or("");
    host.trim_start_matches("www.").to_ascii_lowercase()
}

/// Identity host used to match an imported login against an existing one
/// (issue #19): IDNA to punycode (so a Unicode look-alike never equals its
/// ASCII twin, and `bücher.de` equals `xn--bcher-kva.de`), lower case, one
/// trailing dot and a leading `www.` removed; scheme, port, path and
/// credentials ignored. No registrable-domain (eTLD+1) folding: distinct
/// subdomains can hold distinct accounts, and folding them would archive one
/// account's password into another's history.
pub(crate) fn canonical_host(url: &str) -> String {
    let s = url.trim();
    if s.is_empty() {
        return String::new();
    }
    let parsed = match url::Url::parse(s) {
        Ok(u) if s.contains("://") => Some(u),
        _ => url::Url::parse(&format!("https://{s}")).ok(),
    };
    let host = match parsed.as_ref().and_then(|u| u.host()) {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => format!("[{ip}]"),
        None => return host_of(s),
    };
    let host = host.strip_suffix('.').unwrap_or(&host);
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

fn clean_tags(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tags.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(t)) {
            out.push(t.to_string());
        }
    }
    out
}

pub(super) fn base(item: &VaultItem) -> &BaseItem {
    match item {
        VaultItem::Login(l) => &l.base,
        VaultItem::SecureNote(n) => &n.base,
    }
}

pub(super) fn base_mut(item: &mut VaultItem) -> &mut BaseItem {
    match item {
        VaultItem::Login(l) => &mut l.base,
        VaultItem::SecureNote(n) => &mut n.base,
    }
}

fn kind(item: &VaultItem) -> ItemKind {
    match item {
        VaultItem::Login(_) => ItemKind::Login,
        VaultItem::SecureNote(_) => ItemKind::SecureNote,
    }
}

fn non_empty(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

impl VaultData {
    fn find(&self, id: &str) -> Result<&VaultItem, ItemError> {
        self.items
            .iter()
            .find(|i| base(i).id == id)
            .ok_or(ItemError::NotFound)
    }

    fn find_mut(&mut self, id: &str) -> Result<&mut VaultItem, ItemError> {
        self.items
            .iter_mut()
            .find(|i| base(i).id == id)
            .ok_or(ItemError::NotFound)
    }

    /// Adds a new item and returns its id.
    pub fn create_item(&mut self, kind: ItemKind, d: &ItemDraft) -> Result<String, ItemError> {
        validate(kind, d)?;
        self.check_folder(d.folder_id.as_deref())?;
        let now = now_rfc3339();
        let base = BaseItem {
            id: new_id(),
            title: d.title.trim().to_string(),
            folder_id: d.folder_id.clone(),
            tags: clean_tags(&d.tags),
            favorite: d.favorite,
            notes: d.notes.clone(),
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now.clone(),
            last_used_at: None,
            hlc: Some(self.next_hlc()),
        };
        let id = base.id.clone();
        self.items.push(match kind {
            ItemKind::Login => VaultItem::Login(LoginItem {
                base,
                username: d.username.trim().to_string(),
                password: d
                    .password
                    .as_ref()
                    .map_or_else(String::new, |p| p.as_str().to_string()),
                url: d.url.trim().to_string(),
                totp_secret: non_empty(d.totp.as_ref().map(SecretInput::as_str)),
                password_history: vec![],
                match_subdomains: d.match_subdomains.unwrap_or(false),
            }),
            ItemKind::SecureNote => VaultItem::SecureNote(SecureNoteItem {
                base,
                content: d.content.clone(),
            }),
        });
        self.updated_at = now;
        Ok(id)
    }

    /// Applies an edit. Changing a login password archives the previous one.
    pub fn update_item(&mut self, id: &str, d: &ItemDraft) -> Result<(), ItemError> {
        let k = kind(self.find(id)?);
        validate(k, d)?;
        self.check_folder(d.folder_id.as_deref())?;
        let now = now_rfc3339();
        let clock = self.next_hlc();
        let item = self.find_mut(id)?;
        {
            let b = base_mut(item);
            b.hlc = Some(clock);
            b.title = d.title.trim().to_string();
            b.tags = clean_tags(&d.tags);
            b.favorite = d.favorite;
            b.notes = d.notes.clone();
            b.folder_id = d.folder_id.clone();
            b.updated_at = now.clone();
        }
        match item {
            VaultItem::Login(l) => {
                l.username = d.username.trim().to_string();
                l.url = d.url.trim().to_string();
                if let Some(new) = d.password.as_ref().map(SecretInput::as_str) {
                    if new != l.password {
                        let old = std::mem::replace(&mut l.password, new.to_string());
                        if !old.is_empty() {
                            l.password_history.push(PasswordHistoryEntry {
                                password: old,
                                changed_at: now.clone(),
                                source: None,
                                status: Some("active_superseded".into()),
                            });
                            let excess = l.password_history.len().saturating_sub(MAX_HISTORY);
                            l.password_history.drain(..excess);
                        }
                    }
                }
                if let Some(t) = &d.totp {
                    l.totp_secret = non_empty(Some(t.as_str()));
                }
                if let Some(m) = d.match_subdomains {
                    l.match_subdomains = m;
                }
            }
            VaultItem::SecureNote(n) => n.content = d.content.clone(),
        }
        self.updated_at = now;
        Ok(())
    }

    fn check_folder(&self, id: Option<&str>) -> Result<(), ItemError> {
        match id {
            Some(id) if !self.folders.iter().any(|f| f.id == id) => {
                Err(ItemError::Invalid("That folder no longer exists".into()))
            }
            _ => Ok(()),
        }
    }

    fn folder_name(&self, name: &str, except: Option<&str>) -> Result<String, ItemError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(ItemError::Invalid("Folder name is required".into()));
        }
        if name.chars().count() > MAX_FOLDER_NAME {
            return Err(ItemError::Invalid("Folder name is too long".into()));
        }
        if self
            .folders
            .iter()
            .any(|f| Some(f.id.as_str()) != except && f.name.eq_ignore_ascii_case(name))
        {
            return Err(ItemError::Invalid(
                "A folder with that name already exists".into(),
            ));
        }
        Ok(name.to_string())
    }

    /// Creates a folder and returns its id.
    pub fn create_folder(&mut self, name: &str) -> Result<String, ItemError> {
        if self.folders.len() >= MAX_FOLDERS {
            return Err(ItemError::Invalid("Too many folders".into()));
        }
        let name = self.folder_name(name, None)?;
        let id = new_id();
        self.folders.push(Folder {
            id: id.clone(),
            name,
            icon: None,
        });
        self.folders.sort_by_key(|f| f.name.to_lowercase());
        self.updated_at = now_rfc3339();
        Ok(id)
    }

    /// Renames a folder.
    pub fn rename_folder(&mut self, id: &str, name: &str) -> Result<(), ItemError> {
        let name = self.folder_name(name, Some(id))?;
        let f = self
            .folders
            .iter_mut()
            .find(|f| f.id == id)
            .ok_or(ItemError::NotFound)?;
        f.name = name;
        self.folders.sort_by_key(|f| f.name.to_lowercase());
        self.updated_at = now_rfc3339();
        Ok(())
    }

    /// Deletes a folder. Its items are kept and moved to "no folder".
    /// Returns how many items were moved.
    pub fn delete_folder(&mut self, id: &str) -> Result<usize, ItemError> {
        let before = self.folders.len();
        self.folders.retain(|f| f.id != id);
        if self.folders.len() == before {
            return Err(ItemError::NotFound);
        }
        let mut moved = 0;
        for item in &mut self.items {
            let b = base_mut(item);
            if b.folder_id.as_deref() == Some(id) {
                b.folder_id = None;
                moved += 1;
            }
        }
        self.updated_at = now_rfc3339();
        Ok(moved)
    }

    /// Removes an item and leaves a tombstone, so a later merge of an older
    /// backup (or a sync peer) cannot bring it back (issue #19).
    pub fn delete_item(&mut self, id: &str) -> Result<(), ItemError> {
        let identity = self.item_identity(id);
        let before = self.items.len();
        self.items.retain(|i| base(i).id != id);
        if self.items.len() == before {
            return Err(ItemError::NotFound);
        }
        let now = now_rfc3339();
        let clock = self.next_hlc();
        self.tombstones.retain(|t| t.id != id);
        self.tombstones.push(Tombstone {
            id: id.to_string(),
            deleted_at: now.clone(),
            hlc: Some(clock),
            identity,
        });
        self.gc_tombstones();
        self.updated_at = now;
        Ok(())
    }

    /// Digest of the login `id` under this vault's own key, creating the key
    /// if needed. `None` if there is no such login or it has no host.
    pub(super) fn item_identity(&mut self, id: &str) -> Option<String> {
        let (host, username) = self.items.iter().find_map(|i| match i {
            VaultItem::Login(l) if l.base.id == id => {
                Some((canonical_host(&l.url), l.username.as_str()))
            }
            _ => None,
        })?;
        if host.is_empty() {
            return None;
        }
        let key = match key_from_hex(&self.identity_key) {
            Some(k) => k,
            None => {
                let mut k = Zeroizing::new([0u8; 32]);
                fill_random(&mut k[..]).expect("OS RNG unavailable");
                self.identity_key.zeroize();
                self.identity_key = to_hex(&k[..]);
                k
            }
        };
        Some(identity_digest(&key, &host, username))
    }

    /// Remembers the identity keys of another vault (a restored backup or a
    /// sync peer), so the deleted-login digests in tombstones copied from it
    /// still match (issues #138, #256). A vault with no key of its own takes
    /// the other's; otherwise its own stays and the other's are kept beside it.
    ///
    /// The other vault's own key always gets a place, as the newest. Keys it
    /// only learnt elsewhere fill free places and never push out a held one.
    pub fn adopt_identity_keys(&mut self, other: &VaultData) {
        let direct = &other.identity_key;
        if key_from_hex(direct).is_some() && *direct != self.identity_key {
            if key_from_hex(&self.identity_key).is_none() {
                self.identity_key.zeroize();
                self.identity_key = direct.clone();
            } else {
                let keys = &mut self.foreign_identity_keys;
                if let Some(i) = keys.iter().position(|k| k == direct) {
                    keys.remove(i).zeroize();
                }
                while keys.len() >= MAX_FOREIGN_IDENTITY_KEYS {
                    keys.remove(0).zeroize();
                }
                keys.push(direct.clone());
            }
        }
        // Newest first, each put at the front: the first to be evicted later.
        for key in other.foreign_identity_keys.iter().rev() {
            if self.foreign_identity_keys.len() >= MAX_FOREIGN_IDENTITY_KEYS {
                break;
            }
            if key_from_hex(key).is_some()
                && *key != self.identity_key
                && !self.foreign_identity_keys.contains(key)
            {
                self.foreign_identity_keys.insert(0, key.clone());
            }
        }
    }

    /// Whether this vault holds any usable identity key, so that the digests
    /// in its tombstones can be matched by a vault that adopts its keys.
    pub(super) fn has_identity_key(&self) -> bool {
        std::iter::once(&self.identity_key)
            .chain(&self.foreign_identity_keys)
            .any(|k| key_from_hex(k).is_some())
    }

    /// Whether a login with this canonical host and username was deleted
    /// from this vault (matched by keyed digest, issue #138).
    pub fn is_login_deleted(&self, host: &str, username: &str) -> bool {
        if host.is_empty() || self.tombstones.iter().all(|t| t.identity.is_none()) {
            return false;
        }
        let digests: Vec<String> = std::iter::once(&self.identity_key)
            .chain(&self.foreign_identity_keys)
            .filter_map(|k| key_from_hex(k))
            .map(|k| identity_digest(&k, host, username))
            .collect();
        self.tombstones
            .iter()
            .filter_map(|t| t.identity.as_ref())
            .any(|d| digests.contains(d))
    }

    /// Issues the next hybrid logical clock value for a local change.
    pub fn next_hlc(&mut self) -> Hlc {
        if self.device_id.is_empty() {
            self.device_id = new_id();
        }
        let h = Hlc::next(self.last_hlc.as_ref(), hlc::now_ms(), &self.device_id);
        self.last_hlc = Some(h.clone());
        h
    }

    /// Whether `id` was deleted (and its tombstone has not expired).
    pub fn is_tombstoned(&self, id: &str) -> bool {
        self.tombstones.iter().any(|t| t.id == id)
    }

    /// Drops tombstones past the GC horizon, then the oldest beyond
    /// [`MAX_TOMBSTONES`]. Wall-clock skew only shifts when a marker expires.
    pub fn gc_tombstones(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // Fixed-width RFC 3339 UTC strings sort chronologically.
        let horizon = rfc3339_from_unix(now.saturating_sub(TOMBSTONE_TTL_DAYS * 86_400));
        self.tombstones.retain(|t| t.deleted_at >= horizon);
        if self.tombstones.len() > MAX_TOMBSTONES {
            self.tombstones
                .sort_by(|a, b| a.deleted_at.cmp(&b.deleted_at));
            let excess = self.tombstones.len() - MAX_TOMBSTONES;
            self.tombstones.drain(..excess);
        }
    }

    /// Erases a login's password history (explicit purge, issue #19), e.g.
    /// after a breach so old passwords stop sitting in the vault. Returns how
    /// many entries were removed.
    pub fn purge_history(&mut self, id: &str) -> Result<usize, ItemError> {
        let VaultItem::Login(l) = self.find_mut(id)? else {
            return Err(ItemError::Invalid(
                "Only logins have password history".into(),
            ));
        };
        let n = l.password_history.len();
        if n > 0 {
            let clock = self.next_hlc();
            let VaultItem::Login(l) = self.find_mut(id)? else {
                unreachable!("checked above")
            };
            l.base.hlc = Some(clock);
            // `zeroize` wipes each password before the entries are freed.
            l.password_history.zeroize();
            l.base.updated_at = now_rfc3339();
            self.updated_at = now_rfc3339();
        }
        Ok(n)
    }

    /// Sets the favorite flag.
    pub fn set_favorite(&mut self, id: &str, favorite: bool) -> Result<(), ItemError> {
        self.find(id)?;
        let clock = self.next_hlc();
        let b = base_mut(self.find_mut(id)?);
        b.favorite = favorite;
        b.hlc = Some(clock);
        Ok(())
    }

    /// Records that a secret of this item was used (copied).
    pub fn touch_used(&mut self, id: &str) -> Result<(), ItemError> {
        base_mut(self.find_mut(id)?).last_used_at = Some(now_rfc3339());
        Ok(())
    }

    /// Redacted list, favorites first, then by title.
    pub fn summaries(&self) -> Vec<ItemSummary> {
        let mut out: Vec<ItemSummary> = self
            .items
            .iter()
            .map(|i| {
                let b = base(i);
                let (subtitle, host, has_totp) = match i {
                    VaultItem::Login(l) => {
                        (l.username.clone(), host_of(&l.url), l.totp_secret.is_some())
                    }
                    VaultItem::SecureNote(_) => (String::new(), String::new(), false),
                };
                ItemSummary {
                    id: b.id.clone(),
                    kind: kind(i),
                    title: b.title.clone(),
                    subtitle,
                    host,
                    favorite: b.favorite,
                    folder_id: b.folder_id.clone(),
                    has_totp,
                    updated_at: b.updated_at.clone(),
                }
            })
            .collect();
        out.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
        });
        out
    }

    /// Redacted detail view.
    pub fn detail(&self, id: &str) -> Result<ItemDetail, ItemError> {
        let i = self.find(id)?;
        let b = base(i);
        let mut d = ItemDetail {
            id: b.id.clone(),
            kind: kind(i),
            title: b.title.clone(),
            username: String::new(),
            url: String::new(),
            notes: b.notes.clone(),
            content: String::new(),
            tags: b.tags.clone(),
            folder_id: b.folder_id.clone(),
            favorite: b.favorite,
            has_password: false,
            has_totp: false,
            history_count: 0,
            match_subdomains: false,
            attachments: b
                .attachments
                .iter()
                .map(|a| AttachmentInfo {
                    id: a.id.clone(),
                    filename: a.filename.clone(),
                    mime_type: a.mime_type.clone(),
                    size_bytes: a.size_bytes,
                    created_at: a.created_at.clone(),
                })
                .collect(),
            created_at: b.created_at.clone(),
            updated_at: b.updated_at.clone(),
        };
        match i {
            VaultItem::Login(l) => {
                d.username = l.username.clone();
                d.url = l.url.clone();
                d.has_password = !l.password.is_empty();
                d.has_totp = l.totp_secret.is_some();
                d.history_count = l.password_history.len();
                d.match_subdomains = l.match_subdomains;
            }
            VaultItem::SecureNote(n) => d.content = n.content.clone(),
        }
        Ok(d)
    }

    /// One secret field, in a wiped buffer.
    pub fn secret(&self, id: &str, field: SecretField) -> Result<Zeroizing<String>, ItemError> {
        match (self.find(id)?, field) {
            (VaultItem::Login(l), SecretField::Password) => Ok(Zeroizing::new(l.password.clone())),
            (VaultItem::Login(l), SecretField::Username) => Ok(Zeroizing::new(l.username.clone())),
            (
                VaultItem::Login(LoginItem {
                    totp_secret: Some(t),
                    ..
                }),
                SecretField::Totp,
            ) => crate::totp::current_code(t)
                .map(|c| Zeroizing::new(c.code))
                .map_err(|e| ItemError::Invalid(format!("TOTP: {e}"))),
            _ => Err(ItemError::Invalid("This item has no such field".into())),
        }
    }

    /// The stored TOTP secret / URI of a login.
    pub fn totp_secret(&self, id: &str) -> Result<Zeroizing<String>, ItemError> {
        match self.find(id)? {
            VaultItem::Login(LoginItem {
                totp_secret: Some(t),
                ..
            }) => Ok(Zeroizing::new(t.clone())),
            _ => Err(ItemError::Invalid("No TOTP configured".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(title: &str, pw: &str) -> ItemDraft {
        ItemDraft {
            title: title.into(),
            username: " alice@example.com ".into(),
            password: Some(pw.into()),
            url: "https://www.GitHub.com:443/login?x=1".into(),
            tags: vec!["dev".into(), " Dev ".into(), "".into(), "work".into()],
            ..Default::default()
        }
    }

    #[test]
    fn create_list_detail_without_secrets() {
        let mut v = VaultData::new();
        let id = v
            .create_item(ItemKind::Login, &login("GitHub", "hunter2"))
            .unwrap();
        let s = &v.summaries()[0];
        assert_eq!(
            (
                s.id.as_str(),
                s.title.as_str(),
                s.subtitle.as_str(),
                s.host.as_str()
            ),
            (id.as_str(), "GitHub", "alice@example.com", "github.com")
        );
        let d = v.detail(&id).unwrap();
        assert!(d.has_password && !d.has_totp);
        assert_eq!(d.tags, vec!["dev", "work"]);
        let json = serde_json::to_string(&(v.summaries(), d)).unwrap();
        assert!(
            !json.contains("hunter2"),
            "redacted views must not contain the password"
        );
        assert_eq!(&*v.secret(&id, SecretField::Password).unwrap(), "hunter2");
    }

    #[test]
    fn password_change_archives_old_and_is_bounded() {
        let mut v = VaultData::new();
        let id = v
            .create_item(ItemKind::Login, &login("Site", "pw-0"))
            .unwrap();
        // `None` keeps the password: no history entry.
        v.update_item(
            &id,
            &ItemDraft {
                password: None,
                ..login("Site", "")
            },
        )
        .unwrap();
        assert_eq!(&*v.secret(&id, SecretField::Password).unwrap(), "pw-0");
        assert_eq!(v.detail(&id).unwrap().history_count, 0);

        for n in 1..=(MAX_HISTORY + 5) {
            v.update_item(&id, &login("Site", &format!("pw-{n}")))
                .unwrap();
        }
        assert_eq!(v.detail(&id).unwrap().history_count, MAX_HISTORY);
        let VaultItem::Login(l) = &v.items[0] else {
            panic!()
        };
        assert_eq!(
            l.password_history.last().unwrap().password,
            format!("pw-{}", MAX_HISTORY + 4)
        );
        assert_eq!(
            l.password_history[0].status.as_deref(),
            Some("active_superseded")
        );
    }

    #[test]
    fn totp_is_validated_and_only_for_logins() {
        let mut v = VaultData::new();
        let bad = ItemDraft {
            totp: Some("not-base32!".into()),
            ..login("x", "p")
        };
        assert!(matches!(
            v.create_item(ItemKind::Login, &bad),
            Err(ItemError::Invalid(_))
        ));
        let ok = ItemDraft {
            totp: Some("JBSWY3DPEHPK3PXP".into()),
            ..login("x", "p")
        };
        let id = v.create_item(ItemKind::Login, &ok).unwrap();
        assert!(v.detail(&id).unwrap().has_totp);
        let note = ItemDraft {
            title: "n".into(),
            totp: Some("JBSWY3DPEHPK3PXP".into()),
            ..Default::default()
        };
        assert!(v.create_item(ItemKind::SecureNote, &note).is_err());
        // Some("") removes it.
        v.update_item(
            &id,
            &ItemDraft {
                totp: Some(SecretInput::default()),
                password: None,
                ..login("x", "")
            },
        )
        .unwrap();
        assert!(!v.detail(&id).unwrap().has_totp);
    }

    #[test]
    fn validation_and_not_found() {
        let mut v = VaultData::new();
        assert!(matches!(
            v.create_item(ItemKind::Login, &login("   ", "p")),
            Err(ItemError::Invalid(_))
        ));
        let long = "x".repeat(MAX_TITLE + 1);
        assert!(v.create_item(ItemKind::Login, &login(&long, "p")).is_err());
        assert_eq!(v.delete_item("missing"), Err(ItemError::NotFound));
        assert_eq!(v.detail("missing").unwrap_err(), ItemError::NotFound);
    }

    #[test]
    fn notes_favorites_sorting_and_delete() {
        let mut v = VaultData::new();
        let b = v.create_item(ItemKind::Login, &login("beta", "p")).unwrap();
        let a = v
            .create_item(ItemKind::Login, &login("Alpha", "p"))
            .unwrap();
        let n = v
            .create_item(
                ItemKind::SecureNote,
                &ItemDraft {
                    title: "Zeta note".into(),
                    content: "# secret".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        v.set_favorite(&n, true).unwrap();
        let order: Vec<_> = v.summaries().into_iter().map(|s| s.id).collect();
        assert_eq!(order, vec![n.clone(), a.clone(), b.clone()]);
        assert_eq!(v.detail(&n).unwrap().content, "# secret");
        assert!(v.secret(&n, SecretField::Password).is_err());
        v.delete_item(&a).unwrap();
        assert_eq!(v.items.len(), 2);
    }

    #[test]
    fn folders_lifecycle() {
        let mut v = VaultData::new();
        let work = v.create_folder("  Work ").unwrap();
        let bank = v.create_folder("Banking").unwrap();
        assert_eq!(
            v.folders
                .iter()
                .map(|f| f.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Banking", "Work"]
        );
        assert!(
            v.create_folder("work").is_err(),
            "names are unique, case-insensitively"
        );
        assert!(v.create_folder("   ").is_err());
        assert!(v.create_folder(&"x".repeat(65)).is_err());

        let id = v
            .create_item(
                ItemKind::Login,
                &ItemDraft {
                    folder_id: Some(work.clone()),
                    ..login("Jira", "p")
                },
            )
            .unwrap();
        assert_eq!(
            v.detail(&id).unwrap().folder_id.as_deref(),
            Some(work.as_str())
        );
        assert_eq!(v.summaries()[0].folder_id.as_deref(), Some(work.as_str()));

        v.update_item(
            &id,
            &ItemDraft {
                folder_id: Some(bank.clone()),
                password: None,
                ..login("Jira", "")
            },
        )
        .unwrap();
        assert_eq!(
            v.detail(&id).unwrap().folder_id.as_deref(),
            Some(bank.as_str())
        );

        assert!(v
            .create_item(
                ItemKind::Login,
                &ItemDraft {
                    folder_id: Some("nope".into()),
                    ..login("X", "p")
                }
            )
            .is_err());

        v.rename_folder(&bank, "Finance").unwrap();
        assert!(v.rename_folder(&bank, "WORK").is_err());
        v.rename_folder(&bank, "finance").unwrap(); // case change of its own name is fine

        assert_eq!(
            v.delete_folder(&bank).unwrap(),
            1,
            "items are kept, moved out"
        );
        assert_eq!(v.items.len(), 1);
        assert_eq!(v.detail(&id).unwrap().folder_id, None);
        assert_eq!(v.delete_folder(&bank), Err(ItemError::NotFound));
    }

    #[test]
    fn uuid_v4_format() {
        let id = new_id();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
        assert_ne!(new_id(), id);
    }

    #[test]
    fn host_parsing() {
        assert_eq!(
            host_of("https://user:pw@www.Example.com:8443/a?b#c"),
            "example.com"
        );
        assert_eq!(host_of("github.com/login"), "github.com");
        assert_eq!(host_of(""), "");
    }

    #[test]
    fn canonical_host_identity() {
        let c = canonical_host;
        assert_eq!(
            c("https://user:pw@www.Example.com:8443/a?b#c"),
            "example.com"
        );
        assert_eq!(c("http://example.com./x"), "example.com");
        assert_eq!(c("example.com/login"), "example.com");
        assert_eq!(c("https://bücher.de"), "xn--bcher-kva.de");
        assert_eq!(c("xn--bcher-kva.de"), c("BÜCHER.de"));
        // A Cyrillic look-alike never equals the ASCII host.
        assert_ne!(c("https://аpple.com"), "apple.com");
        // Subdomains stay distinct (no eTLD+1 folding).
        assert_ne!(c("mail.example.com"), c("example.com"));
        assert_eq!(c("https://[::1]:8080/"), "[::1]");
        assert_eq!(c("  "), "");
    }

    #[test]
    fn delete_leaves_tombstone_and_gc_bounds_them() {
        let mut v = VaultData::new();
        let id = v.create_item(ItemKind::Login, &login("a", "p")).unwrap();
        v.delete_item(&id).unwrap();
        assert!(v.is_tombstoned(&id));
        assert_eq!(v.tombstones.len(), 1);
        // The tombstone holds no item contents.
        let json = serde_json::to_string(&v.tombstones).unwrap();
        assert!(!json.contains("alice") && !json.contains("github"));

        // Expired markers are dropped; recent ones kept.
        v.tombstones.push(Tombstone {
            id: "old".into(),
            deleted_at: "2000-01-01T00:00:00Z".into(),
            hlc: None,
            identity: None,
        });
        v.gc_tombstones();
        assert!(!v.is_tombstoned("old"));
        assert!(v.is_tombstoned(&id));

        // Count cap keeps the newest.
        let now = now_rfc3339();
        for n in 0..(MAX_TOMBSTONES + 3) {
            v.tombstones.push(Tombstone {
                id: format!("t{n}"),
                deleted_at: now.clone(),
                hlc: None,
                identity: None,
            });
        }
        v.tombstones.push(Tombstone {
            id: "future".into(),
            deleted_at: "2999-01-01T00:00:00Z".into(),
            hlc: None,
            identity: None,
        });
        v.gc_tombstones();
        assert_eq!(v.tombstones.len(), MAX_TOMBSTONES);
        assert!(v.is_tombstoned("future"));

        // Vaults written before tombstones existed still load.
        let mut json: serde_json::Value = serde_json::to_value(VaultData::new()).unwrap();
        json.as_object_mut().unwrap().remove("tombstones");
        let back: VaultData = serde_json::from_value(json).unwrap();
        assert!(back.tombstones.is_empty());
    }

    #[test]
    fn purge_history_wipes_entries() {
        let mut v = VaultData::new();
        let id = v.create_item(ItemKind::Login, &login("a", "p1")).unwrap();
        for pw in ["p2", "p3"] {
            v.update_item(
                &id,
                &ItemDraft {
                    password: Some(pw.into()),
                    ..login("a", "")
                },
            )
            .unwrap();
        }
        assert_eq!(v.detail(&id).unwrap().history_count, 2);
        assert_eq!(v.purge_history(&id).unwrap(), 2);
        assert_eq!(v.detail(&id).unwrap().history_count, 0);
        assert_eq!(&*v.secret(&id, SecretField::Password).unwrap(), "p3");
        assert_eq!(v.purge_history(&id).unwrap(), 0);
        assert_eq!(v.purge_history("missing"), Err(ItemError::NotFound));
        let n = v
            .create_item(
                ItemKind::SecureNote,
                &ItemDraft {
                    title: "n".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(v.purge_history(&n).is_err());
    }
}
