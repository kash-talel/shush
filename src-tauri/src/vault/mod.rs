//! Vault container, data model and in-memory state (spec §4, §5, roadmap Step 3).
//!
//! Payload pipeline (inside the AEAD):
//!
//! ```text
//! VaultData ─ JSON ─ zstd ─ frame: u32 len || compressed || zero padding (PADMÉ) ─ AEAD
//! ```
//!
//! Padding hides the exact vault size (issue #4). Decompression is bounded by
//! the size recorded in the zstd frame, which must be ≤ [`MAX_DECOMPRESSED`]
//! (issue #5).

pub mod attachments;
pub mod backup;
pub mod container;
pub mod envelope;
pub mod hello;
pub mod hlc;
pub mod importer;
pub mod items;
pub mod lock;
pub mod models;
pub mod recover;
pub mod registry;
pub mod siblings;
pub mod slots;
pub mod state;
pub mod sync_merge;
pub mod watch;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto::{
    derive_master_key, kdf, CipherSuite, CryptoError, KdfParams, KeyfileDigest, RecoveryCode,
    SecretBytes, SecretKey, VaultKeys,
};
use container::{FileKind, Header, HEADER_LEN};
pub use models::VaultData;

/// Largest decompressed JSON payload accepted (256 MiB).
pub const MAX_DECOMPRESSED: u64 = 256 * 1024 * 1024;
/// Smallest padded plaintext, so tiny vaults are indistinguishable.
const MIN_PADDED: usize = 4096;
const ZSTD_LEVEL: i32 = 3;

/// Everything that can go wrong reading or writing a vault.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    /// No file at the given path.
    #[error("vault file not found")]
    NotFound,
    /// Refusing to overwrite an existing vault.
    #[error("a vault already exists at this location")]
    AlreadyExists,
    /// Filesystem error.
    #[error("I/O error: {0}")]
    Io(ErrorKind),
    /// MAGIC is not a shush envelope.
    #[error("not a shush vault file")]
    NotAVault,
    /// A `.shushbackup` was given where a vault was expected (or vice versa).
    #[error("this file is a {0:?}, not the expected kind")]
    WrongKind(FileKind),
    /// Written by a newer (or unknown) format version.
    #[error("unsupported vault format version {0}")]
    UnsupportedVersion(u16),
    /// File ends early.
    #[error("vault file is truncated")]
    Truncated,
    /// Structurally invalid.
    #[error("malformed vault file: {0}")]
    Malformed(&'static str),
    /// Exceeds size limits.
    #[error("vault is too large")]
    TooLarge,
    /// Header says a keyfile is required but none was supplied.
    #[error("this vault requires its keyfile")]
    KeyfileRequired,
    /// A keyfile was supplied for a vault that does not use one.
    #[error("this vault does not use a keyfile")]
    KeyfileNotExpected,
    /// Decrypted fine but the contents are unusable (format bug).
    #[error("vault contents are corrupt: {0}")]
    CorruptPayload(&'static str),
    /// The bytes read back after writing did not verify.
    #[error("written vault failed verification; the previous vault was kept")]
    WriteVerifyFailed,
    /// Another process holds this vault open (issue #9).
    #[error("this vault is open in another shush process")]
    InUse,
    /// The file on disk is no longer the one this vault was loaded from
    /// (another writer replaced it); saving would discard its changes (issue #9).
    #[error("the vault file was changed by another program since it was opened")]
    ChangedOnDisk,
    /// Reloading the vault from disk requires the password because credentials or KDF parameters changed (issue #49).
    #[error("the master password is required to reload because credentials changed on disk")]
    PasswordRequired,
    /// Attachments are sidecar files a decoy could count (issue #8).
    #[error("remove all attachments before setting a duress password")]
    DuressWithAttachments,
    /// Adding attachments would reveal the duress vault (issue #8).
    #[error("attachments are turned off while a duress password is set")]
    AttachmentsDisabled,
    /// The duress password must differ from the master password.
    #[error("the duress password must differ from the master password")]
    DuressSameAsMaster,
    /// A rekey would destroy the other slot, whose credentials the session
    /// does not hold (docs/FORMAT.md, Vault lifecycle).
    #[error("remove the duress password before changing the vault's credentials")]
    RekeyWithDuress,
    /// A recovery code needs a keyfile vault: with no keyfile there is no
    /// keyfile factor to recover (issue #243).
    #[error("a recovery code needs a vault that uses a keyfile")]
    RecoveryNeedsKeyfile,
    /// Recovery was asked of a vault that cannot offer it: an older format or
    /// no keyfile. Both are visible in the header, so this reveals nothing.
    #[error("this vault has no recovery envelope")]
    RecoveryUnavailable,
    /// The recovery code entered to carry over to the rekeyed vault is not
    /// the vault's current one.
    #[error("that is not this vault's current recovery code")]
    RecoveryCodeMismatch,
    /// An attachment file is damaged or missing its key; a rekey cannot
    /// re-seal it. Names the file so the user can remove it.
    #[error(
        "the attachment \"{0}\" is damaged and cannot be re-encrypted; remove it and try again"
    )]
    AttachmentUnreadable(String),
    /// Underlying cryptographic failure.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::AlreadyExists => Self::AlreadyExists,
            k => Self::Io(k),
        }
    }
}

/// Settings chosen when a vault is created.
#[derive(Debug, Clone, Copy, Default)]
pub struct CreateOptions {
    /// AEAD suite.
    pub suite: CipherSuite,
    /// Argon2id parameters.
    pub kdf: KdfParams,
}

/// What a rekey does with the recovery envelope (issue #243). The session
/// holds neither the code nor the keyfile digest, so every rekey must say.
#[derive(Clone, Copy)]
pub enum RecoveryChoice<'a> {
    /// No recovery code: the envelope becomes random bytes. Also the only
    /// choice for a vault without a keyfile.
    None,
    /// Carry the current code over: it is checked against the current
    /// envelope, then the envelope is re-sealed under the new credentials.
    Keep(&'a RecoveryCode),
    /// Seal a newly issued code; the old one stops working.
    New(&'a RecoveryCode),
}

/// What a rekey changes the vault's protection to.
pub struct RekeyTarget<'a> {
    /// New master password; `None` keeps the current one (with a new salt).
    pub password: Option<&'a [u8]>,
    /// New keyfile; `None` means the vault no longer needs one.
    pub keyfile: Option<&'a KeyfileDigest>,
    /// New AEAD suite.
    pub suite: CipherSuite,
    /// New Argon2id parameters.
    pub kdf: KdfParams,
    /// What happens to the recovery envelope.
    pub recovery: RecoveryChoice<'a>,
}

/// A decrypted vault held in memory. Dropping it wipes keys and data.
pub struct OpenVault {
    header: Header,
    keys: VaultKeys,
    data: VaultData,
    /// Fingerprint of the file image this vault was loaded from or last
    /// wrote; `None` until it exists on disk. A save only replaces exactly
    /// that file (optimistic concurrency, issue #9).
    disk_id: Option<DiskId>,
    /// Where this vault lives in the two-slot file (format v3, issue #8).
    slot: SlotState,
}

/// A parsed vault file image: a v3 slot file or a legacy single-payload file.
enum ParsedFile<'a> {
    Slots(slots::SlotFile<'a>),
    Single(container::Sealed<'a>),
}

/// This vault's slot and the opaque bytes of the other slot.
struct SlotState {
    /// The slot these credentials open.
    index: usize,
    /// The other slot, copied verbatim on every save (it cannot be read).
    /// Empty when there is none yet: it is then written as random bytes.
    other: Vec<u8>,
    /// Current slot size; 0 before the first v3 / v4 write.
    len: usize,
    /// Format version of the slot file this state came from (0: none yet).
    /// A save writes the header's version and keeps the older file first.
    version: u16,
}

impl SlotState {
    /// A random slot for a vault that has no v3 file yet, so the position of
    /// the first vault reveals nothing about whether a second one exists.
    fn fresh() -> Result<Self, VaultError> {
        let mut b = [0u8; 1];
        crate::crypto::fill_random(&mut b)?;
        Ok(Self {
            index: usize::from(b[0] & 1),
            other: Vec::new(),
            len: 0,
            version: 0,
        })
    }
}

/// Identifies one written file image: SHA-256 of the whole file, which holds
/// the random nonces and `SAVE_ID` drawn on every save, so two saves never
/// share it. Not a secret and not an integrity check (the AEAD is).
pub type DiskId = [u8; 32];

/// The [`DiskId`] of the file at `path` (`None` if there is none), for
/// noticing changes made by another program (issue #113). Not a secret.
pub fn disk_fingerprint(path: &Path) -> Result<Option<DiskId>, VaultError> {
    disk_id_at(path)
}

fn disk_id(bytes: &[u8]) -> DiskId {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// The [`DiskId`] of the file currently at `path`, or `None` if there is none.
fn disk_id_at(path: &Path) -> Result<Option<DiskId>, VaultError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(disk_id(&bytes))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl std::fmt::Debug for OpenVault {
    /// Redacted: shows only non-secret header fields and counts.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenVault")
            .field("header", &self.header)
            .field("items", &self.data.items.len())
            .finish_non_exhaustive()
    }
}

/// Keys derived for a rekey (see [`OpenVault::rekey_header`]); wiped on drop.
pub struct RekeyDerived {
    before: Header,
    current: SecretKey,
    new_header: Header,
    new_master: SecretKey,
    /// `Keep` was asked and the code did not open the current envelope; the
    /// rekey is refused once the current credentials are known to be right.
    recovery_mismatch: bool,
}

/// Runs both Argon2id derivations of a rekey against `before` (from
/// [`OpenVault::rekey_header`]). Slow: call it outside the vault-state lock.
pub fn derive_rekey(
    before: &Header,
    current_password: &[u8],
    current_keyfile: Option<&KeyfileDigest>,
    target: &RekeyTarget<'_>,
) -> Result<RekeyDerived, VaultError> {
    let current = derive_master_key(current_password, current_keyfile, &before.salt, &before.kdf)?;
    let mut new_header = Header {
        kind: FileKind::Vault,
        suite: target.suite,
        keyfile_required: target.keyfile.is_some(),
        kdf: target.kdf,
        salt: kdf::generate_salt()?,
        envelope: Some([0u8; container::ENVELOPE_LEN]),
    };
    let new_password = target.password.unwrap_or(current_password);
    let new_master = derive_master_key(
        new_password,
        target.keyfile,
        &new_header.salt,
        &new_header.kdf,
    )?;
    // A rekey always writes v4. The envelope follows the new credentials: a
    // stale one would still unseal the old keyfile digest.
    let mut recovery_mismatch = false;
    let envelope = match (target.recovery, target.keyfile) {
        (RecoveryChoice::None, _) => envelope::random()?,
        (_, None) => return Err(VaultError::RecoveryNeedsKeyfile),
        (RecoveryChoice::New(code), Some(k)) => envelope::seal(&new_header, new_password, code, k)?,
        (RecoveryChoice::Keep(code), Some(k)) => {
            let current_ok = match (&before.envelope, current_keyfile) {
                (Some(_), Some(cur)) => envelope::open(before, current_password, code)
                    .is_ok_and(|opened| opened.expose() == cur.expose()),
                _ => false,
            };
            if current_ok {
                envelope::seal(&new_header, new_password, code, k)?
            } else {
                recovery_mismatch = true;
                envelope::random()?
            }
        }
    };
    new_header.envelope = Some(envelope);
    Ok(RekeyDerived {
        before: before.clone(),
        current,
        new_header,
        new_master,
        recovery_mismatch,
    })
}

/// Runs the unlock derivation for a keyfile-backup check (issue #220) against
/// a header from [`OpenVault::keyfile_check_header`]. Slow (Argon2id), so call
/// it outside the vault-state lock; the key is wiped on drop.
pub fn derive_keyfile_check(
    header: &Header,
    password: &[u8],
    keyfile: &KeyfileDigest,
) -> Result<SecretKey, VaultError> {
    Ok(derive_master_key(
        password,
        Some(keyfile),
        &header.salt,
        &header.kdf,
    )?)
}

impl OpenVault {
    /// Creates a new, empty vault in memory (runs Argon2id once).
    pub fn create(
        password: &[u8],
        keyfile: Option<&KeyfileDigest>,
        options: CreateOptions,
    ) -> Result<Self, VaultError> {
        Self::create_with_recovery(password, keyfile, options, None)
    }

    /// [`Self::create`] with an optional recovery code sealed into the
    /// envelope (issue #243; needs a keyfile). New vaults are format v4: the
    /// envelope is random bytes when there is no code. Runs Argon2id twice
    /// with a code.
    pub fn create_with_recovery(
        password: &[u8],
        keyfile: Option<&KeyfileDigest>,
        options: CreateOptions,
        recovery: Option<&RecoveryCode>,
    ) -> Result<Self, VaultError> {
        let mut header = Header {
            kind: FileKind::Vault,
            suite: options.suite,
            keyfile_required: keyfile.is_some(),
            kdf: options.kdf,
            salt: kdf::generate_salt()?,
            envelope: Some([0u8; container::ENVELOPE_LEN]),
        };
        header.envelope = Some(match (recovery, keyfile) {
            (None, _) => envelope::random()?,
            (Some(code), Some(k)) => envelope::seal(&header, password, code, k)?,
            (Some(_), None) => return Err(VaultError::RecoveryNeedsKeyfile),
        });
        let master = derive_master_key(password, keyfile, &header.salt, &header.kdf)?;
        Ok(Self {
            keys: VaultKeys::derive(&master),
            header,
            data: VaultData::new(),
            disk_id: None,
            slot: SlotState::fresh()?,
        })
    }

    /// Decrypts a vault file image (format v3 / v4, or legacy v1 / v2).
    ///
    /// A v3 file runs Argon2id once and then tries the credentials on every
    /// slot, so it costs the same whichever slot they open (issue #8).
    pub fn unlock(
        bytes: &[u8],
        password: &[u8],
        keyfile: Option<&KeyfileDigest>,
    ) -> Result<Self, VaultError> {
        let header = Header::parse(bytes)?;
        if header.kind != FileKind::Vault {
            return Err(VaultError::WrongKind(header.kind));
        }
        // Structure is checked before the expensive KDF runs.
        let parsed = if container::is_slot_version(container::read_version(bytes)) {
            ParsedFile::Slots(slots::parse(bytes)?)
        } else {
            ParsedFile::Single(container::parse(bytes)?)
        };
        match (header.keyfile_required, keyfile.is_some()) {
            (true, false) => return Err(VaultError::KeyfileRequired),
            (false, true) => return Err(VaultError::KeyfileNotExpected),
            _ => {}
        }
        let master = derive_master_key(password, keyfile, &header.salt, &header.kdf)?;
        let keys = VaultKeys::derive(&master);
        Self::open_parsed(bytes, header, parsed, keys)
    }

    /// Decrypts a vault file image with already-derived sub-keys (Windows Hello
    /// quick unlock, docs/spec/windows-hello.md section 5). No Argon2id runs;
    /// the canary and the slot's AEAD tag prove the keys belong to this file.
    pub fn unlock_with_keys(bytes: &[u8], keys: VaultKeys) -> Result<Self, VaultError> {
        let header = Header::parse(bytes)?;
        if header.kind != FileKind::Vault {
            return Err(VaultError::WrongKind(header.kind));
        }
        let parsed = if container::is_slot_version(container::read_version(bytes)) {
            ParsedFile::Slots(slots::parse(bytes)?)
        } else {
            ParsedFile::Single(container::parse(bytes)?)
        };
        Self::open_parsed(bytes, header, parsed, keys)
    }

    fn open_parsed(
        bytes: &[u8],
        header: Header,
        parsed: ParsedFile<'_>,
        keys: VaultKeys,
    ) -> Result<Self, VaultError> {
        let (plaintext, slot) = match parsed {
            ParsedFile::Slots(f) => {
                let (index, h) = f.find_slot(&keys)?;
                let plaintext = f.open_payload(index, &h, &keys)?;
                let slot = SlotState {
                    index,
                    other: f.slot(1 - index).to_vec(),
                    len: f.slot_len(),
                    version: container::read_version(bytes),
                };
                (plaintext, slot)
            }
            ParsedFile::Single(s) => {
                s.verify_canary(&keys)?;
                // The next save upgrades the file to v3 (`.bak` keeps the old one).
                (s.open_payload(&keys)?, SlotState::fresh()?)
            }
        };
        let data: VaultData = decode_json(&plaintext)?;
        Ok(Self {
            header,
            keys,
            data,
            disk_id: Some(disk_id(bytes)),
            slot,
        })
    }

    /// Unlocks with a recovery code in place of the keyfile (issue #243):
    /// the master password is still required. Runs Argon2id **twice, always**:
    /// once for the envelope's key and once for the normal unlock, with a
    /// random stand-in digest when the envelope did not open, so a wrong code,
    /// a wrong password and a duress password all cost the same and fail the
    /// same way ([`CryptoError::WrongCredentials`]). The unsealed keyfile
    /// digest is wiped as soon as the second derivation finishes.
    pub fn recover(bytes: &[u8], password: &[u8], code: &RecoveryCode) -> Result<Self, VaultError> {
        let header = Header::parse(bytes)?;
        if header.kind != FileKind::Vault {
            return Err(VaultError::WrongKind(header.kind));
        }
        // Visible in the header, so refusing here leaks nothing.
        if header.envelope.is_none() || !header.keyfile_required {
            return Err(VaultError::RecoveryUnavailable);
        }
        let parsed = ParsedFile::Slots(slots::parse(bytes)?);
        let (digest, envelope_ok) = match envelope::open(&header, password, code) {
            Ok(k) => (k, true),
            Err(VaultError::Crypto(CryptoError::WrongCredentials)) => {
                let mut dummy = zeroize::Zeroizing::new([0u8; 32]);
                crate::crypto::fill_random(dummy.as_mut())?;
                (KeyfileDigest::from_bytes(&dummy), false)
            }
            Err(e) => return Err(e),
        };
        let master = derive_master_key(password, Some(&digest), &header.salt, &header.kdf)?;
        drop(digest);
        let keys = VaultKeys::derive(&master);
        drop(master);
        let opened = Self::open_parsed(bytes, header, parsed, keys);
        if !envelope_ok {
            return Err(CryptoError::WrongCredentials.into());
        }
        opened
    }

    /// Whether `fingerprint` (from [`disk_fingerprint`]) is the file image
    /// this vault was loaded from or last wrote (issue #113). Lets a caller
    /// hash the file without holding the vault state lock.
    pub fn matches_disk(&self, fingerprint: Option<&DiskId>) -> bool {
        fingerprint.copied() == self.disk_id
    }

    /// Reloads the vault from disk after a concurrent change (issue #49).
    ///
    /// If the on-disk file has the same salt and KDF parameters as the in-memory
    /// vault and can be opened with the existing keys, it is decrypted directly
    /// without re-running Argon2id.
    ///
    /// If credentials or KDF parameters changed on disk:
    /// - If `password` is `None`, returns [`VaultError::PasswordRequired`].
    /// - If `password` is provided, derives the new keys and reloads.
    pub fn reload(
        &mut self,
        path: &Path,
        password: Option<&[u8]>,
        keyfile: Option<&KeyfileDigest>,
    ) -> Result<(), VaultError> {
        let bytes = read_vault_file(path)?;
        let header = Header::parse(&bytes)?;
        if header.kind != FileKind::Vault {
            return Err(VaultError::WrongKind(header.kind));
        }

        enum Parsed<'a> {
            Slots(slots::SlotFile<'a>),
            Single(container::Sealed<'a>),
        }
        let parsed = if container::is_slot_version(container::read_version(&bytes)) {
            Parsed::Slots(slots::parse(&bytes)?)
        } else {
            Parsed::Single(container::parse(&bytes)?)
        };

        let decrypt_with_keys = |keys: &VaultKeys| -> Result<(SecretBytes, SlotState), VaultError> {
            match &parsed {
                Parsed::Slots(f) => {
                    let (index, h) = f.find_slot(keys)?;
                    let plaintext = f.open_payload(index, &h, keys)?;
                    let slot = SlotState {
                        index,
                        other: f.slot(1 - index).to_vec(),
                        len: f.slot_len(),
                        version: container::read_version(&bytes),
                    };
                    Ok((plaintext, slot))
                }
                Parsed::Single(s) => {
                    s.verify_canary(keys)?;
                    Ok((s.open_payload(keys)?, SlotState::fresh()?))
                }
            }
        };

        let (new_keys, plaintext, slot) = match password {
            None => {
                if header.salt != self.header.salt || header.kdf != self.header.kdf {
                    return Err(VaultError::PasswordRequired);
                }
                match decrypt_with_keys(&self.keys) {
                    Ok((pt, slot)) => (None, pt, slot),
                    Err(_) => return Err(VaultError::PasswordRequired),
                }
            }
            Some(pw) => {
                match (header.keyfile_required, keyfile.is_some()) {
                    (true, false) => return Err(VaultError::KeyfileRequired),
                    (false, true) => return Err(VaultError::KeyfileNotExpected),
                    _ => {}
                }
                let master = derive_master_key(pw, keyfile, &header.salt, &header.kdf)?;
                let keys = VaultKeys::derive(&master);
                let (pt, slot) = decrypt_with_keys(&keys)?;
                (Some(keys), pt, slot)
            }
        };

        let data: VaultData = decode_json(&plaintext)?;
        if let Some(keys) = new_keys {
            self.keys = keys;
        }
        self.header = header;
        self.data = data;
        self.slot = slot;
        self.disk_id = Some(disk_id(&bytes));
        Ok(())
    }

    /// Serializes and seals the vault into a complete (format v3) file image.
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let plaintext = encode_json(&self.data)?;
        let own = slots::seal_slot(&self.header, &self.keys, self.slot.index, &plaintext)?;
        slots::assemble(
            &self.header,
            self.slot.index,
            &own,
            &self.slot.other,
            self.slot.len,
        )
    }

    /// Writes the vault crash-safely, verifying the written bytes decrypt
    /// back to the same data before the old file is replaced.
    ///
    /// Refuses with [`VaultError::ChangedOnDisk`] if the file at `path` is not
    /// the one this vault was loaded from or last wrote, so a concurrent
    /// writer's changes are never silently overwritten (issue #9).
    pub fn save(&mut self, path: &Path) -> Result<(), VaultError> {
        self.save_checked(path, None)
    }

    /// [`Self::save`], additionally requiring that `other_keys` open the other
    /// slot of the written file (used right after sealing a duress slot).
    fn save_checked(
        &mut self,
        path: &Path,
        other_keys: Option<&VaultKeys>,
    ) -> Result<(), VaultError> {
        // An older-format file is about to be rewritten: keep it first, and
        // do not migrate if that copy cannot be made (issue #199).
        // Only the file this vault was loaded from is kept, never a file a
        // concurrent writer put there.
        // A v3 file also gets one when a rekey moves it to v4 (issue #243).
        let target_version = self.header.format_version();
        if !self.is_current_format() || self.slot.version < target_version {
            match std::fs::read(path) {
                Ok(on_disk) => {
                    if Some(disk_id(&on_disk)) != self.disk_id {
                        return Err(VaultError::ChangedOnDisk);
                    }
                    container::keep_premigration_copy(path, &on_disk, target_version)?;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let bytes = self.to_bytes()?;
        let expected = self.disk_id;
        let index = self.slot.index;
        container::write_atomic(path, &bytes, |written| {
            // Checked as late as possible: right before the old file is replaced.
            if disk_id_at(path)? != expected {
                return Err(VaultError::ChangedOnDisk);
            }
            let f = slots::parse(written)?;
            let h = f.open_header(index, &self.keys)?;
            let data: VaultData = decode_json(&f.open_payload(index, &h, &self.keys)?)?;
            if data != self.data || !f.slot(1 - index).starts_with(&self.slot.other) {
                return Err(VaultError::WriteVerifyFailed);
            }
            if let Some(k) = other_keys {
                let h = f.open_header(1 - index, k)?;
                decode_json::<VaultData>(&f.open_payload(1 - index, &h, k)?)?;
            }
            Ok(())
        })?;
        let f = slots::parse(&bytes)?;
        self.slot.other = f.slot(1 - index).to_vec();
        self.slot.len = f.slot_len();
        self.slot.version = target_version;
        self.disk_id = Some(disk_id(&bytes));
        Ok(())
    }

    /// Re-seals the vault without changing its contents.
    ///
    /// Called after every unlock, so `vault.shush.bak` and the current file
    /// always differ only in the slot that was opened last. Otherwise
    /// comparing them after a decoy unlock could show that the *other* slot
    /// changed most recently, revealing a second vault (issue #8).
    pub fn refresh(&mut self, path: &Path) -> Result<(), VaultError> {
        self.save(path)
    }

    /// Whether the file on disk is already a slot format (v3 or v4; legacy
    /// files are only upgraded by an actual change, not by unlocking).
    pub fn is_current_format(&self) -> bool {
        self.slot.len != 0
    }

    /// Whether this vault has set a duress password. Only the vault that set
    /// it knows: the decoy cannot tell that it is one.
    pub fn duress_enabled(&self) -> bool {
        self.data.settings.duress_pin_enabled
    }

    /// Whether `password` plus `keyfile` derive the keys of the slot that is
    /// open right now (issue #220). Runs the normal unlock derivation and
    /// compares only against this session's own keys, so a duress session can
    /// never match the real slot. Nothing is kept: the derived key is wiped on
    /// drop. A mistyped password also gives `false`, so callers must not read
    /// a mismatch as proof that the keyfile copy is bad.
    pub fn verify_keyfile(
        &self,
        password: &[u8],
        keyfile: &KeyfileDigest,
    ) -> Result<bool, VaultError> {
        let header = self.keyfile_check_header()?;
        let master = derive_keyfile_check(&header, password, keyfile)?;
        Ok(self.keyfile_check_matches(&header, &master))
    }

    /// The header to derive against for [`Self::verify_keyfile`], so the
    /// caller can run the slow KDF without holding the vault-state lock.
    pub fn keyfile_check_header(&self) -> Result<Header, VaultError> {
        if !self.header.keyfile_required {
            return Err(VaultError::KeyfileNotExpected);
        }
        Ok(self.header.clone())
    }

    /// Whether `master` (derived from `header`) opens this session's slot.
    /// `false` if the session's header changed since `header` was taken.
    pub fn keyfile_check_matches(&self, header: &Header, master: &SecretKey) -> bool {
        if *header != self.header {
            return false;
        }
        VaultKeys::derive(master)
            .canary_key()
            .ct_eq(self.keys.canary_key())
    }

    /// Seals a new, empty decoy vault into the other slot under a duress
    /// password (same keyfile, salt and KDF parameters), replacing whatever
    /// was there. Refused while the vault has attachments, whose sidecar
    /// files the decoy could not account for (issue #8).
    pub fn set_duress(
        &mut self,
        path: &Path,
        current_password: &[u8],
        password: &[u8],
        keyfile: Option<&KeyfileDigest>,
    ) -> Result<(), VaultError> {
        if attachments::has_attachments(&self.data) {
            return Err(VaultError::DuressWithAttachments);
        }
        match (self.header.keyfile_required, keyfile.is_some()) {
            (true, false) => return Err(VaultError::KeyfileRequired),
            (false, true) => return Err(VaultError::KeyfileNotExpected),
            _ => {}
        }
        // Re-authenticate: the vault cannot tell whether it is the real one or
        // a decoy, so overwriting the other slot must never be a one-click
        // action (issue #68). The keyfile is shared by both slots.
        let current = derive_master_key(
            current_password,
            keyfile,
            &self.header.salt,
            &self.header.kdf,
        )?;
        if !VaultKeys::derive(&current)
            .canary_key()
            .ct_eq(self.keys.canary_key())
        {
            return Err(VaultError::Crypto(CryptoError::WrongCredentials));
        }
        let master = derive_master_key(password, keyfile, &self.header.salt, &self.header.kdf)?;
        let keys = VaultKeys::derive(&master);
        if keys.canary_key().ct_eq(self.keys.canary_key()) {
            return Err(VaultError::DuressSameAsMaster);
        }
        let other_index = 1 - self.slot.index;
        let decoy = slots::seal_slot(
            &self.header,
            &keys,
            other_index,
            &encode_json(&VaultData::new())?,
        )?;
        self.replace_other(path, decoy, true, Some(&keys))?;
        // A second write, so `.bak` holds the duress state too and a diff of
        // the two files shows only this slot changing (see [`Self::refresh`]).
        let _ = self.refresh(path);
        Ok(())
    }

    /// Rekey (docs/FORMAT.md, Vault lifecycle): replaces what protects the
    /// vault with `target` (new password and/or keyfile, cipher suite, KDF
    /// parameters). Draws a new salt, derives new keys and re-seals the
    /// payload and every attachment blob under them. On any failure the
    /// session keeps its old keys and the file is unchanged.
    ///
    /// The current credentials are re-derived and must match this session.
    /// Refused while a duress password is set. A decoy session cannot know it
    /// is one, so the caller must warn that this destroys any hidden vault in
    /// the other slot. Runs Argon2id twice: call it off the UI thread.
    ///
    /// With `delete_bak`, returns the old backup copies that exist but could
    /// not be deleted (still locked, read-only, ...): they open with the old
    /// credentials, so the caller must name them to the user (issue #331).
    pub fn rekey(
        &mut self,
        path: &Path,
        current_password: &[u8],
        current_keyfile: Option<&KeyfileDigest>,
        target: &RekeyTarget<'_>,
        delete_bak: bool,
    ) -> Result<Vec<PathBuf>, VaultError> {
        let before = self.rekey_header(current_keyfile.is_some())?;
        let derived = derive_rekey(&before, current_password, current_keyfile, target)?;
        self.rekey_with(path, derived, delete_bak)
    }

    /// The header a rekey derives against, so the caller can run the slow
    /// KDF ([`derive_rekey`]) without holding the vault-state lock. Applies
    /// the refusals that need no derivation.
    pub fn rekey_header(&self, have_keyfile: bool) -> Result<Header, VaultError> {
        if self.duress_enabled() {
            return Err(VaultError::RekeyWithDuress);
        }
        match (self.header.keyfile_required, have_keyfile) {
            (true, false) => return Err(VaultError::KeyfileRequired),
            (false, true) => return Err(VaultError::KeyfileNotExpected),
            _ => {}
        }
        Ok(self.header.clone())
    }

    /// Second half of [`Self::rekey`]: checks the derived current key against
    /// this session (and that the header is still the one derived against),
    /// then re-seals and saves. Fast apart from the attachments.
    pub fn rekey_with(
        &mut self,
        path: &Path,
        derived: RekeyDerived,
        delete_bak: bool,
    ) -> Result<Vec<PathBuf>, VaultError> {
        self.rekey_header(derived.before.keyfile_required)?;
        if derived.before != self.header {
            // Another reload changed the credentials meanwhile.
            return Err(VaultError::ChangedOnDisk);
        }
        if !VaultKeys::derive(&derived.current)
            .canary_key()
            .ct_eq(self.keys.canary_key())
        {
            return Err(VaultError::Crypto(CryptoError::WrongCredentials));
        }
        if derived.recovery_mismatch {
            return Err(VaultError::RecoveryCodeMismatch);
        }
        let RekeyDerived {
            new_header: header,
            new_master: master,
            ..
        } = derived;
        let keys = VaultKeys::derive(&master);
        drop(master);

        let mut data = self.data.clone();
        let blobs = attachments::reseal_all(
            path,
            &mut data,
            &self.keys,
            &self.header.salt,
            &keys,
            &header,
        )?;

        let old_header = std::mem::replace(&mut self.header, header);
        let old_keys = std::mem::replace(&mut self.keys, keys);
        let old_data = std::mem::replace(&mut self.data, data);
        // The other slot's header authentication no longer holds: it becomes
        // random bytes (it was random already when no duress password is set).
        let old_other = std::mem::take(&mut self.slot.other);
        match self.save_checked(path, None) {
            Ok(()) => {
                let mut left = Vec::new();
                if delete_bak {
                    // Only drop the old blobs once `.bak` is really gone; a
                    // `.bak` left behind (sharing violation) still needs them.
                    // The pre-migration copies `v<N>.bak` open with the old
                    // credentials too (issue #328), so they go as well.
                    let bak = container::sibling(path, "bak");
                    if !container::remove_with_retry(&bak) {
                        left.push(bak);
                    }
                    left.extend(container::remove_premigration_copies(path));
                    if left.is_empty() {
                        blobs.discard_old();
                    }
                }
                // Otherwise `.bak` still references the old blobs and needs
                // them to be readable (issue #325); `gc_orphans` removes
                // them once a later save has rotated `.bak`.
                Ok(left)
            }
            Err(e) => {
                self.header = old_header;
                self.keys = old_keys;
                self.data = old_data;
                self.slot.other = old_other;
                blobs.discard_new();
                Err(e)
            }
        }
    }

    /// Overwrites the other slot with random bytes, destroying the decoy.
    pub fn clear_duress(&mut self, path: &Path) -> Result<(), VaultError> {
        self.replace_other(path, Vec::new(), false, None)?;
        let _ = self.refresh(path);
        Ok(())
    }

    fn replace_other(
        &mut self,
        path: &Path,
        other: Vec<u8>,
        enabled: bool,
        check: Option<&VaultKeys>,
    ) -> Result<(), VaultError> {
        let prev_other = std::mem::replace(&mut self.slot.other, other);
        let prev_enabled = std::mem::replace(&mut self.data.settings.duress_pin_enabled, enabled);
        let result = self.save_checked(path, check);
        if result.is_err() {
            self.slot.other = prev_other;
            self.data.settings.duress_pin_enabled = prev_enabled;
        }
        result
    }

    /// Applies `f` to a copy of the data, saves it, and only then commits it in
    /// memory. If `f` or the save fails, memory and disk stay unchanged.
    pub fn modify<R, E: From<VaultError>>(
        &mut self,
        path: &Path,
        f: impl FnOnce(&mut VaultData) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut next = self.data.clone();
        let result = f(&mut next)?;
        let previous = std::mem::replace(&mut self.data, next);
        if let Err(e) = self.save(path) {
            self.data = previous;
            return Err(e.into());
        }
        Ok(result)
    }

    /// Derived keys (crate-internal: used to seal backups with the vault's credentials).
    pub(crate) fn keys(&self) -> &VaultKeys {
        &self.keys
    }

    /// Authenticated header fields.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Decrypted contents.
    pub fn data(&self) -> &VaultData {
        &self.data
    }

    /// Mutable decrypted contents. Call [`Self::save`] to persist.
    pub fn data_mut(&mut self) -> &mut VaultData {
        &mut self.data
    }
}

/// Reads just the header of the vault at `path` (no credentials needed).
pub fn read_header(path: &Path) -> Result<Header, VaultError> {
    use std::io::Read;
    let mut buf = Vec::with_capacity(HEADER_LEN);
    std::fs::File::open(path)?
        .take(HEADER_LEN as u64)
        .read_to_end(&mut buf)?;
    Header::parse(&buf)
}

/// The format version in the header of the vault at `path`, without
/// checking anything else (issue #243: the UI says when a rekey upgrades it).
pub fn read_format_version(path: &Path) -> Result<u16, VaultError> {
    use std::io::Read;
    let mut buf = Vec::with_capacity(8);
    std::fs::File::open(path)?.take(8).read_to_end(&mut buf)?;
    if buf.len() < 7 {
        return Err(VaultError::Truncated);
    }
    Ok(container::read_version(&buf))
}

/// Reads a vault file, refusing anything larger than the format allows
/// before loading it into memory.
pub fn read_vault_file(path: &Path) -> Result<Vec<u8>, VaultError> {
    let len = std::fs::metadata(path)?.len();
    if len > slots::MAX_FILE_LEN {
        return Err(VaultError::TooLarge);
    }
    Ok(std::fs::read(path)?)
}

/// The structural checks [`OpenVault::unlock`] makes before the KDF runs:
/// header, kind and layout. Cheap, and needs no credentials (issue #170).
pub fn check_structure(bytes: &[u8]) -> Result<(), VaultError> {
    check_structure_prefix(bytes, bytes.len())
}

/// [`check_structure`] for the file at `path`, reading only its header and
/// its length: a status check must not pull a whole vault (and, on a cloud
/// folder, hydrate it) just to see whether it is intact (issue #362).
pub fn check_structure_file(path: &Path) -> Result<(), VaultError> {
    use std::io::Read;
    let len = std::fs::metadata(path)?.len();
    if len > slots::MAX_FILE_LEN {
        return Err(VaultError::TooLarge);
    }
    let want = len.min(STRUCTURE_PREFIX_LEN as u64) as usize;
    let mut prefix = vec![0u8; want];
    std::fs::File::open(path)?.read_exact(&mut prefix)?;
    check_structure_prefix(&prefix, len as usize)
}

/// More than the longest fixed header (`FIXED_LEN_V4`, `HEADER_LEN`).
const STRUCTURE_PREFIX_LEN: usize = 512;
const _: () = assert!(
    STRUCTURE_PREFIX_LEN >= container::HEADER_LEN
        && STRUCTURE_PREFIX_LEN >= container::FIXED_LEN_V4
);

fn check_structure_prefix(prefix: &[u8], total_len: usize) -> Result<(), VaultError> {
    let header = Header::parse(prefix)?;
    if header.kind != FileKind::Vault {
        return Err(VaultError::WrongKind(header.kind));
    }
    if container::is_slot_version(container::read_version(prefix)) {
        slots::check_layout(prefix, total_len)?;
    } else {
        container::check_layout(prefix, total_len)?;
    }
    Ok(())
}

/// Creates a new vault file at `path`. Never overwrites an existing file.
pub fn create_vault_file(
    path: &Path,
    password: &[u8],
    keyfile: Option<&KeyfileDigest>,
    options: CreateOptions,
) -> Result<OpenVault, VaultError> {
    create_vault_file_with_recovery(path, password, keyfile, options, None)
}

/// [`create_vault_file`] with an optional recovery code (issue #243).
pub fn create_vault_file_with_recovery(
    path: &Path,
    password: &[u8],
    keyfile: Option<&KeyfileDigest>,
    options: CreateOptions,
    recovery: Option<&RecoveryCode>,
) -> Result<OpenVault, VaultError> {
    if path.exists() {
        return Err(VaultError::AlreadyExists);
    }
    let mut vault = OpenVault::create_with_recovery(password, keyfile, options, recovery)?;
    vault.save(path)?;
    Ok(vault)
}

/// PADMÉ padding (Nikitin et al., 2019): pads `len` so that at most
/// O(log log len) bits of the length leak, with ≤ 12% overhead.
pub fn padme(len: usize) -> usize {
    if len < 2 {
        return len;
    }
    let e = usize::BITS - 1 - len.leading_zeros(); // floor(log2 len)
    let s = u32::BITS - e.leading_zeros(); // floor(log2 e) + 1
    let low_bits = e - s;
    let mask = (1usize << low_bits) - 1;
    (len + mask) & !mask
}

/// JSON → zstd → length-prefixed, PADMÉ-padded plaintext (shared by vault and backup).
pub(crate) fn encode_json<T: serde::Serialize>(data: &T) -> Result<SecretBytes, VaultError> {
    // serde_json would grow a Vec while writing, leaving unwiped fragments of
    // the plaintext in freed memory (issue #6). Measure first, then write into
    // a buffer allocated at its final size so it never reallocates.
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let ser_err = |_| VaultError::CorruptPayload("serialization failed");
    let mut count = Count(0);
    serde_json::to_writer(&mut count, data).map_err(ser_err)?;
    let mut json = SecretBytes::with_capacity(count.0);
    let cap = json.capacity();
    serde_json::to_writer(&mut json, data).map_err(ser_err)?;
    debug_assert_eq!(json.capacity(), cap, "JSON buffer reallocated");
    let compressed = Zeroizing::new(
        zstd::bulk::compress(&json, ZSTD_LEVEL)
            .map_err(|_| VaultError::CorruptPayload("compression failed"))?,
    );
    let framed_len = 4 + compressed.len();
    let total = padme(framed_len).max(MIN_PADDED);
    let mut out = SecretBytes::with_capacity(total);
    out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    out.extend_from_slice(&compressed);
    out.resize(total, 0);
    Ok(out)
}

/// Inverse of [`encode_json`], with the decompression-bomb guard.
pub(crate) fn decode_json<T: serde::de::DeserializeOwned>(
    plaintext: &[u8],
) -> Result<T, VaultError> {
    let header: [u8; 4] = plaintext
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .ok_or(VaultError::CorruptPayload("missing length prefix"))?;
    let n = u32::from_le_bytes(header) as usize;
    let compressed = plaintext
        .get(4..4 + n)
        .ok_or(VaultError::CorruptPayload("length prefix out of range"))?;
    let size = zstd::zstd_safe::get_frame_content_size(compressed)
        .ok()
        .flatten()
        .ok_or(VaultError::CorruptPayload(
            "zstd frame without content size",
        ))?;
    if size > MAX_DECOMPRESSED {
        return Err(VaultError::TooLarge);
    }
    // Exact capacity in page-locked memory: no reallocation, no stale copies (issue #59).
    let mut json = SecretBytes::with_capacity(size as usize);
    json.resize(size as usize, 0);
    let written = zstd::bulk::decompress_to_buffer(compressed, json.as_mut_slice())
        .map_err(|_| VaultError::CorruptPayload("decompression failed"))?;
    if written != size as usize {
        json.truncate(written);
    }
    serde_json::from_slice(&json).map_err(|_| VaultError::CorruptPayload("invalid JSON"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keyfile;
    use container::{FORMAT_VERSION, FORMAT_VERSION_V3};
    use models::{BaseItem, SecureNoteItem, VaultItem};

    const FAST: CreateOptions = CreateOptions {
        suite: CipherSuite::Aes256Gcm,
        kdf: KdfParams {
            mem_kib: 1024,
            iterations: 1,
            parallelism: 1,
        },
    };

    fn note(title: &str, body: &str) -> VaultItem {
        VaultItem::SecureNote(SecureNoteItem {
            base: BaseItem {
                id: title.into(),
                title: title.into(),
                folder_id: None,
                tags: vec![],
                favorite: false,
                notes: String::new(),
                attachments: vec![],
                created_at: models::now_rfc3339(),
                updated_at: models::now_rfc3339(),
                last_used_at: None,
                hlc: None,
            },
            content: body.into(),
        })
    }

    #[test]
    fn create_save_unlock_roundtrip_both_suites() {
        let dir = tempfile::tempdir().unwrap();
        for suite in CipherSuite::ALL {
            let path = dir.path().join(format!("{suite:?}.shush"));
            let mut v = create_vault_file(
                &path,
                b"correct horse",
                None,
                CreateOptions { suite, ..FAST },
            )
            .unwrap();
            v.data_mut().items.push(note("n1", "secret body"));
            v.save(&path).unwrap();

            let bytes = read_vault_file(&path).unwrap();
            assert!(
                !bytes.windows(11).any(|w| w == b"secret body"),
                "plaintext leaked to disk"
            );
            let reopened = OpenVault::unlock(&bytes, b"correct horse", None).unwrap();
            assert_eq!(reopened.data(), v.data());
            assert_eq!(reopened.header().suite, suite);
        }
    }

    #[test]
    fn create_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        create_vault_file(&path, b"pw", None, FAST).unwrap();
        assert_eq!(
            create_vault_file(&path, b"other", None, FAST).err(),
            Some(VaultError::AlreadyExists)
        );
        assert!(OpenVault::unlock(&read_vault_file(&path).unwrap(), b"pw", None).is_ok());
    }

    #[test]
    fn credential_errors_are_specific() {
        let kf = keyfile::digest_bytes(b"usb key").unwrap();
        let wrong_kf = keyfile::digest_bytes(b"other key").unwrap();
        let with_kf = OpenVault::create(b"pw", Some(&kf), FAST)
            .unwrap()
            .to_bytes()
            .unwrap();
        let without_kf = OpenVault::create(b"pw", None, FAST)
            .unwrap()
            .to_bytes()
            .unwrap();

        assert!(OpenVault::unlock(&with_kf, b"pw", Some(&kf)).is_ok());
        assert_eq!(
            OpenVault::unlock(&with_kf, b"pw", None).err(),
            Some(VaultError::KeyfileRequired)
        );
        assert_eq!(
            OpenVault::unlock(&with_kf, b"pw", Some(&wrong_kf)).err(),
            Some(VaultError::Crypto(CryptoError::WrongCredentials))
        );
        assert_eq!(
            OpenVault::unlock(&with_kf, b"pX", Some(&kf)).err(),
            Some(VaultError::Crypto(CryptoError::WrongCredentials))
        );
        assert_eq!(
            OpenVault::unlock(&without_kf, b"pw", Some(&kf)).err(),
            Some(VaultError::KeyfileNotExpected)
        );
    }

    #[test]
    fn header_and_size_reveal_little() {
        // Empty vault and a vault with a few items pad to the same size.
        let mut v = OpenVault::create(b"pw", None, FAST).unwrap();
        let empty = v.to_bytes().unwrap().len();
        for i in 0..5 {
            v.data_mut().items.push(note(&format!("n{i}"), "short"));
        }
        assert_eq!(v.to_bytes().unwrap().len(), empty);
    }

    #[test]
    fn stale_snapshot_cannot_overwrite_a_newer_save() {
        // Two writers load generation N (issue #9).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        create_vault_file(&path, b"pw", None, FAST).unwrap();
        let bytes = read_vault_file(&path).unwrap();
        let mut a = OpenVault::unlock(&bytes, b"pw", None).unwrap();
        let mut b = OpenVault::unlock(&bytes, b"pw", None).unwrap();

        // A saves N+1; A can keep saving on top of its own writes.
        for t in ["a1", "a2"] {
            a.modify::<_, VaultError>(&path, |d| {
                d.items.push(note(t, "x"));
                Ok(())
            })
            .unwrap();
        }

        // B's save from the stale snapshot is refused and rolled back.
        let r = b.modify::<_, VaultError>(&path, |d| {
            d.items.push(note("b", "x"));
            Ok(())
        });
        assert_eq!(r, Err(VaultError::ChangedOnDisk));
        assert!(b.data().items.is_empty());
        let on_disk = OpenVault::unlock(&read_vault_file(&path).unwrap(), b"pw", None).unwrap();
        assert_eq!(on_disk.data().items.len(), 2, "A's items survive");
        assert!(!sibling_exists(&path, "tmp"));
    }

    #[test]
    fn reload_recovers_from_changed_on_disk_and_allows_reapply() {
        // Issue #49: recover from VAULT_CHANGED_ON_DISK without locking
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        create_vault_file(&path, b"pw", None, FAST).unwrap();
        let bytes = read_vault_file(&path).unwrap();
        let mut a = OpenVault::unlock(&bytes, b"pw", None).unwrap();
        let mut b = OpenVault::unlock(&bytes, b"pw", None).unwrap();

        // A writes an item to disk
        a.modify::<_, VaultError>(&path, |d| {
            d.items.push(note("from-a", "content-a"));
            Ok(())
        })
        .unwrap();

        // B tries to save, gets ChangedOnDisk
        let err = b.modify::<_, VaultError>(&path, |d| {
            d.items.push(note("from-b", "content-b"));
            Ok(())
        });
        assert_eq!(err, Err(VaultError::ChangedOnDisk));

        // B reloads with keys in memory (no password needed because salt/KDF unchanged)
        b.reload(&path, None, None).unwrap();
        assert_eq!(b.data().items.len(), 1);
        fn item_title(item: &VaultItem) -> &str {
            match item {
                VaultItem::Login(l) => &l.base.title,
                VaultItem::SecureNote(n) => &n.base.title,
            }
        }
        assert_eq!(item_title(&b.data().items[0]), "from-a");

        // B re-applies its edit on top of the reloaded vault
        b.modify::<_, VaultError>(&path, |d| {
            d.items.push(note("from-b", "content-b"));
            Ok(())
        })
        .unwrap();

        // File on disk now contains both edits
        let final_disk = OpenVault::unlock(&read_vault_file(&path).unwrap(), b"pw", None).unwrap();
        assert_eq!(final_disk.data().items.len(), 2);
        assert_eq!(item_title(&final_disk.data().items[0]), "from-a");
        assert_eq!(item_title(&final_disk.data().items[1]), "from-b");
    }

    #[test]
    fn changed_on_disk_detects_foreign_writes_but_not_own() {
        // Issue #113
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        create_vault_file(&path, b"pw", None, FAST).unwrap();
        let bytes = read_vault_file(&path).unwrap();
        let mut a = OpenVault::unlock(&bytes, b"pw", None).unwrap();
        let mut b = OpenVault::unlock(&bytes, b"pw", None).unwrap();
        let on_disk = || disk_fingerprint(&path).unwrap();
        assert!(a.matches_disk(on_disk().as_ref()));
        a.modify::<_, VaultError>(&path, |d| {
            d.items.push(note("x", "y"));
            Ok(())
        })
        .unwrap();
        assert!(
            a.matches_disk(on_disk().as_ref()),
            "own save is not a change"
        );
        assert!(!b.matches_disk(on_disk().as_ref()));
        b.reload(&path, None, None).unwrap();
        assert!(b.matches_disk(on_disk().as_ref()));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(on_disk(), None);
        assert!(!b.matches_disk(None), "a deleted file is a change");
    }

    #[test]
    fn reload_requires_password_when_credentials_change_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        create_vault_file(&path, b"old-pw", None, FAST).unwrap();
        let bytes = read_vault_file(&path).unwrap();
        let mut client = OpenVault::unlock(&bytes, b"old-pw", None).unwrap();

        // Another program writes a new vault file with a different password
        std::fs::remove_file(&path).unwrap();
        create_vault_file(&path, b"new-pw", None, FAST).unwrap();

        // Reload without password fails asking for password
        assert_eq!(
            client.reload(&path, None, None),
            Err(VaultError::PasswordRequired)
        );

        // Reload with wrong password fails
        assert!(matches!(
            client.reload(&path, Some(b"wrong-pw"), None),
            Err(VaultError::Crypto(CryptoError::WrongCredentials))
        ));

        // Reload with correct new password succeeds
        client.reload(&path, Some(b"new-pw"), None).unwrap();
        assert!(client.save(&path).is_ok());
    }

    #[test]
    fn save_refuses_missing_or_unexpected_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let mut v = create_vault_file(&path, b"pw", None, FAST).unwrap();

        // The file was removed or moved away by someone else.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(v.save(&path), Err(VaultError::ChangedOnDisk));
        assert!(!path.exists(), "not silently recreated");

        // A brand-new vault must not replace a file that appeared meanwhile.
        let mut fresh = OpenVault::create(b"pw", None, FAST).unwrap();
        std::fs::write(&path, b"someone else's file").unwrap();
        assert_eq!(fresh.save(&path), Err(VaultError::ChangedOnDisk));
        assert_eq!(std::fs::read(&path).unwrap(), b"someone else's file");
    }

    fn sibling_exists(path: &Path, suffix: &str) -> bool {
        container::sibling(path, suffix).exists()
    }

    #[test]
    fn modify_is_transactional() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let mut v = create_vault_file(&path, b"pw", None, FAST).unwrap();

        v.modify::<_, VaultError>(&path, |d| {
            d.items.push(note("kept", "x"));
            Ok(())
        })
        .unwrap();
        let on_disk = OpenVault::unlock(&read_vault_file(&path).unwrap(), b"pw", None).unwrap();
        assert_eq!(on_disk.data().items.len(), 1);

        // A failing closure leaves memory untouched.
        let r: Result<(), VaultError> = v.modify(&path, |d| {
            d.items.clear();
            Err(VaultError::Malformed("nope"))
        });
        assert!(r.is_err());
        assert_eq!(v.data().items.len(), 1);

        // A failing save (target is a directory) rolls memory back.
        let r: Result<(), VaultError> = v.modify(dir.path(), |d| {
            d.items.clear();
            Ok(())
        });
        assert!(r.is_err());
        assert_eq!(v.data().items.len(), 1);
    }

    #[test]
    fn padme_properties() {
        for len in [
            0usize,
            1,
            2,
            3,
            100,
            4096,
            4097,
            9999,
            1 << 20,
            (1 << 20) + 1,
        ] {
            let p = padme(len);
            assert!(p >= len);
            assert!(
                p as f64 <= (len as f64) * 1.12 + 1.0,
                "overhead too large for {len}: {p}"
            );
        }
        assert_eq!(padme(9), 10);
        // L=1000: E=9, S=4 -> round up to a multiple of 2^(9-4)=32.
        assert_eq!(padme(1000), 1024);
    }

    #[test]
    fn decompression_bomb_is_rejected_by_frame_size() {
        // Hand-built zstd frame header (RFC 8878 §3.1.1): magic, then a frame
        // header descriptor with Single_Segment=1 and an 8-byte content size
        // declaring MAX_DECOMPRESSED + 1. No allocation may be attempted.
        let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0xE0];
        frame.extend_from_slice(&(MAX_DECOMPRESSED + 1).to_le_bytes());
        let mut plaintext = (frame.len() as u32).to_le_bytes().to_vec();
        plaintext.extend_from_slice(&frame);
        assert_eq!(
            decode_json::<VaultData>(&plaintext).err(),
            Some(VaultError::TooLarge)
        );
    }

    #[test]
    fn decode_rejects_garbage() {
        assert_eq!(
            decode_json::<VaultData>(b"").err(),
            Some(VaultError::CorruptPayload("missing length prefix"))
        );
        assert_eq!(
            decode_json::<VaultData>(&[255, 255, 0, 0, 1]).err(),
            Some(VaultError::CorruptPayload("length prefix out of range"))
        );
    }

    #[test]
    fn backup_kind_cannot_be_unlocked_as_vault() {
        let v = OpenVault::create(b"pw", None, FAST).unwrap();
        let mut h = v.header().clone();
        h.kind = FileKind::Backup;
        let bytes = container::seal(&h, &v.keys, &encode_json(v.data()).unwrap()).unwrap();
        assert_eq!(
            OpenVault::unlock(&bytes, b"pw", None).err(),
            Some(VaultError::WrongKind(FileKind::Backup))
        );
    }

    fn unlock_file(path: &Path, pw: &[u8]) -> Result<OpenVault, VaultError> {
        OpenVault::unlock(&read_vault_file(path).unwrap(), pw, None)
    }

    #[test]
    fn duress_password_opens_an_empty_decoy_and_saves_never_touch_the_other_slot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let mut real = create_vault_file(&path, b"real pw", None, FAST).unwrap();
        real.modify::<_, VaultError>(&path, |d| {
            d.items.push(note("bank", "real secret"));
            Ok(())
        })
        .unwrap();
        let size_without = std::fs::metadata(&path).unwrap().len();

        assert_eq!(
            real.set_duress(&path, b"real pw", b"real pw", None),
            Err(VaultError::DuressSameAsMaster)
        );
        assert_eq!(
            real.set_duress(&path, b"wrong", b"duress pw", None),
            Err(VaultError::Crypto(CryptoError::WrongCredentials)),
            "overwriting the other slot needs the current password"
        );
        assert!(!real.duress_enabled());
        real.set_duress(&path, b"real pw", b"duress pw", None)
            .unwrap();
        assert!(real.duress_enabled());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), size_without);

        let mut decoy = unlock_file(&path, b"duress pw").unwrap();
        assert!(decoy.data().items.is_empty(), "decoy starts empty");
        assert!(!decoy.duress_enabled(), "decoy cannot tell it is one");
        assert_ne!(decoy.slot.index, real.slot.index);

        // Saving from the decoy leaves the real slot bit-identical, and back.
        let real_slot = |bytes: &[u8], i| slots::parse(bytes).unwrap().slot(i).to_vec();
        let before = read_vault_file(&path).unwrap();
        decoy
            .modify::<_, VaultError>(&path, |d| {
                d.items.push(note("netflix", "decoy"));
                Ok(())
            })
            .unwrap();
        let after = read_vault_file(&path).unwrap();
        assert_eq!(
            real_slot(&before, real.slot.index),
            real_slot(&after, real.slot.index)
        );
        assert_ne!(
            real_slot(&before, decoy.slot.index),
            real_slot(&after, decoy.slot.index)
        );

        let mut real = unlock_file(&path, b"real pw").unwrap();
        assert_eq!(real.data().items.len(), 1);
        assert!(real.duress_enabled());
        real.modify::<_, VaultError>(&path, |d| {
            d.items.push(note("mail", "x"));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            unlock_file(&path, b"duress pw").unwrap().data().items.len(),
            1,
            "decoy edits survive real saves"
        );
        assert_eq!(
            unlock_file(&path, b"wrong").err(),
            Some(VaultError::Crypto(CryptoError::WrongCredentials))
        );

        // Removing the duress password destroys the decoy.
        real.clear_duress(&path).unwrap();
        assert!(!real.duress_enabled());
        assert_eq!(
            unlock_file(&path, b"duress pw").err(),
            Some(VaultError::Crypto(CryptoError::WrongCredentials))
        );
        assert_eq!(
            unlock_file(&path, b"real pw").unwrap().data().items.len(),
            2
        );
    }

    #[test]
    fn duress_needs_the_vault_keyfile() {
        let kf = keyfile::digest_bytes(b"usb").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let mut v = create_vault_file(&path, b"pw", Some(&kf), FAST).unwrap();
        assert_eq!(
            v.set_duress(&path, b"pw", b"duress", None),
            Err(VaultError::KeyfileRequired)
        );
        v.set_duress(&path, b"pw", b"duress", Some(&kf)).unwrap();
        let bytes = read_vault_file(&path).unwrap();
        assert!(OpenVault::unlock(&bytes, b"duress", Some(&kf)).is_ok());
    }

    #[test]
    fn verify_keyfile_matches_only_the_right_copy_and_password() {
        let kf = keyfile::digest_bytes(b"usb").unwrap();
        let bad = keyfile::digest_bytes(b"usb!").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let v = create_vault_file(&path, b"pw", Some(&kf), FAST).unwrap();
        assert_eq!(v.verify_keyfile(b"pw", &kf), Ok(true));
        assert_eq!(v.verify_keyfile(b"pw", &bad), Ok(false));
        assert_eq!(v.verify_keyfile(b"wrong", &kf), Ok(false));
        let plain = create_vault_file(&dir.path().join("p.shush"), b"pw", None, FAST).unwrap();
        assert_eq!(
            plain.verify_keyfile(b"pw", &kf),
            Err(VaultError::KeyfileNotExpected)
        );
    }

    #[test]
    fn duress_session_cannot_verify_against_the_real_slot() {
        let kf = keyfile::digest_bytes(b"usb").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let mut real = create_vault_file(&path, b"real pw", Some(&kf), FAST).unwrap();
        real.set_duress(&path, b"real pw", b"duress pw", Some(&kf))
            .unwrap();
        let bytes = read_vault_file(&path).unwrap();
        let decoy = OpenVault::unlock(&bytes, b"duress pw", Some(&kf)).unwrap();
        assert_eq!(decoy.verify_keyfile(b"real pw", &kf), Ok(false));
        assert_eq!(decoy.verify_keyfile(b"duress pw", &kf), Ok(true));
    }

    #[test]
    fn legacy_v2_vault_is_upgraded_to_v3_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let v = OpenVault::create(b"pw", None, FAST).unwrap();
        let v2 = container::seal(&v.header, &v.keys, &encode_json(v.data()).unwrap()).unwrap();
        std::fs::write(&path, &v2).unwrap();
        let mut opened = unlock_file(&path, b"pw").unwrap();
        opened.refresh(&path).unwrap();
        let bytes = read_vault_file(&path).unwrap();
        assert_eq!(container::read_version(&bytes), FORMAT_VERSION_V3);
        assert!(unlock_file(&path, b"pw").is_ok());
        assert_eq!(
            std::fs::read(container::sibling(&path, "bak")).unwrap(),
            v2,
            "the v2 file is kept as .bak"
        );
        assert_eq!(
            std::fs::read(container::sibling(&path, "v2.bak")).unwrap(),
            v2,
            "and as a permanent pre-migration copy"
        );
        // Later saves replace .bak with a v3 generation; the v2 copy stays.
        opened.refresh(&path).unwrap();
        opened.refresh(&path).unwrap();
        assert_ne!(std::fs::read(container::sibling(&path, "bak")).unwrap(), v2);
        assert_eq!(
            std::fs::read(container::sibling(&path, "v2.bak")).unwrap(),
            v2
        );
    }

    #[test]
    fn remove_premigration_copies_removes_every_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let v = OpenVault::create(b"pw", None, FAST).unwrap();
        let v2 = container::seal(&v.header, &v.keys, &encode_json(v.data()).unwrap()).unwrap();
        std::fs::write(&path, &v2).unwrap();
        let mut opened = unlock_file(&path, b"pw").unwrap();
        opened.refresh(&path).unwrap();
        let copy = container::sibling(&path, "v2.bak");
        assert!(copy.exists());
        let v1 = container::sibling(&path, "v1.bak");
        let tmp = container::sibling(&path, "v2.bak.tmp");
        std::fs::write(&v1, b"old").unwrap();
        std::fs::write(&tmp, b"old").unwrap();
        assert!(container::remove_premigration_copies(&path).is_empty());
        assert!(!copy.exists() && !v1.exists() && !tmp.exists());
        assert!(path.exists());
        // Nothing left to remove is not a failure.
        assert!(container::remove_premigration_copies(&path).is_empty());
        // A copy that cannot be removed is reported by path.
        std::fs::create_dir(&copy).unwrap();
        assert_eq!(container::remove_premigration_copies(&path), vec![copy]);
    }

    #[test]
    fn failed_premigration_copy_leaves_the_old_vault_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let v = OpenVault::create(b"pw", None, FAST).unwrap();
        let v2 = container::seal(&v.header, &v.keys, &encode_json(v.data()).unwrap()).unwrap();
        std::fs::write(&path, &v2).unwrap();
        let mut opened = unlock_file(&path, b"pw").unwrap();
        // A directory where the temp copy goes makes the copy fail, like a
        // read-only folder or a full disk would.
        std::fs::create_dir(container::sibling(&path, "v2.bak.tmp")).unwrap();
        assert!(opened.refresh(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), v2, "old vault unchanged");
        assert!(!container::sibling(&path, "v2.bak").exists());
        assert!(unlock_file(&path, b"pw").is_ok(), "next launch can retry");
        std::fs::remove_dir(container::sibling(&path, "v2.bak.tmp")).unwrap();
        opened.refresh(&path).unwrap();
        assert_eq!(
            container::read_version(&std::fs::read(&path).unwrap()),
            FORMAT_VERSION_V3
        );
    }

    #[test]
    fn premigration_copy_is_of_the_loaded_file_and_follows_a_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let copy = container::sibling(&path, "v2.bak");
        let v = OpenVault::create(b"pw", None, FAST).unwrap();
        let v2 = container::seal(&v.header, &v.keys, &encode_json(v.data()).unwrap()).unwrap();
        std::fs::write(&path, &v2).unwrap();
        let mut opened = unlock_file(&path, b"pw").unwrap();
        // Another writer replaced the file: it is not kept, the save is refused.
        let mut foreign = v2.clone();
        let last = foreign.len() - 1;
        foreign[last] ^= 1;
        std::fs::write(&path, &foreign).unwrap();
        assert_eq!(opened.refresh(&path).err(), Some(VaultError::ChangedOnDisk));
        assert!(!copy.exists());
        // A copy from an earlier migration (then a rollback) is replaced by the
        // newer old-format file.
        std::fs::write(&path, &v2).unwrap();
        std::fs::write(&copy, b"older generation").unwrap();
        opened.refresh(&path).unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), v2);
    }

    #[test]
    fn a_newer_vault_is_refused_by_this_build() {
        // Rolling back to an older build after an update migrated the vault.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        create_vault_file(&path, b"pw", None, FAST).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        let newer = (FORMAT_VERSION + 1).to_le_bytes();
        bytes[5] = newer[0];
        bytes[6] = newer[1];
        assert_eq!(
            OpenVault::unlock(&bytes, b"pw", None).err(),
            Some(VaultError::UnsupportedVersion(FORMAT_VERSION + 1))
        );
    }

    /// Acceptance check for issue #8: unlock time does not depend on which
    /// slot the password opens. Timing-sensitive, so run on demand:
    /// `cargo test --release -- --ignored unlock_timing`.
    #[test]
    #[ignore]
    fn unlock_timing_is_independent_of_the_slot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let opts = CreateOptions {
            kdf: KdfParams {
                mem_kib: 64 * 1024,
                iterations: 2,
                parallelism: 1,
            },
            ..FAST
        };
        let mut v = create_vault_file(&path, b"real", None, opts).unwrap();
        v.set_duress(&path, b"real", b"decoy", None).unwrap();
        let bytes = read_vault_file(&path).unwrap();
        let once = |pw: &[u8]| {
            let s = std::time::Instant::now();
            let _ = OpenVault::unlock(&bytes, pw, None);
            s.elapsed().as_secs_f64()
        };
        // Interleaved, so machine load drifts affect both series alike.
        let (mut real, mut decoy) = (Vec::new(), Vec::new());
        for _ in 0..41 {
            real.push(once(b"real"));
            decoy.push(once(b"decoy"));
        }
        let median = |mut t: Vec<f64>| {
            t.sort_by(f64::total_cmp);
            t[t.len() / 2]
        };
        // Real vs decoy is what matters: a wrong password is a little faster
        // (no payload to decrypt) but reveals nothing about a second slot.
        let (real, decoy) = (median(real), median(decoy));
        assert!(
            (real - decoy).abs() / real.min(decoy) < 0.05,
            "median unlock times differ: real {real:.4}s, decoy {decoy:.4}s"
        );
    }

    #[test]
    fn read_header_without_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let kf = keyfile::digest_bytes(b"k").unwrap();
        create_vault_file(&path, b"pw", Some(&kf), FAST).unwrap();
        let h = read_header(&path).unwrap();
        assert!(h.keyfile_required);
        assert_eq!(h.kdf, FAST.kdf);
        assert_eq!(
            read_header(&dir.path().join("missing")).err(),
            Some(VaultError::NotFound)
        );
    }

    #[test]
    fn rekey_reports_old_copies_it_could_not_delete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let mut v = create_vault_file(&path, b"old password", None, FAST).unwrap();
        v.save(&path).unwrap();
        // A directory where a copy goes cannot be removed as a file.
        let stuck = container::sibling(&path, "v1.bak");
        std::fs::create_dir(&stuck).unwrap();
        let target = RekeyTarget {
            password: Some(b"new password"),
            keyfile: None,
            suite: CipherSuite::Aes256Gcm,
            kdf: FAST.kdf,
            recovery: RecoveryChoice::None,
        };
        let left = v
            .rekey(&path, b"old password", None, &target, true)
            .unwrap();
        assert_eq!(left, vec![stuck]);
        // Without delete_bak nothing is attempted, so nothing is reported.
        let left = v
            .rekey(&path, b"new password", None, &target, false)
            .unwrap();
        assert!(left.is_empty());
    }

    #[test]
    fn rekey_changes_password_keyfile_cipher_and_kdf() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let mut v = create_vault_file(&path, b"old password", None, FAST).unwrap();
        v.data_mut().items.push(note("n", "secret body"));
        v.save(&path).unwrap();
        let old_salt = v.header().salt;
        let kf = keyfile::digest_bytes(b"keyfile bytes").unwrap();
        let kdf2 = KdfParams {
            mem_kib: 2048,
            iterations: 2,
            parallelism: 1,
        };
        let target = RekeyTarget {
            password: Some(b"new password"),
            keyfile: Some(&kf),
            suite: CipherSuite::XChaCha20Poly1305,
            kdf: kdf2,
            recovery: RecoveryChoice::None,
        };
        // Wrong current password changes nothing.
        let before = std::fs::read(&path).unwrap();
        assert!(v.rekey(&path, b"nope", None, &target, true).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(v.header().salt, old_salt);

        v.rekey(&path, b"old password", None, &target, true)
            .unwrap();
        assert_ne!(v.header().salt, old_salt);
        let bytes = read_vault_file(&path).unwrap();
        assert!(OpenVault::unlock(&bytes, b"old password", None).is_err());
        let o = OpenVault::unlock(&bytes, b"new password", Some(&kf)).unwrap();
        assert_eq!(o.header().suite, CipherSuite::XChaCha20Poly1305);
        assert_eq!(o.header().kdf, kdf2);
        assert!(o.header().keyfile_required);
        assert_eq!(o.data().items.len(), 1);
        // The session keeps working under the new keys.
        v.save(&path).unwrap();

        // Remove the keyfile again, keep the password.
        let back = RekeyTarget {
            password: None,
            keyfile: None,
            suite: CipherSuite::Aes256Gcm,
            kdf: FAST.kdf,
            recovery: RecoveryChoice::None,
        };
        v.rekey(&path, b"new password", Some(&kf), &back, true)
            .unwrap();
        let o = OpenVault::unlock(&read_vault_file(&path).unwrap(), b"new password", None).unwrap();
        assert!(!o.header().keyfile_required);
    }

    #[test]
    fn rekey_is_refused_with_a_duress_password_and_on_changed_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let mut v = create_vault_file(&path, b"real pw", None, FAST).unwrap();
        let target = RekeyTarget {
            password: Some(b"other"),
            keyfile: None,
            suite: CipherSuite::Aes256Gcm,
            kdf: FAST.kdf,
            recovery: RecoveryChoice::None,
        };
        v.set_duress(&path, b"real pw", b"duress pw", None).unwrap();
        assert_eq!(
            v.rekey(&path, b"real pw", None, &target, true).err(),
            Some(VaultError::RekeyWithDuress)
        );
        v.clear_duress(&path).unwrap();
        // Another writer replaced the file: the rekey fails and keeps old keys.
        let salt = v.header().salt;
        let mut other = unlock_file(&path, b"real pw").unwrap();
        other.refresh(&path).unwrap();
        assert_eq!(
            v.rekey(&path, b"real pw", None, &target, true).err(),
            Some(VaultError::ChangedOnDisk)
        );
        assert_eq!(v.header().salt, salt);
        assert!(unlock_file(&path, b"real pw").is_ok());
    }

    fn v3_vault(path: &Path, password: &[u8], kf: Option<&KeyfileDigest>) -> OpenVault {
        // An ordinary save of a header without an envelope writes v3.
        let mut v = OpenVault::create(password, kf, FAST).unwrap();
        v.header.envelope = None;
        v.save(path).unwrap();
        assert_eq!(container::read_version(&std::fs::read(path).unwrap()), 3);
        v
    }

    fn keep_target<'a>(
        password: Option<&'a [u8]>,
        kf: Option<&'a KeyfileDigest>,
        recovery: RecoveryChoice<'a>,
    ) -> RekeyTarget<'a> {
        RekeyTarget {
            password,
            keyfile: kf,
            suite: CipherSuite::Aes256Gcm,
            kdf: FAST.kdf,
            recovery,
        }
    }

    fn unlock_file_kf(path: &Path, pw: &[u8], kf: &KeyfileDigest) -> OpenVault {
        OpenVault::unlock(&read_vault_file(path).unwrap(), pw, Some(kf)).unwrap()
    }

    #[test]
    fn new_vaults_are_v4_and_recover_with_password_and_code() {
        let kf = keyfile::digest_bytes(b"usb").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let code = RecoveryCode::generate().unwrap();
        let mut v =
            create_vault_file_with_recovery(&path, b"real pw", Some(&kf), FAST, Some(&code))
                .unwrap();
        v.modify(&path, |d| -> Result<(), VaultError> {
            d.items.push(note("n", "body"));
            Ok(())
        })
        .unwrap();
        let bytes = read_vault_file(&path).unwrap();
        assert_eq!(container::read_version(&bytes), FORMAT_VERSION);
        let r = OpenVault::recover(&bytes, b"real pw", &code).unwrap();
        assert_eq!(r.data().items.len(), 1);
        // The normal unlock still works, and the vault stays v4 on later saves.
        assert_eq!(
            unlock_file(&path, b"real pw").err(),
            Some(VaultError::KeyfileRequired)
        );
        unlock_file_kf(&path, b"real pw", &kf)
            .refresh(&path)
            .unwrap();
        assert_eq!(
            container::read_version(&read_vault_file(&path).unwrap()),
            FORMAT_VERSION
        );
        // The password is still required, and a wrong code fails alike.
        let wrong = Err(VaultError::Crypto(CryptoError::WrongCredentials));
        assert_eq!(
            OpenVault::recover(&bytes, b"other pw", &code).map(drop),
            wrong
        );
        let other = RecoveryCode::generate().unwrap();
        assert_eq!(
            OpenVault::recover(&bytes, b"real pw", &other).map(drop),
            wrong
        );
    }

    #[test]
    fn a_vault_without_a_code_or_keyfile_offers_no_recovery() {
        let kf = keyfile::digest_bytes(b"usb").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let code = RecoveryCode::generate().unwrap();
        // v4 with a random envelope: fails like a wrong code, not as "unavailable".
        let p1 = dir.path().join("a.shush");
        create_vault_file(&p1, b"pw", Some(&kf), FAST).unwrap();
        assert_eq!(
            OpenVault::recover(&read_vault_file(&p1).unwrap(), b"pw", &code).map(drop),
            Err(VaultError::Crypto(CryptoError::WrongCredentials))
        );
        // No keyfile: nothing to recover. A code cannot be set either.
        let p2 = dir.path().join("b.shush");
        create_vault_file(&p2, b"pw", None, FAST).unwrap();
        assert_eq!(
            OpenVault::recover(&read_vault_file(&p2).unwrap(), b"pw", &code).map(drop),
            Err(VaultError::RecoveryUnavailable)
        );
        assert_eq!(
            create_vault_file_with_recovery(
                &dir.path().join("c.shush"),
                b"pw",
                None,
                FAST,
                Some(&code)
            )
            .map(drop),
            Err(VaultError::RecoveryNeedsKeyfile)
        );
        // A v3 file has no envelope.
        let p3 = dir.path().join("d.shush");
        v3_vault(&p3, b"pw", Some(&kf));
        assert_eq!(
            OpenVault::recover(&read_vault_file(&p3).unwrap(), b"pw", &code).map(drop),
            Err(VaultError::RecoveryUnavailable)
        );
    }

    #[test]
    fn ordinary_saves_keep_v3_and_a_rekey_migrates_with_a_v3_copy() {
        let kf = keyfile::digest_bytes(b"usb").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let mut v = v3_vault(&path, b"real pw", Some(&kf));
        v.set_duress(&path, b"real pw", b"duress pw", Some(&kf))
            .unwrap();
        // Unlock re-seal and edits keep a v3 file (and its other slot) as v3.
        unlock_file_kf(&path, b"duress pw", &kf)
            .refresh(&path)
            .unwrap();
        // The decoy session wrote the file, so the first one reloads.
        v.reload(&path, Some(b"real pw"), Some(&kf)).unwrap();
        v.modify(&path, |x| -> Result<(), VaultError> {
            x.items.push(note("n", "b"));
            Ok(())
        })
        .unwrap();
        let bytes = read_vault_file(&path).unwrap();
        assert_eq!(container::read_version(&bytes), 3);
        assert!(!container::sibling(&path, "v3.bak").exists());
        assert!(OpenVault::unlock(&bytes, b"duress pw", Some(&kf)).is_ok());

        // A rekey is refused with a duress password (the other slot would die).
        v.rekey_header(true).unwrap_err();
        v.clear_duress(&path).unwrap();
        let before = read_vault_file(&path).unwrap();
        let code = RecoveryCode::generate().unwrap();
        let t = keep_target(None, Some(&kf), RecoveryChoice::New(&code));
        v.rekey(&path, b"real pw", Some(&kf), &t, false).unwrap();
        let after = read_vault_file(&path).unwrap();
        assert_eq!(container::read_version(&after), FORMAT_VERSION);
        assert_eq!(
            std::fs::read(container::sibling(&path, "v3.bak")).unwrap(),
            before,
            "the v3 file is kept first"
        );
        assert_eq!(
            OpenVault::recover(&after, b"real pw", &code)
                .unwrap()
                .data()
                .items
                .len(),
            1
        );
    }

    #[test]
    fn rekey_reseals_the_envelope_with_the_new_credentials() {
        let kf = keyfile::digest_bytes(b"usb").unwrap();
        let kf2 = keyfile::digest_bytes(b"new usb").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let code = RecoveryCode::generate().unwrap();
        let mut v = create_vault_file_with_recovery(&path, b"pw one", Some(&kf), FAST, Some(&code))
            .unwrap();
        let bytes = |p: &Path| read_vault_file(p).unwrap();

        // A wrong carry-over code is refused after the credentials check.
        let other = RecoveryCode::generate().unwrap();
        let t = keep_target(Some(b"pw two"), Some(&kf2), RecoveryChoice::Keep(&other));
        assert_eq!(
            v.rekey(&path, b"pw one", Some(&kf), &t, false).err(),
            Some(VaultError::RecoveryCodeMismatch)
        );
        let t = keep_target(Some(b"pw two"), Some(&kf2), RecoveryChoice::Keep(&code));
        assert_eq!(
            v.rekey(&path, b"nope", Some(&kf), &t, false).err(),
            Some(VaultError::Crypto(CryptoError::WrongCredentials)),
            "a wrong password is reported as such, not as a code problem"
        );
        assert!(OpenVault::recover(&bytes(&path), b"pw one", &code).is_ok());

        // Carry the code over to a new password and keyfile.
        v.rekey(&path, b"pw one", Some(&kf), &t, true).unwrap();
        let b = bytes(&path);
        assert!(OpenVault::recover(&b, b"pw two", &code).is_ok());
        assert!(OpenVault::recover(&b, b"pw one", &code).is_err());
        assert!(OpenVault::unlock(&b, b"pw two", Some(&kf2)).is_ok());
        assert!(OpenVault::unlock(&b, b"pw two", Some(&kf)).is_err());

        // Issue a new code: the old one stops working.
        let fresh = RecoveryCode::generate().unwrap();
        let t = keep_target(None, Some(&kf2), RecoveryChoice::New(&fresh));
        v.rekey(&path, b"pw two", Some(&kf2), &t, true).unwrap();
        let b = bytes(&path);
        assert!(OpenVault::recover(&b, b"pw two", &fresh).is_ok());
        assert!(OpenVault::recover(&b, b"pw two", &code).is_err());

        // A KDF / cipher change re-wraps the envelope under the new parameters.
        let kdf2 = KdfParams {
            mem_kib: 2048,
            iterations: 2,
            parallelism: 1,
        };
        let t = RekeyTarget {
            suite: CipherSuite::XChaCha20Poly1305,
            kdf: kdf2,
            ..keep_target(None, Some(&kf2), RecoveryChoice::Keep(&fresh))
        };
        v.rekey(&path, b"pw two", Some(&kf2), &t, true).unwrap();
        let r = OpenVault::recover(&bytes(&path), b"pw two", &fresh).unwrap();
        assert_eq!(r.header().kdf, kdf2);

        // Clearing the code, and removing the keyfile, leave random envelopes.
        let t = keep_target(None, Some(&kf2), RecoveryChoice::None);
        v.rekey(&path, b"pw two", Some(&kf2), &t, true).unwrap();
        assert!(OpenVault::recover(&bytes(&path), b"pw two", &fresh).is_err());
        let t = keep_target(None, None, RecoveryChoice::None);
        v.rekey(&path, b"pw two", Some(&kf2), &t, true).unwrap();
        assert_eq!(
            OpenVault::recover(&bytes(&path), b"pw two", &fresh).map(drop),
            Err(VaultError::RecoveryUnavailable)
        );
        // A code cannot be set on a vault that ends up without a keyfile.
        let t = keep_target(None, None, RecoveryChoice::New(&fresh));
        assert_eq!(
            v.rekey(&path, b"pw two", None, &t, true).err(),
            Some(VaultError::RecoveryNeedsKeyfile)
        );
    }

    #[test]
    fn a_recovery_session_replaces_the_lost_keyfile_with_k_from_the_envelope() {
        // Issue #336: after a recovery unlock the session has no keyfile digest;
        // the envelope's `K` stands in as the current keyfile of a rekey.
        let kf = keyfile::digest_bytes(b"usb").unwrap();
        let kf2 = keyfile::digest_bytes(b"new usb").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let code = RecoveryCode::generate().unwrap();
        create_vault_file_with_recovery(&path, b"real pw", Some(&kf), FAST, Some(&code)).unwrap();
        let mut v =
            OpenVault::recover(&read_vault_file(&path).unwrap(), b"real pw", &code).unwrap();
        let header = v.rekey_header(true).unwrap();

        // A wrong code or password gives no `K`.
        let other = RecoveryCode::generate().unwrap();
        assert!(envelope::open(&header, b"real pw", &other).is_err());
        assert!(envelope::open(&header, b"wrong", &code).is_err());

        // Replace the keyfile, carrying the code over.
        let k = envelope::open(&header, b"real pw", &code).unwrap();
        let t = keep_target(None, Some(&kf2), RecoveryChoice::Keep(&code));
        v.rekey(&path, b"real pw", Some(&k), &t, true).unwrap();
        let b = read_vault_file(&path).unwrap();
        assert!(OpenVault::unlock(&b, b"real pw", Some(&kf2)).is_ok());
        assert!(OpenVault::unlock(&b, b"real pw", Some(&kf)).is_err());
        assert!(OpenVault::recover(&b, b"real pw", &code).is_ok());

        // Remove the keyfile altogether.
        let header = v.rekey_header(true).unwrap();
        let k = envelope::open(&header, b"real pw", &code).unwrap();
        let t = keep_target(Some(b"new long pw"), None, RecoveryChoice::None);
        v.rekey(&path, b"real pw", Some(&k), &t, true).unwrap();
        assert!(unlock_file(&path, b"new long pw").is_ok());
    }

    #[test]
    fn recovery_follows_the_real_password_only_and_duress_blocks_changes() {
        let kf = keyfile::digest_bytes(b"usb").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let code = RecoveryCode::generate().unwrap();
        let mut v =
            create_vault_file_with_recovery(&path, b"real pw", Some(&kf), FAST, Some(&code))
                .unwrap();
        v.set_duress(&path, b"real pw", b"duress pw", Some(&kf))
            .unwrap();
        let bytes = read_vault_file(&path).unwrap();
        // The real vault opens with the code; the duress password with the code
        // fails like a wrong code.
        assert!(OpenVault::recover(&bytes, b"real pw", &code).is_ok());
        assert_eq!(
            OpenVault::recover(&bytes, b"duress pw", &code).map(drop),
            Err(VaultError::Crypto(CryptoError::WrongCredentials))
        );
        // Setting, replacing or clearing the code is a rekey: refused.
        let fresh = RecoveryCode::generate().unwrap();
        let t = keep_target(None, Some(&kf), RecoveryChoice::New(&fresh));
        assert_eq!(
            v.rekey(&path, b"real pw", Some(&kf), &t, false).err(),
            Some(VaultError::RekeyWithDuress)
        );
        // The decoy's saves keep the envelope: the code still works afterwards.
        unlock_file_kf(&path, b"duress pw", &kf)
            .refresh(&path)
            .unwrap();
        assert!(OpenVault::recover(&read_vault_file(&path).unwrap(), b"real pw", &code).is_ok());
    }

    #[test]
    fn a_recovery_session_sets_duress_with_k_from_the_envelope() {
        // Issue #339: `K` unsealed from the envelope stands in for the lost
        // keyfile in `set_duress`, which still checks it against the session.
        let kf = keyfile::digest_bytes(b"usb").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.shush");
        let code = RecoveryCode::generate().unwrap();
        create_vault_file_with_recovery(&path, b"real pw", Some(&kf), FAST, Some(&code)).unwrap();
        let mut v =
            OpenVault::recover(&read_vault_file(&path).unwrap(), b"real pw", &code).unwrap();
        let header = v.keyfile_check_header().unwrap();
        let k = envelope::open(&header, b"real pw", &code).unwrap();

        // A wrong current password fails closed even with the right `K`.
        assert_eq!(
            v.set_duress(&path, b"wrong pw", b"duress pw", Some(&k)),
            Err(VaultError::Crypto(CryptoError::WrongCredentials))
        );
        v.set_duress(&path, b"real pw", b"duress pw", Some(&k))
            .unwrap();
        let bytes = read_vault_file(&path).unwrap();
        assert!(OpenVault::unlock(&bytes, b"duress pw", Some(&kf)).is_ok());
        assert!(OpenVault::unlock(&bytes, b"real pw", Some(&kf)).is_ok());

        // A decoy session given the real password and code derives the real
        // `K`, but its own keys do not match: it cannot overwrite anything.
        let mut decoy = unlock_file_kf(&path, b"duress pw", &kf);
        let header = decoy.keyfile_check_header().unwrap();
        let k = envelope::open(&header, b"real pw", &code).unwrap();
        assert_eq!(
            decoy.set_duress(&path, b"real pw", b"other pw", Some(&k)),
            Err(VaultError::Crypto(CryptoError::WrongCredentials))
        );
    }
}
