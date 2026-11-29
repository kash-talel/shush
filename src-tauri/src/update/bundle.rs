//! Offline "Install update from file" (issue #202, #78 phase 5).
//!
//! A `.shushupdate` file is a zip archive of exactly five members: the installer
//! ([`INSTALLER_NAME`]), `release.json`, `release.json.minisig`, `freshness.json` and
//! `freshness.json.minisig`. [`stage`] runs the same checks as the online path, with no network:
//! both signatures against the pinned keys, freshness not expired (an offline bundle goes stale
//! after at most 14 days), channel and target, the rollback rules (`version > installed`,
//! `>= highest_seen`), and the installer's size and SHA-256 against the signed `release.json`.
//! Only then is `highest_seen` raised and the installer handed back as a [`Staged`] value, which
//! the existing "Install and restart" step (lock, then launch) consumes.
//!
//! The archive is hostile input until proven otherwise:
//! - the file size is capped before it is opened, and it must hold exactly the five known names
//!   (no extras, no duplicates, no directories, no encryption), compared byte for byte, so a
//!   `..\evil.exe` or absolute member is rejected, not extracted;
//! - nothing is ever extracted by the member's own name: the installer goes to a fixed name in a
//!   fresh private directory ([`crate::os::private_dir`]);
//! - every member is read through a hard cap (manifests [`super::MAX_MANIFEST_BYTES`], the
//!   installer the **signed** size), whatever the archive header claims, so a zip bomb cannot
//!   fill memory or disk;
//! - the manifests are authenticated before the installer is touched.
//!
//! The bundle carries no separate installer signature: the signed `release.json` pins the
//! installer's size and SHA-256 under the same pinned release key. The installer is then held
//! open read-only (writers and deleters denied) and re-hashed right before it runs, exactly like
//! a downloaded one.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use zip::ZipArchive;

use super::client::{channel_for, to_status, UpdateStatus};
use super::install::{
    create_exclusive, fail, load_highest_seen, open_sealed, save_highest_seen, storage_fail, Fail,
    Staged,
};
use super::{
    verify_feed, FeedFiles, LocalState, TrustAnchors, UpdateError, VerifiedRelease,
    MAX_INSTALLER_BYTES, MAX_MANIFEST_BYTES, STABLE_CHANNEL, THIS_TARGET,
};

/// Member holding the NSIS installer.
pub const INSTALLER_NAME: &str = "installer.exe";
/// Member holding `release.json`.
pub const RELEASE_NAME: &str = "release.json";
/// Member holding the release key's signature of `release.json`.
pub const RELEASE_SIG_NAME: &str = "release.json.minisig";
/// Member holding `freshness.json`.
pub const FRESHNESS_NAME: &str = "freshness.json";
/// Member holding the timestamp key's signature of `freshness.json`.
pub const FRESHNESS_SIG_NAME: &str = "freshness.json.minisig";
/// The only members a bundle may contain.
pub const MEMBERS: [&str; 5] = [
    INSTALLER_NAME,
    RELEASE_NAME,
    RELEASE_SIG_NAME,
    FRESHNESS_NAME,
    FRESHNESS_SIG_NAME,
];
/// Cap on a signature member (a minisign file is about 300 bytes).
const MAX_SIG_BYTES: usize = 4 * 1024;
/// Cap on the whole archive: the largest installer plus the manifests and zip overhead.
pub const MAX_BUNDLE_BYTES: u64 = MAX_INSTALLER_BYTES + 1024 * 1024;

/// What staging a bundle needs to know.
pub struct BundleRequest<'a> {
    /// Pinned keys.
    pub anchors: &'a TrustAnchors,
    /// This build's version.
    pub installed: &'a str,
    /// Current time, unix seconds.
    pub now_unix: i64,
    /// The private directory to (re)create for the installer.
    pub dir: &'a Path,
    /// Where `highest_seen` is read and persisted.
    pub state_dir: &'a Path,
}

fn invalid() -> Fail {
    fail(
        "UPDATE_BUNDLE_INVALID",
        "This file is not a valid shush update, or it is damaged. Nothing was installed.",
    )
}

/// Reads one member fully, never more than `cap` bytes whatever its header claims.
fn read_member(archive: &mut ZipArchive<File>, name: &str, cap: usize) -> Result<Vec<u8>, Fail> {
    let entry = archive.by_name(name).map_err(|_| invalid())?;
    if entry.size() > cap as u64 {
        return Err(invalid());
    }
    let mut out = Vec::new();
    entry
        .take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| invalid())?;
    if out.len() > cap {
        return Err(invalid());
    }
    Ok(out)
}

fn read_text(archive: &mut ZipArchive<File>, name: &str) -> Result<String, Fail> {
    String::from_utf8(read_member(archive, name, MAX_SIG_BYTES)?).map_err(|_| invalid())
}

/// Maps a verifier verdict for a bundle to a user-facing refusal.
fn from_error(e: UpdateError) -> Fail {
    match e {
        UpdateError::Stale => fail(
            "UPDATE_BUNDLE_STALE",
            "This update file is out of date: update files are only valid for up to 14 days after \
             they were made, so it cannot be trusted any more. Get a fresh one and try again. \
             Nothing was installed.",
        ),
        UpdateError::Rollback {
            offered, installed, ..
        } => fail(
            "UPDATE_ROLLBACK",
            format!(
                "This update file is for version {offered}, which is not newer than the one you \
                 have ({installed}) or one you have already seen. Nothing was installed."
            ),
        ),
        UpdateError::ChannelMismatch => fail(
            "UPDATE_BUNDLE_CHANNEL",
            "This update file is for a different release channel than this copy of shush. \
             Nothing was installed.",
        ),
        UpdateError::TargetMismatch => fail(
            "UPDATE_BUNDLE_TARGET",
            "This update file is built for another platform. Nothing was installed.",
        ),
        UpdateError::BadSignature(_) => fail(
            "UPDATE_BUNDLE_UNTRUSTED",
            "This update file failed signature verification. Nothing was installed.",
        ),
        _ => invalid(),
    }
}

/// Verifies the bundle's manifests the way a feed is verified. A beta install also accepts a
/// stable bundle (as the online check does, #175).
fn verify_manifests(
    req: &BundleRequest<'_>,
    release: &[u8],
    release_sig: &str,
    freshness: &[u8],
    freshness_sig: &str,
) -> Result<VerifiedRelease, Fail> {
    let highest = load_highest_seen(req.state_dir);
    let files = FeedFiles {
        release,
        release_sig,
        freshness,
        freshness_sig,
    };
    let run = |channel: &str| {
        verify_feed(
            req.anchors,
            &files,
            &LocalState {
                channel,
                target: THIS_TARGET,
                installed: req.installed,
                highest_seen: highest.as_deref(),
                now_unix: req.now_unix,
            },
        )
    };
    let own = channel_for(req.installed);
    let mut r = run(own);
    if own != STABLE_CHANNEL && matches!(r, Err(UpdateError::ChannelMismatch)) {
        r = run(STABLE_CHANNEL);
    }
    let v = r.map_err(from_error)?;
    if !v.update_available {
        return Err(fail(
            "UPDATE_NONE",
            "This update file is for the version you already have. Nothing was installed.",
        ));
    }
    Ok(v)
}

/// Verifies the bundle at `path` and stages its installer (see the module docs). On success the
/// installer is sealed in `req.dir` and `highest_seen` is raised; on failure nothing is left
/// behind and `highest_seen` is unchanged.
pub fn stage(path: &Path, req: &BundleRequest<'_>) -> Result<Staged, Fail> {
    stage_with_status(path, req, || {}).map(|(staged, _)| staged)
}

/// As [`stage`], also returning the "update available" status of the staged release (security
/// flag, `min_supported`, a newer `vault_format`), so the update prompt can warn about it as it
/// does after an online check (`docs/FORMAT.md`). `release_old` runs once the manifests have
/// verified, right before `req.dir` is recreated: it drops an installer staged earlier, so a
/// file refused for its archive, signatures, freshness, channel or version keeps that one.
pub fn stage_with_status(
    path: &Path,
    req: &BundleRequest<'_>,
    release_old: impl FnOnce(),
) -> Result<(Staged, UpdateStatus), Fail> {
    let file = File::open(path).map_err(|e| {
        fail(
            "UPDATE_BUNDLE_UNREADABLE",
            format!("Could not open the update file ({}).", e.kind()),
        )
    })?;
    let len = file.metadata().map_err(|_| invalid())?.len();
    if len == 0 || len > MAX_BUNDLE_BYTES {
        return Err(invalid());
    }
    let mut archive = ZipArchive::new(file).map_err(|_| invalid())?;

    // Exactly the five known names, each once. `file_names` yields the raw member names, so
    // path tricks never match a known name.
    let names: Vec<&str> = archive.file_names().collect();
    if archive.len() != MEMBERS.len()
        || names.len() != MEMBERS.len()
        || !MEMBERS
            .iter()
            .all(|m| names.iter().filter(|n| *n == m).count() == 1)
    {
        return Err(invalid());
    }

    // Authenticate the manifests before the installer is read at all.
    let release = read_member(&mut archive, RELEASE_NAME, MAX_MANIFEST_BYTES)?;
    let freshness = read_member(&mut archive, FRESHNESS_NAME, MAX_MANIFEST_BYTES)?;
    let release_sig = read_text(&mut archive, RELEASE_SIG_NAME)?;
    let freshness_sig = read_text(&mut archive, FRESHNESS_SIG_NAME)?;
    let verified = verify_manifests(req, &release, &release_sig, &freshness, &freshness_sig)?;
    let status = to_status(Ok(verified.clone()), req.installed);
    let release = verified.release;

    // The installer: a fixed name in a fresh private folder, never more than the signed size.
    let size = release.artifact.size;
    {
        let entry = archive.by_name(INSTALLER_NAME).map_err(|_| invalid())?;
        if entry.size() != size {
            return Err(invalid());
        }
    }
    release_old();
    crate::os::private_dir::create_fresh(req.dir).map_err(|e| storage_fail(&e))?;
    // The version is signed and semver-checked, so it is safe in a file name.
    let dest = req
        .dir
        .join(format!("shush_{}_x64-setup.exe", release.version));
    let cleanup = |f: Fail| {
        let _ = std::fs::remove_file(&dest);
        f
    };
    let mut out = create_exclusive(&dest).map_err(|e| storage_fail(&e))?;
    let copied = {
        let mut entry = archive
            .by_name(INSTALLER_NAME)
            .map_err(|_| cleanup(invalid()))?
            .take(size + 1);
        let mut buf = vec![0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = match entry.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                // A truncated or corrupt member (including a failed CRC) ends here.
                Err(_) => {
                    drop(out);
                    return Err(cleanup(invalid()));
                }
            };
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > size {
                drop(out);
                return Err(cleanup(invalid()));
            }
            if let Err(e) = out.write_all(&buf[..n]) {
                drop(out);
                return Err(cleanup(storage_fail(&e)));
            }
        }
        total
    };
    if copied != size {
        drop(out);
        return Err(cleanup(invalid()));
    }
    let synced = out.sync_all();
    drop(out);
    synced.map_err(|e| cleanup(storage_fail(&e)))?;

    let sealed = open_sealed(&dest).map_err(|e| cleanup(storage_fail(&e)))?;
    let mut staged = Staged::new(release, dest.clone(), sealed, None);
    // Size and SHA-256 over the exact bytes now held open, against the signed release.json.
    if staged.recheck(req.anchors).is_err() {
        staged.discard();
        return Err(fail(
            "UPDATE_BUNDLE_INVALID",
            "The installer in this update file does not match its signed description, so it \
             was deleted. Nothing was installed.",
        ));
    }
    // Manifests and bytes both verified: only now may the rollback floor move.
    if let Err(e) = save_highest_seen(req.state_dir, staged.version()) {
        staged.discard();
        return Err(storage_fail(&e));
    }
    Ok((staged, status))
}

#[cfg(test)]
mod tests;
