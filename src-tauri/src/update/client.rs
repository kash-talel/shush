//! Update check client (issue #78, phase 2).
//!
//! Fetches the signed feed through the network gate ([`crate::net::NetGate`]), runs it through
//! [`super::verify_feed`], and reports one of a few states. A check downloads and installs
//! nothing: the installer URL in `release.json` is only requested by the user-started download
//! in [`super::install`] (#197). `highest_seen` is read here as the rollback floor but only ever
//! written there, after a full download verification.
//!
//! An update check sends a plain GET with `User-Agent: shush/<version>`: no identifiers, no
//! cookies, no query string.

use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use super::{
    verify_feed, FeedFiles, LocalState, PinnedKey, TrustAnchors, UpdateError, MAX_MANIFEST_BYTES,
    THIS_TARGET,
};
use crate::net::{NetError, NetGate};

/// Host serving the feed (GitHub Pages).
pub const FEED_HOST: &str = "kash-talel.github.io";
/// Path prefix of the feed; the channel and file name are appended.
pub const FEED_PREFIX: &str = "/shush/updates";
/// File (next to `vaults.json`) holding the user's update setting.
pub const SETTINGS_FILE: &str = "updates.json";

/// Release keys, `[current, next]` (raw minisign keys, see `docs/RELEASING.md`).
const RELEASE_KEYS: [&str; 2] = [
    "RWSyJnfG6rk6ThxC2aKBL9nuMkq8ZaTMtCdqa8xdDbE0P4egrOeRCUJC",
    "RWT70MSY/r1wK9tvg9kk3Vy850MazrUB93OSnE1gyjNeZBhTryHtrxlc",
];
/// Timestamp key (signs `freshness.json` only).
const TIMESTAMP_KEYS: [&str; 1] = ["RWQULYiCWTkg8ykOuGgFG9cG+c5yJOKF/2gWDpmfnTWcdcb9ByK/iI3z"];

/// The keys compiled into this build.
pub fn pinned_anchors() -> TrustAnchors {
    let parse = |ks: &[&str]| {
        ks.iter()
            .map(|k| PinnedKey::from_base64(k).expect("pinned key is valid"))
            .collect()
    };
    TrustAnchors {
        release: parse(&RELEASE_KEYS),
        timestamp: parse(&TIMESTAMP_KEYS),
    }
}

/// What the user chose for update checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateMode {
    /// Never check.
    Off,
    /// Check and tell the user. Nothing is downloaded until the user clicks Download.
    Notify,
    /// Check, then download and verify in the background (self-updating installs only) and ask
    /// before installing. Never installs without the user's confirmation.
    DownloadThenAsk,
}

impl UpdateMode {
    /// Loads the saved choice: a missing file means the default (`Notify`, which still needs the
    /// network gate open), anything unreadable means `Off`.
    pub fn load(dir: &Path) -> Self {
        match std::fs::read(dir.join(SETTINGS_FILE)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::Notify,
            Err(_) => Self::Off,
            Ok(b) => serde_json::from_slice::<serde_json::Value>(&b)
                .ok()
                .and_then(|v| serde_json::from_value(v.get("mode")?.clone()).ok())
                .unwrap_or(Self::Off),
        }
    }

    /// Saves the choice with a write-through rename.
    pub fn save(self, dir: &Path) -> std::io::Result<()> {
        use std::io::Write;
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join(format!("{SETTINGS_FILE}.tmp"));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(serde_json::json!({ "mode": self }).to_string().as_bytes())?;
            f.sync_all()?;
        }
        crate::os::replace::replace_file(&tmp, &dir.join(SETTINGS_FILE))
    }
}

/// Outcome of the last check, as shown in Settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UpdateStatus {
    /// No check has run in this session.
    Unchecked,
    /// Verified feed says this is the newest release.
    UpToDate {
        /// Unix time until which the freshness proof is valid.
        verified_until: i64,
    },
    /// A newer release exists. Nothing was downloaded.
    Available {
        /// Offered version.
        version: String,
        /// Marked as a security update.
        security: bool,
        /// The installed version is below the release's `min_supported`.
        below_min_supported: bool,
        /// The release writes a newer vault format than this build (issue #199). The feed's
        /// value is only compared upward: a lower one changes nothing.
        changes_vault_format: bool,
    },
    /// The feed's freshness proof expired: "can't confirm you're up to date".
    Stale,
    /// The check failed (offline, bad signature, rollback...). Never "up to date".
    Failed {
        /// Stable machine-readable code.
        code: &'static str,
        /// Message for the user.
        message: String,
    },
}

fn failed(code: &'static str, message: impl Into<String>) -> UpdateStatus {
    UpdateStatus::Failed {
        code,
        message: message.into(),
    }
}

/// Source of feed files; the real one goes through the gate, tests use a fake.
pub trait Fetch {
    /// GET `path` (starting with `/`), returning the body of a 200 response.
    fn get(&self, path: &str, max: usize) -> Result<Vec<u8>, NetError>;
}

/// Fetches over HTTPS through the single network gate.
pub struct GateFetch<'a>(pub &'a NetGate);

impl Fetch for GateFetch<'_> {
    fn get(&self, path: &str, max: usize) -> Result<Vec<u8>, NetError> {
        self.0.https_get(
            FEED_HOST,
            path,
            concat!("shush/", env!("CARGO_PKG_VERSION")),
            max,
            std::time::Duration::from_secs(15),
        )
    }
}

/// The channel an installed version follows: pre-release builds follow `beta`.
pub fn channel_for(installed: &str) -> &'static str {
    match semver::Version::parse(installed) {
        Ok(v) if !v.pre.is_empty() => "beta",
        _ => super::STABLE_CHANNEL,
    }
}

/// Runs one update check (client algorithm steps 1 to 4). Never downloads an installer.
/// `highest_seen` is the persisted highest fully verified version (rollback floor), if any.
pub fn check(
    fetch: &dyn Fetch,
    anchors: &TrustAnchors,
    installed: &str,
    highest_seen: Option<&str>,
    now_unix: i64,
) -> UpdateStatus {
    match fetch_verified(fetch, anchors, installed, highest_seen, now_unix) {
        Ok(r) => to_status(r, installed),
        Err(early) => early,
    }
}

/// Fetches and verifies the feed. The outer `Err` is a failure before verification (fetch or
/// decoding, already phrased for the user); the inner result is the verifier's verdict.
///
/// The four files come from separate requests, so a feed deploy landing between them can pair a
/// new `release.json` with the old `freshness.json`. That one case is fetched again once before
/// it is reported.
pub fn fetch_verified(
    fetch: &dyn Fetch,
    anchors: &TrustAnchors,
    installed: &str,
    highest_seen: Option<&str>,
    now_unix: i64,
) -> Verdict {
    let one = |channel: &str| match check_once(
        fetch,
        anchors,
        channel,
        installed,
        highest_seen,
        now_unix,
    ) {
        Ok(Err(UpdateError::FreshnessMismatch)) => {
            check_once(fetch, anchors, channel, installed, highest_seen, now_unix)
        }
        other => other,
    };
    let own = channel_for(installed);
    let primary = one(own);
    if own == super::STABLE_CHANNEL {
        return primary;
    }
    // A beta install also looks at the stable feed (#175) and takes the higher version, so a
    // stable release newer than the last beta (for example a security fix) still reaches it.
    // Each feed is verified on its own, against its own channel; see `pick_higher` for how the
    // two verdicts combine.
    let stable = one(super::STABLE_CHANNEL);
    pick_higher(primary, stable)
}

type Verdict = Result<Result<super::VerifiedRelease, UpdateError>, UpdateStatus>;

/// Merges the beta feed's result with the stable feed's.
///
/// - A verified stable release wins when it is higher than the beta's, or when the beta feed gave
///   no verified release. It is signed and checked like any other offer.
/// - A stable failure never hides a beta offer. But when the beta feed says "up to date", a stable
///   failure is reported instead: the stable feed was not confirmed, so a newer stable release
///   (a security fix) may be missing and the check must not claim "up to date". The one stable
///   failure that is expected for a beta install, a stable release older than it (`Rollback`),
///   is ignored.
fn pick_higher(beta: Verdict, stable: Verdict) -> Verdict {
    let s = match &stable {
        Ok(Ok(s)) => s,
        Ok(Err(UpdateError::Rollback { .. })) => return beta,
        _ => {
            return match &beta {
                Ok(Ok(b)) if !b.update_available => stable,
                _ => beta,
            }
        }
    };
    if let Ok(Ok(b)) = &beta {
        let higher = match (
            semver::Version::parse(&s.release.version),
            semver::Version::parse(&b.release.version),
        ) {
            (Ok(sv), Ok(bv)) => sv.cmp_precedence(&bv).is_gt(),
            _ => false,
        };
        if !higher {
            return beta;
        }
    }
    stable
}

/// What a release says about itself that the user must see before installing it (#355).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ReleaseNotes {
    /// Marked as a security update.
    pub security: bool,
    /// The installed version is below the release's `min_supported`.
    pub below_min_supported: bool,
    /// The release writes a newer vault format than this build (issue #199).
    pub changes_vault_format: bool,
}

/// The warnings a release carries, judged against the `installed` version and this build's format.
pub fn release_notes(release: &super::ReleaseManifest, installed: &str) -> ReleaseNotes {
    let below_min_supported = release
        .min_supported
        .as_deref()
        .and_then(|m| semver::Version::parse(m).ok())
        .zip(semver::Version::parse(installed).ok())
        .is_some_and(|(min, inst)| inst.cmp_precedence(&min).is_lt());
    let changes_vault_format = release
        .vault_format
        .is_some_and(|f| f > u32::from(crate::vault::container::FORMAT_VERSION));
    ReleaseNotes {
        security: release.security,
        below_min_supported,
        changes_vault_format,
    }
}

/// The status a verifier verdict is shown as.
pub fn to_status(r: Result<super::VerifiedRelease, UpdateError>, installed: &str) -> UpdateStatus {
    match r {
        Ok(v) if v.update_available => {
            let notes = release_notes(&v.release, installed);
            UpdateStatus::Available {
                version: v.release.version,
                security: notes.security,
                below_min_supported: notes.below_min_supported,
                changes_vault_format: notes.changes_vault_format,
            }
        }
        Ok(v) => UpdateStatus::UpToDate {
            verified_until: v.fresh_until_unix,
        },
        Err(UpdateError::Stale) => UpdateStatus::Stale,
        // Normal for a build newer than the published feed (between a version bump and the
        // feed refresh); a replayed older feed lands here too. Either way nothing is offered.
        Err(UpdateError::Rollback { offered, .. }) => failed(
            "UPDATE_ROLLBACK",
            format!(
                "The update feed's newest version ({offered}) is older than yours ({installed}), \
                 so nothing is offered."
            ),
        ),
        Err(UpdateError::BadSignature(_)) => failed(
            "UPDATE_FEED_UNTRUSTED",
            "The update feed failed signature verification and was ignored.",
        ),
        Err(UpdateError::FreshnessMismatch) => failed(
            "UPDATE_FEED_MISMATCH",
            "The update feed's files do not match each other. Try again later.",
        ),
        Err(_) => failed("UPDATE_FEED_INVALID", "The update feed is malformed."),
    }
}

/// One fetch-and-verify pass. The outer `Err` is a failure that ends the check before
/// verification (fetch or decoding); the inner result is the verifier's verdict.
fn check_once(
    fetch: &dyn Fetch,
    anchors: &TrustAnchors,
    channel: &str,
    installed: &str,
    highest_seen: Option<&str>,
    now_unix: i64,
) -> Verdict {
    let get = |name: &str| {
        fetch.get(
            &format!("{FEED_PREFIX}/{channel}/{name}"),
            MAX_MANIFEST_BYTES,
        )
    };
    let files = (|| {
        Ok::<_, NetError>((
            get("freshness.json")?,
            get("freshness.json.minisig")?,
            get("release.json")?,
            get("release.json.minisig")?,
        ))
    })();
    let (freshness, freshness_sig, release, release_sig) = match files {
        Ok(f) => f,
        // A build without network support is permanently air-gapped (#289).
        Err(e @ (NetError::AirGapped | NetError::NotCompiledIn)) => {
            return Err(failed("UPDATE_AIR_GAPPED", e.to_string()))
        }
        Err(e) => {
            return Err(failed(
                "UPDATE_FETCH_FAILED",
                format!("Could not reach the update feed. {e}"),
            ))
        }
    };
    let (Ok(freshness_sig), Ok(release_sig)) = (
        std::str::from_utf8(&freshness_sig),
        std::str::from_utf8(&release_sig),
    ) else {
        return Err(failed(
            "UPDATE_FEED_INVALID",
            "The update feed is malformed.",
        ));
    };
    Ok(verify_feed(
        anchors,
        &FeedFiles {
            release: &release,
            release_sig,
            freshness: &freshness,
            freshness_sig,
        },
        &LocalState {
            channel,
            target: THIS_TARGET,
            installed,
            highest_seen,
            now_unix,
        },
    ))
}

/// Settings choice plus the last result, shared with the UI and the background checker.
pub struct UpdateState {
    /// The user's choice.
    pub mode: Mutex<UpdateMode>,
    /// Last result and when it was produced (unix seconds).
    pub last: Mutex<(UpdateStatus, Option<i64>)>,
    /// Held for the whole of a check, so a background check and "Check now" never overlap and
    /// an older, slower result cannot overwrite a newer one.
    pub running: Mutex<()>,
    /// Held for the whole of a download (#197): one at a time.
    pub downloading: Mutex<()>,
    /// A verified installer waiting for "Install and restart" (#197).
    pub staged: Mutex<Option<super::install::Staged>>,
    /// How this copy was installed (#198); only a per-user installer may self-update.
    pub kind: Mutex<super::kind::InstallKind>,
}

impl Default for UpdateState {
    fn default() -> Self {
        Self {
            mode: Mutex::new(UpdateMode::Notify),
            last: Mutex::new((UpdateStatus::Unchecked, None)),
            running: Mutex::new(()),
            downloading: Mutex::new(()),
            staged: Mutex::new(None),
            kind: Mutex::new(super::kind::InstallKind::Unknown),
        }
    }
}

impl UpdateState {
    /// Current mode.
    pub fn mode(&self) -> UpdateMode {
        *self.mode.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Install type of this copy (`Unknown` until detected at startup).
    pub fn kind(&self) -> super::kind::InstallKind {
        *self.kind.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records a check result.
    pub fn record(&self, status: UpdateStatus, now_unix: i64) {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = (status, Some(now_unix));
    }

    /// Records the result of a check. Returns whether it reached a verified answer (false:
    /// retry sooner). A refusal because the gate closed mid-check keeps the last real result
    /// instead of replacing it with an air-gap error (#200).
    pub fn record_check(&self, status: UpdateStatus, now_unix: i64) -> bool {
        if matches!(
            status,
            UpdateStatus::Failed {
                code: "UPDATE_AIR_GAPPED",
                ..
            }
        ) {
            return false;
        }
        let settled = !matches!(
            status,
            UpdateStatus::Failed {
                code: "UPDATE_FETCH_FAILED" | "UPDATE_FEED_MISMATCH",
                ..
            }
        );
        self.record(status, now_unix);
        settled
    }

    /// Last result.
    pub fn snapshot(&self) -> (UpdateStatus, Option<i64>) {
        self.last.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Version of the verified installer waiting to be installed, if any.
    pub fn staged_version(&self) -> Option<String> {
        self.staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| s.version().to_owned())
    }

    /// Version and warnings of the staged release itself, independent of later checks (#355).
    /// Both come from one lock, so a concurrent download, file stage or install cannot pair one
    /// release's version with another's warnings (or with none).
    pub fn staged_with_notes(&self, installed: &str) -> Option<(String, ReleaseNotes)> {
        self.staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| {
                (
                    s.version().to_owned(),
                    release_notes(s.release(), installed),
                )
            })
    }

    /// True while a download runs.
    pub fn is_downloading(&self) -> bool {
        matches!(
            self.downloading.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }
}

#[cfg(test)]
mod tests;
