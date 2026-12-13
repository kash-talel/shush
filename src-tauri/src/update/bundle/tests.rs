use super::*;
use crate::update::install::load_highest_seen;
use crate::update::PinnedKey;
use minisign::KeyPair;
use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;
use zip::CompressionMethod;

const NOW: i64 = 1_800_000_000;

struct Key {
    sk: minisign::SecretKey,
    pin: PinnedKey,
}

fn key() -> Key {
    let kp = KeyPair::generate_unencrypted_keypair().unwrap();
    let pin = PinnedKey::from_base64(&kp.pk.to_base64()).unwrap();
    Key { sk: kp.sk, pin }
}

fn sign(k: &Key, data: &[u8]) -> String {
    minisign::sign(None, &k.sk, Cursor::new(data), None, None)
        .unwrap()
        .to_string()
}

fn rfc(unix: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(unix).unwrap();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

struct Fx {
    rel: Key,
    ts: Key,
    installer: Vec<u8>,
    dir: tempfile::TempDir,
}

/// Every member of a bundle, so a test can break exactly one thing.
struct Parts {
    release: Vec<u8>,
    release_sig: String,
    freshness: Vec<u8>,
    freshness_sig: String,
    installer: Vec<u8>,
}

impl Fx {
    fn new() -> Self {
        Self {
            rel: key(),
            ts: key(),
            installer: (0..5000u32).map(|i| (i % 251) as u8).collect(),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn anchors(&self) -> TrustAnchors {
        TrustAnchors {
            release: vec![self.rel.pin.clone()],
            timestamp: vec![self.ts.pin.clone()],
        }
    }

    fn release_json(&self, version: &str, channel: &str, target: &str) -> Vec<u8> {
        format!(
            r#"{{"schema":1,"channel":"{channel}","version":"{version}","released_at":"{}","artifact":{{"target":"{target}","url":"https://example.invalid/x.exe","sha256":"{}","size":{}}}}}"#,
            rfc(NOW - 100),
            crate::update::sha256_hex(&self.installer),
            self.installer.len()
        )
        .into_bytes()
    }

    fn fresh_json(&self, release: &[u8], channel: &str, expires: i64) -> Vec<u8> {
        format!(
            r#"{{"schema":1,"channel":"{channel}","release_sha256":"{}","issued_at":"{}","expires_at":"{}"}}"#,
            crate::update::sha256_hex(release),
            rfc(NOW - 50),
            rfc(expires)
        )
        .into_bytes()
    }

    fn parts(&self, version: &str) -> Parts {
        let release = self.release_json(version, "stable", THIS_TARGET);
        let freshness = self.fresh_json(&release, "stable", NOW + 3600);
        Parts {
            release_sig: sign(&self.rel, &release),
            freshness_sig: sign(&self.ts, &freshness),
            release,
            freshness,
            installer: self.installer.clone(),
        }
    }

    /// Writes a bundle of `(name, bytes)` members (deflated, as a packer would) and returns it.
    fn zip(&self, members: &[(&str, &[u8])]) -> std::path::PathBuf {
        let path = self.dir.path().join("test.shushupdate");
        let mut w = zip::ZipWriter::new(File::create(&path).unwrap());
        for (name, bytes) in members {
            w.start_file(
                *name,
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .unwrap();
            w.write_all(bytes).unwrap();
        }
        w.finish().unwrap();
        path
    }

    fn bundle(&self, p: &Parts) -> std::path::PathBuf {
        self.zip(&[
            (INSTALLER_NAME, &p.installer),
            (RELEASE_NAME, &p.release),
            (RELEASE_SIG_NAME, p.release_sig.as_bytes()),
            (FRESHNESS_NAME, &p.freshness),
            (FRESHNESS_SIG_NAME, p.freshness_sig.as_bytes()),
        ])
    }

    fn state(&self) -> std::path::PathBuf {
        self.dir.path().join("state")
    }

    fn run(&self, path: &Path, installed: &str) -> Result<Staged, Fail> {
        self.run_at(path, installed, NOW)
    }

    fn run_at(&self, path: &Path, installed: &str, now: i64) -> Result<Staged, Fail> {
        stage(
            path,
            &BundleRequest {
                anchors: &self.anchors(),
                installed,
                now_unix: now,
                dir: &self.dir.path().join("updates"),
                state_dir: &self.state(),
            },
        )
    }

    /// Asserts a refusal with `code`, with nothing staged and the rollback floor untouched.
    fn refused(&self, path: &Path, installed: &str, code: &str) {
        let f = self.run(path, installed).unwrap_err();
        assert_eq!(f.code, code, "{}", f.message);
        assert_eq!(load_highest_seen(&self.state()), None);
        let left = std::fs::read_dir(self.dir.path().join("updates"))
            .map(|d| d.count())
            .unwrap_or(0);
        assert_eq!(left, 0, "a refused bundle leaves no installer behind");
    }
}

#[test]
fn a_valid_bundle_is_staged_and_raises_highest_seen() {
    let fx = Fx::new();
    let path = fx.bundle(&fx.parts("0.3.0"));
    let mut staged = fx.run(&path, "0.2.0").unwrap();
    assert_eq!(staged.version(), "0.3.0");
    assert_eq!(std::fs::read(staged.path()).unwrap(), fx.installer);
    assert!(staged.recheck(&fx.anchors()).is_ok());
    assert_eq!(load_highest_seen(&fx.state()).as_deref(), Some("0.3.0"));
}

#[test]
fn a_bundle_reports_its_release_notes_like_an_online_check() {
    let fx = Fx::new();
    let mut p = fx.parts("0.3.0");
    let newer = u32::from(crate::vault::container::FORMAT_VERSION) + 1;
    let text = String::from_utf8(p.release.clone()).unwrap();
    p.release = text
        .replacen(
            r#""schema":1,"#,
            &format!(r#""schema":1,"security":true,"vault_format":{newer},"#),
            1,
        )
        .into_bytes();
    assert_ne!(p.release, text.as_bytes(), "fields were added");
    p.release_sig = sign(&fx.rel, &p.release);
    p.freshness = fx.fresh_json(&p.release, "stable", NOW + 3600);
    p.freshness_sig = sign(&fx.ts, &p.freshness);
    let path = fx.bundle(&p);
    let (staged, status) = stage_with_status(
        &path,
        &BundleRequest {
            anchors: &fx.anchors(),
            installed: "0.2.0",
            now_unix: NOW,
            dir: &fx.dir.path().join("updates"),
            state_dir: &fx.state(),
        },
        || {},
    )
    .unwrap();
    assert_eq!(staged.version(), "0.3.0");
    assert_eq!(
        status,
        UpdateStatus::Available {
            version: "0.3.0".into(),
            security: true,
            below_min_supported: false,
            changes_vault_format: true,
        }
    );
    // The staged release carries its own warnings, whatever a later check records (#355).
    let notes = crate::update::client::release_notes(staged.release(), "0.2.0");
    assert!(notes.security && notes.changes_vault_format && !notes.below_min_supported);
    // ... and keeps them after a later check fails or goes stale (#355 comment).
    let st = crate::update::client::UpdateState::default();
    *st.staged.lock().unwrap() = Some(staged);
    for later in [
        UpdateStatus::Stale,
        UpdateStatus::Failed {
            code: "UPDATE_FETCH_FAILED",
            message: "offline".into(),
        },
    ] {
        st.record_check(later, NOW + 60);
        assert_eq!(
            st.staged_with_notes("0.2.0"),
            Some(("0.3.0".to_owned(), notes))
        );
    }
    let staged = st.staged.lock().unwrap().take().unwrap();
    staged.discard();
}

#[test]
fn an_earlier_staging_is_only_dropped_once_the_manifests_verify() {
    let fx = Fx::new();
    let try_stage = |path: &Path| {
        let dropped = std::cell::Cell::new(false);
        let r = stage_with_status(
            path,
            &BundleRequest {
                anchors: &fx.anchors(),
                installed: "0.2.0",
                now_unix: NOW,
                dir: &fx.dir.path().join("updates"),
                state_dir: &fx.state(),
            },
            || dropped.set(true),
        );
        (r.map(|(s, _)| s.discard()).is_ok(), dropped.get())
    };
    // Refused for its version, its signature, or as garbage: what was staged stays.
    assert_eq!(try_stage(&fx.bundle(&fx.parts("0.1.0"))), (false, false));
    let mut bad = fx.parts("0.3.0");
    bad.release_sig = sign(&fx.ts, &bad.release);
    assert_eq!(try_stage(&fx.bundle(&bad)), (false, false));
    assert_eq!(try_stage(&fx.zip(&[("x", b"y")])), (false, false));
    // A verified file replaces it.
    assert_eq!(try_stage(&fx.bundle(&fx.parts("0.3.0"))), (true, true));
}

#[test]
fn expired_freshness_is_stale_and_installs_nothing() {
    let fx = Fx::new();
    let path = fx.bundle(&fx.parts("0.3.0"));
    let f = fx.run_at(&path, "0.2.0", NOW + 3601).unwrap_err();
    assert_eq!(f.code, "UPDATE_BUNDLE_STALE");
    assert!(f.message.contains("14 days"));
    assert_eq!(load_highest_seen(&fx.state()), None);
}

#[test]
fn an_older_validly_signed_bundle_is_a_rollback() {
    let fx = Fx::new();
    let path = fx.bundle(&fx.parts("0.1.0"));
    fx.refused(&path, "0.2.0", "UPDATE_ROLLBACK");
}

#[test]
fn a_bundle_below_highest_seen_is_a_rollback() {
    let fx = Fx::new();
    crate::update::install::save_highest_seen(&fx.state(), "0.5.0").unwrap();
    let path = fx.bundle(&fx.parts("0.3.0"));
    let f = fx.run(&path, "0.2.0").unwrap_err();
    assert_eq!(f.code, "UPDATE_ROLLBACK");
    assert_eq!(load_highest_seen(&fx.state()).as_deref(), Some("0.5.0"));
}

#[test]
fn the_installed_version_is_not_an_update() {
    let fx = Fx::new();
    let path = fx.bundle(&fx.parts("0.2.0"));
    fx.refused(&path, "0.2.0", "UPDATE_NONE");
}

#[test]
fn a_bundle_for_another_channel_or_target_is_refused() {
    let fx = Fx::new();
    let mut p = fx.parts("0.3.0");
    p.release = fx.release_json("0.3.0", "beta", THIS_TARGET);
    p.freshness = fx.fresh_json(&p.release, "beta", NOW + 3600);
    p.release_sig = sign(&fx.rel, &p.release);
    p.freshness_sig = sign(&fx.ts, &p.freshness);
    fx.refused(&fx.bundle(&p), "0.2.0", "UPDATE_BUNDLE_CHANNEL");

    let mut p = fx.parts("0.3.0");
    p.release = fx.release_json("0.3.0", "stable", "windows-aarch64-nsis");
    p.freshness = fx.fresh_json(&p.release, "stable", NOW + 3600);
    p.release_sig = sign(&fx.rel, &p.release);
    p.freshness_sig = sign(&fx.ts, &p.freshness);
    fx.refused(&fx.bundle(&p), "0.2.0", "UPDATE_BUNDLE_TARGET");
}

#[test]
fn a_beta_install_accepts_a_stable_bundle() {
    let fx = Fx::new();
    let path = fx.bundle(&fx.parts("0.3.0"));
    assert!(fx.run(&path, "0.2.0-beta.1").is_ok());
}

#[test]
fn bad_signatures_are_untrusted() {
    let fx = Fx::new();
    let other = key();
    let mut p = fx.parts("0.3.0");
    p.release_sig = sign(&other, &p.release);
    fx.refused(&fx.bundle(&p), "0.2.0", "UPDATE_BUNDLE_UNTRUSTED");

    let mut p = fx.parts("0.3.0");
    p.freshness_sig = sign(&other, &p.freshness);
    fx.refused(&fx.bundle(&p), "0.2.0", "UPDATE_BUNDLE_UNTRUSTED");

    // A release signed by the timestamp key is not a release signature.
    let mut p = fx.parts("0.3.0");
    p.release_sig = sign(&fx.ts, &p.release);
    fx.refused(&fx.bundle(&p), "0.2.0", "UPDATE_BUNDLE_UNTRUSTED");
}

#[test]
fn freshness_for_a_different_release_is_refused() {
    let fx = Fx::new();
    let mut p = fx.parts("0.3.0");
    let other = fx.release_json("0.4.0", "stable", THIS_TARGET);
    p.freshness = fx.fresh_json(&other, "stable", NOW + 3600);
    p.freshness_sig = sign(&fx.ts, &p.freshness);
    fx.refused(&fx.bundle(&p), "0.2.0", "UPDATE_BUNDLE_INVALID");
}

#[test]
fn a_tampered_installer_is_deleted_and_not_staged() {
    let fx = Fx::new();
    let mut p = fx.parts("0.3.0");
    p.installer[100] ^= 0xff;
    fx.refused(&fx.bundle(&p), "0.2.0", "UPDATE_BUNDLE_INVALID");
}

#[test]
fn an_installer_larger_or_smaller_than_signed_is_refused() {
    let fx = Fx::new();
    let mut p = fx.parts("0.3.0");
    p.installer.extend_from_slice(&[0u8; 10]);
    fx.refused(&fx.bundle(&p), "0.2.0", "UPDATE_BUNDLE_INVALID");
    let mut p = fx.parts("0.3.0");
    p.installer.truncate(100);
    fx.refused(&fx.bundle(&p), "0.2.0", "UPDATE_BUNDLE_INVALID");
}

#[test]
fn a_truncated_or_garbage_archive_is_invalid() {
    let fx = Fx::new();
    let path = fx.bundle(&fx.parts("0.3.0"));
    let bytes = std::fs::read(&path).unwrap();
    for cut in [bytes.len() - 10, bytes.len() / 2, 10, 0] {
        std::fs::write(&path, &bytes[..cut]).unwrap();
        fx.refused(&path, "0.2.0", "UPDATE_BUNDLE_INVALID");
    }
    std::fs::write(&path, b"this is not a zip file at all").unwrap();
    fx.refused(&path, "0.2.0", "UPDATE_BUNDLE_INVALID");
}

#[test]
fn a_corrupted_installer_member_fails_its_checksum() {
    let fx = Fx::new();
    let p = fx.parts("0.3.0");
    // Stored members, so a flipped byte lands in the data and breaks the zip CRC.
    let path = fx.dir.path().join("stored.shushupdate");
    let mut w = zip::ZipWriter::new(File::create(&path).unwrap());
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for (name, bytes) in [
        (INSTALLER_NAME, p.installer.as_slice()),
        (RELEASE_NAME, &p.release),
        (RELEASE_SIG_NAME, p.release_sig.as_bytes()),
        (FRESHNESS_NAME, &p.freshness),
        (FRESHNESS_SIG_NAME, p.freshness_sig.as_bytes()),
    ] {
        w.start_file(name, stored).unwrap();
        w.write_all(bytes).unwrap();
    }
    w.finish().unwrap();
    let mut raw = std::fs::read(&path).unwrap();
    let at = raw
        .windows(64)
        .position(|w| w == &p.installer[..64])
        .unwrap();
    raw[at + 2000] ^= 1;
    std::fs::write(&path, raw).unwrap();
    fx.refused(&path, "0.2.0", "UPDATE_BUNDLE_INVALID");
}

#[test]
fn only_the_five_known_names_are_accepted() {
    let fx = Fx::new();
    let p = fx.parts("0.3.0");
    let all: [(&str, &[u8]); 5] = [
        (INSTALLER_NAME, &p.installer),
        (RELEASE_NAME, &p.release),
        (RELEASE_SIG_NAME, p.release_sig.as_bytes()),
        (FRESHNESS_NAME, &p.freshness),
        (FRESHNESS_SIG_NAME, p.freshness_sig.as_bytes()),
    ];
    // An extra member.
    let mut m = all.to_vec();
    m.push(("extra.txt", b"x"));
    fx.refused(&fx.zip(&m), "0.2.0", "UPDATE_BUNDLE_INVALID");
    // A missing member.
    fx.refused(&fx.zip(&all[..4]), "0.2.0", "UPDATE_BUNDLE_INVALID");
    // Path traversal, absolute and directory-style names never match a known name.
    for evil in [
        "../installer.exe",
        "..\\installer.exe",
        "/installer.exe",
        "C:\\installer.exe",
        "sub/installer.exe",
        "Installer.exe",
    ] {
        let mut m = all.to_vec();
        m[0].0 = evil;
        fx.refused(&fx.zip(&m), "0.2.0", "UPDATE_BUNDLE_INVALID");
    }
    assert!(
        !fx.dir
            .path()
            .parent()
            .unwrap()
            .join("installer.exe")
            .exists(),
        "nothing was extracted outside the private folder"
    );
}

#[test]
fn an_oversized_manifest_is_refused_whatever_its_header_says() {
    let fx = Fx::new();
    let mut p = fx.parts("0.3.0");
    // Highly compressible: a few hundred bytes in the archive, far over the cap when inflated.
    p.release = vec![b' '; MAX_MANIFEST_BYTES * 20];
    p.release_sig = sign(&fx.rel, &p.release);
    let path = fx.bundle(&p);
    assert!(std::fs::metadata(&path).unwrap().len() < 20_000);
    fx.refused(&path, "0.2.0", "UPDATE_BUNDLE_INVALID");
}

#[test]
fn a_missing_file_is_reported() {
    let fx = Fx::new();
    let f = fx
        .run(&fx.dir.path().join("nope.shushupdate"), "0.2.0")
        .unwrap_err();
    assert_eq!(f.code, "UPDATE_BUNDLE_UNREADABLE");
}
