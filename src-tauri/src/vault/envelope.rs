//! Recovery envelope of format v4 (issue #243, docs/FORMAT.md "Recovery envelope").
//!
//! ```text
//! RECOVERY_ENVELOPE (104 bytes, directly after KDF_SALT)
//!   ENV_SALT (32) || ENV_NONCE (24, zero-padded) || ENV_CT (48)
//!
//! R           = SHA-256(UTF-8(canonical recovery code))
//! RecoveryKey = Argon2id(P, ENV_SALT, secret = R, the header's m / t / p, 32 bytes)
//! ENV_CT      = AEAD(RecoveryKey, ENV_NONCE, plaintext = K (32 bytes),
//!                    AAD = fixed header with the envelope zeroed || "R")
//! ```
//!
//! `K` is the keyfile digest. The envelope is always present in a v4 file; with
//! no code (or no keyfile) it is random bytes, so presence says nothing and
//! the only check value is an AEAD tag that needs password and code.

use crate::crypto::cipher::{self, MAX_NONCE_LEN};
use crate::crypto::{
    derive_master_key, fill_random, CryptoError, KeyfileDigest, RecoveryCode, SALT_LEN,
};

use super::container::{Header, ENVELOPE_LEN};
use super::VaultError;

const CT_LEN: usize = 32 + cipher::TAG_LEN;
const _: () = assert!(SALT_LEN + MAX_NONCE_LEN + CT_LEN == ENVELOPE_LEN);

/// A fresh envelope of random bytes: what a v4 file carries when no recovery
/// code is set.
pub fn random() -> Result<[u8; ENVELOPE_LEN], VaultError> {
    let mut e = [0u8; ENVELOPE_LEN];
    fill_random(&mut e)?;
    Ok(e)
}

/// Seals `keyfile` (`K`) under `password` and `code` into an envelope for
/// `header` (whose own `envelope` is ignored; its salt, flags and KDF
/// parameters are bound). Draws a fresh `ENV_SALT` and nonce. Runs Argon2id once.
pub fn seal(
    header: &Header,
    password: &[u8],
    code: &RecoveryCode,
    keyfile: &KeyfileDigest,
) -> Result<[u8; ENVELOPE_LEN], VaultError> {
    if !header.keyfile_required {
        return Err(VaultError::RecoveryNeedsKeyfile);
    }
    let mut env_salt = [0u8; SALT_LEN];
    fill_random(&mut env_salt)?;
    let r = code.digest()?;
    let key = derive_master_key(password, Some(&r), &env_salt, &header.kdf)?;
    let sealed = cipher::seal(header.suite, &key, &header.envelope_aad(), keyfile.expose())?;
    debug_assert_eq!(sealed.ciphertext.len(), CT_LEN);
    let mut out = [0u8; ENVELOPE_LEN];
    out[..SALT_LEN].copy_from_slice(&env_salt);
    out[SALT_LEN..SALT_LEN + sealed.nonce.len()].copy_from_slice(&sealed.nonce);
    out[SALT_LEN + MAX_NONCE_LEN..].copy_from_slice(&sealed.ciphertext);
    Ok(out)
}

/// Unseals `K` from `header`'s envelope with `password` and `code`. Runs
/// Argon2id exactly once whether or not the envelope opens, and reports every
/// failure (wrong password or code, a random or tampered envelope) as
/// [`CryptoError::WrongCredentials`].
pub fn open(
    header: &Header,
    password: &[u8],
    code: &RecoveryCode,
) -> Result<KeyfileDigest, VaultError> {
    let env = header.envelope.ok_or(VaultError::RecoveryUnavailable)?;
    if !header.keyfile_required {
        return Err(VaultError::RecoveryUnavailable);
    }
    let r = code.digest()?;
    let env_salt: [u8; SALT_LEN] = env[..SALT_LEN].try_into().expect("fixed size");
    let key = derive_master_key(password, Some(&r), &env_salt, &header.kdf)?;
    let nl = header.suite.nonce_len();
    let nonce = &env[SALT_LEN..SALT_LEN + MAX_NONCE_LEN];
    let padding_ok = nonce[nl..].iter().all(|&b| b == 0);
    let opened = cipher::open(
        header.suite,
        &key,
        &nonce[..nl],
        &header.envelope_aad(),
        &env[SALT_LEN + MAX_NONCE_LEN..],
    );
    match opened {
        Ok(k) if padding_ok && k.len() == 32 => {
            let mut raw = zeroize::Zeroizing::new([0u8; 32]);
            raw.copy_from_slice(k.as_slice());
            Ok(KeyfileDigest::from_bytes(&raw))
        }
        _ => Err(CryptoError::WrongCredentials.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{keyfile, CipherSuite, KdfParams};
    use crate::vault::container::{FileKind, FIXED_LEN_V4};

    const FAST: KdfParams = KdfParams {
        mem_kib: 256,
        iterations: 1,
        parallelism: 1,
    };

    fn header(suite: CipherSuite) -> Header {
        Header {
            kind: FileKind::Vault,
            suite,
            keyfile_required: true,
            kdf: FAST,
            salt: [4u8; SALT_LEN],
            envelope: Some([0u8; ENVELOPE_LEN]),
        }
    }

    fn with(h: &Header, env: [u8; ENVELOPE_LEN]) -> Header {
        Header {
            envelope: Some(env),
            ..h.clone()
        }
    }

    #[test]
    fn seals_and_opens_with_password_and_code_only() {
        let kf = keyfile::digest_bytes(b"a keyfile").unwrap();
        for suite in CipherSuite::ALL {
            let h = header(suite);
            let code = RecoveryCode::generate().unwrap();
            let h = with(&h, seal(&h, b"hunter22hunter", &code, &kf).unwrap());
            let k = open(&h, b"hunter22hunter", &code).unwrap();
            assert_eq!(k.expose(), kf.expose());

            let wrong_pw = open(&h, b"another password", &code).unwrap_err();
            assert_eq!(wrong_pw, VaultError::Crypto(CryptoError::WrongCredentials));
            let other = RecoveryCode::generate().unwrap();
            assert_eq!(
                open(&h, b"hunter22hunter", &other).unwrap_err(),
                VaultError::Crypto(CryptoError::WrongCredentials)
            );
        }
    }

    #[test]
    fn every_envelope_and_header_byte_is_authenticated() {
        let kf = keyfile::digest_bytes(b"a keyfile").unwrap();
        let code = RecoveryCode::generate().unwrap();
        let h = header(CipherSuite::XChaCha20Poly1305);
        let h = with(&h, seal(&h, b"pw", &code, &kf).unwrap());
        let mut bytes = h.slot_fixed();
        assert_eq!(bytes.len(), FIXED_LEN_V4);
        // Header fields (flags, KDF parameters are validated by parse; salt
        // and envelope are plain bytes).
        for i in 0x15..FIXED_LEN_V4 {
            bytes[i] ^= 1;
            let t = Header::parse(&bytes).unwrap();
            assert!(open(&t, b"pw", &code).is_err(), "byte {i:#x} undetected");
            bytes[i] ^= 1;
        }
    }

    #[test]
    fn needs_a_keyfile_vault_and_an_envelope() {
        let kf = keyfile::digest_bytes(b"a keyfile").unwrap();
        let code = RecoveryCode::generate().unwrap();
        let mut h = header(CipherSuite::Aes256Gcm);
        h.keyfile_required = false;
        assert_eq!(
            seal(&h, b"pw", &code, &kf).unwrap_err(),
            VaultError::RecoveryNeedsKeyfile
        );
        assert_eq!(
            open(&h, b"pw", &code).unwrap_err(),
            VaultError::RecoveryUnavailable
        );
        let mut v3 = header(CipherSuite::Aes256Gcm);
        v3.envelope = None;
        assert_eq!(
            open(&v3, b"pw", &code).unwrap_err(),
            VaultError::RecoveryUnavailable
        );
    }

    #[test]
    fn a_random_envelope_never_opens() {
        let code = RecoveryCode::generate().unwrap();
        let h = header(CipherSuite::Aes256Gcm);
        let h = with(&h, random().unwrap());
        assert_eq!(
            open(&h, b"pw", &code).unwrap_err(),
            VaultError::Crypto(CryptoError::WrongCredentials)
        );
    }
}
