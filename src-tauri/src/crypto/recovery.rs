//! Recovery code (issue #243, docs/FORMAT.md "Recovery envelope").
//!
//! 160 random bits shown once as 32 Base32 characters (RFC 4648 alphabet, no
//! padding) in groups of four, followed by a checksum group so a typo is told
//! apart from a wrong code. The checksum exists only in the UI text: it is
//! never stored, and the KDF input is the 32-character canonical form.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::keyfile::{digest_bytes, KeyfileDigest};
use super::{fill_random, CryptoError};

/// Random bytes in a code (160 bits).
pub const CODE_BYTES: usize = 20;
/// Base32 characters of the canonical code (`CODE_BYTES * 8 / 5`).
pub const CODE_CHARS: usize = 32;
/// Characters of the checksum group.
pub const CHECK_CHARS: usize = 4;
const GROUP: usize = 4;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const CHECK_DOMAIN: &[u8] = b"shush/recovery-code/v1";

/// A recovery code in canonical form (32 uppercase Base32 characters). Wiped
/// on drop and redacted in `Debug`.
pub struct RecoveryCode(Zeroizing<String>);

impl core::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryCode([REDACTED])")
    }
}

fn encode(bytes: &[u8; CODE_BYTES]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(CODE_CHARS));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    debug_assert_eq!(bits, 0);
    out
}

/// The checksum group of a canonical code: the first 20 bits of
/// `SHA-256(domain || canonical)`, as four Base32 characters.
fn checksum(canonical: &str) -> [u8; CHECK_CHARS] {
    let mut h = Sha256::new();
    h.update(CHECK_DOMAIN);
    h.update(canonical.as_bytes());
    let d = h.finalize();
    let bits = (u32::from(d[0]) << 12) | (u32::from(d[1]) << 4) | (u32::from(d[2]) >> 4);
    let mut out = [0u8; CHECK_CHARS];
    for (i, c) in out.iter_mut().enumerate() {
        *c = ALPHABET[((bits >> (15 - 5 * i)) & 31) as usize];
    }
    out
}

impl RecoveryCode {
    /// A fresh code from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut raw = Zeroizing::new([0u8; CODE_BYTES]);
        fill_random(raw.as_mut())?;
        Ok(Self(encode(&raw)))
    }

    /// Parses what a person typed: case and spaces / hyphens are ignored. The
    /// code is 32 characters, optionally followed by its four-character
    /// checksum group, which must then be right. Any other input is
    /// [`CryptoError::InvalidRecoveryCode`], reported before any KDF runs.
    pub fn parse(input: &str) -> Result<Self, CryptoError> {
        let mut clean = Zeroizing::new(String::with_capacity(CODE_CHARS + CHECK_CHARS));
        for c in input.chars() {
            if c.is_whitespace() || c == '-' {
                continue;
            }
            let u = c.to_ascii_uppercase();
            if !u.is_ascii()
                || !ALPHABET.contains(&(u as u8))
                || clean.len() >= CODE_CHARS + CHECK_CHARS
            {
                return Err(CryptoError::InvalidRecoveryCode);
            }
            clean.push(u);
        }
        match clean.len() {
            CODE_CHARS => {}
            n if n == CODE_CHARS + CHECK_CHARS => {
                let (code, check) = clean.split_at(CODE_CHARS);
                if checksum(code).as_slice() != check.as_bytes() {
                    return Err(CryptoError::InvalidRecoveryCode);
                }
                let canonical = Zeroizing::new(code.to_string());
                return Ok(Self(canonical));
            }
            _ => return Err(CryptoError::InvalidRecoveryCode),
        }
        Ok(Self(clean))
    }

    /// The text to show once at setup: eight groups of four and the checksum
    /// group, separated by hyphens.
    pub fn display(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(CODE_CHARS + CHECK_CHARS + 9));
        let check = checksum(&self.0);
        let all = self.0.as_bytes().iter().chain(check.iter());
        for (i, &b) in all.enumerate() {
            if i > 0 && i % GROUP == 0 {
                out.push('-');
            }
            out.push(b as char);
        }
        out
    }

    /// `R = SHA-256(UTF-8(canonical code))`, the Argon2 secret input of the
    /// recovery key.
    pub fn digest(&self) -> Result<KeyfileDigest, CryptoError> {
        digest_bytes(self.0.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        assert_eq!(&**encode(&[0u8; CODE_BYTES]), "A".repeat(32));
        assert_eq!(&**encode(&[0xFFu8; CODE_BYTES]), "7".repeat(32));
        let mut b = [0u8; CODE_BYTES];
        b[..5].copy_from_slice(b"fooba");
        assert_eq!(&encode(&b)[..8], "MZXW6YTB");
    }

    #[test]
    fn display_roundtrips_and_is_forgiving() {
        let code = RecoveryCode::generate().unwrap();
        let shown = code.display();
        assert_eq!(shown.len(), 36 + 8);
        assert_eq!(shown.split('-').count(), 9);
        let back = RecoveryCode::parse(&shown).unwrap();
        assert_eq!(back.0.as_str(), code.0.as_str());
        let sloppy = shown.replace('-', " ").to_lowercase();
        assert_eq!(
            RecoveryCode::parse(&sloppy).unwrap().0.as_str(),
            code.0.as_str()
        );
        // Without the checksum group the bare 32 characters are accepted.
        let bare = &shown[..shown.len() - 5];
        assert_eq!(
            RecoveryCode::parse(bare).unwrap().0.as_str(),
            code.0.as_str()
        );
    }

    #[test]
    fn typos_are_caught_by_the_checksum() {
        let code = RecoveryCode::generate().unwrap();
        let shown = code.display().to_string();
        for i in [0usize, 7, 20, 40] {
            let mut t: Vec<u8> = shown.clone().into_bytes();
            let at = if t[i] == b'-' { i + 1 } else { i };
            t[at] = if t[at] == b'A' { b'B' } else { b'A' };
            assert_eq!(
                RecoveryCode::parse(&String::from_utf8(t).unwrap()).unwrap_err(),
                CryptoError::InvalidRecoveryCode,
                "typo at {at}"
            );
        }
    }

    #[test]
    fn malformed_input_is_rejected() {
        for s in [
            "",
            "ABCD",
            &"A".repeat(31),
            &"A".repeat(33),
            &"1".repeat(32),
        ] {
            assert_eq!(
                RecoveryCode::parse(s).unwrap_err(),
                CryptoError::InvalidRecoveryCode,
                "{s:?}"
            );
        }
        assert!(RecoveryCode::parse(&"é".repeat(32)).is_err());
        assert!(RecoveryCode::parse(&"A".repeat(10_000)).is_err());
        // A valid code with extra characters is refused before the buffer
        // grows (a reallocation would leave the code unwiped on the heap).
        let shown = RecoveryCode::generate().unwrap().display().to_string();
        assert!(RecoveryCode::parse(&format!("{shown}A")).is_err());
    }

    #[test]
    fn codes_are_distinct_and_digest_is_stable() {
        let (a, b) = (
            RecoveryCode::generate().unwrap(),
            RecoveryCode::generate().unwrap(),
        );
        assert_ne!(a.0.as_str(), b.0.as_str());
        let da = a.digest().unwrap();
        assert_eq!(
            da.expose(),
            RecoveryCode::parse(&a.display())
                .unwrap()
                .digest()
                .unwrap()
                .expose()
        );
        assert_ne!(da.expose(), b.digest().unwrap().expose());
    }
}
