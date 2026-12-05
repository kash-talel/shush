# `vault.shush` format — version 4 (two slots; v3 is still read and written)

This is the normative description of the on-disk format as implemented in
`src-tauri/src/vault/container.rs` and `src-tauri/src/crypto/`. It refines spec §3–§4
with the decisions taken during the spec review (issues #1, #2, #3, #4, #5).

## Key derivation

```
P = UTF-8(NFC(master password))          # issue #3: Unicode NFC normalization
K = SHA-256(keyfile bytes) or empty      # issue #3: Argon2 secret input, not concatenation
S = KDF_SALT (32 random bytes)

MasterKey   = Argon2id v1.3 (P, S, secret=K, m=ARGON2_MEM_KIB, t=ARGON2_ITERATIONS, p=ARGON2_PARALLELISM, 32 bytes)
VEK         = HKDF-SHA256(ikm=MasterKey, salt=none, info="shush/v1/vault-encryption-key",    32 bytes)
CanaryKey   = HKDF-SHA256(ikm=MasterKey, salt=none, info="shush/v1/canary-verification-key", 32 bytes)
PayloadKey  = HKDF-SHA256(ikm=VEK, salt=SAVE_ID, info="shush/v2/payload-save-key",         32 bytes)   # v2, per write
```

KDF parameters are bounds-checked **before** Argon2 runs (m ≤ 2 GiB, 1 ≤ t ≤ 64,
1 ≤ p ≤ 16, m ≥ 8·p). New vaults must meet the policy floor (m ≥ 19 MiB, t ≥ 2).

## Vault layout (format v3, two slots, issue #8)

Every vault written by this version is a fixed header followed by **two slots of equal size**.
Implemented in `src-tauri/src/vault/slots.rs`.

| Offset | Len | Field |
|-------:|----:|-------|
| 0x00 | 0x35 | Fixed header, as in the table below up to `KDF_SALT`, with `FORMAT_VERSION = 3` |
| 0x35 | S | Slot 0 |
| 0x35+S | S | Slot 1 |

`S = (file length − 0x35) / 2`; there is no length field (a modified length moves slot 1 and fails it).

A **v4** file has the same layout with `FORMAT_VERSION = 4` and a fixed header of `0x9D` bytes: the 104-byte
recovery envelope (below) follows `KDF_SALT`, slot 0 starts at `0x9D`, and `S = (file length − 0x9D) / 2`.
Every AAD that says "fixed header" covers the envelope too.

```
slot        = SLOT_NONCE (12 or 24, the suite's nonce length) ‖ SLOT_HEADER_CT (93) ‖ PAYLOAD_CT (L) ‖ fill
SLOT_HEADER = "SHUSH_CANARY_V001" ‖ SAVE_ID (32) ‖ PAYLOAD_NONCE (24, zero-padded) ‖ L (u32)
```

| Block | Key | AAD |
|-------|-----|-----|
| Slot header | CanaryKey | fixed header `[0x00, 0x35)` ‖ `"H"` ‖ slot index |
| Payload | PayloadKey (from `SAVE_ID`) | fixed header ‖ `"P"` ‖ slot index ‖ L |

- **Unused slot = random bytes**, and `fill` is random. AEAD output is indistinguishable from random, so
  a file with a duress vault and one without look alike: same size, same header, no visible structure.
  The first vault goes in a **random** slot, so the slot a password opens says nothing either.
- **One KDF run.** Both slots share the salt, KDF parameters, suite and keyfile flag. Unlock runs
  Argon2id once and then tries the slot header of **both** slots, whichever matches, so the master and
  duress passwords cost the same work and time (`unlock_timing_is_independent_of_the_slot`).
- **Saves** re-seal their own slot (fresh nonces and `SAVE_ID`) and copy the other slot byte for byte;
  the write is verified to keep it unchanged.
- **Size.** `S ≥ 1 MiB`, so most vaults never change size. When a payload does not fit, `S` grows to the
  PADMÉ-rounded size by appending random bytes to the other slot; it never shrinks.
- **Unlock re-seals.** After every unlock the app saves once without changes, so `vault.shush.bak` and
  the file always differ only in the slot that was opened last. A diff of the two files therefore
  cannot show "someone else's" slot changing.
- **Attachments.** Sidecar blobs are visible to whoever opens the decoy. A vault with a duress password
  refuses new attachments and skips orphan cleanup (the decoy's blobs share the folder); a duress
  password cannot be set while the vault has attachments.
- **Tamper detection** covers the fixed header and the used part of the slot. Fill bytes and the other
  slot cannot be authenticated by this slot's credentials (they are random padding or another vault).
- **Residual risks.** Someone holding several *older* copies of the file (cloud version history, backups
  taken between saves) can see which slot changes between them (the standard hidden-volume limitation).
  The Duress card warns when the vault path is inside a known sync folder (OneDrive, Dropbox, Google
  Drive, iCloud, ...); keep a vault that uses a duress password out of such folders and out of file
  history. Setting a duress password from inside a decoy overwrites the other slot, which destroys the
  real vault; the UI warns about this with the same text in both vaults and requires the current
  password to be re-entered first, so it is never a one-click action. A decoy should be filled with
  believable entries: slots are at least 1 MiB, but a real vault that outgrew that makes an empty decoy
  in a large slot a weak signal.
- **Migration.** v1 / v2 vaults open normally; the first change rewrites them as v3 and the old file
  stays as `vault.shush.bak`. `.shushbackup` files remain single-payload format v2.

## Vault lifecycle (issue #26)

Operations that change what protects the vault. "Implemented" means the code does this today;
"Required" is the normative behaviour for the operation when it is added (tracked in a follow-up issue).

**Version policy (implemented).** A reader accepts exactly the versions it knows (`1..=4`). Any other
`FORMAT_VERSION` is rejected as `UnsupportedVersion` before any KDF runs: never "best effort", never a
guessed layout. Unknown flag bits and non-zero nonce padding are rejected the same way. A newer file
therefore fails closed in an older build instead of being rewritten and damaged.

**Migration v1 / v2 to v3 (implemented).** Opening does not modify the file. The first save rewrites it
as v3 through the crash-safe write path (Writing, above), which copies the old file to `vault.shush.bak`
first, so the original generation is kept. Migration never changes the salt, KDF parameters, suite or
keyfile flag. A future version bump follows the same rule: read old, write new, keep the old as `.bak`.

**Pre-migration copy (implemented, #199).** `.bak` is only the previous generation, so the first save that
rewrites an older-format file first writes a permanent copy `vault.shush.v<N>.bak` (N = the old format
version; written crash-safely like the vault itself). Only the file the vault was loaded from is copied;
an existing copy with different bytes (an older generation, e.g. after a rollback and a second update) is
replaced atomically. Unlocking an older-format file does not rewrite it, so the copy is made at the first
change. If that copy cannot be written the save fails and the old file is left unchanged, so the next
save can retry. The update prompt says when the signed
`release.json` `vault_format` is higher than this build's; a lower or equal value is ignored.

**Clean Restore (implemented).** Replace-mode import goes through the same save path, so
`vault.shush.bak` holds the vault as it was before the restore. If the save is refused or fails,
nothing on disk changes.

**Rekey operations (implemented, #149, #243).** These are:
change master password, add or remove the keyfile, change cipher suite, change KDF parameters, set or
clear the duress password. All of them:

*Implementation note.* Attachment blobs are re-sealed under **fresh blob ids** (the blob AAD binds the
id), each written and verified before the vault file is replaced; the old blobs are deleted only after
the replace succeeds, and the new ones are deleted if it fails. A crash leaves unreferenced blobs that
`gc_orphans` removes. A decoy session cannot detect that it is one, so the UI warns that a rekey
destroys any hidden second slot.

1. Require the current credentials again (re-derive; do not trust the unlocked session).
2. Draw a **new `KDF_SALT`** (a changed password, keyfile or parameter set must never reuse a salt),
   derive new keys, and re-seal **everything** under them: the canary, the payload, and every
   attachment blob (the attachment key derives from the MasterKey and the blob AAD binds the salt).
   Fresh nonces and `SAVE_ID` are drawn as for any save.
3. Use the crash-safe write path in one step: write `.tmp`, verify, copy the old file to `.bak`, rename.
   Blobs are re-sealed to `.tmp` names and verified **before** the vault file is renamed, and the
   old blobs are removed only after the rename succeeds. A crash at any point leaves either the
   old vault with its old blobs or the new vault with its new blobs recoverable.
4. Apply to both slots when a duress password exists: the other slot needs its own credentials, which
   the session does not hold. Therefore a rekey is refused while a duress password is set; the user
   clears the duress password first (the existing warning about destroying the other slot applies).
5. Hold the new key material only after the write is verified; on any failure the session keeps the
   old keys and the file is unchanged.

**Old backups.** `.shushbackup` files and old `vault.shush.bak` copies stay decryptable with the
credentials they were made under. Changing a password does not protect against someone who already
holds an older copy and the old password. The UI must say so at the moment of the change and offer to
delete the stale `.bak`; deleting on rekey also removes the permanent pre-migration copies
`vault.shush.v<N>.bak` (issue #328), which open with the old credentials too. If those are kept, their
attachment blobs are removed by the rekey and they are only good for the vault data. A `.bak` is overwritten by the next save, so it holds the pre-change vault only
until then.

**Keyfile add/remove.** Sets or clears `FLAGS` bit 0 and changes the Argon2 `secret` input; it is a
rekey (new salt, full re-seal) and needs the password plus, when removing, the current keyfile.
Once the recovery envelope (#221, below) exists, every rekey that changes the password or keyfile also
re-seals or clears it, so it never holds a stale `K`.

## Recovery envelope (format v4, issues #221, #243; implemented)

Lets a one-time recovery code stand in for the **keyfile only**; the master password is still required
(spec `security-model.md` section 3.1 item 5). Needs format **v4**: a v3 reader rejects it as
`UnsupportedVersion` before any KDF, per the version policy.

```
RECOVERY_ENVELOPE (104 bytes, directly after KDF_SALT; the fixed header grows from 0x35 to 0x9D)
  ENV_SALT (32) || ENV_NONCE (24, zero-padded like other nonces) || ENV_CT (48)

R           = SHA-256(UTF-8(canonical code))              # Base32 uppercase, groups and checksum removed
RecoveryKey = Argon2id(P, ENV_SALT, secret=R, same m/t/p as the header, 32 bytes)
ENV_CT      = AEAD(RecoveryKey, ENV_NONCE, plaintext = K (32 bytes), AAD = fixed header with the envelope's own bytes zeroed || "R")
```

- The code is 160 random bits (32 Base32 characters plus a checksum group, UI-level only; the checksum
  is never stored). `K` is the existing keyfile digest, so the slots, the KDF and `FLAGS` bit 0 are unchanged.
- **Always present.** Every v4 file carries 104 bytes here; with no recovery code (or no keyfile) they are
  random. Presence leaks nothing, and there is no fingerprint of the keyfile or code: the only check
  value is the AEAD tag, which needs both password and code.
- **Recover** = Argon2id for `RecoveryKey`, unseal `K`, then the normal unlock (Argon2id with `P`,
  `KDF_SALT`, `secret=K`) over both slots. Two KDF runs, always, including on failure. Failure is reported
  as wrong credentials. `K` is zeroized as soon as the second KDF finishes.
- **Both slots share it.** The keyfile is shared by the main and duress vault, so one envelope covers
  both; it is sealed under the real password, so a duress password with the code fails like a wrong code.
- **AAD** covers the whole fixed header (envelope bytes zeroed), so tampering with salt, flags or
  parameters fails the envelope; the envelope bytes themselves are covered by the slot AADs.
- **Rekey (see Vault lifecycle).** Password or keyfile change: re-seal the envelope with a fresh
  `ENV_SALT`/`ENV_NONCE`, either carrying the code over (user re-enters it) or issuing a new code; keyfile
  removal or clearing the code overwrites the envelope with random bytes. A new `KDF_SALT` never
  coexists with an envelope sealed against the old `K`.
- **Setting, replacing or clearing the code is a rekey.** The slot AADs cover the whole fixed header,
  envelope included, so any change to the envelope bytes invalidates the slot the session cannot re-seal.
  It therefore follows every Rekey rule above, including refusal while a duress password is set.
- **Migration v3 to v4 is not done on ordinary saves.** Moving to v4 changes `FORMAT_VERSION` and the header
  length, both inside the slot AADs, so it would destroy the other slot (a duress or real vault the session
  cannot see or re-seal). An ordinary save, including the unlock re-seal, keeps a v3 file as v3. A v3 file
  becomes v4 only through a rekey operation (which already has the duress rules above), with the envelope
  filled with random bytes unless a code is being set, and the pre-migration copy `vault.shush.v3.bak` is
  written first as for any version change. This is an exception to the "read old, write new" rule of the
  version policy: a v4 build keeps writing v3 for v3 files. New vaults are created as v4.
- **Deniability residue.** The code works only with the real password. Under coercion, a duress password
  plus the code fails exactly like a mistyped code, so the failure itself does not prove a second vault,
  but the user must be ready to say the code is wrong or lost. The setup UI says so when a duress password
  is planned.
- **Backups** (`.shushbackup`, v2) do not carry an envelope.
- **Implementation (#243).** `src-tauri/src/vault/envelope.rs` seals and opens the envelope;
  `OpenVault::recover` is the recover flow (always two Argon2id runs: when the envelope does not open, a
  random stand-in digest drives the second run and the result is reported as wrong credentials). A rekey
  states what happens to the envelope (`RecoveryChoice`): none (random bytes), carry the current code over
  (checked against the current envelope first) or seal a new code. The recovery code text is 32 Base32
  characters plus a four-character checksum group (the first 20 bits of
  `SHA-256("shush/recovery-code/v1" || canonical code)`); the UI accepts it with or without the checksum,
  in any case and with spaces or hyphens. The code is generated by the backend, returned once by the
  create or rekey command, and never stored. New vaults are v4; an ordinary save of a v3 file stays v3.
  The pre-migration copy rule keeps `vault.shush.v3.bak` when a rekey moves a v3 file to v4.

## Single-payload layout (format v2: backups; legacy vaults)

All integers little-endian.

| Offset | Len | Field | Notes |
|-------:|----:|-------|-------|
| 0x00 | 5  | MAGIC | `SHUSH` (vault) or `SHBKP` (backup) |
| 0x05 | 2  | FORMAT_VERSION | `2` (backups); `1` and `2` are still read as vaults; `3` is the slot layout above |
| 0x07 | 1  | CIPHER_SUITE_ID | `0x01` AES-256-GCM, `0x02` XChaCha20-Poly1305 |
| 0x08 | 1  | FLAGS | bit 0 = keyfile required; other bits must be 0 |
| 0x09 | 4  | ARGON2_MEM_KIB | |
| 0x0D | 4  | ARGON2_ITERATIONS | |
| 0x11 | 4  | ARGON2_PARALLELISM | |
| 0x15 | 32 | KDF_SALT | |
| 0x35 | 24 | CANARY_NONCE | 12 or 24 bytes used; remaining bytes must be 0 |
| 0x4D | 33 | CANARY_CIPHERTEXT | AEAD(`SHUSH_CANARY_V001`) = 17 + 16 tag |
| 0x6E | 32 | SAVE_ID | random, regenerated on every write (issue #2) |
| 0x8E | 24 | PAYLOAD_NONCE | 12 or 24 bytes used; remaining bytes must be 0 |
| 0xA6 | 4  | PAYLOAD_LENGTH | ciphertext length incl. tag; ≤ 512 MiB; must equal remaining bytes |
| 0xAA | N  | PAYLOAD_CIPHERTEXT | |

**Version 1 (legacy, read-only).** Identical except that there is no `SAVE_ID`: `PAYLOAD_NONCE`
is at 0x6E, `PAYLOAD_LENGTH` at 0x86 and the ciphertext at 0x8A, and the payload is encrypted
directly under the VEK. v1 files open normally; the next save rewrites them as v2.

## Header authentication (issue #1)

| Block | Key | AAD |
|-------|-----|-----|
| Canary  | CanaryKey | bytes `[0x00, 0x35)` |
| Payload | PayloadKey (v2) / VEK (v1) | bytes `[0x00, 0x6E)` ‖ PAYLOAD_LENGTH |

An AEAD cannot include its own nonce in its AAD, but a modified nonce makes that
AEAD fail anyway, and nonce padding must be zero. A modified `SAVE_ID` selects a
different payload key, so it fails the payload AEAD the same way. `FORMAT_VERSION`
is in the canary AAD, so relabelling a v1 file as v2 (or back) is detected. Therefore **no byte of the file
can change without detection.** A tampered `FLAGS`, KDF parameter or salt fails the
canary (reported as wrong credentials); a tampered payload fails only the payload
(reported as an integrity failure).

## Nonces (issue #2)

Every save draws fresh random nonces for both the canary and the payload from the
OS CSPRNG. The encryption API does not accept caller-supplied nonces.

Defense in depth (format v2): the VEK is static for the life of the vault, so every
save also draws a fresh 32-byte `SAVE_ID` and encrypts the payload under
`PayloadKey = HKDF(VEK, salt=SAVE_ID)`. Each write therefore uses its own AEAD key: a
repeated nonce (RNG fault, VM snapshot restore, implementation bug) cannot produce a
two-time pad or leak the GCM authentication key, and the NIST bound of 2^32 random
96-bit nonces per key applies per save rather than per vault. The `SAVE_ID` is
generated inside the encryption API and cannot be supplied by callers.

The canary is re-sealed under the static CanaryKey on every save with a fresh random
nonce. It encrypts a constant, so it is far below the 2^32-messages-per-key bound for
any realistic number of saves.

Attachment blobs use the static attachment key with a fresh random nonce per blob write.
Blobs are written when an attachment is added or imported, not on every vault save, so the
same bound applies.

## Payload plaintext (issues #4, #5)

```
plaintext = u32 compressed_len ‖ zstd(JSON(VaultData), level 3) ‖ zero padding
total     = max(4096, PADMÉ(4 + compressed_len))
```

- PADMÉ padding leaks at most O(log log n) bits of the size; tiny vaults all pad to 4 KiB.
- The zstd frame must declare its content size; frames declaring more than 256 MiB are
  rejected before any allocation (decompression-bomb guard).
- `VaultData` is the JSON model from spec §5 (`version: 1`).
- **LAN sync (issue #156, `docs/spec/lan-sync.md` §6).** An optional `sync` object, absent until
  the vault first pairs a device (older versions ignore it):
  `{ "identity": { "secret": "<X25519 secret, 32 B base64>", "created_at": "<RFC 3339>" },
  "peers": [ { "id": "<fingerprint>", "name": "…", "public_key": "<32 B base64>",
  "paired_at": "…", "last_sync_at": null, "last_address": "192.168.1.31:53124" } ],
  "advertise": false }`. Every key is optional; `advertise` is written only when the user turned
  announcing off (default `true`). Each payload (and each duress slot) has its own identity and
  peers. The public key is derived from `secret`; a peer is trusted only while it is listed.

## Writing (issue #11)

1. Write `vault.shush.tmp`, `fsync`.
2. Read it back; require byte equality; decrypt it and require the same data.
3. Copy the current `vault.shush` to `vault.shush.bak` (previous generation), `fsync`.
4. Rename the tmp file over `vault.shush`, retrying briefly on sharing violations.

At every point either the old or the new vault is intact on disk.

## Concurrent writers (issue #9)

- **One process per vault.** While a vault is unlocked, shush holds `vault.shush.lock`
  open with no sharing and `FILE_FLAG_DELETE_ON_CLOSE`. Another process that tries to
  open the vault is refused (`VAULT_IN_USE`). The OS releases the lock if shush crashes,
  so it cannot go stale. A second app launch is also redirected to the running instance
  (single-instance plugin).
- **Optimistic check before every save.** The open vault remembers a fingerprint of the
  file it loaded or last wrote: SHA-256 of the file's first `0xAA` bytes, which contain
  the nonces and `SAVE_ID` drawn fresh on every save (format v3: SHA-256 of the whole file). Between steps 2 and 3 above, the
  fingerprint of the file currently on disk must match. If it doesn't (a sync client or
  other program replaced or removed the file), the save is refused
  (`VAULT_CHANGED_ON_DISK`), nothing on disk changes, and the edit is rolled back in
  memory. No header field was added: the random per-save header already identifies a save.
- **Recovery without locking (issue #49).** When `VAULT_CHANGED_ON_DISK` occurs, the user can
  reload the vault directly into memory using the keys already held in memory without
  re-running Argon2 (provided salt/KDF are unchanged; if credentials changed, the password is
  requested). The pending edit can then be re-applied on top of the reloaded data without
  losing user work, or diffs are presented if the same item was modified concurrently on disk.

## Attachments (sidecar blobs, issue #5)

Each attachment is stored as `vault.shush.d/<attachment-uuid>.blob` beside the vault:

| Off | Len | Field |
|----:|----:|-------|
| 0 | 5 | MAGIC `SHATT` |
| 5 | 2 | VERSION (1) |
| 7 | 1 | CIPHER_SUITE_ID (same as the vault) |
| 8 | 24 | NONCE (zero-padded) |
| 32 | N | AEAD ciphertext of `u32 len ‖ zstd(file) ‖ zero padding (PADMÉ, ≥ 4 KiB)` |

- Key: `HKDF-SHA256(MasterKey, info="shush/v1/attachment-key")`.
- AAD: `blob[0..8) ‖ vault KDF_SALT ‖ attachment id (ASCII)`, binding the blob to its vault and id.
- Files ≤ 10 MiB; decompression bounded by the zstd frame size.
- Metadata (`filename`, `mime_type`, `size_bytes`) lives in the encrypted payload; `data_base64` is
  empty for stored attachments and only filled inside `.shushbackup` manifests (self-contained backups).
- Add: blob written (and verified) before the metadata is saved. Delete: metadata saved first.
  Unreferenced blobs are removed on unlock, after item deletion and after import.

## Duress vault

See the format v3 section above (issue #8).
