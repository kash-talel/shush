# Authentication & Security Model for "shush"

This document evaluates the options for unlocking and protecting passwords in `shush`: relying on the **Windows OS user login**, a **dedicated Master Password**, or a **Hybrid model (Windows Hello + Master Password)**.

---

## 1. Comparing Authentication Approaches

| Evaluation Criteria | 1. Solely Windows / OS Login (DPAPI) | 2. Pure Master Password | 3. Hybrid: Master Password + Windows Hello (Recommended) |
| :--- | :--- | :--- | :--- |
| **Protection against Malware on User Account** | ❌ **Critical Failure**: Any app/malware running as the logged-in user can silently decrypt all data. | ✅ **High**: Decryption impossible without user typing the password into memory. | ✅ **High**: Physical interaction (PIN/Fingerprint) required via Windows secure prompt. |
| **Portability & Backups** | ❌ **Non-portable**: Vault cannot be moved or recovered on a new/reinstalled PC. | ✅ **100% Portable**: Encrypted file can be backed up to USB or transferred anywhere. | ✅ **100% Portable**: Master Password can unlock vault on any machine. |
| **Disaster Recovery** | ❌ If Windows OS corrupts or user profile breaks, data is permanently lost. | ✅ Data can be decrypted on any machine with the master password. | ✅ Master Password serves as permanent fallback recovery. |
| **User Convenience** | ⭐⭐⭐ Frictionless (No password). | ⭐ High friction (Type complex password every unlock). | ⭐⭐⭐ Frictionless for daily use (Fingerprint / PIN) without sacrificing security. |

---

## 2. Why Relying *Solely* on the Windows OS Login is Insecure

If `shush` delegates security entirely to the operating system (e.g. using Windows Data Protection API / DPAPI without a master password), several fatal vulnerabilities emerge:

```
[Attacker Scenario: Malicious Background Process]
    User is logged into Windows
       │
       ├─► User opens browser / games / downloads an app
       │
       └─► Malicious process executes as current user (same Windows token)
             │
             ▼
       Calls Windows DPAPI: CryptUnprotectData()
             │
             ▼
       Result: Instantly extracts all passwords without any user prompt or password!
```

Other critical risks of OS-only security:
1. **No Defense against Physical Borrowing**: If an unlocked laptop is borrowed by a coworker or friend, they can open the app and see everything immediately.
2. **Reinstall / Drive Swap Brick**: DPAPI keys are tied to the local Windows Security Identifier (SID). If Windows is reinstalled, the master keys are destroyed, making the vault permanently unreadable.

---

## 3. Selected Architecture: Master Password + Keyfile + Windows Hello

`shush` implements an **authenticated multi-factor envelope** combining physical isolation with everyday biometric convenience:

```mermaid
flowchart TD
    subgraph Cold Unlock (Full Authentication)
        MP["1. Master Password\n(Something You Know)"]
        KF["2. Keyfile on USB drive\n(Something You Have)"]
        
        KF -->|"SHA-256 Pre-hash"| KFH["Keyfile Digest (32 bytes)"]
        MP & KFH --> Composite["Composite Secret = UTF8(MP) + KFH"]
        Composite --> Argon2["Argon2id (m=64MB, t=3, p=4, Salt)"]
        Argon2 --> MasterKey["Master Encryption Key"]
        MasterKey --> DecryptVault["Decrypt Vault (.shush)"]
    end

    subgraph Warm Session (Daytime Convenience)
        MasterKey -.->|"If Windows Hello Enabled"| WrapKey["Wrap sub-keys under a per-session KEK\n(in memory only)"]
        WrapKey --> TPM["Hello key (KeyCredentialManager,\nTPM-backed when present)"]
        TPM -->|"Fingerprint / PIN signs the session challenge"| UnwrapKey["Re-derive KEK, unwrap sub-keys"]
        UnwrapKey --> DecryptVault
    end
```

### 3.1 The Keyfile Specification
1. **Generation**:
   - The user can let `shush` generate a high-entropy keyfile (`vault.key`) containing **256 bits (32 bytes) of CSPRNG cryptographically secure random bytes** wrapped in a self-describing, checksummed container (`"SHUSHKEY" || version 0x01 || 32 random bytes || first 4 bytes of SHA-256 of the preceding bytes`, 45 bytes). A file with that magic but a bad checksum is rejected before the KDF runs ("keyfile is damaged"), so damage is distinguishable from a wrong password. Arbitrary files stay supported but the UI warns that any byte change locks the vault. No keyfile fingerprint is stored in the header: it would leak bits of a 256-bit secret and let an attacker confirm keyfile guesses offline. The digest is still SHA-256 over the whole file, so the vault format is unchanged and older raw 32-byte keyfiles keep working or supply an existing arbitrary file (e.g., an image or binary file).
2. **Digest Hashing**:
   - Before feeding into the KDF, the keyfile is hashed using SHA-256: $\text{KFH} = \text{SHA-256}(\text{KeyfileBytes})$.
   - This ensures arbitrary large files cannot cause buffer memory exhaustion, while maintaining full 256-bit entropy.
3. **Composite Secret Derivation**:
   - The Composite Secret is formed as:
     $$\text{CompositeSecret} = \text{UTF-8}(\text{MasterPassword}) \mathbin{\Vert} \text{KFH}$$
   - This Composite Secret is fed directly into **Argon2id** with the vault's unique 32-byte salt.
4. **Physical Isolation**:
   - The app explicitly instructs the user: *"Save this keyfile onto an external USB flash drive or separate drive partition. Never store it in the same folder as your vault file."*
   - Even if an attacker installs a software keylogger and captures the master password, they **cannot** decrypt the vault without the physical USB keyfile.
5. **Keyfile loss and recovery (decision, #143)**:
   - **Ship now**: an explicit "losing the keyfile means losing the vault" warning wherever a keyfile is bound to a file (creating a vault with a generated or existing keyfile, and choosing a dedicated backup keyfile), shown even when the keyfile sits next to the vault, plus the existing damaged-keyfile (`KEYFILE_CORRUPT`) and arbitrary-file warnings. These places also tell the user to keep a second copy of the keyfile on separate media. Attaching a keyfile only to unlock binds nothing, so it needs no loss warning. A backup of a generated keyfile is just a byte-identical copy of the 45-byte file; no format change is needed.
   - **Follow-up (no format change, #220)**: a "verify keyfile backup" action. The session does **not** keep the keyfile digest after unlock (holding it for the whole session would let a memory dump plus a keylogged password stand in for the USB keyfile). Instead the user re-enters the master password and picks the backup file, and the app runs the normal unlock derivation with them against **only the header slot that is currently unlocked** (never the other slot, so a duress session cannot reveal that a second vault exists, see #8), reporting only match or mismatch and zeroizing everything as at unlock. Because a mistyped password also gives a mismatch, the UI must say so and ask the user to retry before treating a backup copy as bad, and never suggest deleting a copy. It runs only while the vault is unlocked and costs a full KDF per attempt, so it adds no offline confirmation oracle.
   - **Decided (format change, implemented in #243; design in #221, normative layout in `docs/FORMAT.md` "Recovery envelope")**: a recovery code replaces **only the keyfile factor**. It is not a second vault slot and does not bypass the master password: the master password stays required (no-password-recovery policy), so a found or photographed code alone opens nothing.
     - **Mechanism**: a fixed-size *recovery envelope* in the header holds the keyfile digest `K` (the 32-byte SHA-256 of the keyfile) AEAD-sealed under a key from Argon2id over the master password with the code as the secret input. Recovery unseals `K`, then runs the normal unlock with the password and that `K`. Both header slots share the keyfile, so one envelope serves the main vault and a duress vault alike; the slot layout, the one-KDF-run rule and deniability are untouched. The envelope exists in every v4 file (random bytes when unused), so its presence says nothing and the header holds no keyfile fingerprint: the only check value is an AEAD tag that needs password and code, so it gives an attacker no offline confirmation oracle for keyfile guesses.
     - **Code**: 160 random bits from the CSPRNG, shown once at setup as 32 Base32 (RFC 4648, no padding) characters in groups of 4, with a checksum group so typos are told apart from a wrong code. Only the vault creation or rekey flow that sets it may display it; it is never stored, logged or re-shown. The app never puts it on the clipboard, and it gets the same handling as the master password (#115): entered into a password-type field, sent over IPC as a secret value, zeroized after the KDF, never in an error message.
     - **Security cost (stated plainly)**: with the code the keyfile is no longer the only "something you have". An attacker who has the file, the master password (for example a keylogger) and the code can open the vault without the USB keyfile. Strength equals the keyfile (160-bit code vs 256-bit keyfile, both beyond brute force), but the code is paper and so easier to photograph than a USB stick. The UI must say: keep the code away from the vault and the keyfile, never in the same cloud account or password manager entry as the master password. Setting a recovery code is optional and off by default; vaults without a keyfile have no keyfile factor to recover and offer none.
     - **Rekey (#149)**: every rekey draws a new salt and, for any change of master password or keyfile, rewrites the envelope. The session holds neither the code nor `K`, so those rekeys either ask for the current code to carry it over or issue a new code and say that the old one is void; they never leave a stale envelope that would still unseal an old `K`. KDF or cipher changes re-wrap under the new parameters the same way. Removing the keyfile clears the envelope (random bytes). Setting, replacing or clearing the code is itself a rekey (the envelope is inside both slot AADs), so it is refused while a duress password is set. For the same reason a v3 vault is not migrated to v4 by an ordinary save, which would destroy the other slot; it becomes v4 only through a rekey.
     - **Duress**: the envelope is bound to the real password, so recovery with a duress password and the code fails exactly like a wrong code. The failure does not prove a second vault exists (it looks like a mistyped code), but under coercion the user must be ready to call the code wrong or lost; the setup UI says so when a duress password is planned. Recovery costs two KDF runs for every attempt, whatever the outcome.
     - **Old copies**: `.bak` and older backups keep their own old envelope and old code; a rekey voids the code only for the new file (same stale-copy warning as a password change).
   - **Rejected**: printable or QR export of the 32 secret bytes. It encourages storing the second factor next to the vault or on paper that is easily photographed, and the "verify" plus copy approach covers the need.

### 3.2 Windows Hello Session Lifecycle

Normative design: [`windows-hello.md`](windows-hello.md). In short:

0. **Mechanism**: Exclusively uses WinRT `Windows.Security.Credentials.KeyCredentialManager` (TPM-backed when available). DPAPI and legacy CNG key-storage-provider UI prompts (`NCRYPT_UI_POLICY`) are strictly rejected.
1. **Cold Unlock**: Vault requires the **Master Password** (and **Keyfile**, if set). Only a password unlock arms a Hello session, with one Hello prompt.
2. **Session**: the vault sub-keys are wrapped under a key derived from a Hello signature over a random in-memory challenge. Ciphertext and challenge live in process memory only; nothing goes to disk, DPAPI or the registry.
3. **Lock = wipe**: every lock wipes the plaintext keys and data. Hello re-derives the wrap key from a new user gesture; a dump of a locked shush holds no usable key.
4. **Eviction**: 8 hours after the password unlock (Hello unlocks do not extend it), app exit, sign-out, restart, suspend, "Lock & forget", vault switch, password/keyfile change, a changed vault header, or 3 failed Hello prompts. The next unlock then needs the Master Password and Keyfile again.

---

## 4. Cryptographic Agility & Curated Cipher Suites

Should `shush` lock users into a single cipher, or allow users to pick their encryption algorithm?

### 4.1 The Security Dilemma: Choice vs. Rigidity
- **Danger of Open-Ended Choice**: Allowing users to choose arbitrary ciphers (e.g. DES, Blowfish, AES-CBC without HMAC) introduces fatal configuration errors, implementation bloat, and **cipher-downgrade attacks**.
- **The Problem with Rigid Monolithic Ciphers**: Security purists and privacy researchers often distrust NIST/government-blessed ciphers (such as AES) and demand modern alternatives like Daniel J. Bernstein's **ChaCha20**.

### 4.2 The "Curated AEAD Suite" Solution
`shush` implements a strictly constrained **Curated AEAD Suite** with mathematical downgrade protection:

1. **AES-256-GCM** *(Default)*:
   - NIST FIPS standard.
   - Hardware-accelerated via CPU AES-NI instructions (sub-millisecond encryption).
2. **XChaCha20-Poly1305** *(The Power-User Alternative)*:
   - 192-bit extended nonce (zero chance of nonce reuse).
   - Entirely immune to CPU cache-timing side-channel attacks.
   - Completely independent of NIST/FIPS standard bodies.

#### Tamper-Proof Downgrade Defense
The chosen `cipher_suite_id` (e.g., `0x01` or `0x02`) is placed in the binary header and authenticated as **Associated Data (AAD)** inside the AEAD tag. If an attacker tampers with the header byte to force `shush` to decrypt with the wrong cipher, AEAD verification fails instantly before any payload processing.

---

## 4.3 Frontend / IPC Hardening (issue #20)

Titles, usernames, URLs and notes come from untrusted sources (CSV, backups, browser auto-save, sync). Script injected into a WebView can call every Tauri command that window is granted, so the frontend is treated as untrusted code:

- **CSP** (`tauri.conf.json`): `script-src 'self'`, no `unsafe-eval`, no remote origins, `connect-src` limited to IPC, `object-src`/`base-uri`/`form-action` `'none'`. `freezePrototype` is on.
- **No raw HTML**: `npm run check` runs `src/scripts/no-raw-html.mjs`, which fails on `{@html}`, `innerHTML`/`outerHTML` assignment, `insertAdjacentHTML`, `document.write`, `eval`/`new Function` and `window.open`. Notes render as plain escaped text; a future Markdown renderer must disable raw HTML or sanitize its output (DOMPurify).
- **Per-window command ACL**: every app command is declared in `src-tauri/build.rs`, so Tauri denies any command a window's capability does not list. `capabilities/main.json` grants the full UI. `capabilities/spotlight.json` grants only `vault_status`, `list_items`, `copy_field`, `hide_spotlight`, `open_main_window` and events: the Quick search window cannot reveal secrets, read item details or TOTP seeds, export, import, open file dialogs, unlock, or manage vaults or windows. A unit test keeps the handler, `build.rs` and the capabilities in sync.
- **Navigation and popups**: windows are built in Rust with an `on_navigation` guard that only allows the bundled frontend (`tauri.localhost` / `tauri://localhost`, plus the Vite dev server in debug builds) and an `on_new_window` handler that refuses every popup.
- **Secrets to JS**: copying goes through the Rust clipboard (`copy_field`) and never returns the value. `reveal_password`, `generate_password` and the item editor still return plaintext to the main window by design (show/edit); they are not available to Spotlight.

---

## 4.4 Multi-Vault Registry & Local Metadata Exposure (issue #44)

The multi-vault architecture introduces `%APPDATA%\com.shush.vault\vaults.json`. It maintains the list of registered vaults known to the workstation: each vault's unique random identifier, display name (e.g., "Personal", "Work"), absolute filesystem path (including removable USB drives), assigned disc colour, the last-used vault selection, and the `hide_names` lock-screen privacy flag.

### 4.4.1 Threat Boundary & Metadata Classification
- **Non-Secret Local Metadata**: `vaults.json` contains no cryptographic keys, salts, Argon2id parameters, master passwords, or item payloads. The exposure matches the industry standard for password managers: KeePass's recent-files list (`%APPDATA%\KeePass\KeePass.config.xml`), 1Password's local account registry, or Windows shell MRU / Jump Lists. Anyone with access to the Windows account or an unencrypted filesystem backup learns that vaults exist and where they reside, but gains no advantage toward decrypting vault contents.
- **Evaluation and Rejection of DPAPI Registry Encryption**:
  - Encrypting `vaults.json` via DPAPI (`CryptProtectData` with `CurrentUser`) was explicitly evaluated and rejected. As detailed in §2, DPAPI provides zero defense against malware running in the user's logged-in session: any process running in the user's security token can silently invoke `CryptUnprotectData` without user notification or authentication.
  - Furthermore, DPAPI master keys are tied to the local Windows user profile SID. Encrypting `vaults.json` under DPAPI would break vault portability across machines, render filesystem-level backups of `%APPDATA%` unrecoverable upon restore to a new installation, and cause permanent registry corruption if the user's Windows profile SID changes.
  - Relying on DPAPI for non-secret metadata would create a misleading facade of security while introducing operational brittleness.

### 4.4.2 Architectural Separation from Duress Vaults (Phase 8a)
- **Container-Level vs. Registry-Level Deniability**: Plausible deniability under physical duress is implemented **strictly at the container level** within format v3 (`docs/FORMAT.md`, issue #8). A single `.shush` file contains two fixed-size slots with indistinguishable uniform random padding, identical container length, and constant-work unlock timing across both slots.
- **Decoys Have No Registry Footprint**: Unlocking a vault with a duress password opens the secondary decoy slot inside the *same* `.shush` file. Decoy vaults have no entry in `vaults.json` and never appear on the vault shelf.
- **Anti-Pattern Warning**: Creating multiple separate `.shush` files on the shelf (e.g. creating a second vault titled "Decoy") provides **zero plausible deniability**, as `vaults.json` explicitly lists all registered files. The security model explicitly warns users that distinct shelf entries are separate vaults, not deniable decoys.

### 4.4.3 Lock Screen Visual Privacy & Shoulder-Surfing Mitigation
- **Threat Vector**: An observer standing near an unattended, locked workstation (or viewing a screen-share) can read vault display names and file paths on the locked unlock screen and shelf rack.
- **Implemented Mitigation (`hide_names`)**:
  - `shush` provides a lock-screen privacy toggle ("Hide names" / "Show names") persisted in `vaults.json`.
  - When enabled:
    - Vault display names and filesystem paths are suppressed from the locked screen.
    - The shelf rack renders only colored disc spindles without textual names, and tooltips/ARIA labels use generic color identifiers (e.g. `Vault (crimson)`).
    - The unsealed credential form displays a generic "Unlock vault" header without exposing directory or filename paths.
  - Non-default vaults can also be removed from the shelf registry at any time ("Forget vault" in edit mode) without deleting the underlying file, clearing paths from `%APPDATA%`.

---

## 4.5 Air-Gapped Mode Default (issue #25)

shush is offline-first, so **every network feature is opt-in and `air_gapped_mode` defaults to `true`** for new vaults. Existing vaults keep the value they store.

- **Network features** are the HaveIBeenPwned breach check, LAN sync (including mDNS discovery), and any future update or telemetry call. Native messaging is local stdio and a named pipe, not network, and stays available.
- **One gate.** A single Rust-side function (`network::gate`) is the only way to obtain an HTTP client, open a listening or outbound socket, or start the mDNS responder. With Air-Gapped Mode on it returns an error and nothing is created. Hiding controls in the UI is not enough; the UI only mirrors the gate. No module may construct a socket or client directly (enforced by review and a grep test in CI once the first network feature lands).
- **Turning it off** is an explicit setting with a one-line explanation per feature. Each feature then needs its own opt-in (for example, the breach check is a separate toggle), so leaving air-gapped mode never silently starts traffic.
- **Turning it on** closes open sync windows, drops listeners and the mDNS responder at once, and cancels in-flight requests.
- **HIBP privacy.** Send only the 5-character SHA-1 prefix, always with `Add-Padding: true` so response sizes do not leak the bucket, with no identifying headers.
- **Build option.** A build without the `network` cargo feature links no socket or HTTP code (see ROADMAP 8c).
- **Test.** With Air-Gapped Mode on, a harness confirms no socket is opened and no DNS or mDNS packet is sent.

## 4.6 Browser Extension Identity & Pair Key (issue #53)

**Pairing is the trust boundary; the extension id is not.** The host manifests' `allowed_origins` / `allowed_extensions` only stop *other* extensions from starting `shush-host.exe` by accident. A Chromium id is a hash of a public key, so anyone can load an unpacked copy under the same id. Nothing is served until the user pairs the browser with a one-time code shown in shush.

- **Dev key without a private key.** The `key` in `extension/manifest.json` pins id `kmcbplfcpijmfohfojkajnmejadkcipe` for unpacked loads. Its private key was deliberately not kept: it is needed only to sign a self-hosted `.crx`, which Chrome and Edge on unmanaged Windows will not install anyway. The Chrome Web Store, Edge Add-ons and AMO sign the published packages with their own keys. When the extension is published, the store ids are added to the host manifests (#160).
- **Pair key in `chrome.storage.local`.** This is the browser profile on disk, never `storage.sync`. It is the same choice as other password-manager extensions. It is a bearer credential for the bridge. Malware running as the user can read it and, while the vault is unlocked and shush is running, start `shush-host.exe` itself and request fills. That is no more than the same malware can already do to an unlocked vault (read the app's memory, log the master password; see §2). Nothing is gained at rest: pairings live inside the encrypted vault, and a locked vault answers nothing.
- **Rejected alternatives.** `chrome.storage.session` keeps the key in memory only, but forces re-pairing after every browser restart. Wrapping the key with a non-extractable WebCrypto key adds nothing, because that key is persisted in the same profile.
- **Mitigations in place.** Revoke per browser in Settings (the extension wipes its key when shush answers `NOT_PAIRED`), a strictly increasing request counter (no replay), exact-origin fills, and the vault-locked gate.
- **Hardening (#159).** `shush-host.exe` refuses to relay unless its parent is `chrome.exe`, `msedge.exe`, `firefox.exe`, `brave.exe`, `vivaldi.exe` or `opera.exe` (or `cmd.exe` under one). The browser's executable must also carry a valid Authenticode signature whose certificate organisation is that browser's publisher (Google LLC, Microsoft Corporation, Mozilla Corporation, Brave Software, Inc., Vivaldi Technologies AS, Opera Norway AS or Opera Software AS), and a `cmd.exe` in between must be the one in the Windows folder (#260). The check uses no network: no revocation lookup, cached certificate retrieval only. It is still not a boundary: parent-PID spoofing beats it, as would another program signed by the same publisher and renamed. Unsigned browser builds (for example plain Chromium) are refused. `fill` is throttled per pairing: more than 8 distinct logins within 60 seconds answer `PAUSED` and pause that pairing until the user presses *Allow again* in Settings → Paired browsers. A paused pairing's `autotype_take` also answers `PAUSED` and leaves the auto-type request for another browser; when every paired browser is paused, Quick search says so at once instead of asking. The pause is stored with the pairing in the vault (`paused`, optional), so locking does not lift it. The throttle stops a fast dump only: a script that stays under 8 logins a minute is not caught. Each pairing records when a login was last released to it, shown in Settings and stored in the vault with the pairing (`last_used_at`, optional). **Idle notice (#260).** A login released (`fill` or `autotype_take`) 30 minutes or more after a shush window last gained or lost focus leaves a notice on the pairing (`idle_release_at`, optional, stored in the vault so it survives a lock). The main window is shown and its taskbar button flashes, without asking for focus (Windows may still activate a window that comes out of the tray), once per unread notice; the notice stays until dismissed. **Ask before every fill (#260).** Off by default, per pairing (`ask_before_fill`, optional, in the vault). `fill` answers `CONFIRM` and shush brings its window forward with a prompt naming the browser, login and origin; Esc and Enter deny. *Allow* is disabled for the first 0.7 seconds, so a stray click cannot approve. The extension waits (unsigned `hello` naming its `pair_id` reports `confirm_pending`) and repeats the `fill`; if nobody answered within 60 seconds that is `CONFIRM_TIMEOUT`, without a second prompt. An approval releases that login on that origin once, within 60 seconds; a different login asked while a prompt is open is `CONFIRM_BUSY`; after a denial the pairing gets `DENIED` without a new prompt for 30 seconds. Auto-type from Quick search does not ask: the user just picked that login in shush. Like the throttle, the prompt lives in the app, so it holds against a stolen pair key, not against malware that can drive shush's own window.

## 5. Summary Recommendation for "shush"

1. **Default Mode**: Master Password (Argon2id) for vault creation and disaster recovery.
2. **Seamless Experience**: Windows Hello (Fingerprint/PIN, TPM-backed `KeyCredentialManager` key) for instant unlocks while the app is running, for at most 8 hours after a password unlock.
3. **Strict Policy**: Never rely on Windows login password alone; an independent cryptographic key is essential to protect user data from local processes and ensure vault portability.
