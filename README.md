<p align="center">
  <a href="https://kash-talel.github.io/shush/"><img src=".github/logo.png" alt="shush logo: a red disc in a clear jewel case" width="160" height="160"></a>
</p>

<h1 align="center">shush</h1>

<p align="center">
  An offline password manager and 2FA authenticator for Windows.
</p>

<p align="center">
  <a href="https://github.com/kash-talel/shush/actions/workflows/ci.yml"><img src="https://github.com/kash-talel/shush/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://github.com/kash-talel/shush/releases/latest"><img src="https://img.shields.io/github/v/release/kash-talel/shush?color=c084fc" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/status-alpha-e11d48" alt="Status: alpha">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-c084fc" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="https://kash-talel.github.io/shush/">Website</a> ·
  <a href="docs/README.md">User guide</a> ·
  <a href="docs/spec/security-model.md">Security design</a> ·
  <a href="docs/FORMAT.md">File format</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

shush stores logins, notes, 2FA secrets and file attachments in an encrypted vault on your own disk.
There is no account, no cloud service and no telemetry, and network access is off until you turn it on.

![The main window with a login open, showing its username, hidden password and one-time code](.github/screenshots/main.png)

> [!WARNING]
> shush is alpha software. It has not had an independent security audit, and the installer is not
> code-signed yet. Keep an encrypted backup of anything you store in it.

## Features

**Everyday use**

- Logins, secure notes, folders, tags, favorites and password history
- 2FA codes (TOTP, including Steam Guard), computed without showing the secret in the window
- Quick search from any app with `Ctrl+Alt+Space`
- Password generator
- Encrypted attachments, up to 10 MB each
- Several vaults, stored wherever you like, including a USB drive

**Unlocking and recovery**

- Master password, with an optional keyfile as a second factor
- Windows Hello to reopen a vault for up to 8 hours after a password unlock
- Optional recovery code that replaces a lost keyfile (the master password is still required)
- Optional duress password that opens a separate decoy vault in the same file

**Moving data**

- Encrypted backups, with a preview before anything is merged or restored
- CSV import from Chrome, Edge, Brave, Firefox, Bitwarden, 1Password, KeePass and KeePassXC

| Lock screen | Quick search |
|---|---|
| ![The locked vault, shown as a disc in a jewel case](.github/screenshots/lock.png) | ![Quick search listing logins that match the typed text](.github/screenshots/quick-search.png) |

### In progress

| Feature | Status |
|---|---|
| Browser extension | Works, but is not in the browser stores yet ([#160](https://github.com/kash-talel/shush/issues/160)). See [Browser extension](#browser-extension). |
| Sync over the local network | Two devices can be paired. Vault data is not transferred yet. |
| Code signing | Planned ([#165](https://github.com/kash-talel/shush/issues/165)). |

## Install

Requires 64-bit Windows 10 or 11.

1. Download `shush_x64-setup.exe` from the [latest release](https://github.com/kash-talel/shush/releases/latest).
2. [Verify the download](#verify-your-download).
3. Run it. It installs for your Windows user only and does not need administrator rights.

Because the installer is not code-signed, Windows may show *Windows protected your PC*. If the
download passed verification, choose **More info**, then **Run anyway**.

An `.msi` that installs for all users is also available for managed deployment. Use one or the
other, not both.

On first launch, shush helps you create a vault and import passwords from your browser. The default
vault is stored in `%APPDATA%\com.shush.vault` and is kept when you uninstall, unless you choose to
delete it.

> [!IMPORTANT]
> Nobody can reset your master password. If you forget it, the vault cannot be opened.

### Verify your download

Save `SHA256SUMS.txt` from the same release next to the installer, then run this in PowerShell from
that folder. It must print `True`:

```powershell
$f = 'shush_x64-setup.exe'   # the exact name of the file you downloaded
$sum = (Select-String "  $([regex]::Escape($f))$" .\SHA256SUMS.txt).Line.Split(' ')[0]
(Get-FileHash .\$f -Algorithm SHA256).Hash -eq $sum
```

This detects a damaged or swapped download, but not a compromised release page, because the checksum
file is published in the same place. To also confirm that the file was built by this repository's
release workflow, use the [GitHub CLI](https://cli.github.com), replacing `<tag>` with the release
tag (for example `v0.3.0`):

```powershell
gh release verify-asset <tag> .\shush_x64-setup.exe -R kash-talel/shush
gh attestation verify .\shush_x64-setup.exe -R kash-talel/shush --signer-workflow kash-talel/shush/.github/workflows/release.yml
```

## Keyboard shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+Alt+Space` | Open Quick search from any app |
| `Ctrl+N` | New login |
| `Ctrl+F` | Search the vault |
| `Ctrl+L` | Lock |
| `Ctrl+Shift+L` | Lock and end the Windows Hello session |

In Quick search:

| Shortcut | Action |
|---|---|
| `Enter` | Copy the password |
| `Ctrl+Enter` | Copy the username |
| `Alt+Enter` | Copy the 2FA code |
| `Ctrl+Shift+Enter` | Fill the login in a paired browser |
| `Esc` | Close |

Closing the main window keeps shush running in the tray.

## Browser extension

The extension fills logins on sites whose address matches the one saved in the vault, and can offer
to save new ones. It talks only to the shush app on the same computer. Every new login waits for your
approval in shush.

Until it is published, you can load it in developer mode. It has been tested end to end in Edge.

1. Clone or download this repository.
2. In Edge or Chrome, open the extensions page, turn on **Developer mode**, choose **Load unpacked**
   and select the `extension` folder.
3. In shush, open **Backup & import**. Under **Pair browser**, allow browsers to talk to shush and
   choose **Show pairing code**.
4. Click the shush icon in the browser toolbar and enter the code within two minutes.

## Security model

The Rust core does all encryption and file access. The window is treated as untrusted: it receives a
saved password only when you reveal it, and it never receives a saved 2FA secret.

| Area | Design |
|---|---|
| Key derivation | Argon2id with 64 MiB of memory, 3 passes and 4 lanes by default, and a random salt per vault |
| Encryption | AES-256-GCM by default, or XChaCha20-Poly1305 |
| Tampering | Changes to the header or to your encrypted data are detected, and the file is refused |
| Saving | Each save is written to a new file and checked before it replaces the old one, which is kept as `.bak` |
| Locking | Locks on `Win+L`, sign-out, remote disconnect, sleep, display off and 15 minutes without input, and wipes the keys from memory |
| Clipboard | Copied secrets stay out of Windows clipboard history and cloud clipboard, and are cleared after 30 seconds |
| Screen capture | shush windows are excluded from screenshots and recordings |
| Network | Off by default. If you turn it on, shush can check for signed updates and pair devices on your local network |

### What shush does not protect against

- **Malware running under your Windows account.** It can record your master password or read an
  unlocked vault.
- **Traces in memory.** Passwords you type or reveal pass through the WebView2 browser engine, which
  shush cannot wipe. Hibernation files may also hold data from an unlocked session.
- **Old copies.** After you change your master password, earlier backups still open with the old one.
- **Limits of the duress password.** Someone who compares several older copies of the vault file may
  be able to tell that a second vault exists.

The [security design](docs/spec/security-model.md) and [file format](docs/FORMAT.md) documents cover
the details. To report a vulnerability, follow the [security policy](SECURITY.md) and do not open a
public issue.

## Build from source

You need Windows 10 or 11, [Rust](https://rustup.rs) 1.90 or later, [Node.js](https://nodejs.org) 22
and WebView2, which is included in Windows 11.

```powershell
git clone https://github.com/kash-talel/shush
cd shush
npm ci --prefix src
npx --prefix src tauri dev
```

To build the app without an installer:

```powershell
npx --prefix src tauri build --no-bundle
```

The result is `src-tauri\target\release\shush.exe`. If you build with the GNU toolchain, keep
`WebView2Loader.dll` from the same folder next to it.

### Project layout

| Path | Contents |
|---|---|
| `src-tauri/` | Rust core: encryption, vault, Windows integration, updates, sync and the browser bridge |
| `src/` | User interface, built with Svelte 5 and Tailwind CSS 4 |
| `extension/` | Browser extension |
| `docs/` | User guide, specifications, roadmap and end-to-end tests |
| `site/` | Website |

## Contributing

Bug reports and pull requests are welcome. Pull request titles follow
[Conventional Commits](https://www.conventionalcommits.org). Run these checks first, since CI
requires them:

```powershell
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml --lib
npm run --prefix src check
npm run --prefix src build
```

Interface changes are also tested against the running app. See the [testing guide](docs/testing/README.md).

## License

[MIT](LICENSE)
