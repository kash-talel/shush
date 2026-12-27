// Typed wrappers around Tauri `invoke()` commands.
//
// Security rule (see issue #6 / #20): commands must never return the whole
// decrypted vault or raw secrets to the WebView. Secrets are acted on in Rust
// (clipboard / auto-type) and only redacted views cross the IPC boundary.
import { invoke } from "@tauri-apps/api/core";

export interface CipherInfo {
  id: number;
  name: string;
}

export interface KdfParams {
  mem_kib: number;
  iterations: number;
  parallelism: number;
}

export interface AppInfo {
  version: string;
  default_cipher: CipherInfo;
  supported_ciphers: CipherInfo[];
  default_kdf: KdfParams;
  min_password_chars: number;
  /** Global Spotlight hotkey, or null if another app already owns it. */
  spotlight_hotkey: string | null;
}

export interface VaultStatus {
  /** Registry id; null on first run before any vault exists. */
  id: string | null;
  name: string | null;
  color: VaultColor;
  path: string;
  exists: boolean;
  unlocked: boolean;
  read_only: boolean;
  keyfile_required: boolean | null;
  /** The file is format v4 and uses a keyfile, so a recovery code may stand in for it (issue #243). */
  recovery_available: boolean;
  /** Header format version; 4 carries the recovery envelope. */
  format_version: number | null;
  cipher: CipherInfo | null;
  kdf: KdfParams | null;
  error: CmdError | null;
  hide_names: boolean;
  can_delete: boolean;
  /** Probable cloud-sync conflicted copies next to the vault (file names). */
  conflicted_copies: string[];
  /** Stale `.tmp` left by an interrupted save, while the vault itself is intact. */
  stale_tmp: string | null;
  /** Damaged files a recovery from the backup set aside (`.corrupt-*`). */
  quarantined: string[];
  /** The vault file is damaged but its backup is readable. */
  can_recover: boolean;
}

/** Counts only: item contents never cross the IPC boundary here. */
export interface VaultSummary {
  path: string;
  cipher: CipherInfo;
  kdf: KdfParams;
  keyfile_required: boolean;
  item_count: number;
  folder_count: number;
  read_only: boolean;
}

export interface KeyfileInfo {
  file_name: string;
  size_bytes: number;
  /** True for a shush-generated, checksum-verified keyfile. */
  generated: boolean;
}

export type KeyfileChoice =
  | { mode: "none" }
  | { mode: "existing"; path: string }
  | { mode: "generate"; path: string };

/** Error shape returned by every Rust command. Never contains secrets. */
export interface CmdError {
  code: string;
  message: string;
}

/** Normalises anything thrown by `invoke` into a {@link CmdError}. */
export function toCmdError(e: unknown): CmdError {
  if (e && typeof e === "object" && "code" in e && "message" in e) {
    return { code: String(e.code), message: String(e.message) };
  }
  return { code: "INTERNAL", message: String(e) };
}

export const appInfo = () => invoke<AppInfo>("app_info");
export const vaultStatus = () => invoke<VaultStatus>("vault_status");
export const discardVaultSibling = (file: string) =>
  invoke<void>("discard_vault_sibling", { file });
export const inspectKeyfile = (path: string) => invoke<KeyfileInfo>("inspect_keyfile", { path });
/** The new vault, plus the recovery code when one was asked for (shown once, never stored). */
export type CreateResult = VaultSummary & { recovery_code: string | null };

export const createVault = (
  password: string,
  keyfile: KeyfileChoice,
  cipherId: number,
  target: NewVaultTarget | null = null,
  recoveryCode = false,
) => invokeWithSecrets<CreateResult>("create_vault", { keyfile, cipherId, target, recoveryCode }, [password]);

/**
 * Binary framing for commands that carry passwords (issue #115), all lengths u32 LE:
 * [meta length][meta JSON, no secrets][secret length][secret UTF-8] repeated per secret.
 *
 * Sent as a raw byte array so Tauri hands the backend `InvokeBody::Raw`, which it copies to
 * locked memory and wipes at once, instead of a JSON string that lingers on the heap.
 */
export function encodeSecretFrame(meta: unknown, secrets: string[]): Uint8Array {
  const enc = new TextEncoder();
  const m = enc.encode(JSON.stringify(meta));
  const s = secrets.map((x) => enc.encode(x));
  const buf = new Uint8Array(4 + m.length + s.reduce((n, x) => n + 4 + x.length, 0));
  const view = new DataView(buf.buffer);
  let off = 0;
  view.setUint32(off, m.length, true);
  buf.set(m, (off += 4));
  off += m.length;
  for (const x of s) {
    view.setUint32(off, x.length, true);
    buf.set(x, (off += 4));
    off += x.length;
    x.fill(0);
  }
  return buf;
}

/** Invokes `cmd` with a secret frame and zeroes the frame once the call settles. */
async function invokeWithSecrets<T>(cmd: string, meta: unknown, secrets: string[]): Promise<T> {
  const frame = encodeSecretFrame(meta, secrets);
  try {
    return await invoke<T>(cmd, frame);
  } finally {
    frame.fill(0);
  }
}

/**
 * Binary framing for unlock payload:
 * Byte 0: flags (bit 0 = has vaultId, bit 1 = has keyfilePath)
 * [vaultId length: u16 LE][vaultId UTF-8] (if bit 0 set)
 * [keyfilePath length: u16 LE][keyfilePath UTF-8] (if bit 1 set)
 * [password UTF-8]
 *
 * Sent as a raw byte array (Uint8Array) so Tauri receives `InvokeBody::Raw`
 * and wipes the IPC buffer immediately without intermediate JSON String copies (issue #59).
 */
export function encodeUnlockPayload(
  password: string,
  keyfilePath: string | null,
  vaultId: string | null,
): Uint8Array {
  const enc = new TextEncoder();
  const pw = enc.encode(password);
  const kf = keyfilePath ? enc.encode(keyfilePath) : null;
  const id = vaultId ? enc.encode(vaultId) : null;

  let flags = 0;
  let len = 1;
  if (id) {
    flags |= 1;
    len += 2 + id.length;
  }
  if (kf) {
    flags |= 2;
    len += 2 + kf.length;
  }
  len += pw.length;

  const buf = new Uint8Array(len);
  let off = 0;
  buf[off++] = flags;
  const view = new DataView(buf.buffer);
  if (id) {
    view.setUint16(off, id.length, true);
    off += 2;
    buf.set(id, off);
    off += id.length;
  }
  if (kf) {
    view.setUint16(off, kf.length, true);
    off += 2;
    buf.set(kf, off);
    off += kf.length;
  }
  buf.set(pw, off);
  return buf;
}

export const unlock = (password: string, keyfilePath: string | null, vaultId: string | null) =>
  invoke<VaultSummary>("unlock", encodeUnlockPayload(password, keyfilePath, vaultId));
/**
 * Unlocks with the master password and a recovery code instead of the keyfile (issue #243).
 * Both travel as secrets (issue #115). A malformed code fails with `RECOVERY_CODE_INVALID`
 * before any key derivation; anything else wrong is `WRONG_CREDENTIALS`.
 */
export const unlockWithRecovery = (password: string, recoveryCode: string, vaultId: string | null) =>
  invokeWithSecrets<VaultSummary>("unlock_with_recovery", { vaultId }, [password, recoveryCode]);
/** Reloads the active vault from disk without locking (issue #49).
 *  `keepOrphans` keeps unreferenced attachment files (reload after a sync, issue #113). */
export const reloadVault = (password?: string, keyfilePath?: string, keepOrphans = false) =>
  invokeWithSecrets<VaultSummary>(
    "reload_vault",
    { hasPassword: password !== undefined, keyfilePath: keyfilePath ?? null, keepOrphans },
    [password ?? ""],
  );

// ---- Vault list (switch / add / delete) -------------------------------------

export type VaultColor = "crimson" | "amber" | "teal" | "cobalt" | "violet" | "chrome";

/** One vault on the unlock screen's shelf. No secrets. */
export interface VaultCard {
  id: string;
  name: string;
  path: string;
  color: VaultColor;
  is_default: boolean;
  selected: boolean;
  exists: boolean;
  keyfile_required: boolean | null;
  error: CmdError | null;
  can_delete: boolean;
  can_recover: boolean;
}

export interface VaultList {
  vaults: VaultCard[];
  colors: VaultColor[];
  max_name_chars: number;
  hide_names: boolean;
  /** The default vault file exists but is hidden from the shelf. */
  default_hidden: boolean;
}

/** Where and under which name to create an additional vault. */
export interface NewVaultTarget {
  path: string;
  name: string;
  color: VaultColor | null;
}

export const listVaults = () => invoke<VaultList>("list_vaults");
export const selectVault = (id: string) => invoke<VaultStatus>("select_vault", { id });
/** Returns the final path (".shush" added when missing). */
export const checkNewVault = (path: string, name: string) => invoke<string>("check_new_vault", { path, name });
export const addExistingVault = (path: string, name: string, color: VaultColor | null) =>
  invoke<VaultStatus>("add_existing_vault", { path, name, color });
export const restoreDefaultVault = () => invoke<VaultStatus>("restore_default_vault");
export const updateVault = (id: string, name: string, color: VaultColor) =>
  invoke<void>("update_vault", { id, name, color });
export const forgetVault = (id: string) => invoke<void>("forget_vault", { id });
export const setHideVaultNames = (hide: boolean) =>
  invoke<VaultStatus>("set_hide_vault_names", { hide });
export const deleteVault = (id: string, password: string, keyfilePath: string | null, confirmName: string) =>
  invokeWithSecrets<void>("delete_vault", { id, keyfilePath, confirmName }, [password]);
export const recoverVaultFromBackup = (id: string, password: string, keyfilePath: string | null) =>
  invokeWithSecrets<void>("recover_vault_from_backup", { id, keyfilePath }, [password]);
export const showInExplorer = (id: string) => invoke<void>("show_in_explorer", { id });
export const lock = () => invoke<void>("lock");
/** Locks and wipes the Windows Hello session: the next unlock needs the password. */
export const lockAndForget = () => invoke<void>("lock_and_forget");

/** Windows Hello quick unlock (docs/spec/windows-hello.md). */
export interface HelloStatus {
  /** Hello can be used on this PC; false hides the setting. */
  supported: boolean;
  /** For the open vault; null while locked. */
  enabled: boolean | null;
  max_hours: number | null;
  /** A session is armed for the selected vault: show the unlock button. */
  armed: boolean;
  seconds_left: number | null;
}
export const helloStatus = () => invoke<HelloStatus>("hello_status");
export const helloSetEnabled = (enabled: boolean) => invoke<void>("hello_set_enabled", { enabled });
export const helloSetMaxHours = (hours: number) => invoke<void>("hello_set_max_hours", { hours });
export const helloUnlock = (vaultId: string | null) =>
  invoke<VaultSummary>("hello_unlock", { vaultId });
/** `5h 12m` / `42m`, as the unlock screen shows it. */
export function formatHelloLeft(seconds: number): string {
  const m = Math.max(0, Math.floor(seconds / 60));
  const h = Math.floor(m / 60);
  return h > 0 ? `${h}h ${m % 60}m` : `${m}m`;
}
export const showSpotlight = () => invoke<void>("show_spotlight");

/** Why the backend locked the vault on its own (session / power / idle / tray). */
export type AutoLockReason =
  | "session_locked"
  | "logoff"
  | "disconnected"
  | "suspend"
  | "display_off"
  | "idle"
  | "tray"
  | "update"
  | "update_failed";

export const AUTO_LOCK_EVENT = "vault-auto-locked";

export function describeAutoLock(r: AutoLockReason): string {
  switch (r) {
    case "session_locked":
      return "Windows was locked";
    case "logoff":
      return "you signed out of Windows";
    case "disconnected":
      return "the session was disconnected";
    case "suspend":
      return "the PC went to sleep";
    case "display_off":
      return "the display turned off";
    case "idle":
      return "of inactivity";
    case "tray":
      return "it was locked from the tray";
    case "update":
      return "an update is being installed";
    case "update_failed":
      return "the update installer could not start (see Settings, Updates)";
  }
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}

export function formatKdf(k: KdfParams): string {
  return `ARGON2ID ${Math.round(k.mem_kib / 1024)}M/t${k.iterations}/p${k.parallelism}`;
}

/** Splits a path into [directory-with-separator, file name] for middle truncation. */
export function splitPath(p: string): [string, string] {
  const i = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/"));
  return [p.slice(0, i + 1), p.slice(i + 1)];
}

// ---- Items (Phase 4) --------------------------------------------------------

export type ItemKind = "login" | "secure_note";
export type SecretField = "password" | "username" | "totp";

/** List row. Never contains passwords or TOTP secrets. */
export interface ItemSummary {
  id: string;
  kind: ItemKind;
  title: string;
  subtitle: string;
  host: string;
  favorite: boolean;
  folder_id: string | null;
  has_totp: boolean;
  updated_at: string;
}

/** Detail view. Never contains the password or TOTP secret. */
export interface ItemDetail {
  id: string;
  kind: ItemKind;
  title: string;
  username: string;
  url: string;
  notes: string;
  content: string;
  tags: string[];
  folder_id: string | null;
  favorite: boolean;
  has_password: boolean;
  has_totp: boolean;
  history_count: number;
  match_subdomains: boolean;
  attachments: AttachmentInfo[];
  created_at: string;
  updated_at: string;
}

export interface AttachmentInfo {
  id: string;
  filename: string;
  mime_type: string;
  size_bytes: number;
  created_at: string;
}

/** Editor payload. `password` / `totp`: `null` = keep current, "" = clear. */
export interface ItemDraft {
  title: string;
  username: string;
  password: string | null;
  url: string;
  totp: string | null;
  notes: string;
  content: string;
  favorite: boolean;
  tags: string[];
  folder_id: string | null;
  /** Browser bridge also matches subdomains of the URL. */
  match_subdomains?: boolean;
}

export interface TotpCode {
  code: string;
  period: number;
  remaining: number;
}

export interface GeneratorOptions {
  length: number;
  lower: boolean;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
  exclude_ambiguous: boolean;
}

export const listItems = () => invoke<ItemSummary[]>("list_items");
export const getItem = (id: string) => invoke<ItemDetail>("get_item", { id });
export const createItem = (kind: ItemKind, draft: ItemDraft) => invoke<ItemDetail>("create_item", { kind, draft });
export const updateItem = (id: string, draft: ItemDraft) => invoke<ItemDetail>("update_item", { id, draft });
export const deleteItem = (id: string) => invoke<void>("delete_item", { id });
/** Erases a login's archived passwords (issue #19); resolves to the updated item. */
export const purgeHistory = (id: string) => invoke<ItemDetail>("purge_history", { id });
export const setFavorite = (id: string, favorite: boolean) => invoke<void>("set_favorite", { id, favorite });
/** Copies in Rust (history/cloud-excluded); resolves to seconds until auto-clear. */
export const copyField = (id: string, field: SecretField) => invoke<number>("copy_field", { id, field });
export const revealPassword = (id: string) => invoke<string>("reveal_password", { id });
export const totpCode = (id: string) => invoke<TotpCode>("totp_code", { id });
export const generatePassword = (options: GeneratorOptions) =>
  invoke<{ password: string; entropy_bits: number }>("generate_password", { options });

// ---- Backup / import (Phase 6) ------------------------------------------------

export type BackupCredentials =
  | { mode: "same_as_vault" }
  | { mode: "dedicated"; password: string; keyfile_path: string | null };

export interface BackupInfo {
  keyfile_required: boolean;
  cipher: CipherInfo;
}

/** Counts only: what an import would do. */
export interface ImportPreview {
  exported_at: string;
  total: number;
  new_items: number;
  identical: number;
  conflicts: number;
  /** Items deleted from this vault since; a merge does not bring them back. */
  deleted_locally: number;
}

export type ImportMode = "merge" | "replace";

export const exportBackup = (path: string, credentials: BackupCredentials) => {
  // The dedicated password travels as the frame's secret, never in the JSON metadata.
  if (credentials.mode === "same_as_vault") {
    return invokeWithSecrets<number>("export_backup", { path, credentials }, [""]);
  }
  const { password, ...rest } = credentials;
  return invokeWithSecrets<number>("export_backup", { path, credentials: rest }, [password]);
};
export const inspectBackup = (path: string) => invoke<BackupInfo>("inspect_backup", { path });
export const previewImport = (path: string, password: string, keyfilePath: string | null) =>
  invokeWithSecrets<ImportPreview>("preview_import", { path, keyfilePath }, [password]);
export const applyImport = (path: string, password: string, keyfilePath: string | null, mode: ImportMode) =>
  invokeWithSecrets<number>("apply_import", { path, keyfilePath, mode }, [password]);

// ---- CSV migration (Phase 6b) -------------------------------------------------

export type CsvFormat = "chromium" | "firefox" | "bitwarden" | "one_password" | "kee_pass" | "kee_pass_xc" | "generic";

export interface CsvSummary {
  format: CsvFormat | null;
  total: number;
  new_items: number;
  identical: number;
  conflicts: number;
  deleted_locally: number;
  skipped: number;
  invalid_totp: number;
}

export const CSV_FORMAT_LABEL: Record<CsvFormat, string> = {
  chromium: "Chrome / Edge / Brave",
  firefox: "Firefox",
  bitwarden: "Bitwarden",
  one_password: "1Password",
  kee_pass: "KeePass",
  kee_pass_xc: "KeePassXC",
  generic: "Generic CSV",
};

export const previewCsv = (path: string, readdDeleted = false) =>
  invoke<CsvSummary>("preview_csv", { path, readdDeleted });
export const importCsv = (path: string, readdDeleted = false) =>
  invoke<CsvSummary>("import_csv", { path, readdDeleted });
export const shredCsv = (path: string) => invoke<void>("shred_csv", { path });

// ---- Onboarding (Phase 7a) ------------------------------------------------------

export interface Browser {
  id: string;
  name: string;
  export_url: string;
  steps: string;
}

/** Browsers whose profile folder exists. Their password stores are never read. */
export const detectBrowsers = () => invoke<Browser[]>("detect_browsers");

// ---- Folders (Phase 4b) ---------------------------------------------------------

export interface FolderInfo {
  id: string;
  name: string;
  item_count: number;
}

export const listFolders = () => invoke<FolderInfo[]>("list_folders");
export const createFolder = (name: string) => invoke<string>("create_folder", { name });
export const renameFolder = (id: string, name: string) => invoke<void>("rename_folder", { id, name });
/** Items in the folder are kept (moved to "no folder"); resolves to how many moved. */
export const deleteFolder = (id: string) => invoke<number>("delete_folder", { id });

// ---- Attachments (Phase 4c) -------------------------------------------------------

export const addAttachment = (itemId: string, path: string) => invoke<ItemDetail>("add_attachment", { itemId, path });
/** Writes the decrypted file to `dest` (an explicit, user-chosen export). */
export const saveAttachment = (attachmentId: string, dest: string) =>
  invoke<void>("save_attachment", { attachmentId, dest });
export const deleteAttachment = (itemId: string, attachmentId: string) =>
  invoke<ItemDetail>("delete_attachment", { itemId, attachmentId });

// ---- duress vault (issue #8) ----------------------------------------------------

/** Whether the unlocked vault has a duress password. A decoy always reports false. */
export const duressStatus = () => invoke<boolean>("duress_status");
/** Seals an empty decoy vault under `password`, replacing any previous decoy. */
export const setDuressPassword = (
  currentPassword: string,
  password: string,
  keyfilePath: string | null,
) => invokeWithSecrets<void>("set_duress_password", { keyfilePath }, [currentPassword, password]);
/** True when the password and the keyfile copy open the currently unlocked slot (issue #220). */
export const verifyKeyfileBackup = (password: string, keyfilePath: string) =>
  invokeWithSecrets<boolean>("verify_keyfile_backup", { keyfilePath }, [password]);
/** Whether the vault file lies in a known cloud-sync folder (version history risk). */
export const vaultInSyncFolder = () => invoke<boolean>("vault_in_sync_folder");
/** Destroys the decoy vault. */
export const clearDuressPassword = () => invoke<void>("clear_duress_password");

// ---- rekey (issue #149) ---------------------------------------------------------

export interface RekeyRequest {
  /** Keyfile the vault needs today, if any. */
  currentKeyfilePath: string | null;
  /** Keyfile after the change: `none` removes it, `existing` keeps or replaces it. */
  newKeyfile: KeyfileChoice;
  cipherId: number;
  kdf: KdfParams;
  /** Also delete `vault.shush.bak` and any `vault.shush.v<N>.bak`, which hold the vault under the old credentials. */
  deleteBak: boolean;
  /**
   * What happens to the recovery envelope (issue #243): `none` removes any recovery code,
   * `keep` carries the current code over (pass it as `currentRecoveryCode`), `new` issues one.
   */
  recovery: RecoveryAction;
  /**
   * The keyfile is lost (issue #336): the current recovery code, passed as `currentRecoveryCode`,
   * stands in for it. Leave `currentKeyfilePath` null.
   */
  currentViaRecovery?: boolean;
}

export type RecoveryAction = "none" | "keep" | "new";

export interface RekeyResult {
  summary: VaultSummary;
  /** Old backup copies that could not be deleted and still open with the old credentials. */
  undeleted_copies: string[];
  /** A newly issued recovery code: show it once, then drop it. */
  recovery_code: string | null;
}

/** Changes password, keyfile, cipher or KDF; an empty `newPassword` keeps the current one. */
export const rekeyVault = (
  currentPassword: string,
  newPassword: string,
  req: RekeyRequest,
  currentRecoveryCode = "",
) => invokeWithSecrets<RekeyResult>("rekey_vault", req, [currentPassword, newPassword, currentRecoveryCode]);

// ---- browser bridge (issue #52) -------------------------------------------------

export interface BridgePairing {
  code: string;
  seconds_left: number;
}
export interface BridgeConfirm {
  ticket: number;
  pair_id: string;
  origin: string;
  title: string;
  username: string;
  seconds_left: number;
}

export interface BridgeInfo {
  /** Whether the native-messaging pipe is being served. */
  serving: boolean;
  /** Plain-words reason when it is not (e.g. the pipe name is squatted). */
  warning: string | null;
  /** `last_used_at` is when a login was last filled (RFC 3339); `paused` = held by the bulk-fill throttle. */
  pairings: {
    id: string;
    last_used_at: string | null;
    paused: boolean;
    ask_before_fill: boolean;
    /** Unread notice: a login released while shush had been idle. */
    idle_release_at: string | null;
  }[];
  /** Fills waiting for the user (pairings that ask before every fill). */
  confirms: BridgeConfirm[];
  /** Saves offered by the extension; passwords never reach the UI. */
  pending: { origin: string; username: string }[];
  code: BridgePairing | null;
}
export const bridgeState = () => invoke<BridgeInfo>("bridge_state");
export const bridgeStartPairing = () => invoke<BridgePairing>("bridge_start_pairing");
export const bridgeCancelPairing = () => invoke<void>("bridge_cancel_pairing");
export const bridgeRevoke = (id: string) => invoke<void>("bridge_revoke", { id });
/** Confirms a pairing paused by the bulk-fill throttle may fill again. */
export const bridgeResumePairing = (id: string) => invoke<void>("bridge_resume_pairing", { id });
/** Writes the pending save into the vault (new login, or password update). */
export const bridgeSetAskBeforeFill = (id: string, ask: boolean) =>
  invoke<void>("bridge_set_ask_before_fill", { id, ask });
export const bridgeAnswerConfirm = (ticket: number, allow: boolean) =>
  invoke<void>("bridge_answer_confirm", { ticket, allow });
export const bridgeDismissIdleNotice = (id: string) => invoke<void>("bridge_dismiss_idle_notice", { id });
/** The bridge has a new confirmation or idle notice to show. */
export const BRIDGE_ATTENTION_EVENT = "bridge-attention";
export const bridgeApproveSave = (origin: string, username: string) =>
  invoke<string>("bridge_approve_save", { origin, username });
export const bridgeRejectSave = (origin: string, username: string) =>
  invoke<void>("bridge_reject_save", { origin, username });

/** Why Quick search auto-type did or did not fill (issue #155). */
export type AutotypeResult =
  | "filled"
  | "not_paired"
  | "paused"
  | "mismatch"
  | "refused"
  | "locked"
  | "no_extension";
/**
 * Asks the paired extension to fill this login into the browser's active tab.
 * The extension reports the tab origin and shush checks it; nothing is typed
 * by shush itself.
 */
export const bridgeAutotype = (id: string) => invoke<AutotypeResult>("bridge_autotype", { id });

// ---- browser support registration (issue #53) -----------------------------------

export interface BrowserSupport {
  /** Chrome, Edge and Firefox are all registered. */
  enabled: boolean;
  browsers: string[];
  /** `shush-host.exe` sits next to the app. */
  host_found: boolean;
}
export const browserSupportStatus = () => invoke<BrowserSupport>("browser_support_status");
/** Writes or removes the per-user (HKCU) native-messaging registration. */
export const setBrowserSupport = (enabled: boolean) =>
  invoke<BrowserSupport>("set_browser_support", { enabled });

/** Air-gapped mode (issue #157). While `air_gapped`, nothing may open a network socket. */
export interface NetworkStatus {
  air_gapped: boolean;
  /** False in a build made without the `network` cargo feature. */
  available: boolean;
}
export const networkStatus = () => invoke<NetworkStatus>("network_status");
export const setAirGapped = (enabled: boolean) => invoke<NetworkStatus>("set_air_gapped", { enabled });
/** Window event fired after the air-gapped switch changes, so dependent cards refresh. */
export const NETWORK_CHANGED_EVENT = "shush:network-changed";

/** LAN sync pairing (issue #156, docs/spec/lan-sync.md). */
export interface SyncPeer {
  /** Fingerprint, `XXXX-XXXX-XXXX-XXXX`. */
  id: string;
  name: string;
  paired_at: string;
  last_sync_at: string | null;
  last_address: string | null;
}
export interface SyncWindow {
  /** `XXXX-XXXX`, only while open. */
  code: string | null;
  addresses: string[];
  advertised: boolean;
  seconds_left: number;
  failures: number;
  state: "open" | "paired" | "too_many_failures" | "expired" | "cancelled" | "failed";
  peer_name: string | null;
  peer_fingerprint: string | null;
  error: string | null;
}
export interface SyncStatus {
  available: boolean;
  air_gapped: boolean;
  read_only: boolean;
  fingerprint: string | null;
  advertise: boolean;
  device_name: string;
  peers: SyncPeer[];
  window: SyncWindow | null;
}
export interface SyncFound {
  instance: string;
  address: string;
}
export const syncStatus = () => invoke<SyncStatus>("sync_status");
/** `acceptPublic`: the user confirmed the Public-network warning; the window is still never advertised (#229). */
export const syncStartPairing = (acceptPublic = false) =>
  invoke<SyncStatus>("sync_start_pairing", { acceptPublic });
export const syncCancelPairing = () => invoke<void>("sync_cancel_pairing");
export const syncJoin = (address: string, code: string) =>
  invoke<{ name: string; fingerprint: string }>("sync_join", { address, code });
export const syncDiscover = () => invoke<SyncFound[]>("sync_discover");
export const syncForget = (id: string) => invoke<SyncStatus>("sync_forget", { id });
export const syncResetIdentity = () => invoke<SyncStatus>("sync_reset_identity");
export const syncSetAdvertise = (enabled: boolean) => invoke<SyncStatus>("sync_set_advertise", { enabled });

/** Update checks (issue #78). Download and install happen only when the user clicks (#197). */
export type UpdateMode = "off" | "notify" | "download_then_ask";
/** How this copy was installed (#198); only "installer" may update itself. */
export type InstallKind = "installer" | "managed" | "hand_copied" | "unknown";
export type UpdateState =
  | { state: "unchecked" }
  | { state: "up_to_date"; verified_until: number }
  | { state: "available"; version: string; security: boolean; below_min_supported: boolean; changes_vault_format: boolean }
  | { state: "stale" }
  | { state: "failed"; code: string; message: string };
export interface UpdateInfo {
  mode: UpdateMode;
  /** True while air-gapped: no check can run. */
  air_gapped: boolean;
  status: UpdateState;
  /** Unix seconds of the last check. */
  checked_at: number | null;
  installed: string;
  /** Version of a downloaded and verified installer, ready to install. */
  staged: string | null;
  /** Warnings of the staged release itself (null when nothing is staged). */
  staged_notes: { security: boolean; below_min_supported: boolean; changes_vault_format: boolean } | null;
  /** True while a download runs. */
  downloading: boolean;
  install_kind: InstallKind;
  /** False for managed, hand-copied and unknown installs: they never download or install. */
  can_self_update: boolean;
}
export const updateStatus = () => invoke<UpdateInfo>("update_status");
export const setUpdateMode = (mode: UpdateMode) => invoke<UpdateInfo>("set_update_mode", { mode });
export const checkForUpdate = () => invoke<UpdateInfo>("check_for_update");
/** Downloads and verifies `version` (the one the user agreed to). Installs nothing. */
export const downloadUpdate = (version: string) => invoke<UpdateInfo>("download_update", { version });
/** Verifies an offline `.shushupdate` file (no network) and stages it; installs nothing. */
export const stageUpdateFile = (path: string) => invoke<UpdateInfo>("stage_update_file", { path });
/** Locks the vault, starts the verified installer and quits; shush relaunches locked. */
export const installUpdate = (version: string) => invoke<void>("install_update", { version });
