<script lang="ts">
  import { KeyRound, LoaderCircle, TriangleAlert } from "@lucide/svelte";
  import PasswordField from "./PasswordField.svelte";
  import KeyfileAttach from "./KeyfileAttach.svelte";
  import RecoveryCodeShow from "./RecoveryCodeShow.svelte";
  import {
    appInfo,
    duressStatus,
    rekeyVault,
    toCmdError,
    vaultStatus,
    type CipherInfo,
    type CmdError,
    type KdfParams,
    type KeyfileInfo,
    type RecoveryAction,
    type VaultSummary,
  } from "../tauri-bridge";

  // Change credentials (issue #149): new password, keyfile add / remove, cipher, KDF cost.
  // Rust re-derives the current credentials, draws a new salt and re-seals the vault and
  // every attachment. Refused while a duress password is set.
  type KeyfileMode = "keep" | "remove" | "replace";
  let { onchanged }: { onchanged: (summary: VaultSummary) => void } = $props();

  let ciphers = $state<CipherInfo[]>([]);
  let keyfileRequired = $state(false);
  let duress = $state(false);
  let current = $state("");
  let currentKeyfile = $state<{ path: string; info: KeyfileInfo } | null>(null);
  let password = $state("");
  let confirm = $state("");
  let keyfileMode = $state<KeyfileMode>("keep");
  let newKeyfile = $state<{ path: string; info: KeyfileInfo } | null>(null);
  let cipherId = $state(1);
  let kdf = $state<KdfParams>({ mem_kib: 65536, iterations: 3, parallelism: 4 });
  let deleteBak = $state(true);
  // Recovery code (issue #243). The session holds neither the code nor the keyfile digest, so
  // every change says what happens to it: remove, carry the current one over, or issue a new one.
  // No default: a preselected "none" would silently remove an existing code.
  let recovery = $state<RecoveryAction | null>(null);
  let carriedCode = $state("");
  // The keyfile is lost: the recovery code stands in for it (issue #336).
  let lostKeyfile = $state(false);
  let formatVersion = $state<number | null>(null);
  // Held only while the one-time code screen is up.
  let issuedCode = $state<string | null>(null);
  let busy = $state(false);
  let armed = $state(false);
  let result = $state<string | null>(null);
  let undeleted = $state<string[]>([]);
  let error = $state<CmdError | null>(null);

  async function load() {
    try {
      const [info, status, d] = await Promise.all([appInfo(), vaultStatus(), duressStatus()]);
      ciphers = info.supported_ciphers;
      keyfileRequired = status.keyfile_required ?? false;
      cipherId = status.cipher?.id ?? info.default_cipher.id;
      kdf = status.kdf ?? info.default_kdf;
      formatVersion = status.format_version;
      duress = d;
    } catch (e) {
      error = toCmdError(e);
    }
  }
  load();

  // Keeping the keyfile means sending the same file again.
  const newKeyfilePath = $derived(
    keyfileMode === "replace" ? (newKeyfile?.path ?? null) : keyfileMode === "keep" && keyfileRequired ? (currentKeyfile?.path ?? null) : null,
  );
  // Only a v4 keyfile vault can have a recovery code, to carry over or to stand in for the keyfile.
  const canKeep = $derived((formatVersion ?? 0) >= 4 && keyfileRequired);
  // Losing the keyfile means "keep the keyfile" has no file to send: replace or remove it instead.
  const viaRecovery = $derived(lostKeyfile && canKeep);
  const keyfileOk = $derived(
    (!keyfileRequired || viaRecovery || currentKeyfile !== null) && (keyfileMode !== "replace" || newKeyfile !== null),
  );
  // Only a vault that keeps or gains a keyfile has a keyfile factor to recover.
  const willHaveKeyfile = $derived(keyfileMode === "replace" || (keyfileRequired && keyfileMode === "keep"));
  const effectiveRecovery = $derived<RecoveryAction | null>(willHaveKeyfile ? recovery : "none");
  // The one code field serves both "stand in for the keyfile" and "carry the code over".
  const needsCode = $derived(viaRecovery || effectiveRecovery === "keep");
  const canApply = $derived(
    current.length > 0 &&
      password === confirm &&
      keyfileOk &&
      effectiveRecovery !== null &&
      (!needsCode || (canKeep && carriedCode.trim().length > 0)) &&
      !(viaRecovery && keyfileMode === "keep") &&
      (!(keyfileRequired && keyfileMode === "remove") || password.length >= 8),
  );

  function reset() {
    armed = false;
    result = null;
    // `undeleted` stays until the next rekey starts: the user needs the
    // paths while they go and delete the files (issue #331).
  }

  async function apply() {
    if (!canApply || effectiveRecovery === null) return;
    if (!armed) {
      // The duress card beside this one may have changed it since mount.
      try {
        duress = await duressStatus();
      } catch (e) {
        error = toCmdError(e);
        return;
      }
      if (duress) return;
      armed = true;
      return;
    }
    busy = true;
    error = null;
    result = null;
    undeleted = [];
    try {
      const done = await rekeyVault(current, password, {
        currentKeyfilePath: keyfileRequired && !viaRecovery ? (currentKeyfile?.path ?? null) : null,
        newKeyfile: newKeyfilePath ? { mode: "existing", path: newKeyfilePath } : { mode: "none" },
        cipherId,
        kdf,
        deleteBak,
        recovery: effectiveRecovery,
        currentViaRecovery: viaRecovery,
      }, needsCode ? carriedCode : "");
      undeleted = done.undeleted_copies;
      issuedCode = done.recovery_code;
      carriedCode = "";
      lostKeyfile = false;
      recovery = null;
      result =
        undeleted.length > 0
          ? "Credentials changed, but some old backup copies could not be deleted (listed below). Exported backups also still open with the old password."
          : deleteBak
            ? "Credentials changed. Exported backups still open with the old password."
            : "Credentials changed. Backups and older copies of the vault still open with the old password.";
      current = "";
      password = "";
      confirm = "";
      keyfileMode = "keep";
      newKeyfile = null;
      // The old keyfile no longer opens the vault (it was removed or replaced).
      currentKeyfile = null;
      onchanged(done.summary);
      await load();
    } catch (e) {
      error = toCmdError(e);
      if (viaRecovery && error.code === "WRONG_CREDENTIALS") {
        error = { code: error.code, message: "Wrong current password or recovery code." };
      }
    } finally {
      busy = false;
      armed = false;
    }
  }
</script>

<div class="flex flex-col gap-3 rounded-[7px] border border-hairline bg-surface/60 p-4 shadow-[inset_0_1px_0_rgb(255_255_255/0.03)]">
  <h3 class="flex items-center gap-2 font-display text-[15px] font-bold text-zinc-50">
    <KeyRound class="size-4 text-uv" aria-hidden="true" /> Change password, keyfile or encryption
  </h3>
  <p class="text-xs leading-5 text-zinc-400">
    Re-encrypts the whole vault, including attachments, under new keys. Anyone who already holds an older copy
    or backup can still open it with the old password.
  </p>
  {#if duress}
    <p class="text-xs text-caution" role="note">Remove the duress password first: it cannot be changed along with the vault's credentials.</p>
  {/if}

  <PasswordField id="rekey-current" label="Current password" autocomplete="current-password" placeholder="required" bind:value={current} oninput={reset} />
  {#if keyfileRequired}
    <div>
      <span class="mb-1.5 block text-xs font-medium text-caution">Current keyfile</span>
      {#if !viaRecovery}
        <KeyfileAttach bind:keyfile={currentKeyfile} required acceptDrop={false} onerror={(e) => (error = e)} onchange={reset} />
      {/if}
      {#if canKeep}
        <label class="mt-1.5 flex items-start gap-2 text-xs text-zinc-300">
          <input
            type="checkbox"
            bind:checked={lostKeyfile}
            class="mt-0.5"
            onchange={() => {
              reset();
              // The keyfile cannot be kept without the file: pick a replacement or remove it.
              if (lostKeyfile && keyfileMode === "keep") keyfileMode = "replace";
              // Unticked: back to the default choice, and the code is held only while needed.
              if (!lostKeyfile) {
                keyfileMode = "keep";
                newKeyfile = null;
                if (recovery !== "keep") carriedCode = "";
              }
            }}
          />
          <span>I lost my keyfile: use my recovery code instead</span>
        </label>
        {#if viaRecovery}
          <PasswordField id="rekey-lost-recovery" label="Recovery code" autocomplete="off" placeholder="XXXX-XXXX-…" bind:value={carriedCode} oninput={reset} />
        {/if}
      {/if}
    </div>
  {/if}
  <PasswordField id="rekey-new" label="New password" autocomplete="new-password" placeholder="leave empty to keep the current one" bind:value={password} oninput={reset} />
  <PasswordField id="rekey-confirm" label="Confirm new password" autocomplete="new-password" placeholder="repeat the new password" bind:value={confirm} oninput={reset} />
  {#if confirm.length > 0 && password !== confirm}
    <p class="text-[11px] text-danger">The passwords do not match.</p>
  {/if}

  <fieldset class="flex flex-col gap-1.5 text-xs text-zinc-300">
    <legend class="mb-1 text-xs font-medium text-zinc-400">Keyfile</legend>
    {#if keyfileRequired}
      <label class="flex items-center gap-2"><input type="radio" bind:group={keyfileMode} value="keep" onchange={reset} disabled={viaRecovery} /> Keep the current keyfile</label>
      <label class="flex items-center gap-2"><input type="radio" bind:group={keyfileMode} value="replace" onchange={reset} /> Use a different keyfile</label>
      <label class="flex items-center gap-2"><input type="radio" bind:group={keyfileMode} value="remove" onchange={reset} /> Remove the keyfile (needs a new password of 8+ characters)</label>
    {:else}
      <label class="flex items-center gap-2"><input type="radio" bind:group={keyfileMode} value="keep" onchange={reset} /> No keyfile</label>
      <label class="flex items-center gap-2"><input type="radio" bind:group={keyfileMode} value="replace" onchange={reset} /> Add a keyfile</label>
    {/if}
    {#if keyfileMode === "replace"}
      <KeyfileAttach bind:keyfile={newKeyfile} required acceptDrop={false} onerror={(e) => (error = e)} onchange={reset} />
    {/if}
  </fieldset>

  {#if willHaveKeyfile}
    <fieldset class="flex flex-col gap-1.5 text-xs text-zinc-300">
      <legend class="mb-1 text-xs font-medium text-zinc-400">Recovery code <span class="spec">choose one</span></legend>
      <label class="flex items-start gap-2">
        <input type="radio" bind:group={recovery} value="none" onchange={reset} class="mt-0.5" />
        <span>No recovery code (removes an existing one)</span>
      </label>
      {#if canKeep}
        <label class="flex items-start gap-2">
          <input type="radio" bind:group={recovery} value="keep" onchange={reset} class="mt-0.5" />
          <span>Keep my current recovery code ({viaRecovery ? "the one entered above" : "enter it below"})</span>
        </label>
      {/if}
      <label class="flex items-start gap-2">
        <input type="radio" bind:group={recovery} value="new" onchange={reset} class="mt-0.5" />
        <span>Issue a new recovery code (any old one stops working)</span>
      </label>
      {#if recovery === "keep" && canKeep && !viaRecovery}
        <PasswordField id="rekey-recovery" label="Current recovery code" autocomplete="off" placeholder="XXXX-XXXX-…" bind:value={carriedCode} oninput={reset} />
      {/if}
      <p class="text-[11px] leading-4 text-zinc-500">
        A recovery code can stand in for a lost keyfile; the master password is still needed. Anyone holding the vault file,
        your password and the code can open the vault without the keyfile. To add, replace or remove a code without
        changing anything else, leave the new password empty.
      </p>
    </fieldset>
  {/if}
  {#if formatVersion !== null && formatVersion < 4}
    <p class="text-[11px] leading-4 text-caution" role="note">
      This vault file uses an older format. Any change here upgrades it, so older shush versions can no longer open it; the old
      file is kept as <span class="font-mono">vault.shush.v{formatVersion}.bak</span> until you delete the old backup copies.
    </p>
  {/if}

  <label class="flex flex-col gap-1 text-xs text-zinc-300">
    Cipher
    <select bind:value={cipherId} onchange={reset} class="h-9 rounded-[4px] border border-hairline bg-surface px-2">
      {#each ciphers as c (c.id)}<option value={c.id}>{c.name}</option>{/each}
    </select>
  </label>
  <div class="grid grid-cols-3 gap-2 text-xs text-zinc-300">
    <label class="flex flex-col gap-1">Memory (KiB)<input type="number" min="1024" bind:value={kdf.mem_kib} oninput={reset} class="h-9 rounded-[4px] border border-hairline bg-surface px-2" /></label>
    <label class="flex flex-col gap-1">Passes<input type="number" min="1" max="64" bind:value={kdf.iterations} oninput={reset} class="h-9 rounded-[4px] border border-hairline bg-surface px-2" /></label>
    <label class="flex flex-col gap-1">Threads<input type="number" min="1" max="16" bind:value={kdf.parallelism} oninput={reset} class="h-9 rounded-[4px] border border-hairline bg-surface px-2" /></label>
  </div>
  <label class="flex items-center gap-2 text-xs text-zinc-300">
    <input type="checkbox" bind:checked={deleteBak} /> Delete the old backup copies (vault.shush.bak and any older-format copy)
  </label>

  {#if error}
    <p class="flex items-start gap-1.5 text-xs text-danger" role="alert">
      <TriangleAlert class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
      <span><span class="font-mono">[{error.code}]</span> {error.message}</span>
    </p>
  {/if}
  {#if result}<p class="text-xs text-uv" role="status">{result}</p>{/if}
  {#if issuedCode}
    <RecoveryCodeShow
      code={issuedCode}
      ondone={() => {
        issuedCode = null;
      }}
    />
  {/if}
  {#if undeleted.length > 0}
    <div class="text-xs text-caution" role="alert">
      <p>These files still open with the old credentials. Close whatever holds them (antivirus, a sync client) and delete them by hand:</p>
      <ul class="mt-1 list-disc pl-5 font-mono break-all">
        {#each undeleted as p (p)}<li>{p}</li>{/each}
      </ul>
    </div>
  {/if}
  {#if armed}
    <p class="hazard rounded-[4px] border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger" role="alert">
      This replaces the vault's encryption. If the vault file also holds a hidden second vault that you cannot see from here, it becomes unreadable for good. Make sure you remember the new password.
    </p>
  {/if}
  <button type="button" onclick={apply} disabled={busy || !canApply} class={["key h-9 text-xs", armed && "hazard bg-danger! shadow-[0_2px_0_#7a2410]!"]}>
    {#if busy}<LoaderCircle class="size-3.5 animate-spin" aria-hidden="true" />{/if}
    {armed ? "CONFIRM: RE-ENCRYPT VAULT" : "CHANGE CREDENTIALS"}
  </button>
</div>
