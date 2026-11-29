<script lang="ts">
  import { FileCheck2, LoaderCircle, TriangleAlert } from "@lucide/svelte";
  import PasswordField from "./PasswordField.svelte";
  import KeyfileAttach from "./KeyfileAttach.svelte";
  import { toCmdError, vaultStatus, verifyKeyfileBackup, type CmdError, type KeyfileInfo } from "../tauri-bridge";

  // Verify keyfile backup (issue #220): re-enter the master password and pick
  // the backup copy; Rust runs the normal unlock derivation against the slot
  // that is open now and answers only match or mismatch. Nothing is stored.
  let keyfileRequired = $state(false);
  let password = $state("");
  let keyfile = $state<{ path: string; info: KeyfileInfo } | null>(null);
  let busy = $state(false);
  let outcome = $state<"match" | "mismatch" | null>(null);
  let error = $state<CmdError | null>(null);

  vaultStatus()
    .then((s) => (keyfileRequired = s.keyfile_required ?? false))
    .catch((e) => (error = toCmdError(e)));

  async function verify() {
    if (!keyfile || password.length === 0) return;
    busy = true;
    error = null;
    outcome = null;
    try {
      outcome = (await verifyKeyfileBackup(password, keyfile.path)) ? "match" : "mismatch";
    } catch (e) {
      error = toCmdError(e);
    } finally {
      password = "";
      busy = false;
    }
  }
</script>

{#if keyfileRequired}
  <div class="flex flex-col gap-3 rounded-[7px] border border-hairline bg-surface/60 p-4 shadow-[inset_0_1px_0_rgb(255_255_255/0.03)]">
    <h3 class="flex items-center gap-2 font-display text-[15px] font-bold text-zinc-50">
      <FileCheck2 class="size-4 text-uv" aria-hidden="true" /> Verify keyfile backup
    </h3>
    <p class="text-xs leading-5 text-zinc-400">
      Check that a copy of your keyfile still works. Enter your master password and pick the copy. Nothing is stored or changed.
    </p>
    <PasswordField id="verify-kf-password" label="Master password of this vault" autocomplete="current-password" placeholder="re-enter to check the copy" bind:value={password} oninput={() => ((outcome = null), (error = null))} />
    <KeyfileAttach bind:keyfile required acceptDrop={false} onerror={(e) => (error = e)} onchange={() => ((outcome = null), (error = null))} />
    {#if error}
      <p class="flex items-start gap-1.5 text-xs text-danger" role="alert">
        <TriangleAlert class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
        <span><span class="font-mono">[{error.code}]</span> {error.message}</span>
      </p>
    {/if}
    {#if outcome === "match"}
      <p class="text-xs text-uv" role="status">Match. This copy and password open the vault.</p>
    {:else if outcome === "mismatch"}
      <p class="text-xs text-caution" role="status">
        No match. A mistyped password gives the same result, so retype it and try again before you doubt this copy. Do not delete any copy because of this result.
      </p>
    {/if}
    <button type="button" onclick={verify} disabled={busy || !keyfile || password.length === 0} class="key h-9 text-xs">
      {#if busy}<LoaderCircle class="size-3.5 animate-spin" aria-hidden="true" />{/if}
      VERIFY BACKUP
    </button>
  </div>
{/if}
