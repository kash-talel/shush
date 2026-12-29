<script lang="ts">
  import { onMount, tick, untrack } from "svelte";
  import { listen } from "@tauri-apps/api/event";
  import { ArrowLeft, LoaderCircle, TriangleAlert } from "@lucide/svelte";
  import Spindle from "./Spindle.svelte";
  import PasswordField from "./PasswordField.svelte";
  import KeyfileAttach from "./KeyfileAttach.svelte";
  import VaultShelf from "./VaultShelf.svelte";
  import RecoverVaultDialog from "./RecoverVaultDialog.svelte";
  import {
    AUTO_LOCK_EVENT,
    describeAutoLock,
    discardVaultSibling,
    formatHelloLeft,
    formatKdf,
    helloStatus,
    helloUnlock,
    toCmdError,
    unlock,
    unlockWithRecovery,
    vaultStatus,
    type AutoLockReason,
    type CmdError,
    type KeyfileInfo,
    type NewVaultTarget,
    type VaultStatus,
    type VaultSummary,
  } from "../tauri-bridge";

  let {
    vault,
    autoLockReason = null,
    onunlocked,
    onswitch,
    onnew,
  }: {
    vault: VaultStatus;
    autoLockReason?: AutoLockReason | null;
    onunlocked: (s: VaultSummary) => void;
    /** Another vault was picked (or the list changed) on the shelf. */
    onswitch: (s: VaultStatus) => void;
    /** "New vault" on the shelf: set its password next. */
    onnew: (t: NewVaultTarget) => void;
  } = $props();

  let password = $state("");
  let keyfile = $state<{ path: string; info: KeyfileInfo } | null>(null);
  // A recovery code stands in for a lost keyfile (issue #243); the password is still needed.
  let useRecovery = $state(false);
  let recoveryCode = $state("");
  let busy = $state(false);
  // Bit rot in the payload only shows once the right password fails the integrity check (issue #362).
  let recovering = $state(false);
  // Seeded once from the header check; the screen re-mounts after every lock.
  let error = $state<CmdError | null>(untrack(() => vault.error));
  const canRecoverTampered = $derived(error?.code === "VAULT_TAMPERED" && vault.id !== null && vault.name !== null);
  let passwordInput: HTMLInputElement | undefined = $state();
  let caseButton: HTMLElement | undefined = $state();

  // The unlock ritual: the vault starts sealed (lid shut, disc still). Opening
  // the case reveals the credentials; the screen re-mounts sealed after every lock.
  let unsealed = $state(false);
  let shudder = $state(false);
  const spin = $derived(busy ? "fast" : unsealed ? "idle" : "off");

  const keyfileRequired = $derived(vault.keyfile_required === true);
  const recoveryAvailable = $derived(keyfileRequired && vault.recovery_available === true);
  const unreadable = $derived(vault.error !== null);
  // Keyfile problems are shown in the shared slot but must not blame the password field.
  const passwordError = $derived(
    error !== null &&
      !error.code.startsWith("KEYFILE") &&
      !error.code.startsWith("HELLO_") &&
      !error.code.startsWith("RECOVERY_") &&
      error.code !== "VAULT_UNREADABLE",
  );
  const canSubmit = $derived(
    !busy &&
      !unreadable &&
      password.length > 0 &&
      (useRecovery ? recoveryCode.trim().length > 0 : !keyfileRequired || keyfile !== null),
  );
  const cut = $derived(Math.max(vault.path.lastIndexOf("\\"), vault.path.lastIndexOf("/")));

  // Files a sync client or crash left next to the vault (issue #80). "Keep" just
  // dismisses; to compare a copy, add it to the shelf as an existing vault.
  let dismissed = $state<string[]>([]);
  let removed = $state<string[]>([]);
  let siblingError = $state<CmdError | null>(null);
  const siblings = $derived(
    [
      ...vault.conflicted_copies.map((name) => ({ name, kind: "copy" as const })),
      ...(vault.stale_tmp ? [{ name: vault.stale_tmp, kind: "tmp" as const }] : []),
      ...vault.quarantined.map((name) => ({ name, kind: "corrupt" as const })),
    ].filter((s) => !dismissed.includes(s.name) && !removed.includes(s.name)),
  );

  async function discardSibling(name: string) {
    siblingError = null;
    try {
      await discardVaultSibling(name);
      removed = [...removed, name];
    } catch (e) {
      siblingError = toCmdError(e);
    }
  }

  // Windows Hello: the button exists only while a session is armed for this vault
  // (spec section 8). Otherwise the screen does not mention Hello.
  let helloLeft = $state<number | null>(null);

  // Refreshes can overlap (interval, lock event): only the newest one writes,
  // so an answer read before an eviction cannot bring the button back.
  let helloSeq = 0;
  async function refreshHello() {
    const seq = ++helloSeq;
    let left: number | null = null;
    try {
      const h = await helloStatus();
      left = h.armed ? h.seconds_left : null;
    } catch {
      left = null;
    }
    if (seq === helloSeq) helloLeft = left;
  }

  async function helloSubmit() {
    if (busy || unreadable || helloLeft === null) return;
    busy = true;
    error = null;
    let summary: VaultSummary | null = null;
    try {
      summary = await helloUnlock(vault.id);
    } catch (e) {
      error = toCmdError(e);
    } finally {
      busy = false;
    }
    if (summary) {
      password = "";
      onunlocked(summary);
      return;
    }
    // The session may have ended (3 dismissals, key gone): hide the button if so.
    await refreshHello();
    await tick();
    passwordInput?.focus();
  }

  async function unseal() {
    unsealed = true;
    // The form stops being inert on the next render; then type straight away.
    await tick();
    passwordInput?.focus({ preventScroll: true });
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (!canSubmit) return;
    busy = true;
    error = null;
    let summary: VaultSummary | null = null;
    try {
      if (useRecovery) {
        summary = await unlockWithRecovery(password, recoveryCode, vault.id);
      } else {
        summary = await unlock(password, keyfile?.path ?? null, vault.id);
      }
    } catch (e) {
      error = toCmdError(e);
      if (useRecovery && error.code === "WRONG_CREDENTIALS") {
        error = { code: error.code, message: "Wrong master password or recovery code." };
      }
    } finally {
      busy = false;
    }
    if (summary) {
      password = "";
      recoveryCode = "";
      onunlocked(summary);
      return;
    }
    // Failed: shake the case (restarting the animation if it is mid-shudder).
    shudder = false;
    // The input was disabled while busy; wait for Svelte to re-enable it.
    await tick();
    shudder = true;
    passwordInput?.focus();
    passwordInput?.select();
  }

  // The second click of a double-click must not undo what the first one did.
  function unsealFromCase(event: MouseEvent) {
    if (event.detail > 1) return;
    void unseal();
  }

  function resealFromCase(event: MouseEvent) {
    if (event.detail > 1) {
      // Pressing the case again took the focus from the password field.
      passwordInput?.focus({ preventScroll: true });
      return;
    }
    void reseal();
  }

  async function reseal() {
    if (busy) return;
    unsealed = false;
    shudder = false;
    password = "";
    keyfile = null;
    recoveryCode = "";
    useRecovery = false;
    if (error?.code !== "VAULT_UNREADABLE") {
      error = null;
    }
    await tick();
    caseButton?.focus({ preventScroll: true });
  }

  function onkeydown(e: KeyboardEvent) {
    // The recover dialog owns the keyboard while it is open.
    if (recovering) return;
    if (e.key === "Escape" && unsealed && !busy) {
      e.preventDefault();
      void reseal();
    } else if (
      e.key.toLowerCase() === "f" &&
      !e.ctrlKey &&
      !e.altKey &&
      !e.metaKey &&
      unsealed &&
      helloLeft !== null &&
      !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)
    ) {
      e.preventDefault();
      void helloSubmit();
    }
  }

  // Enter or Space on the focused case unseals it, so the keyboard path is one key.
  onMount(() => {
    caseButton?.focus();
    void refreshHello();
    // Keeps the countdown honest and hides the button when the session expires.
    const t = setInterval(() => void refreshHello(), 30_000);
    // "Lock & forget" on an already locked vault does not remount this screen:
    // drop a stale button at once (issue #247).
    const unlisten = listen(AUTO_LOCK_EVENT, () => void refreshHello());
    return () => {
      clearInterval(t);
      void unlisten.then((f) => f());
    };
  });
</script>

<svelte:window {onkeydown} />

<section class="flex flex-1 items-center justify-center overflow-y-auto px-6 py-8 [@media(max-height:640px)]:py-4">
  <div class="flex w-full max-w-[380px] flex-col items-center">
    <!-- The case glides up as the credentials unfold beneath it. -->
    <div class={["transition-transform duration-700 ease-out", unsealed && "-translate-y-2"]}>
      <Spindle
        id="unseal"
        bind:element={caseButton}
        open={unsealed}
        {spin}
        {shudder}
        color={vault.color}
        size="clamp(128px, 29vh, 212px)"
        label={unsealed ? "Reseal vault case and choose another vault" : `Unseal the vault${vault.name && !vault.hide_names ? ` ${vault.name}` : ""}`}
        expanded={unsealed}
        controls="unlock-form"
        disabled={busy}
        onclick={unsealed ? resealFromCase : unsealFromCase}
        onshudderend={() => (shudder = false)}
      />
    </div>

    <!-- Sealed: only the case and the prompt. -->
    <div class={["unfold w-full", !unsealed && "open"]} aria-hidden={unsealed} inert={unsealed}>
      <div class="flex flex-col items-center gap-3 pt-7 [@media(max-height:640px)]:pt-4">
        {#if vault.name && !vault.hide_names}
          <p class="font-display text-[17px] leading-none font-bold text-zinc-100">{vault.name}</p>
        {/if}
        <p class="font-mono text-[11px] tracking-[0.08em] text-zinc-400">[ CLICK DISC TO UNSEAL VAULT ]</p>
        <div class="mt-3 w-full [@media(max-height:640px)]:mt-1">
          <VaultShelf current={vault} {onswitch} {onnew} />
        </div>
      </div>
    </div>

    <!-- Status that matters even while sealed. -->
    {#if autoLockReason || (!unsealed && unreadable && error)}
      <div class="mt-4 flex flex-col items-center gap-2 text-center">
        {#if autoLockReason}
          <p class="flex items-center gap-2 rounded-[3px] border border-uv/30 bg-uv/10 px-2 py-1 font-mono text-[10px] text-uv-soft" role="status">
            <span class="led text-uv"></span> AUTO-LOCKED: {describeAutoLock(autoLockReason)}
          </p>
        {/if}
        {#if !unsealed && unreadable && error}
          <p class="text-xs text-danger" role="alert"><span class="font-mono">[{error.code}]</span> {error.message}</p>
        {/if}
      </div>
    {/if}

    {#if !unsealed && siblings.length > 0}
      <div class="mt-4 flex w-full flex-col gap-2 text-left" role="status">
        {#each siblings as s (s.name)}
          <div class="flex flex-col gap-1 rounded-[3px] border border-uv/30 bg-uv/10 px-2 py-1.5 text-xs text-uv-soft">
            <p class="flex items-start gap-2">
              <TriangleAlert class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
              {#if s.kind === "copy"}
                <span>
                  Your sync service left a possible conflicted copy of this vault:
                  <span class="font-mono break-all">{s.name}</span>. It may hold changes this vault lacks. Nothing was merged.
                  To compare, add it to the shelf as an existing vault.
                </span>
              {:else if s.kind === "corrupt"}
                <span>
                  A damaged copy of this vault was set aside during recovery:
                  <span class="font-mono break-all">{s.name}</span>. Discard it once you no longer need it, so it cannot be compared
                  with the restored vault.
                </span>
              {:else}
                <span>
                  An interrupted save left <span class="font-mono break-all">{s.name}</span> behind. This vault is intact, so it is safe to remove.
                </span>
              {/if}
            </p>
            <div class="flex gap-2 self-end font-mono text-[10px]">
              <button type="button" class="underline" onclick={() => (dismissed = [...dismissed, s.name])}>Keep</button>
              <button type="button" class="text-danger underline" onclick={() => discardSibling(s.name)}>Discard</button>
            </div>
          </div>
        {/each}
        {#if siblingError}
          <p class="text-xs text-danger" role="alert"><span class="font-mono">[{siblingError.code}]</span> {siblingError.message}</p>
        {/if}
      </div>
    {/if}

    <!-- Unsealed: the credentials slide and fade in. Inert until then. -->
    <div id="unlock-form" class={["unfold w-full", unsealed && "open"]} inert={!unsealed}>
      <div>
        <header class="mt-6 mb-5 flex flex-col items-center gap-2 text-center [@media(max-height:640px)]:mt-3 [@media(max-height:640px)]:mb-3">
          <h1 class="font-display text-[26px] leading-none font-bold tracking-[-0.01em] text-zinc-50">{vault.name && !vault.hide_names ? `Unlock ${vault.name}` : "Unlock vault"}</h1>
          {#if !vault.hide_names}
            <!-- Middle-truncate: the directory may shrink, the file name never does. -->
            <p class="flex max-w-full items-center gap-1.5 font-mono text-[10.5px] text-zinc-500" title={vault.path}>
              <span class="truncate">{vault.path.slice(0, cut + 1)}</span>
              <span class="shrink-0 text-uv">{vault.path.slice(cut + 1)}</span>
              {#if vault.read_only}
                <span class="rounded border border-caution/40 bg-caution/10 px-1 py-0.2 font-mono text-[9px] font-bold uppercase tracking-wider text-caution" role="status">
                  read-only
                </span>
              {/if}
            </p>
          {/if}
        </header>

        <form class="flex flex-col gap-3" onsubmit={submit} novalidate>
          <PasswordField
            id="master-password"
            label="Master password"
            bind:value={password}
            bind:input={passwordInput}
            invalid={passwordError}
            disabled={busy || unreadable}
            describedby="unlock-feedback"
            oninput={() => (error = null)}
          />

          {#if keyfileRequired && useRecovery}
            <div>
              <PasswordField
                id="recovery-code"
                label="Recovery code"
                autocomplete="off"
                placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
                bind:value={recoveryCode}
                disabled={busy || unreadable}
                oninput={() => (error = null)}
              />
              <p class="mt-1.5 text-[11px] leading-4 text-zinc-500">
                Stands in for the keyfile only; the master password is still required.
              </p>
              <button
                type="button"
                class="mt-1 text-[11px] text-zinc-400 underline hover:text-zinc-100"
                disabled={busy}
                onclick={() => {
                  useRecovery = false;
                  recoveryCode = "";
                  error = null;
                }}
              >
                Use the keyfile instead
              </button>
            </div>
          {:else if keyfileRequired}
            <div>
              <span class="mb-1.5 flex items-baseline justify-between text-xs font-medium text-zinc-300">
                Keyfile <span class="spec text-caution!">required for this vault</span>
              </span>
              <KeyfileAttach
                bind:keyfile
                required
                disabled={busy || unreadable}
                acceptDrop={unsealed}
                onerror={(e) => (error = e)}
                onchange={() => passwordInput?.focus()}
              />
              {#if recoveryAvailable}
                <button
                  type="button"
                  class="mt-1.5 text-[11px] text-zinc-400 underline hover:text-zinc-100"
                  disabled={busy || unreadable}
                  onclick={() => {
                    useRecovery = true;
                    keyfile = null;
                    error = null;
                  }}
                >
                  Lost the keyfile? Use a recovery code
                </button>
              {/if}
            </div>
          {/if}

          <!-- Reserve two lines so an error never shifts the layout. -->
          <div id="unlock-feedback" aria-live="polite" class="min-h-10">
            {#if error}
              <p class="flex items-start gap-1.5 rounded-[3px] border border-danger/40 bg-danger/10 px-2 py-1.5 text-xs leading-5 text-danger">
                <TriangleAlert class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                <span><span class="font-mono">[{error.code}]</span> {error.message}</span>
              </p>
              {#if canRecoverTampered}
                <button type="button" class="mt-1 text-xs text-zinc-300 underline underline-offset-2 hover:text-zinc-50" onclick={() => (recovering = true)}>Recover from backup</button>
              {/if}
            {/if}
          </div>

          <button type="submit" disabled={!canSubmit} class="key h-11 text-[13px]">
            {#if busy}
              <LoaderCircle class="size-4 animate-spin" aria-hidden="true" /> DERIVING KEY…
            {:else}
              UNLOCK VAULT <span class="kbd border-white/25! bg-black/20! text-white/80!">Enter</span>
            {/if}
          </button>

          {#if helloLeft !== null}
            <button type="button" onclick={helloSubmit} disabled={busy || unreadable} class="key-steel h-10 font-mono text-xs tracking-[0.06em]">
              UNLOCK WITH WINDOWS HELLO · {formatHelloLeft(helloLeft)} <span class="kbd">F</span>
            </button>
          {/if}

          <button
            type="button"
            onclick={reseal}
            disabled={busy}
            class="key-steel h-9 font-mono text-xs tracking-[0.06em]"
            aria-label="Choose another vault"
          >
            <ArrowLeft class="size-3.5" aria-hidden="true" /> CHOOSE ANOTHER VAULT <span class="kbd">Esc</span>
          </button>
        </form>

        {#if vault.kdf}
          <p class="mt-5 text-center font-mono text-[10px] text-zinc-600 [@media(max-height:640px)]:mt-3" aria-live="polite">
            {#if busy}<span class="text-ruby">reading</span>{:else}key schedule{/if}
            <span class="text-zinc-400">{formatKdf(vault.kdf).toLowerCase()}</span>
            <span class="text-zinc-700">/</span>
            <span class="text-zinc-400">{(vault.cipher?.name ?? "").toLowerCase()}</span>
          </p>
        {/if}
      </div>
    </div>
  </div>
</section>

{#if recovering && vault.id !== null && vault.name !== null}
  <RecoverVaultDialog
    vault={{ id: vault.id, name: vault.name, path: vault.path, color: vault.color, keyfile_required: vault.keyfile_required }}
    hideNames={vault.hide_names}
    onclose={() => (recovering = false)}
    onrecovered={async () => {
      recovering = false;
      error = null;
      password = "";
      passwordInput?.focus();
      // Fresh header facts and the new quarantine file for the banner.
      try {
        onswitch(await vaultStatus());
      } catch (e) {
        error = toCmdError(e);
      }
    }}
  />
{/if}

<style>
  /* Height-animating reveal: grid rows go 0fr → 1fr, so the centred column
     (and the case above it) glide smoothly as the content grows. */
  .unfold {
    display: grid;
    /* minmax(0, …): long vault paths must truncate, not widen the column. */
    grid-template-columns: minmax(0, 1fr);
    grid-template-rows: 0fr;
    opacity: 0;
    translate: 0 10px;
    transition:
      grid-template-rows 0.6s cubic-bezier(0.2, 0.9, 0.2, 1),
      opacity 0.45s ease,
      translate 0.6s cubic-bezier(0.2, 0.9, 0.2, 1);
  }
  .unfold.open {
    grid-template-rows: 1fr;
    opacity: 1;
    translate: 0 0;
  }
  /* The credentials wait for the lid to swing before they arrive. */
  #unlock-form.open {
    transition-delay: 0.18s;
  }
  .unfold > :global(*) {
    min-height: 0;
    min-width: 0;
    /* Clip during the reveal without cutting off focus rings. */
    overflow: clip;
    overflow-clip-margin: 8px;
  }
  @media (prefers-reduced-motion: reduce) {
    .unfold {
      transition: none;
    }
  }
</style>
