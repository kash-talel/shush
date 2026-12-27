<script lang="ts">
  import { onMount } from "svelte";
  import { listen } from "@tauri-apps/api/event";
  import { TriangleAlert } from "@lucide/svelte";
  import {
    bridgeAnswerConfirm,
    bridgeDismissIdleNotice,
    bridgeState,
    BRIDGE_ATTENTION_EVENT,
    type BridgeInfo,
  } from "../tauri-bridge";

  // What the browser bridge has to tell an unlocked user (issue #260): the
  // "ask before every fill" prompt, and logins released while shush was idle.
  let info = $state<BridgeInfo | null>(null);
  let busy = $state(false);
  // ALLOW works only after the prompt has been on screen for a moment, so a
  // click meant for something else (or the previous prompt) cannot approve it.
  const ARM_MS = 700;
  let armed = $state(false);

  const confirm = $derived(info?.confirms[0] ?? null);
  const notices = $derived(info?.pairings.filter((p) => p.idle_release_at) ?? []);

  async function refresh() {
    try {
      info = await bridgeState();
    } catch {
      info = null; // locked meanwhile
    }
  }

  async function run(f: () => Promise<unknown>) {
    busy = true;
    try {
      await f();
    } catch {
      // Expired or locked: the refresh below drops it from the screen.
    } finally {
      await refresh();
      busy = false;
    }
  }

  onMount(() => {
    void refresh();
    const off = listen(BRIDGE_ATTENTION_EVENT, () => void refresh());
    return () => void off.then((f) => f());
  });

  // A shown prompt expires on the Rust side, and a notice goes away when its
  // browser is revoked elsewhere; follow both.
  const showing = $derived(confirm !== null || notices.length > 0);
  $effect(() => {
    if (!showing) return;
    const poll = setInterval(refresh, 1000);
    return () => clearInterval(poll);
  });

  function show(d: HTMLDialogElement) {
    d.showModal();
    armed = false;
    const arm = setTimeout(() => (armed = true), ARM_MS);
    return () => {
      clearTimeout(arm);
      d.close();
    };
  }
</script>

{#if notices.length > 0}
  <div class="border-t border-caution/30 bg-caution/10 px-4 py-1.5 text-xs text-caution" role="alert">
    {#each notices as p (p.id)}
      <div class="flex items-center justify-between gap-2 py-0.5">
        <span class="flex items-start gap-1.5">
          <TriangleAlert class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
          <span>
            Paired browser <span class="font-mono">{p.id.slice(0, 8)}</span> received a login on
            {new Date(p.idle_release_at!).toLocaleString()}, after shush had not been used for a while. If that was
            not you, revoke it under Backup &amp; import.
          </span>
        </span>
        <button type="button" class="key-steel h-6 shrink-0 px-2 text-[11px]" disabled={busy} onclick={() => run(() => bridgeDismissIdleNotice(p.id))}>Dismiss</button>
      </div>
    {/each}
  </div>
{/if}

{#if confirm}
  {#key confirm.ticket}
    <!-- No X and no default "allow": Esc and Enter both deny. -->
    <dialog
      {@attach show}
      aria-labelledby="fill-confirm-title"
      class="acrylic m-auto w-[min(440px,calc(100vw-32px))] rounded-[6px] p-5 text-zinc-200 backdrop:bg-black/70"
      onkeydown={(e) => {
        // Esc answers this prompt only; it must not also close an open editor.
        if (e.key === "Escape") e.stopPropagation();
      }}
      oncancel={(e) => {
        e.preventDefault();
        void run(() => bridgeAnswerConfirm(confirm.ticket, false));
      }}
    >
      <h2 id="fill-confirm-title" class="font-display text-[19px] font-bold text-zinc-50">Allow this fill?</h2>
      <p class="mt-2 text-xs leading-5 break-all">
        Paired browser <span class="font-mono">{confirm.pair_id.slice(0, 8)}</span> asks for
        <span class="text-zinc-50">{confirm.title}</span>
        {#if confirm.username}(<span class="font-mono">{confirm.username}</span>){/if}
        on <span class="font-mono text-zinc-50">{confirm.origin}</span>.
      </p>
      <p class="mt-1 font-mono text-[11px] text-zinc-400">{confirm.seconds_left} s left to answer</p>
      <div class="mt-4 flex gap-2">
        <!-- svelte-ignore a11y_autofocus -->
        <button type="button" autofocus class="key-steel h-9 flex-1 text-xs" disabled={busy} onclick={() => run(() => bridgeAnswerConfirm(confirm.ticket, false))}>DENY</button>
        <button type="button" class="key h-9 flex-1 text-xs" disabled={busy || !armed} onclick={() => run(() => bridgeAnswerConfirm(confirm.ticket, true))}>ALLOW</button>
      </div>
    </dialog>
  {/key}
{/if}
