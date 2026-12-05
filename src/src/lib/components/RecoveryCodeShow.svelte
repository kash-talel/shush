<script lang="ts">
  import { ShieldAlert } from "@lucide/svelte";

  // Shows a recovery code exactly once (issue #243). The code is never stored, logged or
  // put on the clipboard by shush: the person writes it down, and this component drops it
  // when they confirm.
  let {
    code,
    ondone,
  }: {
    /** Groups of four plus a checksum group, as formatted by the backend. */
    code: string;
    ondone: () => void;
  } = $props();

  let written = $state(false);
</script>

<div class="flex flex-col gap-3" role="group" aria-labelledby="recovery-code-title">
  <h2 id="recovery-code-title" class="flex items-center gap-2 font-display text-[18px] font-bold text-zinc-50">
    <ShieldAlert class="size-5 text-caution" aria-hidden="true" /> Your recovery code
  </h2>
  <p class="text-xs leading-5 text-zinc-400">
    Write this code on paper now. It is shown <span class="text-zinc-100">only once</span> and cannot be shown again. If you
    lose the keyfile, the code and your master password together open the vault.
  </p>
  <!-- Not selectable on purpose: shush never puts the code on the clipboard. -->
  <p
    class="rounded-[5px] border border-caution/40 bg-[#09090e] px-3 py-3 text-center font-mono text-[15px] leading-7 tracking-[0.12em] break-all text-zinc-50 select-none"
    data-testid="recovery-code"
  >
    {code}
  </p>
  <ul class="list-disc space-y-1 pl-5 text-[11px] leading-4 text-zinc-400">
    <li>Keep it away from the vault file and the keyfile, and never in the same cloud account or password manager entry as the master password.</li>
    <li>Anyone who has the vault file, your master password and this code can open the vault without the keyfile.</li>
    <li>The last group is a checksum, so a typing mistake can be told apart from a wrong code.</li>
    <li>
      If you use a duress password: the code works only with the real master password. Under pressure, a duress password plus
      this code fails like a mistyped code, so be ready to say the code is wrong or lost.
    </li>
  </ul>
  <label class="flex cursor-pointer items-start gap-2 text-xs leading-5 text-zinc-300">
    <input type="checkbox" bind:checked={written} class="mt-1 accent-crimson" />
    <span>I have written the code down and stored it safely.</span>
  </label>
  <button type="button" class="key h-10 text-xs" disabled={!written} onclick={ondone}>CONTINUE</button>
</div>
