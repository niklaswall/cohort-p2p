<script lang="ts">
  import Modal from "./Modal.svelte";
  import { errText } from "../lib/api";
  // wholeName: select all of `initial`, not just the part before an extension.
  let { title, label, initial = "", ok = "OK", wholeName = false, onsubmit, onclose }: {
    title: string; label: string; initial?: string; ok?: string; wholeName?: boolean;
    onsubmit: (v: string) => Promise<void>; onclose: () => void;
  } = $props();
  // svelte-ignore state_referenced_locally
  let value = $state(initial);
  let error = $state("");
  let busy = $state(false);
  let input: HTMLInputElement;
  $effect(() => {
    input.focus();
    const dot = initial.lastIndexOf(".");
    input.setSelectionRange(0, dot > 0 && !wholeName ? dot : initial.length);
  });
  async function go(e?: Event) {
    e?.preventDefault();
    if (!value.trim()) return;
    busy = true; error = "";
    try { await onsubmit(value.trim()); onclose(); } catch (err) { error = errText(err); } finally { busy = false; }
  }
</script>

<Modal {title} {onclose}>
  <form onsubmit={go}>
    <label>{label}<input bind:this={input} bind:value disabled={busy} /></label>
  </form>
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}
    <button onclick={onclose}>Cancel</button>
    <button class="primary" onclick={go} disabled={busy || !value.trim()}>{ok}</button>
  {/snippet}
</Modal>
