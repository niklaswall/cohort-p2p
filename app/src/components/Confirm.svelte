<script lang="ts">
  import Modal from "./Modal.svelte";
  import { errText } from "../lib/api";
  let { title, message, ok = "OK", danger = false, onconfirm, onclose }: {
    title: string; message: string; ok?: string; danger?: boolean;
    onconfirm: () => Promise<void>; onclose: () => void;
  } = $props();
  let error = $state("");
  let busy = $state(false);
  async function go() {
    busy = true; error = "";
    try { await onconfirm(); onclose(); } catch (err) { error = errText(err); } finally { busy = false; }
  }
</script>

<Modal {title} {onclose}>
  <p style="margin:0;line-height:1.5">{message}</p>
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}
    <button onclick={onclose}>Cancel</button>
    <button class={danger ? "primary danger-fill" : "primary"} onclick={go} disabled={busy}>{ok}</button>
  {/snippet}
</Modal>

<style>
  :global(button.danger-fill) { background: var(--danger) !important; border-color: var(--danger) !important; }
</style>
