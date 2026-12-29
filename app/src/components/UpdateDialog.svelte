<script lang="ts">
  import Modal from "./Modal.svelte";
  import { api, errText, type UpdateInfo } from "../lib/api";
  let { update, current, onclose }: { update: UpdateInfo; current: string; onclose: () => void } = $props();
  let busy = $state(false);
  let error = $state("");
  async function go() {
    busy = true; error = "";
    try {
      if (update.installable) await api.installUpdate(); // restarts the app
      else { await api.openReleases(); onclose(); }
    } catch (e) { error = errText(e) === "cancelled" ? "" : errText(e); busy = false; }
  }
</script>

<Modal title="Cohort {update.version} is available" onclose={() => { if (!busy) onclose(); }}>
  <p>You have version {current}.
    {#if update.installable}Cohort restarts after the update, and you need your passphrase again.
    {:else}This package cannot update itself: download the new one from the releases page and install it.{/if}</p>
  {#if update.notes}<div class="notes">{update.notes}</div>{/if}
  {#if busy && update.installable}<p class="muted">Downloading and installing… The status bar shows the progress.</p>{/if}
  {#if error}<div class="error" role="alert">{error}</div>{/if}
  {#snippet actions()}
    <button onclick={onclose} disabled={busy}>Later</button>
    <button class="primary" onclick={go} disabled={busy}>{update.installable ? "Install and restart" : "Open releases page"}</button>
  {/snippet}
</Modal>

<style>
  p { margin: 0; line-height: 1.5; }
  .notes {
    white-space: pre-wrap; overflow-wrap: anywhere; user-select: text; max-height: 40vh; overflow: auto; line-height: 1.45;
    padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; font-size: 13px;
  }
</style>
