<script lang="ts">
  import Modal from "./Modal.svelte";
  import { api, errText } from "../lib/api";
  // `reason`: shown when the dialog follows a membership change (D47).
  let { room, reason = null, onclose }: { room: string; reason?: string | null; onclose: () => void } = $props();
  let clean = $state(false);
  let busy = $state(false);
  let error = $state("");

  async function go() {
    busy = true; error = "";
    try { await api.rekey(room, !clean); onclose(); } catch (e) { error = errText(e); } finally { busy = false; }
  }
</script>

<Modal title={reason ? "Rotate the room's keys now?" : "Rotate the room's keys"} onclose={() => { if (!busy) onclose(); }}>
  {#if reason}<p>{reason}</p>{/if}
  <p>New keys are sent to every current member. Members who were removed or left cannot read anything added from now on.
    Files they could already read are not encrypted again.</p>
  <label class="check">
    <input type="checkbox" bind:checked={clean} disabled={busy} />
    Hide earlier content from members who join later
  </label>
  <p class="muted note">Current members keep the older keys they have either way.</p>
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}
    <button onclick={onclose} disabled={busy}>{reason ? "Later" : "Cancel"}</button>
    <button class="primary" onclick={go} disabled={busy}>{busy ? "Rotating…" : "Rotate keys"}</button>
  {/snippet}
</Modal>

<style>
  p { margin: 0; line-height: 1.5; }
  .check { flex-direction: row; align-items: center; gap: 8px; color: var(--text); font-size: 13.5px; }
  .note { font-size: 12px; }
</style>
