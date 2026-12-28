<script lang="ts">
  import Modal from "./Modal.svelte";
  import { api, errText } from "../lib/api";
  let { onclose, oncreated }: { onclose: () => void; oncreated: (id: string) => void } = $props();
  let name = $state("");
  let displayName = $state("");
  let recovery = $state(true);
  let busy = $state(false);
  let error = $state("");
  let words = $state<string | null>(null);
  let roomId = "";
  let confirmed = $state(false);

  async function create(e?: Event) {
    e?.preventDefault();
    if (!name.trim()) return;
    busy = true; error = "";
    try {
      const r = await api.createRoom(name.trim(), displayName.trim() || null, recovery);
      roomId = r.roomId;
      if (r.recoveryWords) words = r.recoveryWords;
      else { oncreated(roomId); onclose(); }
    } catch (err) { error = errText(err); } finally { busy = false; }
  }
  function done() { oncreated(roomId); onclose(); }
</script>

{#if words === null}
  <Modal title="New room" {onclose}>
    <form onsubmit={create} style="display:contents">
      <!-- svelte-ignore a11y_autofocus -->
      <label>Room name<input bind:value={name} autofocus disabled={busy} /></label>
      <label>Your name in this room (optional)<input bind:value={displayName} disabled={busy} /></label>
      <label class="check"><input type="checkbox" bind:checked={recovery} disabled={busy} /> Create a recovery phrase (recommended)</label>
    </form>
    <p class="muted" style="margin:0;font-size:12px;line-height:1.45">
      The room name and all file names and contents are encrypted. Only members with the room key can read them.
    </p>
    {#if error}<div class="error">{error}</div>{/if}
    {#snippet actions()}
      <button onclick={onclose}>Cancel</button>
      <button class="primary" onclick={create} disabled={busy || !name.trim()}>{busy ? "Creating…" : "Create"}</button>
    {/snippet}
  </Modal>
{:else}
  <Modal title="Recovery phrase" onclose={() => {}} wide>
    <p style="margin:0;line-height:1.5">
      Write down these 24 words and keep them offline. They restore owner access to <b>{name}</b> if this device
      is lost. Anyone with these words can take over the room. This is the only time they are shown.
    </p>
    <div class="words">{words}</div>
    <label class="check"><input type="checkbox" bind:checked={confirmed} /> I have written down the recovery phrase</label>
    {#snippet actions()}
      <button onclick={() => navigator.clipboard.writeText(words ?? "")}>Copy</button>
      <button class="primary" onclick={done} disabled={!confirmed}>Done</button>
    {/snippet}
  </Modal>
{/if}
