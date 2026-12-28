<script lang="ts">
  import Modal from "./Modal.svelte";
  import { api, errText, type RoomSummary } from "../lib/api";
  let { room, ondeleted, onclose }: { room: RoomSummary; ondeleted: () => Promise<void>; onclose: () => void } = $props();

  let typed = $state("");
  let busy = $state(false);
  let error = $state("");
  let others = $state<number | null>(null);
  let otherOwners = $state(0);

  $effect(() => {
    api.listMembers(room.id).then((l) => {
      const o = l.filter((m) => m.status === "active" && !m.is_me && !m.recovery);
      others = o.length;
      otherOwners = o.filter((m) => m.role === "owner").length;
    }).catch((e) => (error = errText(e)));
  });
  const matches = $derived(typed.trim() === room.name.trim());

  async function go(e: Event) {
    e.preventDefault();
    if (!matches || busy) return;
    busy = true; error = "";
    try { await api.deleteRoom(room.id); await ondeleted(); onclose(); }
    catch (err) { error = errText(err); await ondeleted().catch(() => {}); }
    busy = false;
  }
</script>

<Modal title="Delete room from this device" onclose={() => { if (!busy) onclose(); }}>
  <form id="delete-room" onsubmit={go}>
    <p>This deletes the keys and all encrypted files of <b>{room.name}</b> on this device. It cannot be undone.
      Files you decrypted to other folders are kept.</p>
    {#if others === 0}
      <p class="warn">You are the only member. As far as this device knows, no one else has a copy, so the files will be lost.</p>
    {:else if others !== null}
      <p>Other members keep the room and still see you as a member. To come back, you need a new invite.</p>
      <p class="muted">Files that have not synced to another member yet will be lost.</p>
      {#if room.role === "owner" && otherOwners === 0}
        <p class="warn">You are the only owner. Without you, no one can do what only an owner can.</p>
      {/if}
    {/if}
    <label>Type the room name to confirm
      <!-- svelte-ignore a11y_autofocus -->
      <input bind:value={typed} placeholder={room.name} autocomplete="off" spellcheck="false" autofocus disabled={busy} />
    </label>
  </form>
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}
    <button onclick={onclose} disabled={busy}>Cancel</button>
    <button class="primary danger-fill" type="submit" form="delete-room" disabled={!matches || busy}>{busy ? "Deleting…" : "Delete room"}</button>
  {/snippet}
</Modal>

<style>
  form { display: flex; flex-direction: column; gap: 10px; }
  p { margin: 0; line-height: 1.5; }
  .warn { color: var(--danger); font-weight: 500; }
  label { display: flex; flex-direction: column; gap: 4px; }
  :global(button.danger-fill) { background: var(--danger) !important; border-color: var(--danger) !important; }
</style>
