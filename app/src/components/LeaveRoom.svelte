<script lang="ts">
  import Modal from "./Modal.svelte";
  import { api, errText, type RoomSummary } from "../lib/api";
  let { room, onleft, onclose }: { room: RoomSummary; onleft: () => Promise<void>; onclose: () => void } = $props();

  // confirm → waiting (a member must store our Leave) → offline (nobody did yet) (D48).
  let stage = $state<"confirm" | "waiting" | "offline">("confirm");
  let typed = $state("");
  let error = $state("");
  let entry = "";
  let stop = false;
  const matches = $derived(typed.trim() === room.name.trim());

  async function leave(e: Event) {
    e.preventDefault();
    if (!matches) return;
    error = "";
    try {
      entry = await api.leaveRoom(room.id);
      await wait();
    } catch (err) { error = errText(err); stage = "confirm"; }
  }

  async function wait() {
    stage = "waiting";
    for (let i = 0; i < 30 && !stop; i++) {
      if (await api.leaveAcknowledged(room.id, entry)) return remove();
      await new Promise((r) => setTimeout(r, 1000));
    }
    if (!stop) stage = "offline";
  }

  async function remove() {
    try { await api.deleteRoom(room.id); await onleft(); onclose(); }
    catch (err) { error = errText(err); stage = "offline"; await onleft().catch(() => {}); }
  }

  function close() {
    stop = true;
    // Once the Leave is published the room is read-only; refresh the sidebar.
    if (stage !== "confirm") void onleft();
    onclose();
  }
</script>

<Modal title="Leave {room.name}" onclose={close}>
  {#if stage === "confirm"}
    <form id="leave-room" onsubmit={leave}>
      <p>All members will see that you left. Afterwards this device deletes the room's keys and encrypted files.
        Files you decrypted to other folders are kept. To come back, you need a new invite.</p>
      <p class="muted">Files that have not synced to another member yet will be lost.</p>
      <label>Type the room name to confirm
        <!-- svelte-ignore a11y_autofocus -->
        <input bind:value={typed} placeholder={room.name} autocomplete="off" spellcheck="false" autofocus />
      </label>
    </form>
  {:else if stage === "waiting"}
    <p>Waiting until another member's device has received that you left…</p>
  {:else}
    <p>No other member is online, so nobody has received that you left. If you keep the room, this device tells the
      members when one comes online; delete the room afterwards from its menu. If you delete it now, members keep
      listing you until an admin removes you.</p>
  {/if}
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}
    {#if stage === "confirm"}
      <button onclick={close}>Cancel</button>
      <button class="primary danger-fill" type="submit" form="leave-room" disabled={!matches}>Leave room</button>
    {:else if stage === "waiting"}
      <button onclick={() => { stop = true; stage = "offline"; }}>Stop waiting</button>
    {:else}
      <button onclick={close}>Keep the room for now</button>
      <button onclick={() => { stop = false; void wait(); }}>Wait again</button>
      <button class="primary danger-fill" onclick={remove}>Delete anyway</button>
    {/if}
  {/snippet}
</Modal>

<style>
  form { display: flex; flex-direction: column; gap: 10px; }
  p { margin: 0; line-height: 1.5; }
</style>
