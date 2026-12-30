<script lang="ts">
  import Modal from "./Modal.svelte";
  import { api, errText, fmtSize, type RoomSettingsChange, type RoomSettingsInfo } from "../lib/api";
  let { room, onclose }: { room: string; onclose: () => void } = $props();
  let current = $state<RoomSettingsInfo | null>(null);
  let name = $state("");
  let description = $state("");
  let retention = $state(30);
  let inviteDays = $state(30);
  let busy = $state(false);
  let error = $state("");

  $effect(() => {
    api.roomSettings(room).then((s) => {
      current = s;
      name = s.name; description = s.description ?? ""; retention = s.retention_days; inviteDays = s.invite_ttl_days;
    }).catch((e) => (error = errText(e)));
  });

  const editable = $derived(!!current?.can_edit && current.readable);

  async function save(e?: Event) {
    e?.preventDefault();
    if (!current) return;
    const change: RoomSettingsChange = {};
    if (name.trim() !== current.name) change.name = name;
    if (description.trim() !== (current.description ?? "")) change.description = description;
    if (retention !== current.retention_days) change.retention_days = retention;
    if (inviteDays !== current.invite_ttl_days) change.invite_ttl_days = inviteDays;
    busy = true; error = "";
    try {
      if (Object.keys(change).length) await api.updateRoomSettings(room, change);
      onclose();
    } catch (err) { error = errText(err); } finally { busy = false; }
  }
</script>

<Modal title="Room settings" {onclose}>
  {#if current}
    <form onsubmit={save}>
      {#if current.readable}
        <label>Name<input bind:value={name} disabled={!editable || busy} required /></label>
        <label>Description<textarea bind:value={description} rows="3" disabled={!editable || busy}
          placeholder={editable ? "Optional, visible to all members" : "No description"}></textarea></label>
      {:else}
        <p class="muted">This device stores the room's encrypted data without its key, so it cannot show the name or description.</p>
      {/if}
      <label>Keep deleted files and old versions for (days)
        <input type="number" min="0" max="3650" bind:value={retention} disabled={!editable || busy} /></label>
      <label>New invites are valid for (days, by default)
        <input type="number" min="1" max="365" bind:value={inviteDays} disabled={!editable || busy} /></label>
      <!-- Submit with Enter in the inputs. -->
      <button type="submit" hidden aria-hidden="true" tabindex="-1"></button>
    </form>
    <dl>
      <dt>Chunk size (min / average / max)</dt>
      <dd>{fmtSize(current.cdc_min)} / {fmtSize(current.cdc_avg)} / {fmtSize(current.cdc_max)}</dd>
      <dt>Largest chain entry</dt><dd>{fmtSize(current.max_entry_size)}</dd>
      <dt>Room ID</dt><dd class="mono">{room}</dd>
    </dl>
    <p class="muted note">
      {#if editable}Changes apply to all members. If another owner changes the settings at the same time, one of the
        changes may be lost.
      {:else}Only owners can change these settings.{/if}
      Chunk sizes and the largest entry size were chosen when the room was created and cannot be changed.
    </p>
  {/if}
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}
    {#if editable}
      <button onclick={onclose}>Cancel</button>
      <button class="primary" onclick={save} disabled={busy || !name.trim()}>Save</button>
    {:else}
      <button class="primary" onclick={onclose}>Close</button>
    {/if}
  {/snippet}
</Modal>

<style>
  form { display: flex; flex-direction: column; gap: 12px; }
  dl { margin: 0; font-size: 12px; }
  dt { color: var(--muted); margin-top: 6px; }
  dd { margin: 0; }
  .mono { font-family: ui-monospace, monospace; font-size: 11.5px; word-break: break-all; }
  .note { font-size: 12px; margin: 0; }
</style>
