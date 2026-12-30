<script lang="ts">
  import Modal from "./Modal.svelte";
  import Confirm from "./Confirm.svelte";
  import Icon from "./Icon.svelte";
  import { api, errText, fmtDate, fmtSize, type DeletedRow } from "../lib/api";
  let { room, roomName, onclose }: { room: string; roomName: string; onclose: () => void } = $props();
  let items = $state<DeletedRow[] | null>(null);
  let retention = $state<number | null>(null);
  let error = $state("");
  let busy = $state(false);
  let purging = $state<DeletedRow | null>(null);

  async function load() {
    try {
      items = await api.deletedItems(room);
      retention = (await api.roomSettings(room)).retention_days;
    } catch (e) { error = errText(e); }
  }
  $effect(() => { load(); });

  async function restore(d: DeletedRow) {
    busy = true; error = "";
    try { await api.restoreDeleted(room, d.id); await load(); } catch (e) { error = errText(e); } finally { busy = false; }
  }
  const who = (d: DeletedRow) => d.deleted_by_name ?? `${d.deleted_by.slice(0, 8)}…`;
</script>

{#if purging}
  <Confirm title="Delete permanently" danger ok="Delete permanently" onclose={() => { purging = null; void load(); }}
    message="“{purging.name}” is deleted for all members right away, including its older versions, and cannot be restored."
    onconfirm={async () => { if (purging) await api.purgeDeleted(room, purging.id); }} />
{:else}
<Modal title="Deleted files in {roomName}" {onclose} wide>
  {#if retention !== null}
    <p class="muted text">Deleted files and folders can be restored for {retention} {retention === 1 ? "day" : "days"}. Restoring puts them back
      where they were, together with deleted folders around them.</p>
  {/if}
  {#if items && !items.length}
    <p class="text">Nothing to restore.</p>
  {:else if items}
    <table>
      <thead><tr><th>Name</th><th>Deleted</th><th>By</th><th class="num">Size</th></tr></thead>
      <tbody>
        {#each items as d (d.id)}
          <tr class="meta">
            <td><span class="name"><Icon name={d.is_dir ? "folder" : "file"} fill={d.is_dir} />{d.name}</span>
              <span class="muted">in {d.folder}{#if d.is_dir}, {d.files} {d.files === 1 ? "file" : "files"}{/if}</span></td>
            <td>{fmtDate(d.deleted_at)}</td>
            <td title={d.deleted_by}>{who(d)}</td>
            <td class="num">{fmtSize(d.size)}</td>
          </tr>
          <tr>
            <td class="acts" colspan="4">
              {#if d.can_restore}<button disabled={busy} onclick={() => restore(d)}>Restore</button>{/if}
              {#if d.can_purge}<button class="danger" disabled={busy} onclick={() => (purging = d)}>Delete permanently…</button>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}<button class="primary" onclick={onclose}>Close</button>{/snippet}
</Modal>
{/if}

<style>
  .text { margin: 0; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th { text-align: left; font-weight: 500; color: var(--muted); font-size: 12px; padding: 4px 6px; border-bottom: 1px solid var(--border); }
  td { padding: 6px; border-bottom: 1px solid var(--border); white-space: nowrap; }
  .meta td { border-bottom: none; padding-bottom: 2px; }
  .name { display: inline-flex; align-items: center; gap: 6px; margin-right: 6px; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .acts { padding-top: 2px; }
  .acts button { padding: 2px 8px; font-size: 12px; margin-right: 4px; }
</style>
