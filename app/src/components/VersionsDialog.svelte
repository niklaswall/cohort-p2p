<script lang="ts">
  import Modal from "./Modal.svelte";
  import Confirm from "./Confirm.svelte";
  import { open } from "@tauri-apps/plugin-dialog";
  import { api, errText, fmtDate, fmtSize, type VersionRow } from "../lib/api";
  let { room, node, name, canWrite, canPurge, downloadDir, onclose }: {
    room: string; node: string; name: string; canWrite: boolean; canPurge: boolean; downloadDir: string; onclose: () => void;
  } = $props();
  let purging = $state<VersionRow | null>(null);
  let versions = $state<VersionRow[]>([]);
  let error = $state("");
  let busy = $state(false);

  async function load() {
    try {
      versions = await api.listVersions(room, node);
    } catch (e) { error = errText(e); }
  }
  $effect(() => { load(); });

  const who = (v: VersionRow) => v.author_name ?? `${v.author.slice(0, 8)}…`;

  async function act(f: () => Promise<unknown>, close = false) {
    busy = true; error = "";
    try { await f(); if (close) onclose(); else await load(); } catch (e) { error = errText(e); } finally { busy = false; }
  }
  async function decrypt(v: VersionRow, choose: boolean) {
    let dest: string | null = null;
    if (choose) {
      const p = await open({ directory: true, multiple: false, defaultPath: downloadDir });
      if (typeof p !== "string") return;
      dest = p;
    }
    await act(() => api.exportVersion(room, node, v.id, dest));
  }
  const conflicts = $derived(versions.filter((v) => v.state === "conflict").length);
</script>

{#if purging}
  <Confirm title="Delete version permanently" danger ok="Delete permanently" onclose={() => { purging = null; void load(); }}
    message="This version of {name} from {fmtDate(purging.time)} is deleted for all members right away and cannot be restored. Parts it shares with other versions are kept."
    onconfirm={async () => { if (purging) await api.purgeVersion(room, node, purging.id); }} />
{:else}
<Modal title="Versions of {name}" {onclose} wide>
  {#if conflicts}
    <p class="text">
      {conflicts === 1 ? "Another version was" : `${conflicts} other versions were`} added at the same time as the current one, so
      nothing was overwritten. Decrypt them to compare, then make one current, or keep a version as a separate file.
    </p>
  {/if}
  <table>
    <thead><tr><th></th><th>By</th><th>Added</th><th class="num">Size</th></tr></thead>
    <tbody>
      {#each versions as v (v.id)}
        <tr class="meta">
          <td><span class={["badge", { warn: v.state === "conflict" }]}>{v.state === "old" ? "older" : v.state}</span></td>
          <td title={v.author}>{who(v)}</td>
          <td title="The file was last changed {fmtDate(v.mtime)}">{fmtDate(v.time)}</td>
          <td class="num">{fmtSize(v.size)}{#if !v.local}<span class="muted" title="Not stored on this device yet"> (remote)</span>{/if}</td>
        </tr>
        <tr>
          <td></td>
          <td class="acts" colspan="3">
            <button disabled={busy} onclick={() => decrypt(v, false)} title="Decrypt to {downloadDir}">Decrypt</button>
            <button disabled={busy} onclick={() => decrypt(v, true)}>Decrypt to…</button>
            {#if canWrite && v.state === "conflict"}
              <button disabled={busy} onclick={() => act(() => api.makeCurrent(room, node, v.id), true)}
                title="Replace the current version and all other versions with this one">Make current</button>
            {:else if canWrite && v.state === "old"}
              <button disabled={busy} onclick={() => act(() => api.makeCurrent(room, node, v.id), true)}
                title="Make this the current version again">Restore</button>
            {/if}
            {#if canWrite}
              <button disabled={busy} onclick={() => act(() => api.saveVersionAsFile(room, node, v.id), v.state === "conflict" && conflicts === 1)}
                title="Add this version as a new file next to {name}, named after its author">Save as separate file</button>
            {/if}
            {#if canPurge && v.state === "old"}
              <button class="danger" disabled={busy} onclick={() => (purging = v)}>Delete permanently…</button>
            {/if}
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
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
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .acts { white-space: normal; padding-top: 2px; }
  .acts button { margin: 0 4px 4px 0; }
  .acts button { padding: 2px 8px; font-size: 12px; }
  .badge { font-size: 10.5px; padding: 1px 6px; border-radius: 9px; background: var(--hover); color: var(--muted); }
  .badge.warn { background: color-mix(in srgb, var(--warn) 20%, transparent); color: var(--warn); }
</style>
