<script lang="ts" module>
  export interface Row {
    key: string; id: string; room: string; name: string; is_dir: boolean; size: number | null;
    created: number; updated: number; conflicts?: number; local?: boolean; roomName?: string; path?: string; parent?: string;
  }
</script>

<script lang="ts">
  import Icon from "./Icon.svelte";
  import { collator, fmtDate, fmtSize } from "../lib/api";
  import { beginDrag, drag, dropKey } from "../lib/drag.svelte";

  type Col = "name" | "size" | "created" | "updated" | "room";

  let { rows, selection = $bindable(), showRoom = false, empty = "This folder is empty.", candrag, onopen, oncontext, onversions }: {
    rows: Row[]; selection: Set<string>; showRoom?: boolean; empty?: string;
    candrag: (r: Row) => boolean;
    onopen: (r: Row) => void; oncontext: (e: MouseEvent, r: Row | null) => void; onversions: (r: Row) => void;
  } = $props();

  let sortCol = $state<Col>("name");
  let asc = $state(true);
  let anchor: string | null = null;

  const sorted = $derived.by(() => {
    const dir = asc ? 1 : -1;
    const cmp = (a: Row, b: Row): number => {
      switch (sortCol) {
        case "size": return ((a.size ?? -1) - (b.size ?? -1)) * dir || collator.compare(a.name, b.name);
        case "created": return (a.created - b.created) * dir;
        case "updated": return (a.updated - b.updated) * dir;
        case "room": return collator.compare(a.roomName ?? "", b.roomName ?? "") * dir || collator.compare(a.path ?? "", b.path ?? "");
        default: return collator.compare(a.name, b.name) * dir;
      }
    };
    // Folders first, like most file managers.
    return [...rows].sort((a, b) => Number(b.is_dir) - Number(a.is_dir) || cmp(a, b));
  });

  function sortBy(c: Col) {
    if (sortCol === c) asc = !asc; else { sortCol = c; asc = c === "name" || c === "room"; }
  }

  function click(e: MouseEvent, r: Row) {
    const s = new Set(e.ctrlKey || e.metaKey ? selection : []);
    if (e.shiftKey && anchor) {
      const keys = sorted.map((x) => x.key);
      const [a, b] = [keys.indexOf(anchor), keys.indexOf(r.key)].sort((x, y) => x - y);
      if (a >= 0) keys.slice(a, b + 1).forEach((k) => s.add(k));
    } else if ((e.ctrlKey || e.metaKey) && s.has(r.key)) {
      s.delete(r.key);
      anchor = r.key;
    } else {
      s.add(r.key);
      anchor = r.key;
    }
    selection = s;
  }

  function context(e: MouseEvent, r: Row) {
    e.preventDefault();
    if (!selection.has(r.key)) { selection = new Set([r.key]); anchor = r.key; }
    oncontext(e, r);
  }

  function pointerdown(e: PointerEvent, r: Row) {
    beginDrag(e, () => {
      if (!candrag(r)) return null;
      if (!selection.has(r.key)) { selection = new Set([r.key]); anchor = r.key; }
      const picked = sorted.filter((x) => selection.has(x.key) && x.room === r.room);
      return { room: r.room, ids: picked.map((x) => x.id), label: picked.length === 1 ? r.name : `${picked.length} items` };
    });
  }

  function keydown(e: KeyboardEvent) {
    if (e.key === "a" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); selection = new Set(rows.map((r) => r.key)); }
    if (e.key === "Enter") { const r = sorted.find((x) => selection.has(x.key)); if (r) onopen(r); }
  }
  const arrow = (c: Col): "chevron-up" | "chevron-down" | null => (sortCol === c ? (asc ? "chevron-up" : "chevron-down") : null);
</script>

<div class="wrap" data-drag-scroll role="grid" tabindex="0" onkeydown={keydown}
  oncontextmenu={(e) => { if (e.target === e.currentTarget) { e.preventDefault(); selection = new Set(); oncontext(e, null); } }}
  onclick={(e) => { if (e.target === e.currentTarget) selection = new Set(); }}>
  <table>
    <colgroup>
      <col class="c-name" />
      {#if showRoom}<col class="c-room" />{/if}
      <col class="c-size" /><col class="c-date" /><col class="c-date" />
    </colgroup>
    <thead>
      <tr>
        <th onclick={() => sortBy("name")}>Name{#if arrow("name")}<Icon name={arrow("name")!} size={12} />{/if}</th>
        {#if showRoom}<th onclick={() => sortBy("room")}>Location{#if arrow("room")}<Icon name={arrow("room")!} size={12} />{/if}</th>{/if}
        <th class="num" onclick={() => sortBy("size")}>Size{#if arrow("size")}<Icon name={arrow("size")!} size={12} />{/if}</th>
        <th onclick={() => sortBy("created")}>Created{#if arrow("created")}<Icon name={arrow("created")!} size={12} />{/if}</th>
        <th onclick={() => sortBy("updated")}>Updated{#if arrow("updated")}<Icon name={arrow("updated")!} size={12} />{/if}</th>
      </tr>
    </thead>
    <tbody>
      {#each sorted as r (r.key)}
        <tr class:sel={selection.has(r.key)} class:over={r.is_dir && drag.over === dropKey(r.room, r.id)}
          class:moving={drag.items?.room === r.room && drag.items.ids.includes(r.id)}
          data-drop-room={r.is_dir ? r.room : undefined} data-drop-dir={r.is_dir ? r.id : undefined}
          onclick={(e) => click(e, r)} ondblclick={() => onopen(r)} oncontextmenu={(e) => context(e, r)}
          onpointerdown={(e) => pointerdown(e, r)}>
          <td class="name" title={r.name}>
            <span class="ico" class:dir={r.is_dir}><Icon name={r.is_dir ? "folder" : "file"} fill={r.is_dir} /></span>
            <span class="label">{r.name}</span>
            {#if r.conflicts}<button class="badge warn" title="{r.conflicts} concurrent version(s) kept: show versions"
              onpointerdown={(e) => e.stopPropagation()} ondblclick={(e) => e.stopPropagation()}
              onclick={(e) => { e.stopPropagation(); onversions(r); }}>conflict</button>{/if}
            {#if !r.is_dir && r.local === false}<span class="badge" title="Content not stored on this device yet">remote</span>{/if}
          </td>
          {#if showRoom}<td class="loc" title="{r.roomName}{r.path}"><b>{r.roomName}</b> <span class="muted">{r.path}</span></td>{/if}
          <td class="num">{r.is_dir ? "" : fmtSize(r.size)}</td>
          <td>{fmtDate(r.created)}</td>
          <td>{fmtDate(r.updated)}</td>
        </tr>
      {/each}
    </tbody>
  </table>
  {#if !rows.length}<div class="empty muted">{empty}</div>{/if}
</div>

<style>
  .wrap { height: 100%; overflow: auto; outline: none; }
  table { width: 100%; border-collapse: collapse; table-layout: fixed; }
  .c-size { width: 100px; }
  .c-date { width: 170px; }
  .c-room { width: 32%; }
  th {
    position: sticky; top: 0; background: var(--panel); text-align: left; font-weight: 500; color: var(--muted);
    font-size: 12px; padding: 7px 10px; border-bottom: 1px solid var(--border); cursor: pointer; user-select: none; white-space: nowrap;
  }
  th:hover { color: var(--text); }
  td { padding: 0 10px; height: 28px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; user-select: none; }
  tbody tr:hover { background: var(--hover); }
  tbody tr.sel { background: var(--accent-soft); }
  tbody tr.over { outline: 2px dashed var(--accent); outline-offset: -2px; background: var(--accent-soft); }
  tbody tr.moving { opacity: 0.5; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  td:not(.name):not(.loc) { color: var(--muted); font-variant-numeric: tabular-nums; }
  .name { display: flex; align-items: center; gap: 7px; height: 28px; }
  .label { overflow: hidden; text-overflow: ellipsis; }
  .ico { flex: none; display: flex; color: var(--muted); }
  .ico.dir { color: var(--accent); }
  th :global(.icon) { margin-left: 3px; vertical-align: -2px; }
  .badge { flex: none; font-size: 10.5px; padding: 1px 6px; border-radius: 9px; background: var(--hover); color: var(--muted); }
  .badge.warn { background: color-mix(in srgb, var(--warn) 20%, transparent); color: var(--warn); }
  button.badge { border: none; font-size: 10.5px; line-height: normal; }
  button.badge.warn:hover { background: color-mix(in srgb, var(--warn) 32%, transparent); }
  .empty { padding: 40px; text-align: center; }
</style>
