<script lang="ts">
  import Icon from "./Icon.svelte";
  import TreeNode from "./TreeNode.svelte";
  import { byName, type DirNode, type RoomSummary, ROOT } from "../lib/api";

  let { rooms, trees, selected, expanded, onsearch, onselect, ontoggle, candrag, oncreate, onjoin, onroommenu }: {
    rooms: RoomSummary[]; trees: Record<string, DirNode>;
    selected: string | null; expanded: Set<string>;
    onsearch: () => void;
    onselect: (room: string, dir: string) => void;
    ontoggle: (key: string) => void;
    candrag: (room: string) => boolean;
    oncreate: () => void; onjoin: () => void;
    onroommenu: (e: MouseEvent, room: string) => void;
  } = $props();

  const sorted = $derived([...rooms].sort(byName));
</script>

<nav class="side" aria-label="Rooms">
  <div class="tree" data-drag-scroll role="tree">
    <div class="row search" class:sel={selected === "search"} role="treeitem" aria-selected={selected === "search"}
      tabindex="0" onclick={onsearch} onkeydown={(e) => e.key === "Enter" && onsearch()}>
      <span class="ico"><Icon name="search" /></span><span>Search</span>
    </div>
    <div class="sep"></div>
    {#each sorted as r (r.id)}
      {#if r.pending}
        <div class="row" class:sel={selected === `${r.id}/${ROOT}`} role="treeitem" aria-selected={selected === `${r.id}/${ROOT}`}
          tabindex="-1" oncontextmenu={(e) => onroommenu(e, r.id)} onclick={() => onselect(r.id, ROOT)} onkeydown={(e) => e.key === "Enter" && onselect(r.id, ROOT)}>
          <span class="twisty"></span><span class="ico muted"><Icon name="hourglass" /></span>
          <span class="name pending" title="Waiting to sync">{r.name}</span>
        </div>
      {:else if trees[r.id]}
        <div class="room">
          <TreeNode node={{ ...trees[r.id], name: r.name }} room={r.id} depth={0} {selected} {expanded} {onselect} {ontoggle} {candrag} oncontext={(e) => onroommenu(e, r.id)} />
          {#if r.alerts}<span class="alert" title="{r.alerts} {r.alerts === 1 ? 'alert' : 'alerts'}: open the room to see">{r.alerts}</span>{/if}
        </div>
      {/if}
    {:else}
      <p class="empty muted">No rooms yet. Create one, or join with an invite.</p>
    {/each}
  </div>
  <div class="foot">
    <button onclick={oncreate}><Icon name="plus" size={14} /> New room</button>
    <button onclick={onjoin}>Join…</button>
  </div>
</nav>

<style>
  .side { display: flex; flex-direction: column; height: 100%; background: var(--sidebar); border-right: 1px solid var(--border); }
  .tree { flex: 1; overflow: auto; padding: 8px 6px; }
  .row { display: flex; align-items: center; gap: 4px; height: 26px; padding: 0 8px; border-radius: 6px; user-select: none; cursor: default; }
  .row:hover { background: var(--hover); }
  .row.sel { background: var(--accent-soft); }
  .search { font-weight: 500; gap: 8px; }
  .twisty { width: 16px; }
  .ico { display: flex; }
  .foot button { display: inline-flex; align-items: center; justify-content: center; gap: 5px; }
  .name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .pending { color: var(--muted); font-style: italic; }
  .room :global(> .row:first-child) { font-weight: 600; }
  .room { position: relative; }
  .alert { position: absolute; right: 8px; top: 5px; min-width: 16px; height: 16px; padding: 0 4px; border-radius: 8px;
    background: var(--warn); color: white; font-size: 10.5px; font-weight: 600; text-align: center; line-height: 16px; pointer-events: none; }
  .sep { height: 1px; background: var(--border); margin: 6px 4px; }
  .empty { padding: 8px 10px; line-height: 1.45; font-size: 12.5px; }
  .foot { display: flex; gap: 6px; padding: 8px; border-top: 1px solid var(--border); }
  .foot button { flex: 1; }
</style>
