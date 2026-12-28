<script lang="ts">
  import Icon from "./Icon.svelte";
  import Self from "./TreeNode.svelte";
  import { byName, type DirNode } from "../lib/api";

  let { node, room, depth, selected, expanded, onselect, ontoggle, ondropnode, oncontext }: {
    node: DirNode; room: string; depth: number;
    selected: string | null; expanded: Set<string>;
    onselect: (room: string, dir: string) => void;
    ontoggle: (key: string) => void;
    ondropnode: (room: string, node: string, target: string) => void;
    /** Context menu of the room node; folders below it have none. */
    oncontext?: (e: MouseEvent) => void;
  } = $props();

  const key = $derived(`${room}/${node.id}`);
  const open = $derived(expanded.has(key));
  const kids = $derived([...node.children].sort(byName));
  let over = $state(false);

  function drop(e: DragEvent) {
    over = false;
    const data = e.dataTransfer?.getData("application/x-cohort-node");
    if (!data) return;
    e.preventDefault();
    const { room: r, ids } = JSON.parse(data) as { room: string; ids: string[] };
    if (r !== room) return;
    for (const id of ids) if (id !== node.id) ondropnode(room, id, node.id);
  }
</script>

<div
  class="row" class:sel={selected === key} class:over
  style:padding-left="{8 + depth * 14}px"
  role="treeitem" aria-selected={selected === key} aria-expanded={kids.length ? open : undefined} tabindex="-1"
  onclick={() => onselect(room, node.id)}
  oncontextmenu={oncontext}
  ondblclick={() => ontoggle(key)}
  onkeydown={(e) => e.key === "Enter" && onselect(room, node.id)}
  ondragover={(e) => { if (e.dataTransfer?.types.includes("application/x-cohort-node")) { e.preventDefault(); over = true; } }}
  ondragleave={() => (over = false)}
  ondrop={drop}
>
  <button class="twisty" class:hidden={!kids.length} aria-label={open ? "Collapse" : "Expand"}
    onclick={(e) => { e.stopPropagation(); ontoggle(key); }}><Icon name={open ? "chevron-down" : "chevron-right"} size={12} /></button>
  <span class="ico"><Icon name={open && kids.length ? "folder-open" : "folder"} fill /></span>
  <span class="name" title={node.name}>{node.name}</span>
</div>
{#if open}
  {#each kids as child (child.id)}
    <Self node={child} {room} depth={depth + 1} {selected} {expanded} {onselect} {ontoggle} {ondropnode} />
  {/each}
{/if}

<style>
  .row { display: flex; align-items: center; gap: 4px; height: 26px; padding-right: 8px; border-radius: 6px; cursor: default; user-select: none; }
  .row:hover { background: var(--hover); }
  .row.sel { background: var(--accent-soft); }
  .row.over { outline: 2px dashed var(--accent); outline-offset: -2px; }
  .twisty { width: 16px; height: 16px; padding: 0; border: none; background: none; color: var(--muted); display: grid; place-items: center; }
  .twisty.hidden { visibility: hidden; }
  .ico { display: flex; color: var(--accent); }
  .name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
