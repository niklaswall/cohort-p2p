<script lang="ts">
  import Icon from "./components/Icon.svelte";
  import { onMount, untrack } from "svelte";
  import { listen } from "@tauri-apps/api/event";
  import { getCurrentWebview } from "@tauri-apps/api/webview";
  import { open } from "@tauri-apps/plugin-dialog";
  import { api, errText, isProgram, ROOT, type AppInfo, type DirNode, type NetInfo, type OpenedInfo, type OpInfo, type RoomStatus, type RoomSummary, type UpdateInfo } from "./lib/api";
  import { drag, dropKey, setDragHandlers, type DragItems, type DropTarget } from "./lib/drag.svelte";
  import Unlock from "./components/Unlock.svelte";
  import Sidebar from "./components/Sidebar.svelte";
  import FileTable, { type Row } from "./components/FileTable.svelte";
  import StatusBar from "./components/StatusBar.svelte";
  import Modal from "./components/Modal.svelte";
  import Prompt from "./components/Prompt.svelte";
  import VersionsDialog from "./components/VersionsDialog.svelte";
  import Confirm from "./components/Confirm.svelte";
  import CreateRoom from "./components/CreateRoom.svelte";
  import InviteDialog from "./components/InviteDialog.svelte";
  import RoomSettings from "./components/RoomSettings.svelte";
  import JoinDialog from "./components/JoinDialog.svelte";
  import MembersDialog from "./components/MembersDialog.svelte";
  import DeleteRoom from "./components/DeleteRoom.svelte";
  import LeaveRoom from "./components/LeaveRoom.svelte";
  import DeletedDialog from "./components/DeletedDialog.svelte";
  import AlertBanner from "./components/AlertBanner.svelte";
  import RekeyDialog from "./components/RekeyDialog.svelte";
  import OpenedChanged from "./components/OpenedChanged.svelte";
  import NetworkDialog from "./components/NetworkDialog.svelte";
  import AboutDialog from "./components/AboutDialog.svelte";
  import UpdateDialog from "./components/UpdateDialog.svelte";

  type View = { kind: "search" } | { kind: "room"; room: string; dir: string };
  type Dialog =
    | { kind: "mkdir" } | { kind: "rename"; row: Row } | { kind: "delete"; rows: Row[] } | { kind: "versions"; row: Row }
    | { kind: "create" } | { kind: "join" } | { kind: "invite" } | { kind: "members" } | { kind: "network" } | { kind: "about" } | { kind: "forget" }
    | { kind: "run"; row: Row } | { kind: "discard"; names: string[]; then: "lock" | "quit" } | { kind: "deleteRoom"; room: RoomSummary } | { kind: "roomSettings"; room: RoomSummary } | { kind: "leave"; room: RoomSummary } | { kind: "deleted"; room: RoomSummary } | { kind: "rekey" } | null;

  let info = $state<AppInfo | null>(null);
  let rooms = $state<RoomSummary[]>([]);
  let trees = $state<Record<string, DirNode>>({});
  let expanded = $state(new Set<string>());
  let view = $state<View>({ kind: "search" });
  let rows = $state<Row[]>([]);
  let selection = $state(new Set<string>());
  let status = $state<RoomStatus | null>(null);
  let ops = $state<OpInfo[]>([]);
  let nets = $state<NetInfo[]>([]);
  let dialog = $state<Dialog>(null);
  let opened = $state<OpenedInfo[]>([]);
  /** The next changed file to ask about. */
  const changed = $derived(opened.find((f) => f.stage === "changed") ?? null);
  let menu = $state<{ x: number; y: number; row: Row | null; room?: RoomSummary } | null>(null);
  const menuRoom = $derived(menu?.room ?? null);
  const menuRow = $derived(menu?.row ?? null);
  let toast = $state("");
  let leftovers = $state<string[]>([]);
  /** A newer release, until the user installs it or chooses "Later". */
  let update = $state<UpdateInfo | null>(null);
  let version = $state("");
  let lastUpdateCheck = 0;
  let query = $state("");
  let dropping = $state(false);

  const here = $derived(view.kind === "room" ? view : null);
  const room = $derived(here ? rooms.find((r) => r.id === here.room) ?? null : null);
  const net = $derived(room ? nets.find((n) => n.roomId === room.id) ?? null : null);
  const role = $derived(room?.role ?? null);
  const rank = (r: string | null) => ["replica", "reader", "writer", "admin", "owner"].indexOf(r ?? "");
  const canRead = $derived(rank(role) >= 1);
  const canWrite = $derived(rank(role) >= 2 && !room?.pending);
  const canInvite = $derived(rank(role) >= 3 && !room?.pending);
  const canWriteIn = (id: string) => rank(rooms.find((x) => x.id === id)?.role ?? null) >= 2;
  const canPurgeIn = (id: string) => rank(rooms.find((x) => x.id === id)?.role ?? null) >= 3;
  const selKey = $derived(view.kind === "room" ? `${view.room}/${view.dir}` : view.kind);
  const selectedRows = $derived(rows.filter((r) => selection.has(r.key)));

  // Breadcrumb path from the room root to the current folder.
  const crumbs = $derived.by(() => {
    if (view.kind !== "room" || !trees[view.room]) return [] as DirNode[];
    const target = view.dir;
    const walk = (n: DirNode, acc: DirNode[]): DirNode[] | null => {
      const here = [...acc, n];
      if (n.id === target) return here;
      for (const c of n.children) { const r = walk(c, here); if (r) return r; }
      return null;
    };
    const path = walk(trees[view.room], []) ?? [];
    if (path.length) path[0] = { ...path[0], name: room?.name ?? path[0].name };
    return path;
  });

  function flash(msg: string) {
    toast = msg;
    setTimeout(() => { if (toast === msg) toast = ""; }, 5000);
  }
  async function guard(p: Promise<unknown>) {
    try { await p; } catch (e) { flash(errText(e)); }
  }

  async function loadInfo() { info = await api.appInfo(); }

  async function refreshRooms() {
    rooms = await api.listRooms();
    const t: Record<string, DirNode> = {};
    await Promise.all(rooms.filter((r) => !r.pending).map(async (r) => { t[r.id] = await api.dirTree(r.id); }));
    trees = t;
    if (view.kind === "room" && !rooms.some((r) => r.id === (view as { room: string }).room)) view = { kind: "search" };
  }

  async function loadView() {
    if (view.kind === "search") { await runSearch(); status = null; return; }
    const v = view;
    if (room?.pending) { rows = []; } else {
      try {
        const list = await api.listDir(v.room, v.dir);
        rows = list.map((f) => ({ ...f, key: `${v.room}/${f.id}`, room: v.room }));
      } catch {
        // Folder vanished (deleted or merged away): go to the room root.
        view = { kind: "room", room: v.room, dir: ROOT };
        return;
      }
    }
    const keep = new Set(rows.map((r) => r.key));
    selection = new Set([...selection].filter((k) => keep.has(k)));
    await refreshStatus();
  }

  async function refreshStatus() {
    status = view.kind === "room" ? await api.roomStatus(view.room).catch(() => null) : null;
  }

  let searchTimer: ReturnType<typeof setTimeout> | undefined;
  async function runSearch() {
    const hits = query.trim() ? await api.search(query) : [];
    rows = hits.map((h) => ({ ...h, key: `${h.room_id}/${h.id}`, room: h.room_id, roomName: h.room_name, path: h.path, parent: h.parent_id }));
  }
  function onQuery() { clearTimeout(searchTimer); searchTimer = setTimeout(runSearch, 150); }

  function select(roomId: string, dir: string) {
    view = { kind: "room", room: roomId, dir };
    selection = new Set();
    menu = null;
  }
  function toggle(key: string) {
    const s = new Set(expanded);
    if (s.has(key)) s.delete(key); else s.add(key);
    expanded = s;
  }
  function expandTo(roomId: string, dir: string) {
    const s = new Set(expanded);
    const walk = (n: DirNode, acc: string[]): string[] | null => {
      if (n.id === dir) return acc;
      for (const c of n.children) { const r = walk(c, [...acc, `${roomId}/${n.id}`]); if (r) return r; }
      return null;
    };
    for (const k of (trees[roomId] && walk(trees[roomId], [])) ?? []) s.add(k);
    expanded = s;
  }

  function openRow(r: Row) {
    if (r.is_dir) { expandTo(r.room, r.id); select(r.room, r.id); return; }
    if (isProgram(r.name)) dialog = { kind: "run", row: r };
    else void guard(api.openFile(r.room, r.id));
  }

  function showInFolder(r: Row) {
    const parent = r.parent ?? ROOT;
    expandTo(r.room, parent);
    select(r.room, parent);
    selection = new Set([r.key]);
  }

  // ---------------------------------------------------------- actions

  async function addFiles(directory: boolean) {
    if (view.kind !== "room") return;
    const picked = await open({ multiple: true, directory });
    const paths = Array.isArray(picked) ? picked : picked ? [picked] : [];
    if (paths.length) await guard(api.importPaths(view.room, view.dir, paths));
  }

  async function decrypt(target: Row[], choose: boolean) {
    if (!target.length) return;
    let dest: string | null = null;
    if (choose) {
      const p = await open({ directory: true, multiple: false, defaultPath: info?.downloadDir });
      if (typeof p !== "string") return;
      dest = p;
    }
    // Group by room (search results can span rooms).
    const byRoom = new Map<string, string[]>();
    for (const r of target) byRoom.set(r.room, [...(byRoom.get(r.room) ?? []), r.id]);
    for (const [rid, ids] of byRoom) await guard(api.exportNodes(rid, ids, dest));
  }

  function findDir(n: DirNode | undefined, id: string): DirNode | null {
    if (!n || n.id === id) return n ?? null;
    for (const c of n.children) { const r = findDir(c, id); if (r) return r; }
    return null;
  }
  const canMoveIn = (roomId: string) => {
    const r = rooms.find((x) => x.id === roomId);
    return !!r && !r.pending && rank(r.role) >= 2;
  };

  /** Moves stay inside a room: another room has other keys and members. */
  function canDrop(items: DragItems, target: DropTarget): boolean {
    if (items.room !== target.room || !canMoveIn(target.room)) return false;
    const tree = trees[target.room];
    // Not into a dragged folder or anything below it.
    if (items.ids.some((id) => { const d = findDir(tree, id); return d && findDir(d, target.dir); })) return false;
    // Not where everything already is.
    const inTarget = new Set(findDir(tree, target.dir)?.children.map((c) => c.id));
    for (const r of rows) {
      const parent = view.kind === "room" ? view.dir : r.parent;
      if (r.room === target.room && parent === target.dir) inTarget.add(r.id);
    }
    return !items.ids.every((id) => inTarget.has(id));
  }
  setDragHandlers({
    allowed: canDrop,
    drop: (items, t) => { void guard(api.moveNodes(items.room, items.ids, t.dir)); },
    hover: (t) => {
      const key = dropKey(t.room, t.dir);
      if (drag.items?.room === t.room && !expanded.has(key)) toggle(key);
    },
  });

  function contextMenu(e: MouseEvent, r: Row | null) {
    menu = { x: Math.min(e.clientX, window.innerWidth - 220), y: Math.min(e.clientY, window.innerHeight - 260), row: r };
  }

  function roomMenu(e: MouseEvent, id: string) {
    e.preventDefault();
    e.stopPropagation();
    const r = rooms.find((x) => x.id === id);
    if (!r) return;
    select(id, ROOT);
    menu = { x: e.clientX, y: Math.min(e.clientY, window.innerHeight - 230), row: null, room: r };
  }

  async function requestLock() {
    const names = await api.unsavedOpened();
    if (names.length) dialog = { kind: "discard", names, then: "lock" };
    else await lock();
  }

  /** Look for a new release once a day, if the user has not turned it off. */
  async function dailyUpdateCheck() {
    if (!info?.unlocked || Date.now() - lastUpdateCheck < 24 * 3600_000) return;
    lastUpdateCheck = Date.now();
    try {
      const s = await api.updateSettings();
      version = s.version;
      if (s.check && s.supported) update = await api.checkUpdate();
    } catch (e) { console.warn(errText(e)); } // offline, for example; "About" shows errors
  }

  async function lock() {
    await api.lock();
    update = null; lastUpdateCheck = 0;
    rooms = []; trees = {}; rows = []; status = null; view = { kind: "search" }; query = "";
    await loadInfo();
  }

  async function afterUnlock() {
    await loadInfo();
    void dailyUpdateCheck();
    void api.openedLeftovers().then((l) => { leftovers = l; });
    await refreshRooms();
    const first = [...rooms].sort((a, b) => a.name.localeCompare(b.name))[0];
    if (first && !first.pending) { expanded = new Set([`${first.id}/${ROOT}`]); select(first.id, ROOT); }
  }

  // Reload the right pane whenever the view changes.
  $effect(() => {
    void view;
    untrack(() => { if (info?.unlocked) loadView(); });
  });

  onMount(() => {
    loadInfo();
    const unsubs: Array<Promise<() => void>> = [
      listen<OpInfo[]>("ops", (e) => { ops = e.payload; }),
      listen<OpenedInfo[]>("opened", (e) => { opened = e.payload; }),
      listen<string[]>("quit-blocked", (e) => { dialog = { kind: "discard", names: e.payload, then: "quit" }; }),
      listen<NetInfo[]>("net", (e) => { nets = e.payload; }),
      listen<string>("room-changed", async (e) => {
        await refreshRooms();
        if (view.kind === "search" || (view.kind === "room" && view.room === e.payload)) await loadView();
      }),
      getCurrentWebview().onDragDropEvent((e) => {
        const t = e.payload.type;
        if (t === "over" || t === "enter") dropping = view.kind === "room" && canWrite;
        else if (t === "leave") dropping = false;
        else if (t === "drop") {
          dropping = false;
          if (view.kind === "room" && canWrite && e.payload.paths.length) guard(api.importPaths(view.room, view.dir, e.payload.paths));
        }
      }),
    ];
    const timer = setInterval(() => { if (info?.unlocked) refreshStatus(); }, 4000);
    const updateTimer = setInterval(dailyUpdateCheck, 3600_000);
    return () => { clearInterval(timer); clearInterval(updateTimer); unsubs.forEach((u) => u.then((f) => f())); };
  });

  function globalKey(e: KeyboardEvent) {
    if (dialog || changed || update || !info?.unlocked) return;
    if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) return;
    if (e.key === "F2" && selectedRows.length === 1 && canWrite) dialog = { kind: "rename", row: selectedRows[0] };
    // Mac keyboards have no Delete key; Finder uses Cmd+Backspace.
    const del = e.key === "Delete" || (e.key === "Backspace" && e.metaKey);
    if (del && selectedRows.length && canWrite) dialog = { kind: "delete", rows: selectedRows };
    if (e.key === "f" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); view = { kind: "search" }; }
    if (e.key === "Backspace" && !e.metaKey && view.kind === "room" && crumbs.length > 1) select(view.room, crumbs[crumbs.length - 2].id);
  }
</script>

<svelte:window onkeydown={globalKey} onclick={() => (menu = null)} />

{#if !info}
  <div></div>
{:else if !info.unlocked}
  <Unlock exists={info.keystoreExists} dataDir={info.dataDir} onunlocked={afterUnlock} />
{:else}
  <div class="app">
    <div class="side">
      <Sidebar {rooms} {trees} selected={selKey} {expanded}
        onsearch={() => { view = { kind: "search" }; selection = new Set(); }}
        onselect={select} ontoggle={toggle} candrag={canMoveIn}
        oncreate={() => (dialog = { kind: "create" })} onjoin={() => (dialog = { kind: "join" })} onroommenu={roomMenu} />
    </div>

    <main class="main" class:dropping>
      <header class="toolbar">
        {#if view.kind === "search"}
          <!-- svelte-ignore a11y_autofocus -->
          <input class="search" type="search" placeholder="Search all rooms" bind:value={query} oninput={onQuery} autofocus />
          <span class="grow"></span>
          <button onclick={() => decrypt(selectedRows.filter((r) => rank(rooms.find((x) => x.id === r.room)?.role ?? null) >= 1), false)}
            disabled={!selectedRows.length}><Icon name="download" size={14} /> Decrypt to Downloads</button>
        {:else}
          <nav class="crumbs" aria-label="Path">
            {#each crumbs as c, i (c.id)}
              {#if i}<span class="muted sep"><Icon name="chevron-right" size={12} /></span>{/if}
              <button class="crumb" class:cur={i === crumbs.length - 1} class:over={drag.over === dropKey(here?.room ?? "", c.id)}
                data-drop-room={here?.room} data-drop-dir={c.id} onclick={() => view.kind === "room" && select(view.room, c.id)}>{c.name}</button>
            {:else}
              <b>{room?.name}</b>
            {/each}
          </nav>
          <span class="grow"></span>
          <button onclick={() => (dialog = { kind: "mkdir" })} disabled={!canWrite} title="New folder"><Icon name="plus" size={14} /> Folder</button>
          <button onclick={() => addFiles(false)} disabled={!canWrite} title="Encrypt and add files">Add files…</button>
          <button onclick={() => addFiles(true)} disabled={!canWrite} title="Encrypt and add a folder">Add folder…</button>
          <button onclick={() => decrypt(selectedRows, false)} disabled={!canRead || !selectedRows.length}
            title="Decrypt the selection to {info.downloadDir}"><Icon name="download" size={14} /> Decrypt</button>
          <button onclick={() => (dialog = { kind: "members" })} disabled={!room || room.pending} title="Members and your name">Members</button>
          <button onclick={() => (dialog = { kind: "invite" })} disabled={!canInvite} title="Invite a member">Invite…</button>
        {/if}
        <button onclick={() => (dialog = { kind: "network" })} title="Network status and relays">Network</button>
        <button class="icon" onclick={() => guard(requestLock())} title="Lock (forget keys in memory)" aria-label="Lock"><Icon name="lock" /></button>
      </header>

      <section class="content">
        {#if room?.pending}
          <div class="pending">
            <h3>{room.name}</h3>
            <p>You accepted an invite to this room as <b>{room.role}</b>. It syncs and receives its keys as soon as
              a member is reachable.</p>
            <p class="muted">
              {#if !net}Starting network…{:else if net.peers === 0 && net.sessions === 0}Trying to reach the inviter…{:else}Connected, syncing…{/if}
              {#if net?.lastError}<br /><small>Last problem: {net.lastError}</small>{/if}
            </p>
            <button class="danger" onclick={() => (dialog = { kind: "forget" })}>Forget this invite</button>
          </div>
        {:else}
          {#if view.kind === "room" && room && room.alerts}
            <AlertBanner room={room.id} count={room.alerts} onmembers={() => (dialog = { kind: "members" })}
              onrekey={() => (dialog = { kind: "rekey" })} onchange={refreshRooms} />
          {/if}
          <FileTable {rows} bind:selection showRoom={view.kind === "search"}
            empty={view.kind === "search" ? (query.trim() ? "No matches." : "Type to search file and folder names in all rooms.") : canWrite ? "This folder is empty. Drop files here to encrypt and add them." : "This folder is empty."}
            candrag={(r) => canMoveIn(r.room)} onopen={openRow} oncontext={contextMenu}
            onversions={(r) => (dialog = { kind: "versions", row: r })} />
        {/if}
      </section>
      {#if dropping}<div class="dropzone">Drop to encrypt into this folder</div>{/if}
    </main>

    <div class="status">
      <StatusBar {ops} {status} {net} roomName={room?.name ?? null} {version} onabout={() => (dialog = { kind: "about" })} />
    </div>
  </div>

  {#if drag.items}
    <div class="ghost" class:ok={drag.over} style:left="{drag.x + 12}px" style:top="{drag.y + 10}px">{drag.items.label}</div>
  {/if}

  {#if menu}
    <div class="menu" style:left="{menu.x}px" style:top="{menu.y}px" role="menu">
      {#if menuRoom}
        {@render roomMenuItems(menuRoom)}
      {:else if menuRow}
        {@render rowMenu(menuRow, rooms.find((x) => x.id === menuRow.room)?.role ?? null)}
      {:else if here}
        <button role="menuitem" disabled={!canWrite} onclick={() => (dialog = { kind: "mkdir" })}>New folder…</button>
        <button role="menuitem" disabled={!canWrite} onclick={() => addFiles(false)}>Add files…</button>
        <button role="menuitem" disabled={!canWrite} onclick={() => addFiles(true)}>Add folder…</button>
      {/if}
    </div>
  {/if}

  {#if toast}<div class="toast" role="alert">{toast}<button class="icon" onclick={() => (toast = "")} aria-label="Dismiss"><Icon name="close" size={14} /></button></div>{/if}

  {#if dialog?.kind === "mkdir" && here}
    {@render mkdirDialog(here.room, here.dir)}
  {:else if dialog?.kind === "versions"}
    <VersionsDialog room={dialog.row.room} node={dialog.row.id} name={dialog.row.name} downloadDir={info.downloadDir}
      onclose={() => (dialog = null)} canWrite={canWriteIn(dialog.row.room)} canPurge={canPurgeIn(dialog.row.room)} />
  {:else if dialog?.kind === "rename"}
    {@render renameDialog(dialog.row)}
  {:else if dialog?.kind === "delete"}
    {@render deleteDialog(dialog.rows)}
  {:else if dialog?.kind === "create"}
    <CreateRoom onclose={() => (dialog = null)}
      oncreated={async (id) => { await refreshRooms(); expanded = new Set([...expanded, `${id}/${ROOT}`]); select(id, ROOT); }} />
  {:else if dialog?.kind === "join"}
    <JoinDialog onclose={() => (dialog = null)} onjoined={async (id) => { await refreshRooms(); select(id, ROOT); }} />
  {:else if dialog?.kind === "invite" && room}
    <InviteDialog room={room.id} roomName={room.name} myRole={room.role} downloadDir={info.downloadDir} onclose={() => (dialog = null)} />
  {:else if dialog?.kind === "network"}
    <NetworkDialog {rooms} {nets} onclose={() => (dialog = null)} />
  {:else if dialog?.kind === "about"}
    <AboutDialog onclose={() => (dialog = null)} onupdate={(u) => { dialog = null; update = u; }} />
  {:else if dialog?.kind === "members" && room}
    <MembersDialog room={room.id} roomName={room.name} myRole={room.role} onclose={() => (dialog = null)}
      onleave={() => { if (room) dialog = { kind: "leave", room }; }} />
  {:else if dialog?.kind === "roomSettings"}
    <RoomSettings room={dialog.room.id} onclose={() => (dialog = null)} />
  {:else if dialog?.kind === "rekey" && room}
    <RekeyDialog room={room.id} onclose={() => { dialog = null; void refreshRooms(); }} />
  {:else if dialog?.kind === "deleted"}
    <DeletedDialog room={dialog.room.id} roomName={dialog.room.name} onclose={() => (dialog = null)} />
  {:else if dialog?.kind === "leave"}
    <LeaveRoom room={dialog.room} onclose={() => (dialog = null)} onleft={refreshRooms} />
  {:else if dialog?.kind === "deleteRoom"}
    <DeleteRoom room={dialog.room} onclose={() => (dialog = null)} ondeleted={refreshRooms} />
  {:else if dialog?.kind === "forget" && room}
    {@render forgetDialog(room.id)}
  {:else if dialog?.kind === "run"}
    {@render runDialog(dialog.row)}
  {:else if dialog?.kind === "discard"}
    {@render discardDialog(dialog.names, dialog.then)}
  {:else if leftovers.length}
    <Modal title="Changes from an earlier session" onclose={() => (leftovers = [])}>
      <p class="text">Cohort did not close properly while these files were open. They have changes that were not uploaded, and are stored
        unencrypted. Add them to a room or copy them if you need them, then delete them.</p>
      {#each leftovers as path (path)}<code class="path">{path}</code>{/each}
      {#snippet actions()}<button class="primary" onclick={() => (leftovers = [])}>Close</button>{/snippet}
    </Modal>
  {:else if changed}
    {#key changed.id}<OpenedChanged file={changed} roomName={rooms.find((r) => r.id === changed.roomId)?.name ?? "the room"} />{/key}
  {:else if update}
    <UpdateDialog {update} current={version} onclose={() => (update = null)} />
  {/if}
{/if}

{#snippet roomMenuItems(r: RoomSummary)}
  {#if r.pending}
    <button role="menuitem" class="danger" onclick={() => (dialog = { kind: "forget" })}>Forget this invite…</button>
  {:else}
    <button role="menuitem" onclick={() => (dialog = { kind: "members" })}>Members…</button>
    <button role="menuitem" onclick={() => (dialog = { kind: "deleted", room: r })} disabled={rank(r.role) < 1}>Deleted files…</button>
    <button role="menuitem" onclick={() => (dialog = { kind: "roomSettings", room: r })}>Room settings…</button>
    <hr />
    {#if r.role}<button role="menuitem" class="danger" onclick={() => (dialog = { kind: "leave", room: r })}>Leave room…</button>{/if}
    <button role="menuitem" class="danger" onclick={() => (dialog = { kind: "deleteRoom", room: r })}>Delete room from this device…</button>
  {/if}
{/snippet}

{#snippet rowMenu(r: Row, rRole: string | null)}
  <button role="menuitem" disabled={!r.is_dir && rank(rRole) < 1} onclick={() => openRow(r)}>Open</button>
  {#if view.kind === "search" && !r.is_dir}<button role="menuitem" onclick={() => showInFolder(r)}>Show in folder</button>{/if}
  <button role="menuitem" disabled={rank(rRole) < 1} onclick={() => decrypt(selectedRows, false)}>Decrypt to Downloads</button>
  <button role="menuitem" disabled={rank(rRole) < 1} onclick={() => decrypt(selectedRows, true)}>Decrypt to…</button>
  {#if !r.is_dir}<button role="menuitem" disabled={rank(rRole) < 1 || selectedRows.length !== 1} onclick={() => (dialog = { kind: "versions", row: r })}>Versions…</button>{/if}
  {#if view.kind === "room"}
    <hr />
    <button role="menuitem" disabled={!canWrite || selectedRows.length !== 1} onclick={() => (dialog = { kind: "rename", row: r })}>Rename…</button>
    <button role="menuitem" class="danger" disabled={!canWrite} onclick={() => (dialog = { kind: "delete", rows: selectedRows })}>Delete</button>
  {/if}
{/snippet}

{#snippet mkdirDialog(roomId: string, dir: string)}
  <Prompt title="New folder" label="Folder name" ok="Create" onclose={() => (dialog = null)}
    onsubmit={async (name) => { await api.mkdir(roomId, dir, name); }} />
{/snippet}

{#snippet renameDialog(row: Row)}
  <Prompt title="Rename" label="New name" initial={row.name} ok="Rename" onclose={() => (dialog = null)}
    onsubmit={async (name) => { await api.rename(row.room, row.id, name); }} />
{/snippet}

{#snippet deleteDialog(items: Row[])}
  <Confirm title="Delete" danger ok="Delete" onclose={() => (dialog = null)}
    message={items.length === 1
      ? `Delete “${items[0].name}” for all members of the room? Its content stays restorable for the room's retention period.`
      : `Delete ${items.length} items for all members of the room? Their content stays restorable for the room's retention period.`}
    onconfirm={async () => { await api.deleteNodes(items[0].room, items.map((r) => r.id)); selection = new Set(); }} />
{/snippet}

{#snippet runDialog(row: Row)}
  <Confirm title="Open a program?" danger ok="Open anyway" onclose={() => (dialog = null)}
    message={`“${row.name}” can run code on this computer. Only open it if you trust the member who added it.`}
    onconfirm={async () => { void guard(api.openFile(row.room, row.id)); }} />
{/snippet}

{#snippet discardDialog(names: string[], then: "lock" | "quit")}
  <Confirm title="Files are still open" danger ok={then === "lock" ? "Lock anyway" : "Quit anyway"} onclose={() => (dialog = null)}
    message={`Still open, or changed but not uploaded: ${names.map((n) => `“${n}”`).join(", ")}. Changes that were not uploaded will be lost.`}
    onconfirm={then === "lock" ? lock : api.quit} />
{/snippet}

{#snippet forgetDialog(id: string)}
  <Confirm title="Forget invite" danger ok="Forget" onclose={() => (dialog = null)}
    message="Remove this pending room and the identity created for it from this device? You will need a new invite to join."
    onconfirm={async () => { await api.forgetPending(id); await refreshRooms(); view = { kind: "search" }; }} />
{/snippet}

<style>
  .app {
    height: 100%; display: grid; grid-template-columns: minmax(200px, 270px) 1fr; grid-template-rows: 1fr auto;
    grid-template-areas: "side main" "status status";
  }
  .side { grid-area: side; min-height: 0; }
  .main { grid-area: main; display: flex; flex-direction: column; min-width: 0; min-height: 0; background: var(--panel); position: relative; }
  .status { grid-area: status; }
  .toolbar :global(button) { display: inline-flex; align-items: center; gap: 5px; }
  .sep { display: flex; }
  .toolbar { display: flex; align-items: center; gap: 6px; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  .grow { flex: 1; }
  .search { width: min(460px, 60%); }
  .crumbs { display: flex; align-items: center; gap: 2px; min-width: 0; overflow: hidden; }
  .crumb { border: none; background: none; padding: 3px 6px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 220px; }
  .crumb.cur { font-weight: 600; }
  .crumb.over { outline: 2px dashed var(--accent); outline-offset: -2px; background: var(--accent-soft); }
  .ghost {
    position: fixed; z-index: 70; pointer-events: none; max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    padding: 4px 10px; border-radius: 6px; background: var(--panel); border: 1px solid var(--border); opacity: 0.8;
    box-shadow: 0 4px 14px rgb(0 0 0 / 0.2);
  }
  .ghost.ok { border-color: var(--accent); opacity: 1; }
  .content { flex: 1; min-height: 0; }
  .dropzone {
    position: absolute; inset: 52px 10px 10px; border: 2px dashed var(--accent); border-radius: 10px; display: grid;
    place-items: center; background: color-mix(in srgb, var(--accent-soft) 75%, transparent); font-weight: 600; pointer-events: none;
  }
  .pending { max-width: 520px; margin: 60px auto; line-height: 1.5; }
  .pending h3 { margin: 0 0 8px; }
  .menu {
    position: fixed; z-index: 45; min-width: 200px; display: flex; flex-direction: column; padding: 4px;
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px; box-shadow: 0 10px 28px rgb(0 0 0 / 0.22);
  }
  .menu button { border: none; background: none; text-align: left; padding: 6px 10px; border-radius: 5px; }
  .menu button:hover:not(:disabled) { background: var(--accent-soft); }
  .menu hr { border: none; border-top: 1px solid var(--border); margin: 4px 2px; }
  .text { margin: 0; line-height: 1.5; }
  .path { overflow-wrap: anywhere; user-select: text; }
  .danger { color: var(--danger); }
  .toast {
    position: fixed; right: 14px; bottom: 40px; z-index: 60; max-width: 460px; display: flex; gap: 10px; align-items: center;
    background: var(--panel); border: 1px solid var(--danger); border-left-width: 4px; border-radius: 8px; padding: 8px 8px 8px 12px;
    box-shadow: 0 10px 28px rgb(0 0 0 / 0.2);
  }
</style>
