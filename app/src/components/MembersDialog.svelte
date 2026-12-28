<script lang="ts">
  import Modal from "./Modal.svelte";
  import { api, collator, errText, type MemberRow } from "../lib/api";
  let { room, roomName, onclose }: { room: string; roomName: string; onclose: () => void } = $props();
  let members = $state<MemberRow[]>([]);
  let myName = $state("");
  let error = $state("");
  let saved = $state(false);

  async function load() {
    try {
      const list = await api.listMembers(room);
      members = list.sort((a, b) =>
        Number(a.status !== "active") - Number(b.status !== "active") ||
        collator.compare(a.display_name ?? "\uffff", b.display_name ?? "\uffff") || a.id.localeCompare(b.id));
      myName = list.find((m) => m.is_me)?.display_name ?? "";
    } catch (e) { error = errText(e); }
  }
  $effect(() => { load(); });

  // Names are self-claimed; show the ID prefix so look-alike names can be told apart.
  const short = (id: string) => `${id.slice(0, 4)}…${id.slice(-4)}`;
  const dupes = $derived(new Set(
    members.map((m) => m.display_name).filter((n, i, a) => n && a.indexOf(n) !== i)));

  async function save(e: Event) {
    e.preventDefault();
    error = ""; saved = false;
    try { await api.setDisplayName(room, myName); saved = true; await load(); } catch (err) { error = errText(err); }
  }
</script>

<Modal title="Members of {roomName}" {onclose} wide>
  <form class="me" onsubmit={save}>
    <label>Your name in this room<input bind:value={myName} maxlength="128" oninput={() => (saved = false)} /></label>
    <button type="submit">{saved ? "Saved" : "Save"}</button>
  </form>
  <table>
    <thead><tr><th>Name</th><th>Role</th><th>ID</th></tr></thead>
    <tbody>
      {#each members as m (m.id)}
        <tr class:inactive={m.status !== "active"}>
          <td>
            {m.display_name ?? (m.recovery ? "Recovery phrase" : "Unnamed member")}
            {#if m.is_me}<span class="tag">you</span>{/if}
            {#if m.display_name && dupes.has(m.display_name)}<span class="tag warn" title="Several members use this name">duplicate name</span>{/if}
            {#if m.status !== "active"}<span class="tag">{m.status}</span>{/if}
          </td>
          <td>{m.role}</td>
          <td class="mono muted" title={m.id}>{short(m.id)}</td>
        </tr>
      {/each}
    </tbody>
  </table>
  <p class="muted note">Names are chosen by each member and are not verified. Compare IDs when it matters.</p>
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}<button class="primary" onclick={onclose}>Close</button>{/snippet}
</Modal>

<style>
  .me { display: flex; align-items: flex-end; gap: 8px; }
  .me label { flex: 1; }
  table { width: 100%; border-collapse: collapse; }
  th { text-align: left; font-weight: 500; color: var(--muted); font-size: 12px; padding: 4px 6px; border-bottom: 1px solid var(--border); }
  td { padding: 6px; border-bottom: 1px solid var(--border); }
  .inactive td { opacity: 0.55; }
  .tag { font-size: 10.5px; padding: 1px 6px; border-radius: 9px; background: var(--hover); color: var(--muted); margin-left: 6px; }
  .tag.warn { color: var(--warn); }
  .note { font-size: 12px; margin: 0; }
</style>
