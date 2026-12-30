<script lang="ts">
  import Modal from "./Modal.svelte";
  import Confirm from "./Confirm.svelte";
  import RekeyDialog from "./RekeyDialog.svelte";
  import { api, collator, errText, fmtDate, type InviteRow, type MemberChange, type MemberRow } from "../lib/api";
  let { room, roomName, myRole, onleave, onclose }: {
    room: string; roomName: string; myRole: string | null; onleave: () => void; onclose: () => void;
  } = $props();
  let members = $state<MemberRow[]>([]);
  let myName = $state("");
  let error = $state("");
  let saved = $state(false);
  // Dialogs shown instead of the member list (one modal at a time).
  let removing = $state<MemberRow | null>(null);
  let revoking = $state<InviteRow | null>(null);
  let invites = $state<InviteRow[]>([]);
  let rekeying = $state(false);
  let rekeyReason = $state<string | null>(null);

  async function load() {
    try {
      const list = await api.listMembers(room);
      members = list.sort((a, b) =>
        Number(a.status !== "active") - Number(b.status !== "active") ||
        collator.compare(a.display_name ?? "￿", b.display_name ?? "￿") || a.id.localeCompare(b.id));
      myName = list.find((m) => m.is_me)?.display_name ?? "";
      invites = ["admin", "owner"].includes(myRole ?? "") ? await api.listInvites(room) : [];
    } catch (e) { error = errText(e); }
  }
  $effect(() => { load(); });

  // Names are self-claimed; show the ID prefix so look-alike names can be told apart.
  const short = (id: string) => `${id.slice(0, 4)}…${id.slice(-4)}`;
  const label = (m: MemberRow) => m.display_name ?? (m.recovery ? "Recovery phrase" : "Unnamed member");
  const dupes = $derived(new Set(
    members.map((m) => m.display_name).filter((n, i, a) => n && a.indexOf(n) !== i)));
  const canRekey = $derived(["admin", "owner"].includes(myRole ?? ""));
  const stale = $derived(members.filter((m) => m.stale_key));

  async function save(e: Event) {
    e.preventDefault();
    error = ""; saved = false;
    try { await api.setDisplayName(room, myName); saved = true; await load(); } catch (err) { error = errText(err); }
  }

  // After a change, offer to rotate keys if someone may keep them (D47).
  function after(c: MemberChange, who: string) {
    if (c.rekey_needed && c.can_rekey) {
      rekeyReason = `${who} may still have the room's current key, and could read what is added from now on.`;
      rekeying = true;
    }
  }

  async function setRole(m: MemberRow, role: string) {
    error = "";
    try { after(await api.setMemberRole(room, m.id, role), label(m)); } catch (e) { error = errText(e); }
    await load();
  }
</script>

{#if removing}
  <Confirm title="Remove {label(removing)}" danger ok="Remove" onclose={() => { removing = null; void load(); }}
    message="{label(removing)} ({short(removing.id)}) will no longer be a member of {roomName}. This cannot be undone; to come back, they need a new invite. Files they already copied stay with them."
    onconfirm={async () => { if (removing) after(await api.removeMember(room, removing.id), label(removing)); }} />
{:else if revoking}
  <Confirm title="Revoke invite" danger ok="Revoke" onclose={() => { revoking = null; void load(); }}
    message="The invite{revoking.label ? ` “${revoking.label}”` : ""} for the {revoking.role} role can no longer be used. If someone uses it at the same time, their membership is cancelled too."
    onconfirm={async () => { if (revoking) await api.revokeInvite(room, revoking.id); }} />
{:else if rekeying}
  <RekeyDialog {room} reason={rekeyReason} onclose={() => { rekeying = false; rekeyReason = null; void load(); }} />
{:else}
<Modal title="Members of {roomName}" {onclose} wide>
  {#if stale.length && canRekey}
    <div class="banner">
      <span>{stale.length === 1 ? `${label(stale[0])} is` : `${stale.length} members are`} no longer allowed to read the room
        but may still have its current key.</span>
      <button onclick={() => (rekeying = true)}>Rotate keys…</button>
    </div>
  {/if}
  <form class="me" onsubmit={save}>
    <label>Your name in this room<input bind:value={myName} maxlength="128" oninput={() => (saved = false)} /></label>
    <button type="submit">{saved ? "Saved" : "Save"}</button>
  </form>
  <table>
    <thead><tr><th>Name</th><th>Role</th><th>ID</th><th></th></tr></thead>
    <tbody>
      {#each members as m (m.id)}
        <tr class={{ inactive: m.status !== "active" || m.equivocated }}>
          <td>
            {label(m)}
            {#if m.is_me}<span class="tag">you</span>{/if}
            {#if m.display_name && dupes.has(m.display_name)}<span class="tag warn" title="Several members use this name">duplicate name</span>{/if}
            {#if m.status !== "active"}<span class="tag">{m.status}</span>{/if}
            {#if m.equivocated}<span class="tag warn" title="This member's device signed two conflicting key changes, so its key may be stolen. It is treated as removed.">conflicting keys</span>{/if}
            {#if m.invite_reused}<span class="tag warn" title="Someone else tried to use the same invite: the invite was shared or stolen">invite used twice</span>{/if}
            {#if m.stale_key && canRekey}<span class="tag warn" title="May still have the room's current key: rotate keys">has current key</span>{/if}
          </td>
          <td>
            {#if m.assignable_roles.length > 1}
              <select value={m.role} onchange={(e) => setRole(m, e.currentTarget.value)} aria-label="Role of {label(m)}">
                {#each m.assignable_roles as r}<option value={r}>{r}</option>{/each}
              </select>
            {:else}{m.role}{/if}
          </td>
          <td class="mono muted" title={m.id}>{short(m.id)}</td>
          <td class="act">{#if m.can_remove}<button class="danger" onclick={() => (removing = m)}>Remove…</button>{/if}</td>
        </tr>
      {/each}
    </tbody>
  </table>
  <p class="muted note">Names are chosen by each member and are not verified. Compare IDs when it matters.</p>
  {#if invites.length}
    <h3>Open invites</h3>
    <table>
      <thead><tr><th>Label</th><th>Role</th><th>Created by</th><th>Valid until</th><th></th></tr></thead>
      <tbody>
        {#each invites as i (i.id)}
          <tr>
            <td>{i.label ?? "–"}</td>
            <td>{i.role}</td>
            <td title={i.created_by}>{i.created_by_name ?? short(i.created_by)}</td>
            <td>{fmtDate(i.expires_at)}</td>
            <td class="act">{#if i.can_revoke}<button class="danger" onclick={() => (revoking = i)}>Revoke…</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}
    <button class="danger left" onclick={onleave} disabled={!myRole}>Leave room…</button>
    {#if canRekey}<button onclick={() => (rekeying = true)}>Rotate keys…</button>{/if}
    <button class="primary" onclick={onclose}>Close</button>
  {/snippet}
</Modal>
{/if}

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
  h3 { margin: 6px 0 0; font-size: 13px; font-weight: 600; }
  select { padding: 2px 6px; }
  .act { text-align: right; }
  .act button { padding: 2px 8px; font-size: 12px; }
  .left { margin-right: auto; }
  .banner { display: flex; align-items: center; gap: 10px; padding: 8px 10px; border-radius: 8px;
    background: color-mix(in srgb, var(--warn) 14%, transparent); color: var(--text); font-size: 12.5px; }
  .banner span { flex: 1; }
</style>
