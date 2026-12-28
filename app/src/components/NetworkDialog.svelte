<script lang="ts">
  import Modal from "./Modal.svelte";
  import RoomPortsForm from "./RoomPortsForm.svelte";
  import { api, collator, errText, type NetInfo, type RoomSummary } from "../lib/api";
  let { rooms, nets, onclose }: { rooms: RoomSummary[]; nets: NetInfo[]; onclose: () => void } = $props();

  let relays = $state("");
  let isPublic = $state(false);
  let host = $state("");
  let saving = $state(false);
  let saved = $state(false);
  let error = $state("");
  let dialRoom = $state("");
  let dialAddr = $state("");
  let dialed = $state("");

  $effect(() => {
    api.getNetSettings().then((s) => { relays = s.relays.join("\n"); isPublic = s.public; host = s.host ?? ""; }).catch((e) => (error = errText(e)));
  });

  const sorted = $derived([...rooms].sort((a, b) => collator.compare(a.name, b.name)));
  const byRoom = $derived(new Map(nets.map((n) => [n.roomId, n])));

  async function save(e: Event) {
    e.preventDefault();
    error = ""; saved = false; saving = true;
    try {
      await api.setNetSettings({ relays: relays.split("\n").map((l) => l.trim()).filter(Boolean), public: isPublic, host: host.trim() || null });
      saved = true;
    } catch (err) { error = errText(err); }
    saving = false;
  }

  async function dial(e: Event) {
    e.preventDefault();
    error = ""; dialed = "";
    try { await api.dial(dialRoom, dialAddr); dialed = "Dialing…"; } catch (err) { error = errText(err); }
  }

  const natText = (n: string) => n === "public" ? "reachable" : n === "private" ? "behind NAT" : "unknown";
</script>

{#snippet row(r: RoomSummary, n: NetInfo | undefined)}
        <tr>
          <td>
            <details>
              <summary>{r.name}</summary>
              {#if n}
                <dl>
                  <dt>Peer ID (this room only)</dt><dd class="mono">{n.peerId}</dd>
                  <dt>Listening on</dt><dd class="mono">{#each n.listenAddrs as a}<div>{a}</div>{:else}–{/each}</dd>
                  <dt>Confirmed external</dt><dd class="mono">{#each n.externalAddrs as a}<div>{a}</div>{:else}–{/each}</dd>
                  <dt>Hole punches</dt><dd>{n.holePunches}</dd>
                  {#if n.lastError}<dt>Last problem</dt><dd>{n.lastError}</dd>{/if}
                </dl>
                {#each n.listenErrors as e}<div class="error">{e}</div>{/each}
              {:else}<p class="muted">No network node.</p>{/if}
              <RoomPortsForm room={r.id} />
            </details>
          </td>
          <td>{n ? n.peers : "–"}</td>
          <td>{n ? natText(n.nat) : "offline"}</td>
          <td>{n ? n.relays.length : "–"}</td>
          <td>{n ? n.relayedConnections : "–"}</td>
        </tr>
{/snippet}

<Modal title="Network" {onclose} wide>
  <table>
    <thead><tr><th>Room</th><th>Peers</th><th>Reachability</th><th>Relays</th><th>Via relay</th></tr></thead>
    <tbody>
      {#each sorted as r (r.id)}{@render row(r, byRoom.get(r.id))}
      {/each}
    </tbody>
  </table>

  <form onsubmit={save}>
    <label>
      Extra relays, one per line
      <textarea bind:value={relays} rows="3" spellcheck="false" placeholder="/ip4/203.0.113.7/udp/4001/quic-v1/p2p/12D3KooW…"
        oninput={() => (saved = false)}></textarea>
    </label>
    <p class="muted note">Members that are reachable from the internet relay for the others automatically. Add relays
      here only if no member is reachable. A relay sees your IP address and traffic volume, but not room content.</p>
    <label>
      Public IP address or host name of this device
      <input bind:value={host} spellcheck="false" placeholder="Leave empty unless this is a server or ports are forwarded"
        oninput={() => (saved = false)} />
    </label>
    <p class="muted note">Published to the room's members and put into invites. A host name works only for rooms with
      an HTTPS port.</p>
    <label class="check">
      <input type="checkbox" bind:checked={isPublic} onchange={() => (saved = false)} />
      This device is reachable from the internet at its listen addresses (server or forwarded port)
    </label>
    <div class="row"><button type="submit" disabled={saving}>{saving ? "Restarting network…" : saved ? "Saved" : "Save and restart network"}</button></div>
  </form>

  <form class="dial" onsubmit={dial}>
    <select bind:value={dialRoom} required>
      <option value="" disabled>Room…</option>
      {#each sorted as r (r.id)}<option value={r.id}>{r.name}</option>{/each}
    </select>
    <input bind:value={dialAddr} placeholder="Connect to address, e.g. /ip4/192.168.1.20/udp/40123/quic-v1" required spellcheck="false" />
    <button type="submit">Connect</button>
    {#if dialed}<span class="muted">{dialed}</span>{/if}
  </form>
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}<button class="primary" onclick={onclose}>Close</button>{/snippet}
</Modal>

<style>
  table { width: 100%; border-collapse: collapse; }
  th { text-align: left; font-weight: 500; color: var(--muted); font-size: 12px; padding: 4px 6px; border-bottom: 1px solid var(--border); }
  td { padding: 6px; border-bottom: 1px solid var(--border); vertical-align: top; }
  summary { cursor: pointer; }
  dl { margin: 6px 0 0; font-size: 12px; }
  dt { color: var(--muted); margin-top: 4px; }
  dd { margin: 0; word-break: break-all; }
  .mono { font-family: ui-monospace, monospace; font-size: 11.5px; }
  textarea { width: 100%; font-family: ui-monospace, monospace; font-size: 12px; box-sizing: border-box; }
  form { display: flex; flex-direction: column; gap: 6px; margin-top: 12px; }
  .check { flex-direction: row; display: flex; gap: 6px; align-items: center; }
  .row { display: flex; justify-content: flex-end; }
  .dial { flex-direction: row; align-items: center; }
  .dial input { flex: 1; }
  .note { font-size: 12px; margin: 0; }
</style>
