<script lang="ts">
  import { api, errText } from "../lib/api";
  let { room }: { room: string } = $props();

  let port = $state<number | null>(null);
  let httpsPort = $state<number | null>(null);
  let autoPort = $state(0);
  let loaded = $state(false);
  let busy = $state(false);
  let saved = $state(false);
  let error = $state("");

  $effect(() => {
    api.getRoomPorts(room)
      .then((p) => { port = p.port; httpsPort = p.httpsPort; autoPort = p.autoPort; loaded = true; })
      .catch((e) => (error = errText(e)));
  });

  async function save(e: Event) {
    e.preventDefault();
    error = ""; saved = false; busy = true;
    try {
      await api.setRoomPorts(room, { port: port || null, httpsPort: httpsPort || null, autoPort });
      saved = true;
    } catch (err) { error = errText(err); }
    busy = false;
  }
</script>

<form onsubmit={save}>
  <label>Port (UDP and TCP)
    <input type="number" min="1" max="65535" bind:value={port} placeholder={loaded ? `${autoPort} (automatic)` : ""}
      oninput={() => (saved = false)} />
  </label>
  <label>HTTPS port
    <input type="number" min="1" max="65535" bind:value={httpsPort} placeholder="off" oninput={() => (saved = false)} />
  </label>
  <button type="submit" disabled={busy || !loaded}>{busy ? "Restarting…" : saved ? "Saved" : "Save ports"}</button>
</form>
<p class="muted">An HTTPS port (usually 443) lets members on networks that only allow web traffic connect to this device.
  Ports below 1024 may need extra permissions.</p>
{#if error}<div class="error">{error}</div>{/if}

<style>
  form { display: flex; gap: 8px; align-items: flex-end; margin-top: 8px; }
  label { display: flex; flex-direction: column; gap: 2px; font-size: 12px; }
  input { width: 150px; }
  p { font-size: 12px; margin: 4px 0 0; }
</style>
