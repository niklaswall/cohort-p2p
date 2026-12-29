<script lang="ts">
  import Icon from "./Icon.svelte";
  import { api, fmtSize, type NetInfo, type OpInfo, type RoomStatus } from "../lib/api";
  let { ops, status, roomName, net, version, onabout }: {
    ops: OpInfo[]; status: RoomStatus | null; roomName: string | null; net: NetInfo | null; version: string; onabout: () => void;
  } = $props();

  const running = $derived(ops.filter((o) => o.state === "running"));
  const last = $derived([...ops].reverse().find((o) => o.state !== "running"));
  let showOps = $state(false);

  function pct(o: OpInfo) {
    return o.totalBytes ? Math.min(100, Math.floor((o.doneBytes * 100) / o.totalBytes)) : 0;
  }
  const pctFmt = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
</script>

<footer class="bar">
  <button class="ops" onclick={() => (showOps = !showOps)} title="Show operations">
    {#if running.length}
      <span class="spin" aria-hidden="true"></span>
      <span class="text">{running[0].label}{running[0].current ? ` — ${running[0].current}` : ""}</span>
      <span class="meter"><span style:width="{pct(running[0])}%"></span></span>
      <span>{pct(running[0])}%</span>
      {#if running.length > 1}<span class="muted">+{running.length - 1} more</span>{/if}
    {:else if last}
      <span class={last.state === "failed" ? "error" : "muted"}>
        {#if last.state === "failed"}<Icon name="close" size={12} /> {last.label}: {last.message}{:else if last.state === "cancelled"}{last.label}: cancelled{:else}<Icon name="check" size={12} /> {last.message ?? last.label}{/if}
      </span>
    {:else}
      <span class="muted">Idle</span>
    {/if}
  </button>
  <span class="grow"></span>
  {#if status && roomName}
    <span class="net" class:online={(net?.peers ?? 0) > 0}
      title={net ? `Listening on:\n${net.listenAddrs.join("\n")}${net.lastError ? `\n\nLast problem: ${net.lastError}` : ""}` : "No network node"}>
      <Icon name="dot" size={10} />
      {#if !net}offline{:else if net.peers === 0}no peers{:else}{net.peers} {net.peers === 1 ? "peer" : "peers"}{/if}
      {#if net?.syncing} · syncing{/if}
      {#if net && net.fetchingBlobs > 0} · fetching {net.fetchingBlobs}{/if}
    </span>
    <span class="local" title="{status.files_local} of {status.files_total} files; {status.local_blobs} of {status.required_blobs} encrypted blobs ({fmtSize(status.local_bytes)} of {fmtSize(status.required_bytes)}) stored on this device{status.undecryptable_entries ? `; ${status.undecryptable_entries} change(s) cannot be decrypted yet` : ''}">
      <b>{roomName}</b>: {pctFmt.format(status.local_percent)}% local
    </span>
  {/if}
  <button class="about" onclick={onabout} title="About Cohort and updates">{version ? `v${version}` : "About"}</button>
</footer>

{#if showOps}
  <div class="panel">
    <div class="head"><b>Operations</b><button class="icon" onclick={() => (showOps = false)} aria-label="Close"><Icon name="close" size={14} /></button></div>
    {#each [...ops].reverse() as o (o.id)}
      <div class="op">
        <div class="line">
          <span class="lbl">{o.label}</span>
          {#if o.state === "running"}
            <button class="icon" onclick={() => api.cancelOp(o.id)}>Cancel</button>
          {:else}
            <span class={o.state === "failed" ? "error" : "muted"}>{o.state}</span>
          {/if}
        </div>
        {#if o.state === "running"}
          <div class="meter wide"><span style:width="{pct(o)}%"></span></div>
          <div class="muted small">{fmtSize(o.doneBytes)} of {fmtSize(o.totalBytes)} {o.current ? `· ${o.current}` : ""}</div>
        {:else if o.message}
          <div class="small {o.state === 'failed' ? 'error' : 'muted'}">{o.message}</div>
        {/if}
      </div>
    {:else}
      <p class="muted small">No operations yet.</p>
    {/each}
  </div>
{/if}

<style>
  .bar {
    display: flex; align-items: center; gap: 14px; height: 28px; padding: 0 10px; font-size: 12px;
    border-top: 1px solid var(--border); background: var(--sidebar);
  }
  .ops { display: flex; align-items: center; gap: 8px; border: none; background: none; padding: 2px 6px; max-width: 65%; min-width: 0; }
  .text, .ops > span:first-child { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .grow { flex: 1; }
  .meter { display: inline-block; width: 90px; height: 5px; border-radius: 3px; background: var(--border); overflow: hidden; flex: none; }
  .meter.wide { width: 100%; margin: 4px 0; }
  .meter span { display: block; height: 100%; background: var(--accent); transition: width 0.2s; }
  .spin { width: 10px; height: 10px; border: 2px solid var(--accent); border-right-color: transparent; border-radius: 50%; animation: s 0.8s linear infinite; flex: none; }
  @keyframes s { to { transform: rotate(360deg); } }
  .local { white-space: nowrap; }
  .about { border: none; background: none; padding: 2px 4px; font-size: 12px; color: var(--muted); white-space: nowrap; }
  .net { display: inline-flex; align-items: center; gap: 4px; color: var(--muted); white-space: nowrap; }
  .net.online { color: var(--ok); }
  .panel {
    position: fixed; left: 10px; bottom: 34px; width: 420px; max-height: 50vh; overflow: auto; z-index: 40;
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; box-shadow: 0 10px 30px rgb(0 0 0 / 0.2);
  }
  .head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }
  .op { padding: 7px 0; border-top: 1px solid var(--border); }
  .line { display: flex; justify-content: space-between; gap: 10px; align-items: center; }
  .lbl { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .small { font-size: 11.5px; word-break: break-all; }
</style>
