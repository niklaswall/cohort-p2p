<script lang="ts">
  import { api, errText, fmtDate, type Alert } from "../lib/api";
  // `count` changes when the room's alerts change, which reloads the list.
  let { room, count, onmembers, onrekey, onchange }: {
    room: string; count: number; onmembers: () => void; onrekey: () => void; onchange: () => void;
  } = $props();
  let alerts = $state<Alert[]>([]);
  let error = $state("");

  $effect(() => {
    void count;
    api.listAlerts(room).then((a) => { alerts = a; }).catch((e) => (error = errText(e)));
  });

  async function dismiss(a: Alert) {
    try { await api.dismissAlert(room, a.id); alerts = alerts.filter((x) => x.id !== a.id); onchange(); } catch (e) { error = errText(e); }
  }
  const who = (a: Alert) => a.member_name ?? (a.member ? `member ${a.member.slice(0, 8)}…` : "a member");
  const invite = (a: Alert) => (a.label ? `the invite “${a.label}”` : `an invite for the ${a.role ?? "?"} role`);
</script>

{#if alerts.length}
  <div class="alerts">
    {#each alerts as a (a.id)}
      <div class={["alert", { info: a.kind === "joined" }]}>
        <span class="text">
          {#if a.kind === "leaked_invite"}
            <b>Invite used twice.</b> {who(a)} joined with {invite(a)}, and another device tried to use it too
            ({fmtDate(a.time)}), so the invite was shared or stolen. If {who(a)} is not the person you invited, remove them
            and rotate the keys.
          {:else if a.kind === "equivocation"}
            <b>Key may be stolen.</b> The device of {who(a)} signed two conflicting key changes. Cohort treats it as removed;
            rotate the keys, and invite the person again if needed.
          {:else if a.kind === "rekey"}
            <b>Keys should be rotated.</b> {a.count === 1 ? `${who(a)} is` : `${a.count} members are`} no longer allowed to
            read the room but may still have its current key.
          {:else}
            {who(a)} joined as {a.role}{a.label ? ` with the invite “${a.label}”` : ""}, {fmtDate(a.time)}.
          {/if}
        </span>
        {#if a.kind === "rekey"}
          <button onclick={onrekey}>Rotate keys…</button>
          <button onclick={() => dismiss(a)}>Later</button>
        {:else}
          {#if a.kind !== "joined"}<button onclick={onmembers}>Members…</button>{/if}
          <button onclick={() => dismiss(a)}>Dismiss</button>
        {/if}
      </div>
    {/each}
    {#if error}<div class="error">{error}</div>{/if}
  </div>
{/if}

<style>
  .alerts { display: flex; flex-direction: column; gap: 6px; padding: 8px 12px 0; }
  .alert { display: flex; align-items: center; gap: 8px; padding: 8px 10px; border-radius: 8px; font-size: 12.5px; line-height: 1.45;
    background: color-mix(in srgb, var(--warn) 14%, transparent); }
  .alert.info { background: var(--accent-soft); }
  .text { flex: 1; }
  button { padding: 3px 9px; font-size: 12px; flex: none; }
</style>
