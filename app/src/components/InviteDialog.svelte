<script lang="ts">
  import Modal from "./Modal.svelte";
  import { save } from "@tauri-apps/plugin-dialog";
  import { api, errText, fmtDate } from "../lib/api";
  let { room, roomName, myRole, downloadDir, onclose }: {
    room: string; roomName: string; myRole: string | null; downloadDir: string; onclose: () => void;
  } = $props();
  const roles = $derived(myRole === "owner" ? ["replica", "reader", "writer", "admin", "owner"] : ["replica", "reader", "writer"]);
  let role = $state("writer");
  let label = $state("");
  let ttl = $state(30);
  $effect(() => { api.roomSettings(room).then((s) => { ttl = s.invite_ttl_days; }).catch(() => {}); });
  let busy = $state(false);
  let error = $state("");
  let result = $state<{ words: string; expiresAt: number; path: string } | null>(null);

  const help: Record<string, string> = {
    replica: "Stores and serves encrypted data, cannot read it.",
    reader: "Can read and decrypt files.",
    writer: "Can read, add, change and delete files.",
    admin: "Writer, plus can invite and remove members.",
    owner: "Full control, including other admins and owners.",
  };

  async function create() {
    error = "";
    const safe = roomName.replace(/[\\/:*?"<>|]/g, "_");
    const path = await save({ defaultPath: `${downloadDir}/${safe} invite.cohort`, filters: [{ name: "Cohort invite", extensions: ["cohort"] }] });
    if (!path) return;
    busy = true;
    try { result = await api.createInvite(room, role, label.trim() || null, ttl, path); }
    catch (err) { error = errText(err); } finally { busy = false; }
  }
</script>

{#if !result}
  <Modal title="Invite to {roomName}" {onclose}>
    <label>Role
      <select bind:value={role}>{#each roles as r}<option value={r}>{r}</option>{/each}</select>
    </label>
    <div class="muted" style="font-size:12px;margin-top:-6px">{help[role]}</div>
    <label>Note for yourself (optional, encrypted)<input bind:value={label} placeholder="e.g. Bob's laptop" /></label>
    <label>Valid for (days)<input type="number" min="1" max="365" bind:value={ttl} /></label>
    {#if error}<div class="error">{error}</div>{/if}
    {#snippet actions()}
      <button onclick={onclose}>Cancel</button>
      <button class="primary" onclick={create} disabled={busy}>{busy ? "Creating…" : "Create invite file…"}</button>
    {/snippet}
  </Modal>
{:else}
  <Modal title="Invite created" {onclose} wide>
    <p style="margin:0;line-height:1.5">The invite file was saved to <span class="mono">{result.path}</span>.</p>
    <p style="margin:0;line-height:1.5">Send the file and these 12 words <b>over different channels</b> (for example the
      file by email and the words by phone or messenger). The invite works once and expires {fmtDate(result.expiresAt)}.</p>
    <div class="words">{result.words}</div>
    {#snippet actions()}
      <button onclick={() => navigator.clipboard.writeText(result?.words ?? "")}>Copy words</button>
      <button class="primary" onclick={onclose}>Done</button>
    {/snippet}
  </Modal>
{/if}
