<script lang="ts">
  import Modal from "./Modal.svelte";
  import { open } from "@tauri-apps/plugin-dialog";
  import { api, errText, fmtDate, type InviteInfo } from "../lib/api";
  let { onclose, onjoined }: { onclose: () => void; onjoined: (id: string) => void } = $props();
  let path = $state("");
  let words = $state("");
  let displayName = $state("");
  let info = $state<InviteInfo | null>(null);
  let busy = $state(false);
  let error = $state("");

  async function pick() {
    const p = await open({ multiple: false, directory: false, filters: [{ name: "Cohort invite", extensions: ["cohort", "txt"] }] });
    if (typeof p === "string") { path = p; info = null; }
  }
  const wordCount = $derived(words.trim().split(/\s+/).filter(Boolean).length);

  async function check() {
    busy = true; error = "";
    try { info = await api.inspectInvite(path, words); } catch (err) { error = errText(err); } finally { busy = false; }
  }
  async function accept() {
    busy = true; error = "";
    try { const id = await api.acceptInvite(path, words, displayName.trim() || null); onjoined(id); onclose(); }
    catch (err) { error = errText(err); } finally { busy = false; }
  }
</script>

<Modal title="Join a room" {onclose} wide>
  {#if !info}
    <div class="pick">
      <button onclick={pick}>Choose invite file…</button>
      <span class="mono muted file">{path || "No file chosen"}</span>
    </div>
    <label>The 12 words you received separately
      <textarea rows="3" bind:value={words} spellcheck="false" autocomplete="off"></textarea>
    </label>
  {:else}
    <p style="margin:0;line-height:1.5">
      Invite to <b>{info.room_name ?? "an unnamed room"}</b> as <b>{info.role}</b>, valid until {fmtDate(info.expires_at)}.
    </p>
    {#if info.already_member}<div class="error">You are already a member of this room on this device.</div>{/if}
    <label>Your name in this room (optional)<input bind:value={displayName} /></label>
    <p class="muted" style="margin:0;font-size:12px;line-height:1.45">
      Accepting creates a new identity for this device. The room syncs and its keys arrive once a member is
      reachable. Until then the room shows as pending.
    </p>
  {/if}
  {#if error}<div class="error">{error}</div>{/if}
  {#snippet actions()}
    <button onclick={onclose}>Cancel</button>
    {#if !info}
      <button class="primary" onclick={check} disabled={busy || !path || wordCount !== 12}>{busy ? "Checking…" : "Open invite"}</button>
    {:else}
      <button class="primary" onclick={accept} disabled={busy || info.already_member}>{busy ? "Joining…" : "Accept invite"}</button>
    {/if}
  {/snippet}
</Modal>

<style>
  .pick { display: flex; align-items: center; gap: 10px; }
  .file { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; }
  textarea { font-family: var(--mono); resize: none; }
</style>
