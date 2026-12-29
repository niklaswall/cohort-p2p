<script lang="ts">
  import { onMount } from "svelte";
  import Modal from "./Modal.svelte";
  import { api, errText, type UpdateInfo, type UpdateSettings } from "../lib/api";
  let { onclose, onupdate }: { onclose: () => void; onupdate: (u: UpdateInfo) => void } = $props();
  let settings = $state<UpdateSettings | null>(null);
  let checking = $state(false);
  let result = $state("");
  let error = $state("");

  onMount(() => { api.updateSettings().then((s) => (settings = s)).catch((e) => (error = errText(e))); });

  async function setCheck(e: Event & { currentTarget: HTMLInputElement }) {
    const box = e.currentTarget;
    error = "";
    try { await api.setUpdateCheck(box.checked); } catch (err) { box.checked = !box.checked; error = errText(err); }
  }
  async function check() {
    checking = true; result = ""; error = "";
    try {
      const u = await api.checkUpdate();
      if (u) { onupdate(u); return; }
      result = "You have the newest version.";
    } catch (e) { error = errText(e); } finally { checking = false; }
  }
</script>

<Modal title="About Cohort" {onclose}>
  {#if settings}
    <p>Version {settings.version}</p>
    {#if settings.supported}
      <label><input type="checkbox" checked={settings.check} onchange={setCheck} /> Look for updates once a day</label>
      <p class="muted">Cohort asks GitHub for the newest release, so GitHub sees your IP address. Nothing is installed without asking you.</p>
      {#if result}<p role="status">{result}</p>{/if}
    {:else}
      <p class="muted">This build cannot look for updates.</p>
    {/if}
  {/if}
  {#if error}<div class="error" role="alert">{error}</div>{/if}
  {#snippet actions()}
    {#if settings?.supported}<button onclick={check} disabled={checking}>{checking ? "Checking…" : "Check now"}</button>{/if}
    <button class="primary" onclick={onclose}>Close</button>
  {/snippet}
</Modal>

<style>
  p { margin: 0; line-height: 1.5; }
  label { display: flex; gap: 6px; align-items: center; }
</style>
