<script lang="ts">
  import { api, errText } from "../lib/api";
  let { exists, dataDir, onunlocked }: { exists: boolean; dataDir: string; onunlocked: () => void } = $props();
  let pass = $state("");
  let pass2 = $state("");
  let busy = $state(false);
  let error = $state("");

  async function submit(e: Event) {
    e.preventDefault();
    error = "";
    if (!exists) {
      if (pass.length < 8) { error = "Use at least 8 characters."; return; }
      if (pass !== pass2) { error = "The passphrases do not match."; return; }
    }
    busy = true;
    try {
      if (exists) await api.unlock(pass); else await api.createKeystore(pass);
      pass = pass2 = "";
      onunlocked();
    } catch (err) {
      error = errText(err);
    } finally {
      busy = false;
    }
  }
</script>

<div class="wrap">
  <form class="card" onsubmit={submit}>
    <div class="logo" aria-hidden="true"><span></span><span></span><span></span></div>
    <h1>Cohort</h1>
    {#if exists}
      <p class="muted">Enter your passphrase to unlock your keys.</p>
    {:else}
      <p class="muted">Choose a passphrase. It encrypts your identity and room keys on this device.
        It cannot be recovered if you forget it.</p>
    {/if}
    <!-- svelte-ignore a11y_autofocus -->
    <input type="password" placeholder="Passphrase" bind:value={pass} autofocus disabled={busy} />
    {#if !exists}
      <input type="password" placeholder="Repeat passphrase" bind:value={pass2} disabled={busy} />
    {/if}
    {#if error}<div class="error">{error}</div>{/if}
    <button class="primary" type="submit" disabled={busy || !pass}>
      {busy ? (exists ? "Unlocking…" : "Creating…") : exists ? "Unlock" : "Create keystore"}
    </button>
    <div class="muted small mono">{dataDir}</div>
  </form>
</div>

<style>
  .wrap { height: 100%; display: grid; place-items: center; }
  .card { width: 340px; display: flex; flex-direction: column; gap: 12px; text-align: center; }
  h1 { margin: 0; font-size: 22px; font-weight: 600; letter-spacing: 0.02em; }
  p { margin: 0; line-height: 1.45; }
  .small { font-size: 11px; word-break: break-all; }
  .logo { position: relative; width: 64px; height: 56px; margin: 0 auto 4px; }
  .logo span { position: absolute; width: 30px; height: 30px; border-radius: 50%; background: var(--accent); opacity: 0.75; }
  .logo span:nth-child(1) { left: 8px; top: 4px; }
  .logo span:nth-child(2) { left: 26px; top: 4px; }
  .logo span:nth-child(3) { left: 17px; top: 20px; }
</style>
