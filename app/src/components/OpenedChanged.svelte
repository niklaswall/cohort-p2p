<script lang="ts">
  import Modal from "./Modal.svelte";
  import { api, errText, type OpenedInfo } from "../lib/api";
  let { file, roomName }: { file: OpenedInfo; roomName: string } = $props();
  let error = $state("");
  let busy = $state(false);
  async function answer(p: Promise<void>) {
    busy = true; error = "";
    try { await p; } catch (e) { error = errText(e); } finally { busy = false; }
  }
</script>

<!-- No way to dismiss this without an answer: it decides about someone's work. -->
<Modal title="Upload changes?" onclose={() => {}}>
  <p>“{file.name}” was changed. Upload it to {roomName} as a new version for all members?</p>
  <p class="muted">
    {#if file.closed}If you don't upload, your changes are discarded.
    {:else}If you don't upload now, you are asked again the next time you save it. Changes that are not uploaded are discarded when you lock or quit Cohort.{/if}
  </p>
  {#if error || file.error}<div class="error">{error || `The upload failed: ${file.error}`}</div>{/if}
  {#snippet actions()}
    <button onclick={() => answer(api.discardOpened(file.id))} disabled={busy}>{file.closed ? "Discard changes" : "Not now"}</button>
    <button class="primary" onclick={() => answer(api.uploadOpened(file.id))} disabled={busy}>Upload</button>
  {/snippet}
</Modal>

<style>
  p { margin: 0; line-height: 1.5; overflow-wrap: anywhere; }
</style>
