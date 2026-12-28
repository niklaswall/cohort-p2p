<script lang="ts">
  import type { Snippet } from "svelte";
  let { title, onclose, children, actions, wide = false }: {
    title: string; onclose: () => void; children: Snippet; actions?: Snippet; wide?: boolean;
  } = $props();
  function key(e: KeyboardEvent) { if (e.key === "Escape") onclose(); }
</script>

<svelte:window onkeydown={key} />
<div class="backdrop" role="presentation" onmousedown={(e) => e.target === e.currentTarget && onclose()}>
  <div class="modal" class:wide role="dialog" aria-modal="true" aria-label={title}>
    <h2>{title}</h2>
    <div class="body">{@render children()}</div>
    {#if actions}<div class="actions">{@render actions()}</div>{/if}
  </div>
</div>

<style>
  .backdrop { position: fixed; inset: 0; background: rgb(10 12 20 / 0.45); display: grid; place-items: center; z-index: 50; }
  .modal {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; width: min(440px, 92vw);
    max-height: 88vh; overflow: auto; padding: 18px 20px; box-shadow: 0 18px 50px rgb(0 0 0 / 0.3);
  }
  .modal.wide { width: min(560px, 94vw); }
  h2 { margin: 0 0 14px; font-size: 16px; font-weight: 600; }
  .body { display: flex; flex-direction: column; gap: 12px; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 18px; }
</style>
