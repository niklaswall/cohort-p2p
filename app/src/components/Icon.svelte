<script lang="ts" module>
  // Inline SVG icons (24×24 grid, stroke-based) so the UI never depends on
  // emoji or symbol fonts being installed.
  const paths = {
    folder: "M3 6.5A1.5 1.5 0 0 1 4.5 5h4.6l2 2h8.4A1.5 1.5 0 0 1 21 8.5v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z",
    "folder-open": "M3 17.5V6.5A1.5 1.5 0 0 1 4.5 5h4.6l2 2h7.4A1.5 1.5 0 0 1 20 8.5V10 M3 17.5 5.6 11a1.5 1.5 0 0 1 1.4-1h13.6a1 1 0 0 1 .95 1.3l-2 6.2a1.5 1.5 0 0 1-1.43 1H4.5A1.5 1.5 0 0 1 3 17.5z",
    file: "M6 3h8l5 5v12a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z M14 3v5h5",
    search: "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13z M15.2 15.2 20 20",
    hourglass: "M7 3h10 M7 21h10 M8 3v3.5a4 4 0 0 0 1.6 3.2L12 12l2.4-2.3A4 4 0 0 0 16 6.5V3 M8 21v-3.5a4 4 0 0 1 1.6-3.2L12 12l2.4 2.3a4 4 0 0 1 1.6 3.2V21",
    lock: "M6 11h12v9H6z M8.5 11V8a3.5 3.5 0 0 1 7 0v3",
    plus: "M12 5v14 M5 12h14",
    download: "M12 4v11 M7.5 10.5 12 15l4.5-4.5 M5 19h14",
    close: "M6 6l12 12 M18 6 6 18",
    check: "M5 12.5l4.5 4.5L19 7.5",
    "chevron-right": "M9.5 6l6 6-6 6",
    "chevron-down": "M6 9.5l6 6 6-6",
    "chevron-up": "M6 14.5l6-6 6 6",
    dot: "",
  } as const;
  export type IconName = keyof typeof paths;
</script>

<script lang="ts">
  let { name, size = 16, fill = false, title }: { name: IconName; size?: number; fill?: boolean; title?: string } = $props();
</script>

<svg class="icon" width={size} height={size} viewBox="0 0 24 24" aria-hidden={title ? undefined : "true"} role={title ? "img" : undefined}
  fill={fill ? "currentColor" : "none"} fill-opacity={fill ? 0.18 : undefined}
  stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
  {#if title}<title>{title}</title>{/if}
  {#if name === "dot"}<circle cx="12" cy="12" r="5" fill="currentColor" stroke="none" />{:else}<path d={paths[name]} />{/if}
</svg>

<style>
  .icon { flex: none; display: inline-block; vertical-align: middle; }
</style>
