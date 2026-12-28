// Moving files and folders by dragging them inside the app.
//
// This uses pointer events, not HTML5 drag and drop: Tauri's handler for files
// dropped from the desktop blocks HTML5 drag and drop on Windows.
//
// A drop target is any element with `data-drop-room` and `data-drop-dir`.

export interface DragItems { room: string; ids: string[]; label: string }
export interface DropTarget { room: string; dir: string }

interface Handlers {
  allowed: (items: DragItems, target: DropTarget) => boolean;
  drop: (items: DragItems, target: DropTarget) => void;
  /** The pointer rested on a target for a while. */
  hover: (target: DropTarget) => void;
}

const THRESHOLD = 5; // px before a press becomes a drag
const HOVER_MS = 700;
const EDGE = 28; // px from the edge of a list where it scrolls

export const drag = $state<{ items: DragItems | null; x: number; y: number; over: string | null }>({ items: null, x: 0, y: 0, over: null });

export const dropKey = (room: string, dir: string) => `${room}/${dir}`;

let handlers: Handlers | null = null;
export function setDragHandlers(h: Handlers) { handlers = h; }

/** Call from `pointerdown`. `start` runs once the pointer really moves. */
export function beginDrag(e: PointerEvent, start: () => DragItems | null) {
  // Touch scrolls the list instead.
  if (e.button !== 0 || e.pointerType === "touch" || drag.items) return;
  const { clientX: x0, clientY: y0, pointerId } = e;
  let target: DropTarget | null = null;
  let hovered: string | null = null;
  let hoverTimer: ReturnType<typeof setTimeout> | undefined;
  let frame = 0;

  function locate() {
    const el = document.elementFromPoint(drag.x, drag.y)?.closest<HTMLElement>("[data-drop-dir]");
    const t = el ? { room: el.dataset.dropRoom!, dir: el.dataset.dropDir! } : null;
    const key = t && dropKey(t.room, t.dir);
    if (key !== hovered) {
      hovered = key;
      clearTimeout(hoverTimer);
      if (t) hoverTimer = setTimeout(() => handlers?.hover(t), HOVER_MS);
    }
    target = t && drag.items && handlers?.allowed(drag.items, t) ? t : null;
    drag.over = target && key;
  }

  function scroll() {
    const box = document.elementFromPoint(drag.x, drag.y)?.closest<HTMLElement>("[data-drag-scroll]");
    if (box) {
      const r = box.getBoundingClientRect();
      const before = box.scrollTop;
      if (drag.y < r.top + EDGE) box.scrollTop -= 8;
      else if (drag.y > r.bottom - EDGE) box.scrollTop += 8;
      if (box.scrollTop !== before) locate();
    }
    frame = requestAnimationFrame(scroll);
  }

  function move(ev: PointerEvent) {
    if (ev.pointerId !== pointerId) return;
    if (!(ev.buttons & 1)) return end(false); // released outside the window
    if (!drag.items) {
      if (Math.hypot(ev.clientX - x0, ev.clientY - y0) < THRESHOLD) return;
      const items = start();
      if (!items || !items.ids.length) return end(false);
      drag.items = items;
      document.body.classList.add("dragging");
      frame = requestAnimationFrame(scroll);
    }
    drag.x = ev.clientX;
    drag.y = ev.clientY;
    locate();
  }

  function up(ev: PointerEvent) {
    if (ev.pointerId !== pointerId) return;
    if (drag.items) {
      drag.x = ev.clientX;
      drag.y = ev.clientY;
      locate();
      swallowClick();
    }
    end(true);
  }
  function key(ev: KeyboardEvent) {
    if (!drag.items) return;
    ev.preventDefault();
    ev.stopPropagation();
    if (ev.key === "Escape") { swallowClick(true); end(false); }
  }
  const cancel = () => end(false);

  function end(commit: boolean) {
    window.removeEventListener("pointermove", move);
    window.removeEventListener("pointerup", up);
    window.removeEventListener("pointercancel", cancel);
    window.removeEventListener("blur", cancel);
    window.removeEventListener("keydown", key, true);
    clearTimeout(hoverTimer);
    cancelAnimationFrame(frame);
    document.body.classList.remove("dragging");
    const items = drag.items;
    const t = target;
    drag.items = null;
    drag.over = null;
    if (commit && items && t) handlers?.drop(items, t);
  }

  window.addEventListener("pointermove", move);
  window.addEventListener("pointerup", up);
  window.addEventListener("pointercancel", cancel);
  window.addEventListener("blur", cancel);
  window.addEventListener("keydown", key, true);
}

/** The click that ends a drag must not also select or open something. */
function swallowClick(waitForRelease = false) {
  const stop = (e: MouseEvent) => { e.stopPropagation(); e.preventDefault(); };
  window.addEventListener("click", stop, true);
  const clear = () => setTimeout(() => window.removeEventListener("click", stop, true), 50);
  if (waitForRelease) window.addEventListener("pointerup", clear, { once: true }); else clear();
}
