// Typed wrappers around the Tauri commands in src-tauri/src/main.rs.
import { invoke } from "@tauri-apps/api/core";

export interface AppInfo { keystoreExists: boolean; unlocked: boolean; dataDir: string; downloadDir: string }
export interface RoomSummary { id: string; name: string; role: string | null; pending: boolean; members: number; alerts: number }
/** Something admins should know about a room (D50). */
export interface Alert {
  id: string; kind: "leaked_invite" | "equivocation" | "rekey" | "joined"; member: string | null; member_name: string | null;
  role: string | null; label: string | null; time: number; count: number;
}
/** A room's settings (§6.10). Name and description are unknown when not `readable`. */
export interface RoomSettingsInfo {
  readable: boolean; name: string; description: string | null; retention_days: number; invite_ttl_days: number;
  cdc_min: number; cdc_avg: number; cdc_max: number; max_entry_size: number; can_edit: boolean;
}
/** Only the fields that are set change; an empty description removes it. */
export interface RoomSettingsChange { name?: string; description?: string; retention_days?: number; invite_ttl_days?: number }
/** A deletion that can be undone within the retention period (D45). */
export interface DeletedRow {
  id: string; name: string; is_dir: boolean; folder: string; deleted_at: number; deleted_by: string;
  deleted_by_name: string | null; files: number; size: number; can_restore: boolean; can_purge: boolean;
}
/** One version of a file (§7.3). */
export interface VersionRow {
  id: string; state: "current" | "conflict" | "old"; author: string; author_name: string | null;
  time: number; mtime: number; size: number; local: boolean;
}
export interface DirNode { id: string; name: string; children: DirNode[] }
export interface FileRow {
  id: string; name: string; is_dir: boolean; size: number | null;
  created: number; updated: number; conflicts: number; local: boolean;
}
export interface SearchHit {
  room_id: string; room_name: string; id: string; parent_id: string; name: string; path: string;
  is_dir: boolean; size: number | null; created: number; updated: number;
}
export interface RoomStatus {
  room_id: string; files_total: number; files_local: number; required_blobs: number; local_blobs: number; required_bytes: number; local_bytes: number;
  local_percent: number; entries: number; pending_entries: number; undecryptable_entries: number; network: string;
}
export interface OpInfo {
  id: number; kind: string; label: string; roomId: string; doneBytes: number; totalBytes: number;
  current: string; state: "running" | "done" | "failed" | "cancelled"; message: string | null; started: number;
}
/** A file opened with another application. */
export interface OpenedInfo {
  id: number; roomId: string; node: string; name: string; stage: "open" | "changed" | "uploading";
  closed: boolean; error: string | null;
}
export interface InviteInfo { room_id: string; room_name: string | null; role: string; expires_at: number; already_member: boolean }

export interface MemberRow {
  id: string; display_name: string | null; device_name: string | null; role: string;
  status: "active" | "removed" | "left"; is_me: boolean; recovery: boolean;
  can_remove: boolean; assignable_roles: string[]; stale_key: boolean; equivocated: boolean; invite_reused: boolean;
}
/** An invite that can still be used (§9). */
export interface InviteRow {
  id: string; role: string; label: string | null; created: number; expires_at: number;
  created_by: string; created_by_name: string | null; can_revoke: boolean;
}
/** After a membership change: whether keys should be rotated (D47). */
export interface MemberChange { rekey_needed: boolean; can_rekey: boolean }

export interface NetInfo {
  roomId: string; peers: number; sessions: number; syncing: boolean; fetchingBlobs: number;
  listenAddrs: string[]; lastError: string | null; listenErrors: string[];
  peerId: string; nat: string; externalAddrs: string[]; relays: string[];
  relayedConnections: number; holePunches: number;
}

export interface NetSettings { relays: string[]; public: boolean; host: string | null; }
/** `port: null` uses `autoPort`; `httpsPort: null` turns HTTPS off. */
export interface RoomPorts { port: number | null; httpsPort: number | null; autoPort: number; }

export interface UpdateSettings {
  version: string; check: boolean;
  /** This build can look for updates (it knows the release keys). */
  supported: boolean;
}
/** `installable`: false if the package has to be updated by hand. */
export interface UpdateInfo { version: string; notes: string; installable: boolean }

export const ROOT = "00000000000000000000000000000000";

export const api = {
  appInfo: () => invoke<AppInfo>("app_info"),
  createKeystore: (passphrase: string) => invoke<void>("create_keystore", { passphrase }),
  unlock: (passphrase: string) => invoke<void>("unlock", { passphrase }),
  lock: () => invoke<void>("lock"),
  listRooms: () => invoke<RoomSummary[]>("list_rooms"),
  createRoom: (name: string, displayName: string | null, withRecovery: boolean) =>
    invoke<{ roomId: string; recoveryWords: string | null }>("create_room", { name, displayName, withRecovery }),
  dirTree: (room: string) => invoke<DirNode>("dir_tree", { room }),
  listDir: (room: string, dir: string) => invoke<FileRow[]>("list_dir", { room, dir }),
  search: (query: string) => invoke<SearchHit[]>("search", { query }),
  roomStatus: (room: string) => invoke<RoomStatus>("room_status", { room }),
  mkdir: (room: string, parent: string, name: string) => invoke<string>("mkdir", { room, parent, name }),
  rename: (room: string, node: string, name: string) => invoke<void>("rename", { room, node, name }),
  moveNodes: (room: string, nodes: string[], parent: string) => invoke<void>("move_nodes", { room, nodes, parent }),
  deleteNodes: (room: string, nodes: string[]) => invoke<void>("delete_nodes", { room, nodes }),
  importPaths: (room: string, parent: string, paths: string[]) => invoke<number>("import_paths", { room, parent, paths }),
  exportNodes: (room: string, nodes: string[], dest: string | null) => invoke<number>("export_nodes", { room, nodes, dest }),
  exportVersion: (room: string, node: string, version: string, dest: string | null) =>
    invoke<number>("export_version", { room, node, version, dest }),
  listVersions: (room: string, node: string) => invoke<VersionRow[]>("list_versions", { room, node }),
  makeCurrent: (room: string, node: string, version: string) => invoke<void>("make_current", { room, node, version }),
  saveVersionAsFile: (room: string, node: string, version: string) => invoke<string>("save_version_as_file", { room, node, version }),
  purgeVersion: (room: string, node: string, version: string) => invoke<void>("purge_version", { room, node, version }),
  deletedItems: (room: string) => invoke<DeletedRow[]>("deleted_items", { room }),
  restoreDeleted: (room: string, node: string) => invoke<void>("restore_deleted", { room, node }),
  purgeDeleted: (room: string, node: string) => invoke<void>("purge_deleted", { room, node }),
  openFile: (room: string, node: string) => invoke<void>("open_file", { room, node }),
  uploadOpened: (id: number) => invoke<void>("upload_opened", { id }),
  discardOpened: (id: number) => invoke<void>("discard_opened", { id }),
  unsavedOpened: () => invoke<string[]>("unsaved_opened"),
  openedLeftovers: () => invoke<string[]>("opened_leftovers"),
  quit: () => invoke<void>("quit"),
  updateSettings: () => invoke<UpdateSettings>("update_settings"),
  setUpdateCheck: (on: boolean) => invoke<void>("set_update_check", { on }),
  checkUpdate: () => invoke<UpdateInfo | null>("check_update"),
  installUpdate: () => invoke<void>("install_update"),
  openReleases: () => invoke<void>("open_releases"),
  listOps: () => invoke<OpInfo[]>("list_ops"),
  cancelOp: (id: number) => invoke<void>("cancel_op", { id }),
  createInvite: (room: string, role: string, label: string | null, ttlDays: number | null, savePath: string) =>
    invoke<{ words: string; expiresAt: number; path: string }>("create_invite", { room, role, label, ttlDays, savePath }),
  inspectInvite: (path: string, words: string) => invoke<InviteInfo>("inspect_invite", { path, words }),
  acceptInvite: (path: string, words: string, displayName: string | null) =>
    invoke<string>("accept_invite", { path, words, displayName }),
  forgetPending: (room: string) => invoke<void>("forget_pending", { room }),
  deleteRoom: (room: string) => invoke<void>("delete_room", { room }),
  roomSettings: (room: string) => invoke<RoomSettingsInfo>("room_settings", { room }),
  updateRoomSettings: (room: string, change: RoomSettingsChange) => invoke<void>("update_room_settings", { room, change }),
  netStatus: () => invoke<NetInfo[]>("net_status"),
  dial: (room: string, addr: string) => invoke<void>("dial", { room, addr }),
  getNetSettings: () => invoke<NetSettings>("get_net_settings"),
  setNetSettings: (settings: NetSettings) => invoke<void>("set_net_settings", { settings }),
  getRoomPorts: (room: string) => invoke<RoomPorts>("get_room_ports", { room }),
  setRoomPorts: (room: string, ports: RoomPorts) => invoke<void>("set_room_ports", { room, ports }),
  listMembers: (room: string) => invoke<MemberRow[]>("list_members", { room }),
  setDisplayName: (room: string, name: string) => invoke<void>("set_display_name", { room, name }),
  listAlerts: (room: string) => invoke<Alert[]>("list_alerts", { room }),
  dismissAlert: (room: string, alert: string) => invoke<void>("dismiss_alert", { room, alert }),
  listInvites: (room: string) => invoke<InviteRow[]>("list_invites", { room }),
  revokeInvite: (room: string, invite: string) => invoke<void>("revoke_invite", { room, invite }),
  removeMember: (room: string, member: string) => invoke<MemberChange>("remove_member", { room, member }),
  setMemberRole: (room: string, member: string, role: string) => invoke<MemberChange>("set_member_role", { room, member, role }),
  rekey: (room: string, historyLink: boolean) => invoke<void>("rekey", { room, historyLink }),
  leaveRoom: (room: string) => invoke<string>("leave_room", { room }),
  leaveAcknowledged: (room: string, entry: string) => invoke<boolean>("leave_acknowledged", { room, entry }),
};

// ------------------------------------------------------------ formatting

/** Locale-aware, numeric-aware name ordering ("file 2" < "file 10", "é" next to "e"). */
export const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function byName<T extends { name: string }>(a: T, b: T): number {
  return collator.compare(a.name, b.name);
}

const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
export function fmtDate(ms: number): string {
  return ms ? dateFmt.format(new Date(ms)) : "";
}

const units = ["B", "KB", "MB", "GB", "TB"];
const numFmt = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
export function fmtSize(n: number | null | undefined): string {
  if (n === null || n === undefined) return "";
  let i = 0;
  let v = n;
  while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  return `${i === 0 ? v : numFmt.format(v)} ${units[i]}`;
}

/** Files that run code when opened, on Windows, macOS or a Linux desktop. */
const programs = new Set((
  "appimage appref-ms application bat chm cmd com cpl deb desktop diagcab exe gadget hta inf iso img jar js jse lnk msc msi msix msp " +
  "action applescript bash command csh dmg fileloc inetloc ksh mobileconfig mpkg pkg prefpane scpt scptd shortcut sparsebundle sparseimage terminal tool webloc workflow zsh " +
  "pif ps1 psm1 py pyw rdp reg rpm run scf scr settingcontent-ms sh url vb vbe vbs vhd vhdx ws wsf wsh xll"
).split(" "));
export function isProgram(name: string): boolean {
  // Windows ignores dots and spaces at the end.
  return programs.has(name.replace(/[. ]+$/, "").split(".").slice(1).pop()?.toLowerCase() ?? "");
}

export function errText(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : JSON.stringify(e);
}
