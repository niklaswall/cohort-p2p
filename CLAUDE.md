# Cohort — project notes

Cohort is a private, decentralized peer-to-peer file sharing system built around encrypted **data rooms**. Phase 1 defines the protocol. Phase 2 implements a Rust client.

## Files

| File | Purpose |
|------|---------|
| `cohort-p2p.md` | The protocol specification. This is the source of truth for wire formats, crypto, and semantics. |
| `README.md` | For users: installation from the releases, and running the CLI as a relay replica. Update it when the CLI options or package names change. |
| `tools/release.sh` | Release tool (D41): `keygen`, `check-keys`, `prepare`, `publish`, `sign`. The private keys are in `release-keys/` (gitignored); never read, print or commit them. |
| `CLAUDE.md` | This file: working rules, decision log, progress, open questions. |
| `tools/gen-vectors/` | Rust program that generates spec Appendix B. Run `cargo run --release` there and paste the output over Appendix B whenever a construction changes. |
| `crates/`, `app/` | Rust workspace (protocol core, store/engine) and the Tauri + Svelte client. See "Code layout" below. |
| `rust-toolchain.toml` | Pins Rust 1.92.0 (the PQC crates need ≥ 1.89; the system default is older). |

## Working rules (from the project owner)

- **Always keep `cohort-p2p.md` and `CLAUDE.md` updated** when the design or the implementation changes.
- **Ask the owner for design decisions.** Do not settle protocol-level choices silently. Propose options with a recommendation, then record the answer in the Decision Log below.
- Use standardized PQC (NIST FIPS 203/204/205) for signing and key encapsulation.
- Maximize decentralization. No component may require a central server.
- When a spec change affects wire formats, bump or note the draft version in the `cohort-p2p.md` header.

## Decision log

| # | Date | Decision | Alternatives considered |
|---|------|----------|-------------------------|
| D1 | 2026-12-23 | **Role-based membership.** Members have ML-DSA identities. Roles `replica < reader < writer < admin < owner` are recorded in signed chain entries. | Any key holder writes; creator-only writes |
| D2 | 2026-12-23 | **Block DAG.** Entries have multiple parents. Total order is `(depth, entry_id)`. Merge is deterministic, with no leader or mining. | Linear chain with fork-choice |
| D3 | 2026-12-23 | **rust-libp2p** over QUIC/TLS 1.3 with **X25519MLKEM768** hybrid KEX. App-layer ML-DSA auth is bound to TLS via an exporter. *(Transport KEX and exporter binding superseded by D32.)* | Custom QUIC protocol; BitTorrent-compatible |
| D4 | 2026-12-23 | **Three access tiers.** Swarm key (discover + replicate), content key (read), chain role (write). Replicas store ciphertext only. | Open replication |
| D5 | 2026-12-23 | **ML-DSA-65 only** for signatures. | Hybrid Ed25519+ML-DSA; SLH-DSA |
| D6 | 2026-12-23 | **Epoch rotation** on remove, leave, or downgrade. New keys are wrapped per member with ML-KEM-768. Old content is not re-encrypted. File keys rotate on the next write. | Forced re-encryption; no rotation |
| D7 | 2026-12-23 | **Bearer invite + Join entry.** Invites are single-use and consumed in the chain. Double use is detectable. 12 BIP-39 words (128 bit) + Argon2id → XChaCha20-Poly1305. | Inviter approval; reusable bearer |
| D8 | 2026-12-23 | **XChaCha20-Poly1305 + BLAKE3** for AEAD, hash, KDF, and MAC. | AES-256-GCM + SHA3; AES-GCM-SIV + SHA-256 |
| D9 | 2026-12-23 | **Retention window.** Dropped blobs are kept `retention_days` (room setting, default 30, confirmed), then garbage-collected locally. Restore is possible within the window. | Keep until admin Prune; keep forever; drop immediately |
| D10 | 2026-12-23 | **Public membership.** Member pks and roles are in public entry parts so replicas can enforce authorization. The metadata leak to replicas is accepted. | Encrypted membership |
| D11 | 2026-12-23 | **History is optional per rekey.** `history_link = true` by default (new members see everything). Admins can do a clean rekey. | Always full history; never |
| D12 | 2026-12-23 | **FastCDC + stable per-file key.** Per-chunk keys are derived from the file key and the plaintext hash. Dedup across versions of a file. | Fixed-size chunks with a per-version key |
| D13 | 2026-12-23 | **Padding.** Blob plaintexts are padded to `max(4 KiB, Padmé(len))` with an `0x80 00…` marker. | No padding; power-of-two buckets |
| D14 | 2026-12-23 | **PQC only, everywhere.** No non-PQ transport fallback on any platform, including the DHT and discovery. *(Reworded by D32: PQ for all cohort traffic; libp2p infrastructure protocols are classical.)* | Allow TCP+Noise / WebRTC for browser and mobile |
| D15 | 2026-12-23 | **No per-member quotas.** Misbehavior is handled by an admin removing the member. | Quotas in `RoomSettings` |
| D16 | 2026-12-23 | **Invite expiry defaults to 30 days.** | 7 days |
| D17 | 2026-12-23 | **BLAKE3/Bao verified streaming.** 16 KiB chunk groups. Verified groups are served to other peers immediately (`HaveRanges`). | Verify only complete blobs |
| D18 | 2026-12-23 | **One identity per device, one invite per identity.** No person-level grouping. | Grouping several devices under one person |
| D20 | 2026-12-23 | **Causal authorization.** An author's role is evaluated in the entry's causal past, never by total order. Every reduction (Remove, lowering RoleChange, Leave) carries a cutoff and caps the target's later entries. Conflicting reductions all apply (fail closed). Residual: a just-reduced member can still backdate reductions (DoS only). | First-in-total-order wins (allowed backdating) |
| D21 | 2026-12-23 | **Invites carry no content key.** A responder commits a presented `Join` before serving any data. Keys arrive via automatic `KeyShare` from any online reader. *This deliberately changes the original brief, which had the room's symmetric key inside the invite.* | Content key in the invite |
| D22 | 2026-12-23 | **Recovery owner** from a 24-word phrase, created at genesis by default. **`KeyUpdate`** lets a member rotate their own keys; `member_id` is stable. Conflicting key updates mean the member is removed. | Only rely on multiple owners |
| D23 | 2026-12-23 | **`Purge`** (admin+) drops blobs immediately, bypassing retention. | Wait out retention |
| D24 | 2026-12-23 | **Signed peer records** gossiped inside the room and cached for 90 days, so discovery does not depend on the DHT. PQC-only (D14) is unchanged. | Public DHT as a discovery-only fallback |
| D25 | 2026-12-23 | **Client UI: Tauri 2 + Svelte + TypeScript.** Explorer layout: tree on the left (a fixed "Search" node first, then rooms as roots, sorted with locale-aware `Intl.Collator`), a file table on the right (name, size, created, updated), and a status bar (sync ops, local % for the selected room). | egui, Slint, iced; React, vanilla TS |
| D26 | 2026-12-23 | **Milestone 1 = core + store + GUI.** No networking yet. The sync engine and status bar sit behind a transport interface. Milestone 2 adds libp2p, after a spike on PQ-only TLS and the TLS exporter. | Everything at once; a throwaway LAN transport |
| D27 | 2026-12-23 | **Passphrase keystore.** Identity and epoch keys live in a keystore file encrypted with Argon2id + XChaCha20-Poly1305, unlocked at startup. | OS keyring; keyring with fallback |
| D28 | 2026-12-23 | **Target platform: Linux (including WSL2/WSLg).** Code is kept portable. | Windows and macOS in M1 |
| D29 | 2026-12-23 | **Spec refinement (Draft 0.6, by Claude, same honest-case semantics as D20).** A reduction caps exactly the target's entries that are *concurrent* with it, so the explicit `cutoff` field is removed. Reduction validity is judged in the reduction's own causal past (acyclic). Roles count only *globally accepted* membership entries. This closes a hole where a member enrolled through a capped invite kept writing. | Keep the explicit cutoff field |
| D30 | 2026-12-23 | **File key per version** (spec Draft 0.6). Each version carries its own `file_key`; the `RotateFileKey` op is removed. Otherwise a concurrent rotation sorting before a new version would make it undecryptable. | Node-level key + RotateFileKey op |
| D31 | 2026-12-23 | **`Profile` entry (kind 13, spec Draft 0.8, §6.9).** Members (reader and up) publish an encrypted display and device name. The latest entry per author wins. Clients publish one automatically once keys arrive. `join-private` is removed. Names are self-claimed: clients show ID prefixes and flag duplicates. | Invite label as the name; local nicknames only |
| D32 | 2026-12-23 | **Vanilla rust-libp2p with a cohort secure channel inside (spec Draft 0.9, §10.3, §11.2).** libp2p's security layer is an untrusted carrier. Cohort runs its own handshake on `/cohort/1/session`: a swarm-key-tagged `Init`, then an ephemeral ML-KEM-768 exchange, then mutual ML-DSA-65 authentication with sealed identities. After that, XChaCha20 records with per-stream keys; data streams use `/cohort/1/data`. Gossipsub is dropped: entries are pushed and flooded over sessions. libp2p infrastructure (Kademlia, identify, relay, DCUtR, mDNS) is classical; the accepted harvest-later leak is discovery metadata. About 9.1 KB per handshake. | Patch libp2p-tls/quic (PQ KEX + exporter), vendored or as a fork; sign-only binding without inner encryption |
| D33 | 2026-12-28 | **Members as infrastructure for NAT traversal.** No built-in servers. Reachable members (AutoNAT, UPnP, or declared public) act as Circuit Relay v2 servers for their room; unreachable nodes reserve on up to 2 members reached at a public IP and publish the relay addresses in their peer records; DCUtR upgrades to direct. UPnP port mapping on by default. Users may configure extra relays (stored in the keystore). Inbound connections without a session are closed after 60 s, so relays serve members only. The cohort DHT and rendezvous are **deferred** until there is a node base. | Shipped default relay/bootstrap list; public IPFS DHT and relays; LAN + invites only |
| D34 | 2026-12-28 | **TCP fallback.** Nodes listen and dial over TCP (Noise + yamux) as well as QUIC, on the same stable port, because some networks (cloud defaults, corporate firewalls) block UDP. The outer layer stays an untrusted carrier (D32). | QUIC only |
| D35 | 2026-12-28 | **Configurable ports, per room and per device.** Saved in the keystore; the default stays the derived port. Not a room-wide setting chosen by the creator. A device-wide public host (IP or DNS name) is published in peer records and invites, and implies "reachable". Two rooms cannot use the same port. | One port for the whole room, set by its creator |
| D36 | 2026-12-28 | **WebSocket over TLS as a third transport** (spec Draft 0.10, §10.1), for networks that only allow HTTPS. Clients accept any certificate and servers generate an anonymous self-signed one by default, because the cohort channel inside provides the security (D32). | Require publicly trusted certificates; no HTTPS transport |
| D37 | 2026-12-28 | **Deleting a room is local.** It removes the room's keys and encrypted data from this device and publishes nothing; the member stays listed until an admin removes them. Keys are deleted before files. | Also publish `Leave` (needs `Rekey`, not implemented in the client yet) |
| D38 | 2026-12-28 | **Windows client and GitHub releases** (extends D28). `.github/workflows/build.yml` tests and builds on Linux (Ubuntu 22.04, for glibc 2.35) and Windows; a `v*` tag publishes a release. Packages are not code-signed. | Linux only |
| D39 | 2026-12-28 | **MIT license.** Every package includes `LICENSE` and a generated `THIRD-PARTY-LICENSES.txt` (`tools/third-party-licenses.mjs`). New dependencies must be compatible with distributing MIT binaries (no GPL/AGPL). | 0BSD; MIT OR Apache-2.0 |
| D40 | 2026-12-28 | **Double-click opens a file with its default application** (requested by the owner; details by Claude). The file is decrypted to a private temporary folder and watched. When it is released with changes, the app asks whether to upload them as a new version. Only the version that was opened is superseded, so concurrent edits become conflicts. No protocol change. | Decrypt to Downloads only |
| D41 | 2026-12-29 | **In-app updates from GitHub releases.** The app looks for a release after unlocking and once a day (on by default, can be turned off) and asks before installing. Releases need two signatures: Ed25519, which Tauri's updater requires, and **ML-DSA-65** over a manifest with the version, notes and package hashes. Both private keys stay on the owner's computer, so CI only creates a draft release. The `.deb` and the CLI are updated by hand. No protocol change. | Signing keys as GitHub secrets; Tauri's signature only; silent updates; checks off by default |
| D42 | 2026-12-30 | **`RoomSettings` keeps full replacement** of the room parameters (spec §6.10). Concurrent changes by two owners can undo each other; accepted as a residual weakness. | Per-setting merge relative to the entry's causal past (no wire change); optional fields (wire change, old clients stop syncing) |
| D43 | 2026-12-30 | **Room settings in the client.** Every member can view all settings; owners can change the name, description, `retention_days` and `invite_ttl_days` (which now sets the invite dialog's default). Chunking and `max_entry_size` are read-only; `max_entry_size` is fixed by genesis (readers ignore other values). | Chunking editable too |
| D44 | 2026-12-30 | **Conflict versions in the client** (§7.3). A "Versions…" dialog per file (opened from the "conflict" badge or the context menu) lists the current and conflict versions; each can be decrypted. "Make current" publishes a `PutVersion` that supersedes all un-superseded versions; "Save as separate file" creates a new file "name (Author).ext" and deletes only that conflict version. Copies reuse file key and chunks (§7.4) and rewrite index blobs. | Conflict versions as extra rows in the file table; "Make current" only |
| D45 | 2026-12-30 | **Restore in the client** (§8.5). "Deleted files…" in the room's context menu lists the latest deletion of each file or folder within the retention period (where it was, when, by whom) and restores it in place: a `PutVersion` copy per file, which brings deleted parent folders back; an empty folder comes back as a new folder. Old versions (superseded or deleted, still retained) appear in the Versions dialog as "older" with "Restore". | A "Deleted files" node per room in the sidebar |
| D46 | 2026-12-30 | **Purge in the client** (§8.5, D23). Admins and owners can "Delete permanently…" deleted items and older versions, not current files (delete them first). Blobs that live versions still use are left out of the `Purge`, so purging never breaks a current file. | Not now; also a "Delete permanently" for current files |
| D47 | 2026-12-30 | **Rekey is manual, with a prompt.** After a Remove or a lowering below reader, the app asks the admin to rotate keys ("Rotate the room's keys now?", "Later" possible). The Members dialog shows admins a banner and a "has current key" tag while a removed, left, equivocating or lowered member still holds the current keys (`Room::stale_key_holders`), and offers "Rotate keys…". History is kept by default (`history_link = true`); a clean rekey is a checkbox. | Automatic rekey by the reducer (and by any admin after a random delay for Leaves); automatic only |
| D48 | 2026-12-30 | **Membership changes in the client.** Admins/owners can remove members and change roles within §5.1; every member can leave. Leaving publishes `Leave`, waits up to 30 s until a peer announces heads that contain it, then deletes the room's data like D37; without a peer the user can keep the room (the Leave goes out later) or delete anyway. The last owner apart from the recovery owner cannot leave. | Remove and leave only; leave and keep a read-only copy; let the last owner leave |
| D49 | 2026-12-30 | **Invite revocation** (spec Draft 0.11, §9.5). Only those who could create an invite may revoke it (admins: invites up to writer; owners: any). A revoke is judged in its own causal past and rejects every `Join` of its invite that is not in that past, wherever it sorts; the old total-order rule let real Joins (whose only parent is the invite) through. The Members dialog lists open invites for admins with "Revoke…". 0.3.0 clients still use the old rule. | Any admin revokes any invite (the old code); keep the total-order rule and document that revocation does not work |

### D19 (2026-12-23): derived design choices, confirmed by the owner

- Removal uses a **cutoff entry** to stop backdated writes by removed members (spec §6.6).
- The file tree uses node IDs, not paths. Merge rules: edit wins over concurrent delete (observed-remove); concurrent versions are kept as conflict versions; last move wins with cycle prevention (spec §7.3).
- A separate cohort Kademlia DHT, not the IPFS DHT. Discovery topics rotate daily and are derived from the swarm key.
- One libp2p identity per room, to avoid linking a node across rooms.
- Deterministic CBOR with integer map keys for all encodings.

## Open questions (ask the owner)

None currently open. New questions go here as they come up.

## Known residual weaknesses (accepted for now)

- File-tree state has no finality: late low-depth entries force a recompute. Planned fix: owner/admin checkpoints (future work).
- A just-reduced member can backdate reductions against members they outranked. This is DoS only and is recoverable by re-inviting.
- Owners are fully trusted.
- The release signatures (D41) prove that the owner published a build, not that GitHub built it honestly: `publish` signs what CI produced from the tagged commit. An attacker who controls GitHub can also hide new releases from the app.
- About 800 members at most (wraps per `Rekey` must fit in 1 MiB).
- Concurrent `RoomSettings` by two owners can undo each other's parameter changes (D42).
- Metadata visible to replicas (D10).

## Progress

- [x] 2026-12-23: Project started. Core decisions D1–D8 made.
- [x] 2026-12-23: `cohort-p2p.md` Draft 0.1 written (all major sections).
- [x] 2026-12-23: Decisions D9–D12 made. Spec bumped to Draft 0.2.
- [x] 2026-12-23: Decisions D13–D18 made. Spec bumped to Draft 0.3. All open questions resolved.
- [x] 2026-12-23: Git repository initialized.
- [x] 2026-12-23: Derived design choices confirmed (D19).
- [x] 2026-12-23: Spec Draft 0.4. Appendix A is the full CDDL schema (integer keys, decoding rules, network messages). Appendix B holds test vectors generated by `tools/gen-vectors`.
- [x] 2026-12-23: Design weakness review. Fixes applied as D20–D24. Spec Draft 0.5, vectors regenerated (new B.9 recovery identity; genesis now includes the recovery owner).
- [x] 2026-12-23: Spike: PQ-only QUIC with libp2p 0.56 (libp2p-quic 0.13.1, libp2p-tls 0.6.2, quinn 0.11.12, rustls 0.23.49). **Works, but both crates need small patches.**
  - `libp2p-tls` hard-codes rustls's `ring` provider, which has no ML-KEM. Patch: set `provider.kx_groups = [aws_lc_rs::kx_group::X25519MLKEM768]` (rustls feature `aws_lc_rs`; aws-lc-sys builds here without cmake). Cipher suites and signatures stay on ring. Verified: a stock classical client gets `NoKxGroupsInCommon`.
  - `libp2p-quic` keeps the `quinn::Connection` private. Patch: one method, `Connection::export_keying_material`. The app reads it in `Transport::map` (which sees the `ConnectedPoint`) and records it per (peer, remote addr, dialer) for the session handler. Verified: both ends derive the same `EXPORTER-cohort/1-session` value.
  - The libp2p layer's own authentication (peer ID, TLS cert) stays classical (Ed25519/ECDSA). PQ authentication comes from the cohort ML-DSA session handshake bound to the exporter (§10.3), so this is acceptable.
- [x] 2026-12-23: The TLS exporter is not exposed by rust-libp2p. A one-method patch works (see above). The owner chose to stay on vanilla libp2p instead (D32), so the patches are not used.
- [x] 2026-12-23: Spec Draft 0.9 (D32): secure channel §10.3/§11.2, gossipsub removed, A.7 renumbered (blob messages 16–23), vector B.11. `cohort-proto::session` implements it; tests reproduce B.11 byte for byte against the independent generator.
- [ ] Cross-check the Appendix B vectors with an independent implementation (for example Python), especially the CBOR encoding and Bao slices.
- [ ] Rust implementation (phase 2).
  - [x] 2026-12-23: M1 `cohort-proto`: types, strict CBOR, crypto, entries, causal authorization, tree merge, blobs, invites. 28 tests, including the B.1–B.3, B.6, B.8–B.10 vectors byte for byte.
  - [x] 2026-12-23: M1 `cohort-store`: keystore, room store, engine, import/export, search, status, and sync hooks. End-to-end tests cover two devices with invite → Join → KeyShare → blob sync.
  - [x] 2026-12-23: M1 app (`app/`): Tauri 2 + Svelte 5 UI. The frontend type-checks and builds.
  - [x] 2026-12-23: The Tauri shell compiles and runs under WSLg. Icons are inline SVG, because WSL lacks emoji fonts.
  - [x] 2026-12-23: D31 `Profile` entry (spec Draft 0.8). Proto plus a chain test, auto-publish in the engine, and a Members dialog in the app.
  - [ ] M2: networking (`crates/cohort-net`, vanilla libp2p 0.57 + libp2p-stream 0.5.0-alpha).
    - [x] 2026-12-23: Secure sessions, chain sync (bulk by depth plus a parent walk), heads push, Join commit and key delivery on connect, and verified blob transfer (Bao, 16 KiB groups, ≤16 groups per request). mDNS and invite bootstrap are wired into the app; the status bar shows peers and sync state. A two-node test over localhost QUIC runs invite → join → keys → sync → blobs → decrypt → propagate back, and a stranger gets no answer. Mutation check: corrupt slices make the test fail.
    - [x] 2026-12-23: Peer records (§10.6): `cohort-proto::peer`, encrypted per-room cache `rooms/<id>/peers.bin` (local key derived from the room signing seed), sent once per verified session, own record re-signed on address change or every 6 h, newly accepted records flooded to other sessions (spec clarification), cached peers dialed on start and every 30 s, and up to 16 cached peers added to invites. Test `tests/peer_records.rs`: two joiners connect through records relayed by the inviter, then reconnect from the cache alone after a restart (a mutation check confirms the cache is what reconnects them).
    - [x] 2026-12-23: Node shutdown aborts every task it spawned (sessions held connections and the listening socket open before). `B.1`/`B.11` now include the `session-id` context and value.
    - [x] 2026-12-28: D33 NAT traversal: relay server and client, DCUtR, AutoNAT v1, UPnP, member-only probation (60 s), session healing (lower peer ID re-initiates), stable per-room port (derived from the room's libp2p seed), relay settings in the keystore and a Network dialog in the app. Test `tests/relay.rs`: a member that publishes only a relay address is reached through another member's relay; a non-member loses its reservation after the grace period (a mutation check confirms the test depends on it). Note: libp2p's relay server only accepts reservations once the node has a confirmed external address, hence the "reachable" setting for servers.
    - [x] 2026-12-28: Fixed chain sync giving up on gaps deeper than one entry (parked orphans count as "nothing added"); `two_nodes` now covers a 5-entry gap after a restart. Fixed a race where a data stream arrived before the responder registered the session.
    - [x] 2026-12-28: Internet test with the CLI: cloud server (Ubuntu 22.04) ↔ WSL. Over a VPN: join, keys, 3 MB blob (hash verified) and a folder back, all within 5 s. Over the public internet: blocked, because the server's firewall did not allow UDP. Fixed: `listen_is_public` addresses now show as external; dial failures are reported.
    - [x] 2026-12-28: D34 TCP transport (test `tests/tcp.rs`). Fixed pending joiners that could get stuck: sync is retried every 5 s while pending or missing parents, a pending node redials its bootstrap peers every 10 s and always re-initiates sessions itself. Before, `peer_records` failed about one run in three under load; now 8/8.
    - [x] 2026-12-28: Public internet test (UDP opened on the server): a new member joined from behind NAT via the server's public IP only (keys + 3 MB blob in 10 s). Two WSL members that publish only relay addresses kept a session through the server's relay and synced a folder. Fixes from it: `--public` nodes confirm addresses peers observe on their listen ports (1:1 NAT on cloud VMs); peer records rank public > relay > LAN > loopback and drop link-local and nested-circuit addresses; nodes never dial through themselves; inbound circuits count as relayed.
    - [x] 2026-12-28: TCP over the internet (TCP opened on the server): a joiner with `--no-quic` joined, got keys, downloaded the 3 MB blob (hash verified), and reserved a relay, all over TCP; no QUIC connection was made. `NodeConfig.quic`/`tcp` (CLI `--no-quic`/`--no-tcp`) select transports.
    - [x] 2026-12-28: D35 configurable ports and D36 WebSocket over TLS (`wss.rs`; tests `tests/wss.rs`: an HTTPS-only client joins by IP and by DNS name, syncs, and reconnects from its cache). libp2p's own WebSocket TLS only trusts public CAs, so TLS is ours, below libp2p's unmodified WebSocket transport. Also run with the CLI on localhost (3 MB blob over HTTPS only, relay reservation over HTTPS). Not yet tested over the internet, on port 443, or behind a real corporate firewall.
    - [x] 2026-12-28: D37 delete a room from this device: `Engine::delete_room`, `cohort delete-room ROOM --yes`, and the context menu of a room in the app's sidebar (confirmed by typing the room name).
    - [x] 2026-12-28: D40 open files with other applications: `cohort-store/src/opened.rs`, `app/src-tauri/src/{opened,launch}.rs`, `OpenedChanged.svelte`. Run end to end in the real app under WSLg with a stand-in for the default application. Not yet tried on Windows or with a real office suite.
    - [x] 2026-12-29: `RoomNode::shutdown_and_wait` waits until the UDP ports can be bound again. QUIC keeps its socket until closed connections have drained (three probe timeouts, longer on slow links or a busy CPU), so the fixed 50 ms wait before could make a restart on the same port fail with "address in use". This broke the Windows build of v0.2.0 (`peer_records`).
    - [x] 2026-12-29: D41 in-app updates: `cohort-update`, `app/src-tauri/src/update.rs`, `UpdateDialog.svelte`, `AboutDialog.svelte`, `tools/release`. Rehearsed with throwaway keys and a stand-in for `gh`: publish, then a real AppImage updated itself from 0.2.0 to 0.3.0; forged releases were refused. On Windows it only compiles so far: updating through the installer is untested, and so is `publish` against the real GitHub.
    - [x] 2026-12-30: Room settings (D42, D43): `Engine::room_settings` / `update_room_settings`, `cohort room-settings ROOM [--name --description --retention --invite-days]`, and "Room settings…" in the room's context menu in the app (read-only for non-owners). One `RoomSettings` entry carries all parameters and only the changed name and description. No wire change; spec §6.10 states the `RoomSettings` semantics (latest accepted entry wins; absent name or description keeps the previous one; `max_entry_size` fixed by genesis). Tests `owner_changes_room_settings_for_all_members` (store) and `room_settings_replace_params_except_max_entry_size` (chain). The Tauri shell compiles; the dialog was not run.
    - [x] 2026-12-30: D44 conflict versions: `Engine::versions`, `export_version_plan`, `make_current`, `save_version_as_file`, `VersionsDialog.svelte`. Test `conflict_versions_can_be_read_and_resolved` (inline and indexed files).
    - [x] 2026-12-30: D47/D48 membership: `Engine::remove_member`, `set_member_role`, `leave_room`, `rekey`, `Room::stale_key_holders`; `MembersDialog.svelte` (role select, Remove, banner), `RekeyDialog.svelte`, `LeaveRoom.svelte`; `RoomNode::acknowledged`. Membership entries are checked against a copy of the DAG before they are stored (`Room::push`), so a refused change is never sent. Nodes end sessions with peers that stop being members, also provisional ones (spec §10.3). Tests `remove_rekey_role_change_and_leave` (store, with mutation checks on the history link) and `tests/membership.rs` (network: a removed member loses its sessions and the new key; a Leave is acknowledged). Fix found by that test: a sync that failed (e.g. a stream reset) left a node behind until the peer's heads changed; nodes now retry every 5 s while a peer's announced heads are unknown, and opening a data stream has a timeout.
    - [x] 2026-12-30: D49 invite revocation: chain rule (revokes classified with the reductions), `Engine::open_invites`, `revoke_invite`, "Open invites" in `MembersDialog.svelte`. Tests `invite_revoke_needs_the_rights_to_create_the_invite`, `revoke_cancels_concurrent_joins_wherever_they_sort` (mutation-checked against the old rule), `open_invites_can_be_revoked`.
    - [x] 2026-12-30: D45/D46 restore, older versions, purge and GC: `Engine::deleted_items`, `restore_deleted`, `purge_version`, `purge_deleted`, "older" rows in `versions`; `Tree::deletions` and `VersionState::deleted_by`; `DeletedDialog.svelte`. Fixed: writers never dropped the chunks listed in index blobs (`Tree::referenced_blobs` only saw the index), so big files were never collected; GC could delete blobs not announced yet. Test `restore_old_versions_and_deleted_items_then_purge_and_collect` (mutation-checked for index chunks).
    - [ ] HTTPS limits: each room needs its own HTTPS port (no sharing of one 443 between rooms), no support for outgoing HTTP proxies, and DNS names resolve only for `/tls/ws` addresses, not for QUIC or plain TCP.
    - [ ] **libp2p-relay 0.22 bug** (to report upstream): when the relay server's status flips (first confirmed external address) while relayed connections are open, it notifies their dummy handlers and panics (`libp2p-swarm` handler/either.rs:110). A NAT'd node flips when its own relay address is confirmed. Workaround: the relay server runs only on nodes declared reachable (`listen_is_public`), and those do not reserve relays. So nodes that become reachable only via UPnP/AutoNAT do not relay yet (D33 intends they should).
    - [ ] DCUtR hole punching not observed in the WSL ↔ WSL test (same NAT, no hairpinning); needs two separate NATs to evaluate.
    - [ ] Cohort Kademlia DHT with daily topics and rendezvous (§10.2): deferred by D33.
    - [ ] Have / HaveAll / HaveRanges / Want / Lost (§10.5). Today a peer asks connected peers in turn and accepts `not-found`. Serving partial blobs (D17) is not implemented: blobs are assembled in memory and stored once complete.
    - [ ] Alert admins about duplicate Joins (leaked invites) and equivocation in the UI.

## Code layout

| Path | Contents |
|------|----------|
| `crates/cohort-proto` | Pure protocol logic, no I/O. Modules: `cbor` (strict deterministic CBOR), `crypto`, `entry` (headers, bodies, KeyWrap), `chain` (DAG plus `compute_state`: authorization §6.4/6.6, epochs, blob states; scenario tests in `chain/tests.rs`), `tree` (file tree CRDT §7), `blob` (§8 formats), `invite` (invite files, recovery phrases). |
| `crates/cohort-store` | Client engine. `keystore` (Argon2id + XChaCha20 file, D27), `room` (on-disk room: `rooms/<id>/entries/*.cbor`, `rooms/<id>/blobs/<hh>/<id>`), `files` (FastCDC import, explicit decrypt export with progress and cancellation), `opened` (files opened with other applications, D40), `engine` (the API the UI calls; IDs are hex strings), `tests.rs` (two-device end-to-end tests). |
| `app/src-tauri` | Tauri shell. Commands wrap `Engine`. Long imports/exports run on threads and report through `ops` events. `opened` (D40 sessions, reported through `opened` events), `launch` (default application), `update` (D41). |
| `crates/cohort-net` | Networking. `node` (per-room swarm, its own libp2p identity derived locally from the room key; session tasks, sync, blob fetch, poll loop), `framing` (varint frames, records), `msg` (A.7 codec), `bao` (verified ranges), `wss` (TLS for the WebSocket transport, D36). `tests/two_nodes.rs` is the end-to-end network test. The engine side is `cohort-store/src/net_api.rs`. |
| `crates/cohort-update` | Signed release manifest (D41): format, verification, and the public release keys in `keys/`. While those are empty, the app does not look for updates. |
| `crates/cohort-cli` | Headless client `cohort` (init, create-room, invite, join, config, room-settings, delete-room, ls, mkdir, add, get, run) for servers and network tests. Passphrase from `COHORT_PASSPHRASE`. |
| `app/src` | Svelte 5 + TS UI. `App.svelte` (layout and actions), `components/` (Sidebar/TreeNode, FileTable, StatusBar, dialogs), `lib/api.ts` (typed commands, `Intl.Collator` sorting, formatting). |
| `tools/gen-vectors` | Appendix B generator. |
| `tools/release` | The program behind `tools/release.sh`. |
| `tools/third-party-licenses.mjs` | Collects the license texts of all shipped dependencies; run by the release workflow. |

Build and run:
- Tests: `cargo test` (default members only; the app is excluded so CI needs no GTK).
- App: install `libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libayatana-appindicator3-dev libxdo-dev`, then run `npm install && npm run tauri dev` in `app/`.
- The data dir is `$COHORT_DATA_DIR`, else `~/.local/share/cohort`.
- Server binary for older glibc (e.g. Ubuntu 22.04 = 2.35): aws-lc (via quinn) links C23 symbols from glibc 2.38 when built here, so cross-build with `cargo zigbuild --release -p cohort-cli --target x86_64-unknown-linux-gnu.2.35` (Zig 0.13 in `~/.local/zig/zig-linux-x86_64-0.13.0` on PATH; `cargo install --locked cargo-zigbuild`).
- HTTPS server: `cohort config ROOM --host files.example --port 443 --https-port 443` (QUIC on UDP 443, HTTPS on TCP 443), then `cohort run`; `invite` uses the saved host. Ports below 1024 need `sudo setcap cap_net_bind_service=+ep ./cohort`. `run --tls-cert/--tls-key` use a real certificate.
- Release (the owner runs these, see `README.md`): `tools/release.sh prepare <version>` sets the version everywhere, commits, tags and pushes. The workflow then builds a **draft** release, and `tools/release.sh publish <version>` signs and publishes it (needs `gh`). A version with a suffix (`0.3.0-beta.1`) becomes a pre-release, which the app does not offer. The workflow fails if the versions differ or the public release keys are empty. On `main` it skips commits whose message starts with `Release `, because the tag pushed with them is built; do not start other commit messages that way.
- Testing updates: a debug build reads the update file from `COHORT_UPDATE_URL`. Only packages update themselves (`npx tauri build --debug --bundles appimage`), and the public keys are compiled in, so use throwaway keys in a copy of the project.
- Exported names are sanitized on Windows (`files::local_name`), because node names from other members may contain `\\`, `:` or device names.
- Version pins for Rust 1.92: tauri 2.12.x (JS `@tauri-apps/api`/`cli` `~2.12` must match the crate's minor), tauri-plugin-dialog `~2.8`.

M1 behavior and shortcuts (revisit later):
- Nothing is stored in plaintext. The keystore is passphrase-encrypted, and blobs and entries are stored exactly as on the wire (a test scans the data dir for leaked names). Only an explicit decrypt, or opening a file (D40), writes plaintext. Export writes to a `.cohort-partial` temp file, then renames it, never overwrites (it uses `name (1).ext`), and defaults to `~/Downloads`.
- "Local %" in the status bar = files whose current version is fully stored locally / all files (the tooltip shows blob and byte counts).
- Each change recomputes the whole room state (`compute_state` + tree rebuild). Ancestor checks are BFS, and search is a linear scan. Fine for thousands of entries, not for 10⁵+. Planned: incremental state plus a persistent index.
- Large changes split into Content entries of about 512 KiB. A batch with more than 4096 new blobs goes into an `add_list` blob.
- File keys are reused for a new version only if the previous one is in the current epoch (§7.4); otherwise a fresh key is used.
- Dragging files and folders inside the app moves them (`app/src/lib/drag.svelte.ts`, `Engine::move_nodes`): one entry per move, within one room only, refused on a name clash. It uses pointer events, because Tauri's handler for files dropped from the desktop blocks HTML5 drag and drop on Windows.
- Opened files (D40) live in `<temp>/cohort-open-*/files/` (0700). "Released" means: no process has the file open (Linux: an exclusive lease can be taken, which also sees Windows applications under WSL; Windows: it can be opened without sharing), no LibreOffice/Office/Vim lock file is next to it, and it has not changed for 2 s. Editors that do not keep files open are therefore asked about after each save.
- The decrypted copy is deleted once an application that kept it open (10 s or a lock file) is done, else on lock or quit. Both ask first if files are in use or have changes that were not uploaded. After a crash, the next unlock deletes unchanged copies and lists changed ones. Without write access the copy is read-only and nothing is asked. File types that run code need a confirmation (`isProgram` in `api.ts`).
- An accepted invite makes the room "pending" (the Join is stored in the keystore). `Engine::ingest_entries` activates it when the chain arrives (M2).
- GC (`Engine::collect_garbage`) runs after each unlock and every 6 h in the app, and at start and every 6 h in `cohort run`. It deletes only blobs the chain announced that are no longer retained (or purged).

## Rust implementation notes (phase 2, tentative; crate status to be verified)

- PQC: RustCrypto `ml-dsa`, `ml-kem` (alternatives: `libcrux`, `aws-lc-rs`).
- Symmetric: `chacha20poly1305` (XChaCha20Poly1305), `blake3`, `argon2`.
- BIP-39 wordlist: `bip39` crate (wordlist and checksum only).
- Encoding: `ciborium` or `minicbor` with canonical encoding checks.
- Networking: vanilla `libp2p` 0.57 (quic, identify, mdns, relay, dcutr, autonat, upnp, noise + yamux for relayed connections, websocket, dns) plus `libp2p-stream` for raw protocol streams. Set `COHORT_NET_DEBUG=1` to print swarm events and errors. No gossipsub and no request-response. Streams are per peer, not per connection, so data streams name their session with a session ID (§11.2).
- Chunking: `fastcdc`. The FastCDC variant does not affect interoperability: chunk boundaries are chosen by the writer, and readers follow the manifest. A mismatch between implementations only reduces dedup. Verified streaming: `bao-tree` or `abao` (16 KiB chunk groups, outboard mode).
- Suggested workspace layout: `cohort-proto` (types, encoding, crypto, chain validation; no I/O), `cohort-net` (libp2p), `cohort-store` (blob/chain storage), `cohort-cli`.
