# Cohort P2P Protocol Specification

| Field    | Value                        |
|----------|------------------------------|
| Protocol | `cohort/1`                   |
| Status   | **Draft 0.11** — not frozen  |
| Updated  | 2026-12-30                   |

> The words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are used as in RFC 2119.
> Sections marked **[OPEN]** have unresolved design questions (see CLAUDE.md → Open Questions).

---

## 1. Overview

Cohort is a private, decentralized peer-to-peer file sharing protocol. Its unit of sharing is the **data room**:

- Anyone can create a data room. No central server is involved.
- All file content and file metadata in a room is encrypted with symmetric keys known only to room members who have *read* access.
- Every participating peer downloads and keeps **all** encrypted content of the room (full replication) and serves it to other peers in the room.
- A peer may participate as a **replica**: it stores and serves ciphertext without being able to decrypt it.
- The room's folder structure and all changes to it are recorded in a signed, append-only **room chain**. The chain is a hash-linked DAG of entries ("block DAG"). Each entry has a **public part**, used by every peer (including replicas) to coordinate replication and validate authorization, and an **encrypted private part** holding file/folder names, file keys, and tree operations.
- All signatures use **ML-DSA-65** (FIPS 204). Key distribution to members uses **ML-KEM-768** (FIPS 203). Transport key exchange is hybrid X25519 + ML-KEM-768.
- New peers enroll with a **cohort invite file**, which is encrypted with a key derived from a **12-word phrase**. The file and the words are meant to be sent over different channels.

### 1.1 Design goals

1. **Decentralization.** No mandatory servers. Bootstrap aids (DHT bootstrap nodes, relays, rendezvous points) are interchangeable and untrusted.
2. **Confidentiality.** Non-members learn nothing about content, and nothing that links them to a room. Replicas learn only the minimum needed to replicate and validate (see §12).
3. **Integrity and authenticity.** Every chain entry is signed, and every blob is content-addressed.
4. **Post-quantum security.** Only standardized PQC is used for signatures and key encapsulation.
5. **Offline tolerance.** Members can write while partitioned. Concurrent histories merge deterministically.
6. **Availability.** Full replication across all peers.

### 1.2 Non-goals (v1)

- Anonymity against a global network observer. IP addresses of peers are visible to the peers they connect to.
- Partial or selective sync.
- Real-time collaborative editing of file contents.

---

## 2. Terminology

| Term | Meaning |
|------|---------|
| **Room** | A data room: a shared, encrypted file tree plus its chain. |
| **Peer** | A running cohort client instance participating in a room. |
| **Member** | A cryptographic identity registered in the room chain. Each peer/device is its own member. |
| **Role** | A member's permission level: `replica`, `reader`, `writer`, `admin`, or `owner` (§5). |
| **Entry** | A signed node in the room chain DAG. |
| **Head** | An entry with no known children. |
| **Epoch** | A key generation. It begins at genesis or at a `Rekey` entry (§6.3). |
| **Swarm key** | Per-epoch secret held by all members. Used for discovery and swarm access. |
| **Content key** | Per-epoch secret held by `reader`+ members. Encrypts entry private parts. |
| **File key** | Per-file secret. Encrypts a file's chunks. |
| **Blob** | An encrypted chunk of file content (or an index), addressed by the hash of its ciphertext. |
| **Invite** | A single-use enrollment capability (§9). |

---

## 3. Cryptographic primitives

| Purpose | Primitive | Standard | Sizes |
|---------|-----------|----------|-------|
| Signatures | ML-DSA-65 | FIPS 204 | pk 1952 B, sig 3309 B, seed 32 B |
| Key encapsulation | ML-KEM-768 | FIPS 203 | ek 1184 B, ct 1088 B, ss 32 B |
| AEAD | XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha / RFC 8439 | key 32 B, nonce 24 B, tag 16 B |
| Hash / KDF / MAC | BLAKE3 | BLAKE3 spec | 32 B output |
| Password KDF (invites) | Argon2id | RFC 9106 | — |
| Word encoding | BIP-39 English wordlist + checksum | BIP-39 | 12 words = 128 bit + 4 bit checksum |
| Session key exchange | ephemeral ML-KEM-768 inside the libp2p connection (§10.3) | FIPS 203 | — |

### 3.1 Notation

- `H(x)` = BLAKE3-256 hash of `x`.
- `KDF(ctx, ikm)` = BLAKE3 `derive_key` mode with context string `ctx` and key material `ikm`, giving 32 bytes. Context strings have the form `"cohort/1 <purpose>"` and MUST be unique per purpose.
- `MAC(k, m)` = BLAKE3 keyed hash with key `k`.
- `AEAD_Enc(k, n, pt, aad)` / `AEAD_Dec(...)` = XChaCha20-Poly1305.
- `Sign(sk, m, ctx)` = ML-DSA-65 signing (hedged/randomized variant) with FIPS 204 context string `ctx`.
- `||` = byte concatenation. `canon(x)` = deterministic CBOR encoding (§11.1).

### 3.2 Identifiers

| Identifier | Definition |
|------------|------------|
| `member_id` | `H("cohort/1 member-id" \|\| ml_dsa_pk)`, using the key the member **enrolled** with. It stays the same after `KeyUpdate`. |
| `entry_id`  | `H(canon(signed_entry))` |
| `room_id`   | `entry_id` of the genesis entry |
| `epoch_id`  | `entry_id` of the entry that opened the epoch (genesis or `Rekey`) |
| `blob_id`   | `H(blob_bytes)` |
| `node_id`   | 16 random bytes identifying a file or directory. The root directory is 16 zero bytes. |
| `version_id`| 16 random bytes identifying one version of a file |

### 3.3 Domain separation

| Context string | Used for |
|----------------|----------|
| `cohort/1/entry` (ML-DSA ctx) | Entry signatures |
| `cohort/1/invite-accept` (ML-DSA ctx) | Invite-key signature in `Join` |
| `cohort/1/session` (ML-DSA ctx) | Session authentication |
| `cohort/1/key-update` (ML-DSA ctx) | Proof of possession of new keys in `KeyUpdate` |
| `cohort/1/peer-record` (ML-DSA ctx) | Signed peer address records (§10.6) |
| `cohort/1 entry-private` | Entry private-part key from content key |
| `cohort/1 key-wrap` | Key-wrapping KEK from ML-KEM shared secret |
| `cohort/1 dht-topic` | DHT rendezvous key from swarm key |
| `cohort/1 session-tag` | Session `Init` tag key from swarm key (§10.3) |
| `cohort/1 session-th` | Session transcript hash (§10.3) |
| `cohort/1 session-secret` | Session secret from ML-KEM shared secret, swarm key, transcript |
| `cohort/1 session-auth-r`, `cohort/1 session-auth-i` | Handshake keys for the sealed responder and initiator authentication |
| `cohort/1 session-app` | Application secret of a session |
| `cohort/1 stream-o`, `cohort/1 stream-a` | Per-stream record keys, opener→acceptor and acceptor→opener (§11.2) |
| `cohort/1 session-id` | Session ID sent at the start of each data stream (§11.2) |
| `cohort/1 chunk-key` | Per-chunk key from file key |
| `cohort/1 index-key` | Index-blob key from file key |
| `cohort/1 member-id` | Member ID |
| `cohort/1 recovery-dsa` | Recovery identity ML-DSA seed (§5.3) |
| `cohort/1 recovery-kem-d` | Recovery identity ML-KEM seed, first half |
| `cohort/1 recovery-kem-z` | Recovery identity ML-KEM seed, second half |

---

## 4. Key hierarchy

```
Member identity (per peer/device, long-term)
 ├─ ML-DSA-65 keypair  ── signs entries and session handshakes
 └─ ML-KEM-768 keypair ── receives wrapped epoch keys

Epoch e (genesis, or each Rekey)
 ├─ swarm_key_e   (32 B random) ── wrapped to ALL members
 │    ├─ DHT topic, session Init tag, session secret (§10.3)
 └─ content_key_e (32 B random) ── wrapped to reader+ members
      └─ entry_private_key_e = KDF("cohort/1 entry-private", content_key_e)
           └─ encrypts the private part of entries in epoch e
                └─ contains file_key (per file, 32 B random)
                     └─ chunk_key = MAC(file_key, "cohort/1 chunk-key" || H(plaintext_chunk))
                          └─ encrypts one blob
```

### 4.1 Access tiers

| Tier | Holds | Can |
|------|-------|-----|
| Outsider | nothing | Nothing. Cannot find the swarm or authenticate to it. |
| Swarm (`replica`) | identity + swarm key | Discover peers, sync the chain, read public parts, store and serve blobs. |
| Read (`reader`) | + content key | Decrypt metadata and files. |
| Write (`writer`, `admin`, `owner`) | + a role in the chain | Append entries according to role (§5). |

### 4.2 History access

By default, each `Rekey` entry's private part (encrypted under the **new** content key) contains the **previous** content key (`history_link = true`). So any holder of the current content key can walk back and decrypt the room's full history.

An admin MAY issue a **clean rekey** (`history_link = false`). It omits the back-link, so members who join afterwards can read only content from that epoch onward. Existing members keep the older keys they already hold. Clients SHOULD keep all epoch keys they have ever held.

---

## 5. Membership and roles

### 5.1 Roles

Roles are ordered: `replica < reader < writer < admin < owner`.

| Action | replica | reader | writer | admin | owner |
|--------|:------:|:------:|:------:|:-----:|:-----:|
| Sync chain, replicate and serve blobs | ✓ | ✓ | ✓ | ✓ | ✓ |
| Decrypt content | | ✓ | ✓ | ✓ | ✓ |
| `KeyShare` (re-wrap the current epoch key to an authorized member) | | ✓ | ✓ | ✓ | ✓ |
| `Content` entries (tree operations) | | | ✓ | ✓ | ✓ |
| `Invite` granting role ≤ writer | | | | ✓ | ✓ |
| `Invite` granting admin or owner | | | | | ✓ |
| `InviteRevoke` of an invite granting role ≤ writer (§9.5) | | | | ✓ | ✓ |
| `InviteRevoke` of an invite granting admin or owner | | | | | ✓ |
| `Remove` / `RoleChange` of members with role < own role | | | | ✓ | ✓ |
| `Remove` / `RoleChange` of owners | | | | | ✓ |
| `Rekey` | | | | ✓ | ✓ |
| `RoomSettings` | | | | | ✓ |
| `Purge` (§8.5) | | | | ✓ | ✓ |
| `Leave` (self) | ✓ | ✓ | ✓ | ✓ | ✓ |
| `KeyUpdate` (self) | ✓ | ✓ | ✓ | ✓ | ✓ |
| `Profile` (self, §6.9) | | ✓ | ✓ | ✓ | ✓ |

A `RoleChange` MUST NOT grant a role higher than the author's own role (an owner may grant owner). A removed or departed member cannot be restored by `RoleChange`; they need a new invite and therefore a new identity.

### 5.2 Member record (public)

Membership is held in the **public** part of the chain so that replicas can validate authorization and refuse to relay unauthorized entries:

```
MemberRecord {
  member_id,
  ml_dsa_pk,        // 1952 B
  ml_kem_ek,        // 1184 B
  role,
  joined_by: entry_id,   // Join or Genesis entry
  status: active | removed | left,
  recovery: bool,        // true for a recovery owner (§5.3)
}
```

`ml_dsa_pk` and `ml_kem_ek` are the member's **current** keys: the enrollment keys, or the keys from their latest `KeyUpdate`.

Display names and device names are in the **private** part of the `Join` entry. Keeping membership public is a deliberate trade-off (decision D10): replicas learn the member count, roles, and join/leave timing (§12), and in exchange every peer, including replicas, can enforce authorization and refuse to relay forged or unauthorized entries.

### 5.3 Recovery owner

Identities are per device and cannot be recovered. If a room's only owner loses their device, nobody can remove members, rotate keys, or change settings ever again. To prevent this, the creator SHOULD register a **recovery owner** at genesis. Clients MUST offer this by default.

- The recovery owner is an ordinary member with role `owner` and `recovery = true`. Its keys are derived from a fresh 24-word BIP-39 phrase (256-bit entropy, wordlist and checksum only):
  ```
  dsa_seed = KDF("cohort/1 recovery-dsa", entropy256)                // ML-DSA-65 seed ξ
  kem_seed = KDF("cohort/1 recovery-kem-d", entropy256)
          || KDF("cohort/1 recovery-kem-z", entropy256)             // ML-KEM-768 seed d‖z
  ```
- The phrase is shown once, for the user to write down and store offline. Clients MUST NOT store it. It grants full owner access and MUST be unique to one room.
- The recovery owner receives epoch-key wraps like every other member, so it can decrypt the room and issue `Rekey`s.
- **To recover**, a user enters the phrase on any device. The client rebuilds the identity, connects, and authenticates as that member. Then it invites or promotes a new owner device, removes the lost device, and issues a `Rekey`. Finally it SHOULD retire the phrase: a `KeyUpdate` to keys derived from a new 24-word phrase.
- Owners MAY add a recovery owner later, by inviting an identity derived from a new phrase with role `owner`. A recovery owner is removed like any other member.

---

## 6. Room chain

### 6.1 Entry structure

```
SignedEntry {
  header: EntryHeader,
  signature: bytes[3309],   // ML-DSA-65 over canon(header), ctx "cohort/1/entry"
}

EntryHeader {
  v:        uint = 1,
  room_id:  bytes[32],      // all-zero in genesis only
  kind:     EntryKind,      // public
  author:   member_id,
  seq:      uint,           // per-author counter, starting at 0
  parents:  [entry_id],     // sorted ascending, ≥1 except genesis, ≤ 32
  depth:    uint,           // 1 + max(parent.depth); genesis = 0
  time:     uint,           // author's claimed Unix time in ms (advisory only)
  epoch_id: bytes[32],      // epoch whose content key encrypts `private`
  public:   PublicBody,     // kind-specific, plaintext
  private:  PrivateBox?,    // optional
}

PrivateBox {
  nonce: bytes[24],         // random
  ct:    bytes,             // AEAD_Enc(entry_private_key_e, nonce, canon(PrivateBody),
                            //          aad = canon(header) with private.ct = h'' (empty bstr))
}
```

Rules:

- `parents` SHOULD include **all** heads known to the author when the entry is created. This keeps the DAG narrow.
- An author's entry with `seq = n > 0` MUST have the same author's `seq = n-1` entry in its causal past (the **author chain**). Two entries by the same author where neither is an ancestor of the other are an **equivocation**. Peers MUST record equivocations as evidence and surface them to admins.
- `time` is not trusted for ordering or security. It is used only for display and best-effort invite expiry (§9.5).

### 6.2 Entry kinds

| Kind | ID | Public body | Private body |
|------|----|-------------|--------------|
| `Genesis` | 0 | protocol params, creator keys, optional recovery-owner keys, epoch-0 key wraps | room name, creator display name |
| `Invite` | 1 | `invite_pk` (ML-DSA-65), granted role, `expires_at` | label/note |
| `Join` | 2 | `invite_entry_id`, new `ml_dsa_pk`, `ml_kem_ek`, `invite_sig` | — (no private box, §9.4) |
| `RoleChange` | 3 | target `member_id`, new role | reason |
| `Remove` | 4 | target `member_id` | reason |
| `Leave` | 5 | — | — |
| `Rekey` | 6 | `rekey_nonce`, `history_link: bool`, key wraps (§6.3) | previous `epoch_id`, plus the previous content key iff `history_link` |
| `KeyShare` | 7 | `epoch_id`, wraps for listed members | — |
| `Content` | 8 | blob announcements (§8.4) | tree operations (§7) |
| `RoomSettings` | 9 | public params (chunking, `retention_days`) | room name, description |
| `InviteRevoke` | 10 | `invite_entry_id` | — |
| `KeyUpdate` | 11 | new `ml_dsa_pk`, new `ml_kem_ek`, proof-of-possession signature (§6.8) | — |
| `Purge` | 12 | `blob_id`s to purge (§8.5) | reason |
| `Profile` | 13 | — | display name, device name (§6.9) |

Unknown kinds MUST be stored and relayed but otherwise ignored. This allows forward compatibility.

### 6.3 Epochs and key wrapping

A `Rekey` entry opens a new epoch with fresh `swarm_key` and `content_key`. Its public body holds a random `rekey_nonce` (32 B) and one wrap per active member:

```
Rekey.public = { rekey_nonce: bytes[32], history_link: bool, wraps: [KeyWrap] }

KeyWrap {
  recipient: member_id,
  kem_ct:    bytes[1088],          // ML-KEM-768.Encaps(recipient.ml_kem_ek) → ss
  nonce:     bytes[24],
  ct:        bytes,                // AEAD_Enc(kek, nonce, canon(EpochKeys), aad = room_id || rekey_nonce || recipient)
}
kek = KDF("cohort/1 key-wrap", ss || kem_ct || recipient || room_id || rekey_nonce)

EpochKeys {
  swarm_key:   bytes[32],
  content_key: bytes[32]?,         // present only if recipient role ≥ reader
}
```

`Rekey` MUST be issued after every `Remove`, after every `Leave`, and after any `RoleChange` that lowers a member below `reader`. It MAY be issued at any other time. A member's own `Leave` cannot be followed by their own `Rekey`, so another admin or owner issues it; clients SHOULD show admins when a member who should not may still hold the current keys.

The `Rekey`'s private box (`rekey-private`) is sealed under the content key of the epoch it opens. That epoch's ID is the `Rekey`'s own `entry_id`, so the header's `epoch_id` names the epoch being replaced. Wraps go to every active member except equivocators (§6.6); the content key only to members with role ≥ `reader`.

**Concurrent rekeys.** If two `Rekey` entries are concurrent, both epochs are valid, since both distribute keys to all members. The **current epoch** is the epoch of the last valid `Rekey` in total order (§6.5). Writers MUST encrypt new entries under the current epoch as they see it.

`KeyShare` uses the same `{rekey_nonce, wraps}` layout (fresh nonce). In the genesis wraps, `room_id` is taken as `0^32`.

**Missing wraps.** A member may lack a wrap for the current epoch: every new member right after joining (invites carry no content key, §9.3), and members who joined concurrently with a `Rekey`. Key delivery follows §9.7.

### 6.4 Validation

Validation happens in two phases.

**Phase 1: structural** (per entry, independent of other state):
1. Decodes as canonical CBOR. Size ≤ `max_entry_size` from genesis (default 1 MiB, §6.10).
2. `room_id` matches (or the entry is a well-formed genesis).
3. `depth` is consistent with the parents (checked once the parents are present).
4. The signature verifies under the author's ML-DSA key **for this `seq`**:
   - For `Join` and genesis, the key is in the entry itself.
   - Otherwise it is the key set by the author's latest `KeyUpdate` with a lower `seq`, or the enrollment key if there is none. The author chain (§6.1) guarantees that this `KeyUpdate` is in the entry's causal past.
   - A `KeyUpdate` itself is signed with the key it replaces.

Entries whose parents are missing are held in a pending pool until the parents arrive.

**Phase 2: semantic.** Each structurally valid entry is **accepted** or **rejected**. A rejected entry stays in the DAG, because other entries may reference it, but its effects are ignored.

Authorization does **not** depend on the total order, because an author can influence where their entry sorts by choosing old parents (§6.6). It is decided as follows:

Definitions: `anc(E)` is the set of `E`'s ancestors (its causal past). Two entries are **concurrent** if neither is in the other's `anc`. A *reduction* is a `Remove`, a `RoleChange` that lowers a role, or a `Leave`.

1. **Reductions are judged in their own causal past.** A reduction `R` is *valid* if and only if, in the room state obtained by applying these rules to the sub-DAG `anc(R)` alone, `R`'s author has the role §5.1 requires. Validity of `R` therefore depends only on entries strictly before `R`, so the definition has no cycles. It never changes as new entries arrive. Every valid reduction takes effect, whatever its position in total order and whether or not it conflicts with other reductions (§6.6).
2. **Roles count only accepted membership entries.** For any other entry `E` by author `A`, `A`'s *causal role* is obtained by replaying, in total order, the membership entries in `anc(E)` that are themselves **accepted** (recursively, by these same rules over the whole DAG). An author can only use privileges whose grant they had seen *and* that stand. If an inviter's `Invite` is rejected, so is the `Join`, and everything the joined member does relies on a role they never validly had.
3. **Caps.** `E` is evaluated with `A`'s causal role capped by every valid reduction `R` that targets `A` and is **concurrent** with `E`. For a `Remove` or `Leave`, the cap means "no role", so `E` is rejected. For a lowering `RoleChange`, the cap is the new role. Entries the reducer had seen (`E ∈ anc(R)`) are not capped. Entries that saw `R` (`R ∈ anc(E)`) already reflect it, and any later re-grant, through their causal role.
4. **Kind-specific rules** (§5.1, §6.3, §9.5) are then checked against that effective role. A `Join` is the exception: its author has no role yet, and it is authorized by its invite (§9.5). If the `Invite` entry is rejected, the `Join` is rejected with it.

**Monotonicity.** Reduction validity never changes. New entries can only add valid reductions, and so caps. A rejected entry is never accepted later. An accepted entry can become rejected only when a valid reduction concurrent with it (or with a grant it depends on) arrives, which is exactly the backdating case.

Everything that is not authorization (file-tree merges, which `Join` consumes an invite, the current epoch, room settings) is computed by replaying accepted entries in total order (§6.5). `InviteRevoke`s are judged together with the reductions, in total order, each in its own causal past (§9.5).

Implementations can compute causal roles efficiently: membership entries are rare, so it is enough to know which membership entries are ancestors of a given entry (for example with per-entry reachability indexes).

Peers SHOULD NOT relay entries from authors with no `MemberRecord` in the entry's causal past (spam protection).

### 6.5 Total order

The total order over all entries is ascending `(depth, entry_id)`. Every parent has strictly lower depth than its child, so this is a valid topological order. Peers with the same set of entries compute the same order and the same state.

When new entries arrive, the order may change (a late entry can sort before entries already processed). Implementations MUST recompute total-order state (the file tree, the current epoch) from the earliest affected position. A snapshot cache MAY be used to make this efficient. Authorization is not affected by reordering (§6.4).

### 6.6 Privilege reductions and backdating

A member about to lose privileges could keep using them by choosing old parents, so that their entries look as if they were written earlier. The cap rule (§6.4 step 3) makes this useless. Every entry by the target that is **concurrent** with a valid reduction is evaluated with the reduced role, wherever it sorts:

- Entries the reducer had seen (in `anc(R)`) keep their validity.
- Entries written after seeing the reduction already have the reduced role as their causal role.
- Entries in between (concurrent) are capped, whether they are honest offline writes or deliberate backdating. The two cannot be told apart, so both are treated the same. This is deterministic and accepted.

A `Leave` reduces its own author. Because of the author chain, nothing by the author can be concurrent with it, so it simply ends their membership.

**Conflicting reductions fail closed.** Reduction validity depends only on the reducer's causal role, so concurrent reductions all take effect. If owners A and B remove each other concurrently, **both** are removed. A remaining owner, or the recovery owner (§5.3), restores order. No author can win a race by choosing where their entry sorts.

**Residual risk.** Reductions are exempt from caps, which is what keeps the rules free of cycles. So a member who has just been reduced can still issue backdated reductions against members they outranked in their own causal view. This can only remove or demote people; it never grants access or authorizes content. It is no more than the member could have done before being reduced. The affected members are re-invited.

**Conflicting `KeyUpdate`s.** Two `KeyUpdate`s by the same member that are concurrent mean the member's key is compromised. The member is treated as removed: only their entries that are in `anc` of **both** `KeyUpdate`s stay valid. Peers MUST alert admins, and an admin MUST `Rekey`.

### 6.7 Genesis

The creator:
1. Generates their identity (ML-DSA-65 + ML-KEM-768), `swarm_key_0`, and `content_key_0`. By default it also generates a 24-word recovery phrase and derives the recovery identity from it (§5.3).
2. Builds the `Genesis` entry with `room_id = 0^32`, `parents = []`, `depth = 0`, `seq = 0`, `epoch_id = 0^32`. The public body holds protocol params, the creator's keys (role `owner`), the recovery owner's keys if any, and `KeyWrap`s of the epoch-0 keys to the creator and the recovery owner. The private body is encrypted with `content_key_0`.
3. Sets `room_id = epoch_id(epoch 0) = entry_id(genesis)`.

Genesis is the only entry with a zero `room_id` field. Every other entry carries the real `room_id`.

The recovery owner's `member_id` is derived from its key as usual. Its `joined_by` is the genesis entry, and its `seq` counter starts at 0 with its first own entry.

### 6.8 Key update

A member replaces their own keys with a `KeyUpdate`:

```
KeyUpdate.public = {
  ml_dsa_pk, ml_kem_ek,                       // new keys
  pop_sig = Sign(new_sk, canon({room_id, member_id, H(new ml_dsa_pk), H(new ml_kem_ek)}), ctx "cohort/1/key-update"),
}
```

- It is signed with the **old** key. All of the member's later entries (higher `seq`) MUST be signed with the new key (§6.4).
- `member_id` does not change.
- Uses: routine rotation, rotating a recovery phrase after use (§5.3), and moving away from a key that may be exposed. If compromise is suspected, an admin SHOULD also `Rekey`, because the old ML-KEM key may have unwrapped earlier epoch keys. If the attacker races with their own `KeyUpdate`, the member is removed (§6.6).

### 6.9 Profile

A member publishes their own display name and device name with a `Profile` entry. The public body is empty. The private box (required) holds `profile-private`, encrypted under the author's current epoch.

- Only members with role ≥ `reader` can publish one, because replicas hold no content key. A `Profile` without a private box is rejected.
- A `Profile` always describes its author. The latest accepted `Profile` by an author in total order wins. A `Profile` with both fields absent clears the name.
- Each field is at most 128 bytes of NFC text with no control characters. Readers ignore a `Profile` that violates this.
- The genesis creator's name comes from `genesis-private` until the creator publishes a `Profile`.
- A new member's client SHOULD publish a `Profile` automatically once the first `KeyShare` gives it the content key (§9.7). Its `Join` cannot carry a name (§9.4).
- Names are self-claimed and not unique. Clients MUST NOT use them for authorization. They SHOULD show a short `member_id` prefix next to a name and flag names that several members use.
- Clients MUST NOT fill in the device name without the user's consent (for example, from the host name).

### 6.10 Room settings

An owner changes the room's parameters, name, or description with a `RoomSettings` entry. The public body is a complete `room-params`; the optional private box holds `room-info-private`, encrypted under the author's current epoch.

- Parameters: the latest accepted `RoomSettings` in total order replaces all parameters. An entry that only renames the room therefore repeats the current parameters. If two owners change different parameters concurrently, the entry that sorts later undoes the other change (accepted, D42).
- `max_entry_size` is fixed by genesis, because peers decode entries with it (§6.4). Writers MUST repeat the genesis value; readers ignore any other value.
- Clients SHOULD keep the chunking parameters fixed as well. Changing them is valid but only reduces deduplication.
- Name and description: the latest accepted `RoomSettings` in total order that sets a field wins. An absent field (or an absent private box) keeps the previous value, which starts from `genesis-private`. An empty description removes it.
- The room name is 1–255 bytes of NFC text with no control characters. The description is at most 1024 bytes of NFC text with no control characters other than line feed. Readers ignore a value that violates this.
- Every member, including replicas, can read the parameters.
- Replicas cannot read the name. Clients without the content key show a placeholder (for example a short room ID prefix).

---

## 7. File tree

The file tree is a replicated data structure. It is computed by replaying accepted `Content` entries' private operations in total order. Files and directories are identified by `node_id`, not by path, so renames and moves merge cleanly.

### 7.1 Node state

```
Node {
  node_id, kind: dir | file,
  parent: node_id, name: string (UTF-8, NFC, no '/' or NUL, ≤ 255 B),
  versions: { version_id → Version },
  alive: bool,
  attrs: map,                    // mtime, mode, etc.
}

Version {
  version_id, prev: [version_id],   // versions this one supersedes
  size: uint, mtime: uint, author: member_id,
  manifest: Manifest,
  file_key: bytes[32],           // key for this version's chunks (§8.2)
}

Manifest = inline [ChunkRef] | blob_ref(index_blob_id)   // inline if ≤ 64 chunks
ChunkRef { blob_id, pt_hash: bytes[32], pt_len: uint }
```

### 7.2 Operations (private body of `Content`)

A single `Content` entry carries an ordered list of operations, applied atomically.

| Op | Fields | Semantics |
|----|--------|-----------|
| `Mkdir` | node_id, parent, name | Create a directory. |
| `Create` | node_id, parent, name, version | Create a file with its first version. |
| `PutVersion` | node_id, version | Add a version. `version.prev` lists the versions it supersedes. |
| `Move` | node_id, new_parent, new_name | Rename and/or move. |
| `Delete` | node_id, observed_versions: [version_id] | Observed-remove (see below). |
| `SetAttrs` | node_id, attrs | Last writer in total order wins per key. |

### 7.3 Merge rules

- **Move cycles.** A `Move` that would make a node its own ancestor is ignored. A `Move` into a deleted or unknown parent is ignored.
- **Concurrent moves** of the same node: the last in total order wins.
- **Delete vs. concurrent edit (edit wins).** `Delete` removes only the versions in `observed_versions`. If any version not in that set exists (a concurrent `PutVersion`), the node stays alive with the remaining versions. Deleting a directory deletes the whole subtree as observed, with the same rule applied per file. A descendant that survives this way keeps its ancestor directories alive, so it is never orphaned.
- **Concurrent versions.** The current version is the last version in total order that is not listed in another version's `prev`. Other un-superseded versions are **conflict versions**. Clients MUST expose them (for example as `name (conflict <author> <date>)`) until a later `PutVersion` supersedes them.
- **Name collisions** (two live nodes with the same name in one directory): both are kept. Clients disambiguate for display. The node later in total order gets a suffix.

### 7.4 File keys

Every version carries the `file_key` for its own chunks. Writers SHOULD reuse the file key of the version they supersede, which allows deduplication across versions (§8.2). They MUST generate a fresh file key if that key was introduced in an earlier epoch than the current one, so that removed members who know the old key cannot read new versions. A new file gets a fresh random key.

A version that only copies an existing version (restoring it, resolving a conflict, or keeping a conflict version as a separate file) encrypts no new plaintext. It MAY reuse that version's file key and chunks whatever their epoch. Its index blob, if any, MUST be rewritten, because an index is bound to its `version_id` (§8.3).

---

## 8. Content storage (blobs)

### 8.1 Chunking

File content is split with **FastCDC** content-defined chunking. Default parameters are min 256 KiB, average 1 MiB, max 4 MiB, recorded in genesis/`RoomSettings`. Together with the stable per-file key (§8.2), this means unchanged regions of a file are not re-uploaded when it is edited. Accepted leak: replicas can see which chunks are shared between versions of the same file.

### 8.2 Chunk encryption

```
pt_hash   = H(plaintext_chunk)
chunk_key = MAC(file_key, "cohort/1 chunk-key" || pt_hash)
blob      = 0x01 || AEAD_Enc(chunk_key, nonce = 0^24, pad(plaintext_chunk), aad = "cohort/1/blob")
blob_id   = H(blob)
```

Each `chunk_key` encrypts exactly one plaintext, so a fixed nonce is safe. Encryption is deterministic **within a file**: unchanged chunks across versions give the same blob and are stored once. Across files (different `file_key`) there is no deduplication and no equality leak.

### 8.2.1 Padding

All encrypted blob plaintexts (chunks and index blobs) are padded before encryption, to reduce what replicas learn about file and chunk sizes:

```
pad(x)        = x || 0x80 || 0x00 * (padded_len(len(x) + 1) - len(x) - 1)
padded_len(L) = max(4096, padme(L))
padme(L):                       // Padmé (Nikitin et al., 2019)
  if L <= 2: return L
  E = floor(log2(L)); S = floor(log2(E)) + 1
  mask = (1 << (E - S)) - 1
  return (L + mask) & ~mask
```

- The `0x80` marker makes padding unambiguous. Decoders strip trailing `0x00` bytes, then exactly one `0x80`, and MUST reject anything else.
- `pt_hash` and `pt_len` (§7.1) refer to the **unpadded** plaintext.
- Padmé adds at most about 12% overhead (much less for large chunks) and leaks only O(log log L) bits of the length. The 4 KiB minimum hides the exact size of small files.
- Plaintext list blobs (§8.4, prefix `0x03`) are public and are not padded.

### 8.3 Index blobs

Files with more than 64 chunks store the `[ChunkRef]` list in an encrypted **index blob**. It is encrypted under `MAC(file_key, "cohort/1 index-key" || version_id)` with a random nonce and `aad = "cohort/1/index"`, and padded like chunks (§8.2.1). Layout: `0x02 || nonce || ct`.

### 8.4 Blob announcements (public body of `Content`)

Replicas cannot read manifests, so every `Content` entry publicly lists the blobs it introduces and releases:

```
Content.public = {
  add:  [ (blob_id, size) ] | list_blob(blob_id),   // list_blob = plaintext blob of (blob_id,size) pairs, prefix 0x03
  drop: [ blob_id ],                                  // blobs no longer referenced by the author's view
}
```

Writers MUST list in `drop` every blob that is no longer referenced by any live version after the entry's operations: blobs of deleted files, and blobs of superseded versions that no live version still references. The chunks listed in an index blob count as referenced by its version. A writer that cannot read the index of some live version does not know which chunks it uses, so it MUST then drop only index blobs.

### 8.5 Retention and garbage collection

`RoomSettings.public.retention_days` (default **30**) sets how long dropped blobs are kept. It is set in genesis and may be changed by an owner.

- A blob is **retained** if it was added by an accepted entry and either has not been dropped, or was dropped by an accepted entry `D` with `D.time + retention_days > now` (local clock).
- If a blob is dropped and then added again later in total order, it is live again.
- Peers MUST keep and fetch all retained blobs. They SHOULD delete non-retained blobs, and MUST NOT request them.
- Within the retention window, clients SHOULD offer restore of deleted files and old versions. Restoring is a `PutVersion` / `Create` that adds the blobs again (a copy, §7.4). A `PutVersion` on a deleted file brings back its deleted parent folders (§7.3); a deleted empty folder can only come back as a new folder (`Mkdir`).
- **Purge.** An admin or owner can publish a `Purge` entry listing blob IDs. A purged blob stops being retained **immediately**, regardless of `retention_days` and even if live versions still reference it. Peers MUST delete it and MUST NOT request or serve it. Versions that reference it become unavailable, and clients show them as such. A purged blob becomes retained again only if an `add` that has the `Purge` in its causal past announces it again. Typical uses: cleaning up after evicting an abusive member, and deleting data that must not be kept.
- GC is a local storage decision, not part of consensus. Clock skew between peers only shifts when blobs disappear, and a blob that is no longer retained is simply unavailable. Peers SHOULD delete only blobs that the chain announced, so that blobs written for an entry that is not committed yet are kept.

---

## 9. Invites and enrollment

### 9.1 Flow

```
Inviter (admin/owner)                          Invitee
 1. gen invite keypair (ML-DSA-65 from 32 B seed)
 2. append Invite entry {invite_pk, role, expires_at}
 3. gen 12-word phrase (128-bit entropy)
 4. build InvitePayload, encrypt → invite file
 5. send file via channel A, words via channel B ─────▶ 6. decrypt file with words
                                                         7. gen own identity (ML-DSA-65, ML-KEM-768)
                                                         8. build Join entry, signed by own key,
                                                            with invite_sig by invite key
                                                         9. connect to bootstrap peers / DHT, authenticate
                                                            presenting the Join (§10.3). The responder
                                                            commits the Join before serving anything.
                                                        10. sync chain
                                                        11. receive epoch keys via KeyShare (§9.7)
```

The `Invite` entry MUST reach the bootstrap peers named in the invite before the invitee connects. Clients SHOULD wait until the entry has been acknowledged by at least one other peer, or the inviter itself MUST remain reachable as a bootstrap peer.

### 9.2 Invite file format

Binary layout:

```
magic     "COHORTIV"        8 B
version   u8 = 1
kdf       u8 = 1 (Argon2id)
m_cost    u32 BE (KiB)      default 65536 (64 MiB)
t_cost    u32 BE            default 3
p_cost    u8                default 1
salt      16 B random
nonce     24 B random
ct        rest              AEAD_Enc(k, nonce, canon(InvitePayload), aad = all preceding bytes)

k = Argon2id(password = entropy128, salt, m_cost, t_cost, p_cost, out_len = 32)
```

- `entropy128` is the 16-byte entropy encoded by the 12 BIP-39 words. Only the BIP-39 **wordlist and checksum** are used, not BIP-39 seed derivation. The checksum lets clients detect typos before running the KDF.
- Argon2id is defense in depth (the phrase is already 128 random bits). It also slows down brute force if a future version allows shorter phrases.
- File extension `.cohort`. An ASCII-armored form (`-----BEGIN COHORT INVITE-----`, base64) MAY be used for text channels.

### 9.3 InvitePayload

```
InvitePayload {
  v: 1,
  room_id,
  room_name: string?,
  role,
  invite_entry_id,
  invite_depth: uint,                  // depth of the Invite entry
  invite_seed: bytes[32],              // ML-DSA-65 keygen seed for invite key
  inviter: member_id,
  epoch_id,
  swarm_key: bytes[32],                // for discovery and session MAC only
  bootstrap: {
    peers:     [ { peer_id, multiaddrs: [multiaddr] } ],   // binary PeerId and multiaddrs
    dht:       [ multiaddr ],          // cohort DHT bootstrap nodes
    rendezvous:[ multiaddr ],          // trackers / rendezvous points
    relays:    [ multiaddr ],
  },
  created_at, expires_at,
}
```

The invite deliberately contains **no content key**. A leaked or archived invite therefore cannot decrypt anything. Content keys reach the new member only through a `KeyShare` after the `Join` is in the chain (§9.7). `room_name` is optional; inviters who want a leaked invite to reveal nothing about the room SHOULD omit it.

The inviter SHOULD fill `bootstrap.peers` with up to 16 recently seen peers from its peer-record cache (§10.6).

### 9.4 Join entry

```
Join.public = {
  invite_entry_id,
  ml_dsa_pk, ml_kem_ek,
  invite_sig = Sign(invite_sk, canon({room_id, invite_entry_id, H(ml_dsa_pk), H(ml_kem_ek)}), ctx "cohort/1/invite-accept"),
}
```

`Join` has `author = member_id(ml_dsa_pk)`, `seq = 0`, `parents = [invite_entry_id]`, and `depth = invite_depth + 1`, so the invitee can build it before connecting. It is signed by the new member's key. Its `epoch_id` is the invite's `epoch_id`. It has no private box, because the invitee has no content key yet (§9.7).

### 9.5 Join acceptance rules

A `Join` is accepted if all of the following hold:
1. The referenced `Invite` is accepted and is in the `Join`'s causal past.
2. `invite_sig` verifies under `invite_pk`.
3. The invite is not revoked and not already **consumed**. Only one `Join` consumes an invite; the others are rejected, and clients MUST alert admins because this indicates a leaked invite. Which one (Draft 0.11, D51):
   - Without a competing `Join` of the same invite, the `Join` consumes it.
   - Otherwise the `Join` that was **confirmed** first consumes it. A confirmation of `Join` J is an entry C by an author other than the competing joiners, with J in C's causal past, whose author is an active member in the room state of C's own causal past (judged recursively in that smaller DAG, so there are no cycles). The first confirmation is the one earliest in total order; an unconfirmed `Join` loses to a confirmed one, and unconfirmed `Join`s are ordered by total order.
   - Rationale: a `Join`'s only parent is its invite, so competing `Join`s have the same depth and the entry ID decides their total order. The holder of a used invite can grind entry IDs (for example through the claimed time); with a total-order rule a late `Join` could take a member's place and retroactively reject them. Confirmations are written by members, normally the responder's `KeyShare` (§9.7), and honest responders refuse a `Join` for an invite they know to be used.

**Revocation (Draft 0.11, D49).** An `InviteRevoke` is judged in its own causal past, like a reduction (§6.4 rule 1): it is valid if the revoked `Invite` is in that past and accepted there, and the author has the role needed to create that invite (§5.1). A valid revoke rejects every `Join` of its invite that is **not** in the revoke's causal past, wherever the `Join` sorts. (A `Join`'s only parent is its invite, so it nearly always sorts before a later revoke; a total-order rule would let it through.) A revoke whose author had already seen a `Join` leaves that member alone. A `Join` concurrent with a revoke is cancelled, which fails closed like the caps of §6.6, and so is everything that depends on it. Responders that know a valid revoke refuse a `Join` of that invite (§10.3). Drafts up to 0.10 used the total-order rule and let any admin revoke any invite.
4. `Join.time ≤ expires_at`. The default lifetime is **30 days** from creation, and the inviter may choose a shorter or longer one. This check is best effort, since `time` is author-claimed. Honest peers additionally refuse to *relay* joins they receive after `expires_at` by their own clock.

The new member's role is the invite's role.

**One identity per device, one invite per identity.** Each invite enrolls exactly one device as one member. A person using several devices needs one invite per device, and each device has its own keys, role, and removal. Identity keys MUST NOT be copied between devices.

### 9.6 Invite leak

If both the invite file and the words are intercepted:

- **Before use:** the attacker can join, but only by committing a `Join` to the chain. A peer never serves data to an unenrolled peer before committing its `Join` (§10.3), so there is no silent access. Every member sees the new member and the invite's label. When the legitimate invitee then tries to join, their `Join` is rejected as a second use, and clients MUST alert admins. The response is to `Remove` the attacker and `Rekey`.
- **After use or expiry:** the invite is worthless. It holds no content key, and a later `Join` cannot take the place of the member who used it once that member's `Join` is confirmed (§9.5). Such a `Join` is still stored and relayed, so admins are alerted.

Admins SHOULD be notified of every `Join`. Short expiry and separate channels for the file and the words still limit the exposure window.

### 9.7 Key delivery to new members

Every newly accepted member with role ≥ `reader` needs the current epoch's content key, and every member needs the current swarm key if it changed after their invite was made.

- The peer that committed the `Join` (§10.3) SHOULD publish a `KeyShare` to the new member immediately, if it holds the keys and has role ≥ `reader`.
- Every other `reader`+ member that sees an active member without a wrap for the current epoch SHOULD wait a random 30–120 s, then publish a `KeyShare` if none has appeared meanwhile. This also covers members who missed a `Rekey`.
- Swarm-key-only wraps (for `replica`s) MAY be issued by any member.
- A `KeyShare` MUST include the content key only for recipients whose role is ≥ `reader`.
- With `history_link`, the new member walks back through earlier epochs (§4.2).

---

## 10. Network layer

### 10.1 Stack

- **rust-libp2p, unmodified.** Preferred transport: **QUIC v1**. Peers SHOULD also listen and dial over **TCP** (Noise + yamux), on the same port number, for networks that block UDP (D34). Any libp2p transport MAY carry cohort traffic (decision D32), because libp2p's own security layer is treated as an **untrusted carrier**: it is neither relied on for confidentiality nor for authentication.
- **WebSocket over TLS** (D36), for networks that only let HTTPS out. Peers SHOULD be able to dial it; listening is optional and meant for reachable nodes, usually on TCP port 443. Layering: TCP, TLS 1.2 or later, WebSocket, Noise, yamux. The multiaddr is `/<ip or dns>/tcp/<port>/tls/ws`; `/wss` is an accepted alias. Plain `/ws` MUST NOT be used.
  - A server MAY use a self-signed certificate. By default it SHOULD generate a new one at every start, naming nobody (`CN=localhost`), so that certificates link neither rooms nor devices.
  - A client MUST accept any certificate by default. The TLS layer is an untrusted carrier like the others: peers are authenticated by the secure channel (§10.3), so whoever intercepts the TLS connection sees no more than a relay does (§12.1).
  - TLS SHOULD prefer the X25519MLKEM768 key exchange.
- **All cohort traffic runs inside a cohort secure channel** (§10.3, §11.2): a handshake with an ephemeral ML-KEM-768 key exchange and mutual ML-DSA-65 authentication, followed by XChaCha20-Poly1305 records. A peer MUST NOT send or accept any cohort protocol message outside an established channel.
- Over QUIC/TLS 1.3 or Noise the outer layer adds a classical X25519 exchange, so the combined protection is hybrid, like X25519MLKEM768 at the transport layer.
- libp2p infrastructure protocols (identify, ping, AutoNAT, Circuit Relay, DCUtR, mDNS, and later Kademlia and rendezvous) run outside the channel and are protected only classically. Connections through a relay are secured with Noise and multiplexed with yamux; like QUIC/TLS, that layer is only a carrier. They carry no room data, only the metadata in §12.1.
- Implementations SHOULD use a **distinct libp2p identity per room** (a separate swarm instance) so that a peer ID cannot link a node's participation across rooms. Implementations SHOULD set a generic identify agent string (`cohort/1`).

### 10.2 Discovery

| Mechanism | Key / details |
|-----------|---------------|
| Kademlia DHT (protocol `/cohort/kad/1.0.0`, separate from the IPFS DHT). **Deferred** (D33): not used until there are enough cohort nodes to carry a DHT. | Provider records under `KDF("cohort/1 dht-topic", swarm_key_e \|\| u32be(day_number))` where `day_number = floor(unix_time / 86400)`. Peers publish and query for today and yesterday. |
| Rendezvous / trackers (libp2p rendezvous). **Deferred** with the DHT. | Namespace = hex of the same topic key. |
| mDNS | LAN discovery with standard libp2p mDNS, which announces the room node's peer ID and addresses on the LAN. Peers try a session with discovered peers; non-members never get an answer (§10.3). |
| Bootstrap peers | From the invite, and from the persistent peer-record cache (§10.6). Addresses may be relay addresses (`…/p2p/<relay>/p2p-circuit`). |
| Relays | Circuit Relay v2 + DCUtR hole punching, provided by members (below). |
| Reachability | AutoNAT v1 against connected peers decides whether a node is reachable. Nodes SHOULD map their port on the home router (UPnP IGD) and SHOULD keep a stable listen port per room, so that their peer records stay valid across restarts. The port MAY be configured per room and device; it is a local setting and not part of the room (D35). A server SHOULD publish its configured public IP address or DNS name in its peer record. |

**Members as infrastructure (D33).** There are no built-in servers. A node that has a confirmed external address (from AutoNAT, from UPnP, or because its owner declared it reachable) serves as a Circuit Relay v2 for its room. A node that is not known to be reachable reserves a relay slot on up to 2 members it reached directly at a public IP address, and publishes the resulting relay addresses in its peer record (§10.6). Peers connected through a relay try a direct connection with DCUtR. Users MAY configure additional relays (for example a relay of their own on a VPS); a configured relay is not a member and sees only what §12.1 lists for relays.

**Member-only services.** A node MUST close an inbound connection that has not established a cohort session (§10.3) within a grace period (default 60 s). This keeps the relay and other services available to room members only: a stranger can hold a relay reservation for at most the grace period.

The topic rotates daily and depends on the swarm key, so outsiders cannot link DHT activity to a room or over time. DHT and rendezvous traffic is protected only classically (§10.1). Topic keys are pseudorandom, so recorded lookups reveal only which IPs looked for the same topic on the same day. Peers SHOULD also publish under the previous epoch's swarm key for a grace period (default 7 days), so that members who missed a `Rekey` can still find the swarm.

### 10.3 Secure session (`/cohort/1/session`)

After a libp2p connection is up, the dialing peer (the **initiator**, I) opens a `/cohort/1/session` stream to the **responder** (R), unless a session with that peer already exists. If peers are connected without a session (for example after the connection that carried it closed while a hole-punched one stayed up), the peer with the lower libp2p peer ID initiates, retrying at most every 30 s. A peer whose room is still pending (it holds only an invite) cannot act as responder, so it always initiates. Messages are framed per §11.2. The handshake messages themselves are sent in the clear inside the libp2p connection; everything after them is encrypted.

```
I → R  Init    { v, ek, nonce_i, tag }
R → I  Accept  { ct, nonce_r, sealed_r }
I → R  Finish  { sealed_i }
```

| Step | Computation |
|------|-------------|
| `Init` | `(ek, dk)` = fresh ML-KEM-768 key pair. `nonce_i` = 32 random bytes. `tag = MAC(KDF("cohort/1 session-tag", swarm_key), ek ‖ nonce_i)` with I's current swarm key. |
| R checks the tag | Against the swarm keys of its current epoch and of earlier epochs still within the grace period (§10.2). If none matches, R closes the stream **without answering**. The matching key is `swarm_key` below. |
| `Accept` | `(ct, ss) = Encaps(ek)`. `nonce_r` = 32 random bytes. |
| Transcript | `TH1 = KDF("cohort/1 session-th", bytes(Init))`, `TH2 = KDF("cohort/1 session-th", TH1 ‖ ct ‖ nonce_r)` |
| Secret | `S = KDF("cohort/1 session-secret", ss ‖ swarm_key ‖ TH2)`, `k_r = KDF("cohort/1 session-auth-r", S)`, `k_i = KDF("cohort/1 session-auth-i", S)` |
| `sealed_r` | `AEAD(k_r, nonce 0²⁴, aad TH2, canon(auth{member_id_R, sig_R}))` with `sig_R = Sign(sk_R, room_id ‖ 0x02 ‖ TH2, ctx "cohort/1/session")` |
| | `TH3 = KDF("cohort/1 session-th", TH2 ‖ sealed_r)` |
| `sealed_i` | `AEAD(k_i, nonce 0²⁴, aad TH3, canon(auth{member_id_I, sig_I, join?}))` with `sig_I = Sign(sk_I, room_id ‖ 0x01 ‖ TH3, ctx "cohort/1/session")` |
| | `TH4 = KDF("cohort/1 session-th", TH3 ‖ sealed_i)` |
| Application secret | `A = KDF("cohort/1 session-app", S ‖ TH4)`. Record keys per stream: §11.2. |

`bytes(Init)` is the message exactly as framed, excluding the length prefix. `ss` is the 32-byte ML-KEM shared secret.

**Verification.**

- **I verifies R** after opening `sealed_r`: `member_id_R` is an active member in I's room state and `sig_R` verifies under that member's current key. If I does not know `member_id_R` (I is behind), I MAY continue **provisionally**. While provisional, I MUST NOT send R anything except `heads`, `get-entries` and `get-range` requests, and MUST NOT serve R any data. Entries are self-authenticating, so syncing from an unverified peer is safe. Once I has caught up, it re-checks `sig_R` (it keeps `TH2`), and closes the session if R still does not verify.
- **R verifies I** after opening `sealed_i`: either `member_id_I` is an active member and `sig_I` verifies under its current key, or `join` is a `Join` (§9.4) that R accepts per §9.5, whose author is `member_id_I`, and `sig_I` verifies under the `Join`'s `ml_dsa_pk`. R MUST fully verify I before serving anything; there is no provisional mode for R.
- On failure a peer sends `reject` (in the clear, codes only) or just resets the stream, and MAY temporarily ban the peer.
- **Losing membership.** A peer MUST end an established session once its room state shows that the other peer is no longer an active member (removed, left, or equivocated, §6.6). A provisional session ends as soon as the initiator's state shows that R was a member and is not any more; an initiator does not start a session with such a peer at all.

**Properties.**

- *Confidentiality and forward secrecy* come from the ephemeral ML-KEM-768 exchange, plus the classical outer layer. Both keys are fresh per session.
- *Mutual authentication* is ML-DSA-65 over the full transcript, bound to the room by `room_id` and to the swarm by `swarm_key` in `S`.
- *Identity hiding:* member IDs and signatures travel only inside `sealed_r` and `sealed_i`. A passive observer, even with a future quantum computer, learns neither. An active party must know the swarm key to get an `Accept`.
- *No probing and no amplification:* without the swarm key, an `Init` gets no answer, so non-members can make R spend neither a KEM operation nor a signature.

**Enrolling peers.** When the initiator presents a `join`, the responder MUST NOT serve any sync or blob data until it has validated the `Join`, stored it in its DAG, and propagated it to at least one other peer, or stored it durably if it has no other peers online. From then on the invite counts as consumed everywhere the `Join` propagates. The responder then SHOULD deliver keys per §9.7. An enrolling initiator uses the swarm key from its invite.

### 10.4 Chain sync

Sync and blob messages (Appendix A.7) are exchanged over the secure channel: announcements on the session stream, and each request with its response on its own data stream (§11.2).

| Message | Purpose |
|---------|---------|
| `Heads { heads: [entry_id], max_depth, count }` | Exchange current heads. Sent after session setup and whenever the local heads change. |
| `GetEntries { ids: [entry_id] }` → `Entries { entries }` | Fetch specific entries. Walk parents backward until known. |
| `GetRange { from_depth, limit }` → `Entries` | Bulk catch-up by depth. |
| `Entries { entries }` (unsolicited) | Push of new entries up to 64 KiB in total. Larger changes are announced with `Heads`. |
| `PeerRecords { records }` | Signed peer address records (§10.6). Sent after session setup and on change. |

**Propagation.** A peer that creates or first receives an accepted entry pushes it (or a `Heads` announcement) to every other peer it has a session with. Receivers deduplicate by `entry_id`. Rooms are small (§12.3), so flooding over direct sessions replaces a gossip mesh; it keeps all room traffic inside secure channels.

### 10.5 Blob exchange (`/cohort/1/blob`)

| Message | Purpose |
|---------|---------|
| `HaveAll` | The sender has the full live blob set at its heads. |
| `Have { blob_ids }` | Incremental availability of complete blobs. |
| `Lost { blob_ids }` | The sender no longer holds these blobs (garbage-collected, §8.5). |
| `HaveRanges { blob_id, size, ranges: [(start_group, end_group)] }` | Partial availability of a blob, in verified chunk groups. |
| `Want { blob_ids }` | Request interest. |
| `Get { blob_id, ranges }` → `Data { blob_id, ranges, bao_slice }` | Fetch chunk-group ranges with a Bao proof (≤ 256 KiB of content per message). |
| `NotFound { blob_id }` | — |

#### 10.5.1 Verified streaming

`blob_id` is the BLAKE3 hash of the blob, which is also the root of BLAKE3's internal Merkle tree. Peers use **Bao** encoding to verify any part of a blob as it arrives:

- The verification unit is a **chunk group** of 16 KiB (16 BLAKE3 chunks). Requested ranges are expressed in chunk-group indices. The last group may be shorter.
- Each peer keeps a Bao **outboard** (the tree hashes only, about 0.4% of blob size at 16 KiB groups) for every blob it holds, complete or partial.
- `Data.bao_slice` holds the requested content interleaved with the sibling hashes needed to verify it against `blob_id`. The receiver MUST verify each chunk group before storing it, and MUST discard the response and penalize the peer on failure.
- A verified chunk group may be **served to other peers immediately**, before the whole blob is complete. Peers announce this with `HaveRanges`. This lets large blobs spread through the swarm in parallel, as in BitTorrent.
- A blob counts as complete, and may be announced in `Have`, only when every chunk group has been verified.

- Every peer aims to hold the **entire live blob set**. Fetch order is rarest first, with blobs referenced by the newest entries prioritized.
- No unverified byte is ever stored or served (§10.5.1).
- Peers SHOULD rate-limit and fairly share upload bandwidth.

### 10.6 Peer records

Peers come and go, and home IP addresses change. To keep a room able to find itself without depending on the DHT, every peer publishes a signed **peer record**:

```
PeerRecord { member_id, peer_id, multiaddrs: [multiaddr], issued_at: time-ms }
signed by the member's current ML-DSA key, ctx "cohort/1/peer-record"
```

- A peer sends its own record and its cached records (`PeerRecords`) to every new session once it has verified the peer (not while the session is provisional on its side, §10.3). It re-signs and sends its own record when its addresses change, or at least every 6 hours.
- Receivers verify the signature against the member's current key and drop records of non-active members and records with `issued_at` more than 10 minutes in the future. They keep the newest record per member (by `issued_at`), persist them across restarts, and on startup dial cached peers before (or in parallel with) DHT lookups.
- **Propagation.** A record that is accepted and newer than the cached one for its member is forwarded to every other verified session, like entries (§10.4). Records that are not newer are dropped, which ends the flood. This way members who joined through the same peer learn each other's addresses without reconnecting.
- Limits: at most 16 multiaddrs per record, each at most 256 bytes; peer IDs at most 128 bytes. A list item that violates them is dropped, not the whole message.
- Records are only ever sent inside secure channels to authenticated room members, so they reveal addresses only inside the room.
- Clients SHOULD retain records for at least 90 days. A peer that comes back after a long time can usually still reach somebody from its cache.

The room loses contact with itself only if every cached address is stale (including relay addresses), no member is on the same LAN, and no new invite is issued. Peers with stable addresses (for example a home server or VPS running as a `replica`) make this unlikely and are RECOMMENDED for important rooms.

---

## 11. Encoding

### 11.1 Deterministic CBOR

All structures use CBOR (RFC 8949) with **core deterministic encoding** (§4.2.1): shortest-form integers, definite lengths, and map keys sorted bytewise. Struct fields are encoded as maps with **small unsigned integer keys**. Appendix A defines every structure in CDDL (RFC 8610), together with the decoding rules in §A.1.

### 11.2 Stream framing and records

Messages on libp2p streams are prefixed with an unsigned LEB128 varint length. The maximum framed payload is 4 MiB + 1 KiB plaintext (+16 bytes AEAD tag).

**Records.** After the handshake (§10.3) every message is a record: `AEAD(k, nonce, aad = empty, canon(msg))`, framed as above. The nonce is `0¹⁶ ‖ u64be(seq)`, where `seq` counts records per stream and direction from 0. A record that fails to decrypt is fatal for the stream.

**Streams.** Each stream has a 32-byte stream nonce `s` and two keys:

```
k_o = KDF("cohort/1 stream-o", A ‖ s)     ; opener → acceptor
k_a = KDF("cohort/1 stream-a", A ‖ s)     ; acceptor → opener
```

- The **session stream** uses `s = 0³²`, and its opener is the initiator.
- A **data stream** (`/cohort/1/data`) is opened by either peer of an established session, to the same libp2p peer. The opener first sends `session_id ‖ s` (16 + 32 bytes, unframed, in the clear), then records. `session_id = KDF("cohort/1 session-id", A)[0..16]` selects the session, since a peer can have more than one. The acceptor MUST reset a data stream if it has no established session with that ID and peer, if `s` was already used in this session, or if the session is provisional on its side (§10.3).
- A data stream carries one request from the opener and its response. Either side closes it afterward.

### 11.3 Protocol IDs

| ID | Use |
|----|-----|
| `/cohort/1/session` | Handshake (§10.3), then announcements |
| `/cohort/1/data` | One request and its response per stream |
| `/cohort/kad/1.0.0` | Cohort DHT (classical, §10.1) |

---

## 12. Security considerations

### 12.1 What each party learns

| Party | Learns |
|-------|--------|
| Network observer | IP addresses and traffic volume and timing. Room traffic is in PQ secure channels (§10.3). |
| Future quantum adversary with recorded traffic | Additionally the classical libp2p layer (§10.1): peer IDs, identify data (listen addresses, protocol list), DHT and rendezvous lookups (daily topic keys, so which IPs shared a topic on a day), relay use. **Not** member IDs, room data, chain entries, blobs, or peer records. |
| DHT / rendezvous nodes | Daily-rotating opaque topic keys and the IPs of peers using them. They cannot link topics to rooms or across days. |
| Relay (a member, or one the user configured) | The IPs and room peer IDs of both ends of each relayed connection, and traffic volume and timing. Cohort traffic stays inside the secure channel. A member relay already knows these peers from peer records. |
| TLS-inspecting proxy or firewall on a WebSocket connection (§10.1) | The IPs and room peer IDs, the host name, and traffic volume and timing; with an active attack on the Noise layer also identify data. No room data. |
| Home router (UPnP) | That a port is mapped for the device. |
| Replica member | Member count, member public keys and roles, entry timing and authors, blob count and sizes (and so approximate file sizes and change patterns). **No** names, structure, or content. |
| Reader+ member | Everything in the room. |
| Removed member | Everything up to removal. Nothing written after the `Rekey` and file-key rotation. |

### 12.2 Threats and mitigations

- **Backdated entries by reduced members.** Authorization uses causal roles, and every valid reduction caps the concurrent entries of its target, so where an entry sorts cannot affect authorization (§6.4, §6.6). Conflicting reductions fail closed.
- **Equivocation.** Detected through the author chain (§6.1) and surfaced to admins.
- **Leaked invite.** No silent access: the `Join` is committed before any data is served, and invites carry no content key (§9.6).
- **Loss of the only owner device.** Recovery owner from a 24-word phrase (§5.3).
- **Key compromise.** `KeyUpdate` plus `Rekey`, or `Remove`. Racing key updates fail closed (§6.6, §6.8).
- **Spam / DoS by members.** No protocol-level quotas (decision D15). Members are trusted not to abuse the room. An admin handles a misbehaving member with `Remove` (§6.6), `Rekey`, and `Purge` of their blobs (§8.5), which frees the space immediately. Clients SHOULD show per-member storage and entry statistics so that admins can spot abuse. Peers MAY locally rate-limit network requests from any peer.
- **Malicious blobs.** Content-addressed and verified before storage.
- **Quantum adversary.** Signatures and key wraps are PQ (ML-DSA-65, ML-KEM-768). All room traffic runs in a secure channel with an ephemeral ML-KEM-768 exchange (§10.3), wrapped in a classical outer layer, so it is hybrid. Only the libp2p infrastructure protocols are classical (§12.1). Symmetric keys are 256-bit.
- **Local storage.** Blobs and the chain are already encrypted. Identity keys and epoch keys MUST be stored encrypted at rest (OS keystore or a passphrase-derived key).

### 12.3 Known limitations

- Timestamps are untrusted, so invite expiry is best effort. This matters little, since an invite is consumed at its first presentation.
- Entries a member writes concurrently with their own reduction are capped and may be lost.
- A member who has just been reduced can still backdate reductions against members they outranked (§6.6). This is denial of service only, never escalation.
- Owners are fully trusted: a rogue owner can remove every other owner, including the recovery owner.
- The file tree has no finality: a late entry with a low depth forces a recompute of total-order state. Authorization is unaffected.
- **Scale.** A `Rekey` holds one wrap (about 1.2 KB) per member, so with `max_entry_size = 1 MiB` a room is limited to about **800 members**. Every peer stores everything (full replication) and replays the chain from genesis.

---

## 13. Future work

- Chain checkpoints and snapshots: finality for the file tree, fast bootstrap, and pruning of chain history.
- Inline small files in entries.
- Selective sync for large rooms.
- Browser and mobile clients over WebRTC / WebTransport. The secure channel (§10.3) makes any libp2p transport an acceptable carrier.

---

## Appendix A. Encoding schema

### A.1 Rules

1. All CBOR structures use core deterministic encoding (RFC 8949 §4.2.1). Decoders MUST reject:
   - integers or lengths that are not in shortest form;
   - indefinite-length items;
   - map keys that are out of order or duplicated;
   - floats and CBOR tags (neither is used anywhere in `cohort/1`).
2. Struct maps use unsigned integer keys. Keys **0–15** are defined by this spec. A decoder MUST reject an unknown key in that range. Keys **16–23** are reserved for optional extensions within `cohort/1`, and decoders MUST ignore them when they don't recognize them. Larger keys MUST NOT be used.
3. Optional fields (`? key`) are omitted when absent. `null` is never used.
4. `tstr` values are UTF-8. File and directory names are NFC-normalized, 1–255 bytes, and contain neither `/` nor NUL.
5. Signatures and IDs cover the **received bytes**. Rule 1 guarantees that these bytes are canonical, so re-encoding is never needed. Implementations MUST store entries as received.
6. Entries embedded in other messages (`Hello.join`, `Entries`) are carried as `bstr` containing `canon(signed-entry)`.

### A.2 Common types

```cddl
bytes32     = bstr .size 32
member-id   = bytes32
entry-id    = bytes32
epoch-id    = bytes32
blob-id     = bytes32
node-id     = bstr .size 16      ; root directory = 16 zero bytes
version-id  = bstr .size 16
nonce24     = bstr .size 24
dsa-pk      = bstr .size 1952    ; ML-DSA-65 public key
dsa-sig     = bstr .size 3309    ; ML-DSA-65 signature
kem-ek      = bstr .size 1184    ; ML-KEM-768 encapsulation key
kem-ct      = bstr .size 1088    ; ML-KEM-768 ciphertext
time-ms     = uint               ; Unix time in milliseconds
name        = tstr .size (1..255)
multiaddr   = bstr               ; binary multiaddr
peer-id     = bstr               ; binary libp2p PeerId (multihash)

role = &( replica: 0, reader: 1, writer: 2, admin: 3, owner: 4 )
```

### A.3 Entries

```cddl
signed-entry = {
  0: entry-header,
  1: dsa-sig,              ; Sign(author_sk, canon(entry-header), ctx "cohort/1/entry")
}

entry-header = {
  0: 1,                    ; v
  1: bytes32,              ; room_id (all zero in genesis only)
  2: entry-kind,
  3: member-id,            ; author
  4: uint,                 ; seq
  5: [* entry-id],         ; parents: strictly ascending, 0 in genesis, else 1..32
  6: uint,                 ; depth
  7: time-ms,              ; time (advisory)
  8: epoch-id,             ; all zero in genesis
  9: public-body,          ; type selected by kind, see table below
  ? 10: private-box,
}

private-box = {
  0: nonce24,
  1: bstr,                 ; AEAD ct of canon(private body); aad = canon(entry-header) with 10.1 = h''
}

entry-kind = &(
  genesis: 0, invite: 1, join: 2, role-change: 3, remove: 4, leave: 5,
  rekey: 6, key-share: 7, content: 8, room-settings: 9, invite-revoke: 10,
  key-update: 11, purge: 12, profile: 13,
)
```

| Kind | `public-body` | Private body | Private box |
|------|---------------|--------------|-------------|
| `genesis` | `genesis-public` | `genesis-private` | required |
| `invite` | `invite-public` | `label-private` | optional |
| `join` | `join-public` | — | absent (§9.4) |
| `role-change` | `role-change-public` | `reason-private` | optional |
| `remove` | `remove-public` | `reason-private` | optional |
| `leave` | `empty` | — | absent |
| `rekey` | `rekey-public` | `rekey-private` | required (under the **new** epoch) |
| `key-share` | `key-share-public` | — | absent |
| `content` | `content-public` | `content-private` | required |
| `room-settings` | `room-params` | `room-info-private` | optional |
| `invite-revoke` | `invite-revoke-public` | — | absent |
| `key-update` | `key-update-public` | — | absent |
| `purge` | `purge-public` | `reason-private` | optional |
| `profile` | `empty` | `profile-private` | required |

The header's `epoch_id` names the epoch whose content key encrypts the private box. Entries without a private box still set it to the author's current epoch.

```cddl
empty = {}

; --- genesis
genesis-public = {
  0: "cohort/1",           ; protocol
  1: dsa-pk,               ; creator
  2: kem-ek,               ; creator
  3: room-params,
  4: bytes32,              ; rekey_nonce for the epoch-0 wraps
  5: [+ key-wrap],         ; epoch-0 keys to the creator (and recovery owner)
  ? 6: recovery-keys,      ; recovery owner (§5.3)
}
recovery-keys = { 0: dsa-pk, 1: kem-ek }
genesis-private = {
  0: tstr,                 ; room name
  ? 1: tstr,               ; room description
  ? 2: tstr,               ; creator display name
  ? 3: tstr,               ; creator device name
}
room-params = {
  0: uint,                 ; cdc_min        (default 262144;  64 .. 1 MiB)
  1: uint,                 ; cdc_avg        (default 1048576; 256 .. 4 MiB)
  2: uint,                 ; cdc_max        (default 4194304; 1 KiB .. 16 MiB)
                           ; and cdc_min <= cdc_avg <= cdc_max
  3: uint,                 ; retention_days (default 30)
  4: uint,                 ; max_entry_size (default 1048576)
  5: uint,                 ; invite_ttl_days, client default (default 30)
}
room-info-private = { ? 0: tstr, ? 1: tstr }   ; room name, description

; --- invites and membership
invite-public = {
  0: dsa-pk,               ; invite_pk
  1: role,                 ; granted role
  2: time-ms,              ; expires_at
}
label-private  = { ? 0: tstr }
join-public = {
  0: entry-id,             ; invite entry
  1: dsa-pk,               ; new member
  2: kem-ek,               ; new member
  3: dsa-sig,              ; invite_sig over canon(invite-accept), ctx "cohort/1/invite-accept"
}
invite-accept = {
  0: bytes32,              ; room_id
  1: entry-id,             ; invite entry
  2: bytes32,              ; H(ml_dsa_pk)
  3: bytes32,              ; H(ml_kem_ek)
}
profile-private = { ? 0: tstr, ? 1: tstr }     ; display name, device name; each <= 128 bytes NFC (§6.9)
; join-private was removed in Draft 0.8: a Join has no private box.
role-change-public = { 0: member-id, 1: role }    ; target, new role
remove-public = { 0: member-id }                  ; target
; Key 1 of remove-public is reserved (was cutoff in Draft <= 0.5).
reason-private = { ? 0: tstr }
invite-revoke-public = { 0: entry-id }
key-update-public = {
  0: dsa-pk,               ; new ML-DSA key
  1: kem-ek,               ; new ML-KEM key
  2: dsa-sig,              ; pop_sig by the new key over canon(key-update-pop), ctx "cohort/1/key-update"
}
key-update-pop = {
  0: bytes32,              ; room_id
  1: member-id,
  2: bytes32,              ; H(new ml_dsa_pk)
  3: bytes32,              ; H(new ml_kem_ek)
}
purge-public = { 0: [+ blob-id] }

; --- keys
rekey-public = {
  0: bytes32,              ; rekey_nonce
  1: bool,                 ; history_link
  2: [+ key-wrap],         ; one per active member
}
rekey-private = {
  0: epoch-id,             ; previous epoch (as seen by the author)
  ? 1: bytes32,            ; previous content key; present iff history_link
}
key-share-public = {
  0: epoch-id,             ; epoch whose keys are shared
  1: bytes32,              ; rekey_nonce (fresh)
  2: [+ key-wrap],
}
; Every list of key-wraps is sorted by recipient member-id, ascending, with no duplicates.
key-wrap = {
  0: member-id,            ; recipient
  1: kem-ct,
  2: nonce24,
  3: bstr,                 ; AEAD ct of canon(epoch-keys)
}
epoch-keys = {
  0: bytes32,              ; swarm_key
  ? 1: bytes32,            ; content_key, iff recipient role >= reader
}

; --- content
content-public = {
  ? 0: [* blob-ann],       ; add (inline)
  ? 1: blob-id,            ; add via list blob (0x03); mutually exclusive with key 0
  ? 2: [* blob-id],        ; drop
}
blob-ann = [blob-id, size: uint]

content-private = { 0: [+ op] }
```

### A.4 File-tree operations

```cddl
op = mkdir / create / put-version / move / delete / set-attrs
; op type 6 (rotate-file-key, Draft <= 0.5) is reserved

mkdir           = { 0: 0, 1: node-id, 2: node-id, 3: name }             ; node, parent, name
create          = { 0: 1, 1: node-id, 2: node-id, 3: name, 5: version, ? 6: attrs }   ; first version
put-version     = { 0: 2, 1: node-id, 5: version }
move            = { 0: 3, 1: node-id, 2: node-id, 3: name }             ; node, new parent, new name
delete          = { 0: 4, 1: node-id, 7: [* observed] }
set-attrs       = { 0: 5, 1: node-id, 6: attrs }

; Every file node in the deleted subtree, with the versions the author observed.
; A descendant with an unobserved version survives, and keeps its ancestors alive (§7.3).
observed = [node-id, [* version-id]]

version = {
  0: version-id,
  1: [* version-id],       ; prev (superseded versions)
  2: uint,                 ; size (unpadded)
  3: time-ms,              ; mtime
  4: manifest,
  5: bytes32,              ; file_key for this version's chunks
}
manifest = inline-manifest / index-manifest
inline-manifest = { 0: [* chunk-ref] }   ; at most 64 entries
index-manifest  = { 1: blob-id }          ; index blob (0x02)

chunk-ref = [blob-id, pt_hash: bytes32, pt_len: uint]

attrs = {
  ? 0: time-ms,            ; mtime
  ? 1: uint,               ; POSIX mode bits
  * tstr => any,           ; client extensions (text keys, e.g. "x-org.example.tag")
}
```

`attrs` is the one exception to §A.1 rule 2: it also accepts text keys. `set-attrs` merges per key.

### A.5 Blob formats (raw bytes, not CBOR)

| Prefix | Layout | Contents |
|--------|--------|----------|
| `0x01` | `0x01 \|\| ct` | Chunk. `ct = AEAD_Enc(chunk_key, 0^24, pad(chunk), "cohort/1/blob")` (§8.2) |
| `0x02` | `0x02 \|\| nonce24 \|\| ct` | Index. `ct = AEAD_Enc(index_key, nonce, pad(canon([* chunk-ref])), "cohort/1/index")` (§8.3) |
| `0x03` | `0x03 \|\| canon([* blob-ann])` | Public list of announced blobs (§8.4). Not encrypted. |

### A.6 Invite payload

```cddl
invite-payload = {
  0: 1,                    ; v
  1: bytes32,              ; room_id
  ? 2: tstr,               ; room name
  3: role,
  4: entry-id,             ; invite entry
  5: bytes32,              ; invite_seed (ML-DSA-65 keygen seed ξ)
  6: member-id,            ; inviter
  7: epoch-id,
  8: bytes32,              ; swarm_key
  ; key 9 is reserved (was content_key in Draft <= 0.4) and MUST NOT be used
  10: bootstrap,
  11: time-ms,             ; created_at
  12: time-ms,             ; expires_at
  13: uint,                ; invite_depth: depth of the invite entry
}
bootstrap = {
  ? 0: [* boot-peer],      ; known room peers
  ? 1: [* multiaddr],      ; cohort DHT bootstrap nodes
  ? 2: [* multiaddr],      ; rendezvous points
  ? 3: [* multiaddr],      ; relays
}
boot-peer = { 0: peer-id, 1: [+ multiaddr] }
```

### A.7 Network messages

Every message on a cohort stream is a map whose key `0` is the message type. Messages are framed per §11.2.

```cddl
; --- /cohort/1/session handshake (cleartext, §10.3)
handshake-msg = init / accept / finish / reject
init = {
  0: 0,
  1: 1,                    ; protocol version
  2: kem-ek,               ; ephemeral ML-KEM-768 key
  3: bytes32,              ; nonce_i
  4: bytes32,              ; tag
}
accept = { 0: 1, 1: kem-ct, 2: bytes32, 3: bstr }   ; ct, nonce_r, sealed_r
finish = { 0: 2, 1: bstr }                          ; sealed_i
reject = { 0: 3, 1: reject-code }
reject-code = &(
  not-a-member: 1, bad-auth: 2, unsupported-version: 3,
  unknown-invite: 4, invite-consumed: 5, invite-expired: 6, join-not-committed: 7,
)
; Plaintext of sealed_r and sealed_i:
session-auth = {
  0: member-id,
  1: dsa-sig,              ; sig_R or sig_I, ctx "cohort/1/session"
  ? 2: bstr,               ; canon(signed-entry) of a Join (enrolling initiators only)
}
; Code 0 is reserved (was unknown-room): an Init with a bad tag gets no answer.

; --- records (§11.2): every message after the handshake
msg = sync-msg / blob-msg

sync-msg = heads / get-entries / entries / get-range / peer-records
heads       = { 0: 0, 1: [* entry-id], 2: uint, 3: uint }   ; heads, max_depth, entry count
get-entries = { 0: 1, 1: [+ entry-id] }                     ; at most 256 ids
entries     = { 0: 2, 1: [* bstr] }                         ; canon(signed-entry) each
get-range   = { 0: 3, 1: uint, 2: uint }                    ; from_depth, limit (<= 1024)
peer-records = { 0: 4, 1: [+ signed-peer-record] }          ; at most 256 records

signed-peer-record = { 0: peer-record, 1: dsa-sig }         ; ctx "cohort/1/peer-record", over canon(peer-record)
peer-record = {
  0: member-id,
  1: peer-id,              ; at most 128 bytes
  2: [+ multiaddr],        ; at most 16, each at most 256 bytes
  3: time-ms,              ; issued_at
}

blob-msg = have-all / have / have-ranges / want / get / data / not-found / lost
have-all    = { 0: 16, 1: [* entry-id] }                    ; heads the claim refers to
have        = { 0: 17, 1: [+ blob-id] }
have-ranges = { 0: 18, 1: blob-id, 2: uint, 3: [+ group-range] }  ; blob, size, ranges
want        = { 0: 19, 1: [+ blob-id] }
get         = { 0: 20, 1: blob-id, 2: [+ group-range] }     ; at most 16 groups (256 KiB)
data        = { 0: 21, 1: blob-id, 2: [+ group-range], 3: bstr, 4: uint }  ; ..., bao slice, blob size
; The blob size lets a requester that does not know it (e.g. a blob announced through an add list)
; build the Bao tree. A wrong size cannot verify: the BLAKE3 root commits to the length.
not-found   = { 0: 22, 1: blob-id }
lost        = { 0: 23, 1: [+ blob-id] }

group-range = [start: uint, end: uint]    ; half-open [start, end) in 16 KiB chunk groups
```

**Bao slice format.** A slice is the BLAKE3 verified-streaming encoding with chunk groups of 2^4 BLAKE3 chunks (16 KiB), as produced by the `bao-tree` crate's `encode_ranges_validated`. Walking the tree in pre-order, it emits each parent node needed for the requested ranges (left child hash `||` right child hash, 64 B) and the data of each requested chunk group. There is no length prefix: the receiver knows the blob size from `blob-ann` or `have-ranges`. Vector B.7 pins this format down.

---

## Appendix B. Test vectors

Generated by `tools/gen-vectors` (`cargo run --release` in that directory). Inputs are fixed byte patterns, where `seq(n, s)` means the n bytes `s, s+1, s+2, …` (mod 256). Hash values `H(x)` are given in place of long outputs.

The generator checks each vector internally: decryptions round-trip, ML-KEM decapsulation matches, and the ML-DSA signature verifies. The PQC primitives themselves come from RustCrypto `ml-dsa` 0.1.3 and `ml-kem` 0.3.8. Conformance of those primitives is covered by the NIST ACVP vectors, not by these.

### B.1 KDF contexts

Input key material: `ikm = seq(32, 0x00)`. Output: `KDF(ctx, ikm)`.

| Context | Output |
|---------|--------|
| `cohort/1 entry-private` | `01207dbf405023ef3b44deedf5fbab1966257a3016427c28d1065b076110852e` |
| `cohort/1 key-wrap` | `992634132d83ffba3300eb87e2ce580f65b1559c48d397acbb68b957d0f52945` |
| `cohort/1 dht-topic` | `db20b53ccb7dabfabfbd8acfa8940dec8f0dca8a697eac63dbb2d07085455fc2` |
| `cohort/1 session-tag` | `4f3f9ed78d31f8e3171abe84505cd5ebe4bc5912f781d975ade885d40c58d1e6` |
| `cohort/1 session-th` | `372fffe0aa297d7f901e83471e841c079d86b475b4fdfd718e72dce8e4e67ab4` |
| `cohort/1 session-secret` | `10c9dc29e7b115c8727d8032d295111a6c17abf0b56b76fd23c5a68d03a226ae` |
| `cohort/1 session-auth-r` | `dcbb0bd45898d6ae86a102eb06b1ea435f84faa5966fc0971fdb8355806bd729` |
| `cohort/1 session-auth-i` | `6c050e491977de15e0c08603d83fe4d645a545eb164e09adf3b2e51bf7734251` |
| `cohort/1 session-app` | `97e33343cdd63849fe76f59854ac82bfa8285d9761a6e05c252b74195b602b73` |
| `cohort/1 stream-o` | `10502b3ca14eed581a778485412ceea632ca19829d4689ebac8cac6b243a3c60` |
| `cohort/1 stream-a` | `b862ed0f6dfa05cda3c230d0b8b8e9aea9b48ece4720b26c4f55c0248a1d8c07` |
| `cohort/1 session-id` | `3622c951130f89273ba41962198d7b63e5c09b52463f4fdc59b40a3faaacaacc` |

### B.2 Padding lengths

`len(x)` is the unpadded plaintext length. `len(pad(x)) = padded_len(len(x) + 1)`.

| len(x) | len(pad(x)) | overhead |
|-------:|------------:|---------:|
| 0 | 4096 | (4 KiB minimum) |
| 1 | 4096 | (4 KiB minimum) |
| 100 | 4096 | (4 KiB minimum) |
| 4095 | 4096 | (4 KiB minimum) |
| 4096 | 4352 | 6.25% |
| 5000 | 5120 | 2.40% |
| 65535 | 65536 | 0.00% |
| 100000 | 100352 | 0.35% |
| 262143 | 262144 | 0.00% |
| 262144 | 270336 | 3.12% |
| 1000000 | 1015808 | 1.58% |
| 1048576 | 1081344 | 3.12% |
| 4194304 | 4325376 | 3.12% |

### B.3 Member identity

| Item | Value |
|------|-------|
| ML-DSA-65 seed ξ | `seq(32, 0x00)` |
| `H(ml_dsa_pk)` (pk is 1952 B) | `66de1384e0ba89c45e52c0cb2b2072efd63e1137e37007b3bfa8738f20db11eb` |
| `member_id` | `3c4ead28797449ec04442d71226fe19c811fac4a72bfdb45f1e0e303f108f751` |
| ML-KEM-768 seed d‖z | `seq(64, 0x40)` |
| `H(ml_kem_ek)` (ek is 1184 B) | `5965bf9e174adf53b441abdc24cdf49a59e3343f7e9e8162faad570c6ace0c9b` |

### B.4 Key wrap

Recipient: the identity from B.3. ML-KEM encapsulation uses the deterministic
test interface (FIPS 203 `ML-KEM.Encaps_internal`) with `m = seq(32, 0x90)`.
Real implementations MUST use fresh randomness.

| Item | Value |
|------|-------|
| `room_id` | `seq(32, 0xc0)` |
| `rekey_nonce` | `seq(32, 0xe0)` |
| `H(kem_ct)` (ct is 1088 B) | `67981b35bda33f70bd215da975652c9de4e320100d4e761ea85b1faf464766e4` |
| `ss` | `c8973142339ee6a94c7aa0c21003ec6d21179bb7f00efb4ee9f556ad0ef1e618` |
| `kek` | `b26568a7213e234107e5146c82843c8128219f8bd2f56faeaf39e442f5d4e98a` |
| `EpochKeys` | `{0: seq(32, 0x01), 1: seq(32, 0x21)}` |
| `canon(EpochKeys)` | `a20058200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200158202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40` |
| `nonce` | `seq(24, 0x50)` |
| `ct` | `65d84d294d37a3141009eee0d3df3649f1b7df7e1260124fc08319fb6301e7b728465bc73c6c36146c18565ab21f9c3180acfa0ed58c33af5a10285247b3c5a32aa3236c674fa2e53a0952483a84bd929069d63dbb2be5` |

### B.5 Discovery and session keys

`swarm_key = seq(32, 0x10)`, `day_number = 20445`.

| Item | Value |
|------|-------|
| DHT topic | `01ae86d0de37927ad7fcea5c3c03cafe19c60eafda8eac2de63a6d99ddc6b277` |
| Session tag key | `1c528d6e72f2c875adb702a5cdde31a0b8d2a60dd7be641dd3b3df00763e411b` |

### B.6 Chunk encryption

`file_key = seq(32, 0x20)`.

| Plaintext | `pt_hash` | `chunk_key` | blob length | `blob_id` |
|-----------|-----------|-------------|------------:|-----------|
| `"The quick brown fox jumps over the lazy dog"` (43 B) | `2f1514181aadccd913abd94cfa592701a5686ab23f8df1dff1b74710febc6d4a` | `68826bc40b04b22248e9efa3d3ec5620274a2847b341e4c3857c66c02b6f7756` | 4113 | `9a761165254d65f3c8cf7cf4188d2c1e91758cfacdf753af270e735cde4da678` |
| `i mod 251` for i in 0..100000 (100000 B) | `d93c23eedaf165a7e0be908ba86f1a7a520d568d2d13cde787c8580c5c72cc54` | `71cd8105a60fd3e8a0a9c8d9885d099596caeb306b04fdb3b67ac13232588c3a` | 100369 | `f5d53f06f7ec4acb218430072f5bcb7f3cb091df0b2ca7056170f1ba5b62bc8e` |

### B.7 Verified streaming (Bao, 16 KiB chunk groups)

Blob: `i mod 251` for i in 0..40000 (40000 B, 3 chunk groups).

| Item | Value |
|------|-------|
| `blob_id` (= Bao root) | `ccd32b4544a24c50fbefb249e10a8fcedc26e2794c79eb8a44ad0631bf07f53f` |
| Outboard size | 128 B |
| `H(outboard)` (pre-order) | `067fc9cc96b625d1fd2db92e447e2e1aaebae5dc992f4bebb687dd5eb30256e7` |
| Slice for group range [1, 2): length | 16512 B |
| `H(slice)` | `d28f9d9e8f78611b354a087bb368ed25f91d3e4537ddc0beea7cbbf56109532f` |

### B.8 Invite file

| Item | Value |
|------|-------|
| Entropy | `seq(16, 0x00)` |
| Words | `abandon amount liar amount expire adjust cage candy arch gather drum buyer` |
| `salt` | `seq(16, 0x80)` |
| `nonce` | `seq(24, 0x40)` |
| Argon2id params | m = 65536 KiB, t = 3, p = 1 |
| `k` | `5213df45a0913cea202f3b277333879ac775e1ba33a5713e1e2861f015206f7f` |
| `H(file)` (383 B) | `a88dad9e8b79be334663f6700b805474fc884562942076c4e922bdb0bd90bb4b` |

`InvitePayload` (role writer, one bootstrap peer `/ip4/192.0.2.1/udp/4001/quic-v1`,
`invite_entry_id = seq(32, 0xa0)`, `invite_depth = 5`, `invite_seed = seq(32, 0xb0)`, `inviter` = B.3 member,
`epoch_id = seq(32, 0xd0)`, `swarm_key = seq(32, 0x10)`, no content key (§9.3),
`peer_id = seq(38, 0x00)` as a placeholder):

```
ad0001015820c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9
dadbdcdddedf02695465737420726f6f6d0302045820a0a1a2a3a4a5a6a7a8a9
aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf055820b0b1b2b3b4b5b6
b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf0658203c4ead28
797449ec04442d71226fe19c811fac4a72bfdb45f1e0e303f108f751075820d0
d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef08
5820101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d
2e2f0aa10081a2005826000102030405060708090a0b0c0d0e0f101112131415
161718191a1b1c1d1e1f20212223242501814b04c000020191020fa1cc030b1b
0000019b48816c000c1b0000019be30034000d05
```

Complete invite file:

```
434f484f525449560101000100000000000301808182838485868788898a8b8c
8d8e8f404142434445464748494a4b4c4d4e4f50515253545556579142499148
8cf7526e87317781402e5b77bc48685bec56182b7c7a73069b47cbcedc1c2e15
ea0c0f9b1342d8797e155426f9b99ecb4eaf921998e413d54431af9944b820c4
83a2d6490b75561a3098f0577e98e6ef477d4880d8af5683594ae3009c8096f6
d79417df51a9ec62df8d3ce6df8434a277bd238922dc8195811bc59708ae82f9
7697fc0b107f40a567b30bbf1c7818a5fd8f01a6340232bf51a61c488b106228
3e4d9cf4c2107be448ebfeba149711d5bc02e5f5598d5f42afa684e948e141cf
574e04ddd19071a4a83dad9780f9b49739f21a6293e3b5cc719c09d7998c5278
e21efe3ec047251f43741954d39121b5b435a144b9dfb834187a851af50b57f7
37ae45cbd484340344a708677cb237c6837b4981b83c39729a407dc69c0ce240
9ea2e734e49514a34210d0031bb2002c73f1a983131893190be993acb1460e
```

### B.9 Recovery identity

| Item | Value |
|------|-------|
| Entropy | `seq(32, 0x55)` |
| Words | `fetch razor stock razor pizza purchase install slogan gather arch occur silver filter crisp payment coil hidden gloom fortune ten alpha rice soccer lonely` |
| `dsa_seed` | `32f3fcb9fd7371a51ac7adc80cf67c2aa73c702b7435f46243eba1e8cbe6a93b` |
| `kem_seed` | `d35fba30b4e7fed838d88f16cdd9935b52c6def1c458c712096f82eca1c72185af949bf6c038bacb979502c857a3d9b6abfd01442fe17a08bb11cf0d888e303b` |
| `H(ml_dsa_pk)` | `9937e448171a5291eda776ad54a21cc866d8de7ac05bccb9f76b71444c9f57dc` |
| `member_id` | `7720a8c15a659b5a610b2e71a3cae0b3214db043fd9da87b767b46efbf19f171` |
| `H(ml_kem_ek)` | `22cbbe1d6391b3be0ad2fecb17471191e3749c72c617748a2a56b3195ccb37b4` |

### B.10 Genesis entry

Creator: the identity from B.3. Recovery owner: the identity from B.9.
Keys: `swarm_key = seq(32, 0x10)`, `content_key = seq(32, 0x30)`. Genesis
`time = 1766448000000`, `rekey_nonce = seq(32, 0x70)`. Wrap to creator: ML-KEM
`m = seq(32, 0x91)`, nonce `seq(24, 0x60)`. Wrap to recovery owner: `m = seq(32, 0x92)`,
nonce `seq(24, 0x61)`. Wraps are sorted by recipient `member_id`.
Private body `{0: "Test room", 2: "Alice", 3: "laptop"}`, nonce `seq(24, 0x80)`.
Default `RoomParams`. The signature uses the **deterministic** ML-DSA variant so
that the vector is reproducible. Real implementations SHOULD use hedged signing.

| Item | Value |
|------|-------|
| `H(aad)` (private-box AAD, 9018 B) | `dcfe67fb03736b3134f59e8a19119000514990c1991b3ea4b21f7766d2ee7aea` |
| `H(canon(EntryHeader))` (9062 B) | `ab76067ad21b879fc577d5122103a0877d332cf5d9a2def40a549971f8fd1f9f` |
| `H(signature)` (3309 B) | `4df2933a51a8f7b975eb104fb5f46c5bdf828a65168a359320c0b17b28e4280f` |
| `canon(SignedEntry)` length | 12377 B |
| `entry_id` = `room_id` | `d75484ba67649550e41c5f218ca60a64cd7ac2a1a3f88e9de47e55cd1f9edfb4` |

### B.11 Session handshake

Initiator: ML-DSA seed `seq(32, 0x00)` (the identity from B.3). Responder: ML-DSA seed
`seq(32, 0x20)`. `swarm_key = seq(32, 0x10)`, `room_id = seq(32, 0xc0)`. Ephemeral
ML-KEM-768 seed d‖z `seq(64, 0xa0)`, `nonce_i = seq(32, 0xb0)`, encapsulation
`m = seq(32, 0x95)`, `nonce_r = seq(32, 0xd0)`. Signatures use the deterministic ML-DSA
variant. Records are on the session stream (`s = 0³²`, opener = initiator).

| Item | Value |
|------|-------|
| `H(bytes(Init))` (1263 B) | `ab681612f8b584841464f9e093b1e4b49c59f0a6fadbe632933a752e4de131ca` |
| `tag` | `71312a9ee71153fe60153f7a45b3b6f17db47ba29a69a7ccf39eab4122113536` |
| `TH1` | `34cd9aae3feda7a3f2bc7110e56effb3aef07fa507abe3fa193b2ff9ddd9dba6` |
| `ss` | `6587a0077704d574d8f320d6d4d8eebb9edac24ae5af8fb0516c06914af50826` |
| `TH2` | `d410e2391345bb110c220e75ba454b5ce7bb813ca7d22e9e2a20879e6e1e31cb` |
| `S` | `bb57b638586bce6bb32dd1f0cb0cf5b6cae84487a19f70c49536ce3b168dfe4a` |
| `k_r` | `6cd919f129d30cf3e676d14eb8f4d699e51fbfb7cfef12f964e995c5f559d20d` |
| `k_i` | `9195ec34e02d0035598f99a998689934d071f7f046db93dbdefa3260edad663e` |
| `H(bytes(Accept))` (4499 B) | `6439f6ad9b8cf6737b4c581d6687b9f87f5066d9fdcecbbfe80ebb21dcc0c92f` |
| `TH3` | `20e956b2c212bbac05369ed6b23b1638b3a3cd8b1f5e701899a667e426a54e13` |
| `H(bytes(Finish))` (3372 B) | `5d7f2e025f9aa65d151792fd0a98b762467fa473daa7a86147d32d27bb6859c6` |
| `TH4` | `e90801fa8e657fdcf72bd778f3a0744eb91757cc964f089d73b840994f6776b6` |
| `A` | `07dbca89fb142b88189ba2a68603ea5a65adb9bab260f432f607e2843de49d3c` |
| `session_id` | `a0360f3318c49279ca9ee647acd48e5c` |
| `k_o` (session stream) | `18615bff35b4781e458b8c3f6a9f4460cc96a9a07d03f1b823697209f73cf333` |
| `k_a` (session stream) | `9a03c12d9d81028674ac1b9211af64c94b62d5ac0b2633569631a5488830472d` |
| record 0, I→R, `"hello"` | `f2c2c3e2a0ca7f16018df3bbc4c98976036b3f9a0c` |
| record 1, I→R, `"world"` | `5868116e4a9b13fd16c82bc2be44c0334f70147329` |
| record 0, R→I, `"hi"` | `9458ce9bc7b04347928ed1bd7230ba0ee11d` |
