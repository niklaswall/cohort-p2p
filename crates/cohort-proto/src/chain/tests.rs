//! Authorization scenarios for §6.4 / §6.6.

use super::*;
use crate::crypto::{KemKey, SigningKey};
use crate::entry::{seal_private, EpochKeys, GenesisPrivate};
use std::collections::HashMap as Map;

struct Who {
    dsa: SigningKey,
    kem: KemKey,
}

impl Who {
    fn new() -> Self {
        Who { dsa: SigningKey::generate(), kem: KemKey::generate() }
    }
    fn id(&self) -> MemberId {
        self.dsa.member_id()
    }
    fn keys(&self) -> MemberKeys {
        MemberKeys { dsa_pk: self.dsa.public_key().to_vec(), kem_ek: self.kem.encapsulation_key().to_vec() }
    }
}

struct T {
    dag: Dag,
    room: Id32,
    content_key: [u8; 32],
    clock: u64,
    /// Invite keys by invite entry id.
    invite_keys: Map<EntryId, SigningKey>,
}

impl T {
    fn genesis(owner: &Who, recovery: Option<&Who>) -> T {
        let content_key = [7u8; 32];
        let keys = EpochKeys { swarm_key: [1; 32], content_key: Some(content_key) };
        let nonce = [9u8; 32];
        let mut wraps = vec![KeyWrap::wrap(owner.id(), owner.kem.encapsulation_key(), &ZERO32, &nonce, &keys).unwrap()];
        if let Some(r) = recovery {
            wraps.push(KeyWrap::wrap(r.id(), r.kem.encapsulation_key(), &ZERO32, &nonce, &keys).unwrap());
        }
        let public = Public::Genesis {
            creator: owner.keys(),
            params: RoomParams::default(),
            rekey_nonce: nonce,
            wraps,
            recovery: recovery.map(Who::keys),
        };
        let mut dag = Dag::new(None);
        let mut h = dag.next_header(&owner.id(), Kind::Genesis, &public, ZERO32, 1000);
        let gp = GenesisPrivate { room_name: "r".into(), description: None, display_name: None, device_name: None };
        seal_private(&mut h, &content_key, &gp.to_value());
        let e = Entry::sign(h, &owner.dsa);
        let room = e.id;
        assert!(matches!(dag.insert(e).unwrap(), Inserted::Added(_)));
        T { dag, room, content_key, clock: 1000, invite_keys: Map::new() }
    }

    /// Append an entry. `parents = None` uses the current heads.
    fn add(&mut self, who: &Who, public: Public, parents: Option<Vec<EntryId>>) -> EntryId {
        self.clock += 1;
        let kind = match &public {
            Public::Invite { .. } => Kind::Invite,
            Public::Join { .. } => Kind::Join,
            Public::RoleChange { .. } => Kind::RoleChange,
            Public::Remove { .. } => Kind::Remove,
            Public::Leave => Kind::Leave,
            Public::Content { .. } => Kind::Content,
            Public::InviteRevoke { .. } => Kind::InviteRevoke,
            Public::Profile => Kind::Profile,
            Public::RoomSettings(_) => Kind::RoomSettings,
            _ => unimplemented!(),
        };
        let parents = parents.unwrap_or_else(|| self.dag.heads());
        let seq = self.dag.next_seq(&who.id());
        let h = self.dag.header_with_parents(&who.id(), kind, &public, self.room, self.clock, parents, seq);
        let e = Entry::sign(h, &who.dsa);
        let id = e.id;
        match self.dag.insert(e).unwrap() {
            Inserted::Added(v) => assert!(v.contains(&id)),
            other => panic!("not added: {other:?}"),
        }
        id
    }

    fn invite(&mut self, by: &Who, role: Role, parents: Option<Vec<EntryId>>) -> EntryId {
        let k = SigningKey::generate();
        let id = self.add(by, Public::Invite { invite_pk: k.public_key().to_vec(), role, expires_at: u64::MAX }, parents);
        self.invite_keys.insert(id, k);
        id
    }

    fn join(&mut self, who: &Who, invite: EntryId, parents: Option<Vec<EntryId>>) -> EntryId {
        let keys = who.keys();
        let msg = entry::invite_accept_msg(&self.room, &invite, &keys);
        let sig = self.invite_keys[&invite].sign(&msg, crypto::ctx::INVITE_ACCEPT);
        self.add(who, Public::Join { invite, keys, invite_sig: sig }, parents)
    }

    fn content(&mut self, who: &Who, parents: Option<Vec<EntryId>>) -> EntryId {
        self.add(who, Public::Content { add: vec![], add_list: None, drop: vec![] }, parents)
    }

    fn state(&self) -> RoomState {
        compute_state(&self.dag, &|_| None)
    }
}

#[test]
fn genesis_owner_and_recovery() {
    let o = Who::new();
    let r = Who::new();
    let t = T::genesis(&o, Some(&r));
    let s = t.state();
    assert_eq!(s.role_of(&o.id()), Some(Role::Owner));
    assert_eq!(s.role_of(&r.id()), Some(Role::Owner));
    assert!(s.members[&r.id()].recovery);
    // The owner can unwrap the epoch-0 keys.
    let w = s.wraps.iter().find(|w| w.wrap.recipient == o.id()).unwrap();
    let k = w.wrap.unwrap(&o.kem, &w.wrap_room_id, &w.rekey_nonce).unwrap();
    assert_eq!(k.content_key, Some(t.content_key));
    // Recovery owner can write with its first (seq 0) entry.
    let mut t = t;
    let c = t.content(&r, None);
    assert!(t.state().accepted.contains(&c));
}

#[test]
fn invite_join_and_reuse() {
    let o = Who::new();
    let a = Who::new();
    let mallory = Who::new();
    let mut t = T::genesis(&o, None);
    let inv = t.invite(&o, Role::Writer, None);
    // Mallory uses the leaked invite first; the legitimate invitee is then rejected.
    let jm = t.join(&mallory, inv, None);
    let ja = t.join(&a, inv, None);
    let s = t.state();
    assert!(s.accepted.contains(&jm));
    assert!(s.rejected.contains(&ja));
    assert_eq!(s.duplicate_joins, vec![ja]);
    assert_eq!(s.role_of(&mallory.id()), Some(Role::Writer));
    assert_eq!(s.role_of(&a.id()), None);
}

#[test]
fn a_used_invite_cannot_take_a_confirmed_members_place() {
    // §9.5 (D51): both Joins have the invite as their only parent, so they have
    // the same depth and the entry ID would decide. The member's Join was
    // confirmed by the owner; the late Join, ground to sort first, still loses.
    let o = Who::new();
    let bob = Who::new();
    let mut t = T::genesis(&o, None);
    let inv = t.invite(&o, Role::Writer, None);
    let jb = t.join(&bob, inv, Some(vec![inv]));
    let confirm = t.content(&o, None); // e.g. the owner's KeyShare: has jb in its past
    let mut je = None;
    for _ in 0..64 {
        let eve = Who::new();
        let j = t.join(&eve, inv, Some(vec![inv]));
        if j < jb {
            je = Some((j, eve));
            break;
        }
    }
    let (je, eve) = je.expect("a Join that sorts before Bob's");
    assert_eq!(t.dag.depth(&je), t.dag.depth(&jb));
    let s = t.state();
    assert!(s.accepted.contains(&jb) && s.accepted.contains(&confirm));
    assert!(s.rejected.contains(&je));
    assert!(s.duplicate_joins.contains(&je));
    assert_eq!(s.role_of(&bob.id()), Some(Role::Writer));
    assert_eq!(s.role_of(&eve.id()), None);
}

#[test]
fn writer_cannot_invite_admin_cannot_invite_admin() {
    let o = Who::new();
    let w = Who::new();
    let ad = Who::new();
    let mut t = T::genesis(&o, None);
    let i1 = t.invite(&o, Role::Writer, None);
    t.join(&w, i1, None);
    let i2 = t.invite(&o, Role::Admin, None);
    t.join(&ad, i2, None);
    let bad1 = t.invite(&w, Role::Reader, None);
    let bad2 = t.invite(&ad, Role::Admin, None);
    let good = t.invite(&ad, Role::Writer, None);
    let s = t.state();
    assert!(s.rejected.contains(&bad1));
    assert!(s.rejected.contains(&bad2));
    assert!(s.accepted.contains(&good));
}

#[test]
fn backdated_admin_action_after_demotion_is_capped() {
    // The demotion hole from the weakness review (§6.6).
    let o = Who::new();
    let x = Who::new();
    let mut t = T::genesis(&o, None);
    let inv = t.invite(&o, Role::Admin, None);
    let jx = t.join(&x, inv, None);
    let seen = t.content(&x, None); // seen by the owner before demoting
    let demote = t.add(&o, Public::RoleChange { target: x.id(), role: Role::Writer }, None);
    // X backdates an invite: parents = X's last entry, so it does not see the demotion.
    let backdated = t.invite(&x, Role::Writer, Some(vec![seen]));
    let accomplice = Who::new();
    let jacc = t.join(&accomplice, backdated, Some(vec![backdated]));
    let s = t.state();
    assert!(s.accepted.contains(&jx));
    assert!(s.accepted.contains(&seen), "entries the reducer had seen stay valid");
    assert!(s.accepted.contains(&demote));
    assert!(s.rejected.contains(&backdated), "concurrent admin action is capped to writer");
    assert!(s.rejected.contains(&jacc));
    assert_eq!(s.role_of(&x.id()), Some(Role::Writer));
    // X can still write content (writer role) even concurrently.
    let c = t.content(&x, Some(vec![backdated]));
    assert!(t.state().accepted.contains(&c));
}

#[test]
fn removed_member_backdated_content_rejected() {
    let o = Who::new();
    let x = Who::new();
    let mut t = T::genesis(&o, None);
    let inv = t.invite(&o, Role::Writer, None);
    let jx = t.join(&x, inv, None);
    let rm = t.add(&o, Public::Remove { target: x.id() }, None);
    let backdated = t.content(&x, Some(vec![jx]));
    let after = t.content(&x, None); // sees the removal
    let s = t.state();
    assert!(s.accepted.contains(&rm));
    assert!(s.rejected.contains(&backdated));
    assert!(s.rejected.contains(&after));
    assert_eq!(s.members[&x.id()].status, Status::Removed);
}

#[test]
fn mutual_owner_removal_fails_closed() {
    let a = Who::new();
    let b = Who::new();
    let mut t = T::genesis(&a, None);
    let inv = t.invite(&a, Role::Owner, None);
    let jb = t.join(&b, inv, None);
    let ra = t.add(&a, Public::Remove { target: b.id() }, Some(vec![jb]));
    let rb = t.add(&b, Public::Remove { target: a.id() }, Some(vec![jb]));
    let s = t.state();
    assert!(s.accepted.contains(&ra) && s.accepted.contains(&rb));
    assert_eq!(s.role_of(&a.id()), None);
    assert_eq!(s.role_of(&b.id()), None);
}

#[test]
fn capped_invite_invalidates_joined_member() {
    // The D29 hole: an inviter's backdated invite is capped; the invitee's
    // later entries must not be accepted on the strength of a local view.
    let o = Who::new();
    let ad = Who::new();
    let y = Who::new();
    let mut t = T::genesis(&o, None);
    let inv = t.invite(&o, Role::Admin, None);
    let jad = t.join(&ad, inv, None);
    let _rm = t.add(&o, Public::Remove { target: ad.id() }, None);
    let backdated = t.invite(&ad, Role::Writer, Some(vec![jad]));
    let jy = t.join(&y, backdated, Some(vec![backdated]));
    let cy = t.content(&y, Some(vec![jy]));
    let s = t.state();
    assert!(s.rejected.contains(&backdated));
    assert!(s.rejected.contains(&jy));
    assert!(s.rejected.contains(&cy));
}

#[test]
fn regrant_after_lowering() {
    let o = Who::new();
    let x = Who::new();
    let mut t = T::genesis(&o, None);
    let inv = t.invite(&o, Role::Writer, None);
    t.join(&x, inv, None);
    t.add(&o, Public::RoleChange { target: x.id(), role: Role::Reader }, None);
    let while_reader = t.content(&x, None);
    t.add(&o, Public::RoleChange { target: x.id(), role: Role::Writer }, None);
    let after = t.content(&x, None);
    let s = t.state();
    assert!(s.rejected.contains(&while_reader));
    assert!(s.accepted.contains(&after));
}

#[test]
fn revoked_invite_cannot_be_used() {
    let o = Who::new();
    let x = Who::new();
    let mut t = T::genesis(&o, None);
    let inv = t.invite(&o, Role::Writer, None);
    t.add(&o, Public::InviteRevoke { invite: inv }, None);
    let j = t.join(&x, inv, None);
    assert!(t.state().rejected.contains(&j));
}

#[test]
fn invite_revoke_needs_the_rights_to_create_the_invite() {
    // D49: admins revoke invites up to writer, owners any; the invite must be in the revoke's causal past.
    let o = Who::new();
    let a = Who::new();
    let w = Who::new();
    let mut t = T::genesis(&o, None);
    let ia = t.invite(&o, Role::Admin, None);
    let ja = t.join(&a, ia, None);
    let iw = t.invite(&o, Role::Writer, None);
    t.join(&w, iw, None);
    let to_writer = t.invite(&o, Role::Writer, None);
    let to_owner = t.invite(&o, Role::Owner, None);
    let to_reader = t.invite(&o, Role::Reader, None);
    let admin_ok = t.add(&a, Public::InviteRevoke { invite: to_writer }, None);
    let admin_owner = t.add(&a, Public::InviteRevoke { invite: to_owner }, None);
    let by_writer = t.add(&w, Public::InviteRevoke { invite: to_reader }, None);
    let owner_ok = t.add(&o, Public::InviteRevoke { invite: to_owner }, None);
    let not_invite = t.add(&o, Public::InviteRevoke { invite: ja }, None);
    let s = t.state();
    assert!(s.accepted.contains(&admin_ok));
    assert!(s.rejected.contains(&admin_owner));
    assert!(s.rejected.contains(&by_writer));
    assert!(s.accepted.contains(&owner_ok));
    assert!(s.rejected.contains(&not_invite));
    // An invite the revoker had not seen (concurrent) cannot be revoked by that entry.
    let before = t.dag.heads();
    let late = t.invite(&a, Role::Reader, None);
    let blind = t.add(&o, Public::InviteRevoke { invite: late }, Some(before));
    assert!(t.state().rejected.contains(&blind));
}

#[test]
fn revoke_cancels_concurrent_joins_wherever_they_sort() {
    // §9.5 (D49): real Joins have the invite as their only parent, so they sort
    // before a later revoke; the revoke still cancels them unless it saw them.
    let o = Who::new();
    let x = Who::new();
    let y = Who::new();
    let mut t = T::genesis(&o, None);
    let i1 = t.invite(&o, Role::Writer, None);
    let i2 = t.invite(&o, Role::Writer, None);
    t.content(&o, None); // the revoke ends up deeper than the joins
    // Y joins with i2 and the owner sees it before revoking i2: Y stays.
    let jy = t.join(&y, i2, Some(vec![i2]));
    let after_y = t.dag.heads();
    let r2 = t.add(&o, Public::InviteRevoke { invite: i2 }, Some(after_y));
    // X joins with i1 concurrently with its revoke: X is cancelled, and so is what X writes.
    let jx = t.join(&x, i1, Some(vec![i1]));
    let accepted_before = t.state().accepted.contains(&jx);
    let r1 = t.add(&o, Public::InviteRevoke { invite: i1 }, Some(vec![r2]));
    let cx = t.content(&x, Some(vec![jx]));
    let s = t.state();
    assert!(accepted_before, "the join counted until the revoke arrived");
    assert!(t.dag.depth(&jx) < t.dag.depth(&r1), "the join sorts first");
    assert!(s.accepted.contains(&r1) && s.accepted.contains(&r2));
    assert!(s.rejected.contains(&jx) && s.rejected.contains(&cx));
    assert!(s.accepted.contains(&jy));
    assert_eq!(s.role_of(&y.id()), Some(Role::Writer));
    assert_eq!(s.role_of(&x.id()), None);
}

#[test]
fn structural_rejections() {
    let o = Who::new();
    let x = Who::new();
    let mut t = T::genesis(&o, None);
    // A non-member cannot even insert a non-Join seq-0 entry.
    let p = Public::Content { add: vec![], add_list: None, drop: vec![] };
    let h = t.dag.next_header(&x.id(), Kind::Content, &p, t.room, 5, );
    assert!(t.dag.insert(Entry::sign(h, &x.dsa)).is_err());
    // A forged signature is rejected.
    let h = t.dag.next_header(&o.id(), Kind::Content, &p, t.room, 5);
    assert!(t.dag.insert(Entry::sign(h, &x.dsa)).is_err());
    // Entries with missing parents wait in the pending pool.
    let h = t.dag.header_with_parents(&o.id(), Kind::Content, &p, t.room, 5, vec![[9; 32]], 1);
    assert_eq!(t.dag.insert(Entry::sign(h, &o.dsa)).unwrap(), Inserted::Pending);
}

#[test]
fn profile_rules() {
    // §6.9: readers and above may publish their own Profile; it needs a private box.
    let o = Who::new();
    let r = Who::new();
    let rep = Who::new();
    let mut t = T::genesis(&o, None);
    let i1 = t.invite(&o, Role::Reader, None);
    t.join(&r, i1, None);
    let i2 = t.invite(&o, Role::Replica, None);
    t.join(&rep, i2, None);

    let profile = |t: &mut T, who: &Who, sealed: bool| {
        t.clock += 1;
        let parents = t.dag.heads();
        let seq = t.dag.next_seq(&who.id());
        let mut h = t.dag.header_with_parents(&who.id(), Kind::Profile, &Public::Profile, t.room, t.clock, parents, seq);
        if sealed {
            seal_private(&mut h, &t.content_key, &entry::profile_to_value(Some("Name"), None));
        }
        let e = Entry::sign(h, &who.dsa);
        let id = e.id;
        t.dag.insert(e).unwrap();
        id
    };
    let ok_reader = profile(&mut t, &r, true);
    let no_box = profile(&mut t, &r, false);
    let replica = profile(&mut t, &rep, true);
    let s = t.state();
    assert!(s.accepted.contains(&ok_reader));
    assert!(s.rejected.contains(&no_box));
    assert!(s.rejected.contains(&replica));
    assert_eq!(s.profiles, vec![ok_reader]);
    // Profile values are bounded.
    let long = "x".repeat(129);
    assert!(entry::profile_from_value(&entry::profile_to_value(Some(&long), None)).is_err());
}

#[test]
fn room_settings_replace_params_except_max_entry_size() {
    // §6.10: owners only; all parameters are replaced, max_entry_size stays the genesis value.
    let o = Who::new();
    let a = Who::new();
    let mut t = T::genesis(&o, None);
    let i = t.invite(&o, Role::Admin, None);
    t.join(&a, i, None);
    let genesis = t.state().params;
    let changed = RoomParams { retention_days: 7, invite_ttl_days: 3, max_entry_size: 4 * 1_048_576, ..genesis.clone() };
    let by_admin = t.add(&a, Public::RoomSettings(RoomParams { retention_days: 1, ..genesis.clone() }), None);
    let by_owner = t.add(&o, Public::RoomSettings(changed.clone()), None);
    let s = t.state();
    assert!(s.rejected.contains(&by_admin));
    assert!(s.accepted.contains(&by_owner));
    assert_eq!(s.params, RoomParams { max_entry_size: genesis.max_entry_size, ..changed });
}
