//! Cohort secure channel (spec §10.3, §11.2): handshake state machines and
//! the record layer. No I/O: callers move the message bytes.
//!
//! ```text
//! I → R  Init    { v, ek, nonce_i, tag }
//! R → I  Accept  { ct, nonce_r, sealed_r }
//! I → R  Finish  { sealed_i }
//! ```
//!
//! Signature verification needs room state (who is an active member, with
//! which key), so the handshake returns a [`PeerClaim`] that the caller checks.

use crate::cbor::{self, b, u, MapBuilder, MapView};
use crate::crypto::{self, ctx, KemKey, SigningKey};
use crate::error::{Error, Result};
use crate::types::{Id32, MemberId};

pub const VERSION: u64 = 1;
/// Maximum record plaintext (§11.2): 4 MiB + 1 KiB.
pub const MAX_RECORD: usize = 4 * 1024 * 1024 + 1024;
const ZERO_NONCE: [u8; 24] = [0; 24];

pub mod kdf_ctx {
    pub const TAG: &str = "cohort/1 session-tag";
    pub const TH: &str = "cohort/1 session-th";
    pub const SECRET: &str = "cohort/1 session-secret";
    pub const AUTH_R: &str = "cohort/1 session-auth-r";
    pub const AUTH_I: &str = "cohort/1 session-auth-i";
    pub const APP: &str = "cohort/1 session-app";
    pub const STREAM_O: &str = "cohort/1 stream-o";
    pub const STREAM_A: &str = "cohort/1 stream-a";
    pub const SESSION_ID: &str = "cohort/1 session-id";
}

/// Reject codes (Appendix A.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectCode {
    NotAMember = 1,
    BadAuth = 2,
    UnsupportedVersion = 3,
    UnknownInvite = 4,
    InviteConsumed = 5,
    InviteExpired = 6,
    JoinNotCommitted = 7,
}

pub fn reject_msg(code: RejectCode) -> Vec<u8> {
    cbor::encode(&MapBuilder::new().put(0, u(3)).put(1, u(code as u64)).build())
}

/// Parse a reject message, if `bytes` is one.
pub fn parse_reject(bytes: &[u8]) -> Option<u64> {
    let v = cbor::decode(bytes).ok()?;
    let m = MapView::new(&v, &[0, 1]).ok()?;
    (m.u64(0).ok()? == 3).then(|| m.u64(1).ok()).flatten()
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn th(parts: &[&[u8]]) -> [u8; 32] {
    crypto::kdf(kdf_ctx::TH, &cat(parts))
}

/// `tag = MAC(KDF("cohort/1 session-tag", swarm_key), ek ‖ nonce_i)`
pub fn init_tag(swarm_key: &[u8; 32], ek: &[u8], nonce_i: &[u8; 32]) -> [u8; 32] {
    crypto::mac(&crypto::kdf(kdf_ctx::TAG, swarm_key), &cat(&[ek, nonce_i]))
}

fn signed_msg(room_id: &Id32, role: u8, th: &[u8; 32]) -> Vec<u8> {
    cat(&[room_id, &[role], th])
}

fn auth_to_bytes(member_id: &MemberId, sig: &[u8], join: Option<&[u8]>) -> Vec<u8> {
    cbor::encode(&MapBuilder::new().put(0, b(member_id)).put(1, b(sig)).opt(2, join.map(b)).build())
}

fn auth_from_bytes(pt: &[u8]) -> Result<(MemberId, Vec<u8>, Option<Vec<u8>>)> {
    let v = cbor::decode(pt)?;
    let m = MapView::new(&v, &[0, 1, 2])?;
    let sig = m.bytes(1)?.to_vec();
    if sig.len() != crypto::DSA_SIG_LEN {
        return Err(Error::decode("bad session signature length"));
    }
    Ok((m.fixed(0)?, sig, m.get(2).map(cbor::as_bytes).transpose()?.map(<[u8]>::to_vec)))
}

/// What the peer claimed in its sealed authentication. The caller decides
/// whether `member_id` is acceptable and with which key to [`verify`](Self::verify).
#[derive(Clone, Debug)]
pub struct PeerClaim {
    pub member_id: MemberId,
    pub sig: Vec<u8>,
    /// The exact message the peer signed (`room_id ‖ role ‖ TH`).
    pub signed: Vec<u8>,
    /// A `Join` entry (enrolling initiators only).
    pub join: Option<Vec<u8>>,
}

impl PeerClaim {
    /// Verify against the member's *current* key (which differs from the
    /// enrollment key after a `KeyUpdate`, so `member_id` is not re-derived here).
    pub fn verify(&self, dsa_pk: &[u8]) -> bool {
        crypto::verify(dsa_pk, &self.signed, ctx::SESSION, &self.sig)
    }
}

/// Established session: derives per-stream record ciphers.
#[derive(Clone)]
pub struct Session {
    app: [u8; 32],
    initiator: bool,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("initiator", &self.initiator).finish_non_exhaustive()
    }
}

impl Session {
    /// Record ciphers `(send, recv)` for a stream with nonce `s`. `opener` is
    /// whether this side opened the stream. The session stream uses `s = 0³²`
    /// and is opened by the initiator ([`Session::session_stream`]).
    pub fn stream(&self, s: &[u8; 32], opener: bool) -> (RecordCipher, RecordCipher) {
        let ikm = cat(&[&self.app, s]);
        let ko = RecordCipher::new(crypto::kdf(kdf_ctx::STREAM_O, &ikm));
        let ka = RecordCipher::new(crypto::kdf(kdf_ctx::STREAM_A, &ikm));
        if opener {
            (ko, ka)
        } else {
            (ka, ko)
        }
    }

    pub fn session_stream(&self) -> (RecordCipher, RecordCipher) {
        self.stream(&[0; 32], self.initiator)
    }

    /// Session identifier sent in the clear at the start of each data stream
    /// (§11.2): `KDF("cohort/1 session-id", A)[..16]`.
    pub fn id(&self) -> [u8; 16] {
        crypto::kdf(kdf_ctx::SESSION_ID, &self.app)[..16].try_into().unwrap()
    }

    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    #[doc(hidden)]
    pub fn app_secret(&self) -> &[u8; 32] {
        &self.app
    }
}

/// One direction of a stream: XChaCha20-Poly1305 with nonce `0¹⁶ ‖ u64be(seq)`.
pub struct RecordCipher {
    key: [u8; 32],
    seq: u64,
}

impl RecordCipher {
    fn new(key: [u8; 32]) -> Self {
        RecordCipher { key, seq: 0 }
    }
    fn nonce(&mut self) -> Result<[u8; 24]> {
        let mut n = [0u8; 24];
        n[16..].copy_from_slice(&self.seq.to_be_bytes());
        self.seq = self.seq.checked_add(1).ok_or_else(|| Error::invalid("record sequence exhausted"))?;
        Ok(n)
    }
    pub fn seal(&mut self, pt: &[u8]) -> Result<Vec<u8>> {
        if pt.len() > MAX_RECORD {
            return Err(Error::invalid("record too large"));
        }
        let n = self.nonce()?;
        Ok(crypto::aead_seal(&self.key, &n, pt, &[]))
    }
    pub fn open(&mut self, ct: &[u8]) -> Result<Vec<u8>> {
        if ct.len() > MAX_RECORD + 16 {
            return Err(Error::invalid("record too large"));
        }
        let n = self.nonce()?;
        crypto::aead_open(&self.key, &n, ct, &[])
    }
    #[doc(hidden)]
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }
}

// ------------------------------------------------------------ initiator

pub struct Initiator {
    kem: KemKey,
    th1: [u8; 32],
    swarm_key: [u8; 32],
}

impl Initiator {
    /// Start a handshake. Returns the `Init` message bytes.
    pub fn start(swarm_key: &[u8; 32]) -> (Vec<u8>, Initiator) {
        Self::start_with(swarm_key, KemKey::generate(), crypto::random())
    }

    #[doc(hidden)]
    pub fn start_with(swarm_key: &[u8; 32], kem: KemKey, nonce_i: [u8; 32]) -> (Vec<u8>, Initiator) {
        let ek = kem.encapsulation_key().to_vec();
        let tag = init_tag(swarm_key, &ek, &nonce_i);
        let init = cbor::encode(
            &MapBuilder::new().put(0, u(0)).put(1, u(VERSION)).put(2, b(&ek)).put(3, b(&nonce_i)).put(4, b(&tag)).build(),
        );
        let th1 = th(&[&init]);
        (init, Initiator { kem, th1, swarm_key: *swarm_key })
    }

    /// Process `Accept`; produce `Finish`. The responder's claim must be
    /// checked by the caller (possibly later: provisional mode, §10.3).
    pub fn finish(
        self,
        accept: &[u8],
        room_id: &Id32,
        signer: &SigningKey,
        member_id: &MemberId,
        join: Option<&[u8]>,
    ) -> Result<(Vec<u8>, PeerClaim, Session)> {
        self.finish_inner(accept, room_id, member_id, join, |m| signer.sign(m, ctx::SESSION))
    }

    #[doc(hidden)]
    pub fn finish_deterministic(
        self,
        accept: &[u8],
        room_id: &Id32,
        signer: &SigningKey,
        member_id: &MemberId,
    ) -> Result<(Vec<u8>, PeerClaim, Session)> {
        self.finish_inner(accept, room_id, member_id, None, |m| signer.sign_deterministic(m, ctx::SESSION))
    }

    fn finish_inner(
        self,
        accept: &[u8],
        room_id: &Id32,
        member_id: &MemberId,
        join: Option<&[u8]>,
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Result<(Vec<u8>, PeerClaim, Session)> {
        if let Some(code) = parse_reject(accept) {
            return Err(Error::invalid(format!("session rejected (code {code})")));
        }
        let v = cbor::decode(accept)?;
        let m = MapView::new(&v, &[0, 1, 2, 3])?;
        if m.u64(0)? != 1 {
            return Err(Error::decode("expected accept"));
        }
        let ct = m.bytes(1)?;
        let nonce_r: [u8; 32] = m.fixed(2)?;
        let sealed_r = m.bytes(3)?;
        let ss = self.kem.decapsulate(ct)?;
        let th2 = th(&[&self.th1, ct, &nonce_r]);
        let s = crypto::kdf(kdf_ctx::SECRET, &cat(&[&ss, &self.swarm_key, &th2]));
        let k_r = crypto::kdf(kdf_ctx::AUTH_R, &s);
        let k_i = crypto::kdf(kdf_ctx::AUTH_I, &s);
        let pt = crypto::aead_open(&k_r, &ZERO_NONCE, sealed_r, &th2)?;
        let (peer_id, peer_sig, peer_join) = auth_from_bytes(&pt)?;
        if peer_join.is_some() {
            return Err(Error::decode("responder must not present a join"));
        }
        let claim = PeerClaim { member_id: peer_id, sig: peer_sig, signed: signed_msg(room_id, 0x02, &th2), join: None };

        let th3 = th(&[&th2, sealed_r]);
        let sig_i = sign(&signed_msg(room_id, 0x01, &th3));
        let sealed_i = crypto::aead_seal(&k_i, &ZERO_NONCE, &auth_to_bytes(member_id, &sig_i, join), &th3);
        let finish = cbor::encode(&MapBuilder::new().put(0, u(2)).put(1, b(&sealed_i)).build());
        let th4 = th(&[&th3, &sealed_i]);
        let app = crypto::kdf(kdf_ctx::APP, &cat(&[&s, &th4]));
        Ok((finish, claim, Session { app, initiator: true }))
    }
}

// ------------------------------------------------------------ responder

pub struct Responder {
    th3: [u8; 32],
    k_i: [u8; 32],
    s: [u8; 32],
    room_id: Id32,
    /// Index into the swarm keys passed to [`Responder::accept`] that matched.
    pub swarm_key_index: usize,
}

/// Result of [`Responder::accept`].
pub enum AcceptOutcome {
    /// Send the `Accept` bytes and wait for `Finish`.
    Accept(Vec<u8>, Responder),
    /// The tag matched no swarm key: close the stream without answering.
    Silent,
    /// Send this reject and close.
    Reject(Vec<u8>),
}

impl Responder {
    /// Process `Init`. `swarm_keys` are the current and grace-period keys.
    pub fn accept(
        init: &[u8],
        swarm_keys: &[[u8; 32]],
        room_id: &Id32,
        signer: &SigningKey,
        member_id: &MemberId,
    ) -> Result<AcceptOutcome> {
        Self::accept_inner(init, swarm_keys, room_id, member_id, crypto::random(), None, |m| signer.sign(m, ctx::SESSION))
    }

    #[doc(hidden)]
    pub fn accept_deterministic(
        init: &[u8],
        swarm_keys: &[[u8; 32]],
        room_id: &Id32,
        signer: &SigningKey,
        member_id: &MemberId,
        nonce_r: [u8; 32],
        encaps_m: [u8; 32],
    ) -> Result<AcceptOutcome> {
        Self::accept_inner(init, swarm_keys, room_id, member_id, nonce_r, Some(encaps_m), |m| {
            signer.sign_deterministic(m, ctx::SESSION)
        })
    }

    fn accept_inner(
        init: &[u8],
        swarm_keys: &[[u8; 32]],
        room_id: &Id32,
        member_id: &MemberId,
        nonce_r: [u8; 32],
        encaps_m: Option<[u8; 32]>,
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Result<AcceptOutcome> {
        let v = cbor::decode(init)?;
        let m = MapView::new(&v, &[0, 1, 2, 3, 4])?;
        if m.u64(0)? != 0 {
            return Err(Error::decode("expected init"));
        }
        let ek = m.bytes(2)?;
        let nonce_i: [u8; 32] = m.fixed(3)?;
        let tag: [u8; 32] = m.fixed(4)?;
        if ek.len() != crypto::KEM_EK_LEN {
            return Err(Error::decode("bad ephemeral key length"));
        }
        // Constant-time enough: tags are MACs over attacker-chosen input; a
        // timing leak would only reveal which epoch matched.
        let Some(idx) = swarm_keys.iter().position(|k| init_tag(k, ek, &nonce_i) == tag) else {
            return Ok(AcceptOutcome::Silent);
        };
        if m.u64(1)? != VERSION {
            return Ok(AcceptOutcome::Reject(reject_msg(RejectCode::UnsupportedVersion)));
        }
        let swarm_key = swarm_keys[idx];
        let (ct, ss) = match encaps_m {
            Some(mm) => crypto::encapsulate_with(ek, &mm)?,
            None => crypto::encapsulate(ek)?,
        };
        let th1 = th(&[init]);
        let th2 = th(&[&th1, &ct, &nonce_r]);
        let s = crypto::kdf(kdf_ctx::SECRET, &cat(&[&ss, &swarm_key, &th2]));
        let k_r = crypto::kdf(kdf_ctx::AUTH_R, &s);
        let k_i = crypto::kdf(kdf_ctx::AUTH_I, &s);
        let sig_r = sign(&signed_msg(room_id, 0x02, &th2));
        let sealed_r = crypto::aead_seal(&k_r, &ZERO_NONCE, &auth_to_bytes(member_id, &sig_r, None), &th2);
        let accept =
            cbor::encode(&MapBuilder::new().put(0, u(1)).put(1, b(&ct)).put(2, b(&nonce_r)).put(3, b(&sealed_r)).build());
        let th3 = th(&[&th2, &sealed_r]);
        Ok(AcceptOutcome::Accept(accept, Responder { th3, k_i, s, room_id: *room_id, swarm_key_index: idx }))
    }

    /// Process `Finish`. The caller must verify the claim before serving anything.
    pub fn finish(self, finish: &[u8]) -> Result<(PeerClaim, Session)> {
        let v = cbor::decode(finish)?;
        let m = MapView::new(&v, &[0, 1])?;
        if m.u64(0)? != 2 {
            return Err(Error::decode("expected finish"));
        }
        let sealed_i = m.bytes(1)?;
        let pt = crypto::aead_open(&self.k_i, &ZERO_NONCE, sealed_i, &self.th3)?;
        let (peer_id, sig, join) = auth_from_bytes(&pt)?;
        let claim = PeerClaim { member_id: peer_id, sig, signed: signed_msg(&self.room_id, 0x01, &self.th3), join };
        let th4 = th(&[&self.th3, sealed_i]);
        let app = crypto::kdf(kdf_ctx::APP, &cat(&[&self.s, &th4]));
        Ok((claim, Session { app, initiator: false }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (SigningKey, SigningKey) {
        (SigningKey::from_seed([1; 32]), SigningKey::from_seed([2; 32]))
    }

    #[test]
    fn handshake_and_records() {
        let (a, r) = pair();
        let room = [9u8; 32];
        let swarm = [5u8; 32];
        let (init, ini) = Initiator::start(&swarm);
        let AcceptOutcome::Accept(accept, resp) =
            Responder::accept(&init, &[[0; 32], swarm], &room, &r, &r.member_id()).unwrap()
        else {
            panic!("expected accept")
        };
        assert_eq!(resp.swarm_key_index, 1);
        let (finish, claim_r, si) = ini.finish(&accept, &room, &a, &a.member_id(), None).unwrap();
        assert_eq!(claim_r.member_id, r.member_id());
        assert!(claim_r.verify(r.public_key()));
        assert!(!claim_r.verify(a.public_key()));
        let (claim_i, sr) = resp.finish(&finish).unwrap();
        assert_eq!(claim_i.member_id, a.member_id());
        assert!(claim_i.verify(a.public_key()));
        assert_eq!(si.app_secret(), sr.app_secret());

        // Session stream, both directions, several records.
        let (mut is, mut ir) = si.session_stream();
        let (mut rs, mut rr) = sr.session_stream();
        for i in 0..3u8 {
            let c = is.seal(&[i; 10]).unwrap();
            assert_eq!(rr.open(&c).unwrap(), vec![i; 10]);
            let c = rs.seal(&[i + 100; 5]).unwrap();
            assert_eq!(ir.open(&c).unwrap(), vec![i + 100; 5]);
        }
        // Replay / reorder fails.
        let c1 = is.seal(b"x").unwrap();
        let c2 = is.seal(b"y").unwrap();
        assert!(rr.open(&c2).is_err());
        let _ = c1;

        // Data stream opened by the responder.
        let s = [7u8; 32];
        let (mut o_send, _) = sr.stream(&s, true);
        let (_, mut a_recv) = si.stream(&s, false);
        let c = o_send.seal(b"data").unwrap();
        assert_eq!(a_recv.open(&c).unwrap(), b"data");
        // Different stream nonce, different keys.
        let (_, mut wrong) = si.stream(&[8u8; 32], false);
        assert!(wrong.open(&c).is_err());
    }

    fn seq<const N: usize>(start: u8) -> [u8; N] {
        std::array::from_fn(|i| start.wrapping_add(i as u8))
    }
    fn hx(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Spec Appendix B.11, generated independently by tools/gen-vectors.
    #[test]
    fn vector_b11() {
        let swarm: [u8; 32] = seq(0x10);
        let room: [u8; 32] = seq(0xc0);
        let i_sk = SigningKey::from_seed(seq(0x00));
        let r_sk = SigningKey::from_seed(seq(0x20));
        let (init, ini) = Initiator::start_with(&swarm, KemKey::from_seed(seq(0xa0)), seq(0xb0));
        assert_eq!(hx(&crypto::h(&init)), "ab681612f8b584841464f9e093b1e4b49c59f0a6fadbe632933a752e4de131ca");
        let AcceptOutcome::Accept(accept, resp) =
            Responder::accept_deterministic(&init, &[swarm], &room, &r_sk, &r_sk.member_id(), seq(0xd0), seq(0x95)).unwrap()
        else {
            panic!()
        };
        assert_eq!(hx(&crypto::h(&accept)), "6439f6ad9b8cf6737b4c581d6687b9f87f5066d9fdcecbbfe80ebb21dcc0c92f");
        let (finish, claim_r, si) = ini.finish_deterministic(&accept, &room, &i_sk, &i_sk.member_id()).unwrap();
        assert_eq!(hx(&crypto::h(&finish)), "5d7f2e025f9aa65d151792fd0a98b762467fa473daa7a86147d32d27bb6859c6");
        assert!(claim_r.verify(r_sk.public_key()));
        let (claim_i, sr) = resp.finish(&finish).unwrap();
        assert!(claim_i.verify(i_sk.public_key()));
        assert_eq!(hx(si.app_secret()), "07dbca89fb142b88189ba2a68603ea5a65adb9bab260f432f607e2843de49d3c");
        assert_eq!(hx(&si.id()), "a0360f3318c49279ca9ee647acd48e5c");
        let (mut is, _) = si.session_stream();
        let (mut rs, _) = sr.session_stream();
        assert_eq!(hx(is.key()), "18615bff35b4781e458b8c3f6a9f4460cc96a9a07d03f1b823697209f73cf333");
        assert_eq!(hx(&is.seal(b"hello").unwrap()), "f2c2c3e2a0ca7f16018df3bbc4c98976036b3f9a0c");
        assert_eq!(hx(&is.seal(b"world").unwrap()), "5868116e4a9b13fd16c82bc2be44c0334f70147329");
        assert_eq!(hx(&rs.seal(b"hi").unwrap()), "9458ce9bc7b04347928ed1bd7230ba0ee11d");
    }

    #[test]
    fn wrong_swarm_key_is_silent() {
        let (_, r) = pair();
        let (init, _) = Initiator::start(&[5u8; 32]);
        assert!(matches!(
            Responder::accept(&init, &[[6u8; 32]], &[9; 32], &r, &r.member_id()).unwrap(),
            AcceptOutcome::Silent
        ));
    }

    #[test]
    fn tampering_breaks_handshake() {
        let (a, r) = pair();
        let room = [9u8; 32];
        let swarm = [5u8; 32];
        let (init, ini) = Initiator::start(&swarm);
        let AcceptOutcome::Accept(mut accept, _) = Responder::accept(&init, &[swarm], &room, &r, &r.member_id()).unwrap() else {
            panic!()
        };
        let n = accept.len();
        accept[n - 5] ^= 1; // inside sealed_r
        assert!(ini.finish(&accept, &room, &a, &a.member_id(), None).is_err());

        // A different room id in the initiator's view fails verification of R.
        let (init, ini) = Initiator::start(&swarm);
        let AcceptOutcome::Accept(accept, resp) = Responder::accept(&init, &[swarm], &room, &r, &r.member_id()).unwrap() else {
            panic!()
        };
        let (finish, claim_r, _) = ini.finish(&accept, &[8; 32], &a, &a.member_id(), None).unwrap();
        assert!(!claim_r.verify(r.public_key()));
        let (claim_i, _) = resp.finish(&finish).unwrap();
        assert!(!claim_i.verify(a.public_key()), "signed a different room id");
    }

    #[test]
    fn join_is_carried() {
        let (a, r) = pair();
        let (init, ini) = Initiator::start(&[5; 32]);
        let AcceptOutcome::Accept(accept, resp) = Responder::accept(&init, &[[5; 32]], &[9; 32], &r, &r.member_id()).unwrap() else {
            panic!()
        };
        let (finish, _, _) = ini.finish(&accept, &[9; 32], &a, &a.member_id(), Some(b"join-bytes")).unwrap();
        let (claim, _) = resp.finish(&finish).unwrap();
        assert_eq!(claim.join.as_deref(), Some(&b"join-bytes"[..]));
    }
}
