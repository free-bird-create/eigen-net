use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::wire::{DirectFrame, HsInit, HsResp, NodeId, Payload, SlotIdx, WireError};

const PROTOCOL_LABEL: &[u8] = b"Noise_IK_25519_ChaChaPoly_SHA256_eigen-v1";
pub const DEFAULT_NETWORK_ID: [u8; 32] = *b"eigen-net-prod-v1-default-net-id";

#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    AeadFailed,
    Replay,
    SlotMismatch,
    SeqExhausted,
    Wire(WireError),
}

pub struct Identity {
    secret: StaticSecret,
    public: NodeId,
}

impl Identity {
    #[cfg(test)]
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = NodeId(PublicKey::from(&secret).to_bytes());
        Self { secret, public }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let secret = StaticSecret::from(seed);
        let public = NodeId(PublicKey::from(&secret).to_bytes());
        Self { secret, public }
    }

    pub fn node_id(&self) -> NodeId {
        self.public
    }
}

fn kdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let k1: [u8; 32] = Sha256::new()
        .chain_update(ck)
        .chain_update(ikm)
        .chain_update([0x01])
        .finalize()
        .into();
    let k2: [u8; 32] = Sha256::new()
        .chain_update(ck)
        .chain_update(ikm)
        .chain_update(k1)
        .chain_update([0x02])
        .finalize()
        .into();
    (k1, k2)
}

fn mix_hash(h: &[u8; 32], data: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(h).chain_update(data).finalize().into()
}

fn nonce_from_seq(seq: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    *Nonce::from_slice(&n)
}

#[derive(Default)]
pub struct HandshakeGuard {
    last_ts: HashMap<NodeId, u64>,
}

impl HandshakeGuard {
    pub fn check_and_record(&mut self, peer: NodeId, ts: u64) -> bool {
        match self.last_ts.get(&peer) {
            Some(&prev) if ts <= prev => false,
            _ => {
                self.last_ts.insert(peer, ts);
                true
            }
        }
    }
}

pub struct InitiatorState {
    peer: NodeId,
    init_idx: SlotIdx,
    eph_secret: StaticSecret,
    ck: [u8; 32],
    h: [u8; 32],
}

pub fn initiate(
    local: &Identity,
    peer: NodeId,
    init_idx: SlotIdx,
    network_id: &[u8; 32],
) -> (HsInit, InitiatorState) {
    let ck0: [u8; 32] = Sha256::digest(PROTOCOL_LABEL).into();
    let h = mix_hash(&ck0, network_id);
    let h = mix_hash(&h, &peer.0);

    let eph_secret = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph_secret).to_bytes();
    let h = mix_hash(&h, &eph_pub);

    let peer_pk = PublicKey::from(peer.0);
    let (ck, k1) = kdf2(&ck0, eph_secret.diffie_hellman(&peer_pk).as_bytes());
    let cipher1 = ChaCha20Poly1305::new(&k1.into());
    let enc_static: [u8; 48] = cipher1
        .encrypt(&nonce_from_seq(0), AeadPayload { msg: &local.public.0, aad: &h })
        .unwrap()
        .try_into()
        .unwrap();
    let h = mix_hash(&h, &enc_static);

    let (ck, k2) = kdf2(&ck, local.secret.diffie_hellman(&peer_pk).as_bytes());
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let cipher2 = ChaCha20Poly1305::new(&k2.into());
    let enc_ts: [u8; 24] = cipher2
        .encrypt(&nonce_from_seq(0), AeadPayload { msg: &ts.to_be_bytes(), aad: &h })
        .unwrap()
        .try_into()
        .unwrap();
    let h = mix_hash(&h, &enc_ts);

    let msg = HsInit { init_idx, eph_pub, enc_static, enc_ts };
    let state = InitiatorState { peer, init_idx, eph_secret, ck, h };
    (msg, state)
}

pub fn respond(
    local: &Identity,
    msg: &HsInit,
    resp_idx: SlotIdx,
    network_id: &[u8; 32],
    guard: &mut HandshakeGuard,
) -> Result<(HsResp, Session), CryptoError> {
    let ck0: [u8; 32] = Sha256::digest(PROTOCOL_LABEL).into();
    let h = mix_hash(&ck0, network_id);
    let h = mix_hash(&h, &local.public.0);
    let h = mix_hash(&h, &msg.eph_pub);

    let init_eph = PublicKey::from(msg.eph_pub);
    let (ck, k1) = kdf2(&ck0, local.secret.diffie_hellman(&init_eph).as_bytes());
    let cipher1 = ChaCha20Poly1305::new(&k1.into());
    let peer_bytes = cipher1
        .decrypt(&nonce_from_seq(0), AeadPayload { msg: &msg.enc_static, aad: &h })
        .map_err(|_| CryptoError::AeadFailed)?;
    let peer = NodeId(peer_bytes.try_into().map_err(|_| CryptoError::AeadFailed)?);
    let h = mix_hash(&h, &msg.enc_static);

    let peer_pk = PublicKey::from(peer.0);
    let (ck, k2) = kdf2(&ck, local.secret.diffie_hellman(&peer_pk).as_bytes());
    let cipher2 = ChaCha20Poly1305::new(&k2.into());
    let ts_bytes = cipher2
        .decrypt(&nonce_from_seq(0), AeadPayload { msg: &msg.enc_ts, aad: &h })
        .map_err(|_| CryptoError::AeadFailed)?;
    let ts = u64::from_be_bytes(ts_bytes.try_into().map_err(|_| CryptoError::AeadFailed)?);
    if !guard.check_and_record(peer, ts) {
        return Err(CryptoError::Replay);
    }
    let h = mix_hash(&h, &msg.enc_ts);

    let eph_secret = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph_secret).to_bytes();
    let h = mix_hash(&h, &eph_pub);

    let (ck, _) = kdf2(&ck, eph_secret.diffie_hellman(&init_eph).as_bytes());
    let (ck, k3) = kdf2(&ck, eph_secret.diffie_hellman(&peer_pk).as_bytes());
    let cipher3 = ChaCha20Poly1305::new(&k3.into());
    let tag: [u8; 16] = cipher3
        .encrypt(&nonce_from_seq(0), AeadPayload { msg: &[], aad: &h })
        .unwrap()
        .try_into()
        .unwrap();

    let (k_i2r, k_r2i) = kdf2(&ck, b"transport");
    let resp = HsResp { init_idx: msg.init_idx, resp_idx, eph_pub, tag };
    let session = Session::new(peer, msg.init_idx, resp_idx, k_r2i, k_i2r);
    Ok((resp, session))
}

pub fn finalize(local: &Identity, state: InitiatorState, resp: &HsResp) -> Result<Session, CryptoError> {
    if resp.init_idx != state.init_idx {
        return Err(CryptoError::SlotMismatch);
    }
    let h = mix_hash(&state.h, &resp.eph_pub);
    let resp_eph = PublicKey::from(resp.eph_pub);
    let (ck, _) = kdf2(&state.ck, state.eph_secret.diffie_hellman(&resp_eph).as_bytes());
    let (ck, k3) = kdf2(&ck, local.secret.diffie_hellman(&resp_eph).as_bytes());

    let cipher3 = ChaCha20Poly1305::new(&k3.into());
    cipher3
        .decrypt(&nonce_from_seq(0), AeadPayload { msg: &resp.tag, aad: &h })
        .map_err(|_| CryptoError::AeadFailed)?;

    let (k_i2r, k_r2i) = kdf2(&ck, b"transport");
    Ok(Session::new(state.peer, resp.resp_idx, state.init_idx, k_i2r, k_r2i))
}

struct ReplayWindow {
    max_seq: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow {
    const fn new() -> Self {
        Self { max_seq: 0, bitmap: 0, initialized: false }
    }

    fn check(&self, seq: u64) -> bool {
        if !self.initialized || seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        diff < 64 && (self.bitmap & (1u64 << diff)) == 0
    }

    fn accept(&mut self, seq: u64) {
        if !self.initialized {
            self.max_seq = seq;
            self.bitmap = 1;
            self.initialized = true;
        } else if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.bitmap = if shift >= 64 { 1 } else { (self.bitmap << shift) | 1 };
            self.max_seq = seq;
        } else {
            self.bitmap |= 1u64 << (self.max_seq - seq);
        }
    }
}

pub struct Session {
    pub peer: NodeId,
    pub tx_idx: SlotIdx,
    pub rx_idx: SlotIdx,
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    tx_seq: u64,
    replay: ReplayWindow,
}

impl Session {
    fn new(peer: NodeId, tx_idx: SlotIdx, rx_idx: SlotIdx, tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self {
            peer,
            tx_idx,
            rx_idx,
            tx_cipher: ChaCha20Poly1305::new(&tx_key.into()),
            rx_cipher: ChaCha20Poly1305::new(&rx_key.into()),
            tx_seq: 0,
            replay: ReplayWindow::new(),
        }
    }

    pub fn seal(&mut self, payload: &Payload) -> Result<DirectFrame, CryptoError> {
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.checked_add(1).ok_or(CryptoError::SeqExhausted)?;
        let mut frame = DirectFrame { rx_idx: self.tx_idx, tx_seq: seq, ciphertext: Vec::new() };
        let aad = frame.header();
        let pt = payload.encode().map_err(CryptoError::Wire)?;
        frame.ciphertext = self
            .tx_cipher
            .encrypt(&nonce_from_seq(seq), AeadPayload { msg: &pt, aad: &aad })
            .map_err(|_| CryptoError::AeadFailed)?;
        Ok(frame)
    }

    pub fn open(&mut self, frame: &DirectFrame) -> Result<Payload, CryptoError> {
        if frame.rx_idx != self.rx_idx {
            return Err(CryptoError::SlotMismatch);
        }
        if !self.replay.check(frame.tx_seq) {
            return Err(CryptoError::Replay);
        }
        let aad = frame.header();
        let pt = self
            .rx_cipher
            .decrypt(&nonce_from_seq(frame.tx_seq), AeadPayload { msg: &frame.ciphertext, aad: &aad })
            .map_err(|_| CryptoError::AeadFailed)?;
        self.replay.accept(frame.tx_seq);
        Payload::decode(&pt).map_err(CryptoError::Wire)
    }
}
