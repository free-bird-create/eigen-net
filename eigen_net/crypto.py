"""Crypto module: X25519 1-RTT mutual-auth handshake + ChaCha20-Poly1305 AEAD + replay window.

Single-writer owner of identity private key and session keys.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .wire import FrameType, decode_data_header, encode_data_header

_HS_INIT_STRUCT = struct.Struct("!I32s32s")  # (0x11<<24|init_idx), eph_pub, init_static_pub
_HS_RESP_STRUCT = struct.Struct("!II32s")   # (0x12<<24|init_idx), resp_idx, eph_pub


def _pub_bytes(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _derive_keys(shared: bytes, is_initiator: bool) -> tuple[ChaCha20Poly1305, ChaCha20Poly1305]:
    raw = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=b"eigen-net-v1").derive(shared)
    k_init, k_resp = ChaCha20Poly1305(raw[:32]), ChaCha20Poly1305(raw[32:])
    return (k_init, k_resp) if is_initiator else (k_resp, k_init)


def _nonce(seq: int) -> bytes:
    return b"\x00\x00\x00\x00" + struct.pack("!Q", seq)


@dataclass(slots=True)
class ReplayWindow:
    top: int = 0
    mask: int = 0

    def check(self, seq: int) -> bool:
        if seq == 0:
            return False
        if seq > self.top:
            return True
        diff = self.top - seq
        return diff < 64 and not (self.mask & (1 << diff))

    def accept(self, seq: int) -> None:
        if seq > self.top:
            shift = seq - self.top
            self.mask = ((self.mask << shift) | 1) & ((1 << 64) - 1) if shift < 64 else 1
            self.top = seq
        else:
            self.mask |= 1 << (self.top - seq)


@dataclass(slots=True)
class Session:
    peer_id: bytes
    local_idx: int
    remote_idx: int
    tx_aead: ChaCha20Poly1305
    rx_aead: ChaCha20Poly1305
    tx_seq: int = 0
    replay: ReplayWindow = field(default_factory=ReplayWindow)


class CryptoEngine:
    def __init__(self, static_priv: X25519PrivateKey | None = None) -> None:
        self._priv = static_priv or X25519PrivateKey.generate()
        self.node_id: bytes = _pub_bytes(self._priv)
        self._next_idx = 1
        self._pending: dict[int, tuple[bytes, X25519PrivateKey]] = {}
        self._by_peer: dict[bytes, Session] = {}
        self._by_idx: dict[int, Session] = {}

    def _alloc_idx(self) -> int:
        idx = self._next_idx
        self._next_idx = (self._next_idx % ((1 << 24) - 1)) + 1
        return idx

    def initiate(self, peer_id: bytes) -> bytes:
        init_idx = self._alloc_idx()
        eph = X25519PrivateKey.generate()
        self._pending[init_idx] = (peer_id, eph)
        word = (FrameType.HS_INIT << 24) | init_idx
        return _HS_INIT_STRUCT.pack(word, _pub_bytes(eph), self.node_id)

    def respond(self, hs_init: bytes) -> tuple[bytes, bytes]:
        if len(hs_init) != _HS_INIT_STRUCT.size or hs_init[0] != FrameType.HS_INIT:
            raise ValueError("invalid HS_INIT")
        word, peer_eph_b, peer_id = _HS_INIT_STRUCT.unpack(hs_init)
        init_idx = word & 0xFFFFFF
        resp_idx = self._alloc_idx()
        eph = X25519PrivateKey.generate()
        shared = (
            eph.exchange(X25519PublicKey.from_public_bytes(peer_eph_b))
            + self._priv.exchange(X25519PublicKey.from_public_bytes(peer_id))
        )
        tx, rx = _derive_keys(shared, is_initiator=False)
        sess = Session(peer_id=peer_id, local_idx=resp_idx, remote_idx=init_idx, tx_aead=tx, rx_aead=rx)
        self._by_peer[peer_id] = sess
        self._by_idx[resp_idx] = sess
        resp_word = (FrameType.HS_RESP << 24) | init_idx
        return _HS_RESP_STRUCT.pack(resp_word, resp_idx, _pub_bytes(eph)), peer_id

    def finish(self, hs_resp: bytes) -> bytes:
        if len(hs_resp) != _HS_RESP_STRUCT.size or hs_resp[0] != FrameType.HS_RESP:
            raise ValueError("invalid HS_RESP")
        word, resp_idx, peer_eph_b = _HS_RESP_STRUCT.unpack(hs_resp)
        init_idx = word & 0xFFFFFF
        peer_id, eph = self._pending.pop(init_idx)
        shared = (
            eph.exchange(X25519PublicKey.from_public_bytes(peer_eph_b))
            + self._priv.exchange(X25519PublicKey.from_public_bytes(peer_id))
        )
        tx, rx = _derive_keys(shared, is_initiator=True)
        sess = Session(peer_id=peer_id, local_idx=init_idx, remote_idx=resp_idx, tx_aead=tx, rx_aead=rx)
        self._by_peer[peer_id] = sess
        self._by_idx[init_idx] = sess
        return peer_id

    def has_session(self, peer_id: bytes) -> bool:
        return peer_id in self._by_peer

    def seal(self, peer_id: bytes, plaintext: bytes) -> bytes:
        sess = self._by_peer[peer_id]
        sess.tx_seq += 1
        hdr = encode_data_header(sess.remote_idx, sess.tx_seq)
        ct = sess.tx_aead.encrypt(_nonce(sess.tx_seq), plaintext, hdr)
        return hdr + ct

    def open(self, frame: bytes) -> tuple[bytes, bytes]:
        rx_idx, tx_seq = decode_data_header(frame)
        sess = self._by_idx.get(rx_idx)
        if sess is None or not sess.replay.check(tx_seq):
            raise ValueError("unknown session or replayed sequence")
        pt = sess.rx_aead.decrypt(_nonce(tx_seq), frame[12:], frame[:12])
        sess.replay.accept(tx_seq)
        return sess.peer_id, pt
