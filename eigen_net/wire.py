"""Minimalist wire protocol codec (12B DATA_DIRECT header, 5B inner payload header).

Illegal states are unrepresentable: unknown frame types and nested DATA_RELAY
are rejected structurally at the codec boundary.
"""

from __future__ import annotations

import struct
from enum import IntEnum


class FrameType(IntEnum):
    HS_INIT = 0x11
    HS_RESP = 0x12
    DATA_DIRECT = 0x13
    DATA_RELAY = 0x14


class PayloadKind(IntEnum):
    MESH_IP = 0x01
    EXIT_OPEN = 0x02
    EXIT_DATA = 0x03
    EXIT_CLOSE = 0x04
    CONTROL = 0x05
    KEEPALIVE = 0x06


_U24_MAX = (1 << 24) - 1
_DATA_HDR = struct.Struct("!IQ")  # (ver_type<<24 | rx_idx), tx_seq
_PAYLOAD_HDR = struct.Struct("!BI")  # kind, flow_id
_EXIT_OPEN_HDR = struct.Struct("!BBHB")  # proto, atyp, port, addr_len


def encode_data_header(rx_idx: int, tx_seq: int) -> bytes:
    if not (0 <= rx_idx <= _U24_MAX):
        raise ValueError("rx_idx out of u24 range")
    word = (FrameType.DATA_DIRECT << 24) | rx_idx
    return _DATA_HDR.pack(word, tx_seq)


def decode_data_header(buf: bytes) -> tuple[int, int]:
    if len(buf) < 12 or buf[0] != FrameType.DATA_DIRECT:
        raise ValueError("invalid DATA_DIRECT header")
    word, tx_seq = _DATA_HDR.unpack_from(buf, 0)
    return word & _U24_MAX, tx_seq


def encode_relay(relay_rx_idx: int, dst_node_id: bytes, inner: bytes) -> bytes:
    if not (0 <= relay_rx_idx <= _U24_MAX) or len(dst_node_id) != 32:
        raise ValueError("invalid relay header fields")
    if not inner or inner[0] == FrameType.DATA_RELAY:
        raise ValueError("nested DATA_RELAY is structurally forbidden")
    word = (FrameType.DATA_RELAY << 24) | relay_rx_idx
    return struct.pack("!I", word) + dst_node_id + inner


def decode_relay(buf: bytes) -> tuple[int, bytes, bytes]:
    if len(buf) <= 36 or buf[0] != FrameType.DATA_RELAY:
        raise ValueError("invalid DATA_RELAY frame")
    (word,) = struct.unpack_from("!I", buf, 0)
    dst_node_id = buf[4:36]
    inner = buf[36:]
    if inner[0] == FrameType.DATA_RELAY:
        raise ValueError("nested DATA_RELAY is structurally forbidden")
    return word & _U24_MAX, dst_node_id, inner


def encode_payload(kind: PayloadKind, flow_id: int, body: bytes) -> bytes:
    return _PAYLOAD_HDR.pack(int(kind), flow_id) + body


def decode_payload(buf: bytes) -> tuple[PayloadKind, int, bytes]:
    if len(buf) < 5:
        raise ValueError("truncated payload")
    kind_raw, flow_id = _PAYLOAD_HDR.unpack_from(buf, 0)
    return PayloadKind(kind_raw), flow_id, buf[5:]


def encode_exit_open(proto: int, atyp: int, port: int, addr: bytes) -> bytes:
    return _EXIT_OPEN_HDR.pack(proto, atyp, port, len(addr)) + addr


def decode_exit_open(body: bytes) -> tuple[int, int, int, bytes]:
    if len(body) < 5:
        raise ValueError("truncated EXIT_OPEN")
    proto, atyp, port, addr_len = _EXIT_OPEN_HDR.unpack_from(body, 0)
    if len(body) != 5 + addr_len:
        raise ValueError("EXIT_OPEN length mismatch")
    return proto, atyp, port, body[5:]
