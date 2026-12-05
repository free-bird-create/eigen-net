"""Transport module: pluggable opaque byte pipes (DirectUdp / TlsCamouflage).

Transports never inspect keys or routing; they only frame and move opaque bytes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Protocol


class TransportPlugin(Protocol):
    name: str
    def wrap(self, payload: bytes) -> bytes: ...
    def unwrap(self, wire: bytes) -> bytes: ...


class DirectUdpPlugin:
    """Domestic / LAN ultra-fast direct datagram transport (zero framing overhead)."""
    name = "direct_udp"

    def wrap(self, payload: bytes) -> bytes:
        return payload

    def unwrap(self, wire: bytes) -> bytes:
        return wire


class TlsCamouflagePlugin:
    """Cross-border TLS 1.3 Application Data record wrapper (0x17 0x03 0x03 <u16be>)."""
    name = "tls_camouflage"
    _HDR = struct.Struct("!BBBH")

    def wrap(self, payload: bytes) -> bytes:
        return self._HDR.pack(0x17, 0x03, 0x03, len(payload)) + payload

    def unwrap(self, wire: bytes) -> bytes:
        if len(wire) < 5 or wire[0] != 0x17 or wire[1:3] != b"\x03\x03":
            raise ValueError("invalid TLS camouflage record")
        _, _, _, n = self._HDR.unpack_from(wire, 0)
        if len(wire) != 5 + n:
            raise ValueError("TLS camouflage length mismatch")
        return wire[5:]


@dataclass(frozen=True, slots=True)
class WireTrace:
    src: bytes
    dst: bytes
    plugin: str
    wire_len: int


class FabricBus:
    """Deterministic in-memory network fabric for multi-node & fault-injection tests."""

    def __init__(self) -> None:
        self._handlers: dict[bytes, Callable[[bytes, bytes, str], None]] = {}
        self._blocked: set[tuple[bytes, bytes, str]] = set()  # (src, dst, plugin or '*')
        self.traces: list[WireTrace] = []

    def register(self, node_id: bytes, on_recv: Callable[[bytes, bytes, str], None]) -> None:
        self._handlers[node_id] = on_recv

    def block_link(self, a: bytes, b: bytes, plugin: str = "*") -> None:
        self._blocked.add((a, b, plugin))
        self._blocked.add((b, a, plugin))

    def unblock_link(self, a: bytes, b: bytes, plugin: str = "*") -> None:
        self._blocked.discard((a, b, plugin))
        self._blocked.discard((b, a, plugin))

    def can_reach(self, src: bytes, dst: bytes, plugin: str) -> bool:
        return (
            dst in self._handlers
            and (src, dst, "*") not in self._blocked
            and (src, dst, plugin) not in self._blocked
        )

    def send(self, src: bytes, dst: bytes, plugin: TransportPlugin, payload: bytes) -> bool:
        if not self.can_reach(src, dst, plugin.name):
            return False
        wire = plugin.wrap(payload)
        self.traces.append(WireTrace(src=src, dst=dst, plugin=plugin.name, wire_len=len(wire)))
        self._handlers[dst](src, plugin.unwrap(wire), plugin.name)
        return True
