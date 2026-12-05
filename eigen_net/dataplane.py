"""Dataplane module: single LinearTun per node, zero-lock FibSnapshot lookup, Mesh + Any-to-Any Direct Exit."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .control import DirSnapshot, NodeRecord
from .crypto import CryptoEngine
from .mesh import MeshEngine, PathPlan
from .router import DirectNative, ExitRoute, FibSnapshot, MeshRoute, classify
from .transport import FabricBus
from .wire import (
    FrameType,
    PayloadKind,
    decode_exit_open,
    decode_payload,
    decode_relay,
    encode_exit_open,
    encode_payload,
    encode_relay,
)


@dataclass(slots=True)
class LinearTun:
    """Single-instance TUN representation per node (prevents multi-TUN conflict by construction)."""
    name: str
    rx_packets: list[bytes] = field(default_factory=list)


class EigenNode:
    """Unified single-process node wiring the 6 black-box modules without shared mutable state."""

    def __init__(
        self,
        name: str,
        region: str,
        vip: str,
        bus: FabricBus,
        *,  # keyword-only capabilities
        can_exit: bool = True,
        can_relay: bool = False,
        exit_handler: Callable[[str, int, bytes], bytes] | None = None,
    ) -> None:
        self.crypto = CryptoEngine()
        self.record = NodeRecord(
            node_id=self.crypto.node_id,
            name=name,
            region=region,
            vip=vip,
            can_exit=can_exit,
            can_relay=can_relay,
        )
        self.tun = LinearTun(name=f"eigen-{name}")
        self._bus = bus
        self.mesh = MeshEngine(self.record, bus)
        self._dir: DirSnapshot = DirSnapshot(0, {self.record.node_id: self.record})
        self._fib: FibSnapshot = FibSnapshot(0, {}, (), (), {})
        self._exit_handler = exit_handler or (lambda host, port, data: f"EXIT@{name}->{host}:{port}".encode() + data)
        self._next_flow = 1
        self._exit_targets: dict[tuple[bytes, int], tuple[str, int]] = {}
        self.exit_responses: dict[int, bytes] = {}
        self._bus.register(self.record.node_id, self._on_wire)

    def apply_snapshots(self, directory: DirSnapshot, fib: FibSnapshot) -> None:
        self._dir = directory
        self._fib = fib

    def _ensure_session(self, peer_id: bytes, plan: PathPlan) -> None:
        if self.crypto.has_session(peer_id):
            return
        hs_init = self.crypto.initiate(peer_id)
        self._send_frame(peer_id, hs_init, plan)

    def _send_frame(self, dst_id: bytes, frame: bytes, plan: PathPlan) -> bool:
        if plan.via_relay is None:
            return self._bus.send(self.record.node_id, dst_id, plan.plugin, frame)
        relay_frame = encode_relay(1, dst_id, frame)
        return self._bus.send(self.record.node_id, plan.via_relay, plan.plugin, relay_frame)

    def ingest_tun(self, dst_ip: str, dst_port: int, payload: bytes, *, allow_exit_relay: bool = False) -> str:
        """Handle a packet from the single TUN.

        Returns: 'NATIVE_BYPASS' | 'MESH_SENT' | 'EXIT_SENT' | 'UNREACHABLE'.
        """
        decision = classify(dst_ip, dst_port, self._fib)
        if isinstance(decision, DirectNative):
            return "NATIVE_BYPASS"

        if isinstance(decision, MeshRoute):
            plan = self.mesh.resolve(decision.node_id, self._dir, allow_relay=True)
            if plan is None:
                return "UNREACHABLE"
            self._ensure_session(decision.node_id, plan)
            frame = self.crypto.seal(decision.node_id, encode_payload(PayloadKind.MESH_IP, 0, payload))
            return "MESH_SENT" if self._send_frame(decision.node_id, frame, plan) else "UNREACHABLE"

        # ExitRoute: Any-to-Any Direct Exit (default direct-only, never A->C->B)
        plan = self.mesh.resolve(decision.node_id, self._dir, allow_relay=allow_exit_relay)
        if plan is None:
            return "UNREACHABLE"
        self._ensure_session(decision.node_id, plan)
        flow_id = self._next_flow
        self._next_flow += 1
        open_body = encode_exit_open(6, 2, decision.target_port, decision.target_host.encode())
        f_open = self.crypto.seal(decision.node_id, encode_payload(PayloadKind.EXIT_OPEN, flow_id, open_body))
        f_data = self.crypto.seal(decision.node_id, encode_payload(PayloadKind.EXIT_DATA, flow_id, payload))
        ok = self._send_frame(decision.node_id, f_open, plan) and self._send_frame(decision.node_id, f_data, plan)
        return "EXIT_SENT" if ok else "UNREACHABLE"

    def _on_wire(self, sender_id: bytes, frame: bytes, _plugin_name: str) -> None:
        ftype = frame[0]
        if ftype == FrameType.DATA_RELAY:
            if not self.record.can_relay:
                return
            _, dst_node_id, inner = decode_relay(frame)
            plan = self.mesh.resolve(dst_node_id, self._dir, allow_relay=False)
            if plan is not None:
                self._bus.send(self.record.node_id, dst_node_id, plan.plugin, inner)
            return

        if ftype == FrameType.HS_INIT:
            resp, peer_id = self.crypto.respond(frame)
            plan = self.mesh.resolve(peer_id, self._dir, allow_relay=True)
            if plan is not None:
                self._send_frame(peer_id, resp, plan)
            return

        if ftype == FrameType.HS_RESP:
            self.crypto.finish(frame)
            return

        if ftype == FrameType.DATA_DIRECT:
            peer_id, pt = self.crypto.open(frame)
            kind, flow_id, body = decode_payload(pt)
            if kind == PayloadKind.MESH_IP:
                self.tun.rx_packets.append(body)
            elif kind == PayloadKind.EXIT_OPEN:
                if not self.record.can_exit:
                    return
                _, _, port, host_b = decode_exit_open(body)
                self._exit_targets[(peer_id, flow_id)] = (host_b.decode(), port)
            elif kind == PayloadKind.EXIT_DATA:
                target = self._exit_targets.pop((peer_id, flow_id), None)
                if target is not None:
                    resp_data = self._exit_handler(target[0], target[1], body)
                    plan = self.mesh.resolve(peer_id, self._dir, allow_relay=True)
                    if plan is not None:
                        reply = self.crypto.seal(peer_id, encode_payload(PayloadKind.EXIT_DATA, flow_id, resp_data))
                        self._send_frame(peer_id, reply, plan)
                else:
                    self.exit_responses[flow_id] = body
