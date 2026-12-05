"""Mesh module: region-aware direct transport selection + strictly 1-hop relay fallback."""

from __future__ import annotations

from dataclasses import dataclass

from .control import DirSnapshot, NodeRecord
from .transport import DirectUdpPlugin, FabricBus, TlsCamouflagePlugin, TransportPlugin

_PLUGINS: dict[str, TransportPlugin] = {
    "direct_udp": DirectUdpPlugin(),
    "tls_camouflage": TlsCamouflagePlugin(),
}


@dataclass(frozen=True, slots=True)
class PathPlan:
    peer_id: bytes
    plugin: TransportPlugin
    via_relay: bytes | None = None  # None = Direct; bytes = strictly 1-hop relay NodeId


class MeshEngine:
    def __init__(self, self_record: NodeRecord, bus: FabricBus) -> None:
        self._self = self_record
        self._bus = bus

    def _preferred_plugins(self, peer: NodeRecord) -> tuple[TransportPlugin, ...]:
        same_country = self._self.region.split("-")[0] == peer.region.split("-")[0]
        if same_country:
            return (_PLUGINS["direct_udp"], _PLUGINS["tls_camouflage"])
        return (_PLUGINS["tls_camouflage"], _PLUGINS["direct_udp"])

    def resolve(self, dst_id: bytes, directory: DirSnapshot, allow_relay: bool = True) -> PathPlan | None:
        peer = directory.nodes.get(dst_id)
        if peer is None:
            return None
        # 1. Always prefer direct (0-hop) with region-appropriate transport
        for plugin in self._preferred_plugins(peer):
            if self._bus.can_reach(self._self.node_id, dst_id, plugin.name):
                return PathPlan(peer_id=dst_id, plugin=plugin, via_relay=None)
        # 2. Strictly 1-hop relay fallback only if allowed and direct is unreachable
        if not allow_relay:
            return None
        for candidate in directory.nodes.values():
            if candidate.node_id in (self._self.node_id, dst_id) or not candidate.can_relay:
                continue
            for p_a in self._preferred_plugins(candidate):
                if not self._bus.can_reach(self._self.node_id, candidate.node_id, p_a.name):
                    continue
                if any(self._bus.can_reach(candidate.node_id, dst_id, p) for p in _PLUGINS):
                    return PathPlan(peer_id=dst_id, plugin=p_a, via_relay=candidate.node_id)
        return None
