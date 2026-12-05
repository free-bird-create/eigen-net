"""Control module: single-writer node directory, capabilities, and revocation."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class NodeRecord:
    node_id: bytes
    name: str
    region: str        # e.g. 'cn-edu', 'cn-home', 'jp-tokyo'
    vip: str           # Mesh virtual IP, e.g. '100.64.0.1'
    can_exit: bool = True
    can_relay: bool = False


@dataclass(frozen=True, slots=True)
class DirSnapshot:
    generation: int
    nodes: dict[bytes, NodeRecord]


class ControlPlane:
    def __init__(self) -> None:
        self._generation = 0
        self._nodes: dict[bytes, NodeRecord] = {}

    def enroll(self, record: NodeRecord) -> DirSnapshot:
        self._generation += 1
        self._nodes[record.node_id] = record
        return self.snapshot()

    def revoke(self, node_id: bytes) -> DirSnapshot:
        self._generation += 1
        self._nodes.pop(node_id, None)
        return self.snapshot()

    def snapshot(self) -> DirSnapshot:
        return DirSnapshot(generation=self._generation, nodes=dict(self._nodes))
