"""Router module: immutable FibSnapshot + pure-function classification + FakeIP split-horizon.

No ProxyChain type exists: every captured packet maps to either MeshRoute(NodeId)
or ExitRoute(NodeId, target). Unmatched traffic returns DirectNative (final: direct).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Union

IPAddr = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass(frozen=True, slots=True)
class DirectNative:
    pass


@dataclass(frozen=True, slots=True)
class MeshRoute:
    node_id: bytes


@dataclass(frozen=True, slots=True)
class ExitRoute:
    node_id: bytes
    target_host: str
    target_port: int


Decision = Union[DirectNative, MeshRoute, ExitRoute]
DIRECT_NATIVE = DirectNative()


@dataclass(frozen=True, slots=True)
class FibSnapshot:
    generation: int
    mesh_vips: dict[str, bytes]                      # vip_str -> NodeId
    exit_cidrs: tuple[tuple[IPNet, bytes], ...]      # longest-prefix first
    domain_exits: tuple[tuple[str, bytes], ...]      # longest-suffix first
    fakeip_leases: dict[str, tuple[str, bytes]]      # fake_ip -> (domain, NodeId)


def classify(dst_ip: str, dst_port: int, snap: FibSnapshot) -> Decision:
    """Pure hot-path classifier: zero mutation, zero locks."""
    if dst_ip in snap.mesh_vips:
        return MeshRoute(snap.mesh_vips[dst_ip])
    if dst_ip in snap.fakeip_leases:
        domain, exit_node = snap.fakeip_leases[dst_ip]
        return ExitRoute(exit_node, domain, dst_port)
    addr = ipaddress.ip_address(dst_ip)
    for net, exit_node in snap.exit_cidrs:
        if addr.version == net.version and addr in net:
            return ExitRoute(exit_node, dst_ip, dst_port)
    return DIRECT_NATIVE


class Router:
    def __init__(self, fakeip_cidr: str = "198.18.0.0/15") -> None:
        self._pool = ipaddress.ip_network(fakeip_cidr)
        self._next_host = int(self._pool.network_address) + 1
        self._generation = 0
        self._mesh_vips: dict[str, bytes] = {}
        self._exit_cidrs: list[tuple[IPNet, bytes]] = []
        self._domain_exits: list[tuple[str, bytes]] = []
        self._domain_to_fakeip: dict[str, str] = {}
        self._fakeip_leases: dict[str, tuple[str, bytes]] = {}

    def compile(
        self,
        mesh_vips: dict[str, bytes],
        exit_cidrs: list[tuple[str, bytes]],
        domain_exits: list[tuple[str, bytes]],
    ) -> FibSnapshot:
        self._generation += 1
        self._mesh_vips = dict(mesh_vips)
        self._exit_cidrs = sorted(
            [(ipaddress.ip_network(c, strict=False), nid) for c, nid in exit_cidrs],
            key=lambda x: x[0].prefixlen,
            reverse=True,
        )
        self._domain_exits = sorted(
            [(d.lower().lstrip("."), nid) for d, nid in domain_exits],
            key=lambda x: len(x[0]),
            reverse=True,
        )
        return self.snapshot()

    def resolve_dns(self, domain: str) -> tuple[str | None, FibSnapshot]:
        """Return (FakeIP, updated snapshot) if domain matches an exit rule; else (None, snap)."""
        norm = domain.lower().rstrip(".")
        matched_node: bytes | None = None
        for suffix, nid in self._domain_exits:
            if norm == suffix or norm.endswith("." + suffix):
                matched_node = nid
                break
        if matched_node is None:
            return None, self.snapshot()
        if norm not in self._domain_to_fakeip:
            fake_ip = str(ipaddress.ip_address(self._next_host))
            self._next_host += 1
            self._domain_to_fakeip[norm] = fake_ip
            self._fakeip_leases[fake_ip] = (norm, matched_node)
            self._generation += 1
        return self._domain_to_fakeip[norm], self.snapshot()

    def snapshot(self) -> FibSnapshot:
        return FibSnapshot(
            generation=self._generation,
            mesh_vips=dict(self._mesh_vips),
            exit_cidrs=tuple(self._exit_cidrs),
            domain_exits=tuple(self._domain_exits),
            fakeip_leases=dict(self._fakeip_leases),
        )
