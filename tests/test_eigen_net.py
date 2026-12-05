"""Unit and multi-node integration tests for eigen-net Phase 0 reference kernel."""

from __future__ import annotations

import unittest

from eigen_net.control import ControlPlane
from eigen_net.crypto import CryptoEngine
from eigen_net.dataplane import EigenNode
from eigen_net.router import Router
from eigen_net.transport import FabricBus
from eigen_net.wire import (
    FrameType,
    PayloadKind,
    decode_data_header,
    decode_payload,
    decode_relay,
    encode_data_header,
    encode_payload,
    encode_relay,
)


class TestWireAndCrypto(unittest.TestCase):
    def test_wire_data_and_nested_relay_forbidden(self) -> None:
        hdr = encode_data_header(rx_idx=42, tx_seq=99)
        self.assertEqual(len(hdr), 12)
        self.assertEqual(decode_data_header(hdr), (42, 99))

        inner = hdr + b"ciphertext"
        dst = b"\x01" * 32
        relay = encode_relay(7, dst, inner)
        self.assertEqual(decode_relay(relay), (7, dst, inner))

        # Structurally impossible to nest DATA_RELAY inside DATA_RELAY
        with self.assertRaises(ValueError):
            encode_relay(8, dst, relay)

    def test_crypto_handshake_aead_and_replay_rejection(self) -> None:
        a, b = CryptoEngine(), CryptoEngine()
        hs_init = a.initiate(b.node_id)
        hs_resp, peer_a = b.respond(hs_init)
        self.assertEqual(peer_a, a.node_id)
        peer_b = a.finish(hs_resp)
        self.assertEqual(peer_b, b.node_id)

        frame = a.seal(b.node_id, encode_payload(PayloadKind.MESH_IP, 0, b"hello-mesh"))
        sender, pt = b.open(frame)
        self.assertEqual(sender, a.node_id)
        self.assertEqual(decode_payload(pt), (PayloadKind.MESH_IP, 0, b"hello-mesh"))

        # Replay of exact same frame must be rejected
        with self.assertRaises(ValueError):
            b.open(frame)

        # Tampered ciphertext must be rejected
        tampered = frame[:-1] + bytes([frame[-1] ^ 0xFF])
        with self.assertRaises(Exception):
            b.open(tampered)


class TestMultiNodeMeshAndDirectExit(unittest.TestCase):
    def setUp(self) -> None:
        self.bus = FabricBus()
        self.ctl = ControlPlane()
        self.laptop = EigenNode("laptop", "cn-home", "100.64.0.1", self.bus, can_exit=True)
        self.edge = EigenNode("edge", "cn-edu", "100.64.0.2", self.bus, can_exit=True)
        self.cloud = EigenNode("cloud", "jp-tokyo", "100.64.0.3", self.bus, can_exit=True, can_relay=True)

        for n in (self.laptop, self.edge, self.cloud):
            self.ctl.enroll(n.record)
        self.dir_snap = self.ctl.snapshot()

        vips = {n.record.vip: n.record.node_id for n in (self.laptop, self.edge, self.cloud)}

        self.laptop_router = Router()
        laptop_fib = self.laptop_router.compile(
            mesh_vips=vips,
            exit_cidrs=[("10.88.0.0/16", self.edge.record.node_id)],
            domain_exits=[
                ("campus.example", self.edge.record.node_id),
                ("google.com", self.cloud.record.node_id),
            ],
        )
        self.laptop.apply_snapshots(self.dir_snap, laptop_fib)

        self.edge_router = Router()
        self.edge.apply_snapshots(self.dir_snap, self.edge_router.compile(vips, [], []))

        self.cloud_router = Router()
        cloud_fib = self.cloud_router.compile(
            mesh_vips=vips,
            exit_cidrs=[("10.88.0.0/16", self.edge.record.node_id)],
            domain_exits=[],
        )
        self.cloud.apply_snapshots(self.dir_snap, cloud_fib)

    def test_final_direct_zero_misproxying(self) -> None:
        fake_ip, fib = self.laptop_router.resolve_dns("direct.example")
        self.assertIsNone(fake_ip)
        self.laptop.apply_snapshots(self.dir_snap, fib)
        self.bus.traces.clear()
        res = self.laptop.ingest_tun("114.114.114.114", 443, b"domestic")
        self.assertEqual(res, "NATIVE_BYPASS")
        self.assertEqual(len(self.bus.traces), 0)

    def test_region_aware_direct_mesh(self) -> None:
        # Same-region <-> Same-region uses direct_udp
        self.bus.traces.clear()
        self.assertEqual(self.laptop.ingest_tun("100.64.0.2", 0, b"ping-edge"), "MESH_SENT")
        self.assertEqual(self.edge.tun.rx_packets, [b"ping-edge"])
        self.assertTrue(all(t.plugin == "direct_udp" for t in self.bus.traces))
        self.assertFalse(any(t.dst == self.cloud.record.node_id for t in self.bus.traces))

        # Cross-region uses tls_camouflage
        self.bus.traces.clear()
        self.assertEqual(self.edge.ingest_tun("100.64.0.3", 0, b"ping-cloud"), "MESH_SENT")
        self.assertEqual(self.cloud.tun.rx_packets, [b"ping-cloud"])
        self.assertTrue(all(t.plugin == "tls_camouflage" for t in self.bus.traces))

    def test_any_to_any_direct_exit_zero_detour(self) -> None:
        # 1. Laptop borrows Edge for campus domain (direct, never touches cloud)
        fake_edu, fib = self.laptop_router.resolve_dns("lib.campus.example")
        self.assertIsNotNone(fake_edu)
        self.laptop.apply_snapshots(self.dir_snap, fib)
        self.bus.traces.clear()
        self.assertEqual(self.laptop.ingest_tun(fake_edu, 443, b":GET /"), "EXIT_SENT")
        self.assertEqual(self.laptop.exit_responses[1], b"EXIT@edge->lib.campus.example:443:GET /")
        self.assertFalse(any(t.dst == self.cloud.record.node_id for t in self.bus.traces))

        # 2. Laptop borrows Cloud for overseas domain (direct tls_camouflage, never touches edge)
        fake_gg, fib = self.laptop_router.resolve_dns("www.google.com")
        self.assertIsNotNone(fake_gg)
        self.laptop.apply_snapshots(self.dir_snap, fib)
        self.bus.traces.clear()
        self.assertEqual(self.laptop.ingest_tun(fake_gg, 443, b":Q"), "EXIT_SENT")
        self.assertEqual(self.laptop.exit_responses[2], b"EXIT@cloud->www.google.com:443:Q")
        self.assertFalse(any(t.dst == self.edge.record.node_id for t in self.bus.traces))
        self.assertTrue(all(t.plugin == "tls_camouflage" for t in self.bus.traces))

        # 3. Cloud borrows Edge in reverse for private CIDR
        self.bus.traces.clear()
        self.assertEqual(self.cloud.ingest_tun("10.88.1.5", 80, b":EDU"), "EXIT_SENT")
        self.assertEqual(self.cloud.exit_responses[1], b"EXIT@edge->10.88.1.5:80:EDU")

    def test_exit_fail_closed_when_target_unreachable(self) -> None:
        self.bus.block_link(self.laptop.record.node_id, self.edge.record.node_id, "*")
        # Direct-only exit must fail closed rather than detouring through cloud
        self.assertEqual(self.laptop.ingest_tun("10.88.1.5", 80, b"x"), "UNREACHABLE")

    def test_transport_hot_switch_and_1hop_relay_fallback(self) -> None:
        # Establish session over direct_udp
        self.assertEqual(self.laptop.ingest_tun("100.64.0.2", 0, b"m1"), "MESH_SENT")
        # Block direct_udp -> hot-switches to tls_camouflage without re-handshake
        self.bus.block_link(self.laptop.record.node_id, self.edge.record.node_id, "direct_udp")
        self.bus.traces.clear()
        self.assertEqual(self.laptop.ingest_tun("100.64.0.2", 0, b"m2"), "MESH_SENT")
        self.assertEqual(len(self.bus.traces), 1)  # 1 data frame, 0 handshake frames
        self.assertEqual(self.bus.traces[0].plugin, "tls_camouflage")

        # Block all direct links -> 1-hop blind relay via cloud
        self.bus.block_link(self.laptop.record.node_id, self.edge.record.node_id, "*")
        self.bus.traces.clear()
        self.assertEqual(self.laptop.ingest_tun("100.64.0.2", 0, b"m3"), "MESH_SENT")
        self.assertEqual(self.edge.tun.rx_packets[-1], b"m3")
        self.assertEqual([t.dst for t in self.bus.traces], [self.cloud.record.node_id, self.edge.record.node_id])


if __name__ == "__main__":
    unittest.main()
