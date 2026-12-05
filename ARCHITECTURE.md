# eigen-net Architecture Specification

> Core principle: **Make Illegal States Unrepresentable** — eliminate routing loops, double-TUN conflicts, and multi-hop exit detours by construction rather than defensive patches.

## 1. First Principles

Stacking separate overlay VPNs, rule-based proxies, and anti-censorship tunnels splits one networking problem into three competing control planes. `eigen-net` unifies them around three rules:

- **One identity primitive**: Every peer is a 32-byte X25519 public key (`NodeId`).
- **One forwarding target**: Every packet entering the single TUN interface resolves to `DirectNative`, `Mesh(NodeId)`, or `Exit(NodeId, ExitTarget)`.
- **Opt-in capture (`final: direct`)**: Unmatched traffic remains on the OS native routing table with zero bytes entering TUN.

## 2. Six Orthogonal Modules

```text
               +------------------+     Policy/Dir Snapshot     +------------------+
               |     control      | --------------------------> |      router      |
               | (roster/policy)  |                             | (pure FIB/FakeIP)|
               +--------+---------+                             +--------+---------+
                        | TrustSnapshot                                  | RouteSnapshot
                        v                                                v
+---------------+  Handshake/Keys  +------------------+  AssignPath  +------------------+
|    crypto     | <--------------> |       mesh       | -----------> |    dataplane     |
| (Noise/AEAD)  |                  | (probe/1-hop)    |              | (sessions/exit)  |
+-------+-------+                  +--------+---------+              +--------+---------+
        | SessionKeys                       | Dial / Probe                    | Opaque Frames
        +-----------------------------------+---------------------------------+
                                            v
                                   +------------------+
                                   |    transport     | <--> Underlay Socket
                                   | (UDP/TLS plugin) |
                                   +------------------+
```

- **`wire`**: Fixed 12-byte direct data header (`ver_type + rx_idx + tx_seq`) and strict 1-hop relay framing.
- **`crypto`**: 1-RTT Noise-IK-style handshake bound to `network_id`, monotonic timestamp replay guard, ChaCha20-Poly1305 AEAD, and sliding anti-replay window.
- **`router`**: Pure-function classifier with `PeerVIP -> Mesh`, FakeIP lease table for domain exits, longest-prefix CIDR exits (rejecting `/0`), and `Decision::DirectNative` fallback.
- **`transport`**: Pluggable byte pipe selecting `DirectUdp` for same-region links and `TlsCamouflage` for cross-region links.
- **`mesh`**: Direct-first path table with bounded failure fallback to 1-hop blind relay and automatic probe-based recovery back to direct.
- **`dataplane`**: Multi-session slot dispatch, isolated exit flow tables, and zero-trust exit ACLs rejecting loopback, link-local, and cloud metadata endpoints (including IPv4-mapped IPv6).

## 3. Verification Strategy

- **Phase 0 (Python Sans-IO Reference)**: Validates multi-node mesh, bidirectional Any-to-Any Direct Exit, fail-closed unreachability, transport hot-switching without re-handshake, and 1-hop blind relay fallback.
- **Phase 1 (Rust Production Kernel)**: Compiles to a ~546 KB stripped single binary with zero C/OpenSSL dependencies, validated by unit tests, loopback UDP/TLS end-to-end benchmarks, and cross-region two-node direct-exit tests.
