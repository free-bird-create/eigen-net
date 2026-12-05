# eigen-net

A minimal, single-binary **Unified Mesh & Any-to-Any Direct Exit Network Kernel** written in Rust (with a Sans-IO Python reference implementation for differential verification).

Instead of stacking separate VPNs, mesh overlays, and proxy routers (which fight over TUN interfaces, routing tables, and mobile VPN slots), `eigen-net` collapses L3 peer-to-peer mesh networking, selective exit routing, and pluggable cross-region transports into **one unified kernel**.

## Design Philosophy: Make Illegal States Unrepresentable

Rather than layering defensive runtime checks on top of conflicting tools, `eigen-net` enforces four structural invariants at the type and wire-protocol level:

1. **Single-TUN & `final: direct` by Default** — Unmatched traffic never enters the TUN interface (`Decision::DirectNative`), eliminating misproxied domestic/LAN traffic and double-TUN routing conflicts.
2. **Any-to-Any Direct Exit (`Decision::Exit(NodeId, ExitTarget)`)** — There is no `ProxyChain` type and no virtual next-hop. Any node can borrow any authorized peer as a direct exit without `A -> C -> B` detours; unreachable targets fail closed.
3. **Strict 1-Hop Blind Relay (`Frame::Relay`)** — Wire decoding structurally forbids nested relay frames (`NestedRelayForbidden`). Relays forward opaque encrypted `DATA_DIRECT` payloads without decrypting them.
4. **Orthogonal Identity, Session, and Transport** — `NodeId` (32-byte X25519 public key), Noise-style AEAD `Session`, and physical `Transport` (`DirectUdp` / `TlsCamouflage`) are decoupled. Switching transport or falling back to 1-hop relay preserves active encrypted sessions.

## Repository Layout

```text
eigen-net/
├── ARCHITECTURE.md          # Protocol & six-module architecture specification
├── rust/                    # Production Rust kernel (~546 KB stripped release binary)
│   ├── Cargo.toml
│   └── src/
│       ├── wire.rs          # 12B fixed-header binary framing & strict 1-hop relay guard
│       ├── crypto.rs        # 1-RTT Noise-IK-style handshake, ChaCha20-Poly1305, replay window
│       ├── router.rs        # Pure-function FIB, FakeIP lease table, final: direct
│       ├── transport.rs     # Region-aware transport selection (DirectUdp / TlsCamouflage)
│       ├── mesh.rs          # Direct path probing, 1-hop relay fallback & automatic recovery
│       ├── dataplane.rs     # Multi-session dispatch, exit ACLs (blocks loopback/cloud metadata)
│       └── main.rs          # CLI (pubkey / server / bench) & integration test suite
├── eigen_net/               # Phase 0 Sans-IO Python reference kernel
└── tests/                   # Multi-node Python integration tests
```

## Wire Protocol Summary

| Frame | Byte | Size / Overhead | Role |
|---|---|---|---|
| `HS_INIT` | `0x11` | 108 B fixed | 1-RTT handshake init with encrypted static `NodeId` & monotonic timestamp guard |
| `HS_RESP` | `0x12` | 55 B fixed | 1-RTT handshake response deriving directional AEAD session keys |
| `DATA_DIRECT` | `0x13` | 12 B header + 16 B tag | End-to-end ChaCha20-Poly1305 encrypted mesh/exit/control frame |
| `DATA_RELAY` | `0x14` | 36 B wrapper | Strictly 1-hop blind relay (nesting `0x14` inside `0x14` is a wire error) |

## Quick Start

### Rust Kernel

```bash
cd rust
cargo test --release
cargo build --release
# Binary: target/release/eigen-net (~546 KB stripped)
```

Run a two-node encrypted tunnel & direct-exit benchmark locally:

```bash
# Derive peer public key from a 32-byte hex seed
SERVER_SEED=1111111111111111111111111111111111111111111111111111111111111111
CLIENT_SEED=2222222222222222222222222222222222222222222222222222222222222222
SERVER_PUB=$(./target/release/eigen-net pubkey --seed "$SERVER_SEED")

# Start exit/mesh server (supports --mode udp or --mode tls)
./target/release/eigen-net server --bind 127.0.0.1:47901 --mode tls --seed "$SERVER_SEED"

# Benchmark handshake, RTT, encrypted throughput, and direct exit
./target/release/eigen-net bench \
  --peer 127.0.0.1:47901 --mode tls \
  --seed "$CLIENT_SEED" --peer-pub "$SERVER_PUB" \
  --kb 128 --exit-host api.ipify.org:80 --exit-path /
```

### Python Reference Kernel

```bash
python3 -m unittest discover -s tests -v
```

## Security Properties

- **Zero-trust exit ACLs**: Denies loopback (`127.0.0.0/8`, `::1`), link-local, cloud metadata (`169.254.169.254`, including IPv4-mapped IPv6 `::ffff:169.254.169.254`), and unauthorized peers (`--allow-peer`).
- **Replay protection**: Monotonic timestamp guard on `HS_INIT` + sliding anti-replay window on `DATA_DIRECT`.
- **Zero external C/OpenSSL dependencies**: Pure Rust cryptography (`x25519-dalek`, `chacha20poly1305`, `sha2`).

## License

MIT
