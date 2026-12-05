mod crypto;
mod dataplane;
mod mesh;
mod router;
mod transport;
mod wire;

use std::collections::HashSet;
use std::env;
use std::net::SocketAddr;

use crate::crypto::Identity;
use crate::dataplane::{bench_tls, bench_udp, serve_tls, serve_udp};
use crate::wire::{ExitTarget, NodeId};

fn parse_hex32(s: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect();
    bytes.try_into().expect("32-byte hex")
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("pubkey") => {
            let seed = parse_hex32(&arg_val(&args, "--seed").expect("--seed"));
            println!("{}", to_hex(&Identity::from_seed(seed).node_id().0));
        }
        Some("server") => {
            let bind: SocketAddr = arg_val(&args, "--bind").expect("--bind").parse().unwrap();
            let mode = arg_val(&args, "--mode").unwrap_or_else(|| "udp".into());
            let seed = parse_hex32(&arg_val(&args, "--seed").expect("--seed"));
            let allow_loopback = args.iter().any(|a| a == "--allow-loopback");
            let authorized = arg_val(&args, "--allow-peer").map(|h| {
                let mut s = HashSet::new();
                s.insert(NodeId(parse_hex32(&h)));
                s
            });
            let id = Identity::from_seed(seed);
            eprintln!("eigen-net server mode={mode} bind={bind} pub={}", to_hex(&id.node_id().0));
            let res = match mode.as_str() {
                "udp" => serve_udp(id, bind, authorized, allow_loopback),
                "tls" => serve_tls(id, bind, authorized, allow_loopback),
                other => {
                    eprintln!("unknown --mode: {other} (expected udp|tls)");
                    std::process::exit(2);
                }
            };
            if let Err(e) = res {
                eprintln!("server error: {e}");
                std::process::exit(1);
            }
        }
        Some("bench") => {
            let peer: SocketAddr = arg_val(&args, "--peer").expect("--peer").parse().unwrap();
            let mode = arg_val(&args, "--mode").unwrap_or_else(|| "udp".into());
            let seed = parse_hex32(&arg_val(&args, "--seed").expect("--seed"));
            let peer_pub = NodeId(parse_hex32(&arg_val(&args, "--peer-pub").expect("--peer-pub")));
            let kb: usize = arg_val(&args, "--kb").and_then(|s| s.parse().ok()).unwrap_or(64);
            let exit_req = arg_val(&args, "--exit-host").map(|hp| {
                let (host, port_s) = hp.rsplit_once(':').expect("host:port");
                let port: u16 = port_s.parse().expect("port");
                let path = arg_val(&args, "--exit-path").unwrap_or_else(|| "/".into());
                let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
                (ExitTarget::Domain(host.to_owned(), port), req.into_bytes())
            });
            let id = Identity::from_seed(seed);
            let r = match mode.as_str() {
                "udp" => bench_udp(&id, peer_pub, peer, kb, exit_req),
                "tls" => bench_tls(&id, peer_pub, peer, kb, exit_req),
                other => {
                    eprintln!("unknown --mode: {other} (expected udp|tls)");
                    std::process::exit(2);
                }
            }
            .expect("bench failed");
            let avg_rtt = r.rtt_ms.iter().sum::<f64>() / r.rtt_ms.len().max(1) as f64;
            println!(
                "mode={mode} handshake_ms={:.2} avg_rtt_ms={:.2} throughput_mbps={:.2}",
                r.handshake_ms, avg_rtt, r.throughput_mbps
            );
            if let Some(resp) = r.exit_response {
                let first_line = resp.lines().next().unwrap_or("");
                let body = resp.split("\r\n\r\n").nth(1).unwrap_or("").trim();
                println!("exit_status={first_line}");
                println!("exit_body={body}");
            }
        }
        _ => {
            eprintln!("usage: eigen-net <pubkey|server|bench> [options]");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
    use std::thread;

    use crate::crypto::{CryptoError, DEFAULT_NETWORK_ID, HandshakeGuard, Identity, finalize, initiate, respond};
    use crate::dataplane::{bench_tls, bench_udp, exit_ip_allowed, serve_tls, serve_udp};
    use crate::mesh::{MeshTable, PathPlan};
    use crate::router::{Decision, Router};
    use crate::transport::{Region, TransportKind, select_transport};
    use crate::wire::*;

    #[test]
    fn wire_frame_sizes_replay_and_nested_relay_forbidden() {
        let a = Identity::generate();
        let b = Identity::generate();
        assert!(SlotIdx::try_new(0x0100_0000).is_none());

        let (init, st) = initiate(&a, b.node_id(), SlotIdx::try_new(42).unwrap(), &DEFAULT_NETWORK_ID);
        assert_eq!(InnerFrame::HsInit(init.clone()).encode().len(), HS_INIT_LEN);

        let mut guard = HandshakeGuard::default();
        let (resp, mut sess_b) = respond(&b, &init, SlotIdx::try_new(99).unwrap(), &DEFAULT_NETWORK_ID, &mut guard).unwrap();
        assert_eq!(InnerFrame::HsResp(resp.clone()).encode().len(), HS_RESP_LEN);
        // Replayed HsInit must be rejected by monotonic timestamp guard
        assert_eq!(
            respond(&b, &init, SlotIdx::try_new(100).unwrap(), &DEFAULT_NETWORK_ID, &mut guard).err(),
            Some(CryptoError::Replay)
        );

        let mut sess_a = finalize(&a, st, &resp).unwrap();
        let df = sess_a.seal(&Payload::Keepalive(12345)).unwrap();
        assert_eq!(InnerFrame::DataDirect(df.clone()).encode().len(), DIRECT_HDR_LEN + 5 + 8 + AEAD_TAG_LEN);

        assert_eq!(sess_b.open(&df).unwrap(), Payload::Keepalive(12345));
        assert_eq!(sess_b.open(&df), Err(CryptoError::Replay));

        // Nested 0x14 relay must be rejected at wire decode
        let mut bad_nested = vec![VER_DATA_RELAY, 0, 0, 1];
        bad_nested.extend_from_slice(&b.node_id().0);
        bad_nested.push(VER_DATA_RELAY);
        bad_nested.extend_from_slice(&[0u8; 40]);
        assert_eq!(Frame::decode(&bad_nested), Err(WireError::NestedRelayForbidden));

        // Valid 1-hop relay roundtrip
        let rf = Frame::Relay(RelayFrame {
            relay_rx_idx: SlotIdx::try_new(1).unwrap(),
            dst: b.node_id(),
            inner: InnerFrame::DataDirect(df),
        });
        assert!(matches!(Frame::decode(&rf.encode()), Ok(Frame::Relay(_))));
    }

    #[test]
    fn router_final_direct_and_subdomain_only_exit() {
        let cloud = Identity::generate().node_id();
        let campus = Identity::generate().node_id();
        let mut r = Router::new();
        r.add_peer_vip(Ipv4Addr::new(100, 64, 0, 2), cloud);
        r.add_subdomain_exit("campus.example", campus);
        r.add_domain_rule("openai.com", cloud);
        assert!(!r.add_cidr_rule(Ipv4Addr::new(0, 0, 0, 0), 0, cloud));
        assert!(r.add_cidr_rule(Ipv4Addr::new(10, 20, 0, 0), 16, campus));

        // Subdomain-only exit rule: strictly *.campus.example
        let campus_ip = r.resolve_dns("portal.campus.example").unwrap();
        assert_eq!(
            r.classify(campus_ip, 443),
            Decision::Exit(campus, ExitTarget::Domain("portal.campus.example".into(), 443))
        );
        assert_eq!(r.resolve_dns("campus.example"), None);
        assert_eq!(r.resolve_dns("other.example"), None);
        assert_eq!(r.resolve_dns("example.com"), None);

        assert_eq!(r.classify(Ipv4Addr::new(100, 64, 0, 2), 22), Decision::Mesh(cloud));
        assert_eq!(r.classify(Ipv4Addr::new(114, 114, 114, 114), 53), Decision::DirectNative);
    }

    #[test]
    fn region_transport_and_strict_one_hop_relay() {
        assert_eq!(select_transport(Region::CnEdu, Region::CnMainland), TransportKind::DirectUdp);
        assert_eq!(select_transport(Region::CnEdu, Region::JpTokyo), TransportKind::TlsCamouflage);

        let peer = Identity::generate().node_id();
        let relay = Identity::generate().node_id();
        let direct_addr = "1.2.3.4:47901".parse().unwrap();
        let relay_addr = "5.6.7.8:47901".parse().unwrap();

        let mut mesh = MeshTable::new(Region::CnEdu);
        mesh.upsert_peer(peer, Region::JpTokyo, direct_addr, Some((relay, relay_addr)));
        assert_eq!(mesh.resolve(&peer), Some(&PathPlan::Direct(direct_addr, TransportKind::TlsCamouflage)));

        for _ in 0..3 {
            mesh.on_direct_failure(&peer);
        }
        assert_eq!(mesh.resolve(&peer), Some(&PathPlan::RelayOnce { relay, relay_addr }));

        for _ in 0..3 {
            mesh.on_direct_probe_ok(&peer);
        }
        assert_eq!(mesh.resolve(&peer), Some(&PathPlan::Direct(direct_addr, TransportKind::TlsCamouflage)));
    }

    #[test]
    fn exit_acl_blocks_metadata_loopback_and_v4_mapped_v6() {
        assert!(!exit_ip_allowed(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), true));
        assert!(!exit_ip_allowed(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe)), true));
        assert!(!exit_ip_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), false));
        assert!(exit_ip_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), true));
        assert!(exit_ip_allowed(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), false));
    }

    #[test]
    fn e2e_udp_and_tls_with_direct_exit() {
        let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in http_listener.incoming().flatten() {
                let mut s = stream;
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nEIGENOK");
            }
        });

        let srv_seed = [0x11u8; 32];
        let cli_seed = [0x22u8; 32];
        let srv_pub = Identity::from_seed(srv_seed).node_id();
        let cli_id = Identity::from_seed(cli_seed);

        let udp_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp_probe.local_addr().unwrap();
        drop(udp_probe);
        thread::spawn(move || {
            let _ = serve_udp(Identity::from_seed(srv_seed), udp_addr, None, true);
        });
        thread::sleep(std::time::Duration::from_millis(50));
        let r_udp = bench_udp(
            &cli_id,
            srv_pub,
            udp_addr,
            16,
            Some((ExitTarget::Ipv4(Ipv4Addr::LOCALHOST, http_port), b"GET / HTTP/1.1\r\n\r\n".to_vec())),
        )
        .unwrap();
        assert_eq!(r_udp.rtt_ms.len(), 5);
        assert!(r_udp.exit_response.unwrap().contains("EIGENOK"));

        let tls_probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let tls_addr = tls_probe.local_addr().unwrap();
        drop(tls_probe);
        thread::spawn(move || {
            let _ = serve_tls(Identity::from_seed(srv_seed), tls_addr, None, true);
        });
        thread::sleep(std::time::Duration::from_millis(50));
        let r_tls = bench_tls(
            &cli_id,
            srv_pub,
            tls_addr,
            16,
            Some((ExitTarget::Ipv4(Ipv4Addr::LOCALHOST, http_port), b"GET / HTTP/1.1\r\n\r\n".to_vec())),
        )
        .unwrap();
        assert_eq!(r_tls.rtt_ms.len(), 5);
        assert!(r_tls.exit_response.unwrap().contains("EIGENOK"));
    }
}
