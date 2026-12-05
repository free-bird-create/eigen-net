use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use crate::crypto::{DEFAULT_NETWORK_ID, HandshakeGuard, Identity, Session, finalize, initiate, respond};
use crate::mesh::MeshTable;
use crate::transport::{Region, TlsCamoStream, UdpTransport};
use crate::wire::{ExitTarget, Frame, InnerFrame, NodeId, Payload, Proto, SlotIdx};

/// Zero-trust exit ACL: normalizes IPv4-mapped IPv6, blocks loopback, link-local (incl. 169.254.169.254), unspecified.
pub fn exit_ip_allowed(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            (allow_loopback || !v4.is_loopback()) && !v4.is_link_local() && !v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return exit_ip_allowed(IpAddr::V4(v4), allow_loopback);
            }
            (allow_loopback || !v6.is_loopback())
                && !v6.is_unspecified()
                && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

pub fn resolve_and_connect_exit(target: &ExitTarget, allow_loopback: bool) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = match target {
        ExitTarget::Ipv4(ip, port) => vec![SocketAddr::new(IpAddr::V4(*ip), *port)],
        ExitTarget::Ipv6(ip, port) => vec![SocketAddr::new(IpAddr::V6(*ip), *port)],
        ExitTarget::Domain(host, port) => (host.as_str(), *port).to_socket_addrs()?.collect(),
    };
    for addr in addrs {
        if !exit_ip_allowed(addr.ip(), allow_loopback) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "exit target blocked by ACL"));
        }
        if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_secs(8)) {
            s.set_read_timeout(Some(Duration::from_secs(8)))?;
            return Ok(s);
        }
    }
    Err(io::Error::new(io::ErrorKind::NotConnected, "exit connect failed"))
}

fn handle_exit_open(target: &ExitTarget, req_data: &[u8], allow_loopback: bool) -> io::Result<Vec<u8>> {
    let mut s = resolve_and_connect_exit(target, allow_loopback)?;
    s.write_all(req_data)?;
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&buf[..n]);
                if resp.len() >= 16384 {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => break,
            Err(e) => return Err(e),
        }
    }
    Ok(resp)
}

struct PeerSession {
    sess: Session,
    exit_flows: HashMap<NonZeroU32, ExitTarget>,
}

impl PeerSession {
    fn new(sess: Session) -> Self {
        Self { sess, exit_flows: HashMap::new() }
    }

    fn handle_payload(
        &mut self,
        payload: Payload,
        allow_exit: bool,
        allow_loopback: bool,
    ) -> Option<Payload> {
        match payload {
            Payload::Keepalive(nonce) => Some(Payload::Keepalive(nonce)),
            Payload::MeshIp(data) => Some(Payload::MeshIp(data)),
            Payload::ExitOpen { flow, proto: Proto::Tcp, target } if allow_exit => {
                self.exit_flows.insert(flow, target);
                None
            }
            Payload::ExitOpen { flow, .. } => Some(Payload::ExitClose { flow, reason: 1 }),
            Payload::ExitData { flow, data } => {
                let target = self.exit_flows.remove(&flow)?;
                match handle_exit_open(&target, &data, allow_loopback) {
                    Ok(out) => Some(Payload::ExitData { flow, data: out }),
                    Err(_) => Some(Payload::ExitClose { flow, reason: 2 }),
                }
            }
            Payload::ExitClose { flow, .. } => {
                self.exit_flows.remove(&flow);
                None
            }
            Payload::Control(_) => None,
        }
    }
}

pub fn serve_udp(
    id: Identity,
    bind: SocketAddr,
    authorized: Option<HashSet<NodeId>>,
    allow_loopback: bool,
) -> io::Result<()> {
    let udp = UdpTransport::bind(bind)?;
    let mut buf = [0u8; 65535];
    let mut guard = HandshakeGuard::default();
    let mut sessions: HashMap<SlotIdx, PeerSession> = HashMap::new();
    let mut mesh = MeshTable::new(Region::JpTokyo);
    let mut next_slot = 1u32;

    loop {
        let (n, peer_addr) = match udp.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => continue,
            Err(e) => return Err(e),
        };
        let Ok(frame) = Frame::decode(&buf[..n]) else { continue };
        match frame {
            Frame::Relay(rf) => {
                if sessions.contains_key(&rf.relay_rx_idx) {
                    if let Some((dst_addr, inner)) = mesh.forward_relay(rf) {
                        let _ = udp.send_to(&inner.encode(), dst_addr);
                    }
                }
            }
            Frame::Direct(InnerFrame::HsInit(init)) => {
                let Some(slot) = SlotIdx::try_new(next_slot) else { continue };
                if let Ok((resp, sess)) = respond(&id, &init, slot, &DEFAULT_NETWORK_ID, &mut guard) {
                    next_slot = (next_slot % 0x00FF_FFFE) + 1;
                    mesh.upsert_peer(sess.peer, Region::CnEdu, peer_addr, None);
                    sessions.insert(slot, PeerSession::new(sess));
                    let _ = udp.send_to(&InnerFrame::HsResp(resp).encode(), peer_addr);
                }
            }
            Frame::Direct(InnerFrame::DataDirect(df)) => {
                let Some(ps) = sessions.get_mut(&df.rx_idx) else { continue };
                let Ok(payload) = ps.sess.open(&df) else { continue };
                let allow_exit = authorized.as_ref().is_none_or(|a| a.contains(&ps.sess.peer));
                if let Some(reply_p) = ps.handle_payload(payload, allow_exit, allow_loopback) {
                    if let Ok(sealed) = ps.sess.seal(&reply_p) {
                        let _ = udp.send_to(&InnerFrame::DataDirect(sealed).encode(), peer_addr);
                    }
                }
            }
            Frame::Direct(InnerFrame::HsResp(_)) => {}
        }
    }
}

pub fn serve_tls(
    id: Identity,
    bind: SocketAddr,
    authorized: Option<HashSet<NodeId>>,
    allow_loopback: bool,
) -> io::Result<()> {
    let listener = TcpListener::bind(bind)?;
    let mut guard = HandshakeGuard::default();
    let mut next_slot = 1u32;
    loop {
        let Ok((mut conn, _peer)) = TlsCamoStream::accept(&listener) else { continue };
        let mut ps: Option<PeerSession> = None;
        while let Ok(raw) = conn.recv_frame() {
            let Ok(Frame::Direct(inner)) = Frame::decode(&raw) else { break };
            match inner {
                InnerFrame::HsInit(init) => {
                    let Some(slot) = SlotIdx::try_new(next_slot) else { break };
                    if let Ok((resp, sess)) = respond(&id, &init, slot, &DEFAULT_NETWORK_ID, &mut guard) {
                        next_slot = (next_slot % 0x00FF_FFFE) + 1;
                        ps = Some(PeerSession::new(sess));
                        let _ = conn.send_frame(&InnerFrame::HsResp(resp).encode());
                    }
                }
                InnerFrame::DataDirect(df) => {
                    let Some(p) = ps.as_mut() else { break };
                    let Ok(payload) = p.sess.open(&df) else { continue };
                    let allow_exit = authorized.as_ref().is_none_or(|a| a.contains(&p.sess.peer));
                    if let Some(reply_p) = p.handle_payload(payload, allow_exit, allow_loopback) {
                        if let Ok(sealed) = p.sess.seal(&reply_p) {
                            let _ = conn.send_frame(&InnerFrame::DataDirect(sealed).encode());
                        }
                    }
                }
                InnerFrame::HsResp(_) => {}
            }
        }
    }
}

pub struct BenchResult {
    pub handshake_ms: f64,
    pub rtt_ms: Vec<f64>,
    pub throughput_mbps: f64,
    pub exit_response: Option<String>,
}

pub fn bench_udp(
    local: &Identity,
    peer_id: NodeId,
    peer_addr: SocketAddr,
    throughput_kb: usize,
    exit_req: Option<(ExitTarget, Vec<u8>)>,
) -> io::Result<BenchResult> {
    let udp = UdpTransport::bind("0.0.0.0:0".parse().unwrap())?;
    let mut buf = [0u8; 65535];

    let t0 = Instant::now();
    let (init, st) = initiate(local, peer_id, SlotIdx::try_new(7).unwrap(), &DEFAULT_NETWORK_ID);
    udp.send_to(&InnerFrame::HsInit(init).encode(), peer_addr)?;
    let (n, _) = udp.recv_from(&mut buf)?;
    let Frame::Direct(InnerFrame::HsResp(resp)) = Frame::decode(&buf[..n])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad hs_resp"))?
    else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected hs_resp"));
    };
    let mut sess = finalize(local, st, &resp)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "handshake failed"))?;
    let handshake_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut rtt_ms = Vec::new();
    for i in 1u64..=5 {
        let t = Instant::now();
        let f = sess.seal(&Payload::Keepalive(i)).unwrap();
        udp.send_to(&InnerFrame::DataDirect(f).encode(), peer_addr)?;
        let (n, _) = udp.recv_from(&mut buf)?;
        if let Ok(Frame::Direct(InnerFrame::DataDirect(df))) = Frame::decode(&buf[..n]) {
            if let Ok(Payload::Keepalive(v)) = sess.open(&df) {
                if v == i {
                    rtt_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }

    let chunk = vec![0xABu8; 1200];
    let iters = (throughput_kb * 1024).div_ceil(chunk.len()).max(1);
    let t_tp = Instant::now();
    let mut total_bytes = 0usize;
    for _ in 0..iters {
        let f = sess.seal(&Payload::MeshIp(chunk.clone())).unwrap();
        udp.send_to(&InnerFrame::DataDirect(f).encode(), peer_addr)?;
        let (n, _) = udp.recv_from(&mut buf)?;
        if let Ok(Frame::Direct(InnerFrame::DataDirect(df))) = Frame::decode(&buf[..n]) {
            if let Ok(Payload::MeshIp(d)) = sess.open(&df) {
                total_bytes += d.len() * 2;
            }
        }
    }
    let throughput_mbps = (total_bytes as f64 * 8.0) / (t_tp.elapsed().as_secs_f64() * 1_000_000.0);

    let mut exit_response = None;
    if let Some((target, req)) = exit_req {
        let flow = NonZeroU32::new(1).unwrap();
        let f1 = sess.seal(&Payload::ExitOpen { flow, proto: Proto::Tcp, target }).unwrap();
        let f2 = sess.seal(&Payload::ExitData { flow, data: req }).unwrap();
        udp.send_to(&InnerFrame::DataDirect(f1).encode(), peer_addr)?;
        udp.send_to(&InnerFrame::DataDirect(f2).encode(), peer_addr)?;
        let (n, _) = udp.recv_from(&mut buf)?;
        if let Ok(Frame::Direct(InnerFrame::DataDirect(df))) = Frame::decode(&buf[..n]) {
            if let Ok(Payload::ExitData { data, .. }) = sess.open(&df) {
                exit_response = Some(String::from_utf8_lossy(&data).into_owned());
            }
        }
    }

    Ok(BenchResult { handshake_ms, rtt_ms, throughput_mbps, exit_response })
}

pub fn bench_tls(
    local: &Identity,
    peer_id: NodeId,
    peer_addr: SocketAddr,
    throughput_kb: usize,
    exit_req: Option<(ExitTarget, Vec<u8>)>,
) -> io::Result<BenchResult> {
    let t0 = Instant::now();
    let mut conn = TlsCamoStream::connect(peer_addr)?;
    let (init, st) = initiate(local, peer_id, SlotIdx::try_new(7).unwrap(), &DEFAULT_NETWORK_ID);
    conn.send_frame(&InnerFrame::HsInit(init).encode())?;
    let raw = conn.recv_frame()?;
    let Frame::Direct(InnerFrame::HsResp(resp)) = Frame::decode(&raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad hs_resp"))?
    else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected hs_resp"));
    };
    let mut sess = finalize(local, st, &resp)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "handshake failed"))?;
    let handshake_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut rtt_ms = Vec::new();
    for i in 1u64..=5 {
        let t = Instant::now();
        let f = sess.seal(&Payload::Keepalive(i)).unwrap();
        conn.send_frame(&InnerFrame::DataDirect(f).encode())?;
        let raw = conn.recv_frame()?;
        if let Ok(Frame::Direct(InnerFrame::DataDirect(df))) = Frame::decode(&raw) {
            if let Ok(Payload::Keepalive(v)) = sess.open(&df) {
                if v == i {
                    rtt_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }

    let chunk = vec![0xCDu8; 4096];
    let iters = (throughput_kb * 1024).div_ceil(chunk.len()).max(1);
    let t_tp = Instant::now();
    let mut total_bytes = 0usize;
    for _ in 0..iters {
        let f = sess.seal(&Payload::MeshIp(chunk.clone())).unwrap();
        conn.send_frame(&InnerFrame::DataDirect(f).encode())?;
        let raw = conn.recv_frame()?;
        if let Ok(Frame::Direct(InnerFrame::DataDirect(df))) = Frame::decode(&raw) {
            if let Ok(Payload::MeshIp(d)) = sess.open(&df) {
                total_bytes += d.len() * 2;
            }
        }
    }
    let throughput_mbps = (total_bytes as f64 * 8.0) / (t_tp.elapsed().as_secs_f64() * 1_000_000.0);

    let mut exit_response = None;
    if let Some((target, req)) = exit_req {
        let flow = NonZeroU32::new(1).unwrap();
        let f1 = sess.seal(&Payload::ExitOpen { flow, proto: Proto::Tcp, target }).unwrap();
        let f2 = sess.seal(&Payload::ExitData { flow, data: req }).unwrap();
        conn.send_frame(&InnerFrame::DataDirect(f1).encode())?;
        conn.send_frame(&InnerFrame::DataDirect(f2).encode())?;
        let raw = conn.recv_frame()?;
        if let Ok(Frame::Direct(InnerFrame::DataDirect(df))) = Frame::decode(&raw) {
            if let Ok(Payload::ExitData { data, .. }) = sess.open(&df) {
                exit_response = Some(String::from_utf8_lossy(&data).into_owned());
            }
        }
    }

    Ok(BenchResult { handshake_ms, rtt_ms, throughput_mbps, exit_response })
}
