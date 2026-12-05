use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;

pub const VER_HS_INIT: u8 = 0x11;
pub const VER_HS_RESP: u8 = 0x12;
pub const VER_DATA_DIRECT: u8 = 0x13;
pub const VER_DATA_RELAY: u8 = 0x14;

pub const HS_INIT_LEN: usize = 108;
pub const HS_RESP_LEN: usize = 55;
pub const DIRECT_HDR_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;
pub const RELAY_HDR_LEN: usize = 36;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct NodeId(pub [u8; 32]);

/// 24-bit session slot index (0..2^24). Out-of-range values are unrepresentable.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SlotIdx(u32);

impl SlotIdx {
    pub const fn try_new(v: u32) -> Option<Self> {
        if v <= 0x00FF_FFFF { Some(Self(v)) } else { None }
    }

    pub fn to_be_bytes(self) -> [u8; 3] {
        let b = self.0.to_be_bytes();
        [b[1], b[2], b[3]]
    }

    pub fn from_be_bytes(b: [u8; 3]) -> Self {
        Self(u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    TooShort,
    InvalidType(u8),
    InvalidPayload,
    NestedRelayForbidden,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HsInit {
    pub init_idx: SlotIdx,
    pub eph_pub: [u8; 32],
    pub enc_static: [u8; 48],
    pub enc_ts: [u8; 24],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HsResp {
    pub init_idx: SlotIdx,
    pub resp_idx: SlotIdx,
    pub eph_pub: [u8; 32],
    pub tag: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectFrame {
    pub rx_idx: SlotIdx,
    pub tx_seq: u64,
    pub ciphertext: Vec<u8>,
}

impl DirectFrame {
    pub fn header(&self) -> [u8; DIRECT_HDR_LEN] {
        let mut h = [0u8; DIRECT_HDR_LEN];
        h[0] = VER_DATA_DIRECT;
        h[1..4].copy_from_slice(&self.rx_idx.to_be_bytes());
        h[4..12].copy_from_slice(&self.tx_seq.to_be_bytes());
        h
    }
}

/// Strictly non-relay inner frame: makes nested 0x14 relay unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InnerFrame {
    HsInit(HsInit),
    HsResp(HsResp),
    DataDirect(DirectFrame),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayFrame {
    pub relay_rx_idx: SlotIdx,
    pub dst: NodeId,
    pub inner: InnerFrame,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Direct(InnerFrame),
    Relay(RelayFrame),
}

impl InnerFrame {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            InnerFrame::HsInit(f) => {
                let mut out = Vec::with_capacity(HS_INIT_LEN);
                out.push(VER_HS_INIT);
                out.extend_from_slice(&f.init_idx.to_be_bytes());
                out.extend_from_slice(&f.eph_pub);
                out.extend_from_slice(&f.enc_static);
                out.extend_from_slice(&f.enc_ts);
                out
            }
            InnerFrame::HsResp(f) => {
                let mut out = Vec::with_capacity(HS_RESP_LEN);
                out.push(VER_HS_RESP);
                out.extend_from_slice(&f.init_idx.to_be_bytes());
                out.extend_from_slice(&f.resp_idx.to_be_bytes());
                out.extend_from_slice(&f.eph_pub);
                out.extend_from_slice(&f.tag);
                out
            }
            InnerFrame::DataDirect(f) => {
                let mut out = Vec::with_capacity(DIRECT_HDR_LEN + f.ciphertext.len());
                out.extend_from_slice(&f.header());
                out.extend_from_slice(&f.ciphertext);
                out
            }
        }
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let &t = buf.first().ok_or(WireError::TooShort)?;
        match t {
            VER_HS_INIT => {
                if buf.len() != HS_INIT_LEN {
                    return Err(WireError::TooShort);
                }
                Ok(InnerFrame::HsInit(HsInit {
                    init_idx: SlotIdx::from_be_bytes([buf[1], buf[2], buf[3]]),
                    eph_pub: buf[4..36].try_into().unwrap(),
                    enc_static: buf[36..84].try_into().unwrap(),
                    enc_ts: buf[84..108].try_into().unwrap(),
                }))
            }
            VER_HS_RESP => {
                if buf.len() != HS_RESP_LEN {
                    return Err(WireError::TooShort);
                }
                Ok(InnerFrame::HsResp(HsResp {
                    init_idx: SlotIdx::from_be_bytes([buf[1], buf[2], buf[3]]),
                    resp_idx: SlotIdx::from_be_bytes([buf[4], buf[5], buf[6]]),
                    eph_pub: buf[7..39].try_into().unwrap(),
                    tag: buf[39..55].try_into().unwrap(),
                }))
            }
            VER_DATA_DIRECT => {
                if buf.len() < DIRECT_HDR_LEN + AEAD_TAG_LEN {
                    return Err(WireError::TooShort);
                }
                Ok(InnerFrame::DataDirect(DirectFrame {
                    rx_idx: SlotIdx::from_be_bytes([buf[1], buf[2], buf[3]]),
                    tx_seq: u64::from_be_bytes(buf[4..12].try_into().unwrap()),
                    ciphertext: buf[12..].to_vec(),
                }))
            }
            VER_DATA_RELAY => Err(WireError::NestedRelayForbidden),
            other => Err(WireError::InvalidType(other)),
        }
    }
}

impl Frame {
    #[cfg(test)]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Frame::Direct(inner) => inner.encode(),
            Frame::Relay(r) => {
                let inner_bytes = r.inner.encode();
                let mut out = Vec::with_capacity(RELAY_HDR_LEN + inner_bytes.len());
                out.push(VER_DATA_RELAY);
                out.extend_from_slice(&r.relay_rx_idx.to_be_bytes());
                out.extend_from_slice(&r.dst.0);
                out.extend_from_slice(&inner_bytes);
                out
            }
        }
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let &t = buf.first().ok_or(WireError::TooShort)?;
        if t == VER_DATA_RELAY {
            if buf.len() <= RELAY_HDR_LEN {
                return Err(WireError::TooShort);
            }
            let inner = InnerFrame::decode(&buf[RELAY_HDR_LEN..])?;
            Ok(Frame::Relay(RelayFrame {
                relay_rx_idx: SlotIdx::from_be_bytes([buf[1], buf[2], buf[3]]),
                dst: NodeId(buf[4..36].try_into().unwrap()),
                inner,
            }))
        } else {
            Ok(Frame::Direct(InnerFrame::decode(buf)?))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Proto {
    Tcp = 6,
    Udp = 17,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitTarget {
    Ipv4(Ipv4Addr, u16),
    Ipv6(Ipv6Addr, u16),
    Domain(String, u16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    MeshIp(Vec<u8>),
    ExitOpen { flow: NonZeroU32, proto: Proto, target: ExitTarget },
    ExitData { flow: NonZeroU32, data: Vec<u8> },
    ExitClose { flow: NonZeroU32, reason: u8 },
    Control(Vec<u8>),
    Keepalive(u64),
}

impl Payload {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        match self {
            Payload::MeshIp(pkt) => {
                out.push(0x01);
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(pkt);
            }
            Payload::ExitOpen { flow, proto, target } => {
                out.push(0x02);
                out.extend_from_slice(&flow.get().to_be_bytes());
                out.push(*proto as u8);
                match target {
                    ExitTarget::Ipv4(ip, port) => {
                        out.push(1);
                        out.extend_from_slice(&port.to_be_bytes());
                        out.push(4);
                        out.extend_from_slice(&ip.octets());
                    }
                    ExitTarget::Ipv6(ip, port) => {
                        out.push(4);
                        out.extend_from_slice(&port.to_be_bytes());
                        out.push(16);
                        out.extend_from_slice(&ip.octets());
                    }
                    ExitTarget::Domain(host, port) => {
                        let b = host.as_bytes();
                        let len = u8::try_from(b.len()).map_err(|_| WireError::InvalidPayload)?;
                        out.push(3);
                        out.extend_from_slice(&port.to_be_bytes());
                        out.push(len);
                        out.extend_from_slice(b);
                    }
                }
            }
            Payload::ExitData { flow, data } => {
                out.push(0x03);
                out.extend_from_slice(&flow.get().to_be_bytes());
                out.extend_from_slice(data);
            }
            Payload::ExitClose { flow, reason } => {
                out.push(0x04);
                out.extend_from_slice(&flow.get().to_be_bytes());
                out.push(*reason);
            }
            Payload::Control(data) => {
                out.push(0x05);
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(data);
            }
            Payload::Keepalive(nonce) => {
                out.push(0x06);
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&nonce.to_be_bytes());
            }
        }
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < 5 {
            return Err(WireError::TooShort);
        }
        let kind = buf[0];
        let flow_raw = u32::from_be_bytes(buf[1..5].try_into().unwrap());
        let body = &buf[5..];
        match kind {
            0x01 if flow_raw == 0 => Ok(Payload::MeshIp(body.to_vec())),
            0x02 => {
                let flow = NonZeroU32::new(flow_raw).ok_or(WireError::InvalidPayload)?;
                if body.len() < 5 {
                    return Err(WireError::TooShort);
                }
                let proto = match body[0] {
                    6 => Proto::Tcp,
                    17 => Proto::Udp,
                    _ => return Err(WireError::InvalidPayload),
                };
                let atyp = body[1];
                let port = u16::from_be_bytes([body[2], body[3]]);
                let len = body[4] as usize;
                if body.len() != 5 + len {
                    return Err(WireError::InvalidPayload);
                }
                let addr = &body[5..];
                let target = match (atyp, len) {
                    (1, 4) => ExitTarget::Ipv4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]), port),
                    (4, 16) => ExitTarget::Ipv6(Ipv6Addr::from(<[u8; 16]>::try_from(addr).unwrap()), port),
                    (3, 1..=255) => {
                        let s = std::str::from_utf8(addr).map_err(|_| WireError::InvalidPayload)?;
                        ExitTarget::Domain(s.to_owned(), port)
                    }
                    _ => return Err(WireError::InvalidPayload),
                };
                Ok(Payload::ExitOpen { flow, proto, target })
            }
            0x03 => Ok(Payload::ExitData {
                flow: NonZeroU32::new(flow_raw).ok_or(WireError::InvalidPayload)?,
                data: body.to_vec(),
            }),
            0x04 => {
                if body.len() != 1 {
                    return Err(WireError::InvalidPayload);
                }
                Ok(Payload::ExitClose {
                    flow: NonZeroU32::new(flow_raw).ok_or(WireError::InvalidPayload)?,
                    reason: body[0],
                })
            }
            0x05 if flow_raw == 0 => Ok(Payload::Control(body.to_vec())),
            0x06 if flow_raw == 0 => {
                let b: [u8; 8] = body.try_into().map_err(|_| WireError::InvalidPayload)?;
                Ok(Payload::Keepalive(u64::from_be_bytes(b)))
            }
            _ => Err(WireError::InvalidPayload),
        }
    }
}
