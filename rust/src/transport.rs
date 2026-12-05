use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

const TLS_APP_DATA: [u8; 3] = [0x17, 0x03, 0x03];
const TLS_CLIENT_HELLO: [u8; 6] = [0x16, 0x03, 0x01, 0x00, 0x01, 0x01];
const TLS_SERVER_HELLO: [u8; 6] = [0x16, 0x03, 0x03, 0x00, 0x01, 0x02];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Region {
    CnEdu,
    CnMainland,
    JpTokyo,
}

impl Region {
    pub fn is_cn(self) -> bool {
        matches!(self, Region::CnEdu | Region::CnMainland)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportKind {
    DirectUdp,
    TlsCamouflage,
}

/// Same region -> DirectUdp; cross-region (CN <-> overseas) -> TlsCamouflage.
pub fn select_transport(local: Region, remote: Region) -> TransportKind {
    if local.is_cn() == remote.is_cn() {
        TransportKind::DirectUdp
    } else {
        TransportKind::TlsCamouflage
    }
}

pub struct UdpTransport {
    sock: UdpSocket,
}

impl UdpTransport {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let sock = UdpSocket::bind(addr)?;
        sock.set_read_timeout(Some(Duration::from_secs(10)))?;
        Ok(Self { sock })
    }

    pub fn send_to(&self, bytes: &[u8], dst: SocketAddr) -> io::Result<usize> {
        self.sock.send_to(bytes, dst)
    }

    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.sock.recv_from(buf)
    }
}

pub struct TlsCamoStream {
    stream: TcpStream,
}

impl TlsCamoStream {
    pub fn connect(addr: SocketAddr) -> io::Result<Self> {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.write_all(&TLS_CLIENT_HELLO)?;
        let mut ack = [0u8; 6];
        stream.read_exact(&mut ack)?;
        if ack != TLS_SERVER_HELLO {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad tls preamble"));
        }
        Ok(Self { stream })
    }

    pub fn accept(listener: &TcpListener) -> io::Result<(Self, SocketAddr)> {
        let (mut stream, peer) = listener.accept()?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        let mut hello = [0u8; 6];
        stream.read_exact(&mut hello)?;
        if hello != TLS_CLIENT_HELLO {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad tls preamble"));
        }
        stream.write_all(&TLS_SERVER_HELLO)?;
        Ok((Self { stream }, peer))
    }

    pub fn send_frame(&mut self, data: &[u8]) -> io::Result<()> {
        let len = u16::try_from(data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame > 65535"))?;
        let mut hdr = [0u8; 5];
        hdr[0..3].copy_from_slice(&TLS_APP_DATA);
        hdr[3..5].copy_from_slice(&len.to_be_bytes());
        self.stream.write_all(&hdr)?;
        self.stream.write_all(data)
    }

    pub fn recv_frame(&mut self) -> io::Result<Vec<u8>> {
        let mut hdr = [0u8; 5];
        self.stream.read_exact(&mut hdr)?;
        if hdr[0..3] != TLS_APP_DATA {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad tls record"));
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut buf = vec![0u8; len];
        self.stream.read_exact(&mut buf)?;
        Ok(buf)
    }
}
