use std::collections::HashMap;
use std::net::SocketAddr;

use crate::transport::{Region, TransportKind, select_transport};
use crate::wire::{InnerFrame, NodeId, RelayFrame};

const DIRECT_FAIL_THRESHOLD: u8 = 3;
const DIRECT_RECOVER_PROBES: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathPlan {
    Direct(SocketAddr, TransportKind),
    RelayOnce { relay: NodeId, relay_addr: SocketAddr },
}

struct PeerState {
    direct_addr: SocketAddr,
    transport: TransportKind,
    relay: Option<(NodeId, SocketAddr)>,
    path: PathPlan,
    direct_failures: u8,
    direct_probe_ok: u8,
}

pub struct MeshTable {
    local_region: Region,
    peers: HashMap<NodeId, PeerState>,
}

impl MeshTable {
    pub fn new(local_region: Region) -> Self {
        Self { local_region, peers: HashMap::new() }
    }

    pub fn upsert_peer(
        &mut self,
        id: NodeId,
        region: Region,
        direct_addr: SocketAddr,
        relay: Option<(NodeId, SocketAddr)>,
    ) {
        let transport = select_transport(self.local_region, region);
        let path = PathPlan::Direct(direct_addr, transport);
        self.peers.insert(
            id,
            PeerState { direct_addr, transport, relay, path, direct_failures: 0, direct_probe_ok: 0 },
        );
    }

    pub fn resolve(&self, id: &NodeId) -> Option<&PathPlan> {
        self.peers.get(id).map(|p| &p.path)
    }

    pub fn on_direct_failure(&mut self, id: &NodeId) {
        let Some(p) = self.peers.get_mut(id) else { return };
        p.direct_probe_ok = 0;
        p.direct_failures = p.direct_failures.saturating_add(1);
        if p.direct_failures >= DIRECT_FAIL_THRESHOLD {
            if let Some((relay, relay_addr)) = p.relay {
                p.path = PathPlan::RelayOnce { relay, relay_addr };
            }
        }
    }

    pub fn on_direct_probe_ok(&mut self, id: &NodeId) {
        let Some(p) = self.peers.get_mut(id) else { return };
        p.direct_failures = 0;
        if matches!(p.path, PathPlan::RelayOnce { .. }) {
            p.direct_probe_ok = p.direct_probe_ok.saturating_add(1);
            if p.direct_probe_ok >= DIRECT_RECOVER_PROBES {
                p.path = PathPlan::Direct(p.direct_addr, p.transport);
                p.direct_probe_ok = 0;
            }
        }
    }

    /// Strict 1-hop blind relay: forwards only when dst has a verified Direct path.
    pub fn forward_relay(&self, frame: RelayFrame) -> Option<(SocketAddr, InnerFrame)> {
        match self.peers.get(&frame.dst)?.path {
            PathPlan::Direct(addr, _) => Some((addr, frame.inner)),
            PathPlan::RelayOnce { .. } => None,
        }
    }
}
