use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::wire::{ExitTarget, NodeId};

const FAKE_IP_START: u32 = u32::from_be_bytes([198, 18, 0, 1]);
const FAKE_IP_END: u32 = u32::from_be_bytes([198, 19, 255, 254]);

/// Only 3 decisions exist: no ProxyChain, no virtual next-hop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    DirectNative,
    Mesh(NodeId),
    Exit(NodeId, ExitTarget),
}

#[derive(Clone, Debug)]
enum DomainRule {
    /// Strictly *.suffix (subdomains only; bare suffix stays DirectNative).
    SubdomainOnly(String, NodeId),
    /// suffix or *.suffix.
    SuffixOrExact(String, NodeId),
}

#[derive(Clone, Debug)]
pub struct CidrRule {
    net: u32,
    mask: u32,
    prefix_len: u8,
    peer: NodeId,
}

impl CidrRule {
    /// Rejects /0 (would break final: direct) and >32.
    pub fn try_new(ip: Ipv4Addr, prefix_len: u8, peer: NodeId) -> Option<Self> {
        if prefix_len == 0 || prefix_len > 32 {
            return None;
        }
        let mask = !0u32 << (32 - prefix_len);
        Some(Self { net: u32::from(ip) & mask, mask, prefix_len, peer })
    }

    fn matches(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.net
    }
}

pub struct Router {
    peer_vips: HashMap<Ipv4Addr, NodeId>,
    domain_rules: Vec<DomainRule>,
    cidr_rules: Vec<CidrRule>,
    fake_by_domain: HashMap<String, Ipv4Addr>,
    fake_leases: HashMap<Ipv4Addr, (String, NodeId)>,
    next_fake: u32,
}

impl Router {
    pub fn new() -> Self {
        Self {
            peer_vips: HashMap::new(),
            domain_rules: Vec::new(),
            cidr_rules: Vec::new(),
            fake_by_domain: HashMap::new(),
            fake_leases: HashMap::new(),
            next_fake: FAKE_IP_START,
        }
    }

    pub fn add_peer_vip(&mut self, vip: Ipv4Addr, peer: NodeId) {
        self.peer_vips.insert(vip, peer);
    }

    pub fn add_domain_rule(&mut self, suffix: &str, peer: NodeId) {
        self.domain_rules
            .push(DomainRule::SuffixOrExact(suffix.trim_start_matches('.').to_ascii_lowercase(), peer));
    }

    /// Strict subdomain-only exit rule: matches `*.suffix` while keeping bare `suffix` DirectNative.
    pub fn add_subdomain_exit(&mut self, suffix: &str, peer: NodeId) {
        self.domain_rules
            .push(DomainRule::SubdomainOnly(suffix.trim_start_matches('.').to_ascii_lowercase(), peer));
    }

    pub fn add_cidr_rule(&mut self, ip: Ipv4Addr, prefix_len: u8, peer: NodeId) -> bool {
        let Some(rule) = CidrRule::try_new(ip, prefix_len, peer) else { return false };
        self.cidr_rules.push(rule);
        self.cidr_rules.sort_by(|a, b| b.prefix_len.cmp(&a.prefix_len));
        true
    }

    /// Returns FakeIP for matched exit domains; None for final: direct (0 bytes into TUN).
    pub fn resolve_dns(&mut self, domain: &str) -> Option<Ipv4Addr> {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        let peer = self.domain_rules.iter().find_map(|r| match r {
            DomainRule::SubdomainOnly(suf, p) => d.ends_with(&format!(".{suf}")).then_some(*p),
            DomainRule::SuffixOrExact(suf, p) => {
                (d == *suf || d.ends_with(&format!(".{suf}"))).then_some(*p)
            }
        })?;
        if let Some(&ip) = self.fake_by_domain.get(&d) {
            return Some(ip);
        }
        if self.next_fake > FAKE_IP_END {
            return None;
        }
        let ip = Ipv4Addr::from(self.next_fake);
        self.next_fake += 1;
        self.fake_by_domain.insert(d.clone(), ip);
        self.fake_leases.insert(ip, (d, peer));
        Some(ip)
    }

    /// Pure hot-path classification: final: direct by default.
    pub fn classify(&self, dst_ip: Ipv4Addr, dst_port: u16) -> Decision {
        if let Some(&peer) = self.peer_vips.get(&dst_ip) {
            return Decision::Mesh(peer);
        }
        if let Some((domain, peer)) = self.fake_leases.get(&dst_ip) {
            return Decision::Exit(*peer, ExitTarget::Domain(domain.clone(), dst_port));
        }
        if let Some(rule) = self.cidr_rules.iter().find(|r| r.matches(dst_ip)) {
            return Decision::Exit(rule.peer, ExitTarget::Ipv4(dst_ip, dst_port));
        }
        Decision::DirectNative
    }
}
