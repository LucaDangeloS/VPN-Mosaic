//! PPP over a Fortinet SSL VPN tunnel: the gateway's framing and a minimal LCP/IPCP negotiation
//! (RFC 1661, RFC 1332). No I/O here: callers feed received frames and send what comes back.
//!
//! Fortinet frame: total length (2, = 6 + PPP length), magic 0x5050, PPP length (2), then the
//! PPP packet without address/control fields: protocol (2) and payload.

use std::net::Ipv4Addr;

pub const LCP: u16 = 0xC021;
pub const IPCP: u16 = 0x8021;
pub const IPV4: u16 = 0x0021;

const CONFIGURE_REQUEST: u8 = 1;
const CONFIGURE_ACK: u8 = 2;
const CONFIGURE_NAK: u8 = 3;
const CONFIGURE_REJECT: u8 = 4;
const TERMINATE_REQUEST: u8 = 5;
const TERMINATE_ACK: u8 = 6;
const PROTOCOL_REJECT: u8 = 8;
const ECHO_REQUEST: u8 = 9;
const ECHO_REPLY: u8 = 10;

const LCP_MRU: u8 = 1;
const LCP_ACCM: u8 = 2;
const LCP_MAGIC: u8 = 5;
const IPCP_ADDRESS: u8 = 3;
const IPCP_PRIMARY_DNS: u8 = 129;
const IPCP_SECONDARY_DNS: u8 = 131;

/// Largest PPP payload accepted from the gateway.
pub const MAX_PACKET: usize = 0xFFFF - 8;

pub fn frame(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let ppp = payload.len() + 2;
    let mut out = Vec::with_capacity(ppp + 6);
    out.extend_from_slice(&((ppp + 6) as u16).to_be_bytes());
    out.extend_from_slice(&[0x50, 0x50]);
    out.extend_from_slice(&(ppp as u16).to_be_bytes());
    out.extend_from_slice(&protocol.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Splits the TLS byte stream into PPP packets.
#[derive(Default)]
pub struct Deframer {
    buffer: Vec<u8>,
}

impl Deframer {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// The next complete packet as (protocol, payload), None until one is complete.
    pub fn next(&mut self) -> Result<Option<(u16, Vec<u8>)>, String> {
        if self.buffer.len() < 8 {
            return Ok(None);
        }
        if self.buffer.starts_with(b"HTTP/1") {
            let text = String::from_utf8_lossy(&self.buffer[..self.buffer.len().min(200)]).into_owned();
            let status = text.lines().next().unwrap_or_default().to_owned();
            return Err(format!("The gateway refused the tunnel ({status})."));
        }
        let total = u16::from_be_bytes([self.buffer[0], self.buffer[1]]) as usize;
        let ppp = u16::from_be_bytes([self.buffer[4], self.buffer[5]]) as usize;
        if self.buffer[2..4] != [0x50, 0x50] || total != ppp + 6 || ppp < 2 {
            return Err("The gateway sent a malformed tunnel frame.".into());
        }
        if self.buffer.len() < total {
            return Ok(None);
        }
        let protocol = u16::from_be_bytes([self.buffer[6], self.buffer[7]]);
        let payload = self.buffer[8..total].to_vec();
        self.buffer.drain(..total);
        Ok(Some((protocol, payload)))
    }
}

fn control(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![code, id];
    out.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn options(data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut found = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if rest.len() < 2 || (rest[1] as usize) < 2 || rest.len() < rest[1] as usize {
            return Err("The gateway sent a malformed PPP option.".into());
        }
        let length = rest[1] as usize;
        found.push((rest[0], rest[2..length].to_vec()));
        rest = &rest[length..];
    }
    Ok(found)
}

fn encode(options: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in options {
        out.push(*kind);
        out.push((value.len() + 2) as u8);
        out.extend_from_slice(value);
    }
    out
}

/// What handling one received packet produced.
#[derive(Default, Debug)]
pub struct Outcome {
    /// PPP packets to send, as (protocol, payload).
    pub send: Vec<(u16, Vec<u8>)>,
    /// An IPv4 packet for the adapter.
    pub packet: Option<Vec<u8>>,
    /// The gateway ended the link.
    pub terminated: bool,
    /// An LCP echo reply arrived.
    pub echo_reply: bool,
}

#[derive(Default)]
struct Phase {
    local_acked: bool,
    remote_acked: bool,
    request_id: u8,
}

pub struct Link {
    magic: u32,
    mru: u16,
    lcp_options: Vec<(u8, Vec<u8>)>,
    lcp: Phase,
    ipcp: Phase,
    address: Ipv4Addr,
    next_id: u8,
    /// The gateway's MRU: the most this side may send in one packet.
    pub peer_mru: u16,
}

impl Link {
    pub fn new(magic: u32, mru: u16, address: Ipv4Addr) -> Self {
        let lcp_options = vec![(LCP_MRU, mru.to_be_bytes().to_vec()), (LCP_MAGIC, magic.to_be_bytes().to_vec())];
        Self { magic, mru, lcp_options, lcp: Phase::default(), ipcp: Phase::default(), address, next_id: 1, peer_mru: 1500 }
    }

    fn id(&mut self) -> u8 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    pub fn lcp_open(&self) -> bool {
        self.lcp.local_acked && self.lcp.remote_acked
    }

    pub fn up(&self) -> bool {
        self.lcp_open() && self.ipcp.local_acked && self.ipcp.remote_acked
    }

    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// The configure requests still unacknowledged: sent at the start and again on a timeout.
    pub fn requests(&mut self) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        if !self.lcp.local_acked {
            let id = self.id();
            self.lcp.request_id = id;
            out.push((LCP, control(CONFIGURE_REQUEST, id, &encode(&self.lcp_options))));
        } else if self.lcp_open() && !self.ipcp.local_acked {
            let id = self.id();
            self.ipcp.request_id = id;
            let address = vec![(IPCP_ADDRESS, self.address.octets().to_vec())];
            out.push((IPCP, control(CONFIGURE_REQUEST, id, &encode(&address))));
        }
        out
    }

    pub fn echo_request(&mut self) -> (u16, Vec<u8>) {
        let id = self.id();
        (LCP, control(ECHO_REQUEST, id, &self.magic.to_be_bytes()))
    }

    pub fn terminate_request(&mut self) -> (u16, Vec<u8>) {
        let id = self.id();
        (LCP, control(TERMINATE_REQUEST, id, &[]))
    }

    pub fn handle(&mut self, protocol: u16, payload: &[u8]) -> Result<Outcome, String> {
        let mut outcome = Outcome::default();
        match protocol {
            IPV4 => {
                if self.up() {
                    outcome.packet = Some(payload.to_vec());
                }
                return Ok(outcome);
            }
            LCP | IPCP => (),
            other => {
                // IPv6CP, CCP and the rest: refuse the protocol once LCP is open.
                if self.lcp_open() {
                    let mut data = other.to_be_bytes().to_vec();
                    data.extend_from_slice(&payload[..payload.len().min(self.peer_mru as usize - 6)]);
                    let id = self.id();
                    outcome.send.push((LCP, control(PROTOCOL_REJECT, id, &data)));
                }
                return Ok(outcome);
            }
        }
        if payload.len() < 4 {
            return Err("The gateway sent a truncated PPP control packet.".into());
        }
        let (code, id) = (payload[0], payload[1]);
        let length = (u16::from_be_bytes([payload[2], payload[3]]) as usize).clamp(4, payload.len());
        let data = &payload[4..length];
        let lcp = protocol == LCP;
        match code {
            CONFIGURE_REQUEST => {
                let (acceptable, rejected): (Vec<_>, Vec<_>) = options(data)?.into_iter().partition(|(kind, value)| {
                    if lcp {
                        match *kind {
                            LCP_MRU => value.len() == 2,
                            LCP_MAGIC => value.len() == 4,
                            // Character escaping means nothing over TLS: any map is fine.
                            LCP_ACCM => value.len() == 4,
                            _ => false,
                        }
                    } else {
                        matches!(*kind, IPCP_ADDRESS | IPCP_PRIMARY_DNS | IPCP_SECONDARY_DNS) && value.len() == 4
                    }
                });
                if !rejected.is_empty() {
                    outcome.send.push((protocol, control(CONFIGURE_REJECT, id, &encode(&rejected))));
                } else {
                    if lcp {
                        if let Some((_, value)) = acceptable.iter().find(|(kind, _)| *kind == LCP_MRU) {
                            self.peer_mru = u16::from_be_bytes([value[0], value[1]]).max(576);
                        }
                        if acceptable.iter().any(|(kind, value)| *kind == LCP_MAGIC && value[..] == self.magic.to_be_bytes()) {
                            return Err("PPP loopback detected: the gateway echoed this side's magic number.".into());
                        }
                        self.lcp.remote_acked = true;
                    } else {
                        self.ipcp.remote_acked = true;
                    }
                    outcome.send.push((protocol, control(CONFIGURE_ACK, id, data)));
                    if lcp && self.lcp_open() {
                        outcome.send.extend(self.requests());
                    }
                }
            }
            CONFIGURE_ACK => {
                let phase = if lcp { &mut self.lcp } else { &mut self.ipcp };
                if id == phase.request_id {
                    phase.local_acked = true;
                    if lcp && self.lcp_open() {
                        outcome.send.extend(self.requests());
                    }
                }
            }
            CONFIGURE_NAK => {
                // Take the values the gateway suggests and ask again.
                for (kind, value) in options(data)? {
                    if lcp {
                        if let Some(option) = self.lcp_options.iter_mut().find(|(own, _)| *own == kind) {
                            if (kind == LCP_MRU && value.len() == 2) || (kind == LCP_MAGIC && value.len() == 4) {
                                option.1 = value;
                            }
                        }
                    } else if kind == IPCP_ADDRESS && value.len() == 4 {
                        self.address = Ipv4Addr::new(value[0], value[1], value[2], value[3]);
                    }
                }
                if lcp {
                    if let Some((_, value)) = self.lcp_options.iter().find(|(kind, _)| *kind == LCP_MAGIC) {
                        self.magic = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                    }
                    if let Some((_, value)) = self.lcp_options.iter().find(|(kind, _)| *kind == LCP_MRU) {
                        self.mru = u16::from_be_bytes([value[0], value[1]]);
                    }
                }
                outcome.send.extend(self.requests());
            }
            CONFIGURE_REJECT => {
                let rejected: Vec<u8> = options(data)?.into_iter().map(|(kind, _)| kind).collect();
                if lcp {
                    self.lcp_options.retain(|(kind, _)| !rejected.contains(kind));
                } else if rejected.contains(&IPCP_ADDRESS) {
                    return Err("The gateway refused the address it assigned.".into());
                }
                outcome.send.extend(self.requests());
            }
            TERMINATE_REQUEST => {
                outcome.send.push((protocol, control(TERMINATE_ACK, id, &[])));
                outcome.terminated = true;
            }
            TERMINATE_ACK => outcome.terminated = true,
            ECHO_REQUEST if lcp => {
                outcome.send.push((LCP, control(ECHO_REPLY, id, &self.magic.to_be_bytes())));
            }
            ECHO_REPLY if lcp => outcome.echo_reply = true,
            _ => (),
        }
        Ok(outcome)
    }
}

/// The current MRU this side announced (after any NAK).
impl Link {
    pub fn mru(&self) -> u16 {
        self.mru
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deliver(link: &mut Link, protocol: u16, payload: Vec<u8>) -> Outcome {
        link.handle(protocol, &payload).unwrap()
    }

    #[test]
    fn frames_round_trip_and_http_refusals_are_reported() {
        let mut deframer = Deframer::default();
        let bytes = frame(IPV4, &[1, 2, 3]);
        assert_eq!(bytes[..8], [0, 11, 0x50, 0x50, 0, 5, 0, 0x21]);
        deframer.push(&bytes[..5]);
        assert_eq!(deframer.next().unwrap(), None);
        deframer.push(&bytes[5..]);
        assert_eq!(deframer.next().unwrap(), Some((IPV4, vec![1, 2, 3])));
        let mut refused = Deframer::default();
        refused.push(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        assert!(refused.next().unwrap_err().contains("403"));
        let mut garbage = Deframer::default();
        garbage.push(&[0, 20, 1, 2, 0, 14, 0, 0]);
        assert!(garbage.next().is_err());
    }

    #[test]
    fn negotiation_opens_lcp_then_ipcp_and_refuses_unknown_options() {
        let address = Ipv4Addr::new(10, 212, 134, 200);
        let mut link = Link::new(0x01020304, 1354, address);
        let first = link.requests();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].0, LCP);
        // The gateway asks for MRU 1354, its magic and protocol field compression (refused).
        let request = control(CONFIGURE_REQUEST, 7, &[1, 4, 0x05, 0x4a, 5, 6, 9, 9, 9, 9, 7, 2]);
        let out = deliver(&mut link, LCP, request);
        assert_eq!(out.send, vec![(LCP, control(CONFIGURE_REJECT, 7, &[7, 2]))]);
        let request = control(CONFIGURE_REQUEST, 8, &[1, 4, 0x05, 0x4a, 5, 6, 9, 9, 9, 9]);
        let out = deliver(&mut link, LCP, request);
        assert_eq!(out.send[0].1[0], CONFIGURE_ACK);
        assert_eq!(link.peer_mru, 1354);
        assert!(!link.lcp_open());
        let ack = control(CONFIGURE_ACK, first[0].1[1], &first[0].1[4..]);
        let out = deliver(&mut link, LCP, ack);
        assert!(link.lcp_open());
        // LCP open: the IPCP request follows with the assigned address.
        assert_eq!(out.send.len(), 1);
        assert_eq!(out.send[0].0, IPCP);
        assert_eq!(out.send[0].1[4..], [IPCP_ADDRESS, 6, 10, 212, 134, 200]);
        let ipcp_id = out.send[0].1[1];
        // The gateway suggests another address: it is taken and requested again.
        let nak = control(CONFIGURE_NAK, ipcp_id, &[IPCP_ADDRESS, 6, 10, 212, 134, 201]);
        let out = deliver(&mut link, IPCP, nak);
        assert_eq!(link.address(), Ipv4Addr::new(10, 212, 134, 201));
        let ipcp_id = out.send[0].1[1];
        deliver(&mut link, IPCP, control(CONFIGURE_ACK, ipcp_id, &out.send[0].1[4..]));
        assert!(!link.up());
        deliver(&mut link, IPCP, control(CONFIGURE_REQUEST, 3, &[IPCP_ADDRESS, 6, 10, 0, 0, 1]));
        assert!(link.up());
        // Data flows; echoes are answered with this side's magic; other protocols are refused.
        assert_eq!(deliver(&mut link, IPV4, vec![0x45, 0]).packet, Some(vec![0x45, 0]));
        let echo = deliver(&mut link, LCP, control(ECHO_REQUEST, 9, &[0, 0, 0, 0]));
        assert_eq!(echo.send, vec![(LCP, control(ECHO_REPLY, 9, &[1, 2, 3, 4]))]);
        let reject = deliver(&mut link, 0x8057, vec![1, 1, 0, 4]);
        assert_eq!(reject.send[0].1[0], PROTOCOL_REJECT);
        assert!(deliver(&mut link, LCP, control(TERMINATE_REQUEST, 4, &[])).terminated);
    }

    #[test]
    fn loopback_and_malformed_options_fail() {
        let mut link = Link::new(0xAABBCCDD, 1354, Ipv4Addr::new(10, 0, 0, 2));
        assert!(link.handle(LCP, &control(CONFIGURE_REQUEST, 1, &[5, 6, 0xAA, 0xBB, 0xCC, 0xDD])).is_err());
        assert!(link.handle(LCP, &control(CONFIGURE_REQUEST, 1, &[1, 9, 0])).is_err());
    }
}
