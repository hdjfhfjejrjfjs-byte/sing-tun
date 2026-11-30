//! Netlink `NFNL_SUBSYS_QUEUE` packet parser, verdict/fwmark calculator,
//! concurrent same-flow coalescer, and Linux NFQueue handler (`nfqueue_linux.go` 1:1 port).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use parking_lot::Mutex;
use sing_tun_core::{AutoRedirectHandler, FlowAction, FlowVerdict, Logger, Result, TunError};
use sing_tun_proto::header::{
    ip_version, Icmpv4, Icmpv4Code, Icmpv4Type, Icmpv6, Icmpv6Code, Icmpv6Type, Ipv4, Ipv6,
    Ipv6Fragment, Tcp, TcpFlags, Udp, DESTINATION_OPTIONS, FRAGMENT, HOP_BY_HOP,
    ICMPV4_MINIMUM_SIZE, ICMPV4_PROTOCOL_NUMBER, ICMPV6_MINIMUM_SIZE, ICMPV6_PROTOCOL_NUMBER,
    IPV4_MINIMUM_SIZE, IPV4_VERSION, IPV6_FRAGMENT_HEADER_SIZE, IPV6_MINIMUM_SIZE, IPV6_VERSION,
    NO_NEXT_HEADER, ROUTING, TCP_MINIMUM_SIZE, TCP_PROTOCOL_NUMBER, UDP_MINIMUM_SIZE,
    UDP_PROTOCOL_NUMBER,
};

use crate::nftables::netlink::{
    iter_nlas, iter_nlmsgs, nl_align, push_nla, NlMsgView, NLM_F_REQUEST,
};

// Linux Netfilter verdicts
pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;
pub const NF_STOLEN: u32 = 2;
pub const NF_QUEUE: u32 = 3;
pub const NF_REPEAT: u32 = 4;

// NFNL_SUBSYS_QUEUE protocol constants (`linux/netfilter/nfnetlink_queue.h`)
pub const NFNL_SUBSYS_QUEUE: u16 = 3;
pub const NFQNL_MSG_PACKET: u16 = 0;
pub const NFQNL_MSG_VERDICT: u16 = 1;
pub const NFQNL_MSG_CONFIG: u16 = 2;

pub const NFQNL_CFG_CMD_BIND: u8 = 1;
pub const NFQNL_CFG_CMD_UNBIND: u8 = 2;
pub const NFQNL_COPY_PACKET: u8 = 2;
pub const NFQA_CFG_F_GSO: u32 = 1 << 2;

const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_MARK: u16 = 3;
const NFQA_PAYLOAD: u16 = 10;

const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;

const IPV6_AUTHENTICATION_HEADER_ID: u8 = 51;

/// 5-tuple flow key used to coalesce concurrent pre-match packets (`flowKey`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// Parsed first packet delivered to `AutoRedirectHandler::judge_flow` (`preMatchPacket`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreMatchPacket {
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub first_packet: Vec<u8>,
}

/// Queued packet descriptor waiting for a verdict (`queuedPacket`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuedPacket {
    pub id: u32,
    pub mark: u32,
}

/// Parsed Netlink `NFQNL_MSG_PACKET` attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NfqPacketAttr {
    pub queue_num: u16,
    pub packet_id: Option<u32>,
    pub hw_protocol: u16,
    pub hook: u8,
    pub mark: Option<u32>,
    pub payload: Option<Vec<u8>>,
}

/// Mark configuration for [`NfqueueHandler`] / [`NfqueueCoalescer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NfqueueMarks {
    pub input_mark: u32,
    pub output_mark: u32,
    pub reset_mark: u32,
    pub tproxy_mark: u32,
    pub mark_mask: u32,
    pub repeat_on_accept: bool,
}

/// Concrete NFQueue verdict + optional updated skb fwmark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictDecision {
    pub packet_id: u32,
    pub verdict: u32,
    pub mark: Option<u32>,
}

/// Walks IPv6 extension headers (including Fragment offset 0 and AH `51`) to find the transport header
/// (`parsePreMatchIPv6Transport` in `nfqueue_linux.go`).
pub fn parse_pre_match_ipv6_transport(packet: &[u8]) -> Option<(u8, usize)> {
    if packet.len() < IPV6_MINIMUM_SIZE {
        return None;
    }
    let mut next_header = Ipv6::new(packet).next_header();
    let mut offset = IPV6_MINIMUM_SIZE;

    loop {
        match next_header {
            HOP_BY_HOP | ROUTING | DESTINATION_OPTIONS => {
                if packet.len() < offset + 2 {
                    return None;
                }
                next_header = packet[offset];
                let ext_len = (usize::from(packet[offset + 1]) + 1) * 8;
                if packet.len() < offset + ext_len {
                    return None;
                }
                offset += ext_len;
            }
            FRAGMENT => {
                if packet.len() < offset + IPV6_FRAGMENT_HEADER_SIZE {
                    return None;
                }
                let frag = Ipv6Fragment::new(&packet[offset..]);
                if frag.fragment_offset() != 0 {
                    return None;
                }
                next_header = frag.next_header();
                offset += IPV6_FRAGMENT_HEADER_SIZE;
            }
            IPV6_AUTHENTICATION_HEADER_ID => {
                if packet.len() < offset + 2 {
                    return None;
                }
                next_header = packet[offset];
                let ext_len = (usize::from(packet[offset + 1]) + 2) * 4;
                if packet.len() < offset + ext_len {
                    return None;
                }
                offset += ext_len;
            }
            NO_NEXT_HEADER => return None,
            _ => return Some((next_header, offset)),
        }
    }
}

/// Parses an IPv4 or IPv6 packet queued from nftables/iptables pre-match chains
/// (`parsePreMatchPacket` in `nfqueue_linux.go`).
pub fn parse_pre_match_packet(packet: &[u8]) -> Option<PreMatchPacket> {
    if packet.is_empty() {
        return None;
    }

    let (protocol, transport_offset, source_ip, dst_ip) = match ip_version(packet) {
        IPV4_VERSION => {
            if packet.len() < IPV4_MINIMUM_SIZE {
                return None;
            }
            let hdr = Ipv4::new(packet);
            let hlen = usize::from(hdr.header_length());
            if hlen < IPV4_MINIMUM_SIZE
                || hlen > packet.len()
                || usize::from(hdr.total_length()) < hlen
                || hdr.fragment_offset() != 0
            {
                return None;
            }
            (
                hdr.transport_protocol(),
                hlen,
                IpAddr::V4(hdr.source_addr()),
                IpAddr::V4(hdr.destination_addr()),
            )
        }
        IPV6_VERSION => {
            if packet.len() < IPV6_MINIMUM_SIZE {
                return None;
            }
            let hdr = Ipv6::new(packet);
            let (proto, off) = parse_pre_match_ipv6_transport(packet)?;
            (
                proto,
                off,
                IpAddr::V6(hdr.source_addr()),
                IpAddr::V6(hdr.destination_addr()),
            )
        }
        _ => return None,
    };

    let transport = packet.get(transport_offset..)?;
    match protocol {
        TCP_PROTOCOL_NUMBER => {
            if transport.len() < TCP_MINIMUM_SIZE {
                return None;
            }
            let tcp = Tcp::new(transport);
            let flags = tcp.flags();
            if !flags.contains(TcpFlags::SYN) || flags.contains(TcpFlags::ACK) {
                return None;
            }
            Some(PreMatchPacket {
                protocol,
                source: SocketAddr::new(source_ip, tcp.source_port()),
                destination: SocketAddr::new(dst_ip, tcp.destination_port()),
                first_packet: Vec::new(),
            })
        }
        UDP_PROTOCOL_NUMBER => {
            if transport.len() < UDP_MINIMUM_SIZE {
                return None;
            }
            let udp = Udp::new(transport);
            let udp_len = usize::from(udp.length());
            if udp_len < UDP_MINIMUM_SIZE {
                return None;
            }
            let clamped = if udp_len < transport.len() {
                &transport[..udp_len]
            } else {
                transport
            };
            Some(PreMatchPacket {
                protocol,
                source: SocketAddr::new(source_ip, udp.source_port()),
                destination: SocketAddr::new(dst_ip, udp.destination_port()),
                first_packet: Udp::new(clamped).payload().to_vec(),
            })
        }
        ICMPV4_PROTOCOL_NUMBER => {
            if !source_ip.is_ipv4() || transport.len() < ICMPV4_MINIMUM_SIZE {
                return None;
            }
            let icmp = Icmpv4::new(transport);
            if icmp.icmp_type() != Icmpv4Type::ECHO || icmp.code() != Icmpv4Code::UNUSED {
                return None;
            }
            let ident = icmp.ident();
            Some(PreMatchPacket {
                protocol,
                source: SocketAddr::new(source_ip, ident),
                destination: SocketAddr::new(dst_ip, ident),
                first_packet: Vec::new(),
            })
        }
        ICMPV6_PROTOCOL_NUMBER => {
            if !source_ip.is_ipv6() || transport.len() < ICMPV6_MINIMUM_SIZE {
                return None;
            }
            let icmp = Icmpv6::new(transport);
            if icmp.icmp_type() != Icmpv6Type::ECHO_REQUEST || icmp.code() != Icmpv6Code::UNUSED {
                return None;
            }
            let ident = icmp.ident();
            Some(PreMatchPacket {
                protocol,
                source: SocketAddr::new(source_ip, ident),
                destination: SocketAddr::new(dst_ip, ident),
                first_packet: Vec::new(),
            })
        }
        _ => None,
    }
}

/// Computes `(verdict, raw_mark)` for an accepted packet (`acceptVerdict`).
pub fn accept_verdict(packet: &PreMatchPacket, marks: &NfqueueMarks) -> (u32, u32) {
    if !marks.repeat_on_accept {
        return (NF_ACCEPT, 0);
    }
    if packet.protocol != TCP_PROTOCOL_NUMBER {
        return (NF_REPEAT, marks.input_mark);
    }
    if packet.destination.is_ipv6() {
        if marks.tproxy_mark != 0 {
            return (NF_REPEAT, marks.tproxy_mark);
        }
        return (NF_REPEAT, marks.input_mark);
    }
    (NF_ACCEPT, 0)
}

/// Computes the exact [`VerdictDecision`] (including `markMask` bit preservation) for `queued`
/// (`applyVerdict` + `setVerdict` in `nfqueue_linux.go`).
pub fn compute_verdict_decision(
    queued: QueuedPacket,
    packet: &PreMatchPacket,
    flow_verdict: &FlowVerdict,
    marks: &NfqueueMarks,
) -> VerdictDecision {
    let (verdict, raw_mark) = match flow_verdict.action {
        FlowAction::Bypass => (NF_REPEAT, marks.output_mark),
        FlowAction::Reject => {
            if packet.protocol == TCP_PROTOCOL_NUMBER {
                (NF_REPEAT, marks.reset_mark)
            } else {
                (NF_REPEAT, marks.input_mark)
            }
        }
        FlowAction::Drop => (NF_DROP, 0),
        FlowAction::Flow | FlowAction::HijackDNS => (NF_REPEAT, marks.input_mark),
        FlowAction::Accept => {
            if packet.protocol == TCP_PROTOCOL_NUMBER {
                accept_verdict(packet, marks)
            } else {
                (NF_REPEAT, marks.input_mark)
            }
        }
    };

    let final_mark = if raw_mark != 0 {
        if marks.mark_mask != 0 {
            Some((queued.mark & !marks.mark_mask) | raw_mark)
        } else {
            Some(raw_mark)
        }
    } else {
        None
    };

    VerdictDecision {
        packet_id: queued.id,
        verdict,
        mark: final_mark,
    }
}

// ============================================================================
// Pure-Rust Netlink `NFNL_SUBSYS_QUEUE` Codec
// ============================================================================

pub const fn nfq_nlmsg_type(sub: u16) -> u16 {
    (NFNL_SUBSYS_QUEUE << 8) | sub
}

fn push_nfq_nlmsg(
    out: &mut Vec<u8>,
    sub_type: u16,
    flags: u16,
    seq: u32,
    af_family: u8,
    queue_num: u16,
    attrs: &[u8],
) {
    let total_len = 16 + 4 + nl_align(attrs.len());
    out.extend_from_slice(&(total_len as u32).to_ne_bytes());
    out.extend_from_slice(&nfq_nlmsg_type(sub_type).to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.push(af_family);
    out.push(0); // NFNETLINK_V0
    out.extend_from_slice(&queue_num.to_be_bytes());
    out.extend_from_slice(attrs);
    let pad = nl_align(attrs.len()) - attrs.len();
    for _ in 0..pad {
        out.push(0);
    }
}

/// Encodes `NFQNL_MSG_CONFIG` bind + copy_packet + maxlen + GSO flags.
pub fn encode_nfq_config_bind(
    queue_num: u16,
    max_packet_len: u32,
    max_queue_len: u32,
    gso: bool,
    seq: u32,
) -> Vec<u8> {
    let mut attrs = Vec::with_capacity(64);
    // nfqnl_msg_config_cmd { command: BIND(1), pad: 0, pf: AF_UNSPEC(0) }
    push_nla(&mut attrs, NFQA_CFG_CMD, &[NFQNL_CFG_CMD_BIND, 0, 0, 0]);
    // nfqnl_msg_config_params { copy_range: __be32, copy_mode: u8 }
    let mut params = [0u8; 5];
    params[..4].copy_from_slice(&max_packet_len.to_be_bytes());
    params[4] = NFQNL_COPY_PACKET;
    push_nla(&mut attrs, NFQA_CFG_PARAMS, &params);
    push_nla(
        &mut attrs,
        NFQA_CFG_QUEUE_MAXLEN,
        &max_queue_len.to_be_bytes(),
    );
    if gso {
        push_nla(&mut attrs, NFQA_CFG_FLAGS, &NFQA_CFG_F_GSO.to_be_bytes());
        push_nla(&mut attrs, NFQA_CFG_MASK, &NFQA_CFG_F_GSO.to_be_bytes());
    }
    let mut out = Vec::with_capacity(96);
    push_nfq_nlmsg(
        &mut out,
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | 0x0004, // NLM_F_ACK
        seq,
        0,
        queue_num,
        &attrs,
    );
    out
}

/// Encodes `NFQNL_MSG_CONFIG` unbind command for `queue_num`.
pub fn encode_nfq_config_unbind(queue_num: u16, seq: u32) -> Vec<u8> {
    let mut attrs = Vec::with_capacity(16);
    push_nla(&mut attrs, NFQA_CFG_CMD, &[NFQNL_CFG_CMD_UNBIND, 0, 0, 0]);
    let mut out = Vec::with_capacity(48);
    push_nfq_nlmsg(
        &mut out,
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST,
        seq,
        0,
        queue_num,
        &attrs,
    );
    out
}

/// Encodes `NFQNL_MSG_VERDICT` (with optional `NFQA_MARK`).
pub fn encode_nfq_verdict(queue_num: u16, decision: VerdictDecision, seq: u32) -> Vec<u8> {
    let mut attrs = Vec::with_capacity(32);
    let mut hdr = [0u8; 8];
    hdr[..4].copy_from_slice(&decision.verdict.to_be_bytes());
    hdr[4..8].copy_from_slice(&decision.packet_id.to_be_bytes());
    push_nla(&mut attrs, NFQA_VERDICT_HDR, &hdr);
    if let Some(mark) = decision.mark {
        push_nla(&mut attrs, NFQA_MARK, &mark.to_be_bytes());
    }
    let mut out = Vec::with_capacity(64);
    push_nfq_nlmsg(
        &mut out,
        NFQNL_MSG_VERDICT,
        NLM_F_REQUEST,
        seq,
        0,
        queue_num,
        &attrs,
    );
    out
}

/// Decodes an `NFQNL_MSG_VERDICT` Netlink message back into `(queue_num, VerdictDecision)`.
pub fn decode_nfq_verdict(msg: &NlMsgView<'_>) -> Option<(u16, VerdictDecision)> {
    if msg.msg_type != nfq_nlmsg_type(NFQNL_MSG_VERDICT) || msg.payload.len() < 4 {
        return None;
    }
    let queue_num = u16::from_be_bytes([msg.payload[2], msg.payload[3]]);
    let mut verdict = None;
    let mut packet_id = None;
    let mut mark = None;
    for (t, v) in iter_nlas(&msg.payload[4..]) {
        match t {
            NFQA_VERDICT_HDR if v.len() >= 8 => {
                verdict = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
                packet_id = Some(u32::from_be_bytes([v[4], v[5], v[6], v[7]]));
            }
            NFQA_MARK if v.len() >= 4 => {
                mark = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
            }
            _ => {}
        }
    }
    Some((
        queue_num,
        VerdictDecision {
            packet_id: packet_id?,
            verdict: verdict?,
            mark,
        },
    ))
}

/// Encodes a synthetic `NFQNL_MSG_PACKET` message (useful for unit testing the Netlink parser).
pub fn encode_nfq_packet_msg(
    queue_num: u16,
    packet_id: u32,
    hw_protocol: u16,
    hook: u8,
    mark: Option<u32>,
    payload: &[u8],
    seq: u32,
) -> Vec<u8> {
    let mut attrs = Vec::with_capacity(32 + payload.len());
    let mut phdr = [0u8; 7];
    phdr[..4].copy_from_slice(&packet_id.to_be_bytes());
    phdr[4..6].copy_from_slice(&hw_protocol.to_be_bytes());
    phdr[6] = hook;
    push_nla(&mut attrs, NFQA_PACKET_HDR, &phdr);
    if let Some(m) = mark {
        push_nla(&mut attrs, NFQA_MARK, &m.to_be_bytes());
    }
    push_nla(&mut attrs, NFQA_PAYLOAD, payload);
    let mut out = Vec::with_capacity(64 + payload.len());
    push_nfq_nlmsg(&mut out, NFQNL_MSG_PACKET, 0, seq, 0, queue_num, &attrs);
    out
}

/// Parses an `NFQNL_MSG_PACKET` Netlink message into [`NfqPacketAttr`].
pub fn parse_nfq_packet_msg(msg: &NlMsgView<'_>) -> Option<NfqPacketAttr> {
    if msg.msg_type != nfq_nlmsg_type(NFQNL_MSG_PACKET) || msg.payload.len() < 4 {
        return None;
    }
    let queue_num = u16::from_be_bytes([msg.payload[2], msg.payload[3]]);
    let mut packet_id = None;
    let mut hw_protocol = 0u16;
    let mut hook = 0u8;
    let mut mark = None;
    let mut payload = None;

    for (t, v) in iter_nlas(&msg.payload[4..]) {
        match t {
            NFQA_PACKET_HDR if v.len() >= 7 => {
                packet_id = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
                hw_protocol = u16::from_be_bytes([v[4], v[5]]);
                hook = v[6];
            }
            NFQA_MARK if v.len() >= 4 => {
                mark = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
            }
            NFQA_PAYLOAD => {
                payload = Some(v.to_vec());
            }
            _ => {}
        }
    }

    Some(NfqPacketAttr {
        queue_num,
        packet_id,
        hw_protocol,
        hook,
        mark,
        payload,
    })
}

// ============================================================================
// VerdictSink & Concurrent Same-Flow Coalescer State Machine
// ============================================================================

pub trait VerdictSink: Send + Sync {
    fn send_verdict(&self, decision: VerdictDecision) -> Result<()>;
}

/// Cross-platform NFQueue packet dispatcher & concurrent same-`FlowKey` coalescer
/// (`nfqueueHandler.handlePacket` + `judge` in `nfqueue_linux.go`).
pub struct NfqueueCoalescer {
    handler: Arc<dyn AutoRedirectHandler>,
    sink: Arc<dyn VerdictSink>,
    logger: Arc<dyn Logger>,
    marks: NfqueueMarks,
    closed: Arc<AtomicBool>,
    judging: Arc<Mutex<HashMap<FlowKey, Vec<QueuedPacket>>>>,
}

impl NfqueueCoalescer {
    pub fn new(
        handler: Arc<dyn AutoRedirectHandler>,
        sink: Arc<dyn VerdictSink>,
        logger: Arc<dyn Logger>,
        marks: NfqueueMarks,
    ) -> Self {
        Self {
            handler,
            sink,
            logger,
            marks,
            closed: Arc::new(AtomicBool::new(false)),
            judging: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub fn handle_packet(&self, attr: NfqPacketAttr) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let (Some(packet_id), Some(payload)) = (attr.packet_id, attr.payload.as_deref()) else {
            return;
        };
        let queued = QueuedPacket {
            id: packet_id,
            mark: attr.mark.unwrap_or(0),
        };
        let Some(packet) = parse_pre_match_packet(payload) else {
            let _ = self.sink.send_verdict(VerdictDecision {
                packet_id: queued.id,
                verdict: NF_ACCEPT,
                mark: None,
            });
            return;
        };

        let key = FlowKey {
            protocol: packet.protocol,
            source: packet.source,
            destination: packet.destination,
        };

        {
            let mut guard = self.judging.lock();
            if let Some(waiting) = guard.get_mut(&key) {
                waiting.push(queued);
                return;
            }
            guard.insert(key, vec![queued]);
        }

        let handler = Arc::clone(&self.handler);
        let sink = Arc::clone(&self.sink);
        let logger = Arc::clone(&self.logger);
        let judging = Arc::clone(&self.judging);
        let closed = Arc::clone(&self.closed);
        let marks = self.marks;

        thread::spawn(move || {
            let verdict = handler.judge_flow(
                packet.protocol,
                packet.source,
                packet.destination,
                &packet.first_packet,
            );
            loop {
                let batch = {
                    let mut guard = judging.lock();
                    let Some(entry) = guard.get_mut(&key) else {
                        return;
                    };
                    if entry.is_empty() {
                        guard.remove(&key);
                        return;
                    }
                    std::mem::take(entry)
                };
                for q in batch {
                    let decision = compute_verdict_decision(q, &packet, &verdict, &marks);
                    if let Err(err) = sink.send_verdict(decision) {
                        if !closed.load(Ordering::Acquire) {
                            logger.trace(&format!("set verdict: {err}"));
                        }
                    }
                }
            }
        });
    }
}

// ============================================================================
// Linux Kernel NFQueue Netlink Handler
// ============================================================================

pub struct NfqueueHandler {
    handler: Arc<dyn AutoRedirectHandler>,
    logger: Arc<dyn Logger>,
    queue: u16,
    marks: NfqueueMarks,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    runtime: Mutex<Option<linux_nfq::LinuxNfqRuntime>>,
}

impl NfqueueHandler {
    pub fn new(
        handler: Arc<dyn AutoRedirectHandler>,
        logger: Arc<dyn Logger>,
        queue: u16,
        marks: NfqueueMarks,
    ) -> Self {
        Self {
            handler,
            logger,
            queue,
            marks,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            runtime: Mutex::new(None),
        }
    }

    pub fn queue(&self) -> u16 {
        self.queue
    }

    pub fn marks(&self) -> NfqueueMarks {
        self.marks
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn start(&self) -> Result<()> {
        let rt = linux_nfq::LinuxNfqRuntime::start(
            Arc::clone(&self.handler),
            Arc::clone(&self.logger),
            self.queue,
            self.marks,
        )?;
        *self.runtime.lock() = Some(rt);
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub fn start(&self) -> Result<()> {
        let _ = (&self.handler, &self.logger, &iter_nlmsgs);
        Err(TunError::Unsupported(
            "nfqueue is only supported on Linux and Android",
        ))
    }

    pub fn close(&self) -> Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(mut rt) = self.runtime.lock().take() {
            rt.stop();
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
mod linux_nfq {
    use super::*;
    use std::io;
    use std::os::fd::RawFd;
    use std::sync::atomic::AtomicU32;
    use std::thread::JoinHandle;

    const NETLINK_NETFILTER: libc::c_int = 12;
    const SOL_NETLINK: libc::c_int = 270;
    const NETLINK_NO_ENOBUFS: libc::c_int = 5;

    struct NetlinkVerdictSink {
        fd: RawFd,
        queue: u16,
        seq: AtomicU32,
        write_lock: Mutex<()>,
    }

    impl VerdictSink for NetlinkVerdictSink {
        fn send_verdict(&self, decision: VerdictDecision) -> Result<()> {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let msg = encode_nfq_verdict(self.queue, decision, seq);
            let _guard = self.write_lock.lock();
            // SAFETY: `send` on valid `AF_NETLINK` socket protected by `write_lock`.
            let rc =
                unsafe { libc::send(self.fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
            if rc < 0 {
                return Err(io::Error::last_os_error().into());
            }
            Ok(())
        }
    }

    pub struct LinuxNfqRuntime {
        fd: RawFd,
        queue: u16,
        closed: Arc<AtomicBool>,
        coalescer: Arc<NfqueueCoalescer>,
        join: Option<JoinHandle<()>>,
    }

    impl LinuxNfqRuntime {
        pub fn start(
            handler: Arc<dyn AutoRedirectHandler>,
            logger: Arc<dyn Logger>,
            queue: u16,
            marks: NfqueueMarks,
        ) -> Result<Self> {
            // SAFETY: open `AF_NETLINK` `NETLINK_NETFILTER` socket.
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    NETLINK_NETFILTER,
                )
            };
            if fd < 0 {
                return Err(TunError::other(format!(
                    "open nfqueue: {}",
                    io::Error::last_os_error()
                )));
            }

            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as u16;
            let rc = unsafe {
                libc::bind(
                    fd,
                    &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(TunError::other(format!("bind nfqueue: {err}")));
            }

            let one: libc::c_int = 1;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    SOL_NETLINK,
                    NETLINK_NO_ENOBUFS,
                    &one as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(TunError::other(format!("set nfqueue option: {err}")));
            }

            let bind_msg = encode_nfq_config_bind(queue, 0xFFFF, 4096, true, 1);
            let sent = unsafe {
                libc::send(
                    fd,
                    bind_msg.as_ptr() as *const libc::c_void,
                    bind_msg.len(),
                    0,
                )
            };
            if sent < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(TunError::other(format!("register nfqueue: {err}")));
            }

            // Read bind ACK
            let mut ack_buf = [0u8; 1024];
            let ack_n = unsafe {
                libc::recv(
                    fd,
                    ack_buf.as_mut_ptr() as *mut libc::c_void,
                    ack_buf.len(),
                    0,
                )
            };
            if ack_n < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(TunError::other(format!("register nfqueue ack: {err}")));
            }
            for msg in iter_nlmsgs(&ack_buf[..ack_n as usize]) {
                if msg.msg_type == 2 && msg.payload.len() >= 4 {
                    let code = i32::from_ne_bytes([
                        msg.payload[0],
                        msg.payload[1],
                        msg.payload[2],
                        msg.payload[3],
                    ]);
                    if code < 0 {
                        unsafe { libc::close(fd) };
                        return Err(TunError::other(format!(
                            "register nfqueue: {}",
                            io::Error::from_raw_os_error(-code)
                        )));
                    }
                }
            }

            let sink = Arc::new(NetlinkVerdictSink {
                fd,
                queue,
                seq: AtomicU32::new(2),
                write_lock: Mutex::new(()),
            });
            let coalescer = Arc::new(NfqueueCoalescer::new(
                handler,
                sink,
                Arc::clone(&logger),
                marks,
            ));
            let closed = Arc::new(AtomicBool::new(false));
            let closed_bg = Arc::clone(&closed);
            let coalescer_bg = Arc::clone(&coalescer);

            let join = thread::spawn(move || {
                let mut buf = vec![0u8; 65535 + 4096];
                while !closed_bg.load(Ordering::Acquire) {
                    // SAFETY: `recv` on valid Netlink fd; woken by `shutdown` in `stop()`.
                    let n = unsafe {
                        libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
                    };
                    if n <= 0 {
                        if closed_bg.load(Ordering::Acquire) {
                            break;
                        }
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        logger.error(&format!("nfqueue error: {err}"));
                        break;
                    }
                    for msg in iter_nlmsgs(&buf[..n as usize]) {
                        if let Some(attr) = parse_nfq_packet_msg(&msg) {
                            coalescer_bg.handle_packet(attr);
                        }
                    }
                }
            });

            Ok(Self {
                fd,
                queue,
                closed,
                coalescer,
                join: Some(join),
            })
        }

        pub fn stop(&mut self) {
            self.closed.store(true, Ordering::Release);
            self.coalescer.close();
            if self.fd >= 0 {
                let unbind = encode_nfq_config_unbind(self.queue, 0);
                unsafe {
                    let _ = libc::send(
                        self.fd,
                        unbind.as_ptr() as *const libc::c_void,
                        unbind.len(),
                        libc::MSG_DONTWAIT,
                    );
                    libc::shutdown(self.fd, libc::SHUT_RDWR);
                }
            }
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
            if self.fd >= 0 {
                unsafe { libc::close(self.fd) };
                self.fd = -1;
            }
        }
    }

    impl Drop for LinuxNfqRuntime {
        fn drop(&mut self) {
            self.stop();
        }
    }
}
