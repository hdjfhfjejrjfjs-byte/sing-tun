//! IPv4/IPv6/TCP/UDP/ICMP packet parsing, checksums, fragmentation, echo reply,
//! and ICMP error/TCP reset builders (`flow_parse.go`, `flow_reject.go`, `icmp_error.go`, `flow_mtu.go` parity).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use sing_tun_proto::checksum;
use sing_tun_proto::header::{
    icmpv4_checksum, icmpv6_checksum, ip_version, pseudo_header_checksum,
    skip_ipv6_extension_headers, Icmpv4, Icmpv4Code, Icmpv4Mut, Icmpv4Type, Icmpv6, Icmpv6Code,
    Icmpv6Mut, Icmpv6Type, Ipv4, Ipv4Fields, Ipv4Mut, Ipv6, Ipv6Fields, Ipv6FragmentMut, Ipv6Mut,
    Tcp, TcpFields, TcpFlags, TcpMut, Udp, UdpFields, UdpMut, DESTINATION_OPTIONS, FRAGMENT,
    HOP_BY_HOP, ICMPV4_MINIMUM_SIZE, ICMPV4_PROTOCOL_NUMBER, ICMPV6_ERROR_HEADER_SIZE,
    ICMPV6_MINIMUM_SIZE, ICMPV6_PROTOCOL_NUMBER, IPV4_FLAG_MORE_FRAGMENTS, IPV4_MINIMUM_MTU,
    IPV4_MINIMUM_PROCESSABLE_DATAGRAM_SIZE, IPV4_MINIMUM_SIZE, IPV4_VERSION,
    IPV6_FRAGMENT_HEADER_SIZE, IPV6_MINIMUM_MTU, IPV6_MINIMUM_SIZE, IPV6_VERSION, ROUTING,
    TCP_MINIMUM_SIZE, TCP_PROTOCOL_NUMBER, UDP_MINIMUM_SIZE, UDP_PROTOCOL_NUMBER,
};

/// Default TTL / Hop Limit used on synthesized stack packets (`64`).
pub const SYNTHESIZED_TTL: u8 = 64;

/// 5-tuple flow key (`flowKey` parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

impl FlowKey {
    #[inline]
    pub const fn new(protocol: u8, source: SocketAddr, destination: SocketAddr) -> Self {
        Self {
            protocol,
            source,
            destination,
        }
    }

    #[inline]
    pub const fn reversed(self) -> Self {
        Self {
            protocol: self.protocol,
            source: self.destination,
            destination: self.source,
        }
    }
}

/// Parsed L3 + L4 packet summary (`forwardPacket` parity).
#[derive(Clone, Copy, Debug)]
pub struct ParsedPacket {
    pub ip_version: u8,
    pub protocol: u8,
    pub ip_total_len: usize,
    pub transport_offset: usize,
    pub transport_len: usize,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub tcp_flags: TcpFlags,
    pub icmp_type: u8,
    pub fragment: bool,
    pub has_flow: bool,
}

impl ParsedPacket {
    #[inline]
    pub const fn flow_key(&self) -> FlowKey {
        FlowKey {
            protocol: self.protocol,
            source: self.source,
            destination: self.destination,
        }
    }

    #[inline]
    pub fn is_pure_tcp_syn(&self) -> bool {
        self.protocol == TCP_PROTOCOL_NUMBER
            && self.tcp_flags.contains(TcpFlags::SYN)
            && !self.tcp_flags.contains(TcpFlags::ACK)
    }

    #[inline]
    pub fn is_icmp_error(&self) -> bool {
        match self.protocol {
            ICMPV4_PROTOCOL_NUMBER => Icmpv4Type(self.icmp_type).is_error_type(),
            ICMPV6_PROTOCOL_NUMBER => Icmpv6Type(self.icmp_type).is_error_type(),
            _ => false,
        }
    }

    #[inline]
    pub fn transport_slice<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        &packet[self.transport_offset..self.transport_offset + self.transport_len]
    }
}

/// Reports whether `ip` is a global unicast address according to Go's `netip.Addr.IsGlobalUnicast()`
/// (excludes unspecified, broadcast, loopback, multicast, and link-local; includes RFC 1918 / ULA).
pub fn is_go_global_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_loopback()
                || v4.is_multicast()
                || (o[0] == 169 && o[1] == 254))
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (o[0] == 0xfe && (o[1] & 0xc0) == 0x80))
        }
    }
}

/// Parses an IPv4 or IPv6 packet (`parseForwardPacket` parity).
pub fn parse_forward_packet(packet: &[u8]) -> Option<ParsedPacket> {
    match ip_version(packet) {
        IPV4_VERSION => {
            let ip = Ipv4::new_checked(packet)?;
            let hlen = ip.header_length() as usize;
            let tlen = ip.total_length() as usize;
            let proto = ip.protocol();
            let src_ip = IpAddr::V4(ip.source_addr());
            let dst_ip = IpAddr::V4(ip.destination_addr());
            let mut parsed = ParsedPacket {
                ip_version: 4,
                protocol: proto,
                ip_total_len: tlen,
                transport_offset: hlen,
                transport_len: tlen - hlen,
                source: SocketAddr::new(src_ip, 0),
                destination: SocketAddr::new(dst_ip, 0),
                tcp_flags: TcpFlags::empty(),
                icmp_type: 0,
                fragment: false,
                has_flow: false,
            };
            if ip.more() || ip.fragment_offset() != 0 {
                parsed.fragment = true;
                return Some(parsed);
            }
            parse_transport_fields(&packet[hlen..tlen], &mut parsed);
            Some(parsed)
        }
        IPV6_VERSION => {
            let ip = Ipv6::new_checked(packet)?;
            let plen = ip.payload_length() as usize;
            let tlen = IPV6_MINIMUM_SIZE + plen;
            let proto = ip.next_header();
            let src_ip = IpAddr::V6(ip.source_addr());
            let dst_ip = IpAddr::V6(ip.destination_addr());
            let mut parsed = ParsedPacket {
                ip_version: 6,
                protocol: proto,
                ip_total_len: tlen,
                transport_offset: IPV6_MINIMUM_SIZE,
                transport_len: plen,
                source: SocketAddr::new(src_ip, 0),
                destination: SocketAddr::new(dst_ip, 0),
                tcp_flags: TcpFlags::empty(),
                icmp_type: 0,
                fragment: false,
                has_flow: false,
            };
            match proto {
                HOP_BY_HOP | ROUTING | DESTINATION_OPTIONS => return None,
                FRAGMENT => {
                    parsed.fragment = true;
                    return Some(parsed);
                }
                _ => {}
            }
            parse_transport_fields(&packet[IPV6_MINIMUM_SIZE..tlen], &mut parsed);
            Some(parsed)
        }
        _ => None,
    }
}

fn parse_transport_fields(payload: &[u8], parsed: &mut ParsedPacket) {
    match parsed.protocol {
        TCP_PROTOCOL_NUMBER => {
            if payload.len() < TCP_MINIMUM_SIZE {
                return;
            }
            let tcp = Tcp::new(payload);
            let doff = tcp.data_offset() as usize;
            if doff < TCP_MINIMUM_SIZE || doff > payload.len() {
                return;
            }
            parsed.source.set_port(tcp.source_port());
            parsed.destination.set_port(tcp.destination_port());
            parsed.tcp_flags = tcp.flags();
            parsed.has_flow = true;
        }
        UDP_PROTOCOL_NUMBER => {
            if payload.len() < UDP_MINIMUM_SIZE {
                return;
            }
            let udp = Udp::new(payload);
            parsed.source.set_port(udp.source_port());
            parsed.destination.set_port(udp.destination_port());
            parsed.has_flow = true;
        }
        ICMPV4_PROTOCOL_NUMBER => {
            if payload.len() < ICMPV4_MINIMUM_SIZE {
                return;
            }
            let icmp = Icmpv4::new(payload);
            parsed.icmp_type = icmp.icmp_type().as_u8();
            if matches!(icmp.icmp_type(), Icmpv4Type::ECHO | Icmpv4Type::ECHO_REPLY) {
                let id = icmp.ident();
                parsed.source.set_port(id);
                parsed.destination.set_port(id);
                parsed.has_flow = true;
            }
        }
        ICMPV6_PROTOCOL_NUMBER => {
            if payload.len() < ICMPV6_MINIMUM_SIZE {
                return;
            }
            let icmp = Icmpv6::new(payload);
            parsed.icmp_type = icmp.icmp_type().as_u8();
            if matches!(
                icmp.icmp_type(),
                Icmpv6Type::ECHO_REQUEST | Icmpv6Type::ECHO_REPLY
            ) {
                let id = icmp.ident();
                parsed.source.set_port(id);
                parsed.destination.set_port(id);
                parsed.has_flow = true;
            }
        }
        _ => {}
    }
}

/// Validates L4 checksum on `packet` (`goValidateTransportChecksum` parity).
pub fn validate_transport_checksum(packet: &[u8], parsed: &ParsedPacket) -> bool {
    let mut transport = parsed.transport_slice(packet);
    match parsed.protocol {
        TCP_PROTOCOL_NUMBER => {
            if transport.len() < TCP_MINIMUM_SIZE {
                return false;
            }
        }
        UDP_PROTOCOL_NUMBER => {
            if transport.len() < UDP_MINIMUM_SIZE {
                return false;
            }
            let udp = Udp::new(transport);
            let len = udp.length() as usize;
            if len < UDP_MINIMUM_SIZE || len > transport.len() {
                return false;
            }
            if udp.checksum() == 0 {
                return parsed.ip_version == 4;
            }
            transport = &transport[..len];
        }
        ICMPV4_PROTOCOL_NUMBER => {
            return transport.len() >= ICMPV4_MINIMUM_SIZE
                && checksum::checksum(transport, 0) == 0xffff;
        }
        ICMPV6_PROTOCOL_NUMBER => {
            if transport.len() < ICMPV6_MINIMUM_SIZE {
                return false;
            }
        }
        _ => return true,
    }
    let partial = if parsed.ip_version == 4 {
        let ip = Ipv4::new(&packet[..parsed.ip_total_len]);
        pseudo_header_checksum(
            parsed.protocol,
            ip.source_address_slice(),
            ip.destination_address_slice(),
            transport.len() as u16,
        )
    } else {
        let ip = Ipv6::new(&packet[..parsed.ip_total_len]);
        pseudo_header_checksum(
            parsed.protocol,
            ip.source_address_slice(),
            ip.destination_address_slice(),
            transport.len() as u16,
        )
    };
    checksum::checksum(transport, partial) == 0xffff
}

/// Embedded packet inside an ICMPv4 / ICMPv6 error payload (`embeddedPacket` parity).
#[derive(Clone, Copy, Debug)]
pub struct EmbeddedPacket<'a> {
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: &'a [u8],
}

impl<'a> EmbeddedPacket<'a> {
    #[inline]
    pub const fn flow_key(&self) -> FlowKey {
        FlowKey {
            protocol: self.protocol,
            source: self.source,
            destination: self.destination,
        }
    }
}

/// Extracts the embedded offending packet from an ICMP error message (`parseEmbedded` parity).
pub fn parse_embedded<'a>(packet: &'a [u8], parsed: &ParsedPacket) -> Option<EmbeddedPacket<'a>> {
    let transport = parsed.transport_slice(packet);
    let inner_offset = match parsed.protocol {
        ICMPV4_PROTOCOL_NUMBER => ICMPV4_MINIMUM_SIZE,
        ICMPV6_PROTOCOL_NUMBER => ICMPV6_ERROR_HEADER_SIZE,
        _ => return None,
    };
    if transport.len() <= inner_offset {
        return None;
    }
    let inner = &transport[inner_offset..];
    match ip_version(inner) {
        IPV4_VERSION => {
            if inner.len() < IPV4_MINIMUM_SIZE {
                return None;
            }
            let ip = Ipv4::new(inner);
            let hlen = ip.header_length() as usize;
            if hlen < IPV4_MINIMUM_SIZE || hlen > inner.len() {
                return None;
            }
            parse_embedded_transport(
                &inner[hlen..],
                ip.protocol(),
                IpAddr::V4(ip.source_addr()),
                IpAddr::V4(ip.destination_addr()),
            )
        }
        IPV6_VERSION => {
            if inner.len() < IPV6_MINIMUM_SIZE {
                return None;
            }
            let ip = Ipv6::new(inner);
            let (proto, skipped, _, present) =
                skip_ipv6_extension_headers(ip.next_header(), &inner[IPV6_MINIMUM_SIZE..]);
            if !present {
                return None;
            }
            parse_embedded_transport(
                &inner[IPV6_MINIMUM_SIZE + skipped..],
                proto,
                IpAddr::V6(ip.source_addr()),
                IpAddr::V6(ip.destination_addr()),
            )
        }
        _ => None,
    }
}

fn parse_embedded_transport(
    payload: &[u8],
    protocol: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> Option<EmbeddedPacket<'_>> {
    match protocol {
        TCP_PROTOCOL_NUMBER | UDP_PROTOCOL_NUMBER => {
            if payload.len() < 4 {
                return None;
            }
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            Some(EmbeddedPacket {
                protocol,
                source: SocketAddr::new(src_ip, src_port),
                destination: SocketAddr::new(dst_ip, dst_port),
                payload,
            })
        }
        _ => None,
    }
}

/// Returns `Some(mtu)` if `parsed` is an ICMPv4 Fragmentation Needed or ICMPv6 Packet Too Big.
pub fn icmp_packet_too_big(packet: &[u8], parsed: &ParsedPacket) -> Option<usize> {
    let transport = parsed.transport_slice(packet);
    match parsed.protocol {
        ICMPV4_PROTOCOL_NUMBER => {
            let icmp = Icmpv4::new(transport);
            if icmp.icmp_type() == Icmpv4Type::DST_UNREACHABLE
                && icmp.code() == Icmpv4Code::FRAGMENTATION_NEEDED
            {
                Some(icmp.mtu() as usize)
            } else {
                None
            }
        }
        ICMPV6_PROTOCOL_NUMBER => {
            let icmp = Icmpv6::new(transport);
            if icmp.icmp_type() == Icmpv6Type::PACKET_TOO_BIG {
                Some(icmp.mtu() as usize)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Maps an ICMPv4 / ICMPv6 destination unreachable / time exceeded message to `std::io::Error`.
pub fn icmp_to_io_error(packet: &[u8], parsed: &ParsedPacket) -> Option<std::io::Error> {
    let transport = parsed.transport_slice(packet);
    match parsed.protocol {
        ICMPV4_PROTOCOL_NUMBER => {
            let icmp = Icmpv4::new(transport);
            match icmp.icmp_type() {
                Icmpv4Type::DST_UNREACHABLE => match icmp.code() {
                    Icmpv4Code::PORT_UNREACHABLE => Some(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "go: port unreachable",
                    )),
                    Icmpv4Code::NET_PROHIBITED
                    | Icmpv4Code::HOST_PROHIBITED
                    | Icmpv4Code::ADMIN_PROHIBITED => Some(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "go: prohibited",
                    )),
                    _ => Some(std::io::Error::new(
                        std::io::ErrorKind::HostUnreachable,
                        "go: destination unreachable",
                    )),
                },
                Icmpv4Type::TIME_EXCEEDED => Some(std::io::Error::new(
                    std::io::ErrorKind::HostUnreachable,
                    "go: time exceeded",
                )),
                _ => None,
            }
        }
        ICMPV6_PROTOCOL_NUMBER => {
            let icmp = Icmpv6::new(transport);
            match icmp.icmp_type() {
                Icmpv6Type::DST_UNREACHABLE => match icmp.code() {
                    Icmpv6Code::PORT_UNREACHABLE => Some(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "go: port unreachable",
                    )),
                    Icmpv6Code::PROHIBITED => Some(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "go: prohibited",
                    )),
                    _ => Some(std::io::Error::new(
                        std::io::ErrorKind::HostUnreachable,
                        "go: destination unreachable",
                    )),
                },
                Icmpv6Type::TIME_EXCEEDED => Some(std::io::Error::new(
                    std::io::ErrorKind::HostUnreachable,
                    "go: hop limit exceeded",
                )),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Returns IPv4 (`20`) or IPv6 (`40`) fixed network header byte length.
#[inline]
pub const fn network_header_len(ip_ver: u8) -> usize {
    if ip_ver == 4 {
        IPV4_MINIMUM_SIZE
    } else {
        IPV6_MINIMUM_SIZE
    }
}

/// Encodes an IPv4 or IPv6 header into `packet` and returns the uninverted pseudo-header checksum.
pub fn encode_network_header(
    packet: &mut [u8],
    ip_ver: u8,
    protocol: u8,
    source: IpAddr,
    destination: IpAddr,
    transport_len: usize,
    ident: u16,
) -> u16 {
    match (ip_ver, source, destination) {
        (4, IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut ip = Ipv4Mut::new(&mut packet[..IPV4_MINIMUM_SIZE]);
            ip.encode(&Ipv4Fields {
                tos: 0,
                total_length: (IPV4_MINIMUM_SIZE + transport_len) as u16,
                id: ident,
                flags: 0,
                fragment_offset: 0,
                ttl: SYNTHESIZED_TTL,
                protocol,
                checksum: 0,
                src_addr: src,
                dst_addr: dst,
            });
            let csum = ip.compute_wire_checksum();
            ip.set_checksum(csum);
            pseudo_header_checksum(protocol, &src.octets(), &dst.octets(), transport_len as u16)
        }
        (_, IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut ip = Ipv6Mut::new(&mut packet[..IPV6_MINIMUM_SIZE]);
            ip.encode(&Ipv6Fields {
                traffic_class: 0,
                flow_label: 0,
                payload_length: transport_len as u16,
                transport_protocol: protocol,
                hop_limit: SYNTHESIZED_TTL,
                src_addr: src,
                dst_addr: dst,
            });
            pseudo_header_checksum(protocol, &src.octets(), &dst.octets(), transport_len as u16)
        }
        _ => 0,
    }
}

/// Encodes a stateless RFC 793 TCP `RST` response to `orig_tcp` (`encodeResetTCP` parity).
pub fn encode_reset_tcp(reply_buf: &mut [u8], orig_tcp: &Tcp<&[u8]>) {
    let mut fields = TcpFields {
        src_port: orig_tcp.destination_port(),
        dst_port: orig_tcp.source_port(),
        seq_num: 0,
        ack_num: 0,
        data_offset: TCP_MINIMUM_SIZE as u8,
        flags: TcpFlags::RST,
        window_size: 0,
        checksum: 0,
        urgent_pointer: 0,
    };
    let orig_flags = orig_tcp.flags();
    if orig_flags.contains(TcpFlags::ACK) {
        fields.seq_num = orig_tcp.ack_number();
    } else {
        fields.flags |= TcpFlags::ACK;
        let mut ack = orig_tcp
            .sequence_number()
            .wrapping_add(orig_tcp.payload().len() as u32);
        if orig_flags.contains(TcpFlags::SYN) {
            ack = ack.wrapping_add(1);
        }
        if orig_flags.contains(TcpFlags::FIN) {
            ack = ack.wrapping_add(1);
        }
        fields.ack_num = ack;
    }
    let mut reply = TcpMut::new(reply_buf);
    reply.encode(&fields);
}

/// Builds a full IPv4/IPv6 + TCP `RST` packet answering a packet with no matching flow (`goBuildNoFlowReset` parity).
pub fn build_no_flow_reset(packet: &[u8], parsed: &ParsedPacket, ident: u16) -> Option<Vec<u8>> {
    let orig_tcp = Tcp::new(parsed.transport_slice(packet));
    if !orig_tcp.is_valid() {
        return None;
    }
    let ip_hlen = network_header_len(parsed.ip_version);
    let mut out = vec![0u8; ip_hlen + TCP_MINIMUM_SIZE];
    encode_reset_tcp(&mut out[ip_hlen..], &orig_tcp);
    let pseudo = encode_network_header(
        &mut out,
        parsed.ip_version,
        TCP_PROTOCOL_NUMBER,
        parsed.destination.ip(),
        parsed.source.ip(),
        TCP_MINIMUM_SIZE,
        ident,
    );
    let csum = !Tcp::new(&out[ip_hlen..]).calculate_checksum(pseudo);
    TcpMut::new(&mut out[ip_hlen..]).set_checksum(csum);
    Some(out)
}

/// ICMP error synthesis kinds (`ICMPError` parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcmpErrorKind {
    NoRoute,
    AddressUnreachable,
    PortUnreachable,
}

/// Builds an ICMPv4 or ICMPv6 error packet in reply to `packet` (`BuildICMPError` parity).
pub fn build_icmp_error(packet: &[u8], kind: IcmpErrorKind) -> Option<Vec<u8>> {
    match ip_version(packet) {
        IPV4_VERSION => {
            let ip = Ipv4::new_checked(packet)?;
            if ip.fragment_offset() != 0 {
                return None;
            }
            let src = ip.source_addr();
            let dst = ip.destination_addr();
            if src.is_unspecified()
                || src.is_multicast()
                || dst.is_multicast()
                || dst.is_broadcast()
            {
                return None;
            }
            if ip.protocol() == ICMPV4_PROTOCOL_NUMBER {
                let p = ip.payload();
                if p.len() < ICMPV4_MINIMUM_SIZE || Icmpv4::new(p).icmp_type().is_error_type() {
                    return None;
                }
            }
            let code = match kind {
                IcmpErrorKind::NoRoute | IcmpErrorKind::AddressUnreachable => {
                    Icmpv4Code::HOST_UNREACHABLE
                }
                IcmpErrorKind::PortUnreachable => Icmpv4Code::PORT_UNREACHABLE,
            };
            let max_payload =
                IPV4_MINIMUM_PROCESSABLE_DATAGRAM_SIZE - IPV4_MINIMUM_SIZE - ICMPV4_MINIMUM_SIZE;
            let payload_len = (ip.total_length() as usize)
                .min(packet.len())
                .min(max_payload);
            let total = IPV4_MINIMUM_SIZE + ICMPV4_MINIMUM_SIZE + payload_len;
            let mut out = vec![0u8; total];
            let mut resp_ip = Ipv4Mut::new(&mut out[..IPV4_MINIMUM_SIZE]);
            resp_ip.encode(&Ipv4Fields {
                total_length: total as u16,
                ttl: SYNTHESIZED_TTL,
                protocol: ICMPV4_PROTOCOL_NUMBER,
                src_addr: dst,
                dst_addr: src,
                ..Ipv4Fields::default()
            });
            let ip_csum = resp_ip.compute_wire_checksum();
            resp_ip.set_checksum(ip_csum);

            let mut icmp = Icmpv4Mut::new(&mut out[IPV4_MINIMUM_SIZE..]);
            icmp.set_type(Icmpv4Type::DST_UNREACHABLE);
            icmp.set_code(code);
            icmp.payload_mut()[..payload_len].copy_from_slice(&packet[..payload_len]);
            let icmp_csum = icmpv4_checksum(&out[IPV4_MINIMUM_SIZE..], 0);
            Icmpv4Mut::new(&mut out[IPV4_MINIMUM_SIZE..]).set_checksum(icmp_csum);
            Some(out)
        }
        IPV6_VERSION => {
            let ip = Ipv6::new_checked(packet)?;
            let src = ip.source_addr();
            let dst = ip.destination_addr();
            if src.is_unspecified() || src.is_multicast() || dst.is_multicast() {
                return None;
            }
            if ip.next_header() == ICMPV6_PROTOCOL_NUMBER {
                let p = ip.payload();
                if p.len() < ICMPV6_MINIMUM_SIZE || Icmpv6::new(p).icmp_type().is_error_type() {
                    return None;
                }
            }
            let code = match kind {
                IcmpErrorKind::NoRoute => Icmpv6Code::NETWORK_UNREACHABLE,
                IcmpErrorKind::AddressUnreachable => Icmpv6Code::ADDRESS_UNREACHABLE,
                IcmpErrorKind::PortUnreachable => Icmpv6Code::PORT_UNREACHABLE,
            };
            let max_payload = IPV6_MINIMUM_MTU - IPV6_MINIMUM_SIZE - ICMPV6_ERROR_HEADER_SIZE;
            let orig_len = IPV6_MINIMUM_SIZE + (ip.payload_length() as usize);
            let payload_len = orig_len.min(packet.len()).min(max_payload);
            let total = IPV6_MINIMUM_SIZE + ICMPV6_ERROR_HEADER_SIZE + payload_len;
            let mut out = vec![0u8; total];
            let mut resp_ip = Ipv6Mut::new(&mut out[..IPV6_MINIMUM_SIZE]);
            resp_ip.encode(&Ipv6Fields {
                payload_length: (ICMPV6_ERROR_HEADER_SIZE + payload_len) as u16,
                transport_protocol: ICMPV6_PROTOCOL_NUMBER,
                hop_limit: SYNTHESIZED_TTL,
                src_addr: dst,
                dst_addr: src,
                ..Ipv6Fields::default()
            });
            {
                let mut icmp = Icmpv6Mut::new(&mut out[IPV6_MINIMUM_SIZE..]);
                icmp.set_type(Icmpv6Type::DST_UNREACHABLE);
                icmp.set_code(code);
                icmp.payload_mut()[..payload_len].copy_from_slice(&packet[..payload_len]);
            }
            let icmp_csum = icmpv6_checksum(
                &out[IPV6_MINIMUM_SIZE..],
                &dst.octets(),
                &src.octets(),
                0,
                0,
            );
            Icmpv6Mut::new(&mut out[IPV6_MINIMUM_SIZE..]).set_checksum(icmp_csum);
            Some(out)
        }
        _ => None,
    }
}

/// Rewrites an ICMPv4 Echo Request in-place into an Echo Reply (`rewriteEchoReplyIPv4` parity).
pub fn rewrite_echo_reply_ipv4(packet: &mut [u8]) -> bool {
    let Some(ip_ro) = Ipv4::new_checked(&*packet) else {
        return false;
    };
    let hlen = ip_ro.header_length() as usize;
    let tlen = ip_ro.total_length() as usize;
    if tlen < hlen + ICMPV4_MINIMUM_SIZE {
        return false;
    }
    let src = ip_ro.source_addr();
    let dst = ip_ro.destination_addr();
    {
        let icmp = Icmpv4::new(&packet[hlen..tlen]);
        if icmp.icmp_type() != Icmpv4Type::ECHO || icmp.code() != Icmpv4Code::UNUSED {
            return false;
        }
    }
    {
        let mut icmp_mut = Icmpv4Mut::new(&mut packet[hlen..tlen]);
        icmp_mut.set_type(Icmpv4Type::ECHO_REPLY);
        icmp_mut.set_checksum(0);
    }
    let icmp_csum = icmpv4_checksum(&packet[hlen..tlen], 0);
    Icmpv4Mut::new(&mut packet[hlen..tlen]).set_checksum(icmp_csum);

    let mut ip_mut = Ipv4Mut::new(&mut packet[..tlen]);
    ip_mut.set_source_addr(dst);
    ip_mut.set_destination_addr(src);
    ip_mut.set_checksum(0);
    let ip_csum = ip_mut.compute_wire_checksum();
    ip_mut.set_checksum(ip_csum);
    true
}

/// Rewrites an ICMPv6 Echo Request in-place into an Echo Reply (`rewriteEchoReplyIPv6` parity).
pub fn rewrite_echo_reply_ipv6(packet: &mut [u8]) -> bool {
    let Some(ip_ro) = Ipv6::new_checked(&*packet) else {
        return false;
    };
    let plen = ip_ro.payload_length() as usize;
    if plen < ICMPV6_MINIMUM_SIZE {
        return false;
    }
    let tlen = IPV6_MINIMUM_SIZE + plen;
    let src = ip_ro.source_addr();
    let dst = ip_ro.destination_addr();
    {
        let icmp = Icmpv6::new(&packet[IPV6_MINIMUM_SIZE..tlen]);
        if icmp.icmp_type() != Icmpv6Type::ECHO_REQUEST || icmp.code() != Icmpv6Code::UNUSED {
            return false;
        }
    }
    {
        let mut ip_mut = Ipv6Mut::new(&mut packet[..tlen]);
        ip_mut.set_source_addr(dst);
        ip_mut.set_destination_addr(src);
    }
    {
        let mut icmp_mut = Icmpv6Mut::new(&mut packet[IPV6_MINIMUM_SIZE..tlen]);
        icmp_mut.set_type(Icmpv6Type::ECHO_REPLY);
        icmp_mut.set_checksum(0);
    }
    let icmp_csum = icmpv6_checksum(
        &packet[IPV6_MINIMUM_SIZE..tlen],
        &dst.octets(),
        &src.octets(),
        0,
        0,
    );
    Icmpv6Mut::new(&mut packet[IPV6_MINIMUM_SIZE..tlen]).set_checksum(icmp_csum);
    true
}

/// Encodes a complete IPv4 or IPv6 UDP datagram (`goEncodeUDPPacket` parity).
pub fn encode_udp_packet(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    ident: u16,
) -> Option<Vec<u8>> {
    let ip_ver = match (source.ip(), destination.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => 4,
        (IpAddr::V6(_), IpAddr::V6(_)) => 6,
        _ => return None,
    };
    let ip_hlen = network_header_len(ip_ver);
    let udp_len = UDP_MINIMUM_SIZE + payload.len();
    if ip_hlen + udp_len > 65535 {
        return None;
    }
    let mut pkt = vec![0u8; ip_hlen + udp_len];
    let pseudo = encode_network_header(
        &mut pkt,
        ip_ver,
        UDP_PROTOCOL_NUMBER,
        source.ip(),
        destination.ip(),
        udp_len,
        ident,
    );
    {
        let mut udp = UdpMut::new(&mut pkt[ip_hlen..]);
        udp.encode(&UdpFields {
            src_port: source.port(),
            dst_port: destination.port(),
            length: udp_len as u16,
            checksum: 0,
        });
        udp.payload_mut()[..payload.len()].copy_from_slice(payload);
    }
    let hdr_sum = Udp::new(&pkt[ip_hlen..]).calculate_checksum(pseudo);
    let mut wire_sum = !checksum::checksum(payload, hdr_sum);
    if wire_sum == 0 {
        wire_sum = 0xffff;
    }
    UdpMut::new(&mut pkt[ip_hlen..]).set_checksum(wire_sum);
    Some(pkt)
}

/// Fragments an oversized IPv4 packet to `mtu` (`fragmentIPv4Packet` parity).
pub fn fragment_ipv4_packet(packet: &[u8], mtu: usize) -> Option<Vec<Vec<u8>>> {
    let ip = Ipv4::new_checked(packet)?;
    let hlen = ip.header_length() as usize;
    let tlen = ip.total_length() as usize;
    if hlen >= tlen || mtu <= hlen {
        return None;
    }
    let max_frag_payload = (mtu - hlen) & !7;
    if max_frag_payload == 0 {
        return None;
    }
    let payload = &packet[hlen..tlen];
    let base_offset = ip.fragment_offset();
    let orig_more = ip.more();
    let base_flags = ip.flags() & !IPV4_FLAG_MORE_FRAGMENTS;
    let mut out = Vec::with_capacity(payload.len().div_ceil(max_frag_payload));
    let mut start = 0usize;
    while start < payload.len() {
        let end = (start + max_frag_payload).min(payload.len());
        let mut frag = vec![0u8; hlen + (end - start)];
        frag[..hlen].copy_from_slice(&packet[..hlen]);
        frag[hlen..].copy_from_slice(&payload[start..end]);
        let mut flags = base_flags;
        if orig_more || end < payload.len() {
            flags |= IPV4_FLAG_MORE_FRAGMENTS;
        }
        let mut frag_ip = Ipv4Mut::new(&mut frag);
        frag_ip.set_flags_fragment_offset(flags, base_offset + (start as u16));
        frag_ip.set_total_length((hlen + end - start) as u16);
        frag_ip.set_checksum(0);
        let csum = frag_ip.compute_wire_checksum();
        frag_ip.set_checksum(csum);
        out.push(frag);
        start = end;
    }
    Some(out)
}

/// Fragments an oversized IPv6 packet to `mtu` (`fragmentIPv6Packet` parity).
pub fn fragment_ipv6_packet(packet: &[u8], mtu: usize, ident: u32) -> Option<Vec<Vec<u8>>> {
    let ip = Ipv6::new_checked(packet)?;
    if mtu <= IPV6_MINIMUM_SIZE + IPV6_FRAGMENT_HEADER_SIZE {
        return None;
    }
    let max_frag_payload = (mtu - IPV6_MINIMUM_SIZE - IPV6_FRAGMENT_HEADER_SIZE) & !7;
    if max_frag_payload == 0 {
        return None;
    }
    let payload = ip.payload();
    let next_hdr = ip.next_header();
    let mut out = Vec::with_capacity(payload.len().div_ceil(max_frag_payload));
    let mut start = 0usize;
    while start < payload.len() {
        let end = (start + max_frag_payload).min(payload.len());
        let chunk_len = end - start;
        let mut frag = vec![0u8; IPV6_MINIMUM_SIZE + IPV6_FRAGMENT_HEADER_SIZE + chunk_len];
        frag[..IPV6_MINIMUM_SIZE].copy_from_slice(&packet[..IPV6_MINIMUM_SIZE]);
        {
            let mut frag_ip = Ipv6Mut::new(&mut frag[..IPV6_MINIMUM_SIZE]);
            frag_ip.set_next_header(FRAGMENT);
            frag_ip.set_payload_length((IPV6_FRAGMENT_HEADER_SIZE + chunk_len) as u16);
        }
        {
            let mut ext = Ipv6FragmentMut::new(
                &mut frag[IPV6_MINIMUM_SIZE..IPV6_MINIMUM_SIZE + IPV6_FRAGMENT_HEADER_SIZE],
            );
            ext.encode_bytes_offset(next_hdr, start as u16, end < payload.len(), ident);
        }
        frag[IPV6_MINIMUM_SIZE + IPV6_FRAGMENT_HEADER_SIZE..].copy_from_slice(&payload[start..end]);
        out.push(frag);
        start = end;
    }
    Some(out)
}

/// Computes RFC 1071 uninverted checksum across multiple non-contiguous slices (`goChecksumRuns` parity).
pub fn checksum_slices(initial: u16, slices: &[&[u8]], mut odd: bool) -> u16 {
    let mut sum = initial;
    for s in slices {
        if s.is_empty() {
            continue;
        }
        if odd {
            let partial = checksum::checksum(s, 0);
            sum = checksum::combine(sum, partial.rotate_right(8));
        } else {
            sum = checksum::checksum(s, sum);
        }
        if (s.len() & 1) == 1 {
            odd = !odd;
        }
    }
    sum
}

/// Clamp helper for ICMPv4 MTU field.
#[allow(dead_code)]
pub const fn clamp_ipv4_mtu(mtu: usize) -> usize {
    if mtu < IPV4_MINIMUM_MTU {
        IPV4_MINIMUM_MTU
    } else {
        mtu
    }
}

/// Unused-import guard for IPv4Addr / IPv6Addr convenience constructors in tests.
#[allow(dead_code)]
pub const fn unspecified_v4() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}

#[allow(dead_code)]
pub const fn unspecified_v6() -> Ipv6Addr {
    Ipv6Addr::UNSPECIFIED
}
