//! Incremental NAT address/port rewriting, TCP MSS clamping, and embedded ICMP error translation
//! (`flow_rewrite.go` 1:1 port).

use std::net::IpAddr;

use sing_tun_proto::checksum::{
    self, checksum_delta_address, checksum_delta_u16, pseudo_header_checksum, update_checksum,
};
use sing_tun_proto::header::{
    icmpv4_checksum, icmpv6_checksum, Icmpv4Mut, Icmpv6Mut, IntoAddress, Ipv4Mut, Ipv6, Ipv6Mut,
    Tcp, TcpMut, Udp, UdpMut, ICMPV4_MINIMUM_SIZE, ICMPV4_PROTOCOL_NUMBER, ICMPV6_MINIMUM_SIZE,
    ICMPV6_PROTOCOL_NUMBER, IPV4_MINIMUM_SIZE, IPV4_VERSION, IPV6_MINIMUM_SIZE, IPV6_VERSION,
    TCP_MAXIMUM_MSS, TCP_MINIMUM_SIZE, TCP_OPTION_EOL, TCP_OPTION_MSS, TCP_OPTION_MSS_LENGTH,
    TCP_OPTION_NOP, TCP_PROTOCOL_NUMBER, UDP_MINIMUM_SIZE, UDP_PROTOCOL_NUMBER,
};
use sing_tun_proto::Address;

use crate::fragment::parse_fragment;
use crate::parser::{parse_embedded, parse_forward_packet, EmbeddedPacket, ForwardPacket};

/// Stateless rewrite specification for forward SNAT/DNAT and reverse translation (`flow_rewrite.go:rewriteRule`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RewriteRule {
    pub source_address: Option<IpAddr>,
    pub source_port: u16,
    pub rewrite_source_port: bool,
    pub destination_address: Option<IpAddr>,
    pub destination_port: u16,
    pub rewrite_destination_port: bool,
}

impl RewriteRule {
    #[inline]
    pub const fn new() -> Self {
        Self {
            source_address: None,
            source_port: 0,
            rewrite_source_port: false,
            destination_address: None,
            destination_port: 0,
            rewrite_destination_port: false,
        }
    }
}

#[inline]
fn rewrite_address(field: &mut [u8], new_addr: &[u8]) -> u64 {
    if field.len() != new_addr.len() || field == new_addr {
        return 0;
    }
    let delta = checksum_delta_address(field, new_addr);
    field.copy_from_slice(new_addr);
    delta
}

#[inline]
fn rewrite_ports(transport: &mut [u8], rule: &RewriteRule) -> u64 {
    let mut delta = 0u64;
    if rule.rewrite_source_port && transport.len() >= 2 {
        let old_port = u16::from_be_bytes([transport[0], transport[1]]);
        delta += checksum_delta_u16(old_port, rule.source_port);
        transport[0..2].copy_from_slice(&rule.source_port.to_be_bytes());
    }
    if rule.rewrite_destination_port && transport.len() >= 4 {
        let old_port = u16::from_be_bytes([transport[2], transport[3]]);
        delta += checksum_delta_u16(old_port, rule.destination_port);
        transport[2..4].copy_from_slice(&rule.destination_port.to_be_bytes());
    }
    delta
}

/// Rewrites L3 IPv4/IPv6 source and/or destination addresses and incrementally updates the
/// IPv4 header checksum (`flow_rewrite.go:applyRewriteAddresses`), returning the 64-bit address delta.
pub fn apply_rewrite_addresses(
    packet: &mut [u8],
    parsed: &ForwardPacket,
    rule: &RewriteRule,
) -> u64 {
    let mut address_delta = 0u64;
    if parsed.ip_version == IPV4_VERSION {
        if packet.len() < IPV4_MINIMUM_SIZE {
            return 0;
        }
        if let Some(IpAddr::V4(src)) = rule.source_address {
            address_delta += rewrite_address(&mut packet[12..16], &src.octets());
        }
        if let Some(IpAddr::V4(dst)) = rule.destination_address {
            address_delta += rewrite_address(&mut packet[16..20], &dst.octets());
        }
        if address_delta != 0 {
            let mut ip_hdr = Ipv4Mut::new(packet);
            ip_hdr.set_checksum(update_checksum(ip_hdr.checksum(), address_delta));
        }
    } else if parsed.ip_version == IPV6_VERSION {
        if packet.len() < IPV6_MINIMUM_SIZE {
            return 0;
        }
        if let Some(IpAddr::V6(src)) = rule.source_address {
            address_delta += rewrite_address(&mut packet[8..24], &src.octets());
        }
        if let Some(IpAddr::V6(dst)) = rule.destination_address {
            address_delta += rewrite_address(&mut packet[24..40], &dst.octets());
        }
    }
    address_delta
}

/// Applies `rule` to an already-parsed `ForwardPacket` using incremental RFC 1624 (`HC'`) checksum updates
/// (`flow_rewrite.go:applyRewrite`).
pub fn apply_rewrite_parsed(packet: &mut [u8], parsed: &ForwardPacket, rule: &RewriteRule) {
    let address_delta = apply_rewrite_addresses(packet, parsed, rule);
    let ip_version = parsed.ip_version;
    let protocol = parsed.protocol;
    let transport = parsed.transport_mut(packet);

    match protocol {
        TCP_PROTOCOL_NUMBER => {
            if transport.len() < TCP_MINIMUM_SIZE {
                return;
            }
            let delta = address_delta + rewrite_ports(transport, rule);
            if delta != 0 {
                let mut tcp_hdr = TcpMut::new(transport);
                tcp_hdr.set_checksum(update_checksum(tcp_hdr.checksum(), delta));
            }
        }
        UDP_PROTOCOL_NUMBER => {
            if transport.len() < UDP_MINIMUM_SIZE {
                return;
            }
            if ip_version == IPV4_VERSION && Udp::new(&*transport).checksum() == 0 {
                rewrite_ports(transport, rule);
                return;
            }
            let delta = address_delta + rewrite_ports(transport, rule);
            let mut udp_hdr = UdpMut::new(transport);
            if delta != 0 {
                udp_hdr.set_checksum(update_checksum(udp_hdr.checksum(), delta));
            }
            if udp_hdr.checksum() == 0 {
                udp_hdr.set_checksum(0xffff);
            }
        }
        ICMPV4_PROTOCOL_NUMBER => {
            if transport.len() < ICMPV4_MINIMUM_SIZE {
                return;
            }
            let mut icmp_hdr = Icmpv4Mut::new(transport);
            if rule.rewrite_source_port {
                icmp_hdr.set_ident_with_checksum_update(rule.source_port);
            } else if rule.rewrite_destination_port {
                icmp_hdr.set_ident_with_checksum_update(rule.destination_port);
            }
        }
        ICMPV6_PROTOCOL_NUMBER => {
            if transport.len() < ICMPV6_MINIMUM_SIZE {
                return;
            }
            let mut icmp_hdr = Icmpv6Mut::new(transport);
            if address_delta != 0 {
                icmp_hdr.set_checksum(update_checksum(icmp_hdr.checksum(), address_delta));
            }
            if rule.rewrite_source_port {
                icmp_hdr.set_ident_with_checksum_update(rule.source_port);
            } else if rule.rewrite_destination_port {
                icmp_hdr.set_ident_with_checksum_update(rule.destination_port);
            }
        }
        _ => {}
    }
}

/// Parses `packet` and applies `rule` with incremental `HC'` checksum updates (`flow_rewrite.go:applyRewrite`).
///
/// Handles non-fragmented packets, first fragments (L3 + L4), and non-first fragments (L3 only).
pub fn apply_rewrite(packet: &mut [u8], rule: &RewriteRule) {
    let Some(mut parsed) = parse_forward_packet(packet) else {
        return;
    };
    if parsed.fragment {
        if let Some(info) = parse_fragment(packet, &parsed) {
            if info.offset == 0 {
                let offset = info.payload_offset;
                let end = offset.saturating_add(info.payload.len()).min(packet.len());
                parsed.protocol = info.protocol;
                parsed.parse_transport(&packet[offset..end], offset);
            }
        }
        if parsed.has_flow {
            apply_rewrite_parsed(packet, &parsed, rule);
        } else {
            apply_rewrite_addresses(packet, &parsed, rule);
        }
        return;
    }
    apply_rewrite_parsed(packet, &parsed, rule);
}

/// Rewrites L3 addresses and L4 ports/identifiers WITHOUT updating checksums (`flow_rewrite.go:applyRewriteRaw`).
pub fn apply_rewrite_raw_parsed(packet: &mut [u8], parsed: &ForwardPacket, rule: &RewriteRule) {
    if parsed.ip_version == IPV4_VERSION {
        if packet.len() < IPV4_MINIMUM_SIZE {
            return;
        }
        if let Some(IpAddr::V4(src)) = rule.source_address {
            packet[12..16].copy_from_slice(&src.octets());
        }
        if let Some(IpAddr::V4(dst)) = rule.destination_address {
            packet[16..20].copy_from_slice(&dst.octets());
        }
    } else if parsed.ip_version == IPV6_VERSION {
        if packet.len() < IPV6_MINIMUM_SIZE {
            return;
        }
        if let Some(IpAddr::V6(src)) = rule.source_address {
            packet[8..24].copy_from_slice(&src.octets());
        }
        if let Some(IpAddr::V6(dst)) = rule.destination_address {
            packet[24..40].copy_from_slice(&dst.octets());
        }
    }

    let protocol = parsed.protocol;
    let transport = parsed.transport_mut(packet);
    match protocol {
        TCP_PROTOCOL_NUMBER => {
            if transport.len() < TCP_MINIMUM_SIZE {
                return;
            }
            let mut tcp_hdr = TcpMut::new(transport);
            if rule.rewrite_source_port {
                tcp_hdr.set_source_port(rule.source_port);
            }
            if rule.rewrite_destination_port {
                tcp_hdr.set_destination_port(rule.destination_port);
            }
        }
        UDP_PROTOCOL_NUMBER => {
            if transport.len() < UDP_MINIMUM_SIZE {
                return;
            }
            let mut udp_hdr = UdpMut::new(transport);
            if rule.rewrite_source_port {
                udp_hdr.set_source_port(rule.source_port);
            }
            if rule.rewrite_destination_port {
                udp_hdr.set_destination_port(rule.destination_port);
            }
        }
        ICMPV4_PROTOCOL_NUMBER => {
            if transport.len() < ICMPV4_MINIMUM_SIZE {
                return;
            }
            let mut icmp_hdr = Icmpv4Mut::new(transport);
            if rule.rewrite_source_port {
                icmp_hdr.set_ident(rule.source_port);
            } else if rule.rewrite_destination_port {
                icmp_hdr.set_ident(rule.destination_port);
            }
        }
        ICMPV6_PROTOCOL_NUMBER => {
            if transport.len() < ICMPV6_MINIMUM_SIZE {
                return;
            }
            let mut icmp_hdr = Icmpv6Mut::new(transport);
            if rule.rewrite_source_port {
                icmp_hdr.set_ident(rule.source_port);
            } else if rule.rewrite_destination_port {
                icmp_hdr.set_ident(rule.destination_port);
            }
        }
        _ => {}
    }
}

/// Parses `packet` and rewrites L3/L4 fields without updating checksums (`flow_rewrite.go:applyRewriteRaw`).
pub fn apply_rewrite_raw(packet: &mut [u8], rule: &RewriteRule) {
    let Some(parsed) = parse_forward_packet(packet) else {
        return;
    };
    apply_rewrite_raw_parsed(packet, &parsed, rule);
}

/// Recomputes full IPv4 header and L4 (TCP / UDP / ICMPv4 / ICMPv6) checksums from scratch
/// (`flow_rewrite.go:recomputeChecksums`).
pub fn recompute_checksums_parsed(packet: &mut [u8], parsed: &ForwardPacket) {
    let (src_bytes, dst_bytes): (Address, Address) = if parsed.ip_version == IPV4_VERSION {
        if packet.len() < IPV4_MINIMUM_SIZE {
            return;
        }
        let mut ip_hdr = Ipv4Mut::new(&mut *packet);
        ip_hdr.set_checksum(0);
        let wire = !ip_hdr.calculate_checksum();
        ip_hdr.set_checksum(wire);
        (ip_hdr.source_address(), ip_hdr.destination_address())
    } else if parsed.ip_version == IPV6_VERSION {
        if packet.len() < IPV6_MINIMUM_SIZE {
            return;
        }
        let ip_hdr = Ipv6::new(&*packet);
        (ip_hdr.source_address(), ip_hdr.destination_address())
    } else {
        return;
    };

    let src_slice = src_bytes.as_slice();
    let dst_slice = dst_bytes.as_slice();
    let ip_version = parsed.ip_version;
    let protocol = parsed.protocol;
    let transport = parsed.transport_mut(packet);

    match protocol {
        TCP_PROTOCOL_NUMBER => {
            if transport.len() < TCP_MINIMUM_SIZE {
                return;
            }
            let mut tcp_hdr = TcpMut::new(transport);
            tcp_hdr.set_checksum(0);
            let payload_csum = checksum::checksum(tcp_hdr.payload(), 0);
            let pseudo_csum = pseudo_header_checksum(
                TCP_PROTOCOL_NUMBER,
                src_slice,
                dst_slice,
                tcp_hdr.as_bytes().len() as u16,
            );
            let wire = !tcp_hdr.calculate_checksum(checksum::combine(pseudo_csum, payload_csum));
            tcp_hdr.set_checksum(wire);
        }
        UDP_PROTOCOL_NUMBER => {
            if transport.len() < UDP_MINIMUM_SIZE {
                return;
            }
            if ip_version == IPV4_VERSION && Udp::new(&*transport).checksum() == 0 {
                return;
            }
            let mut udp_hdr = UdpMut::new(transport);
            udp_hdr.set_checksum(0);
            let payload_csum = checksum::checksum(udp_hdr.payload(), 0);
            let pseudo_csum =
                pseudo_header_checksum(UDP_PROTOCOL_NUMBER, src_slice, dst_slice, udp_hdr.length());
            let mut wire =
                !udp_hdr.calculate_checksum(checksum::combine(pseudo_csum, payload_csum));
            if wire == 0 {
                wire = 0xffff;
            }
            udp_hdr.set_checksum(wire);
        }
        ICMPV4_PROTOCOL_NUMBER => {
            if transport.len() < ICMPV4_MINIMUM_SIZE {
                return;
            }
            let mut icmp_hdr = Icmpv4Mut::new(transport);
            icmp_hdr.set_checksum(0);
            let wire = icmpv4_checksum(icmp_hdr.as_bytes(), 0);
            icmp_hdr.set_checksum(wire);
        }
        ICMPV6_PROTOCOL_NUMBER => {
            if transport.len() < ICMPV6_MINIMUM_SIZE {
                return;
            }
            let mut icmp_hdr = Icmpv6Mut::new(transport);
            icmp_hdr.set_checksum(0);
            let wire = icmpv6_checksum(icmp_hdr.as_bytes(), src_slice, dst_slice, 0, 0);
            icmp_hdr.set_checksum(wire);
        }
        _ => {}
    }
}

/// Parses `packet` and recomputes IPv4 header and L4 checksums from scratch (`flow_rewrite.go:recomputeChecksums`).
pub fn recompute_checksums(packet: &mut [u8]) {
    let Some(parsed) = parse_forward_packet(packet) else {
        return;
    };
    recompute_checksums_parsed(packet, &parsed);
}

/// Clamps the TCP MSS option in `packet` to `effective_mtu - (network_hdr_len + 20)`
/// and incrementally updates (or leaves ready for recompute) the TCP checksum (`flow_rewrite.go:clampTCPMSS`).
///
/// Correctly handles both even-aligned and odd-aligned (e.g. after single `NOP`) MSS option offsets.
pub fn clamp_tcp_mss_parsed(
    packet: &mut [u8],
    parsed: &ForwardPacket,
    effective_mtu: u32,
    update_tcp_checksum: bool,
) {
    if effective_mtu == 0 || parsed.protocol != TCP_PROTOCOL_NUMBER {
        return;
    }
    let network_header_len = parsed.transport_offset;
    let min_headers = network_header_len.saturating_add(TCP_MINIMUM_SIZE);
    if (effective_mtu as usize) <= min_headers {
        return;
    }
    let max_mss = (effective_mtu - min_headers as u32).min(u32::from(TCP_MAXIMUM_MSS)) as u16;

    let transport = parsed.transport_mut(packet);
    if transport.len() < TCP_MINIMUM_SIZE {
        return;
    }
    let tcp_header_len = usize::from(Tcp::new(&*transport).data_offset());
    if tcp_header_len < TCP_MINIMUM_SIZE || tcp_header_len > transport.len() {
        return;
    }

    let mut delta = 0u64;
    let mut modified = false;
    {
        let options = &mut transport[TCP_MINIMUM_SIZE..tcp_header_len];
        let mut i = 0usize;
        while i < options.len() {
            match options[i] {
                TCP_OPTION_EOL => break,
                TCP_OPTION_NOP => {
                    i += 1;
                }
                TCP_OPTION_MSS => {
                    if i + TCP_OPTION_MSS_LENGTH > options.len()
                        || usize::from(options[i + 1]) != TCP_OPTION_MSS_LENGTH
                    {
                        return;
                    }
                    let current_mss = u16::from_be_bytes([options[i + 2], options[i + 3]]);
                    if current_mss <= max_mss {
                        return;
                    }
                    let [new_hi, new_lo] = max_mss.to_be_bytes();
                    if update_tcp_checksum {
                        if (i & 1) == 0 {
                            delta = checksum_delta_u16(current_mss, max_mss);
                        } else {
                            // `options` starts at offset 20 (even) and `options.len()` is a multiple of 4.
                            // Since `i` is odd and `i + 4 <= options.len()`, `i + 4 < options.len()` holds!
                            let old_word1 = u16::from_be_bytes([options[i + 1], options[i + 2]]);
                            let new_word1 = u16::from_be_bytes([options[i + 1], new_hi]);
                            let trailing = options.get(i + 4).copied().unwrap_or(0);
                            let old_word2 = u16::from_be_bytes([options[i + 3], trailing]);
                            let new_word2 = u16::from_be_bytes([new_lo, trailing]);
                            delta = checksum_delta_u16(old_word1, new_word1)
                                + checksum_delta_u16(old_word2, new_word2);
                        }
                    }
                    options[i + 2] = new_hi;
                    options[i + 3] = new_lo;
                    modified = true;
                    break;
                }
                _ => {
                    if i + 2 > options.len() {
                        return;
                    }
                    let option_len = usize::from(options[i + 1]);
                    if option_len < 2 || i + option_len > options.len() {
                        return;
                    }
                    i += option_len;
                }
            }
        }
    }

    if modified && update_tcp_checksum && delta != 0 {
        let mut tcp_hdr = TcpMut::new(transport);
        tcp_hdr.set_checksum(update_checksum(tcp_hdr.checksum(), delta));
    }
}

/// Clamps the TCP MSS option in `packet` to fit `effective_mtu` and incrementally updates the TCP checksum
/// (`flow_rewrite.go:clampTCPMSS`).
pub fn clamp_tcp_mss(packet: &mut [u8], effective_mtu: u32) {
    let Some(parsed) = parse_forward_packet(packet) else {
        return;
    };
    clamp_tcp_mss_parsed(packet, &parsed, effective_mtu, true);
}

/// Rewrites the destination IP address and optional L4 selector of an inner IP packet slice
/// (`flow_rewrite.go:rewriteEmbeddedDestination`).
pub fn rewrite_embedded_inner_destination(
    inner: &mut [u8],
    embedded: &EmbeddedPacket,
    destination: IpAddr,
    selector: u16,
    remap_selector: bool,
) {
    let new_addr = destination.into_tcpip_address();
    let old_addr = if embedded.ip_version == IPV4_VERSION {
        let mut ip_hdr = Ipv4Mut::new(&mut *inner);
        let old = ip_hdr.destination_address();
        if let IpAddr::V4(v4) = destination {
            ip_hdr.set_destination_address_with_checksum_update(v4);
        }
        old
    } else {
        let mut ip_hdr = Ipv6Mut::new(&mut *inner);
        let old = ip_hdr.destination_address();
        ip_hdr.set_destination_address(new_addr);
        old
    };

    rewrite_embedded_selector(
        inner,
        embedded,
        old_addr,
        new_addr,
        selector,
        remap_selector,
        true,
    );
}

/// Rewrites the source IP address and optional L4 selector of an inner IP packet slice
/// (`flow_rewrite.go:rewriteEmbeddedSource`).
pub fn rewrite_embedded_inner_source(
    inner: &mut [u8],
    embedded: &EmbeddedPacket,
    source: IpAddr,
    selector: u16,
    remap_selector: bool,
) {
    let new_addr = source.into_tcpip_address();
    let old_addr = if embedded.ip_version == IPV4_VERSION {
        let mut ip_hdr = Ipv4Mut::new(&mut *inner);
        let old = ip_hdr.source_address();
        if let IpAddr::V4(v4) = source {
            ip_hdr.set_source_address_with_checksum_update(v4);
        }
        old
    } else {
        let mut ip_hdr = Ipv6Mut::new(&mut *inner);
        let old = ip_hdr.source_address();
        ip_hdr.set_source_address(new_addr);
        old
    };

    rewrite_embedded_selector(
        inner,
        embedded,
        old_addr,
        new_addr,
        selector,
        remap_selector,
        false,
    );
}

fn rewrite_embedded_selector(
    inner: &mut [u8],
    embedded: &EmbeddedPacket,
    old_address: Address,
    new_address: Address,
    selector: u16,
    remap_selector: bool,
    destination_side: bool,
) {
    if !remap_selector {
        return;
    }
    let is_ipv4 = embedded.ip_version == IPV4_VERSION;
    let protocol = embedded.protocol;
    let payload = embedded.payload_mut(inner);

    match protocol {
        TCP_PROTOCOL_NUMBER if payload.len() >= 4 => {
            if destination_side {
                payload[2..4].copy_from_slice(&selector.to_be_bytes());
            } else {
                payload[0..2].copy_from_slice(&selector.to_be_bytes());
            }
        }
        UDP_PROTOCOL_NUMBER if payload.len() >= UDP_MINIMUM_SIZE => {
            let mut udp_hdr = UdpMut::new(payload);
            if is_ipv4 && udp_hdr.checksum() == 0 {
                if destination_side {
                    udp_hdr.set_destination_port(selector);
                } else {
                    udp_hdr.set_source_port(selector);
                }
            } else {
                if old_address != new_address {
                    udp_hdr.update_checksum_pseudo_header_address(old_address, new_address, true);
                }
                if destination_side {
                    udp_hdr.set_destination_port_with_checksum_update(selector);
                } else {
                    udp_hdr.set_source_port_with_checksum_update(selector);
                }
                if udp_hdr.checksum() == 0 {
                    udp_hdr.set_checksum(0xffff);
                }
            }
        }
        ICMPV4_PROTOCOL_NUMBER if payload.len() >= ICMPV4_MINIMUM_SIZE => {
            Icmpv4Mut::new(payload).set_ident_with_checksum_update(selector);
        }
        ICMPV6_PROTOCOL_NUMBER if payload.len() >= ICMPV6_MINIMUM_SIZE => {
            let mut icmp_hdr = Icmpv6Mut::new(payload);
            if old_address != new_address {
                icmp_hdr.update_checksum_pseudo_header_address(old_address, new_address);
            }
            icmp_hdr.set_ident_with_checksum_update(selector);
        }
        _ => {}
    }
}

/// Rewrites the embedded inner destination IP + L4 port/ident of an outer ICMPv4/ICMPv6 error packet
/// and updates the outer ICMPv4/ICMPv6 checksum accurately (`flow_rewrite.go:287-355`).
pub fn rewrite_embedded_destination(
    packet: &mut [u8],
    destination: IpAddr,
    selector: u16,
    remap_selector: bool,
) -> bool {
    let Some(parsed) = parse_forward_packet(packet) else {
        return false;
    };
    if !parsed.is_icmp_error() {
        return false;
    }
    let Some(range) = parsed.icmp_error_inner_range() else {
        return false;
    };
    let Some(embedded) = packet.get(range.clone()).and_then(parse_embedded) else {
        return false;
    };
    if let Some(inner) = packet.get_mut(range) {
        rewrite_embedded_inner_destination(inner, &embedded, destination, selector, remap_selector);
    } else {
        return false;
    }
    recompute_checksums_parsed(packet, &parsed);
    true
}

/// Rewrites the embedded inner source IP + L4 port/ident of an outer ICMPv4/ICMPv6 error packet
/// and updates the outer ICMPv4/ICMPv6 checksum accurately (`flow_rewrite.go:297-355`).
pub fn rewrite_embedded_source(
    packet: &mut [u8],
    source: IpAddr,
    selector: u16,
    remap_selector: bool,
) -> bool {
    let Some(parsed) = parse_forward_packet(packet) else {
        return false;
    };
    if !parsed.is_icmp_error() {
        return false;
    }
    let Some(range) = parsed.icmp_error_inner_range() else {
        return false;
    };
    let Some(embedded) = packet.get(range.clone()).and_then(parse_embedded) else {
        return false;
    };
    if let Some(inner) = packet.get_mut(range) {
        rewrite_embedded_inner_source(inner, &embedded, source, selector, remap_selector);
    } else {
        return false;
    }
    recompute_checksums_parsed(packet, &parsed);
    true
}
