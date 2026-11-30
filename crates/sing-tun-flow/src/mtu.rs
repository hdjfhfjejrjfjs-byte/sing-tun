//! Path MTU handling, GSO/TSO TCP segmentation, IPv4/IPv6 fragmentation, and Packet-Too-Big synthesis
//! (`flow_mtu.go` & `tun_offload.go` 1:1 port).

use std::fmt;
use std::net::IpAddr;

use sing_tun_core::{Result, TunError};
use sing_tun_proto::checksum::{self, pseudo_header_checksum};
use sing_tun_proto::header::{
    Ipv4, Ipv4Mut, Ipv6, Ipv6FragmentMut, Ipv6Mut, Tcp, IPV4_FLAG_MORE_FRAGMENTS,
    IPV4_MINIMUM_SIZE, IPV6_FRAGMENT_HEADER, IPV6_FRAGMENT_HEADER_SIZE, IPV6_MINIMUM_SIZE,
    IPV6_VERSION, TCP_MINIMUM_SIZE, TCP_PROTOCOL_NUMBER, UDP_PROTOCOL_NUMBER,
};

use crate::icmp_error::{build_icmp_error, IcmpError};
use crate::parser::ForwardPacket;

/// Maximum number of reusable segment buffers retained across `ForwardStage::flush` calls
/// (`flow_mtu.go:segmentRetainCount`).
pub const SEGMENT_RETAIN_COUNT: usize = 128;

/// Generic Segmentation Offload (`GSO`) type (`tun_offload.go:GSOType`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum GsoType {
    #[default]
    None = 0,
    TcpV4 = 1,
    TcpV6 = 2,
    UdpL4 = 3,
}

impl From<u8> for GsoType {
    #[inline]
    fn from(v: u8) -> Self {
        match v {
            1 => Self::TcpV4,
            2 => Self::TcpV6,
            3 => Self::UdpL4,
            _ => Self::None,
        }
    }
}

impl From<GsoType> for u8 {
    #[inline]
    fn from(t: GsoType) -> Self {
        t as u8
    }
}

impl fmt::Display for GsoType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::None => "GSONone",
            Self::TcpV4 => "GSOTCPv4",
            Self::TcpV6 => "GSOTCPv6",
            Self::UdpL4 => "GSOUDPL4",
        };
        f.write_str(s)
    }
}

/// GSO segmentation options (`tun_offload.go:GSOOptions`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GsoOptions {
    pub gso_type: GsoType,
    pub hdr_len: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub gso_size: u16,
    pub needs_csum: bool,
}

/// Computes `(header_length, segment_size)` for software TCP segmentation when an unfragmented
/// TCP packet exceeds `effective_mtu` (`flow_mtu.go:tcpSegmentSize`).
pub fn tcp_segment_size(
    packet: &[u8],
    parsed: &ForwardPacket,
    effective_mtu: u32,
) -> Option<(usize, usize)> {
    if parsed.fragment || parsed.transport_len < TCP_MINIMUM_SIZE {
        return None;
    }
    let network_len = parsed.transport_offset;
    if parsed.ip_version == IPV6_VERSION && network_len != IPV6_MINIMUM_SIZE {
        return None;
    }
    let transport = parsed.transport(packet);
    let tcp_header_len = usize::from(Tcp::new(transport).data_offset());
    if tcp_header_len < TCP_MINIMUM_SIZE || tcp_header_len > transport.len() {
        return None;
    }
    let header_len = network_len + tcp_header_len;
    let mtu = effective_mtu as usize;
    if mtu <= header_len {
        return None;
    }
    Some((header_len, mtu - header_len))
}

/// Splits a GSO/TSO/USO super-packet `input` into MTU-sized segments in `out_bufs[i][out_offset..]`,
/// writing each segment's L3+L4+payload length into `sizes[i]` (`tun_offload.go:GSOSplit` 1:1).
pub fn gso_split(
    input: &[u8],
    options: GsoOptions,
    segment: usize,
    out_bufs: &mut [Vec<u8>],
    sizes: &mut [usize],
    out_offset: usize,
) -> Result<usize> {
    let csum_start = usize::from(options.csum_start);
    let csum_offset = usize::from(options.csum_offset);
    let csum_at = csum_start + csum_offset;
    if csum_at + 1 >= input.len() {
        return Err(TunError::other(format!(
            "end of checksum offset ({}) exceeds packet length ({})",
            csum_at + 1,
            input.len()
        )));
    }

    let hdr_len = usize::from(options.hdr_len);
    if input.len() < hdr_len {
        return Err(TunError::other(format!(
            "length of packet ({}) < GSO HdrLen ({hdr_len})",
            input.len()
        )));
    }

    let payload_len = input.len() - hdr_len;
    let gso_size = usize::from(options.gso_size);
    if options.gso_type == GsoType::None || payload_len < gso_size {
        if out_bufs.is_empty() || sizes.is_empty() {
            return Err(TunError::other("too many segments"));
        }
        let avail = out_bufs[0].len().saturating_sub(out_offset);
        if input.len() > avail {
            return Err(TunError::other(format!(
                "length of packet ({}) exceeds output element length ({avail})",
                input.len()
            )));
        }
        let dst = &mut out_bufs[0][out_offset..out_offset + input.len()];
        dst.copy_from_slice(input);
        if options.needs_csum {
            let initial = u16::from_be_bytes([dst[csum_at], dst[csum_at + 1]]);
            dst[csum_at] = 0;
            dst[csum_at + 1] = 0;
            let mut transport_csum = !checksum::checksum(&dst[csum_start..], initial);
            if transport_csum == 0 {
                transport_csum = 0xffff;
            }
            dst[csum_at..csum_at + 2].copy_from_slice(&transport_csum.to_be_bytes());
        }
        sizes[0] = input.len();
        return Ok(1);
    }

    if hdr_len < csum_start {
        return Err(TunError::other(format!(
            "GSO HdrLen ({hdr_len}) < GSO CsumStart ({csum_start})"
        )));
    }
    if gso_size == 0 {
        return Err(TunError::other("GSO size must be non-zero"));
    }

    let ip_ver = input[0] >> 4;
    match ip_ver {
        4 => {
            if options.gso_type != GsoType::TcpV4 && options.gso_type != GsoType::UdpL4 {
                return Err(TunError::other(format!(
                    "ip header version: {ip_ver}, GSO type: {}",
                    options.gso_type
                )));
            }
            if input.len() < IPV4_MINIMUM_SIZE {
                return Err(TunError::other(format!(
                    "length of packet ({}) < minimum ipv4 header size (20)",
                    input.len()
                )));
            }
        }
        6 => {
            if options.gso_type != GsoType::TcpV6 && options.gso_type != GsoType::UdpL4 {
                return Err(TunError::other(format!(
                    "ip header version: {ip_ver}, GSO type: {}",
                    options.gso_type
                )));
            }
            if input.len() < IPV6_MINIMUM_SIZE {
                return Err(TunError::other(format!(
                    "length of packet ({}) < minimum ipv6 header size (40)",
                    input.len()
                )));
            }
        }
        _ => {
            return Err(TunError::other(format!(
                "invalid ip header version: {ip_ver}"
            )));
        }
    }

    let iph_len = csum_start;
    let (src_addr_offset, addr_len) = if ip_ver == 4 {
        (12usize, 4usize)
    } else {
        (8usize, 16usize)
    };
    if src_addr_offset + addr_len * 2 > input.len() {
        return Err(TunError::other("truncated IP addresses in GSO packet"));
    }

    let (protocol, first_tcp_seq_num) = if matches!(
        options.gso_type,
        GsoType::TcpV4 | GsoType::TcpV6
    ) {
        if input.len() < csum_start + TCP_MINIMUM_SIZE {
            return Err(TunError::other(format!(
                    "length of packet ({}) < GSO CsumStart ({csum_start}) + minimum TCP header size (20)",
                    input.len()
                )));
        }
        let seq = u32::from_be_bytes([
            input[csum_start + 4],
            input[csum_start + 5],
            input[csum_start + 6],
            input[csum_start + 7],
        ]);
        (TCP_PROTOCOL_NUMBER, seq)
    } else {
        (UDP_PROTOCOL_NUMBER, 0)
    };

    let pseudo_sum_base = pseudo_header_checksum(
        protocol,
        &input[src_addr_offset..src_addr_offset + addr_len],
        &input[src_addr_offset + addr_len..src_addr_offset + addr_len * 2],
        0,
    );

    let mut next_segment_data_at = hdr_len + segment * gso_size;
    let mut i = 0usize;
    while next_segment_data_at < input.len() {
        if i >= out_bufs.len() || i >= sizes.len() {
            return Err(TunError::other("too many segments"));
        }
        let next_segment_end = (next_segment_data_at + gso_size).min(input.len());
        let segment_data_len = next_segment_end - next_segment_data_at;
        let total_len = hdr_len + segment_data_len;
        if out_bufs[i].len() < out_offset + total_len {
            out_bufs[i].resize(out_offset + total_len, 0);
        }
        sizes[i] = total_len;
        let out = &mut out_bufs[i][out_offset..out_offset + total_len];

        out[..hdr_len].copy_from_slice(&input[..hdr_len]);
        if ip_ver == 4 {
            if segment + i > 0 {
                let id = u16::from_be_bytes([out[4], out[5]]).wrapping_add((segment + i) as u16);
                out[4..6].copy_from_slice(&id.to_be_bytes());
            }
            out[10] = 0;
            out[11] = 0;
            out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let ipv4_csum = !checksum::checksum(&out[..iph_len], 0);
            out[10..12].copy_from_slice(&ipv4_csum.to_be_bytes());
        } else {
            out[4..6].copy_from_slice(&((total_len - iph_len) as u16).to_be_bytes());
        }

        if protocol == TCP_PROTOCOL_NUMBER {
            let tcp_seq = first_tcp_seq_num
                .wrapping_add((gso_size as u32).wrapping_mul((segment + i) as u32));
            out[csum_start + 4..csum_start + 8].copy_from_slice(&tcp_seq.to_be_bytes());
            if next_segment_end != input.len() {
                // Clear FIN (0x01) and PSH (0x08) on non-final segments.
                out[csum_start + 13] &= !(0x01 | 0x08);
            }
        } else {
            let udp_len = (segment_data_len + (hdr_len - csum_start)) as u16;
            out[csum_start + 4..csum_start + 6].copy_from_slice(&udp_len.to_be_bytes());
        }

        out[hdr_len..total_len].copy_from_slice(&input[next_segment_data_at..next_segment_end]);

        out[csum_at] = 0;
        out[csum_at + 1] = 0;
        let transport_header_len = hdr_len - csum_start;
        let len_for_pseudo = (transport_header_len + segment_data_len) as u16;
        let mut transport_csum = checksum::combine(pseudo_sum_base, len_for_pseudo);
        transport_csum = !checksum::checksum(&out[csum_start..total_len], transport_csum);
        if transport_csum == 0 {
            transport_csum = 0xffff;
        }
        out[csum_at..csum_at + 2].copy_from_slice(&transport_csum.to_be_bytes());

        next_segment_data_at += gso_size;
        i += 1;
    }

    Ok(i)
}

/// Fragments an IPv4 packet (when `DF` is clear) into MTU-sized IPv4 fragments with `headroom`
/// (`flow_mtu.go:fragmentIPv4Packet` 1:1).
pub fn fragment_ipv4_packet(
    packet: &[u8],
    effective_mtu: u32,
    headroom: usize,
) -> Option<Vec<Vec<u8>>> {
    let ip_hdr = Ipv4::new(packet);
    let header_len = usize::from(ip_hdr.header_length());
    let total_len = usize::from(ip_hdr.total_length()).min(packet.len());
    if header_len < IPV4_MINIMUM_SIZE || header_len >= total_len {
        return None;
    }
    let payload = &packet[header_len..total_len];
    let max_frag_payload = ((effective_mtu as isize) - (header_len as isize)) & !7;
    if max_frag_payload <= 0 {
        return None;
    }
    let max_frag_payload = max_frag_payload as usize;
    let base_offset = ip_hdr.fragment_offset();
    let original_more = ip_hdr.more();
    let base_flags = ip_hdr.flags() & !IPV4_FLAG_MORE_FRAGMENTS;

    let mut fragments = Vec::with_capacity(payload.len().div_ceil(max_frag_payload));
    let mut start = 0usize;
    while start < payload.len() {
        let end = (start + max_frag_payload).min(payload.len());
        let frag_len = header_len + (end - start);
        let mut buffer = vec![0u8; headroom + frag_len];
        {
            let frag_slice = &mut buffer[headroom..];
            frag_slice[..header_len].copy_from_slice(&packet[..header_len]);
            frag_slice[header_len..].copy_from_slice(&payload[start..end]);
            let mut frag = Ipv4Mut::new(frag_slice);
            let mut flags = base_flags;
            if original_more || end < payload.len() {
                flags |= IPV4_FLAG_MORE_FRAGMENTS;
            }
            frag.set_flags_fragment_offset(flags, base_offset.wrapping_add(start as u16));
            frag.set_total_length(frag_len as u16);
            frag.set_checksum(0);
            let csum = !frag.calculate_checksum();
            frag.set_checksum(csum);
        }
        fragments.push(buffer);
        start += max_frag_payload;
    }
    Some(fragments)
}

/// Fragments an unfragmented IPv6 packet into IPv6 Fragment Extension Header packets with `headroom`
/// (`flow_mtu.go:fragmentIPv6Packet` 1:1).
pub fn fragment_ipv6_packet(
    packet: &[u8],
    effective_mtu: u32,
    ident: u32,
    headroom: usize,
) -> Option<Vec<Vec<u8>>> {
    if packet.len() < IPV6_MINIMUM_SIZE {
        return None;
    }
    let ip_hdr = Ipv6::new(packet);
    let payload = ip_hdr.payload();
    let max_frag_payload = ((effective_mtu as isize)
        - (IPV6_MINIMUM_SIZE as isize)
        - (IPV6_FRAGMENT_HEADER_SIZE as isize))
        & !7;
    if max_frag_payload <= 0 {
        return None;
    }
    let max_frag_payload = max_frag_payload as usize;
    let transport_protocol = ip_hdr.next_header();

    let mut fragments = Vec::with_capacity(payload.len().div_ceil(max_frag_payload).max(1));
    let mut start = 0usize;
    while start < payload.len() {
        let end = (start + max_frag_payload).min(payload.len());
        let chunk_len = end - start;
        let mut buffer =
            vec![0u8; headroom + IPV6_MINIMUM_SIZE + IPV6_FRAGMENT_HEADER_SIZE + chunk_len];
        {
            let frag_slice = &mut buffer[headroom..];
            frag_slice[..IPV6_MINIMUM_SIZE].copy_from_slice(&packet[..IPV6_MINIMUM_SIZE]);
            {
                let mut v6 = Ipv6Mut::new(&mut frag_slice[..IPV6_MINIMUM_SIZE]);
                v6.set_next_header(IPV6_FRAGMENT_HEADER);
                v6.set_payload_length((IPV6_FRAGMENT_HEADER_SIZE + chunk_len) as u16);
            }
            {
                let mut frag_hdr = Ipv6FragmentMut::new(
                    &mut frag_slice
                        [IPV6_MINIMUM_SIZE..IPV6_MINIMUM_SIZE + IPV6_FRAGMENT_HEADER_SIZE],
                );
                frag_hdr.encode_bytes_offset(
                    transport_protocol,
                    start as u16,
                    end < payload.len(),
                    ident,
                );
            }
            frag_slice[IPV6_MINIMUM_SIZE + IPV6_FRAGMENT_HEADER_SIZE..]
                .copy_from_slice(&payload[start..end]);
        }
        fragments.push(buffer);
        start += max_frag_payload;
    }
    Some(fragments)
}

/// Synthesizes an ICMPv4 Fragmentation Needed (`Type 3 Code 4`) or ICMPv6 Packet Too Big (`Type 2 Code 0`)
/// Path MTU Discovery error packet (`flow_mtu.go` / `icmp_error.go`).
pub fn build_packet_too_big(
    packet: &[u8],
    source: Option<IpAddr>,
    mtu: u32,
    headroom: usize,
) -> Option<Vec<u8>> {
    build_icmp_error(packet, IcmpError::PacketTooBig, source, mtu, headroom)
}
