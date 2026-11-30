//! Cross-platform Virtio network header, software GSO segmentation, and GRO packet coalescing
//! (`tun_offload.go`, `tun_offload_errors.go`, `tun_offload_linux.go`).

use std::collections::HashMap;
use std::fmt;

use sing_tun_core::{Result, TunError};
use sing_tun_proto::checksum;
use sing_tun_proto::header::{pseudo_header_checksum, TCP_PROTOCOL_NUMBER, UDP_PROTOCOL_NUMBER};
use thiserror::Error;

/// Length in bytes of `struct virtio_net_hdr` (`include/uapi/linux/virtio_net.h`).
pub const VIRTIO_NET_HDR_LEN: usize = 10;

/// `VIRTIO_NET_HDR_F_NEEDS_CSUM`: packet requires transport checksum offload starting at `csum_start`.
pub const FLAGS_NEEDS_CSUM: u8 = 1;

/// `VIRTIO_NET_HDR_F_DATA_VALID`: transport checksum has already been validated.
pub const FLAGS_DATA_VALID: u8 = 2;

/// `VIRTIO_NET_HDR_GSO_NONE`: no segmentation offload.
pub const GSO_NONE: u8 = 0;

/// `VIRTIO_NET_HDR_GSO_TCPV4`: IPv4 TCP segmentation offload (TSO4).
pub const GSO_TCPV4: u8 = 1;

/// `VIRTIO_NET_HDR_GSO_UDP`: legacy IPv4 UDP fragmentation offload (UFO).
pub const GSO_UDP: u8 = 3;

/// `VIRTIO_NET_HDR_GSO_TCPV6`: IPv6 TCP segmentation offload (TSO6).
pub const GSO_TCPV6: u8 = 4;

/// `VIRTIO_NET_HDR_GSO_UDP_L4`: UDP L4 segmentation offload (USO).
pub const GSO_UDP_L4: u8 = 5;

/// `VIRTIO_NET_HDR_GSO_ECN`: TCP ECN (`CWR` on first segment only) bitmask flag.
pub const GSO_ECN: u8 = 0x80;

/// Maximum super-packet payload buffer size (`65536`, `tun_offload_linux.go:gsoMaxSize`).
pub const GSO_MAX_SIZE: usize = 65536;

/// Default batch size for GSO/GRO vectors (`128`, `tun_offload_linux.go:idealBatchSize`).
pub const IDEAL_BATCH_SIZE: usize = 128;

const IPV4_SRC_ADDR_OFFSET: usize = 12;
const IPV6_SRC_ADDR_OFFSET: usize = 8;
const TCP_FLAGS_OFFSET: usize = 13;
const UDP_HDR_LEN: usize = 8;

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;
const TCP_FLAG_CWR: u8 = 0x80;

/// Errors produced by GSO/GRO offload processing (`tun_offload_errors.go`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OffloadError {
    #[error("too many segments")]
    TooManySegments { populated: usize },

    #[error("short buffer: need at least {needed} bytes, got {actual}")]
    ShortBuffer { needed: usize, actual: usize },

    #[error("{0}")]
    InvalidPacket(String),
}

impl From<OffloadError> for TunError {
    fn from(err: OffloadError) -> Self {
        TunError::invalid(err.to_string())
    }
}

/// Segmentation offload kind (`tun_offload.go:GSOType`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum GsoType {
    #[default]
    None,
    TcpV4,
    TcpV6,
    UdpL4,
}

impl fmt::Display for GsoType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("GSONone"),
            Self::TcpV4 => f.write_str("GSOTCPv4"),
            Self::TcpV6 => f.write_str("GSOTCPv6"),
            Self::UdpL4 => f.write_str("GSOUDPL4"),
        }
    }
}

/// Decoded GSO metadata (`tun_offload.go:GSOOptions`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GsoOptions {
    pub gso_type: GsoType,
    pub hdr_len: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub gso_size: u16,
    pub needs_csum: bool,
    pub ecn: bool,
}

/// 10-byte Virtio network header (`include/uapi/linux/virtio_net.h:virtio_net_hdr`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VirtioNetHdr {
    pub const LEN: usize = VIRTIO_NET_HDR_LEN;

    /// Encodes this header into the first 10 bytes of `out` using host/native byte order
    /// (matching kernel `struct virtio_net_hdr` ABI).
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> std::result::Result<(), OffloadError> {
        if out.len() < VIRTIO_NET_HDR_LEN {
            return Err(OffloadError::ShortBuffer {
                needed: VIRTIO_NET_HDR_LEN,
                actual: out.len(),
            });
        }
        out[..VIRTIO_NET_HDR_LEN].copy_from_slice(&self.to_bytes());
        Ok(())
    }

    /// Decodes a 10-byte `VirtioNetHdr` from the prefix of `buf`.
    #[inline]
    pub fn decode(buf: &[u8]) -> std::result::Result<Self, OffloadError> {
        if buf.len() < VIRTIO_NET_HDR_LEN {
            return Err(OffloadError::ShortBuffer {
                needed: VIRTIO_NET_HDR_LEN,
                actual: buf.len(),
            });
        }
        let mut arr = [0u8; VIRTIO_NET_HDR_LEN];
        arr.copy_from_slice(&buf[..VIRTIO_NET_HDR_LEN]);
        Ok(Self::from_bytes(arr))
    }

    #[inline]
    pub const fn to_bytes(&self) -> [u8; VIRTIO_NET_HDR_LEN] {
        let hdr = self.hdr_len.to_ne_bytes();
        let gso = self.gso_size.to_ne_bytes();
        let start = self.csum_start.to_ne_bytes();
        let off = self.csum_offset.to_ne_bytes();
        [
            self.flags,
            self.gso_type,
            hdr[0],
            hdr[1],
            gso[0],
            gso[1],
            start[0],
            start[1],
            off[0],
            off[1],
        ]
    }

    #[inline]
    pub const fn from_bytes(b: [u8; VIRTIO_NET_HDR_LEN]) -> Self {
        Self {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u16::from_ne_bytes([b[2], b[3]]),
            gso_size: u16::from_ne_bytes([b[4], b[5]]),
            csum_start: u16::from_ne_bytes([b[6], b[7]]),
            csum_offset: u16::from_ne_bytes([b[8], b[9]]),
        }
    }

    /// Converts this header to [`GsoOptions`] (`virtioNetHdr.toGSOOptions` in `tun_offload_linux.go`).
    pub fn to_gso_options(&self) -> std::result::Result<GsoOptions, OffloadError> {
        let ecn = (self.gso_type & GSO_ECN) != 0;
        let base_type = self.gso_type & !GSO_ECN;
        let gso_type = match base_type {
            GSO_NONE => GsoType::None,
            GSO_TCPV4 => GsoType::TcpV4,
            GSO_TCPV6 => GsoType::TcpV6,
            GSO_UDP_L4 => GsoType::UdpL4,
            other => {
                return Err(OffloadError::InvalidPacket(format!(
                    "unsupported virtio gsoType: {other}"
                )));
            }
        };
        Ok(GsoOptions {
            gso_type,
            hdr_len: self.hdr_len,
            csum_start: self.csum_start,
            csum_offset: self.csum_offset,
            gso_size: self.gso_size,
            needs_csum: (self.flags & FLAGS_NEEDS_CSUM) != 0,
            ecn,
        })
    }
}

/// Parses a Virtio-prefixed TUN read buffer and computes a trustworthy L3+L4 `hdr_len`
/// (`tun_linux.go:parseVirtioRead`).
pub fn parse_virtio_read(in_buf: &[u8]) -> std::result::Result<(&[u8], GsoOptions), OffloadError> {
    let hdr = VirtioNetHdr::decode(in_buf)?;
    let pkt = &in_buf[VIRTIO_NET_HDR_LEN..];
    let mut options = hdr.to_gso_options()?;

    // Do not trust kernel `hdr_len` on FORWARD paths; recompute from `csum_start` + L4 header length.
    if options.gso_type == GsoType::UdpL4 {
        options.hdr_len = options
            .csum_start
            .checked_add(UDP_HDR_LEN as u16)
            .ok_or_else(|| OffloadError::InvalidPacket("UDP hdr_len overflow".into()))?;
    } else if options.gso_type != GsoType::None {
        let csum_start = usize::from(options.csum_start);
        if pkt.len() <= csum_start + 12 {
            return Err(OffloadError::InvalidPacket("packet is too short".into()));
        }
        let tcp_hlen = u16::from((pkt[csum_start + 12] >> 4) * 4);
        if !(20..=60).contains(&tcp_hlen) {
            return Err(OffloadError::InvalidPacket(format!(
                "tcp header len is invalid: {tcp_hlen}"
            )));
        }
        options.hdr_len = options
            .csum_start
            .checked_add(tcp_hlen)
            .ok_or_else(|| OffloadError::InvalidPacket("TCP hdr_len overflow".into()))?;
    }

    Ok((pkt, options))
}

/// Splits a GSO super-packet `in_pkt` starting at `start_segment` into `out_bufs[i][out_offset..]`,
/// recording each wire packet length in `sizes[i]` (`tun_offload.go:GSOSplit`).
///
/// Returns the number of segments written, or `Err(OffloadError::TooManySegments { populated })`
/// if `out_bufs` fills up before all segments are emitted.
pub fn gso_split(
    in_pkt: &[u8],
    options: GsoOptions,
    start_segment: usize,
    out_bufs: &mut [Vec<u8>],
    sizes: &mut [usize],
    out_offset: usize,
) -> std::result::Result<usize, OffloadError> {
    if out_bufs.is_empty() || sizes.is_empty() {
        return Err(OffloadError::TooManySegments { populated: 0 });
    }
    let csum_start = usize::from(options.csum_start);
    let csum_offset = usize::from(options.csum_offset);
    let csum_at = csum_start + csum_offset;
    let hdr_len = usize::from(options.hdr_len);

    if (options.needs_csum || options.gso_type != GsoType::None) && csum_at + 1 >= in_pkt.len() {
        return Err(OffloadError::InvalidPacket(format!(
            "end of checksum offset ({}) exceeds packet length ({})",
            csum_at + 1,
            in_pkt.len()
        )));
    }
    if in_pkt.len() < hdr_len {
        return Err(OffloadError::InvalidPacket(format!(
            "length of packet ({}) < GSO HdrLen ({hdr_len})",
            in_pkt.len()
        )));
    }

    let payload_len = in_pkt.len() - hdr_len;
    let gso_size = usize::from(options.gso_size);

    if options.gso_type == GsoType::None
        || (options.needs_csum && gso_size > 0 && payload_len < gso_size)
    {
        let needed_len = out_offset + in_pkt.len();
        if out_bufs[0].len() < needed_len {
            out_bufs[0].resize(needed_len, 0);
        }
        let out = &mut out_bufs[0][out_offset..out_offset + in_pkt.len()];
        out.copy_from_slice(in_pkt);
        if options.needs_csum {
            let initial = u16::from_be_bytes([out[csum_at], out[csum_at + 1]]);
            out[csum_at] = 0;
            out[csum_at + 1] = 0;
            let mut wire_csum = !checksum::checksum(&out[csum_start..], initial);
            if wire_csum == 0 && (options.gso_type == GsoType::UdpL4 || options.csum_offset == 6) {
                wire_csum = 0xffff;
            }
            out[csum_at..csum_at + 2].copy_from_slice(&wire_csum.to_be_bytes());
        }
        sizes[0] = in_pkt.len();
        return Ok(1);
    }

    if gso_size == 0 {
        return Err(OffloadError::InvalidPacket(
            "GSO size must be greater than zero".into(),
        ));
    }
    if hdr_len < csum_start {
        return Err(OffloadError::InvalidPacket(format!(
            "GSO HdrLen ({hdr_len}) < GSO CsumStart ({csum_start})"
        )));
    }
    if in_pkt.is_empty() {
        return Err(OffloadError::InvalidPacket("empty packet".into()));
    }

    let ip_version = in_pkt[0] >> 4;
    match ip_version {
        4 => {
            if options.gso_type != GsoType::TcpV4 && options.gso_type != GsoType::UdpL4 {
                return Err(OffloadError::InvalidPacket(format!(
                    "ip header version: {ip_version}, GSO type: {}",
                    options.gso_type
                )));
            }
            if in_pkt.len() < 20 || csum_start < 20 {
                return Err(OffloadError::InvalidPacket(format!(
                    "length/csum_start ({}/{csum_start}) < minimum ipv4 header size (20)",
                    in_pkt.len()
                )));
            }
        }
        6 => {
            if options.gso_type != GsoType::TcpV6 && options.gso_type != GsoType::UdpL4 {
                return Err(OffloadError::InvalidPacket(format!(
                    "ip header version: {ip_version}, GSO type: {}",
                    options.gso_type
                )));
            }
            if in_pkt.len() < 40 || csum_start < 40 {
                return Err(OffloadError::InvalidPacket(format!(
                    "length/csum_start ({}/{csum_start}) < minimum ipv6 header size (40)",
                    in_pkt.len()
                )));
            }
        }
        _ => {
            return Err(OffloadError::InvalidPacket(format!(
                "invalid ip header version: {ip_version}"
            )));
        }
    }

    let iph_len = csum_start;
    let (src_addr_offset, addr_len) = if ip_version == 4 {
        (IPV4_SRC_ADDR_OFFSET, 4)
    } else {
        (IPV6_SRC_ADDR_OFFSET, 16)
    };

    let (protocol, first_tcp_seq) = if options.gso_type == GsoType::TcpV4
        || options.gso_type == GsoType::TcpV6
    {
        if in_pkt.len() < csum_start + 20 || hdr_len < csum_start + 20 {
            return Err(OffloadError::InvalidPacket(format!(
                    "length of packet ({}) < GSO CsumStart ({csum_start}) + minimum TCP header size (20)",
                    in_pkt.len()
                )));
        }
        let seq = u32::from_be_bytes([
            in_pkt[csum_start + 4],
            in_pkt[csum_start + 5],
            in_pkt[csum_start + 6],
            in_pkt[csum_start + 7],
        ]);
        (TCP_PROTOCOL_NUMBER, seq)
    } else {
        if in_pkt.len() < csum_start + UDP_HDR_LEN || hdr_len < csum_start + UDP_HDR_LEN {
            return Err(OffloadError::InvalidPacket(format!(
                "length of packet ({}) < GSO CsumStart ({csum_start}) + UDP header size (8)",
                in_pkt.len()
            )));
        }
        (UDP_PROTOCOL_NUMBER, 0)
    };

    let src_slice = &in_pkt[src_addr_offset..src_addr_offset + addr_len];
    let dst_slice = &in_pkt[src_addr_offset + addr_len..src_addr_offset + addr_len * 2];
    let pseudo_sum_base = pseudo_header_checksum(protocol, src_slice, dst_slice, 0);

    let mut next_segment_data_at = hdr_len + start_segment.saturating_mul(gso_size);
    let max_out = out_bufs.len().min(sizes.len());
    let mut i = 0usize;

    // Emit at least 1 segment even when `payload_len == 0` if `start_segment == 0`.
    let mut emit_empty_once = start_segment == 0 && next_segment_data_at == in_pkt.len();

    while next_segment_data_at < in_pkt.len() || emit_empty_once {
        emit_empty_once = false;
        if i == max_out {
            return Err(OffloadError::TooManySegments { populated: i });
        }

        let next_segment_end = (next_segment_data_at + gso_size).min(in_pkt.len());
        let segment_data_len = next_segment_end - next_segment_data_at;
        let total_len = hdr_len + segment_data_len;
        if total_len > usize::from(u16::MAX) {
            return Err(OffloadError::InvalidPacket(format!(
                "segment total length ({total_len}) exceeds u16::MAX"
            )));
        }

        sizes[i] = total_len;
        if out_bufs[i].len() < out_offset + total_len {
            out_bufs[i].resize(out_offset + total_len, 0);
        }
        let out = &mut out_bufs[i][out_offset..out_offset + total_len];
        out[..hdr_len].copy_from_slice(&in_pkt[..hdr_len]);
        out[hdr_len..total_len].copy_from_slice(&in_pkt[next_segment_data_at..next_segment_end]);

        let seg_index = start_segment + i;
        if ip_version == 4 {
            if seg_index > 0 {
                let id = u16::from_be_bytes([out[4], out[5]]).wrapping_add(seg_index as u16);
                out[4..6].copy_from_slice(&id.to_be_bytes());
            }
            out[10] = 0;
            out[11] = 0;
            out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let ipv4_csum = !checksum::checksum(&out[..iph_len], 0);
            out[10..12].copy_from_slice(&ipv4_csum.to_be_bytes());
        } else {
            let ipv6_plen = (total_len - iph_len) as u16;
            out[4..6].copy_from_slice(&ipv6_plen.to_be_bytes());
        }

        let transport_hdr_len = hdr_len - csum_start;
        if protocol == TCP_PROTOCOL_NUMBER {
            let tcp_seq =
                first_tcp_seq.wrapping_add((gso_size as u32).wrapping_mul(seg_index as u32));
            out[csum_start + 4..csum_start + 8].copy_from_slice(&tcp_seq.to_be_bytes());
            if seg_index > 0 {
                // RFC 3168 / Linux TSO: CWR is only carried on the first segment.
                out[csum_start + TCP_FLAGS_OFFSET] &= !TCP_FLAG_CWR;
            }
            if next_segment_end != in_pkt.len() {
                // FIN and PSH are only carried on the final segment.
                out[csum_start + TCP_FLAGS_OFFSET] &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
            }
        } else {
            let udp_len = (transport_hdr_len + segment_data_len) as u16;
            out[csum_start + 4..csum_start + 6].copy_from_slice(&udp_len.to_be_bytes());
        }

        out[csum_at] = 0;
        out[csum_at + 1] = 0;
        let len_for_pseudo = (transport_hdr_len + segment_data_len) as u16;
        let partial = checksum::combine(pseudo_sum_base, len_for_pseudo);
        let mut transport_csum = !checksum::checksum(&out[csum_start..total_len], partial);
        if transport_csum == 0 && protocol == UDP_PROTOCOL_NUMBER {
            transport_csum = 0xffff;
        }
        out[csum_at..csum_at + 2].copy_from_slice(&transport_csum.to_be_bytes());

        next_segment_data_at += gso_size;
        i += 1;
    }

    Ok(i)
}

/// High-level pure-Rust software GSO segmenter.
///
/// Splits a TCPv4, TCPv6, or UDP-L4 super-packet (or finalizes `FLAGS_NEEDS_CSUM` on `GSO_NONE`)
/// into MTU-sized wire frames with updated IPv4 ID, IPv4/IPv6 lengths, TCP sequence numbers,
/// `CWR` on first segment only, `PSH`/`FIN` on last segment only, and exact IP + TCP/UDP wire checksums.
pub fn segment_gso_packet(hdr: &VirtioNetHdr, packet: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut options = hdr.to_gso_options()?;

    if options.gso_type != GsoType::None {
        if packet.is_empty() {
            return Err(TunError::invalid("empty GSO packet"));
        }
        let ip_ver = packet[0] >> 4;
        if options.csum_start == 0 {
            options.csum_start = match ip_ver {
                4 => {
                    let ihl = u16::from(packet[0] & 0x0f) * 4;
                    if ihl < 20 {
                        return Err(TunError::invalid("invalid IPv4 IHL in GSO packet"));
                    }
                    ihl
                }
                6 => 40,
                _ => return Err(TunError::invalid(format!("invalid IP version: {ip_ver}"))),
            };
        }
        let csum_start = usize::from(options.csum_start);
        match options.gso_type {
            GsoType::TcpV4 | GsoType::TcpV6 => {
                if packet.len() < csum_start + 20 {
                    return Err(TunError::invalid(
                        "TCP GSO packet shorter than L3+L4 header",
                    ));
                }
                let tcp_hlen = u16::from((packet[csum_start + 12] >> 4) * 4);
                if !(20..=60).contains(&tcp_hlen) {
                    return Err(TunError::invalid(format!(
                        "invalid TCP header length: {tcp_hlen}"
                    )));
                }
                options.hdr_len = options.csum_start + tcp_hlen;
                if options.csum_offset == 0 && !options.needs_csum {
                    options.csum_offset = 16;
                }
            }
            GsoType::UdpL4 => {
                if packet.len() < csum_start + UDP_HDR_LEN {
                    return Err(TunError::invalid(
                        "UDP GSO packet shorter than L3+L4 header",
                    ));
                }
                options.hdr_len = options.csum_start + UDP_HDR_LEN as u16;
                if options.csum_offset == 0 && !options.needs_csum {
                    options.csum_offset = 6;
                }
            }
            GsoType::None => {}
        }
    }

    let hdr_len = usize::from(options.hdr_len);
    if packet.len() < hdr_len {
        return Err(TunError::invalid("packet shorter than GSO hdr_len"));
    }
    let payload_len = packet.len() - hdr_len;
    let gso_size = usize::from(options.gso_size);
    let num_segments = if options.gso_type == GsoType::None || gso_size == 0 || payload_len == 0 {
        1
    } else {
        payload_len.div_ceil(gso_size)
    };

    let mut out_bufs = vec![Vec::new(); num_segments];
    let mut sizes = vec![0usize; num_segments];
    let count = gso_split(packet, options, 0, &mut out_bufs, &mut sizes, 0)?;
    out_bufs.truncate(count);
    for (buf, &sz) in out_bufs.iter_mut().zip(&sizes[..count]) {
        buf.truncate(sz);
    }
    Ok(out_bufs)
}

/// Decodes the leading 10-byte [`VirtioNetHdr`] from `frame` and segments the payload via
/// [`segment_gso_packet`].
pub fn segment_virtio_frame(frame: &[u8]) -> Result<Vec<Vec<u8>>> {
    let hdr = VirtioNetHdr::decode(frame)?;
    segment_gso_packet(&hdr, &frame[VIRTIO_NET_HDR_LEN..])
}

// ============================================================================
// Pure-Rust TCP & UDP GRO Coalescing Table (`tun_offload_linux.go`)
// ============================================================================

/// Controls which transport protocols are eligible for GRO coalescing (`groDisablementFlags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroFlags {
    pub tcp_enabled: bool,
    pub udp_enabled: bool,
}

impl Default for GroFlags {
    fn default() -> Self {
        Self {
            tcp_enabled: true,
            udp_enabled: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TcpFlowKey {
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
    src_port: u16,
    dst_port: u16,
    rx_ack: u32,
    is_v6: bool,
}

#[derive(Clone, Copy, Debug)]
struct TcpGroItem {
    key: TcpFlowKey,
    sent_seq: u32,
    bufs_index: u16,
    num_merged: u16,
    gso_size: u16,
    iph_len: u8,
    tcph_len: u8,
    psh_set: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct UdpFlowKey {
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
    src_port: u16,
    dst_port: u16,
    is_v6: bool,
}

#[derive(Clone, Copy, Debug)]
struct UdpGroItem {
    key: UdpFlowKey,
    bufs_index: u16,
    num_merged: u16,
    gso_size: u16,
    iph_len: u8,
    csum_known_invalid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CanCoalesce {
    Prepend,
    Unavailable,
    Append,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CoalesceResult {
    InsufficientCap,
    PshEnding,
    ItemInvalidCsum,
    PktInvalidCsum,
    Success,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GroResult {
    Noop,
    TableInsert,
    Coalesced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GroCandidate {
    None,
    Tcp4,
    Tcp6,
    Udp4,
    Udp6,
}

fn new_tcp_flow_key(
    pkt: &[u8],
    src_offset: usize,
    dst_offset: usize,
    tcph_offset: usize,
) -> TcpFlowKey {
    let addr_size = dst_offset - src_offset;
    let mut src_addr = [0u8; 16];
    let mut dst_addr = [0u8; 16];
    src_addr[..addr_size].copy_from_slice(&pkt[src_offset..dst_offset]);
    dst_addr[..addr_size].copy_from_slice(&pkt[dst_offset..dst_offset + addr_size]);
    TcpFlowKey {
        src_addr,
        dst_addr,
        src_port: u16::from_be_bytes([pkt[tcph_offset], pkt[tcph_offset + 1]]),
        dst_port: u16::from_be_bytes([pkt[tcph_offset + 2], pkt[tcph_offset + 3]]),
        rx_ack: u32::from_be_bytes([
            pkt[tcph_offset + 8],
            pkt[tcph_offset + 9],
            pkt[tcph_offset + 10],
            pkt[tcph_offset + 11],
        ]),
        is_v6: addr_size == 16,
    }
}

fn new_udp_flow_key(
    pkt: &[u8],
    src_offset: usize,
    dst_offset: usize,
    udph_offset: usize,
) -> UdpFlowKey {
    let addr_size = dst_offset - src_offset;
    let mut src_addr = [0u8; 16];
    let mut dst_addr = [0u8; 16];
    src_addr[..addr_size].copy_from_slice(&pkt[src_offset..dst_offset]);
    dst_addr[..addr_size].copy_from_slice(&pkt[dst_offset..dst_offset + addr_size]);
    UdpFlowKey {
        src_addr,
        dst_addr,
        src_port: u16::from_be_bytes([pkt[udph_offset], pkt[udph_offset + 1]]),
        dst_port: u16::from_be_bytes([pkt[udph_offset + 2], pkt[udph_offset + 3]]),
        is_v6: addr_size == 16,
    }
}

fn ip_headers_can_coalesce(pkt_a: &[u8], pkt_b: &[u8]) -> bool {
    if pkt_a.len() < 9 || pkt_b.len() < 9 {
        return false;
    }
    if (pkt_a[0] >> 4) == 6 {
        if pkt_a[0] != pkt_b[0] || (pkt_a[1] >> 4) != (pkt_b[1] >> 4) {
            return false;
        }
        if pkt_a[7] != pkt_b[7] {
            return false;
        }
    } else {
        if pkt_a[1] != pkt_b[1] {
            return false;
        }
        if (pkt_a[6] >> 5) != (pkt_b[6] >> 5) {
            return false;
        }
        if pkt_a[8] != pkt_b[8] {
            return false;
        }
    }
    true
}

fn checksum_valid(pkt: &[u8], iph_len: usize, proto: u8, is_v6: bool) -> bool {
    let (src_at, addr_size) = if is_v6 {
        (IPV6_SRC_ADDR_OFFSET, 16)
    } else {
        (IPV4_SRC_ADDR_OFFSET, 4)
    };
    if pkt.len() < iph_len || pkt.len() < src_at + addr_size * 2 {
        return false;
    }
    if proto == UDP_PROTOCOL_NUMBER && !is_v6 {
        if pkt.len() < iph_len + UDP_HDR_LEN {
            return false;
        }
        // Unchecksummed IPv4 UDP packets (`checksum == 0`) cannot be safely coalesced into NEEDS_CSUM.
        if pkt[iph_len + 6] == 0 && pkt[iph_len + 7] == 0 {
            return false;
        }
    }
    let len_for_pseudo = (pkt.len() - iph_len) as u16;
    let psum = pseudo_header_checksum(
        proto,
        &pkt[src_at..src_at + addr_size],
        &pkt[src_at + addr_size..src_at + addr_size * 2],
        len_for_pseudo,
    );
    !checksum::checksum(&pkt[iph_len..], psum) == 0
}

fn packet_is_gro_candidate(pkt: &[u8], flags: GroFlags) -> GroCandidate {
    if pkt.len() < 28 {
        return GroCandidate::None;
    }
    match pkt[0] >> 4 {
        4 => {
            if (pkt[0] & 0x0f) != 5 {
                return GroCandidate::None;
            }
            if pkt[9] == TCP_PROTOCOL_NUMBER && pkt.len() >= 40 && flags.tcp_enabled {
                return GroCandidate::Tcp4;
            }
            if pkt[9] == UDP_PROTOCOL_NUMBER && flags.udp_enabled {
                return GroCandidate::Udp4;
            }
        }
        6 => {
            if pkt[6] == TCP_PROTOCOL_NUMBER && pkt.len() >= 60 && flags.tcp_enabled {
                return GroCandidate::Tcp6;
            }
            if pkt[6] == UDP_PROTOCOL_NUMBER && pkt.len() >= 48 && flags.udp_enabled {
                return GroCandidate::Udp6;
            }
        }
        _ => {}
    }
    GroCandidate::None
}

/// Stateful TCP + UDP Generic Receive Offload (`GRO`) coalescing table
/// mirroring `tcpGROTable` + `udpGROTable` + `handleGRO` in `tun_offload_linux.go`.
#[derive(Debug)]
pub struct GroTable {
    tcp_items: HashMap<TcpFlowKey, Vec<TcpGroItem>>,
    tcp_pool: Vec<Vec<TcpGroItem>>,
    udp_items: HashMap<UdpFlowKey, Vec<UdpGroItem>>,
    udp_pool: Vec<Vec<UdpGroItem>>,
    pub flags: GroFlags,
}

impl Default for GroTable {
    fn default() -> Self {
        Self::new()
    }
}

impl GroTable {
    pub fn new() -> Self {
        Self::with_flags(GroFlags::default())
    }

    pub fn with_flags(flags: GroFlags) -> Self {
        let mut tcp_pool = Vec::with_capacity(IDEAL_BATCH_SIZE);
        let mut udp_pool = Vec::with_capacity(IDEAL_BATCH_SIZE);
        for _ in 0..16 {
            tcp_pool.push(Vec::with_capacity(16));
            udp_pool.push(Vec::with_capacity(16));
        }
        Self {
            tcp_items: HashMap::with_capacity(IDEAL_BATCH_SIZE),
            tcp_pool,
            udp_items: HashMap::with_capacity(IDEAL_BATCH_SIZE),
            udp_pool,
            flags,
        }
    }

    /// Resets flow state and recycles per-flow vectors (`tcpGROTable.reset` / `udpGROTable.reset`).
    pub fn reset(&mut self) {
        for (_, mut items) in self.tcp_items.drain() {
            items.clear();
            self.tcp_pool.push(items);
        }
        for (_, mut items) in self.udp_items.drain() {
            items.clear();
            self.udp_pool.push(items);
        }
    }

    fn alloc_tcp_vec(&mut self) -> Vec<TcpGroItem> {
        self.tcp_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(16))
    }

    fn alloc_udp_vec(&mut self) -> Vec<UdpGroItem> {
        self.udp_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(16))
    }

    fn insert_tcp(
        &mut self,
        key: TcpFlowKey,
        pkt: &[u8],
        iph_len: usize,
        tcph_len: usize,
        bufs_index: usize,
    ) {
        let sent_seq = u32::from_be_bytes([
            pkt[iph_len + 4],
            pkt[iph_len + 5],
            pkt[iph_len + 6],
            pkt[iph_len + 7],
        ]);
        let item = TcpGroItem {
            key,
            sent_seq,
            bufs_index: bufs_index as u16,
            num_merged: 0,
            gso_size: (pkt.len() - iph_len - tcph_len) as u16,
            iph_len: iph_len as u8,
            tcph_len: tcph_len as u8,
            psh_set: (pkt[iph_len + TCP_FLAGS_OFFSET] & TCP_FLAG_PSH) != 0,
        };
        if let Some(list) = self.tcp_items.get_mut(&key) {
            list.push(item);
        } else {
            let mut list = self.alloc_tcp_vec();
            list.push(item);
            self.tcp_items.insert(key, list);
        }
    }

    fn insert_udp(
        &mut self,
        key: UdpFlowKey,
        pkt: &[u8],
        iph_len: usize,
        bufs_index: usize,
        csum_known_invalid: bool,
    ) {
        let item = UdpGroItem {
            key,
            bufs_index: bufs_index as u16,
            num_merged: 0,
            gso_size: (pkt.len() - iph_len - UDP_HDR_LEN) as u16,
            iph_len: iph_len as u8,
            csum_known_invalid,
        };
        if let Some(list) = self.udp_items.get_mut(&key) {
            list.push(item);
        } else {
            let mut list = self.alloc_udp_vec();
            list.push(item);
            self.udp_items.insert(key, list);
        }
    }

    fn tcp_gro(
        &mut self,
        bufs: &mut [Vec<u8>],
        offset: usize,
        pkt_i: usize,
        is_v6: bool,
    ) -> GroResult {
        let pkt_len = bufs[pkt_i].len().saturating_sub(offset);
        if pkt_len > usize::from(u16::MAX) {
            return GroResult::Noop;
        }
        let iph_len = if is_v6 {
            40
        } else {
            usize::from(bufs[pkt_i][offset] & 0x0f) * 4
        };
        if pkt_len < iph_len {
            return GroResult::Noop;
        }
        {
            let pkt = &bufs[pkt_i][offset..];
            if is_v6 {
                let plen = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
                if plen != pkt.len() - iph_len {
                    return GroResult::Noop;
                }
            } else {
                let tlen = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
                if tlen != pkt.len() {
                    return GroResult::Noop;
                }
                // Reject MF (`0x20`) or non-zero fragment offset (`0x1f` / `pkt[7]`).
                if (pkt[6] & 0x3f) != 0 || pkt[7] != 0 {
                    return GroResult::Noop;
                }
            }
            if pkt.len() < iph_len + 20 {
                return GroResult::Noop;
            }
        }
        let tcph_len = usize::from((bufs[pkt_i][offset + iph_len + 12] >> 4) * 4);
        if !(20..=60).contains(&tcph_len) || pkt_len < iph_len + tcph_len {
            return GroResult::Noop;
        }
        let tcp_flags = bufs[pkt_i][offset + iph_len + TCP_FLAGS_OFFSET];
        let psh_set = if tcp_flags == TCP_FLAG_ACK {
            false
        } else if tcp_flags == (TCP_FLAG_ACK | TCP_FLAG_PSH) {
            true
        } else {
            return GroResult::Noop;
        };
        let gso_size = (pkt_len - iph_len - tcph_len) as u16;
        if gso_size < 1 {
            return GroResult::Noop;
        }
        let seq = u32::from_be_bytes([
            bufs[pkt_i][offset + iph_len + 4],
            bufs[pkt_i][offset + iph_len + 5],
            bufs[pkt_i][offset + iph_len + 6],
            bufs[pkt_i][offset + iph_len + 7],
        ]);
        let (src_off, addr_len) = if is_v6 {
            (IPV6_SRC_ADDR_OFFSET, 16)
        } else {
            (IPV4_SRC_ADDR_OFFSET, 4)
        };
        let key = new_tcp_flow_key(&bufs[pkt_i][offset..], src_off, src_off + addr_len, iph_len);

        if !self.tcp_items.contains_key(&key) {
            self.insert_tcp(key, &bufs[pkt_i][offset..], iph_len, tcph_len, pkt_i);
            return GroResult::TableInsert;
        }

        let item_count = self.tcp_items.get(&key).map_or(0, Vec::len);
        for idx in (0..item_count).rev() {
            let mut item = self.tcp_items[&key][idx];
            let target_idx = usize::from(item.bufs_index);
            if target_idx == pkt_i {
                continue;
            }
            let can = tcp_packets_can_coalesce(
                &bufs[pkt_i][offset..],
                iph_len as u8,
                tcph_len as u8,
                seq,
                psh_set,
                gso_size,
                &item,
                &bufs[target_idx][offset..],
            );
            if can != CanCoalesce::Unavailable {
                let res = coalesce_tcp_packets(
                    can, pkt_i, gso_size, seq, psh_set, &mut item, bufs, offset, is_v6,
                );
                match res {
                    CoalesceResult::Success => {
                        if let Some(list) = self.tcp_items.get_mut(&key) {
                            list[idx] = item;
                        }
                        return GroResult::Coalesced;
                    }
                    CoalesceResult::ItemInvalidCsum => {
                        if let Some(list) = self.tcp_items.get_mut(&key) {
                            list.remove(idx);
                        }
                    }
                    CoalesceResult::PktInvalidCsum => {
                        return GroResult::Noop;
                    }
                    CoalesceResult::InsufficientCap | CoalesceResult::PshEnding => {}
                }
            }
        }

        self.insert_tcp(key, &bufs[pkt_i][offset..], iph_len, tcph_len, pkt_i);
        GroResult::TableInsert
    }

    fn udp_gro(
        &mut self,
        bufs: &mut [Vec<u8>],
        offset: usize,
        pkt_i: usize,
        is_v6: bool,
    ) -> GroResult {
        let pkt_len = bufs[pkt_i].len().saturating_sub(offset);
        if pkt_len > usize::from(u16::MAX) {
            return GroResult::Noop;
        }
        let iph_len = if is_v6 {
            40
        } else {
            usize::from(bufs[pkt_i][offset] & 0x0f) * 4
        };
        if pkt_len < iph_len + UDP_HDR_LEN {
            return GroResult::Noop;
        }
        {
            let pkt = &bufs[pkt_i][offset..];
            if is_v6 {
                let plen = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
                if plen != pkt.len() - iph_len {
                    return GroResult::Noop;
                }
            } else {
                let tlen = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
                if tlen != pkt.len() {
                    return GroResult::Noop;
                }
                if (pkt[6] & 0x3f) != 0 || pkt[7] != 0 {
                    return GroResult::Noop;
                }
            }
        }
        let gso_size = (pkt_len - iph_len - UDP_HDR_LEN) as u16;
        if gso_size < 1 {
            return GroResult::Noop;
        }
        let (src_off, addr_len) = if is_v6 {
            (IPV6_SRC_ADDR_OFFSET, 16)
        } else {
            (IPV4_SRC_ADDR_OFFSET, 4)
        };
        let key = new_udp_flow_key(&bufs[pkt_i][offset..], src_off, src_off + addr_len, iph_len);

        if !self.udp_items.contains_key(&key) {
            self.insert_udp(key, &bufs[pkt_i][offset..], iph_len, pkt_i, false);
            return GroResult::TableInsert;
        }

        let last_idx = self.udp_items[&key].len() - 1;
        let mut item = self.udp_items[&key][last_idx];
        let target_idx = usize::from(item.bufs_index);
        let can = udp_packets_can_coalesce(
            &bufs[pkt_i][offset..],
            iph_len as u8,
            gso_size,
            &item,
            &bufs[target_idx][offset..],
        );
        let mut pkt_csum_known_invalid = false;
        if can == CanCoalesce::Append && target_idx != pkt_i {
            match coalesce_udp_packets(pkt_i, &mut item, bufs, offset, is_v6) {
                CoalesceResult::Success => {
                    if let Some(list) = self.udp_items.get_mut(&key) {
                        list[last_idx] = item;
                    }
                    return GroResult::Coalesced;
                }
                CoalesceResult::ItemInvalidCsum => {}
                CoalesceResult::PktInvalidCsum => {
                    pkt_csum_known_invalid = true;
                }
                CoalesceResult::InsufficientCap | CoalesceResult::PshEnding => {}
            }
        }

        self.insert_udp(
            key,
            &bufs[pkt_i][offset..],
            iph_len,
            pkt_i,
            pkt_csum_known_invalid,
        );
        GroResult::TableInsert
    }

    fn apply_tcp_accounting(
        &self,
        bufs: &mut [Vec<u8>],
        offset: usize,
    ) -> std::result::Result<(), OffloadError> {
        for items in self.tcp_items.values() {
            for item in items {
                let buf = &mut bufs[usize::from(item.bufs_index)];
                if item.num_merged > 0 {
                    let iph_len = usize::from(item.iph_len);
                    let tcph_len = usize::from(item.tcph_len);
                    let mut hdr = VirtioNetHdr {
                        flags: FLAGS_NEEDS_CSUM,
                        gso_type: if item.key.is_v6 { GSO_TCPV6 } else { GSO_TCPV4 },
                        hdr_len: (iph_len + tcph_len) as u16,
                        gso_size: item.gso_size,
                        csum_start: item.iph_len as u16,
                        csum_offset: 16,
                    };
                    {
                        let pkt = &mut buf[offset..];
                        let pkt_len = pkt.len();
                        if item.key.is_v6 {
                            hdr.gso_type = GSO_TCPV6;
                            let plen = (pkt_len - iph_len) as u16;
                            pkt[4..6].copy_from_slice(&plen.to_be_bytes());
                        } else {
                            hdr.gso_type = GSO_TCPV4;
                            pkt[10] = 0;
                            pkt[11] = 0;
                            pkt[2..4].copy_from_slice(&(pkt_len as u16).to_be_bytes());
                            let iph_csum = !checksum::checksum(&pkt[..iph_len], 0);
                            pkt[10..12].copy_from_slice(&iph_csum.to_be_bytes());
                        }
                        let (addr_off, addr_len) = if item.key.is_v6 {
                            (IPV6_SRC_ADDR_OFFSET, 16)
                        } else {
                            (IPV4_SRC_ADDR_OFFSET, 4)
                        };
                        let psum = pseudo_header_checksum(
                            TCP_PROTOCOL_NUMBER,
                            &pkt[addr_off..addr_off + addr_len],
                            &pkt[addr_off + addr_len..addr_off + addr_len * 2],
                            (pkt_len - iph_len) as u16,
                        );
                        let csum_pos = iph_len + 16;
                        pkt[csum_pos..csum_pos + 2].copy_from_slice(&psum.to_be_bytes());
                    }
                    hdr.encode(&mut buf[offset - VIRTIO_NET_HDR_LEN..offset])?;
                } else {
                    VirtioNetHdr::default()
                        .encode(&mut buf[offset - VIRTIO_NET_HDR_LEN..offset])?;
                }
            }
        }
        Ok(())
    }

    fn apply_udp_accounting(
        &self,
        bufs: &mut [Vec<u8>],
        offset: usize,
    ) -> std::result::Result<(), OffloadError> {
        for items in self.udp_items.values() {
            for item in items {
                let buf = &mut bufs[usize::from(item.bufs_index)];
                if item.num_merged > 0 {
                    let iph_len = usize::from(item.iph_len);
                    let hdr = VirtioNetHdr {
                        flags: FLAGS_NEEDS_CSUM,
                        gso_type: GSO_UDP_L4,
                        hdr_len: (iph_len + UDP_HDR_LEN) as u16,
                        gso_size: item.gso_size,
                        csum_start: item.iph_len as u16,
                        csum_offset: 6,
                    };
                    {
                        let pkt = &mut buf[offset..];
                        let pkt_len = pkt.len();
                        let udp_total_len = (pkt_len - iph_len) as u16;
                        if item.key.is_v6 {
                            pkt[4..6].copy_from_slice(&udp_total_len.to_be_bytes());
                        } else {
                            pkt[10] = 0;
                            pkt[11] = 0;
                            pkt[2..4].copy_from_slice(&(pkt_len as u16).to_be_bytes());
                            let iph_csum = !checksum::checksum(&pkt[..iph_len], 0);
                            pkt[10..12].copy_from_slice(&iph_csum.to_be_bytes());
                        }
                        pkt[iph_len + 4..iph_len + 6].copy_from_slice(&udp_total_len.to_be_bytes());

                        let (addr_off, addr_len) = if item.key.is_v6 {
                            (IPV6_SRC_ADDR_OFFSET, 16)
                        } else {
                            (IPV4_SRC_ADDR_OFFSET, 4)
                        };
                        let psum = pseudo_header_checksum(
                            UDP_PROTOCOL_NUMBER,
                            &pkt[addr_off..addr_off + addr_len],
                            &pkt[addr_off + addr_len..addr_off + addr_len * 2],
                            udp_total_len,
                        );
                        let csum_pos = iph_len + 6;
                        pkt[csum_pos..csum_pos + 2].copy_from_slice(&psum.to_be_bytes());
                    }
                    hdr.encode(&mut buf[offset - VIRTIO_NET_HDR_LEN..offset])?;
                } else {
                    VirtioNetHdr::default()
                        .encode(&mut buf[offset - VIRTIO_NET_HDR_LEN..offset])?;
                }
            }
        }
        Ok(())
    }

    /// Evaluates `bufs` (each having L3 packet data starting at `offset >= VIRTIO_NET_HDR_LEN`)
    /// for TCP/UDP GRO coalescing, writing surviving buffer indices into `to_write` and encoding
    /// a 10-byte [`VirtioNetHdr`] at `bufs[idx][offset - VIRTIO_NET_HDR_LEN .. offset]`
    /// (`tun_offload_linux.go:handleGRO`).
    pub fn handle_gro(
        &mut self,
        bufs: &mut [Vec<u8>],
        offset: usize,
        to_write: &mut Vec<usize>,
    ) -> std::result::Result<(), OffloadError> {
        for i in 0..bufs.len() {
            if offset < VIRTIO_NET_HDR_LEN || offset >= bufs[i].len() {
                return Err(OffloadError::InvalidPacket("invalid GRO offset".into()));
            }
            let result = match packet_is_gro_candidate(&bufs[i][offset..], self.flags) {
                GroCandidate::Tcp4 => self.tcp_gro(bufs, offset, i, false),
                GroCandidate::Tcp6 => self.tcp_gro(bufs, offset, i, true),
                GroCandidate::Udp4 => self.udp_gro(bufs, offset, i, false),
                GroCandidate::Udp6 => self.udp_gro(bufs, offset, i, true),
                GroCandidate::None => GroResult::Noop,
            };
            match result {
                GroResult::Noop => {
                    VirtioNetHdr::default()
                        .encode(&mut bufs[i][offset - VIRTIO_NET_HDR_LEN..offset])?;
                    to_write.push(i);
                }
                GroResult::TableInsert => {
                    to_write.push(i);
                }
                GroResult::Coalesced => {}
            }
        }
        self.apply_tcp_accounting(bufs, offset)?;
        self.apply_udp_accounting(bufs, offset)?;
        Ok(())
    }

    /// Coalesces a batch of wire L3 packets into `(VirtioNetHdr, PacketBytes)` pairs
    /// and resets the table for reuse.
    pub fn coalesce_packets<P: AsRef<[u8]>>(
        &mut self,
        packets: &[P],
    ) -> Result<Vec<(VirtioNetHdr, Vec<u8>)>> {
        if packets.is_empty() {
            return Ok(Vec::new());
        }
        let mut bufs: Vec<Vec<u8>> = packets
            .iter()
            .map(|p| {
                let s = p.as_ref();
                let mut v = Vec::with_capacity(VIRTIO_NET_HDR_LEN + s.len());
                v.resize(VIRTIO_NET_HDR_LEN, 0);
                v.extend_from_slice(s);
                v
            })
            .collect();
        let mut to_write = Vec::with_capacity(bufs.len());
        let res = self.handle_gro(&mut bufs, VIRTIO_NET_HDR_LEN, &mut to_write);
        self.reset();
        res?;

        let mut out = Vec::with_capacity(to_write.len());
        for idx in to_write {
            let hdr = VirtioNetHdr::decode(&bufs[idx][..VIRTIO_NET_HDR_LEN])?;
            let payload = bufs[idx][VIRTIO_NET_HDR_LEN..].to_vec();
            out.push((hdr, payload));
        }
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn tcp_packets_can_coalesce(
    pkt: &[u8],
    iph_len: u8,
    tcph_len: u8,
    seq: u32,
    psh_set: bool,
    gso_size: u16,
    item: &TcpGroItem,
    pkt_target: &[u8],
) -> CanCoalesce {
    if tcph_len != item.tcph_len {
        return CanCoalesce::Unavailable;
    }
    let iph = usize::from(iph_len);
    let tcph = usize::from(tcph_len);
    if tcph > 20 {
        let item_iph = usize::from(item.iph_len);
        if pkt[iph + 20..iph + tcph] != pkt_target[item_iph + 20..item_iph + tcph] {
            return CanCoalesce::Unavailable;
        }
    }
    if !ip_headers_can_coalesce(pkt, pkt_target) {
        return CanCoalesce::Unavailable;
    }
    let lhs_len = u32::from(item.gso_size) + u32::from(item.num_merged) * u32::from(item.gso_size);
    if seq == item.sent_seq.wrapping_add(lhs_len) {
        if item.psh_set {
            return CanCoalesce::Unavailable;
        }
        if !pkt_target[iph + tcph..]
            .len()
            .is_multiple_of(usize::from(item.gso_size))
        {
            return CanCoalesce::Unavailable;
        }
        if gso_size > item.gso_size {
            return CanCoalesce::Unavailable;
        }
        return CanCoalesce::Append;
    } else if seq.wrapping_add(u32::from(gso_size)) == item.sent_seq {
        if psh_set {
            return CanCoalesce::Unavailable;
        }
        if gso_size < item.gso_size {
            return CanCoalesce::Unavailable;
        }
        if gso_size > item.gso_size && item.num_merged > 0 {
            return CanCoalesce::Unavailable;
        }
        return CanCoalesce::Prepend;
    }
    CanCoalesce::Unavailable
}

fn udp_packets_can_coalesce(
    pkt: &[u8],
    iph_len: u8,
    gso_size: u16,
    item: &UdpGroItem,
    pkt_target: &[u8],
) -> CanCoalesce {
    if !ip_headers_can_coalesce(pkt, pkt_target) {
        return CanCoalesce::Unavailable;
    }
    let hdr_end = usize::from(iph_len) + UDP_HDR_LEN;
    if !pkt_target[hdr_end..]
        .len()
        .is_multiple_of(usize::from(item.gso_size))
    {
        return CanCoalesce::Unavailable;
    }
    if gso_size > item.gso_size {
        return CanCoalesce::Unavailable;
    }
    CanCoalesce::Append
}

#[allow(clippy::too_many_arguments)]
fn coalesce_tcp_packets(
    mode: CanCoalesce,
    pkt_bufs_index: usize,
    gso_size: u16,
    seq: u32,
    psh_set: bool,
    item: &mut TcpGroItem,
    bufs: &mut [Vec<u8>],
    offset: usize,
    is_v6: bool,
) -> CoalesceResult {
    let target_idx = usize::from(item.bufs_index);
    let headers_len = usize::from(item.iph_len) + usize::from(item.tcph_len);
    let item_pkt_len = bufs[target_idx].len() - offset;
    let incoming_pkt_len = bufs[pkt_bufs_index].len() - offset;
    let coalesced_len = item_pkt_len + incoming_pkt_len - headers_len;

    if coalesced_len > usize::from(u16::MAX) {
        return CoalesceResult::InsufficientCap;
    }

    let iph_len = usize::from(item.iph_len);
    if mode == CanCoalesce::Prepend {
        if psh_set {
            return CoalesceResult::PshEnding;
        }
        if item.num_merged == 0
            && !checksum_valid(
                &bufs[target_idx][offset..],
                iph_len,
                TCP_PROTOCOL_NUMBER,
                is_v6,
            )
        {
            return CoalesceResult::ItemInvalidCsum;
        }
        if !checksum_valid(
            &bufs[pkt_bufs_index][offset..],
            iph_len,
            TCP_PROTOCOL_NUMBER,
            is_v6,
        ) {
            return CoalesceResult::PktInvalidCsum;
        }
        item.sent_seq = seq;
        let tail_payload = bufs[target_idx][offset + headers_len..].to_vec();
        bufs[pkt_bufs_index].extend_from_slice(&tail_payload);
        if item.psh_set {
            bufs[pkt_bufs_index][offset + iph_len + TCP_FLAGS_OFFSET] |= TCP_FLAG_PSH;
        }
        bufs.swap(target_idx, pkt_bufs_index);
    } else {
        if item.num_merged == 0
            && !checksum_valid(
                &bufs[target_idx][offset..],
                iph_len,
                TCP_PROTOCOL_NUMBER,
                is_v6,
            )
        {
            return CoalesceResult::ItemInvalidCsum;
        }
        if !checksum_valid(
            &bufs[pkt_bufs_index][offset..],
            iph_len,
            TCP_PROTOCOL_NUMBER,
            is_v6,
        ) {
            return CoalesceResult::PktInvalidCsum;
        }
        if psh_set {
            item.psh_set = true;
            bufs[target_idx][offset + iph_len + TCP_FLAGS_OFFSET] |= TCP_FLAG_PSH;
        }
        let append_payload = bufs[pkt_bufs_index][offset + headers_len..].to_vec();
        bufs[target_idx].extend_from_slice(&append_payload);
    }

    if gso_size > item.gso_size {
        item.gso_size = gso_size;
    }
    item.num_merged += 1;
    CoalesceResult::Success
}

fn coalesce_udp_packets(
    pkt_bufs_index: usize,
    item: &mut UdpGroItem,
    bufs: &mut [Vec<u8>],
    offset: usize,
    is_v6: bool,
) -> CoalesceResult {
    let target_idx = usize::from(item.bufs_index);
    let headers_len = usize::from(item.iph_len) + UDP_HDR_LEN;
    let item_pkt_len = bufs[target_idx].len() - offset;
    let incoming_pkt_len = bufs[pkt_bufs_index].len() - offset;
    let coalesced_len = item_pkt_len + incoming_pkt_len - headers_len;

    if coalesced_len > usize::from(u16::MAX) {
        return CoalesceResult::InsufficientCap;
    }

    let iph_len = usize::from(item.iph_len);
    if item.num_merged == 0
        && (item.csum_known_invalid
            || !checksum_valid(
                &bufs[target_idx][offset..],
                iph_len,
                UDP_PROTOCOL_NUMBER,
                is_v6,
            ))
    {
        return CoalesceResult::ItemInvalidCsum;
    }
    if !checksum_valid(
        &bufs[pkt_bufs_index][offset..],
        iph_len,
        UDP_PROTOCOL_NUMBER,
        is_v6,
    ) {
        return CoalesceResult::PktInvalidCsum;
    }

    let append_payload = bufs[pkt_bufs_index][offset + headers_len..].to_vec();
    bufs[target_idx].extend_from_slice(&append_payload);
    item.num_merged += 1;
    CoalesceResult::Success
}
