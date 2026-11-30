//! Stateless UDP DNS hijack packet dispatch and synthesized response writer (`flow_dns.go` 1:1 port).

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use sing_tun_core::{Handler, PacketWriter, Result, Socksaddr, TunError};
use sing_tun_proto::checksum::{self, pseudo_header_checksum};
use sing_tun_proto::header::{
    Ipv4Fields, Ipv4Mut, Ipv6Fields, Ipv6Mut, Udp, UdpFields, UdpMut, IPV4_MINIMUM_SIZE,
    IPV6_MINIMUM_SIZE, UDP_MINIMUM_SIZE, UDP_PROTOCOL_NUMBER,
};

use crate::dispatcher::ForwardWriteback;
use crate::icmp_error::SYNTHESIZED_TTL;
use crate::parser::ForwardPacket;

#[inline]
pub(crate) fn unmap_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Dispatches an intercepted UDP DNS request to `handler.new_dns_packet` (`flow_dns.go:hijackDNSPacket`).
pub fn hijack_dns_packet(
    handler: &dyn Handler,
    writeback: Arc<dyn ForwardWriteback>,
    identification: Arc<AtomicU32>,
    raw_packet: &[u8],
    parsed: &ForwardPacket,
) {
    let transport = parsed.transport(raw_packet);
    if transport.len() < UDP_MINIMUM_SIZE {
        return;
    }
    let udp_hdr = Udp::new(transport);
    let payload = udp_hdr.payload();
    let writer = Arc::new(DnsResponseWriter {
        writeback,
        identification,
        source: parsed.source,
    });
    handler.new_dns_packet(
        payload,
        Socksaddr::from(parsed.source),
        Socksaddr::from(parsed.destination),
        writer,
    );
}

/// [`PacketWriter`] synthesizing IPv4/IPv6 + UDP DNS response datagrams back onto [`ForwardWriteback`]
/// (`flow_dns.go:dnsResponseWriter`).
pub struct DnsResponseWriter {
    writeback: Arc<dyn ForwardWriteback>,
    identification: Arc<AtomicU32>,
    source: SocketAddr,
}

impl DnsResponseWriter {
    pub fn new(
        writeback: Arc<dyn ForwardWriteback>,
        identification: Arc<AtomicU32>,
        source: SocketAddr,
    ) -> Self {
        Self {
            writeback,
            identification,
            source,
        }
    }
}

impl PacketWriter for DnsResponseWriter {
    fn write_packet(&self, payload: &[u8], destination: &Socksaddr) -> Result<()> {
        let dest_ip = destination
            .ip()
            .ok_or_else(|| TunError::other(format!("invalid destination: {destination}")))?;

        let source_addr = unmap_ip(self.source.ip());
        let destination_addr = unmap_ip(dest_ip);
        let headroom = self.writeback.return_headroom();
        let udp_len = UDP_MINIMUM_SIZE + payload.len();

        let packet = match source_addr {
            IpAddr::V4(src_v4) => {
                let IpAddr::V4(dst_v4) = destination_addr else {
                    return Err(TunError::other("send IPv6 packet to IPv4 connection"));
                };
                let size = IPV4_MINIMUM_SIZE + udp_len;
                if size > usize::from(u16::MAX) {
                    return Err(TunError::other(format!(
                        "DNS response too large: {}",
                        payload.len()
                    )));
                }
                let mut buffer = vec![0u8; headroom + size];
                {
                    let id = self
                        .identification
                        .fetch_add(1, Ordering::Relaxed)
                        .wrapping_add(1) as u16;
                    let mut ip_hdr = Ipv4Mut::new(&mut buffer[headroom..]);
                    ip_hdr.encode(&Ipv4Fields {
                        tos: 0,
                        total_length: size as u16,
                        id,
                        flags: 0,
                        fragment_offset: 0,
                        ttl: SYNTHESIZED_TTL,
                        protocol: UDP_PROTOCOL_NUMBER,
                        checksum: 0,
                        src_addr: dst_v4,
                        dst_addr: src_v4,
                    });
                    {
                        let mut udp_hdr = UdpMut::new(ip_hdr.payload_mut());
                        udp_hdr.encode(&UdpFields {
                            src_port: destination.port(),
                            dst_port: self.source.port(),
                            length: udp_len as u16,
                            checksum: 0,
                        });
                        udp_hdr.payload_mut().copy_from_slice(payload);
                        let pseudo = pseudo_header_checksum(
                            UDP_PROTOCOL_NUMBER,
                            &dst_v4.octets(),
                            &src_v4.octets(),
                            udp_len as u16,
                        );
                        let mut csum = !checksum::checksum(
                            udp_hdr.payload(),
                            udp_hdr.calculate_checksum(pseudo),
                        );
                        if csum == 0 {
                            csum = 0xffff;
                        }
                        udp_hdr.set_checksum(csum);
                    }
                    let ip_csum = !ip_hdr.calculate_checksum();
                    ip_hdr.set_checksum(ip_csum);
                }
                buffer
            }
            IpAddr::V6(src_v6) => {
                let dst_v6 = match destination_addr {
                    IpAddr::V6(v6) => v6,
                    IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                };
                if udp_len > usize::from(u16::MAX) {
                    return Err(TunError::other(format!(
                        "DNS response too large: {}",
                        payload.len()
                    )));
                }
                let size = IPV6_MINIMUM_SIZE + udp_len;
                let mut buffer = vec![0u8; headroom + size];
                {
                    let mut ip_hdr = Ipv6Mut::new(&mut buffer[headroom..]);
                    ip_hdr.encode(&Ipv6Fields {
                        traffic_class: 0,
                        flow_label: 0,
                        payload_length: udp_len as u16,
                        transport_protocol: UDP_PROTOCOL_NUMBER,
                        hop_limit: SYNTHESIZED_TTL,
                        src_addr: dst_v6,
                        dst_addr: src_v6,
                    });
                    let mut udp_hdr = UdpMut::new(ip_hdr.payload_mut());
                    udp_hdr.encode(&UdpFields {
                        src_port: destination.port(),
                        dst_port: self.source.port(),
                        length: udp_len as u16,
                        checksum: 0,
                    });
                    udp_hdr.payload_mut().copy_from_slice(payload);
                    let pseudo = pseudo_header_checksum(
                        UDP_PROTOCOL_NUMBER,
                        &dst_v6.octets(),
                        &src_v6.octets(),
                        udp_len as u16,
                    );
                    let mut csum =
                        !checksum::checksum(udp_hdr.payload(), udp_hdr.calculate_checksum(pseudo));
                    if csum == 0 {
                        csum = 0xffff;
                    }
                    udp_hdr.set_checksum(csum);
                }
                buffer
            }
        };

        self.writeback.write_return_packets(&[packet])
    }
}
