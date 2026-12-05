//! IPv6 Neighbor Discovery Protocol (NDP, RFC 4861 / RFC 4191 / RFC 8106) messages and options
//! (`gtcpip/header/ndp_*.go` parity).

use core::fmt;
use core::net::Ipv6Addr;
use core::time::Duration;

use crate::header::{
    is_v6_unicast_address, read_16, read_6, read_u16_be, read_u32_be, read_u8, write_slice,
    write_u16_be, write_u32_be, write_u8, ETHERNET_ADDRESS_SIZE, IPV6_ADDRESS_SIZE,
};
use crate::tcpip::{Address, AddressWithPrefix, LinkAddress, Subnet};

/// Minimum size of an NDP Router Solicitation message body (`4` bytes).
pub const NDP_RS_MINIMUM_SIZE: usize = 4;
/// Minimum size of an NDP Router Advertisement message body (`12` bytes).
pub const NDP_RA_MINIMUM_SIZE: usize = 12;
/// Minimum size of an NDP Neighbor Solicitation message body (`20` bytes).
pub const NDP_NS_MINIMUM_SIZE: usize = 20;
/// Minimum size of an NDP Neighbor Advertisement message body (`20` bytes).
pub const NDP_NA_MINIMUM_SIZE: usize = 20;

/// Size of an Ethernet Source/Target Link-Layer Address option including Type & Length (`8` bytes).
pub const NDP_LINK_LAYER_ADDRESS_SIZE: usize = 8;

/// Infinite NDP lifetime (`u32::MAX` seconds = `4_294_967_295s`).
pub const NDP_INFINITE_LIFETIME: Duration = Duration::from_secs(u32::MAX as u64);

const LENGTH_BYTE_UNITS: usize = 8;

// NDP Option Type Identifiers
/// Source Link-Layer Address option type (`1`, RFC 4861).
pub const NDP_SOURCE_LINK_LAYER_ADDRESS_OPTION_TYPE: u8 = 1;
/// Target Link-Layer Address option type (`2`, RFC 4861).
pub const NDP_TARGET_LINK_LAYER_ADDRESS_OPTION_TYPE: u8 = 2;
/// Prefix Information option type (`3`, RFC 4861).
pub const NDP_PREFIX_INFORMATION_OPTION_TYPE: u8 = 3;
/// MTU option type (`5`, RFC 4861 section 4.6.4).
pub const NDP_MTU_OPTION_TYPE: u8 = 5;
/// Nonce option type (`14`, RFC 3971).
pub const NDP_NONCE_OPTION_TYPE: u8 = 14;
/// Route Information option type (`24`, RFC 4191).
pub const NDP_ROUTE_INFORMATION_OPTION_TYPE: u8 = 24;
/// Recursive DNS Server (`RDNSS`) option type (`25`, RFC 8106).
pub const NDP_RECURSIVE_DNS_SERVER_OPTION_TYPE: u8 = 25;

const NDP_PREFIX_INFORMATION_BODY_LEN: usize = 30;
const NDP_MTU_BODY_LEN: usize = 6;
const MIN_NDP_RDNSS_BODY_LEN: usize = 22;
const MAX_NDP_ROUTE_INFO_BODY_LEN: usize = 22;

/// Default router / route preference encoded as a 2-bit value (RFC 4191 section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum RoutePreference {
    /// Medium (default) preference (`0b00`).
    #[default]
    Medium = 0b00,
    /// High preference (`0b01`).
    High = 0b01,
    /// Reserved (`0b10`, must not be sent).
    Reserved = 0b10,
    /// Low preference (`0b11`).
    Low = 0b11,
}

impl RoutePreference {
    /// Decodes a 2-bit route preference value.
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b01 => Self::High,
            0b10 => Self::Reserved,
            0b11 => Self::Low,
            _ => Self::Medium,
        }
    }

    /// Returns the 2-bit wire encoding.
    #[inline]
    pub const fn to_bits(self) -> u8 {
        self as u8
    }
}

impl fmt::Display for RoutePreference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::High => f.write_str("HighRoutePreference"),
            Self::Medium => f.write_str("MediumRoutePreference"),
            Self::Low => f.write_str("LowRoutePreference"),
            Self::Reserved => f.write_str("ReservedRoutePreference"),
        }
    }
}

// ============================================================================
// NDP Router Solicitation (RFC 4861 Section 4.1)
// ============================================================================

/// NDP Router Solicitation message body view (`ICMPv6::message_body`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterSolicit<T>(pub T);

/// Mutable NDP Router Solicitation message body view.
#[derive(Debug, PartialEq, Eq)]
pub struct RouterSolicitMut<T>(pub T);

macro_rules! impl_rs_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as an NDP Router Solicitation body view.
            #[inline]
            pub const fn new(buf: T) -> Self {
                Self(buf)
            }

            /// Returns `true` if `buf` has at least `NDP_RS_MINIMUM_SIZE` (`4`) bytes.
            #[inline]
            pub fn is_valid(&self) -> bool {
                self.0.as_ref().len() >= NDP_RS_MINIMUM_SIZE
            }

            /// Returns the trailing NDP [`Options`] view (`b[4..]`).
            #[inline]
            pub fn options(&self) -> Options<&[u8]> {
                Options::new(self.0.as_ref().get(NDP_RS_MINIMUM_SIZE..).unwrap_or(&[]))
            }
        }
    };
}

impl_rs_read!(RouterSolicit);
impl_rs_read!(RouterSolicitMut);

impl<T: AsRef<[u8]> + AsMut<[u8]>> RouterSolicitMut<T> {
    /// Zeros the 4-byte reserved header field (`b[0..4]`).
    #[inline]
    pub fn clear_reserved(&mut self) {
        if let Some(r) = self.0.as_mut().get_mut(..NDP_RS_MINIMUM_SIZE) {
            r.fill(0);
        }
    }

    /// Returns the mutable options buffer (`b[4..]`).
    #[inline]
    pub fn options_mut(&mut self) -> &mut [u8] {
        self.0
            .as_mut()
            .get_mut(NDP_RS_MINIMUM_SIZE..)
            .unwrap_or(&mut [])
    }
}

// ============================================================================
// NDP Router Advertisement (RFC 4861 Section 4.2 / RFC 4191)
// ============================================================================

const RA_CURR_HOP_LIMIT_OFFSET: usize = 0;
const RA_FLAGS_OFFSET: usize = 1;
const RA_MANAGED_FLAG_MASK: u8 = 1 << 7;
const RA_OTHER_FLAG_MASK: u8 = 1 << 6;
const RA_PRF_SHIFT: u8 = 3;
const RA_PRF_MASK: u8 = 0b11 << RA_PRF_SHIFT;
const RA_ROUTER_LIFETIME_OFFSET: usize = 2;
const RA_REACHABLE_TIME_OFFSET: usize = 4;
const RA_RETRANS_TIMER_OFFSET: usize = 8;

/// NDP Router Advertisement message body view (`ICMPv6::message_body`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterAdvert<T>(pub T);

/// Mutable NDP Router Advertisement message body view.
#[derive(Debug, PartialEq, Eq)]
pub struct RouterAdvertMut<T>(pub T);

macro_rules! impl_ra_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as an NDP Router Advertisement body view.
            #[inline]
            pub const fn new(buf: T) -> Self {
                Self(buf)
            }

            /// Returns `true` if `buf` has at least `NDP_RA_MINIMUM_SIZE` (`12`) bytes.
            #[inline]
            pub fn is_valid(&self) -> bool {
                self.0.as_ref().len() >= NDP_RA_MINIMUM_SIZE
            }

            /// Returns the `Cur Hop Limit` field (`b[0]`).
            #[inline]
            pub fn curr_hop_limit(&self) -> u8 {
                read_u8(self.0.as_ref(), RA_CURR_HOP_LIMIT_OFFSET)
            }

            /// Returns the Managed Address Configuration (`M`) flag (`(b[1] & 0x80) != 0`).
            #[inline]
            pub fn managed_addr_conf_flag(&self) -> bool {
                (read_u8(self.0.as_ref(), RA_FLAGS_OFFSET) & RA_MANAGED_FLAG_MASK) != 0
            }

            /// Returns the Other Configuration (`O`) flag (`(b[1] & 0x40) != 0`).
            #[inline]
            pub fn other_conf_flag(&self) -> bool {
                (read_u8(self.0.as_ref(), RA_FLAGS_OFFSET) & RA_OTHER_FLAG_MASK) != 0
            }

            /// Returns the Default Router Preference (`Prf`) field.
            #[inline]
            pub fn default_router_preference(&self) -> RoutePreference {
                RoutePreference::from_bits(
                    (read_u8(self.0.as_ref(), RA_FLAGS_OFFSET) & RA_PRF_MASK) >> RA_PRF_SHIFT,
                )
            }

            /// Returns the Router Lifetime in seconds (`b[2..4]`).
            #[inline]
            pub fn router_lifetime_secs(&self) -> u16 {
                read_u16_be(self.0.as_ref(), RA_ROUTER_LIFETIME_OFFSET)
            }

            /// Returns the Router Lifetime as a [`Duration`].
            #[inline]
            pub fn router_lifetime(&self) -> Duration {
                Duration::from_secs(self.router_lifetime_secs() as u64)
            }

            /// Returns the Reachable Time in milliseconds (`b[4..8]`).
            #[inline]
            pub fn reachable_time_ms(&self) -> u32 {
                read_u32_be(self.0.as_ref(), RA_REACHABLE_TIME_OFFSET)
            }

            /// Returns the Reachable Time as a [`Duration`].
            #[inline]
            pub fn reachable_time(&self) -> Duration {
                Duration::from_millis(self.reachable_time_ms() as u64)
            }

            /// Returns the Retrans Timer in milliseconds (`b[8..12]`).
            #[inline]
            pub fn retrans_timer_ms(&self) -> u32 {
                read_u32_be(self.0.as_ref(), RA_RETRANS_TIMER_OFFSET)
            }

            /// Returns the Retrans Timer as a [`Duration`].
            #[inline]
            pub fn retrans_timer(&self) -> Duration {
                Duration::from_millis(self.retrans_timer_ms() as u64)
            }

            /// Returns the trailing NDP [`Options`] view (`b[12..]`).
            #[inline]
            pub fn options(&self) -> Options<&[u8]> {
                Options::new(self.0.as_ref().get(NDP_RA_MINIMUM_SIZE..).unwrap_or(&[]))
            }
        }
    };
}

impl_ra_read!(RouterAdvert);
impl_ra_read!(RouterAdvertMut);

impl<T: AsRef<[u8]> + AsMut<[u8]>> RouterAdvertMut<T> {
    /// Sets `Cur Hop Limit` (`b[0]`).
    #[inline]
    pub fn set_curr_hop_limit(&mut self, hop_limit: u8) {
        write_u8(self.0.as_mut(), RA_CURR_HOP_LIMIT_OFFSET, hop_limit);
    }

    /// Sets `M`, `O`, and `Prf` flags in `b[1]`.
    #[inline]
    pub fn set_flags(&mut self, managed: bool, other: bool, prf: RoutePreference) {
        let mut f = (prf.to_bits() & 0b11) << RA_PRF_SHIFT;
        if managed {
            f |= RA_MANAGED_FLAG_MASK;
        }
        if other {
            f |= RA_OTHER_FLAG_MASK;
        }
        write_u8(self.0.as_mut(), RA_FLAGS_OFFSET, f);
    }

    /// Sets Router Lifetime in seconds (`b[2..4]`).
    #[inline]
    pub fn set_router_lifetime_secs(&mut self, secs: u16) {
        write_u16_be(self.0.as_mut(), RA_ROUTER_LIFETIME_OFFSET, secs);
    }

    /// Sets Reachable Time in milliseconds (`b[4..8]`).
    #[inline]
    pub fn set_reachable_time_ms(&mut self, ms: u32) {
        write_u32_be(self.0.as_mut(), RA_REACHABLE_TIME_OFFSET, ms);
    }

    /// Sets Retrans Timer in milliseconds (`b[8..12]`).
    #[inline]
    pub fn set_retrans_timer_ms(&mut self, ms: u32) {
        write_u32_be(self.0.as_mut(), RA_RETRANS_TIMER_OFFSET, ms);
    }

    /// Returns the mutable options buffer (`b[12..]`).
    #[inline]
    pub fn options_mut(&mut self) -> &mut [u8] {
        self.0
            .as_mut()
            .get_mut(NDP_RA_MINIMUM_SIZE..)
            .unwrap_or(&mut [])
    }
}

// ============================================================================
// NDP Neighbor Solicitation (RFC 4861 Section 4.3)
// ============================================================================

const NS_TARGET_ADDR_OFFSET: usize = 4;

/// NDP Neighbor Solicitation message body view (`ICMPv6::message_body`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeighborSolicit<T>(pub T);

/// Mutable NDP Neighbor Solicitation message body view.
#[derive(Debug, PartialEq, Eq)]
pub struct NeighborSolicitMut<T>(pub T);

macro_rules! impl_ns_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as an NDP Neighbor Solicitation body view.
            #[inline]
            pub const fn new(buf: T) -> Self {
                Self(buf)
            }

            /// Returns `true` if `buf` has at least `NDP_NS_MINIMUM_SIZE` (`20`) bytes.
            #[inline]
            pub fn is_valid(&self) -> bool {
                self.0.as_ref().len() >= NDP_NS_MINIMUM_SIZE
            }

            /// Returns the Target Address as `Ipv6Addr` (`b[4..20]`).
            #[inline]
            pub fn target_addr(&self) -> Ipv6Addr {
                Ipv6Addr::from(read_16(self.0.as_ref(), NS_TARGET_ADDR_OFFSET))
            }

            /// Returns the Target Address as [`Address`] (`b[4..20]`).
            #[inline]
            pub fn target_address(&self) -> Address {
                Address::from_16(read_16(self.0.as_ref(), NS_TARGET_ADDR_OFFSET))
            }

            /// Returns the trailing NDP [`Options`] view (`b[20..]`).
            #[inline]
            pub fn options(&self) -> Options<&[u8]> {
                Options::new(self.0.as_ref().get(NDP_NS_MINIMUM_SIZE..).unwrap_or(&[]))
            }
        }
    };
}

impl_ns_read!(NeighborSolicit);
impl_ns_read!(NeighborSolicitMut);

impl<T: AsRef<[u8]> + AsMut<[u8]>> NeighborSolicitMut<T> {
    /// Sets the Target Address (`b[4..20]`) and clears the 4-byte reserved prefix (`b[0..4]`).
    #[inline]
    pub fn set_target_addr(&mut self, addr: Ipv6Addr) {
        if let Some(r) = self.0.as_mut().get_mut(..NS_TARGET_ADDR_OFFSET) {
            r.fill(0);
        }
        write_slice(self.0.as_mut(), NS_TARGET_ADDR_OFFSET, &addr.octets());
    }

    /// Sets the Target Address from [`Address`].
    #[inline]
    pub fn set_target_address(&mut self, addr: Address) {
        if let Some(octets) = addr.as_16() {
            self.set_target_addr(Ipv6Addr::from(octets));
        }
    }

    /// Returns the mutable options buffer (`b[20..]`).
    #[inline]
    pub fn options_mut(&mut self) -> &mut [u8] {
        self.0
            .as_mut()
            .get_mut(NDP_NS_MINIMUM_SIZE..)
            .unwrap_or(&mut [])
    }
}

// ============================================================================
// NDP Neighbor Advertisement (RFC 4861 Section 4.4)
// ============================================================================

const NA_FLAGS_OFFSET: usize = 0;
const NA_ROUTER_FLAG_MASK: u8 = 1 << 7;
const NA_SOLICITED_FLAG_MASK: u8 = 1 << 6;
const NA_OVERRIDE_FLAG_MASK: u8 = 1 << 5;
const NA_TARGET_ADDR_OFFSET: usize = 4;

/// NDP Neighbor Advertisement message body view (`ICMPv6::message_body`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeighborAdvert<T>(pub T);

/// Mutable NDP Neighbor Advertisement message body view.
#[derive(Debug, PartialEq, Eq)]
pub struct NeighborAdvertMut<T>(pub T);

macro_rules! impl_na_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as an NDP Neighbor Advertisement body view.
            #[inline]
            pub const fn new(buf: T) -> Self {
                Self(buf)
            }

            /// Returns `true` if `buf` has at least `NDP_NA_MINIMUM_SIZE` (`20`) bytes.
            #[inline]
            pub fn is_valid(&self) -> bool {
                self.0.as_ref().len() >= NDP_NA_MINIMUM_SIZE
            }

            /// Returns the Router (`R`) flag (`(b[0] & 0x80) != 0`).
            #[inline]
            pub fn router_flag(&self) -> bool {
                (read_u8(self.0.as_ref(), NA_FLAGS_OFFSET) & NA_ROUTER_FLAG_MASK) != 0
            }

            /// Returns the Solicited (`S`) flag (`(b[0] & 0x40) != 0`).
            #[inline]
            pub fn solicited_flag(&self) -> bool {
                (read_u8(self.0.as_ref(), NA_FLAGS_OFFSET) & NA_SOLICITED_FLAG_MASK) != 0
            }

            /// Returns the Override (`O`) flag (`(b[0] & 0x20) != 0`).
            #[inline]
            pub fn override_flag(&self) -> bool {
                (read_u8(self.0.as_ref(), NA_FLAGS_OFFSET) & NA_OVERRIDE_FLAG_MASK) != 0
            }

            /// Returns the Target Address as `Ipv6Addr` (`b[4..20]`).
            #[inline]
            pub fn target_addr(&self) -> Ipv6Addr {
                Ipv6Addr::from(read_16(self.0.as_ref(), NA_TARGET_ADDR_OFFSET))
            }

            /// Returns the Target Address as [`Address`] (`b[4..20]`).
            #[inline]
            pub fn target_address(&self) -> Address {
                Address::from_16(read_16(self.0.as_ref(), NA_TARGET_ADDR_OFFSET))
            }

            /// Returns the trailing NDP [`Options`] view (`b[20..]`).
            #[inline]
            pub fn options(&self) -> Options<&[u8]> {
                Options::new(self.0.as_ref().get(NDP_NA_MINIMUM_SIZE..).unwrap_or(&[]))
            }
        }
    };
}

impl_na_read!(NeighborAdvert);
impl_na_read!(NeighborAdvertMut);

impl<T: AsRef<[u8]> + AsMut<[u8]>> NeighborAdvertMut<T> {
    #[inline]
    fn update_flag(&mut self, mask: u8, set: bool) {
        if let Some(b0) = self.0.as_mut().get_mut(NA_FLAGS_OFFSET) {
            if set {
                *b0 |= mask;
            } else {
                *b0 &= !mask;
            }
        }
    }

    /// Sets or clears the Router (`R`) flag.
    #[inline]
    pub fn set_router_flag(&mut self, f: bool) {
        self.update_flag(NA_ROUTER_FLAG_MASK, f);
    }

    /// Sets or clears the Solicited (`S`) flag.
    #[inline]
    pub fn set_solicited_flag(&mut self, f: bool) {
        self.update_flag(NA_SOLICITED_FLAG_MASK, f);
    }

    /// Sets or clears the Override (`O`) flag.
    #[inline]
    pub fn set_override_flag(&mut self, f: bool) {
        self.update_flag(NA_OVERRIDE_FLAG_MASK, f);
    }

    /// Sets the Target Address (`b[4..20]`).
    #[inline]
    pub fn set_target_addr(&mut self, addr: Ipv6Addr) {
        write_slice(self.0.as_mut(), NA_TARGET_ADDR_OFFSET, &addr.octets());
    }

    /// Sets the Target Address from [`Address`].
    #[inline]
    pub fn set_target_address(&mut self, addr: Address) {
        if let Some(octets) = addr.as_16() {
            self.set_target_addr(Ipv6Addr::from(octets));
        }
    }

    /// Returns the mutable options buffer (`b[20..]`).
    #[inline]
    pub fn options_mut(&mut self) -> &mut [u8] {
        self.0
            .as_mut()
            .get_mut(NDP_NA_MINIMUM_SIZE..)
            .unwrap_or(&mut [])
    }
}

// ============================================================================
// NDP Options & Iterator (RFC 4861 / RFC 4191 / RFC 8106)
// ============================================================================

/// Error encountered while parsing or validating NDP options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum NdpOptionError {
    /// Option buffer ended prematurely while reading option header or body.
    #[error("unexpected end of NDP option buffer")]
    UnexpectedEof,
    /// Option header has invalid `Length == 0`.
    #[error("NDP option has a malformed header")]
    MalformedHeader,
    /// Option body failed RFC structural validation.
    #[error("NDP option has a malformed body")]
    MalformedBody,
}

/// NDP Source Link-Layer Address option (Type 1, RFC 4861 section 4.6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceLinkLayerAddress<'a>(pub &'a [u8]);

impl<'a> SourceLinkLayerAddress<'a> {
    /// Wraps a link-layer address byte slice (e.g. `&mac.0`).
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Extracts the 6-byte Ethernet MAC address if at least 6 bytes are present.
    #[inline]
    pub fn ethernet_address(&self) -> Option<LinkAddress> {
        if self.0.len() >= ETHERNET_ADDRESS_SIZE {
            Some(LinkAddress(read_6(self.0, 0)))
        } else {
            None
        }
    }

    /// Returns the raw option body bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// NDP Target Link-Layer Address option (Type 2, RFC 4861 section 4.6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetLinkLayerAddress<'a>(pub &'a [u8]);

impl<'a> TargetLinkLayerAddress<'a> {
    /// Wraps a link-layer address byte slice (e.g. `&mac.0`).
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Extracts the 6-byte Ethernet MAC address if at least 6 bytes are present.
    #[inline]
    pub fn ethernet_address(&self) -> Option<LinkAddress> {
        if self.0.len() >= ETHERNET_ADDRESS_SIZE {
            Some(LinkAddress(read_6(self.0, 0)))
        } else {
            None
        }
    }

    /// Returns the raw option body bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// NDP Prefix Information option view (Type 3, 30-byte body, RFC 4861 section 4.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixInformation<'a>(pub &'a [u8]);

impl<'a> PrefixInformation<'a> {
    /// Wraps a 30-byte Prefix Information option body.
    #[inline]
    pub const fn new(body: &'a [u8]) -> Self {
        Self(body)
    }

    /// Encodes a 30-byte Prefix Information body from structured parameters.
    #[inline]
    pub fn encode_body(
        prefix_length: u8,
        on_link: bool,
        autonomous: bool,
        valid_lifetime_secs: u32,
        preferred_lifetime_secs: u32,
        prefix: Ipv6Addr,
    ) -> [u8; NDP_PREFIX_INFORMATION_BODY_LEN] {
        let mut body = [0u8; NDP_PREFIX_INFORMATION_BODY_LEN];
        body[0] = prefix_length;
        if on_link {
            body[1] |= 1 << 7;
        }
        if autonomous {
            body[1] |= 1 << 6;
        }
        body[2..6].copy_from_slice(&valid_lifetime_secs.to_be_bytes());
        body[6..10].copy_from_slice(&preferred_lifetime_secs.to_be_bytes());
        // body[10..14] is Reserved2 = 0
        body[14..30].copy_from_slice(&prefix.octets());
        body
    }

    /// Prefix length in bits (`b[0]`).
    #[inline]
    pub fn prefix_length(&self) -> u8 {
        read_u8(self.0, 0)
    }

    /// On-link (`L`) flag (`(b[1] & 0x80) != 0`).
    #[inline]
    pub fn on_link_flag(&self) -> bool {
        (read_u8(self.0, 1) & (1 << 7)) != 0
    }

    /// Autonomous Address-Configuration (`A`) flag (`(b[1] & 0x40) != 0`).
    #[inline]
    pub fn autonomous_address_configuration_flag(&self) -> bool {
        (read_u8(self.0, 1) & (1 << 6)) != 0
    }

    /// Valid Lifetime in seconds (`b[2..6]`).
    #[inline]
    pub fn valid_lifetime_secs(&self) -> u32 {
        read_u32_be(self.0, 2)
    }

    /// Valid Lifetime as [`Duration`].
    #[inline]
    pub fn valid_lifetime(&self) -> Duration {
        Duration::from_secs(self.valid_lifetime_secs() as u64)
    }

    /// Preferred Lifetime in seconds (`b[6..10]`).
    #[inline]
    pub fn preferred_lifetime_secs(&self) -> u32 {
        read_u32_be(self.0, 6)
    }

    /// Preferred Lifetime as [`Duration`].
    #[inline]
    pub fn preferred_lifetime(&self) -> Duration {
        Duration::from_secs(self.preferred_lifetime_secs() as u64)
    }

    /// Returns the 16-byte Prefix as `Ipv6Addr` (`b[14..30]`).
    #[inline]
    pub fn prefix(&self) -> Ipv6Addr {
        Ipv6Addr::from(read_16(self.0, 14))
    }

    /// Returns the 16-byte Prefix as [`Address`].
    #[inline]
    pub fn prefix_address(&self) -> Address {
        Address::from_16(read_16(self.0, 14))
    }

    /// Converts Prefix + Prefix Length into a masked [`Subnet`].
    #[inline]
    pub fn subnet(&self) -> Subnet {
        AddressWithPrefix::new(self.prefix_address(), self.prefix_length() as usize).subnet()
    }
}

/// NDP MTU option (Type 5, Length 1 = 8 octets, RFC 4861 section 4.6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MtuOption {
    /// Recommended link MTU.
    pub mtu: u32,
}

impl MtuOption {
    /// Constructs a new `MtuOption`.
    #[inline]
    pub const fn new(mtu: u32) -> Self {
        Self { mtu }
    }

    /// Returns the 32-bit MTU value.
    #[inline]
    pub const fn mtu(self) -> u32 {
        self.mtu
    }
}

/// NDP Recursive DNS Server (`RDNSS`) option view (Type 25, RFC 8106 section 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecursiveDnsServer<'a>(pub &'a [u8]);

impl<'a> RecursiveDnsServer<'a> {
    /// Wraps an RDNSS option body.
    #[inline]
    pub const fn new(body: &'a [u8]) -> Self {
        Self(body)
    }

    /// Builds an owned RDNSS option body from `lifetime_secs` and unicast IPv6 server addresses.
    pub fn encode_body(lifetime_secs: u32, servers: &[Ipv6Addr]) -> Vec<u8> {
        let mut body = Vec::with_capacity(6 + servers.len() * IPV6_ADDRESS_SIZE);
        body.extend_from_slice(&[0, 0]); // Reserved
        body.extend_from_slice(&lifetime_secs.to_be_bytes());
        for srv in servers {
            body.extend_from_slice(&srv.octets());
        }
        body
    }

    /// Returns the Lifetime in seconds (`b[2..6]`).
    #[inline]
    pub fn lifetime_secs(&self) -> u32 {
        read_u32_be(self.0, 2)
    }

    /// Returns the Lifetime as [`Duration`].
    #[inline]
    pub fn lifetime(&self) -> Duration {
        Duration::from_secs(self.lifetime_secs() as u64)
    }

    /// Validates and returns all unicast IPv6 DNS server addresses in this option.
    pub fn addresses(&self) -> Result<Vec<Ipv6Addr>, NdpOptionError> {
        if self.0.len() < MIN_NDP_RDNSS_BODY_LEN {
            return Err(NdpOptionError::UnexpectedEof);
        }
        let addrs_buf = &self.0[6..];
        if (addrs_buf.len() & (IPV6_ADDRESS_SIZE - 1)) != 0 {
            return Err(NdpOptionError::MalformedBody);
        }
        let mut out = Vec::with_capacity(addrs_buf.len() / IPV6_ADDRESS_SIZE);
        for chunk in addrs_buf.as_chunks::<IPV6_ADDRESS_SIZE>().0 {
            let addr = Address::from_slice(chunk);
            if !is_v6_unicast_address(addr) {
                return Err(NdpOptionError::MalformedBody);
            }
            if let Some(octets) = addr.as_16() {
                out.push(Ipv6Addr::from(octets));
            }
        }
        Ok(out)
    }

    fn validate(&self) -> Result<(), NdpOptionError> {
        if self.0.len() < MIN_NDP_RDNSS_BODY_LEN {
            return Err(NdpOptionError::UnexpectedEof);
        }
        let addrs_buf = &self.0[6..];
        if (addrs_buf.len() & (IPV6_ADDRESS_SIZE - 1)) != 0 {
            return Err(NdpOptionError::MalformedBody);
        }
        for chunk in addrs_buf.as_chunks::<IPV6_ADDRESS_SIZE>().0 {
            if !is_v6_unicast_address(Address::from_slice(chunk)) {
                return Err(NdpOptionError::MalformedBody);
            }
        }
        Ok(())
    }
}

/// NDP Route Information option view (Type 24, RFC 4191 section 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteInformation<'a>(pub &'a [u8]);

impl<'a> RouteInformation<'a> {
    /// Returns the prefix length in bits (`b[0]`).
    #[inline]
    pub fn prefix_length(&self) -> u8 {
        read_u8(self.0, 0)
    }

    /// Returns the route preference (`(b[1] >> 3) & 0b11`).
    #[inline]
    pub fn route_preference(&self) -> RoutePreference {
        RoutePreference::from_bits((read_u8(self.0, 1) >> 3) & 0b11)
    }

    /// Returns the route lifetime in seconds (`b[2..6]`).
    #[inline]
    pub fn route_lifetime_secs(&self) -> u32 {
        read_u32_be(self.0, 2)
    }

    /// Returns the route lifetime as [`Duration`].
    #[inline]
    pub fn route_lifetime(&self) -> Duration {
        Duration::from_secs(self.route_lifetime_secs() as u64)
    }

    /// Extracts the destination prefix as a [`Subnet`].
    pub fn prefix(&self) -> Result<Subnet, NdpOptionError> {
        self.validate()?;
        let mut addr_bytes = [0u8; IPV6_ADDRESS_SIZE];
        let raw_prefix = &self.0[6..];
        let copy_len = raw_prefix.len().min(IPV6_ADDRESS_SIZE);
        addr_bytes[..copy_len].copy_from_slice(&raw_prefix[..copy_len]);
        Ok(
            AddressWithPrefix::new(Address::from_16(addr_bytes), self.prefix_length() as usize)
                .subnet(),
        )
    }

    fn validate(&self) -> Result<(), NdpOptionError> {
        let l = self.0.len();
        if !(6..=MAX_NDP_ROUTE_INFO_BODY_LEN).contains(&l) {
            return Err(NdpOptionError::MalformedBody);
        }
        let prefix_len = self.prefix_length() as usize;
        if prefix_len > 128 {
            return Err(NdpOptionError::MalformedBody);
        }
        let length_field = (l + 2) / LENGTH_BYTE_UNITS;
        if prefix_len > 64 {
            if length_field != 3 {
                return Err(NdpOptionError::MalformedBody);
            }
        } else if prefix_len > 0 {
            if length_field != 2 && length_field != 3 {
                return Err(NdpOptionError::MalformedBody);
            }
        } else if length_field == 0 || length_field > 3 {
            return Err(NdpOptionError::MalformedBody);
        }
        Ok(())
    }
}

/// NDP Nonce option view (Type 14, RFC 3971).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceOption<'a>(pub &'a [u8]);

impl<'a> NonceOption<'a> {
    /// Returns the raw nonce bytes.
    #[inline]
    pub const fn nonce(&self) -> &'a [u8] {
        self.0
    }
}

/// Parsed or serializable NDP option (`NdpOption`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NdpOption<'a> {
    /// Source Link-Layer Address (Type 1).
    SourceLinkLayerAddress(SourceLinkLayerAddress<'a>),
    /// Target Link-Layer Address (Type 2).
    TargetLinkLayerAddress(TargetLinkLayerAddress<'a>),
    /// Prefix Information (Type 3).
    PrefixInformation(PrefixInformation<'a>),
    /// Link MTU (Type 5).
    Mtu(MtuOption),
    /// Nonce (Type 14).
    Nonce(NonceOption<'a>),
    /// Route Information (Type 24).
    RouteInformation(RouteInformation<'a>),
    /// Recursive DNS Server (Type 25).
    RecursiveDnsServer(RecursiveDnsServer<'a>),
}

impl<'a> NdpOption<'a> {
    /// Returns the wire NDP option Type number.
    #[inline]
    pub const fn option_type(&self) -> u8 {
        match self {
            Self::SourceLinkLayerAddress(_) => NDP_SOURCE_LINK_LAYER_ADDRESS_OPTION_TYPE,
            Self::TargetLinkLayerAddress(_) => NDP_TARGET_LINK_LAYER_ADDRESS_OPTION_TYPE,
            Self::PrefixInformation(_) => NDP_PREFIX_INFORMATION_OPTION_TYPE,
            Self::Mtu(_) => NDP_MTU_OPTION_TYPE,
            Self::Nonce(_) => NDP_NONCE_OPTION_TYPE,
            Self::RouteInformation(_) => NDP_ROUTE_INFORMATION_OPTION_TYPE,
            Self::RecursiveDnsServer(_) => NDP_RECURSIVE_DNS_SERVER_OPTION_TYPE,
        }
    }

    fn body_len(&self) -> usize {
        match self {
            Self::SourceLinkLayerAddress(o) => o.0.len(),
            Self::TargetLinkLayerAddress(o) => o.0.len(),
            Self::PrefixInformation(_) => NDP_PREFIX_INFORMATION_BODY_LEN,
            Self::Mtu(_) => NDP_MTU_BODY_LEN,
            Self::Nonce(o) => o.0.len(),
            Self::RouteInformation(o) => o.0.len(),
            Self::RecursiveDnsServer(o) => o.0.len(),
        }
    }

    /// Returns the 8-octet-aligned serialized byte length (or `0` if empty / > 2040 bytes).
    #[inline]
    pub fn padded_len(&self) -> usize {
        let blen = self.body_len();
        if blen == 0 {
            return 0;
        }
        let total = (blen + 2 + (LENGTH_BYTE_UNITS - 1)) & !(LENGTH_BYTE_UNITS - 1);
        if total / LENGTH_BYTE_UNITS > 255 {
            0
        } else {
            total
        }
    }

    /// Serializes this option into `dst`, returning the number of bytes written (`0` if `dst` is too small).
    pub fn serialize_into(&self, dst: &mut [u8]) -> usize {
        let len = self.padded_len();
        if len == 0 || dst.len() < len {
            return 0;
        }
        dst[..len].fill(0);
        dst[0] = self.option_type();
        dst[1] = (len / LENGTH_BYTE_UNITS) as u8;
        match self {
            Self::SourceLinkLayerAddress(o) => {
                dst[2..2 + o.0.len()].copy_from_slice(o.0);
            }
            Self::TargetLinkLayerAddress(o) => {
                dst[2..2 + o.0.len()].copy_from_slice(o.0);
            }
            Self::PrefixInformation(o) => {
                let copy_len = o.0.len().min(NDP_PREFIX_INFORMATION_BODY_LEN);
                dst[2..2 + copy_len].copy_from_slice(&o.0[..copy_len]);
                // Clear Reserved1 (low 6 bits of flags) and Reserved2 (bytes 10..14 of body).
                dst[3] &= 0xc0;
                dst[12..16].fill(0);
            }
            Self::Mtu(m) => {
                // Reserved 2 bytes at dst[2..4] already zeroed.
                dst[4..8].copy_from_slice(&m.mtu.to_be_bytes());
            }
            Self::Nonce(o) => {
                dst[2..2 + o.0.len()].copy_from_slice(o.0);
            }
            Self::RouteInformation(o) => {
                dst[2..2 + o.0.len()].copy_from_slice(o.0);
            }
            Self::RecursiveDnsServer(o) => {
                dst[2..2 + o.0.len()].copy_from_slice(o.0);
                dst[2..4].fill(0); // Clear Reserved
            }
        }
        len
    }
}

/// View over a sequence of raw NDP options (`NDPOptions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options<T>(pub T);

impl<'a> Options<&'a [u8]> {
    /// Wraps `buf` as an NDP `Options` view tied to lifetime `'a`.
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self(buf)
    }

    /// Returns the raw option bytes with lifetime `'a`.
    #[inline]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Returns an iterator over the NDP options tied to the underlying buffer lifetime `'a`.
    #[inline]
    pub const fn iter(self) -> OptionsIter<'a> {
        OptionsIter { buf: self.0 }
    }

    /// Returns an iterator over the NDP options, optionally pre-validating all options first (`check = true`).
    pub fn iter_checked(self, check: bool) -> Result<OptionsIter<'a>, NdpOptionError> {
        if check {
            for item in self.iter() {
                item?;
            }
        }
        Ok(self.iter())
    }
}

impl<'a> IntoIterator for Options<&'a [u8]> {
    type Item = Result<NdpOption<'a>, NdpOptionError>;
    type IntoIter = OptionsIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &Options<&'a [u8]> {
    type Item = Result<NdpOption<'a>, NdpOptionError>;
    type IntoIter = OptionsIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        (*self).iter()
    }
}

/// Serializes a slice of [`NdpOption`]s into `buf`, returning the total number of bytes written.
pub fn serialize_options(options: &[NdpOption<'_>], buf: &mut [u8]) -> usize {
    let mut offset = 0usize;
    for opt in options {
        let l = opt.padded_len();
        if l == 0 {
            continue;
        }
        if offset + l > buf.len() {
            break;
        }
        opt.serialize_into(&mut buf[offset..offset + l]);
        offset += l;
    }
    offset
}

/// Iterator over NDP options in a byte slice (`NDPOptionIterator`).
///
/// Unrecognized NDP option types are silently skipped per RFC 4861 section 4.6.
#[derive(Debug, Clone)]
pub struct OptionsIter<'a> {
    buf: &'a [u8],
}

impl<'a> Iterator for OptionsIter<'a> {
    type Item = Result<NdpOption<'a>, NdpOptionError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.buf.is_empty() {
                return None;
            }
            if self.buf.len() < 2 {
                self.buf = &[];
                return Some(Err(NdpOptionError::UnexpectedEof));
            }
            let kind = self.buf[0];
            let length_units = self.buf[1] as usize;
            if length_units == 0 {
                self.buf = &[];
                return Some(Err(NdpOptionError::MalformedHeader));
            }
            let total_bytes = length_units * LENGTH_BYTE_UNITS;
            if self.buf.len() < total_bytes {
                self.buf = &[];
                return Some(Err(NdpOptionError::UnexpectedEof));
            }

            let body = &self.buf[2..total_bytes];
            self.buf = &self.buf[total_bytes..];

            match kind {
                NDP_SOURCE_LINK_LAYER_ADDRESS_OPTION_TYPE => {
                    return Some(Ok(NdpOption::SourceLinkLayerAddress(
                        SourceLinkLayerAddress(body),
                    )));
                }
                NDP_TARGET_LINK_LAYER_ADDRESS_OPTION_TYPE => {
                    return Some(Ok(NdpOption::TargetLinkLayerAddress(
                        TargetLinkLayerAddress(body),
                    )));
                }
                NDP_PREFIX_INFORMATION_OPTION_TYPE => {
                    if body.len() != NDP_PREFIX_INFORMATION_BODY_LEN {
                        self.buf = &[];
                        return Some(Err(NdpOptionError::MalformedBody));
                    }
                    return Some(Ok(NdpOption::PrefixInformation(PrefixInformation(body))));
                }
                NDP_MTU_OPTION_TYPE => {
                    if body.len() != NDP_MTU_BODY_LEN {
                        self.buf = &[];
                        return Some(Err(NdpOptionError::MalformedBody));
                    }
                    let mtu = read_u32_be(body, 2);
                    return Some(Ok(NdpOption::Mtu(MtuOption { mtu })));
                }
                NDP_NONCE_OPTION_TYPE => {
                    return Some(Ok(NdpOption::Nonce(NonceOption(body))));
                }
                NDP_ROUTE_INFORMATION_OPTION_TYPE => {
                    let opt = RouteInformation(body);
                    if let Err(e) = opt.validate() {
                        self.buf = &[];
                        return Some(Err(e));
                    }
                    return Some(Ok(NdpOption::RouteInformation(opt)));
                }
                NDP_RECURSIVE_DNS_SERVER_OPTION_TYPE => {
                    let opt = RecursiveDnsServer(body);
                    if let Err(e) = opt.validate() {
                        self.buf = &[];
                        return Some(Err(e));
                    }
                    return Some(Ok(NdpOption::RecursiveDnsServer(opt)));
                }
                _ => {
                    // RFC 4861 allows nodes to silently ignore unrecognized options.
                    continue;
                }
            }
        }
    }
}
