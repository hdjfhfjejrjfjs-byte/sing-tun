//! Ancillary control message (`cmsg`) parsing and encoding for IPv4 (`IP_TTL` / `IP_RECVTTL`)
//! and IPv6 (`IPV6_HOPLIMIT` / `IPV6_TCLASS`), mirroring `cmsg_unix.go` and `cmsg_windows.go`.

use sing_tun_core::{Result, TunError};

/// Windows `IPV6_HOPLIMIT` control message / socket option constant (`cmsg_windows.go`).
pub const WIN_IPV6_HOPLIMIT: i32 = 21;
/// Windows `IPV6_TCLASS` control message constant (`cmsg_windows.go`).
pub const WIN_IPV6_TCLASS: i32 = 39;
/// Windows `IPV6_RECVTCLASS` socket option constant (`cmsg_windows.go`).
pub const WIN_IPV6_RECVTCLASS: i32 = 40;

/// Parsed IPv4 ancillary control message fields (`golang.org/x/net/ipv4.ControlMessage`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ipv4ControlMessage {
    pub ttl: u8,
    pub tos: u8,
}

/// Parsed IPv6 ancillary control message fields (`golang.org/x/net/ipv6.ControlMessage`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ipv6ControlMessage {
    pub hop_limit: u8,
    pub traffic_class: u8,
}

#[inline]
const fn align_up(n: usize, align: usize) -> usize {
    (n + align - 1) & !(align - 1)
}

#[inline]
fn decode_cmsg_u8(data: &[u8]) -> Option<u8> {
    if data.len() >= 4 {
        let v = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
        Some((v & 0xff) as u8)
    } else {
        data.first().copied()
    }
}

/// Parses IPv4 ancillary control messages (`IP_TTL` / `IP_RECVTTL` / `IP_TOS`) on Unix.
#[cfg(unix)]
pub fn parse_ipv4_control_message(mut cmsg: &[u8]) -> Result<Ipv4ControlMessage> {
    // SAFETY: `CMSG_SPACE` is a pure arithmetic macro in `libc`.
    let (hdr_aligned_size, align) = unsafe {
        let h = libc::CMSG_SPACE(0) as usize;
        let a = (libc::CMSG_SPACE(1) as usize).saturating_sub(h).max(1);
        (h, a)
    };
    let raw_hdr_size = core::mem::size_of::<libc::cmsghdr>();

    let mut out = Ipv4ControlMessage::default();
    while cmsg.len() >= raw_hdr_size {
        // SAFETY: `cmsg.len() >= size_of::<libc::cmsghdr>()` verified above; `read_unaligned`
        // safely tolerates arbitrary caller buffer alignment.
        let hdr = unsafe { core::ptr::read_unaligned(cmsg.as_ptr() as *const libc::cmsghdr) };
        let msg_len = hdr.cmsg_len as usize;
        if msg_len == 0 {
            break;
        }
        if msg_len < hdr_aligned_size || msg_len > cmsg.len() {
            return Err(TunError::other(format!(
                "invalid IPv4 control message length {msg_len}"
            )));
        }
        let data = &cmsg[hdr_aligned_size..msg_len];
        if hdr.cmsg_level == libc::IPPROTO_IP {
            if is_ipv4_ttl_cmsg_type(hdr.cmsg_type) {
                if let Some(ttl) = decode_cmsg_u8(data) {
                    out.ttl = ttl;
                }
            } else if hdr.cmsg_type == libc::IP_TOS {
                if let Some(tos) = decode_cmsg_u8(data) {
                    out.tos = tos;
                }
            }
        }
        let step = align_up(msg_len, align);
        if step >= cmsg.len() {
            break;
        }
        cmsg = &cmsg[step..];
    }
    Ok(out)
}

#[cfg(not(unix))]
pub fn parse_ipv4_control_message(_cmsg: &[u8]) -> Result<Ipv4ControlMessage> {
    Ok(Ipv4ControlMessage::default())
}

#[cfg(unix)]
#[inline]
fn is_ipv4_ttl_cmsg_type(cmsg_type: libc::c_int) -> bool {
    if cmsg_type == libc::IP_TTL {
        return true;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    if cmsg_type == libc::IP_RECVTTL {
        return true;
    }
    false
}

/// Apple RFC 3542 `IPV6_3542HOPLIMIT` (`47`) cmsg type returned when `IPV6_RECVHOPLIMIT` (`37`)
/// is enabled on XNU (`netinet6/in6.h`).
#[cfg(any(target_os = "macos", target_os = "ios"))]
const APPLE_IPV6_3542_HOPLIMIT: libc::c_int = 47;
/// Apple RFC 2292 `IPV6_2292HOPLIMIT` (`20`) cmsg type.
#[cfg(any(target_os = "macos", target_os = "ios"))]
const APPLE_IPV6_2292_HOPLIMIT: libc::c_int = 20;
/// Apple RFC 3542 `IPV6_TCLASS` (`36`) cmsg type.
#[cfg(any(target_os = "macos", target_os = "ios"))]
const APPLE_IPV6_TCLASS: libc::c_int = 36;

#[cfg(unix)]
#[inline]
fn is_ipv6_hoplimit_cmsg_type(cmsg_type: libc::c_int) -> bool {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        cmsg_type == APPLE_IPV6_3542_HOPLIMIT || cmsg_type == APPLE_IPV6_2292_HOPLIMIT
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        cmsg_type == libc::IPV6_HOPLIMIT
    }
}

#[cfg(unix)]
#[inline]
fn is_ipv6_tclass_cmsg_type(cmsg_type: libc::c_int) -> bool {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        cmsg_type == APPLE_IPV6_TCLASS
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        cmsg_type == libc::IPV6_TCLASS
    }
}

/// Parses IPv6 ancillary control messages (`IPV6_HOPLIMIT` and `IPV6_TCLASS`) on the active platform
/// (`cmsg_unix.go` / `cmsg_windows.go`).
pub fn parse_ipv6_control_message(cmsg: &[u8]) -> Result<Ipv6ControlMessage> {
    #[cfg(unix)]
    {
        parse_ipv6_control_message_unix(cmsg)
    }
    #[cfg(windows)]
    {
        parse_ipv6_control_message_windows(cmsg)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = cmsg;
        Ok(Ipv6ControlMessage::default())
    }
}

#[cfg(unix)]
fn parse_ipv6_control_message_unix(mut cmsg: &[u8]) -> Result<Ipv6ControlMessage> {
    // SAFETY: `CMSG_SPACE` is a pure arithmetic macro in `libc`.
    let (hdr_aligned_size, align) = unsafe {
        let h = libc::CMSG_SPACE(0) as usize;
        let a = (libc::CMSG_SPACE(1) as usize).saturating_sub(h).max(1);
        (h, a)
    };
    let raw_hdr_size = core::mem::size_of::<libc::cmsghdr>();

    let mut out = Ipv6ControlMessage::default();
    while cmsg.len() >= raw_hdr_size {
        // SAFETY: `cmsg.len() >= size_of::<libc::cmsghdr>()` verified above; `read_unaligned`
        // safely tolerates arbitrary caller buffer alignment.
        let hdr = unsafe { core::ptr::read_unaligned(cmsg.as_ptr() as *const libc::cmsghdr) };
        let msg_len = hdr.cmsg_len as usize;
        if msg_len == 0 {
            break;
        }
        if msg_len < hdr_aligned_size || msg_len > cmsg.len() {
            return Err(TunError::other(format!(
                "invalid IPv6 control message length {msg_len}"
            )));
        }
        let data = &cmsg[hdr_aligned_size..msg_len];
        if hdr.cmsg_level == libc::IPPROTO_IPV6 {
            if is_ipv6_hoplimit_cmsg_type(hdr.cmsg_type) {
                if let Some(hl) = decode_cmsg_u8(data) {
                    out.hop_limit = hl;
                }
            } else if is_ipv6_tclass_cmsg_type(hdr.cmsg_type) {
                if let Some(tc) = decode_cmsg_u8(data) {
                    out.traffic_class = tc;
                }
            }
        }
        let step = align_up(msg_len, align);
        if step >= cmsg.len() {
            break;
        }
        cmsg = &cmsg[step..];
    }
    Ok(out)
}

/// Parses Windows `WSACMSGHDR` IPv6 ancillary data (`cmsg_windows.go` 1:1 port).
///
/// Exported unconditionally so Windows `WSACMSGHDR` parsing is unit-tested on all platforms.
pub fn parse_ipv6_control_message_windows(mut cmsg: &[u8]) -> Result<Ipv6ControlMessage> {
    let align = core::mem::size_of::<usize>();
    // `WSACMSGHDR` layout: `{ cmsg_len: SIZE_T (usize), cmsg_level: INT (i32), cmsg_type: INT (i32) }`.
    let sizeof_cmsghdr = align + 8;
    let aligned_sizeof_cmsghdr = align_up(sizeof_cmsghdr, align);

    let mut out = Ipv6ControlMessage::default();
    while cmsg.len() >= sizeof_cmsghdr {
        let len_bytes = &cmsg[..align];
        let msg_len = if align == 8 {
            u64::from_ne_bytes([
                len_bytes[0],
                len_bytes[1],
                len_bytes[2],
                len_bytes[3],
                len_bytes[4],
                len_bytes[5],
                len_bytes[6],
                len_bytes[7],
            ]) as usize
        } else {
            u32::from_ne_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize
        };
        let msg_size = align_up(msg_len, align);
        if msg_len < sizeof_cmsghdr || msg_size > cmsg.len() {
            return Err(TunError::other(format!(
                "invalid control message length {msg_len}"
            )));
        }
        let cmsg_type = i32::from_ne_bytes([
            cmsg[align + 4],
            cmsg[align + 5],
            cmsg[align + 6],
            cmsg[align + 7],
        ]);
        if aligned_sizeof_cmsghdr + 4 <= msg_len {
            let val = u32::from_ne_bytes([
                cmsg[aligned_sizeof_cmsghdr],
                cmsg[aligned_sizeof_cmsghdr + 1],
                cmsg[aligned_sizeof_cmsghdr + 2],
                cmsg[aligned_sizeof_cmsghdr + 3],
            ]);
            match cmsg_type {
                WIN_IPV6_TCLASS => out.traffic_class = (val & 0xff) as u8,
                WIN_IPV6_HOPLIMIT => out.hop_limit = (val & 0xff) as u8,
                _ => {}
            }
        }
        cmsg = &cmsg[msg_size..];
    }
    Ok(out)
}

/// Encodes a Unix `cmsghdr` carrying a 4-byte `c_int` value (used in unit tests).
#[cfg(unix)]
pub fn encode_unix_cmsg_int(level: libc::c_int, ty: libc::c_int, value: i32) -> Vec<u8> {
    // SAFETY: `CMSG_SPACE` and `CMSG_LEN` are pure arithmetic macros.
    let (space, msg_len, hdr_aligned) = unsafe {
        (
            libc::CMSG_SPACE(4) as usize,
            libc::CMSG_LEN(4) as usize,
            libc::CMSG_SPACE(0) as usize,
        )
    };
    let mut buf = vec![0u8; space];
    let mut hdr: libc::cmsghdr = unsafe { core::mem::zeroed() };
    hdr.cmsg_len = msg_len as _;
    hdr.cmsg_level = level;
    hdr.cmsg_type = ty;
    // SAFETY: `space >= size_of::<libc::cmsghdr>()` and `write_unaligned` handles Vec<u8> alignment.
    unsafe {
        core::ptr::write_unaligned(buf.as_mut_ptr() as *mut libc::cmsghdr, hdr);
    }
    buf[hdr_aligned..hdr_aligned + 4].copy_from_slice(&value.to_ne_bytes());
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn test_unix_ipv4_and_ipv6_cmsg_parsing() {
        let ttl_cmsg = encode_unix_cmsg_int(libc::IPPROTO_IP, libc::IP_TTL, 57);
        let parsed_v4 = parse_ipv4_control_message(&ttl_cmsg).unwrap();
        assert_eq!(parsed_v4.ttl, 57);

        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let (hl_type, tc_type) = (APPLE_IPV6_3542_HOPLIMIT, APPLE_IPV6_TCLASS);
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let (hl_type, tc_type) = (libc::IPV6_HOPLIMIT, libc::IPV6_TCLASS);

        let mut combined = encode_unix_cmsg_int(libc::IPPROTO_IPV6, hl_type, 64);
        combined.extend_from_slice(&encode_unix_cmsg_int(libc::IPPROTO_IPV6, tc_type, 0x28));

        // Also test unaligned slice by prepending 1 dummy byte and slicing `[1..]`!
        let mut unaligned = vec![0xffu8];
        unaligned.extend_from_slice(&combined);
        let parsed_v6 = parse_ipv6_control_message(&unaligned[1..]).unwrap();
        assert_eq!(parsed_v6.hop_limit, 64);
        assert_eq!(parsed_v6.traffic_class, 0x28);
    }

    #[test]
    fn test_windows_wsa_cmsghdr_parsing() {
        let align = core::mem::size_of::<usize>();
        let hdr_size = align_up(align + 8, align);
        let msg_len = hdr_size + 4;
        let msg_space = align_up(msg_len, align);

        let build_one = |cmsg_type: i32, val: u32| -> Vec<u8> {
            let mut b = vec![0u8; msg_space];
            if align == 8 {
                b[..8].copy_from_slice(&(msg_len as u64).to_ne_bytes());
            } else {
                b[..4].copy_from_slice(&(msg_len as u32).to_ne_bytes());
            }
            b[align..align + 4].copy_from_slice(&41i32.to_ne_bytes()); // IPPROTO_IPV6
            b[align + 4..align + 8].copy_from_slice(&cmsg_type.to_ne_bytes());
            b[hdr_size..hdr_size + 4].copy_from_slice(&val.to_ne_bytes());
            b
        };

        let mut cmsg = build_one(WIN_IPV6_HOPLIMIT, 128);
        cmsg.extend_from_slice(&build_one(WIN_IPV6_TCLASS, 0xb8));

        let parsed = parse_ipv6_control_message_windows(&cmsg).unwrap();
        assert_eq!(parsed.hop_limit, 128);
        assert_eq!(parsed.traffic_class, 0xb8);

        // Truncated message should return error cleanly, never panic.
        assert!(parse_ipv6_control_message_windows(&cmsg[..msg_space + hdr_size]).is_err());
    }
}
