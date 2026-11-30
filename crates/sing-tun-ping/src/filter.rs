//! Linux classic BPF (`SO_ATTACH_FILTER`) identifier filter (`filter_linux.go` / `filter_other.go`).
//!
//! Raw unconnected ICMP sockets receive clones of all matching-protocol traffic across the host.
//! Attaching a classic BPF socket filter restricts delivery to Echo Replies matching the flow's
//! wire identifier plus relevant ICMP error messages (Destination Unreachable / Time Exceeded /
//! Packet Too Big / Parameter Problem).

use parking_lot::Mutex;
use sing_tun_proto::header::{Icmpv4Type, Icmpv6Type};

// Classic BPF opcode constants (`<linux/bpf_common.h>` / `golang.org/x/net/bpf`).
const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;

const BPF_W: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;

const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MSH: u16 = 0xa0;

const BPF_JEQ: u16 = 0x10;
const BPF_JGT: u16 = 0x20;
const BPF_K: u16 = 0x00;

/// Classic BPF instruction (`struct sock_filter` in `<linux/filter.h>`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    pub const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Self {
        Self { code, jt, jf, k }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Assembles the classic BPF socket filter program for raw ICMPv4 (`is_ipv6 == false`) or
/// raw ICMPv6 (`is_ipv6 == true`) matching `wire_identifier` (`filter_linux.go:identFilterProgram`).
pub fn ident_filter_program(is_ipv6: bool, wire_identifier: u16) -> Vec<SockFilter> {
    if !is_ipv6 {
        // Raw ICMPv4 sockets deliver the full packet including the variable-length IPv4 header.
        vec![
            // X = 4 * (P[0] & 0x0f)
            SockFilter::new(BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0),
            // A = P[X + 0] (ICMPv4 Type)
            SockFilter::new(BPF_LD | BPF_B | BPF_IND, 0, 0, 0),
            // if A == EchoReply (0) -> goto check ident (+3 -> idx 6)
            SockFilter::new(
                BPF_JMP | BPF_JEQ | BPF_K,
                3,
                0,
                Icmpv4Type::ECHO_REPLY.as_u8() as u32,
            ),
            // if A == DstUnreachable (3) -> accept (+4 -> idx 8)
            SockFilter::new(
                BPF_JMP | BPF_JEQ | BPF_K,
                4,
                0,
                Icmpv4Type::DST_UNREACHABLE.as_u8() as u32,
            ),
            // if A == TimeExceeded (11) -> accept (+3 -> idx 8)
            SockFilter::new(
                BPF_JMP | BPF_JEQ | BPF_K,
                3,
                0,
                Icmpv4Type::TIME_EXCEEDED.as_u8() as u32,
            ),
            // reject other ICMPv4 types (e.g. Echo Request)
            SockFilter::new(BPF_RET | BPF_K, 0, 0, 0),
            // A = u16_be(P[X + 4 .. X + 6]) (ICMPv4 Identifier)
            SockFilter::new(BPF_LD | BPF_H | BPF_IND, 0, 0, 4),
            // if A == wire_identifier -> accept (idx 8), else reject (idx 9)
            SockFilter::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, wire_identifier as u32),
            // accept full packet
            SockFilter::new(BPF_RET | BPF_K, 0, 0, 0xffff_ffff),
            // reject
            SockFilter::new(BPF_RET | BPF_K, 0, 0, 0),
        ]
    } else {
        // Raw ICMPv6 sockets deliver the ICMPv6 message without the IPv6 header.
        vec![
            // A = P[0] (ICMPv6 Type)
            SockFilter::new(BPF_LD | BPF_B | BPF_ABS, 0, 0, 0),
            // if A == EchoReply (129) -> goto check ident (+3 -> idx 5)
            SockFilter::new(
                BPF_JMP | BPF_JEQ | BPF_K,
                3,
                0,
                Icmpv6Type::ECHO_REPLY.as_u8() as u32,
            ),
            // if A > ParamProblem (4) -> reject (+1 -> idx 4), else accept error (idx 3)
            SockFilter::new(
                BPF_JMP | BPF_JGT | BPF_K,
                1,
                0,
                Icmpv6Type::PARAM_PROBLEM.as_u8() as u32,
            ),
            // accept ICMPv6 error messages (1..=4)
            SockFilter::new(BPF_RET | BPF_K, 0, 0, 0xffff_ffff),
            // reject non-EchoReply informational messages (e.g. EchoRequest 128, NDP 133..137)
            SockFilter::new(BPF_RET | BPF_K, 0, 0, 0),
            // A = u16_be(P[4..6]) (ICMPv6 Identifier)
            SockFilter::new(BPF_LD | BPF_H | BPF_ABS, 0, 0, 4),
            // if A == wire_identifier -> accept (idx 7), else reject (idx 8)
            SockFilter::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, wire_identifier as u32),
            // accept
            SockFilter::new(BPF_RET | BPF_K, 0, 0, 0xffff_ffff),
            // reject
            SockFilter::new(BPF_RET | BPF_K, 0, 0, 0),
        ]
    }
}

/// Evaluates a classic BPF `program` against `packet`, returning the verdict byte count
/// (`0` = drop, `0xffff_ffff` = accept). Out-of-bounds loads evaluate to `0` (drop), matching
/// Linux kernel `sk_filter` semantics.
pub fn eval_bpf_filter(program: &[SockFilter], packet: &[u8]) -> u32 {
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut pc: usize = 0;

    while let Some(&insn) = program.get(pc) {
        match insn.code {
            code if code == (BPF_LDX | BPF_B | BPF_MSH) => {
                let off = insn.k as usize;
                let Some(&byte) = packet.get(off) else {
                    return 0;
                };
                x = ((byte & 0x0f) as u32) * 4;
                pc += 1;
            }
            code if code == (BPF_LD | BPF_B | BPF_ABS) => {
                let off = insn.k as usize;
                let Some(&byte) = packet.get(off) else {
                    return 0;
                };
                a = byte as u32;
                pc += 1;
            }
            code if code == (BPF_LD | BPF_H | BPF_ABS) => {
                let off = insn.k as usize;
                let Some(slice) = packet.get(off..off.saturating_add(2)) else {
                    return 0;
                };
                a = u16::from_be_bytes([slice[0], slice[1]]) as u32;
                pc += 1;
            }
            code if code == (BPF_LD | BPF_W | BPF_ABS) => {
                let off = insn.k as usize;
                let Some(slice) = packet.get(off..off.saturating_add(4)) else {
                    return 0;
                };
                a = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
                pc += 1;
            }
            code if code == (BPF_LD | BPF_B | BPF_IND) => {
                let Some(off) = (x as usize).checked_add(insn.k as usize) else {
                    return 0;
                };
                let Some(&byte) = packet.get(off) else {
                    return 0;
                };
                a = byte as u32;
                pc += 1;
            }
            code if code == (BPF_LD | BPF_H | BPF_IND) => {
                let Some(off) = (x as usize).checked_add(insn.k as usize) else {
                    return 0;
                };
                let Some(slice) = packet.get(off..off.saturating_add(2)) else {
                    return 0;
                };
                a = u16::from_be_bytes([slice[0], slice[1]]) as u32;
                pc += 1;
            }
            code if code == (BPF_LD | BPF_W | BPF_IND) => {
                let Some(off) = (x as usize).checked_add(insn.k as usize) else {
                    return 0;
                };
                let Some(slice) = packet.get(off..off.saturating_add(4)) else {
                    return 0;
                };
                a = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
                pc += 1;
            }
            code if code == (BPF_JMP | BPF_JEQ | BPF_K) => {
                let skip = if a == insn.k { insn.jt } else { insn.jf } as usize;
                pc += 1 + skip;
            }
            code if code == (BPF_JMP | BPF_JGT | BPF_K) => {
                let skip = if a > insn.k { insn.jt } else { insn.jf } as usize;
                pc += 1 + skip;
            }
            code if code == (BPF_RET | BPF_K) => {
                return insn.k;
            }
            _ => return 0,
        }
    }
    0
}

#[derive(Debug, Default)]
struct IdentFilterInner {
    attached: bool,
    disabled: bool,
    identifier: u16,
}

/// Per-connection BPF identifier filter state machine (`filter_linux.go:identFilterState`).
#[derive(Debug, Default)]
pub struct IdentFilterState {
    inner: Mutex<IdentFilterInner>,
}

impl IdentFilterState {
    /// Creates a new filter state tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reports whether a cBPF filter is currently attached.
    pub fn is_attached(&self) -> bool {
        self.inner.lock().attached
    }

    /// Reports whether filter attachment has been permanently disabled for this connection.
    pub fn is_disabled(&self) -> bool {
        self.inner.lock().disabled
    }

    /// Returns the currently filtered wire identifier if attached.
    pub fn identifier(&self) -> Option<u16> {
        let guard = self.inner.lock();
        guard.attached.then_some(guard.identifier)
    }

    /// Updates the attached socket filter when sending an ICMP packet with `wire_identifier`.
    ///
    /// On the first identifier seen on a privileged Linux/Android raw socket, attaches the cBPF
    /// filter; if a second distinct identifier is later written on the same connection, detaches
    /// the filter and permanently disables filtering for this connection (`filter_linux.go`).
    pub fn update_with_ops<AttachFn, DetachFn>(
        &self,
        privileged: bool,
        is_ipv6: bool,
        wire_identifier: u16,
        attach_fn: AttachFn,
        detach_fn: DetachFn,
    ) where
        AttachFn: FnOnce(&[SockFilter]) -> bool,
        DetachFn: FnOnce(),
    {
        if !privileged {
            return;
        }
        let mut guard = self.inner.lock();
        if guard.disabled {
            return;
        }
        if guard.attached {
            if guard.identifier == wire_identifier {
                return;
            }
            guard.attached = false;
            guard.disabled = true;
            detach_fn();
            return;
        }
        let prog = ident_filter_program(is_ipv6, wire_identifier);
        if attach_fn(&prog) {
            guard.attached = true;
            guard.identifier = wire_identifier;
        } else {
            guard.disabled = true;
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn update_on_fd(
        &self,
        privileged: bool,
        is_ipv6: bool,
        wire_identifier: u16,
        fd: i32,
    ) {
        self.update_with_ops(
            privileged,
            is_ipv6,
            wire_identifier,
            |prog| {
                let fprog = SockFprog {
                    len: prog.len() as u16,
                    filter: prog.as_ptr(),
                };
                // SAFETY: `fprog` points to valid `SockFilter` array for the duration of `setsockopt`.
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_ATTACH_FILTER,
                        (&fprog as *const SockFprog).cast(),
                        core::mem::size_of::<SockFprog>() as libc::socklen_t,
                    )
                };
                rc == 0
            },
            || {
                let dummy: libc::c_int = 0;
                // SAFETY: `SO_DETACH_FILTER` ignores option value or reads a `c_int`.
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_DETACH_FILTER,
                        (&dummy as *const libc::c_int).cast(),
                        core::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            },
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(crate) fn update_on_fd(
        &self,
        _privileged: bool,
        _is_ipv6: bool,
        _wire_identifier: u16,
        _fd: i32,
    ) {
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sing_tun_proto::header::{
        Icmpv4Mut, Icmpv6Mut, Ipv4Fields, Ipv4Mut, ICMPV4_MINIMUM_SIZE, ICMPV4_PROTOCOL_NUMBER,
        ICMPV6_MINIMUM_SIZE, IPV4_MINIMUM_SIZE,
    };
    use std::net::Ipv4Addr;

    fn build_ipv4_icmp_packet(options_len: usize, icmp_type: Icmpv4Type, ident: u16) -> Vec<u8> {
        let padded_opts = (options_len + 3) & !3;
        let total = IPV4_MINIMUM_SIZE + padded_opts + ICMPV4_MINIMUM_SIZE;
        let mut buf = vec![0u8; total];
        let opts = vec![0x01u8; options_len];
        let mut ip = Ipv4Mut::new(&mut buf);
        ip.encode_with_options(
            &Ipv4Fields {
                total_length: total as u16,
                ttl: 64,
                protocol: ICMPV4_PROTOCOL_NUMBER,
                src_addr: Ipv4Addr::new(8, 8, 8, 8),
                dst_addr: Ipv4Addr::new(192, 168, 1, 2),
                ..Default::default()
            },
            &opts,
        );
        let mut icmp = Icmpv4Mut::new(ip.payload_mut());
        icmp.set_type(icmp_type);
        icmp.set_ident(ident);
        buf
    }

    fn build_icmpv6_packet(icmp_type: Icmpv6Type, ident: u16) -> Vec<u8> {
        let mut buf = vec![0u8; ICMPV6_MINIMUM_SIZE];
        let mut icmp = Icmpv6Mut::new(&mut buf);
        icmp.set_type(icmp_type);
        icmp.set_ident(ident);
        buf
    }

    #[test]
    fn test_bpf_ipv4_filter_evaluation() {
        let wire_id = 0xabcd;
        let prog = ident_filter_program(false, wire_id);
        assert_eq!(prog.len(), 10);

        // Matching EchoReply with standard 20-byte IPv4 header -> accept
        assert_eq!(
            eval_bpf_filter(
                &prog,
                &build_ipv4_icmp_packet(0, Icmpv4Type::ECHO_REPLY, wire_id)
            ),
            0xffff_ffff
        );
        // Matching EchoReply with 8-byte IPv4 options (28-byte IPv4 header, testing BPF_MSH!) -> accept
        assert_eq!(
            eval_bpf_filter(
                &prog,
                &build_ipv4_icmp_packet(8, Icmpv4Type::ECHO_REPLY, wire_id)
            ),
            0xffff_ffff
        );
        // Non-matching EchoReply -> drop
        assert_eq!(
            eval_bpf_filter(
                &prog,
                &build_ipv4_icmp_packet(0, Icmpv4Type::ECHO_REPLY, 0x1234)
            ),
            0
        );
        // EchoRequest even with matching wire_id -> drop!
        assert_eq!(
            eval_bpf_filter(&prog, &build_ipv4_icmp_packet(0, Icmpv4Type::ECHO, wire_id)),
            0
        );
        // DstUnreachable and TimeExceeded -> accepted regardless of outer ident!
        assert_eq!(
            eval_bpf_filter(
                &prog,
                &build_ipv4_icmp_packet(0, Icmpv4Type::DST_UNREACHABLE, 0)
            ),
            0xffff_ffff
        );
        assert_eq!(
            eval_bpf_filter(
                &prog,
                &build_ipv4_icmp_packet(0, Icmpv4Type::TIME_EXCEEDED, 0)
            ),
            0xffff_ffff
        );
        // Truncated packet -> drop safely
        assert_eq!(eval_bpf_filter(&prog, &[0x45, 0x00]), 0);
    }

    #[test]
    fn test_bpf_ipv6_filter_evaluation() {
        let wire_id = 0x4242;
        let prog = ident_filter_program(true, wire_id);
        assert_eq!(prog.len(), 9);

        // Matching EchoReply -> accept
        assert_eq!(
            eval_bpf_filter(&prog, &build_icmpv6_packet(Icmpv6Type::ECHO_REPLY, wire_id)),
            0xffff_ffff
        );
        // Non-matching EchoReply -> drop
        assert_eq!(
            eval_bpf_filter(&prog, &build_icmpv6_packet(Icmpv6Type::ECHO_REPLY, 0x9999)),
            0
        );
        // EchoRequest (128) and NDP NeighborSolicit (135) -> drop
        assert_eq!(
            eval_bpf_filter(
                &prog,
                &build_icmpv6_packet(Icmpv6Type::ECHO_REQUEST, wire_id)
            ),
            0
        );
        assert_eq!(
            eval_bpf_filter(&prog, &build_icmpv6_packet(Icmpv6Type::NEIGHBOR_SOLICIT, 0)),
            0
        );
        // ICMPv6 Error types (1..=4) -> accept
        for err_ty in [
            Icmpv6Type::DST_UNREACHABLE,
            Icmpv6Type::PACKET_TOO_BIG,
            Icmpv6Type::TIME_EXCEEDED,
            Icmpv6Type::PARAM_PROBLEM,
        ] {
            assert_eq!(
                eval_bpf_filter(&prog, &build_icmpv6_packet(err_ty, 0)),
                0xffff_ffff
            );
        }
    }

    #[test]
    fn test_ident_filter_state_machine() {
        let state = IdentFilterState::default();
        let mut attached_count = 0usize;
        let mut detached_count = 0usize;

        // Unprivileged -> no-op
        state.update_with_ops(
            false,
            false,
            0x1111,
            |_| {
                attached_count += 1;
                true
            },
            || detached_count += 1,
        );
        assert_eq!(attached_count, 0);

        // First privileged identifier -> attaches
        state.update_with_ops(
            true,
            false,
            0x1111,
            |_| {
                attached_count += 1;
                true
            },
            || detached_count += 1,
        );
        assert_eq!(attached_count, 1);
        assert_eq!(detached_count, 0);

        // Same identifier repeated -> no-op
        state.update_with_ops(
            true,
            false,
            0x1111,
            |_| {
                attached_count += 1;
                true
            },
            || detached_count += 1,
        );
        assert_eq!(attached_count, 1);
        assert_eq!(detached_count, 0);

        // Second distinct identifier -> detaches and permanently disables
        state.update_with_ops(
            true,
            false,
            0x2222,
            |_| {
                attached_count += 1;
                true
            },
            || detached_count += 1,
        );
        assert_eq!(attached_count, 1);
        assert_eq!(detached_count, 1);

        // Further updates -> permanently disabled
        state.update_with_ops(
            true,
            false,
            0x1111,
            |_| {
                attached_count += 1;
                true
            },
            || detached_count += 1,
        );
        assert_eq!(attached_count, 1);
        assert_eq!(detached_count, 1);
    }
}
