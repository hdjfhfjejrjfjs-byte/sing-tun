//! TCP segment header views, flags, SYN/SACK/Timestamp option codecs, and sequence window helpers
//! (`gtcpip/header/tcp.go` parity).

use core::fmt;

use crate::checksum;
use crate::header::{
    pseudo_header_checksum, read_u16_be, read_u32_be, read_u8, write_u16_be, write_u32_be,
    write_u8, IntoAddress, MAX_WND_SCALE, TCP_DEFAULT_MSS, TCP_MAX_SACK_BLOCKS,
    TCP_MINIMUM_SEND_MSS, TCP_MINIMUM_SIZE, TCP_PROTOCOL_NUMBER,
};
use crate::seqnum;

/// Offset of the TCP Source Port field (`0`).
pub const TCP_SRC_PORT_OFFSET: usize = 0;
/// Offset of the TCP Destination Port field (`2`).
pub const TCP_DST_PORT_OFFSET: usize = 2;
/// Offset of the TCP Sequence Number field (`4`).
pub const TCP_SEQ_NUM_OFFSET: usize = 4;
/// Offset of the TCP Acknowledgment Number field (`8`).
pub const TCP_ACK_NUM_OFFSET: usize = 8;
/// Offset of the TCP Data Offset byte (`12`).
pub const TCP_DATA_OFFSET: usize = 12;
/// Offset of the TCP Flags byte (`13`).
pub const TCP_FLAGS_OFFSET: usize = 13;
/// Offset of the TCP Window Size field (`14`).
pub const TCP_WIN_SIZE_OFFSET: usize = 14;
/// Offset of the TCP Checksum field (`16`).
pub const TCP_CHECKSUM_OFFSET: usize = 16;
/// Offset of the TCP Urgent Pointer field (`18`).
pub const TCP_URGENT_PTR_OFFSET: usize = 18;

// TCP Option Kind Numbers
/// End of Option List (`0`).
pub const TCP_OPTION_EOL: u8 = 0;
/// No-Operation (`1`).
pub const TCP_OPTION_NOP: u8 = 1;
/// Maximum Segment Size (`2`).
pub const TCP_OPTION_MSS: u8 = 2;
/// Window Scale (`3`).
pub const TCP_OPTION_WS: u8 = 3;
/// SACK Permitted (`4`).
pub const TCP_OPTION_SACK_PERMITTED: u8 = 4;
/// SACK Blocks (`5`).
pub const TCP_OPTION_SACK: u8 = 5;
/// Timestamps (`8`).
pub const TCP_OPTION_TS: u8 = 8;

// TCP Option Wire Lengths
/// MSS option length (`4`).
pub const TCP_OPTION_MSS_LENGTH: usize = 4;
/// Window Scale option length (`3`).
pub const TCP_OPTION_WS_LENGTH: usize = 3;
/// SACK Permitted option length (`2`).
pub const TCP_OPTION_SACK_PERMITTED_LENGTH: usize = 2;
/// Timestamp option length (`10`).
pub const TCP_OPTION_TS_LENGTH: usize = 10;

bitflags::bitflags! {
    /// 8-bit TCP control flags (`FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`, `ECE`, `CWR`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct TcpFlags: u8 {
        /// No more data from sender (`0x01`).
        const FIN = 1 << 0;
        /// Synchronize sequence numbers (`0x02`).
        const SYN = 1 << 1;
        /// Reset the connection (`0x04`).
        const RST = 1 << 2;
        /// Push function (`0x08`).
        const PSH = 1 << 3;
        /// Acknowledgment field significant (`0x10`).
        const ACK = 1 << 4;
        /// Urgent pointer field significant (`0x20`).
        const URG = 1 << 5;
        /// ECN-Echo (`0x40`).
        const ECE = 1 << 6;
        /// Congestion Window Reduced (`0x80`).
        const CWR = 1 << 7;
    }
}

/// Alias for [`TcpFlags::FIN`].
pub const TCP_FLAG_FIN: TcpFlags = TcpFlags::FIN;
/// Alias for [`TcpFlags::SYN`].
pub const TCP_FLAG_SYN: TcpFlags = TcpFlags::SYN;
/// Alias for [`TcpFlags::RST`].
pub const TCP_FLAG_RST: TcpFlags = TcpFlags::RST;
/// Alias for [`TcpFlags::PSH`].
pub const TCP_FLAG_PSH: TcpFlags = TcpFlags::PSH;
/// Alias for [`TcpFlags::ACK`].
pub const TCP_FLAG_ACK: TcpFlags = TcpFlags::ACK;
/// Alias for [`TcpFlags::URG`].
pub const TCP_FLAG_URG: TcpFlags = TcpFlags::URG;
/// Alias for [`TcpFlags::ECE`].
pub const TCP_FLAG_ECE: TcpFlags = TcpFlags::ECE;
/// Alias for [`TcpFlags::CWR`].
pub const TCP_FLAG_CWR: TcpFlags = TcpFlags::CWR;

impl From<u8> for TcpFlags {
    #[inline]
    fn from(raw: u8) -> Self {
        Self::from_bits_retain(raw)
    }
}

impl From<TcpFlags> for u8 {
    #[inline]
    fn from(flags: TcpFlags) -> Self {
        flags.bits()
    }
}

impl fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const LABELS: [u8; 8] = *b"FSRPAUEC";
        let mut out = [b' '; 8];
        let bits = self.bits();
        let mut i = 0;
        while i < 8 {
            if (bits & (1 << i)) != 0 {
                out[i] = LABELS[i];
            }
            i += 1;
        }
        // All bytes in `out` are guaranteed ASCII (' ' or uppercase letters).
        for &ch in &out {
            write!(f, "{}", ch as char)?;
        }
        Ok(())
    }
}

/// Fields describing a TCP header to be encoded (`gtcpip/header.TCPFields`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFields {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq_num: u32,
    /// Acknowledgment number.
    pub ack_num: u32,
    /// Data offset in **bytes** (e.g. `20` for a header without options).
    pub data_offset: u8,
    /// TCP control flags.
    pub flags: TcpFlags,
    /// Receive window size.
    pub window_size: u16,
    /// Checksum field.
    pub checksum: u16,
    /// Urgent pointer field.
    pub urgent_pointer: u16,
}

/// Contiguous Selective Acknowledgment (`SACK`) block `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SackBlock {
    /// Lowest sequence number in the block.
    pub start: seqnum::Value,
    /// Sequence number immediately following the last byte in the block.
    pub end: seqnum::Value,
}

impl SackBlock {
    /// Creates a `SackBlock` for `[start, end)`.
    #[inline]
    pub const fn new(start: seqnum::Value, end: seqnum::Value) -> Self {
        Self { start, end }
    }

    /// Reports whether `other` is completely contained within `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        self.start.less_than_eq(other.start) && other.end.less_than_eq(self.end)
    }
}

/// Parsed TCP options from a `SYN` or `SYN-ACK` segment (`gtcpip/header.TCPSynOptions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSynOptions {
    /// Peer Maximum Segment Size (defaults to `TCP_DEFAULT_MSS = 536` if omitted).
    pub mss: u16,
    /// Peer Window Scale shift (`-1` if omitted, `0..=14` if present).
    pub ws: i32,
    /// Whether the Timestamp option was present.
    pub ts: bool,
    /// Timestamp Value (`TSVal`).
    pub ts_val: u32,
    /// Timestamp Echo Reply (`TSEcr`, populated on `SYN-ACK`).
    pub ts_ecr: u32,
    /// Whether `SACK Permitted` was present.
    pub sack_permitted: bool,
    /// Optional flags for outgoing SYN construction.
    pub flags: TcpFlags,
}

impl Default for TcpSynOptions {
    #[inline]
    fn default() -> Self {
        Self {
            mss: TCP_DEFAULT_MSS,
            ws: -1,
            ts: false,
            ts_val: 0,
            ts_ecr: 0,
            sack_permitted: false,
            flags: TcpFlags::empty(),
        }
    }
}

/// Parsed TCP options from a non-SYN segment (`gtcpip/header.TCPOptions`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TcpOptions {
    /// Whether the Timestamp option was present.
    pub ts: bool,
    /// Timestamp Value (`TSVal`).
    pub ts_val: u32,
    /// Timestamp Echo Reply (`TSEcr`).
    pub ts_ecr: u32,
    /// SACK blocks present in the segment.
    pub sack_blocks: Vec<SackBlock>,
}

/// Bounds-checked view over a TCP segment buffer (`Tcp<&[u8]>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tcp<T>(pub T);

/// Bounds-checked mutable view over a TCP segment buffer (`TcpMut<&mut [u8]>`).
#[derive(Debug, PartialEq, Eq)]
pub struct TcpMut<T>(pub T);

impl<T: AsRef<[u8]>> AsRef<[u8]> for Tcp<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsRef<[u8]>> AsRef<[u8]> for TcpMut<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsMut<[u8]>> AsMut<[u8]> for TcpMut<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

macro_rules! impl_tcp_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as a TCP segment view without panicking on short buffers.
            #[inline]
            pub const fn new(buf: T) -> Self {
                Self(buf)
            }

            /// Consumes the view and returns the underlying buffer.
            #[inline]
            pub fn into_inner(self) -> T {
                self.0
            }

            /// Returns the underlying byte slice.
            #[inline]
            pub fn as_bytes(&self) -> &[u8] {
                self.0.as_ref()
            }

            /// Returns `true` if `buf` is at least 20 bytes and `20 <= data_offset <= buf.len()`.
            #[inline]
            pub fn is_valid(&self) -> bool {
                let len = self.0.as_ref().len();
                let doff = self.data_offset() as usize;
                len >= TCP_MINIMUM_SIZE && doff >= TCP_MINIMUM_SIZE && doff <= len
            }

            /// Returns the Source Port field.
            #[inline]
            pub fn source_port(&self) -> u16 {
                read_u16_be(self.0.as_ref(), TCP_SRC_PORT_OFFSET)
            }

            /// Returns the Destination Port field.
            #[inline]
            pub fn destination_port(&self) -> u16 {
                read_u16_be(self.0.as_ref(), TCP_DST_PORT_OFFSET)
            }

            /// Returns the 32-bit Sequence Number field.
            #[inline]
            pub fn sequence_number(&self) -> u32 {
                read_u32_be(self.0.as_ref(), TCP_SEQ_NUM_OFFSET)
            }

            /// Returns the 32-bit Acknowledgment Number field.
            #[inline]
            pub fn ack_number(&self) -> u32 {
                read_u32_be(self.0.as_ref(), TCP_ACK_NUM_OFFSET)
            }

            /// Returns the TCP header length (`Data Offset`) **in bytes** (`(b[12] >> 4) * 4`).
            #[inline]
            pub fn data_offset(&self) -> u8 {
                (read_u8(self.0.as_ref(), TCP_DATA_OFFSET) >> 4) * 4
            }

            /// Returns the TCP control [`TcpFlags`].
            #[inline]
            pub fn flags(&self) -> TcpFlags {
                TcpFlags::from_bits_retain(read_u8(self.0.as_ref(), TCP_FLAGS_OFFSET))
            }

            /// Returns the Window Size field.
            #[inline]
            pub fn window_size(&self) -> u16 {
                read_u16_be(self.0.as_ref(), TCP_WIN_SIZE_OFFSET)
            }

            /// Returns the wire Checksum field.
            #[inline]
            pub fn checksum(&self) -> u16 {
                read_u16_be(self.0.as_ref(), TCP_CHECKSUM_OFFSET)
            }

            /// Returns the Urgent Pointer field.
            #[inline]
            pub fn urgent_pointer(&self) -> u16 {
                read_u16_be(self.0.as_ref(), TCP_URGENT_PTR_OFFSET)
            }

            /// Returns the raw TCP options slice (`b[20..data_offset]`), safely clamped to buffer bounds.
            #[inline]
            pub fn options(&self) -> &[u8] {
                let b = self.0.as_ref();
                let doff = (self.data_offset() as usize).min(b.len());
                if doff > TCP_MINIMUM_SIZE {
                    &b[TCP_MINIMUM_SIZE..doff]
                } else {
                    &[]
                }
            }

            /// Parses SYN/SYN-ACK TCP options from [`Self::options`].
            #[inline]
            pub fn parse_syn_options(&self, is_ack: bool) -> TcpSynOptions {
                parse_syn_options(self.options(), is_ack)
            }

            /// Parses non-SYN TCP options (`TS` and `SACK` blocks) from [`Self::options`].
            #[inline]
            pub fn parse_tcp_options(&self) -> TcpOptions {
                parse_tcp_options(self.options())
            }

            /// Alias for [`Self::parse_tcp_options`] (`gtcpip` `ParsedOptions`).
            #[inline]
            pub fn parsed_options(&self) -> TcpOptions {
                parse_tcp_options(self.options())
            }

            /// Returns the TCP segment payload (`b[data_offset..]`), safely clamped to buffer bounds.
            #[inline]
            pub fn payload(&self) -> &[u8] {
                let b = self.0.as_ref();
                let doff = (self.data_offset() as usize).min(b.len());
                &b[doff..]
            }

            /// Calculates the **UNINVERTED** checksum of the TCP header (`b[..data_offset]` skipping
            /// `b[16..18]`) combined with `partial_checksum` (pseudo-header + payload checksum),
            /// matching `gtcpip/header/tcp.go:CalculateChecksum`.
            ///
            /// Invert with `!tcp.calculate_checksum(partial)` when writing to the wire.
            #[inline]
            pub fn calculate_checksum(&self, partial_checksum: u16) -> u16 {
                let b = self.0.as_ref();
                let doff = (self.data_offset() as usize).min(b.len());
                let first = b.get(..TCP_CHECKSUM_OFFSET.min(doff)).unwrap_or(&[]);
                let second = b
                    .get((TCP_CHECKSUM_OFFSET + 2).min(doff)..doff)
                    .unwrap_or(&[]);
                let xsum = checksum::checksum(first, partial_checksum);
                checksum::checksum(second, xsum)
            }

            /// Computes the full **inverted** wire TCP checksum over pseudo-header + TCP header + payload.
            #[inline]
            pub fn compute_wire_checksum(&self, src: &[u8], dst: &[u8]) -> u16 {
                let b = self.0.as_ref();
                let pseudo = pseudo_header_checksum(TCP_PROTOCOL_NUMBER, src, dst, b.len() as u16);
                let payload_csum = checksum::checksum(self.payload(), 0);
                !self.calculate_checksum(checksum::combine(pseudo, payload_csum))
            }

            /// Verifies the TCP checksum against `src`, `dst`, `payload_checksum`, and `payload_length`.
            #[inline]
            pub fn is_checksum_valid(
                &self,
                src: impl IntoAddress,
                dst: impl IntoAddress,
                payload_checksum: u16,
                payload_length: u16,
            ) -> bool {
                let b = self.0.as_ref();
                let doff = self.data_offset() as usize;
                if doff < TCP_MINIMUM_SIZE || doff > b.len() {
                    return false;
                }
                let src_addr = src.into_tcpip_address();
                let dst_addr = dst.into_tcpip_address();
                let total_len = (doff as u16).wrapping_add(payload_length);
                let mut xsum = pseudo_header_checksum(
                    TCP_PROTOCOL_NUMBER,
                    src_addr.as_slice(),
                    dst_addr.as_slice(),
                    total_len,
                );
                xsum = checksum::combine(xsum, payload_checksum);
                checksum::checksum(&b[..doff], xsum) == 0xffff
            }
        }
    };
}

macro_rules! impl_tcp_write {
    ($ty:ident) => {
        impl<T: AsRef<[u8]> + AsMut<[u8]>> $ty<T> {
            /// Returns a mutable slice of the TCP options (`b[20..data_offset]`), safely clamped.
            #[inline]
            pub fn options_mut(&mut self) -> &mut [u8] {
                let doff = self.data_offset() as usize;
                let b = self.0.as_mut();
                let end = doff.min(b.len());
                if end > TCP_MINIMUM_SIZE {
                    &mut b[TCP_MINIMUM_SIZE..end]
                } else {
                    &mut []
                }
            }

            /// Returns a mutable slice of the TCP payload (`b[data_offset..]`), safely clamped.
            #[inline]
            pub fn payload_mut(&mut self) -> &mut [u8] {
                let doff = self.data_offset() as usize;
                let b = self.0.as_mut();
                let start = doff.min(b.len());
                &mut b[start..]
            }

            /// Sets the Source Port field.
            #[inline]
            pub fn set_source_port(&mut self, port: u16) {
                write_u16_be(self.0.as_mut(), TCP_SRC_PORT_OFFSET, port);
            }

            /// Sets the Destination Port field.
            #[inline]
            pub fn set_destination_port(&mut self, port: u16) {
                write_u16_be(self.0.as_mut(), TCP_DST_PORT_OFFSET, port);
            }

            /// Sets the Sequence Number field.
            #[inline]
            pub fn set_sequence_number(&mut self, seq_num: u32) {
                write_u32_be(self.0.as_mut(), TCP_SEQ_NUM_OFFSET, seq_num);
            }

            /// Sets the Acknowledgment Number field.
            #[inline]
            pub fn set_ack_number(&mut self, ack_num: u32) {
                write_u32_be(self.0.as_mut(), TCP_ACK_NUM_OFFSET, ack_num);
            }

            /// Sets the Data Offset field from a header length **in bytes** (`(header_len / 4) << 4`).
            #[inline]
            pub fn set_data_offset(&mut self, header_len: u8) {
                write_u8(self.0.as_mut(), TCP_DATA_OFFSET, (header_len / 4) << 4);
            }

            /// Sets the TCP Flags byte (accepts [`TcpFlags`] or `u8`).
            #[inline]
            pub fn set_flags(&mut self, flags: impl Into<TcpFlags>) {
                write_u8(self.0.as_mut(), TCP_FLAGS_OFFSET, flags.into().bits());
            }

            /// Sets the Window Size field.
            #[inline]
            pub fn set_window_size(&mut self, window_size: u16) {
                write_u16_be(self.0.as_mut(), TCP_WIN_SIZE_OFFSET, window_size);
            }

            /// Sets the wire Checksum field.
            #[inline]
            pub fn set_checksum(&mut self, xsum: u16) {
                checksum::put(
                    self.0
                        .as_mut()
                        .get_mut(TCP_CHECKSUM_OFFSET..TCP_CHECKSUM_OFFSET + 2)
                        .unwrap_or(&mut []),
                    xsum,
                );
            }

            /// Sets the Urgent Pointer field.
            #[inline]
            pub fn set_urgent_pointer(&mut self, urgent_pointer: u16) {
                write_u16_be(self.0.as_mut(), TCP_URGENT_PTR_OFFSET, urgent_pointer);
            }

            /// Encodes all fields of a TCP header from `fields`.
            #[inline]
            pub fn encode(&mut self, fields: &TcpFields) {
                self.set_source_port(fields.src_port);
                self.set_destination_port(fields.dst_port);
                self.set_sequence_number(fields.seq_num);
                self.set_ack_number(fields.ack_num);
                self.set_data_offset(fields.data_offset);
                self.set_flags(fields.flags);
                self.set_window_size(fields.window_size);
                self.set_checksum(fields.checksum);
                self.set_urgent_pointer(fields.urgent_pointer);
            }

            /// Updates `seq_num`, `ack_num`, `flags`, `window_size`, and wire `checksum` from a precomputed `partial_checksum`.
            pub fn encode_partial(
                &mut self,
                partial_checksum: u16,
                length: u16,
                seq_num: u32,
                ack_num: u32,
                flags: TcpFlags,
                rcvwnd: u16,
            ) {
                if self.0.as_ref().len() < TCP_MINIMUM_SIZE {
                    return;
                }
                let len_be = length.to_be_bytes();
                let flags_be = (flags.bits() as u16).to_be_bytes();
                let tmp = [len_be[0], len_be[1], flags_be[0], flags_be[1]];
                let mut xsum = checksum::checksum(&tmp, partial_checksum);

                self.set_sequence_number(seq_num);
                self.set_ack_number(ack_num);
                self.set_flags(flags);
                self.set_window_size(rcvwnd);

                let b = self.0.as_ref();
                xsum = checksum::checksum(&b[TCP_SEQ_NUM_OFFSET..TCP_SEQ_NUM_OFFSET + 8], xsum);
                xsum = checksum::checksum(&b[TCP_WIN_SIZE_OFFSET..TCP_WIN_SIZE_OFFSET + 2], xsum);
                self.set_checksum(!xsum);
            }

            /// Sets the Source Port and incrementally updates the wire checksum.
            #[inline]
            pub fn set_source_port_with_checksum_update(&mut self, new_port: u16) {
                if self.0.as_ref().len() < TCP_MINIMUM_SIZE {
                    return;
                }
                let old_port = self.source_port();
                self.set_source_port(new_port);
                let updated =
                    !checksum::update_2byte_aligned_u16(!self.checksum(), old_port, new_port);
                self.set_checksum(updated);
            }

            /// Sets the Destination Port and incrementally updates the wire checksum.
            #[inline]
            pub fn set_destination_port_with_checksum_update(&mut self, new_port: u16) {
                if self.0.as_ref().len() < TCP_MINIMUM_SIZE {
                    return;
                }
                let old_port = self.destination_port();
                self.set_destination_port(new_port);
                let updated =
                    !checksum::update_2byte_aligned_u16(!self.checksum(), old_port, new_port);
                self.set_checksum(updated);
            }

            /// Incrementally updates the TCP checksum when an address in the pseudo-header changes.
            ///
            /// If `full_checksum` is `true`, `self.checksum()` is treated as a complete wire (inverted)
            /// checksum; otherwise it is treated as an uninverted partial pseudo-header checksum.
            #[inline]
            pub fn update_checksum_pseudo_header_address(
                &mut self,
                old: impl IntoAddress,
                new: impl IntoAddress,
                full_checksum: bool,
            ) {
                if self.0.as_ref().len() < TCP_MINIMUM_SIZE {
                    return;
                }
                let old_addr = old.into_tcpip_address();
                let new_addr = new.into_tcpip_address();
                let mut xsum = self.checksum();
                if full_checksum {
                    xsum = !xsum;
                }
                xsum = checksum::update_2byte_aligned_address(
                    xsum,
                    old_addr.as_slice(),
                    new_addr.as_slice(),
                );
                if full_checksum {
                    xsum = !xsum;
                }
                self.set_checksum(xsum);
            }
        }
    };
}

impl_tcp_read!(Tcp);
impl_tcp_read!(TcpMut);
impl_tcp_write!(Tcp);
impl_tcp_write!(TcpMut);

// ============================================================================
// TCP Options Parsing & Encoding (`gtcpip/header/tcp.go` parity)
// ============================================================================

/// Parses TCP options from a `SYN` or `SYN-ACK` segment (`gtcpip/header.ParseSynOptions`).
///
/// Never panics on malformed or truncated option bytes.
pub fn parse_syn_options(opts: &[u8], is_ack: bool) -> TcpSynOptions {
    let limit = opts.len();
    let mut syn_opts = TcpSynOptions::default();
    let mut i = 0usize;

    while i < limit {
        match opts[i] {
            TCP_OPTION_EOL => break,
            TCP_OPTION_NOP => i += 1,
            TCP_OPTION_MSS => {
                if i + TCP_OPTION_MSS_LENGTH > limit || opts[i + 1] != TCP_OPTION_MSS_LENGTH as u8 {
                    return syn_opts;
                }
                let mss = u16::from_be_bytes([opts[i + 2], opts[i + 3]]);
                if mss == 0 {
                    return syn_opts;
                }
                syn_opts.mss = mss.max(TCP_MINIMUM_SEND_MSS);
                i += TCP_OPTION_MSS_LENGTH;
            }
            TCP_OPTION_WS => {
                if i + TCP_OPTION_WS_LENGTH > limit || opts[i + 1] != TCP_OPTION_WS_LENGTH as u8 {
                    return syn_opts;
                }
                syn_opts.ws = (opts[i + 2].min(MAX_WND_SCALE)) as i32;
                i += TCP_OPTION_WS_LENGTH;
            }
            TCP_OPTION_TS => {
                if i + TCP_OPTION_TS_LENGTH > limit || opts[i + 1] != TCP_OPTION_TS_LENGTH as u8 {
                    return syn_opts;
                }
                syn_opts.ts_val = read_u32_be(opts, i + 2);
                if is_ack {
                    syn_opts.ts_ecr = read_u32_be(opts, i + 6);
                }
                syn_opts.ts = true;
                i += TCP_OPTION_TS_LENGTH;
            }
            TCP_OPTION_SACK_PERMITTED => {
                if i + TCP_OPTION_SACK_PERMITTED_LENGTH > limit
                    || opts[i + 1] != TCP_OPTION_SACK_PERMITTED_LENGTH as u8
                {
                    return syn_opts;
                }
                syn_opts.sack_permitted = true;
                i += TCP_OPTION_SACK_PERMITTED_LENGTH;
            }
            _ => {
                if i + 2 > limit {
                    return syn_opts;
                }
                let l = opts[i + 1] as usize;
                if l < 2 || i + l > limit {
                    return syn_opts;
                }
                i += l;
            }
        }
    }

    syn_opts
}

/// Parses TCP options (`TS` and `SACK` blocks) from a non-SYN segment (`gtcpip/header.ParseTCPOptions`).
///
/// Never panics on malformed or truncated option bytes.
pub fn parse_tcp_options(b: &[u8]) -> TcpOptions {
    let mut opts = TcpOptions::default();
    let limit = b.len();
    let mut i = 0usize;

    while i < limit {
        match b[i] {
            TCP_OPTION_EOL => break,
            TCP_OPTION_NOP => i += 1,
            TCP_OPTION_TS => {
                if i + TCP_OPTION_TS_LENGTH > limit || b[i + 1] != TCP_OPTION_TS_LENGTH as u8 {
                    return opts;
                }
                opts.ts = true;
                opts.ts_val = read_u32_be(b, i + 2);
                opts.ts_ecr = read_u32_be(b, i + 6);
                i += TCP_OPTION_TS_LENGTH;
            }
            TCP_OPTION_SACK => {
                if i + 2 > limit {
                    return opts;
                }
                let sack_len = b[i + 1] as usize;
                if sack_len < 2 || i + sack_len > limit || ((sack_len - 2) & 7) != 0 {
                    return opts;
                }
                let num_blocks = (sack_len - 2) / 8;
                opts.sack_blocks.clear();
                opts.sack_blocks.reserve(num_blocks);
                for j in 0..num_blocks {
                    let base = i + 2 + j * 8;
                    let start = read_u32_be(b, base);
                    let end = read_u32_be(b, base + 4);
                    opts.sack_blocks.push(SackBlock {
                        start: seqnum::Value(start),
                        end: seqnum::Value(end),
                    });
                }
                i += sack_len;
            }
            _ => {
                if i + 2 > limit {
                    return opts;
                }
                let l = b[i + 1] as usize;
                if l < 2 || i + l > limit {
                    return opts;
                }
                i += l;
            }
        }
    }

    opts
}

/// Encodes a 4-byte MSS option into `b`, returning the number of bytes written (`4`, or `0` if `b.len() < 4`).
#[inline]
pub fn encode_mss_option(mss: u32, b: &mut [u8]) -> usize {
    if b.len() < TCP_OPTION_MSS_LENGTH {
        return 0;
    }
    b[0] = TCP_OPTION_MSS;
    b[1] = TCP_OPTION_MSS_LENGTH as u8;
    b[2] = (mss >> 8) as u8;
    b[3] = mss as u8;
    TCP_OPTION_MSS_LENGTH
}

/// Encodes a 3-byte Window Scale option into `b`, returning bytes written (`3`, or `0` if `b.len() < 3`).
#[inline]
pub fn encode_ws_option(ws: u8, b: &mut [u8]) -> usize {
    if b.len() < TCP_OPTION_WS_LENGTH {
        return 0;
    }
    b[0] = TCP_OPTION_WS;
    b[1] = TCP_OPTION_WS_LENGTH as u8;
    b[2] = ws;
    TCP_OPTION_WS_LENGTH
}

/// Encodes a 10-byte Timestamp option into `b`, returning bytes written (`10`, or `0` if `b.len() < 10`).
#[inline]
pub fn encode_ts_option(ts_val: u32, ts_ecr: u32, b: &mut [u8]) -> usize {
    if b.len() < TCP_OPTION_TS_LENGTH {
        return 0;
    }
    b[0] = TCP_OPTION_TS;
    b[1] = TCP_OPTION_TS_LENGTH as u8;
    b[2..6].copy_from_slice(&ts_val.to_be_bytes());
    b[6..10].copy_from_slice(&ts_ecr.to_be_bytes());
    TCP_OPTION_TS_LENGTH
}

/// Encodes a 2-byte SACK Permitted option into `b`, returning bytes written (`2`, or `0` if `b.len() < 2`).
#[inline]
pub fn encode_sack_permitted_option(b: &mut [u8]) -> usize {
    if b.len() < TCP_OPTION_SACK_PERMITTED_LENGTH {
        return 0;
    }
    b[0] = TCP_OPTION_SACK_PERMITTED;
    b[1] = TCP_OPTION_SACK_PERMITTED_LENGTH as u8;
    TCP_OPTION_SACK_PERMITTED_LENGTH
}

/// Encodes up to 4 SACK blocks into `b`, fitting as many as `b` allows. Returns bytes written (`0` if < 10 bytes).
pub fn encode_sack_blocks(sack_blocks: &[SackBlock], b: &mut [u8]) -> usize {
    if sack_blocks.is_empty() || b.len() < 10 {
        return 0;
    }
    let count = sack_blocks
        .len()
        .min(TCP_MAX_SACK_BLOCKS)
        .min((b.len() - 2) / 8);
    if count == 0 {
        return 0;
    }
    let total_len = count * 8 + 2;
    b[0] = TCP_OPTION_SACK;
    b[1] = total_len as u8;
    for (i, block) in sack_blocks.iter().take(count).enumerate() {
        let base = 2 + i * 8;
        b[base..base + 4].copy_from_slice(&block.start.0.to_be_bytes());
        b[base + 4..base + 8].copy_from_slice(&block.end.0.to_be_bytes());
    }
    total_len
}

/// Encodes a 1-byte `NOP` option into `b`, returning `1` (or `0` if `b` is empty).
#[inline]
pub fn encode_nop(b: &mut [u8]) -> usize {
    if let Some(first) = b.first_mut() {
        *first = TCP_OPTION_NOP;
        1
    } else {
        0
    }
}

/// Pads `options[offset..]` with `TCP_OPTION_NOP` up to a 4-byte boundary, returning padding bytes written.
#[inline]
pub fn add_tcp_option_padding(options: &mut [u8], offset: usize) -> usize {
    let padding = offset.wrapping_neg() & 3;
    if let Some(dst) = options.get_mut(offset..offset.saturating_add(padding)) {
        dst.fill(TCP_OPTION_NOP);
        padding
    } else {
        0
    }
}

/// Checks whether a TCP segment at `[seg_seq, seg_seq + seg_len)` is acceptable for receive window
/// `[rcv_nxt, rcv_acc)` per RFC 793 / Linux (`gtcpip/header.Acceptable`).
#[inline]
pub const fn acceptable(
    seg_seq: seqnum::Value,
    seg_len: seqnum::Size,
    rcv_nxt: seqnum::Value,
    rcv_acc: seqnum::Value,
) -> bool {
    if rcv_nxt.0 == rcv_acc.0 {
        return seg_len.0 == 0 && seg_seq.0 == rcv_nxt.0;
    }
    if seg_len.0 == 0 {
        return seg_seq.in_range(rcv_nxt, rcv_acc.add(seqnum::Size(1)));
    }
    rcv_nxt.less_than(seg_seq.add(seg_len)) && seg_seq.less_than_eq(rcv_acc)
}
