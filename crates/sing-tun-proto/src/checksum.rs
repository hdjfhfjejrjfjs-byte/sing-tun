//! RFC 1071 Internet Checksum routines and incremental NAT/header update helpers.
//!
//! # Inversion Convention (`gtcpip` Parity)
//! - [`checksum`], [`checksum_default`], [`combine`], [`fold`], [`pseudo_header_checksum`],
//!   [`update_2byte_aligned_u16`], and [`update_2byte_aligned_address`] operate on **UNINVERTED**
//!   16-bit one's-complement sums (matching `gtcpip/checksum` and `gtcpip/header/checksum.go`).
//!   Callers invert with `!sum` when writing to wire headers, and verify complete headers by
//!   checking that the uninverted sum over header+checksum equals `0xffff`.
//! - [`update_checksum`] operates directly on a **wire (inverted)** checksum given a `u64` delta
//!   from [`checksum_delta_u16`] or [`checksum_delta_address`] (matching `flow_rewrite.go`).

/// Size of an Internet checksum in bytes.
pub const SIZE: usize = 2;

/// Writes `xsum` in network (big-endian) byte order into `b[..2]`.
///
/// Safe no-op if `b.len() < 2`.
#[inline]
pub fn put(b: &mut [u8], xsum: u16) {
    if let Some(dst) = b.get_mut(..SIZE) {
        dst.copy_from_slice(&xsum.to_be_bytes());
    }
}

/// Combines two 16-bit uninverted one's-complement sums (`a` must cover an even byte count).
#[inline]
pub const fn combine(a: u16, b: u16) -> u16 {
    let v = (a as u32) + (b as u32);
    (v + (v >> 16)) as u16
}

/// Folds a 64-bit accumulator down to a 16-bit uninverted one's-complement sum.
#[inline]
pub const fn fold(acc: u64) -> u16 {
    let acc = (acc >> 32) + (acc & 0xffff_ffff);
    let acc32 = ((acc >> 32) + (acc & 0xffff_ffff)) as u32;
    let acc32 = (acc32 >> 16) + (acc32 & 0xffff);
    ((acc32 >> 16) + (acc32 & 0xffff)) as u16
}

#[inline]
const fn fold_u128(acc: u128) -> u16 {
    let s = (acc as u32 as u64)
        + ((acc >> 32) as u32 as u64)
        + ((acc >> 64) as u32 as u64)
        + ((acc >> 96) as u32 as u64);
    fold(s)
}

/// Reference byte-pair RFC 1071 checksum implementation returning the **uninverted** 16-bit sum.
///
/// `initial` must have been computed over an even number of bytes.
pub fn checksum_default(buf: &[u8], initial: u16) -> u16 {
    let mut acc = initial as u128;
    let mut chunks = buf.chunks_exact(2);
    for pair in &mut chunks {
        acc += u16::from_be_bytes([pair[0], pair[1]]) as u128;
    }
    if let [rem] = chunks.remainder() {
        acc += (*rem as u128) << 8;
    }
    fold_u128(acc)
}

/// Fast 64-byte unrolled `u64`-chunk RFC 1071 checksum returning the **uninverted** 16-bit sum.
///
/// Uses RFC 1071 Section 1.2.B byte-order independence with four independent `u128` accumulation
/// lanes to break serial carry chains and enable SIMD auto-vectorization in 100% safe Rust.
/// `initial` must have been computed over an even number of bytes.
#[inline]
pub fn checksum(buf: &[u8], initial: u16) -> u16 {
    let init_ne = u16::from_ne_bytes(initial.to_be_bytes()) as u128;

    let mut a0 = 0u128;
    let mut a1 = 0u128;
    let mut a2 = 0u128;
    let mut a3 = 0u128;

    let mut chunks64 = buf.chunks_exact(64);
    for c in &mut chunks64 {
        let w0 = u64::from_ne_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]) as u128;
        let w1 = u64::from_ne_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]) as u128;
        let w2 =
            u64::from_ne_bytes([c[16], c[17], c[18], c[19], c[20], c[21], c[22], c[23]]) as u128;
        let w3 =
            u64::from_ne_bytes([c[24], c[25], c[26], c[27], c[28], c[29], c[30], c[31]]) as u128;
        let w4 =
            u64::from_ne_bytes([c[32], c[33], c[34], c[35], c[36], c[37], c[38], c[39]]) as u128;
        let w5 =
            u64::from_ne_bytes([c[40], c[41], c[42], c[43], c[44], c[45], c[46], c[47]]) as u128;
        let w6 =
            u64::from_ne_bytes([c[48], c[49], c[50], c[51], c[52], c[53], c[54], c[55]]) as u128;
        let w7 =
            u64::from_ne_bytes([c[56], c[57], c[58], c[59], c[60], c[61], c[62], c[63]]) as u128;

        a0 += w0 + w4;
        a1 += w1 + w5;
        a2 += w2 + w6;
        a3 += w3 + w7;
    }

    let mut tail = 0u128;
    let mut chunks8 = chunks64.remainder().chunks_exact(8);
    for c in &mut chunks8 {
        tail += u64::from_ne_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]) as u128;
    }

    let mut rem = chunks8.remainder();
    if rem.len() >= 4 {
        tail += u32::from_ne_bytes([rem[0], rem[1], rem[2], rem[3]]) as u128;
        rem = &rem[4..];
    }
    if rem.len() >= 2 {
        tail += u16::from_ne_bytes([rem[0], rem[1]]) as u128;
        rem = &rem[2..];
    }
    if let [last] = rem {
        tail += u16::from_ne_bytes([*last, 0]) as u128;
    }

    let total = init_ne + a0 + a1 + a2 + a3 + tail;
    let folded_ne = fold_u128(total);
    u16::from_be_bytes(folded_ne.to_ne_bytes())
}

/// Computes the uninverted pseudo-header checksum for `protocol`, `src`, `dst`, and `total_len`.
///
/// Fast-paths IPv4 (`4`-byte) and IPv6 (`16`-byte) address slices and safely handles any slice length.
#[inline]
pub fn pseudo_header_checksum(protocol: u8, src: &[u8], dst: &[u8], total_len: u16) -> u16 {
    match (src.len(), dst.len()) {
        (4, 4) => {
            let s = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as u64;
            let d = u32::from_be_bytes([dst[0], dst[1], dst[2], dst[3]]) as u64;
            fold(s + d + (total_len as u64) + (protocol as u64))
        }
        (16, 16) => {
            let s0 = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as u64;
            let s1 = u32::from_be_bytes([src[4], src[5], src[6], src[7]]) as u64;
            let s2 = u32::from_be_bytes([src[8], src[9], src[10], src[11]]) as u64;
            let s3 = u32::from_be_bytes([src[12], src[13], src[14], src[15]]) as u64;
            let d0 = u32::from_be_bytes([dst[0], dst[1], dst[2], dst[3]]) as u64;
            let d1 = u32::from_be_bytes([dst[4], dst[5], dst[6], dst[7]]) as u64;
            let d2 = u32::from_be_bytes([dst[8], dst[9], dst[10], dst[11]]) as u64;
            let d3 = u32::from_be_bytes([dst[12], dst[13], dst[14], dst[15]]) as u64;
            fold(s0 + s1 + s2 + s3 + d0 + d1 + d2 + d3 + (total_len as u64) + (protocol as u64))
        }
        _ => {
            let xsum = checksum(src, 0);
            let xsum = checksum(dst, xsum);
            let len_be = total_len.to_be_bytes();
            let trailer = [len_be[0], len_be[1], 0, protocol];
            checksum(&trailer, xsum)
        }
    }
}

/// Computes an uninverted 64-bit delta when replacing a 2-byte-aligned `u16` `prev` with `next`.
///
/// Designed to be summed across multiple field rewrites and passed to [`update_checksum`].
#[inline]
pub const fn checksum_delta_u16(prev: u16, next: u16) -> u64 {
    if prev == next {
        0
    } else {
        (!prev as u64) + (next as u64)
    }
}

/// Computes an uninverted 64-bit delta when replacing an even-length address slice `prev` with `next`.
///
/// Returns `0` safely if lengths differ or are odd.
#[inline]
pub fn checksum_delta_address(prev: &[u8], next: &[u8]) -> u64 {
    if prev.len() != next.len() || (prev.len() & 1) != 0 || prev == next {
        return 0;
    }
    let mut delta = 0u64;
    let mut i = 0;
    while i + 4 <= prev.len() {
        let old32 = u32::from_be_bytes([prev[i], prev[i + 1], prev[i + 2], prev[i + 3]]);
        let new32 = u32::from_be_bytes([next[i], next[i + 1], next[i + 2], next[i + 3]]);
        delta += (!old32 as u64) + (new32 as u64);
        i += 4;
    }
    while i + 2 <= prev.len() {
        let old16 = u16::from_be_bytes([prev[i], prev[i + 1]]);
        let new16 = u16::from_be_bytes([next[i], next[i + 1]]);
        delta += checksum_delta_u16(old16, new16);
        i += 2;
    }
    delta
}

/// Updates a **wire (inverted)** checksum `current` with an accumulated `delta` from
/// [`checksum_delta_u16`] / [`checksum_delta_address`], returning the new **wire (inverted)** checksum.
#[inline]
pub const fn update_checksum(current: u16, delta: u64) -> u16 {
    !fold((!current as u64).wrapping_add(delta))
}

/// Incrementally updates an **uninverted** checksum `xsum` when a 2-byte-aligned `u16` changes
/// from `old` to `new` (`gtcpip` `checksumUpdate2ByteAlignedUint16`).
#[inline]
pub const fn update_2byte_aligned_u16(xsum: u16, old: u16, new: u16) -> u16 {
    if old == new {
        return xsum;
    }
    combine(xsum, combine(new, !old))
}

/// Incrementally updates an **uninverted** checksum `xsum` when a 2-byte-aligned address changes
/// from `old` to `new` (`gtcpip` `checksumUpdate2ByteAlignedAddress`).
///
/// Returns `xsum` unchanged if `old.len() != new.len()` or `old.len() % 2 != 0` (never panics).
#[inline]
pub fn update_2byte_aligned_address(mut xsum: u16, old: &[u8], new: &[u8]) -> u16 {
    if old.len() != new.len() || (old.len() & 1) != 0 {
        return xsum;
    }
    let mut i = 0;
    while i < old.len() {
        let old_u16 = u16::from_be_bytes([old[i], old[i + 1]]);
        let new_u16 = u16::from_be_bytes([new[i], new[i + 1]]);
        xsum = update_2byte_aligned_u16(xsum, old_u16, new_u16);
        i += 2;
    }
    xsum
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, RngCore, SeedableRng};

    /// Full differential test matching `internal/checksum_test/sum_test.go`!
    /// Tests lengths `0..=2049`, `4096`, `8500`, `9000`, `65535` across offsets `0..16`
    /// and random, all-ones, all-zeros, and alternating patterns.
    #[test]
    fn checksum_differential_parity() {
        let mut lengths: Vec<usize> = (0..=2049).collect();
        lengths.extend_from_slice(&[4096, 8500, 9000, 65535]);

        let mut backing = vec![0u8; 65535 + 16];
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x51a6_70a0_c5e9_2026);

        for pattern in ["random", "ones", "zeros", "alternating"] {
            match pattern {
                "random" => rng.fill_bytes(&mut backing),
                "ones" => backing.fill(0xff),
                "zeros" => backing.fill(0x00),
                "alternating" => {
                    for (idx, b) in backing.iter_mut().enumerate() {
                        *b = if (idx & 1) == 0 { 0xa5 } else { 0x5a };
                    }
                }
                _ => unreachable!(),
            }

            for &length in &lengths {
                for offset in 0..16usize {
                    let data = &backing[offset..offset + length];
                    let initial: u16 = rng.gen();
                    let expected = checksum_default(data, initial);
                    let actual = checksum(data, initial);
                    assert_eq!(
                        actual, expected,
                        "mismatch: pattern={pattern} length={length} offset={offset} initial={initial:#06x}"
                    );
                }
            }
        }
    }

    #[test]
    fn fold_and_combine_edge_cases() {
        assert_eq!(fold(0), 0);
        assert_eq!(fold(0xffff), 0xffff);
        assert_eq!(fold(0x1_0000), 1);
        assert_eq!(fold(u64::MAX), 0xffff);
        assert_eq!(combine(0xffff, 0xffff), 0xffff);
        assert_eq!(combine(0xffff, 1), 1);
        assert_eq!(combine(0x1234, !0x1234), 0xffff);
    }

    #[test]
    fn pseudo_header_fast_path_matches_generic() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(12345);
        for _ in 0..200 {
            let mut src4 = [0u8; 4];
            let mut dst4 = [0u8; 4];
            rng.fill_bytes(&mut src4);
            rng.fill_bytes(&mut dst4);
            let len: u16 = rng.gen();
            let proto: u8 = rng.gen();

            let xsum = checksum(&src4, 0);
            let xsum = checksum(&dst4, xsum);
            let trailer = [(len >> 8) as u8, len as u8, 0, proto];
            let expected = checksum(&trailer, xsum);
            assert_eq!(pseudo_header_checksum(proto, &src4, &dst4, len), expected);

            let mut src6 = [0u8; 16];
            let mut dst6 = [0u8; 16];
            rng.fill_bytes(&mut src6);
            rng.fill_bytes(&mut dst6);
            let xsum6 = checksum(&src6, 0);
            let xsum6 = checksum(&dst6, xsum6);
            let expected6 = checksum(&trailer, xsum6);
            assert_eq!(pseudo_header_checksum(proto, &src6, &dst6, len), expected6);
        }
    }

    #[test]
    fn incremental_helpers_match_full_recompute() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(0xdead_beef);
        for _ in 0..500 {
            let mut buf = [0u8; 64];
            rng.fill_bytes(&mut buf);
            buf[10] = 0;
            buf[11] = 0;
            let orig_wire = !checksum(&buf, 0);

            // Rewrite 2-byte aligned u16 at offset 0 and 4-byte / 16-byte address at offset 16.
            let old_port = u16::from_be_bytes([buf[0], buf[1]]);
            let new_port: u16 = rng.gen();
            let mut new_addr = [0u8; 16];
            rng.fill_bytes(&mut new_addr);

            let delta = checksum_delta_u16(old_port, new_port)
                + checksum_delta_address(&buf[16..32], &new_addr);
            let inc_wire = update_checksum(orig_wire, delta);

            let mut uninv = !orig_wire;
            uninv = update_2byte_aligned_u16(uninv, old_port, new_port);
            uninv = update_2byte_aligned_address(uninv, &buf[16..32], &new_addr);
            let aligned_wire = !uninv;

            buf[0..2].copy_from_slice(&new_port.to_be_bytes());
            buf[16..32].copy_from_slice(&new_addr);
            let full_wire = !checksum(&buf, 0);

            // Note RFC 1624: +0 (0x0000) and -0 (0xffff) are equivalent in 1's complement;
            // verify by summing buffer with wire checksum == 0xffff!
            buf[10..12].copy_from_slice(&inc_wire.to_be_bytes());
            assert_eq!(checksum(&buf, 0), 0xffff);
            buf[10..12].copy_from_slice(&aligned_wire.to_be_bytes());
            assert_eq!(checksum(&buf, 0), 0xffff);
            if full_wire != 0 {
                assert_eq!(inc_wire, full_wire);
                assert_eq!(aligned_wire, full_wire);
            }
        }
    }
}
