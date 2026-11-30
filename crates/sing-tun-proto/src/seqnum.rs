//! Wrapping 32-bit TCP sequence number arithmetic (`gtcpip/seqnum` parity).

use core::fmt;

/// 32-bit TCP sequence number (`seqnum.Value`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Value(pub u32);

/// Length/size of a TCP sequence number window (`seqnum.Size`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Size(pub u32);

impl Value {
    /// Checks if `self` precedes `other` in modular 32-bit sequence space (`(self - other) as i32 < 0`).
    #[inline]
    pub const fn less_than(self, other: Self) -> bool {
        (self.0.wrapping_sub(other.0) as i32) < 0
    }

    /// Checks if `self == other` or `self` precedes `other` in modular 32-bit sequence space.
    #[inline]
    pub const fn less_than_eq(self, other: Self) -> bool {
        self.0 == other.0 || self.less_than(other)
    }

    /// Checks if `self` lies in the half-open modular range `[a, b)`.
    #[inline]
    pub const fn in_range(self, a: Self, b: Self) -> bool {
        self.0.wrapping_sub(a.0) < b.0.wrapping_sub(a.0)
    }

    /// Checks if `self` lies in the window `[first, first + size)`.
    #[inline]
    pub const fn in_window(self, first: Self, size: Size) -> bool {
        self.in_range(first, first.add(size))
    }

    /// Returns the sequence number `self + s` (wrapping modulo `2^32`).
    #[inline]
    #[allow(clippy::should_implement_trait)]
    pub const fn add(self, s: Size) -> Self {
        Self(self.0.wrapping_add(s.0))
    }

    /// Calculates the size of the window `[self, other)` (`other - self` modulo `2^32`).
    #[inline]
    pub const fn size(self, other: Self) -> Size {
        Size(other.0.wrapping_sub(self.0))
    }

    /// Advances `self` in-place by `s` (`*self += s` modulo `2^32`).
    #[inline]
    pub fn update_forward(&mut self, s: Size) {
        self.0 = self.0.wrapping_add(s.0);
    }
}

impl From<u32> for Value {
    #[inline]
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl From<Value> for u32 {
    #[inline]
    fn from(v: Value) -> Self {
        v.0
    }
}

impl From<u32> for Size {
    #[inline]
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl From<Size> for u32 {
    #[inline]
    fn from(s: Size) -> Self {
        s.0
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seqnum_wrap_around_arithmetic() {
        let start = Value(0xffff_fff0);
        let end = Value(0x0000_0010);
        assert!(start.less_than(end));
        assert!(start.less_than_eq(end));
        assert!(start.less_than_eq(start));
        assert!(!end.less_than(start));
        assert!(!end.less_than_eq(start));

        let win = start.size(end);
        assert_eq!(win, Size(0x20));
        assert_eq!(start.add(win), end);

        let mut cur = start;
        cur.update_forward(Size(0x10));
        assert_eq!(cur, Value(0));
        cur.update_forward(Size(0x10));
        assert_eq!(cur, end);

        // Half-open [0xffff_fff0, 0x0000_0010) membership across 0xffff_ffff -> 0 boundary.
        assert!(!Value(0xffff_ffef).in_range(start, end));
        assert!(Value(0xffff_fff0).in_range(start, end));
        assert!(Value(0xffff_ffff).in_range(start, end));
        assert!(Value(0x0000_0000).in_range(start, end));
        assert!(Value(0x0000_000f).in_range(start, end));
        assert!(!Value(0x0000_0010).in_range(start, end));

        assert!(Value(0xffff_ffff).in_window(start, win));
        assert!(Value(0x0000_0005).in_window(start, win));
        assert!(!Value(0x0000_0010).in_window(start, win));
        assert!(!start.in_window(start, Size(0)));
    }
}
