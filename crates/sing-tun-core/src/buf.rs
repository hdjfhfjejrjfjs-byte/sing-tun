use std::ops::{Deref, DerefMut};

/// Zero-copy packet buffer with front headroom and rear tailroom,
/// mirroring `github.com/sagernet/sing/common/buf.Buffer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketBuf {
    storage: Vec<u8>,
    start: usize,
    end: usize,
}

impl PacketBuf {
    pub fn with_capacity(headroom: usize, payload_cap: usize, rear_space: usize) -> Self {
        let total = headroom + payload_cap + rear_space;
        let storage = vec![0u8; total];
        Self {
            storage,
            start: headroom,
            end: headroom,
        }
    }

    pub fn from_slice_with_space(headroom: usize, data: &[u8], rear_space: usize) -> Self {
        let total = headroom + data.len() + rear_space;
        let mut storage = vec![0u8; total];
        storage[headroom..headroom + data.len()].copy_from_slice(data);
        Self {
            storage,
            start: headroom,
            end: headroom + data.len(),
        }
    }

    pub fn from_vec(data: Vec<u8>) -> Self {
        let end = data.len();
        Self {
            storage: data,
            start: 0,
            end,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.end == self.start
    }

    #[inline]
    pub fn front_headroom(&self) -> usize {
        self.start
    }

    #[inline]
    pub fn rear_space(&self) -> usize {
        self.storage.len() - self.end
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.storage.len()
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.storage[self.start..self.end]
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.storage[self.start..self.end]
    }

    #[inline]
    pub fn free_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.storage[self.end..]
    }

    pub fn resize(&mut self, headroom: usize, len: usize) {
        assert!(
            headroom + len <= self.storage.len(),
            "PacketBuf::resize out of bounds"
        );
        self.start = headroom;
        self.end = headroom + len;
    }

    pub fn advance(&mut self, count: usize) {
        assert!(
            self.start + count <= self.end,
            "PacketBuf::advance past end"
        );
        self.start += count;
    }

    pub fn extend_header(&mut self, count: usize) -> &mut [u8] {
        if count > self.start {
            let needed = count - self.start;
            let old_len = self.storage.len();
            self.storage.resize(old_len + needed, 0);
            self.storage.copy_within(self.start..self.end, count);
            self.end = count + (self.end - self.start);
            self.start = count;
        }
        self.start -= count;
        &mut self.storage[self.start..self.start + count]
    }

    pub fn extend_tail(&mut self, count: usize) -> &mut [u8] {
        if self.end + count > self.storage.len() {
            self.storage.resize(self.end + count, 0);
        }
        let old_end = self.end;
        self.end += count;
        &mut self.storage[old_end..self.end]
    }

    pub fn write_slice(&mut self, src: &[u8]) {
        self.extend_tail(src.len()).copy_from_slice(src);
    }

    pub fn truncate(&mut self, len: usize) {
        assert!(
            self.start + len <= self.storage.len(),
            "PacketBuf::truncate out of bounds"
        );
        self.end = self.start + len;
    }

    pub fn into_vec(mut self) -> Vec<u8> {
        if self.start == 0 {
            self.storage.truncate(self.end);
            self.storage
        } else {
            self.as_slice().to_vec()
        }
    }
}

impl Deref for PacketBuf {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for PacketBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}
