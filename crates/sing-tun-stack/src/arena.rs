//! Slab arena allocator (`stack_go_memory*.go` parity) with graceful `ENOMEM` heap fallback.
//!
//! Allocates 32 KiB slabs out of 1 MiB (`32 * 32 KiB`) page-aligned `mmap` chunks on Unix
//! (`MADV_FREE_REUSABLE` / `MADV_FREE` on macOS/iOS, `MADV_DONTNEED` on Linux/Android),
//! falling back to heap allocations without panicking when `mmap` fails (`ENOMEM`) or on
//! non-Unix targets.

use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use sing_tun_core::MemoryPressure;

use crate::profile::SLAB_POOL_LOW_WATER;

/// Size of a single slab in bytes (`32 KiB`).
pub const SLAB_SIZE: usize = 32 << 10;

/// Number of slabs per `mmap` chunk (`32`, yielding `1 MiB` chunks).
pub const SLAB_CHUNK_SLABS: usize = 32;

/// Total byte size of a single `mmap` chunk (`1 MiB`).
pub const SLAB_CHUNK_SIZE: usize = SLAB_CHUNK_SLABS * SLAB_SIZE;

/// Minimum per-holder byte share under critical memory pressure (`128 KiB`).
pub const SLAB_SHARE_MIN: u64 = 4 * (SLAB_SIZE as u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum SlabState {
    Fresh = 0,
    Live = 1,
    Cached = 2,
    Reusable = 3,
}

enum SlabStorage {
    Arena {
        ptr: NonNull<[u8; SLAB_SIZE]>,
        chunk_base: usize,
    },
    Heap(Box<[u8; SLAB_SIZE]>),
}

// SAFETY: `SlabBuf` has exclusive ownership of the 32 KiB byte span while live or cached,
// and its backing `SlabChunk` is never unmapped while `live > 0` or `cached > 0`.
unsafe impl Send for SlabStorage {}
unsafe impl Sync for SlabStorage {}

/// Owned 32 KiB slab buffer acquired from a [`SlabArena`] or [`SlabPool`].
pub struct SlabBuf {
    storage: SlabStorage,
}

impl SlabBuf {
    fn new_heap() -> Self {
        let boxed: Box<[u8; SLAB_SIZE]> = vec![0u8; SLAB_SIZE]
            .into_boxed_slice()
            .try_into()
            .expect("SLAB_SIZE slice length matches");
        Self {
            storage: SlabStorage::Heap(boxed),
        }
    }

    /// Returns `true` if this slab is backed by an `mmap` arena chunk rather than the heap fallback.
    pub fn is_arena_backed(&self) -> bool {
        matches!(self.storage, SlabStorage::Arena { .. })
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8; SLAB_SIZE] {
        match &self.storage {
            SlabStorage::Arena { ptr, .. } => {
                // SAFETY: `ptr` points to a dedicated 32 KiB slab inside a mapped `SlabChunk`
                // whose lifetime exceeds this `SlabBuf` because the chunk cannot become idle
                // while this slab is `Live` or `Cached`.
                unsafe { ptr.as_ref() }
            }
            SlabStorage::Heap(b) => b,
        }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8; SLAB_SIZE] {
        match &mut self.storage {
            SlabStorage::Arena { ptr, .. } => {
                // SAFETY: `SlabBuf` holds unique mutable ownership of this 32 KiB span.
                unsafe { ptr.as_mut() }
            }
            SlabStorage::Heap(b) => b,
        }
    }
}

impl Deref for SlabBuf {
    type Target = [u8; SLAB_SIZE];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for SlabBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl std::fmt::Debug for SlabBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlabBuf")
            .field("arena_backed", &self.is_arena_backed())
            .finish()
    }
}

struct SlabChunk {
    base: usize,
    ptr: NonNull<u8>,
    map_len: usize,
    states: [SlabState; SLAB_CHUNK_SLABS],
    live: usize,
    cached: usize,
    reusable: usize,
    fresh: usize,
}

// SAFETY: `SlabChunk` manages an anonymous `mmap` region synchronized behind `SlabArena`'s `Mutex`.
unsafe impl Send for SlabChunk {}
unsafe impl Sync for SlabChunk {}

impl SlabChunk {
    fn idle(&self) -> bool {
        self.live == 0 && self.cached == 0
    }

    fn slab_ptr(&self, index: usize) -> NonNull<[u8; SLAB_SIZE]> {
        debug_assert!(index < SLAB_CHUNK_SLABS);
        // SAFETY: `index * SLAB_SIZE + SLAB_SIZE <= SLAB_CHUNK_SIZE <= self.map_len`.
        unsafe {
            let byte_ptr = self.ptr.as_ptr().add(index * SLAB_SIZE);
            NonNull::new_unchecked(byte_ptr.cast::<[u8; SLAB_SIZE]>())
        }
    }

    fn span_ptr(&self, index: usize) -> (*mut u8, usize) {
        debug_assert!(index < SLAB_CHUNK_SLABS);
        // SAFETY: within mapped chunk bounds.
        let p = unsafe { self.ptr.as_ptr().add(index * SLAB_SIZE) };
        (p, SLAB_SIZE)
    }

    fn take(&mut self, target_state: SlabState) -> Option<SlabBuf> {
        for index in 0..SLAB_CHUNK_SLABS {
            if self.states[index] != target_state {
                continue;
            }
            match target_state {
                SlabState::Reusable => {
                    self.reusable -= 1;
                    let (p, len) = self.span_ptr(index);
                    os_region_reuse(p, len);
                }
                SlabState::Fresh => {
                    self.fresh -= 1;
                }
                _ => unreachable!(),
            }
            self.states[index] = SlabState::Live;
            self.live += 1;
            return Some(SlabBuf {
                storage: SlabStorage::Arena {
                    ptr: self.slab_ptr(index),
                    chunk_base: self.base,
                },
            });
        }
        None
    }
}

impl Drop for SlabChunk {
    fn drop(&mut self) {
        if self.live == 0 {
            os_region_unmap(self.ptr, self.map_len);
        }
    }
}

#[cfg(unix)]
fn os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is safe and thread-safe on all POSIX systems.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        ps as usize
    } else {
        4096
    }
}

#[cfg(not(unix))]
fn os_page_size() -> usize {
    4096
}

#[cfg(unix)]
fn os_arena_supported() -> bool {
    let ps = os_page_size();
    SLAB_SIZE.is_multiple_of(ps)
}

#[cfg(not(unix))]
fn os_arena_supported() -> bool {
    false
}

#[cfg(unix)]
fn os_region_map(size: usize) -> Option<(NonNull<u8>, usize)> {
    let page = os_page_size();
    let aligned = (size + page - 1) & !(page - 1);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let flags = libc::MAP_ANON | libc::MAP_PRIVATE | libc::MAP_NORESERVE;

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let flags = libc::MAP_ANON | libc::MAP_PRIVATE;

    // SAFETY: Anonymous private mapping with fd = -1 and offset = 0 does not alias any Rust memory.
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            aligned,
            libc::PROT_READ | libc::PROT_WRITE,
            flags,
            -1,
            0,
        )
    };
    if addr == libc::MAP_FAILED || addr.is_null() {
        None
    } else {
        NonNull::new(addr.cast::<u8>()).map(|nn| (nn, aligned))
    }
}

#[cfg(not(unix))]
fn os_region_map(_size: usize) -> Option<(NonNull<u8>, usize)> {
    None
}

#[cfg(unix)]
fn os_region_unmap(ptr: NonNull<u8>, len: usize) {
    // SAFETY: `ptr` and `len` were returned by `os_region_map` and no live references remain.
    unsafe {
        let _ = libc::munmap(ptr.as_ptr().cast::<libc::c_void>(), len);
    }
}

#[cfg(not(unix))]
fn os_region_unmap(_ptr: NonNull<u8>, _len: usize) {}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn os_region_park(ptr: *mut u8, len: usize) {
    // SAFETY: `ptr..ptr+len` is page-aligned within an owned `mmap` chunk.
    unsafe {
        let rc = libc::madvise(ptr.cast::<libc::c_void>(), len, libc::MADV_FREE_REUSABLE);
        if rc != 0 {
            let _ = libc::madvise(ptr.cast::<libc::c_void>(), len, libc::MADV_FREE);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn os_region_park(ptr: *mut u8, len: usize) {
    // SAFETY: `ptr..ptr+len` is page-aligned within an owned `mmap` chunk.
    unsafe {
        let _ = libc::madvise(ptr.cast::<libc::c_void>(), len, libc::MADV_DONTNEED);
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android"
)))]
fn os_region_park(_ptr: *mut u8, _len: usize) {}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn os_region_reuse(ptr: *mut u8, len: usize) {
    // SAFETY: `ptr..ptr+len` is page-aligned within an owned `mmap` chunk.
    unsafe {
        let _ = libc::madvise(ptr.cast::<libc::c_void>(), len, libc::MADV_FREE_REUSE);
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn os_region_reuse(_ptr: *mut u8, _len: usize) {}

struct ArenaInner {
    chunks: Vec<SlabChunk>,
    cached: VecDeque<SlabBuf>,
    low_water: usize,
    closed: bool,
    arena_enabled: bool,
    heap_fallbacks: usize,
}

impl ArenaInner {
    fn locate_chunk_index(&self, chunk_base: usize) -> Option<usize> {
        self.chunks
            .binary_search_by_key(&chunk_base, |c| c.base)
            .ok()
    }

    fn slab_index_in_chunk(chunk_base: usize, ptr: NonNull<[u8; SLAB_SIZE]>) -> usize {
        let addr = ptr.as_ptr() as usize;
        (addr - chunk_base) / SLAB_SIZE
    }

    fn park_slab(&mut self, chunk_idx: usize, slab_idx: usize) {
        let chunk = &mut self.chunks[chunk_idx];
        let (p, len) = chunk.span_ptr(slab_idx);
        os_region_park(p, len);
        chunk.states[slab_idx] = SlabState::Reusable;
        chunk.reusable += 1;
    }

    fn trim_chunk(&mut self, chunk_idx: usize) {
        if chunk_idx >= self.chunks.len() || !self.chunks[chunk_idx].idle() {
            return;
        }
        if !self.closed {
            let idle_count = self.chunks.iter().filter(|c| c.idle()).count();
            if idle_count <= 1 {
                return;
            }
        }
        self.chunks.remove(chunk_idx);
    }

    fn purge_locked(&mut self) {
        while let Some(slab) = self.cached.pop_front() {
            if let SlabStorage::Arena { ptr, chunk_base } = slab.storage {
                if let Some(c_idx) = self.locate_chunk_index(chunk_base) {
                    let s_idx = Self::slab_index_in_chunk(chunk_base, ptr);
                    self.chunks[c_idx].cached -= 1;
                    self.park_slab(c_idx, s_idx);
                }
            }
            // Heap slabs popped from `cached` are dropped here immediately.
        }
        for idx in (0..self.chunks.len()).rev() {
            self.trim_chunk(idx);
        }
    }

    fn take_reusable_or_fresh(&mut self) -> Option<SlabBuf> {
        for chunk in &mut self.chunks {
            if chunk.reusable > 0 {
                if let Some(slab) = chunk.take(SlabState::Reusable) {
                    return Some(slab);
                }
            }
        }
        for chunk in &mut self.chunks {
            if chunk.fresh > 0 {
                if let Some(slab) = chunk.take(SlabState::Fresh) {
                    return Some(slab);
                }
            }
        }
        None
    }
}

/// Thread-safe slab store (`goArenaSlabStore` + `goHeapSlabStore` parity) with
/// automatic `ENOMEM` purge and zero-panic heap fallback.
pub struct SlabArena {
    inner: Mutex<ArenaInner>,
    force_mmap_fail: AtomicBool,
}

impl SlabArena {
    /// Creates a new `SlabArena` with the given hot-cache `low_water` slab count.
    pub fn new(low_water: usize) -> Self {
        Self::with_mode(low_water, os_arena_supported())
    }

    /// Creates a `SlabArena` explicitly enabling or disabling `mmap` chunks.
    pub fn with_mode(low_water: usize, enable_mmap: bool) -> Self {
        let arena_enabled = enable_mmap && os_arena_supported();
        Self {
            inner: Mutex::new(ArenaInner {
                chunks: Vec::new(),
                cached: VecDeque::with_capacity(low_water),
                low_water,
                closed: false,
                arena_enabled,
                heap_fallbacks: 0,
            }),
            force_mmap_fail: AtomicBool::new(false),
        }
    }

    /// Forces future `mmap` chunk allocations to simulate `ENOMEM` (for testing graceful fallback).
    pub fn set_force_mmap_fail(&self, fail: bool) {
        self.force_mmap_fail.store(fail, Ordering::Release);
    }

    /// Acquires a 32 KiB [`SlabBuf`], never panicking even under `ENOMEM`.
    pub fn acquire(&self) -> SlabBuf {
        let mut inner = self.inner.lock();

        if let Some(slab) = inner.cached.pop_back() {
            if let SlabStorage::Arena { ptr, chunk_base } = slab.storage {
                if let Some(c_idx) = inner.locate_chunk_index(chunk_base) {
                    let s_idx = ArenaInner::slab_index_in_chunk(chunk_base, ptr);
                    let chunk = &mut inner.chunks[c_idx];
                    chunk.states[s_idx] = SlabState::Live;
                    chunk.cached -= 1;
                    chunk.live += 1;
                }
            }
            return slab;
        }

        if !inner.arena_enabled || inner.closed {
            return SlabBuf::new_heap();
        }

        if let Some(slab) = inner.take_reusable_or_fresh() {
            return slab;
        }

        let mapped = if self.force_mmap_fail.load(Ordering::Acquire) {
            None
        } else {
            os_region_map(SLAB_CHUNK_SIZE)
        };

        if let Some((ptr, map_len)) = mapped {
            let base = ptr.as_ptr() as usize;
            let mut chunk = SlabChunk {
                base,
                ptr,
                map_len,
                states: [SlabState::Fresh; SLAB_CHUNK_SLABS],
                live: 0,
                cached: 0,
                reusable: 0,
                fresh: SLAB_CHUNK_SLABS,
            };
            let slab = chunk
                .take(SlabState::Fresh)
                .expect("fresh chunk has 32 fresh slabs");
            let pos = inner
                .chunks
                .binary_search_by_key(&base, |c| c.base)
                .unwrap_or_else(|e| e);
            inner.chunks.insert(pos, chunk);
            return slab;
        }

        // STABILITY UPGRADE: `mmap` failed (`ENOMEM`) -> automatically purge cached slabs & idle
        // chunks, check if a reusable slab opened up, and fall back to heap allocation without panic!
        inner.purge_locked();
        if let Some(slab) = inner.take_reusable_or_fresh() {
            return slab;
        }
        inner.heap_fallbacks += 1;
        SlabBuf::new_heap()
    }

    /// Releases a [`SlabBuf`] back to the arena. When `discard` is `true`, bypasses the hot cache
    /// and immediately parks (`madvise`) or drops the slab.
    pub fn release(&self, slab: SlabBuf, discard: bool) {
        let mut inner = self.inner.lock();
        match slab.storage {
            SlabStorage::Arena { ptr, chunk_base } => {
                let Some(c_idx) = inner.locate_chunk_index(chunk_base) else {
                    return;
                };
                let s_idx = ArenaInner::slab_index_in_chunk(chunk_base, ptr);
                inner.chunks[c_idx].live -= 1;
                if discard || inner.closed {
                    inner.park_slab(c_idx, s_idx);
                    inner.trim_chunk(c_idx);
                    return;
                }
                inner.chunks[c_idx].states[s_idx] = SlabState::Cached;
                inner.chunks[c_idx].cached += 1;
                inner.cached.push_back(SlabBuf {
                    storage: SlabStorage::Arena { ptr, chunk_base },
                });
            }
            SlabStorage::Heap(boxed) => {
                if discard || inner.closed {
                    drop(boxed);
                    return;
                }
                inner.cached.push_back(SlabBuf {
                    storage: SlabStorage::Heap(boxed),
                });
            }
        }

        if inner.cached.len() <= inner.low_water {
            return;
        }

        if let Some(oldest) = inner.cached.pop_front() {
            if let SlabStorage::Arena { ptr, chunk_base } = oldest.storage {
                if let Some(old_c_idx) = inner.locate_chunk_index(chunk_base) {
                    let old_s_idx = ArenaInner::slab_index_in_chunk(chunk_base, ptr);
                    inner.chunks[old_c_idx].cached -= 1;
                    inner.park_slab(old_c_idx, old_s_idx);
                    inner.trim_chunk(old_c_idx);
                }
            }
        }
    }

    /// Purges all cached slabs (`madvise` parking) and unmaps excess idle chunks.
    pub fn purge(&self) {
        self.inner.lock().purge_locked();
    }

    /// Closes the arena, unmapping all idle chunks immediately and discarding any slabs released later.
    pub fn close(&self) {
        let mut inner = self.inner.lock();
        inner.closed = true;
        inner.purge_locked();
    }

    /// Number of slabs currently held in the hot cache.
    pub fn cached_count(&self) -> usize {
        self.inner.lock().cached.len()
    }

    /// Number of mapped `1 MiB` arena chunks currently held.
    pub fn chunk_count(&self) -> usize {
        self.inner.lock().chunks.len()
    }

    /// Number of heap fallback allocations triggered due to `mmap` failure.
    pub fn heap_fallback_count(&self) -> usize {
        self.inner.lock().heap_fallbacks
    }
}

impl Default for SlabArena {
    fn default() -> Self {
        Self::new(SLAB_POOL_LOW_WATER)
    }
}

/// Tracks the number of slabs held by an individual connection (`goSlabHolder` parity).
#[derive(Debug, Default)]
pub struct SlabHolder {
    held: AtomicI32,
}

impl SlabHolder {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn held_slabs(&self) -> i32 {
        self.held.load(Ordering::Acquire)
    }

    #[inline]
    pub fn held_bytes(&self) -> u64 {
        (self.held.load(Ordering::Acquire).max(0) as u64) * (SLAB_SIZE as u64)
    }

    pub(crate) fn increment(&self, pool: &SlabPool) {
        if self.held.fetch_add(1, Ordering::AcqRel) == 0 {
            pool.holders.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub(crate) fn decrement(&self, pool: &SlabPool) {
        if self.held.fetch_sub(1, Ordering::AcqRel) == 1 {
            pool.holders.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Pool managing slab allocation, active holder accounting, and [`MemoryPressure`] shrinking
/// (`goSlabPool` parity).
pub struct SlabPool {
    arena: SlabArena,
    in_use: AtomicI32,
    holders: AtomicI32,
    pressure: Option<Arc<dyn Fn() -> MemoryPressure + Send + Sync>>,
}

impl SlabPool {
    pub fn new(
        pressure: Option<Arc<dyn Fn() -> MemoryPressure + Send + Sync>>,
        low_water: usize,
    ) -> Self {
        Self {
            arena: SlabArena::new(low_water),
            in_use: AtomicI32::new(0),
            holders: AtomicI32::new(0),
            pressure,
        }
    }

    pub fn with_default_low_water(
        pressure: Option<Arc<dyn Fn() -> MemoryPressure + Send + Sync>>,
    ) -> Self {
        Self::new(pressure, SLAB_POOL_LOW_WATER)
    }

    pub fn arena(&self) -> &SlabArena {
        &self.arena
    }

    pub fn acquire(&self) -> SlabBuf {
        let slab = self.arena.acquire();
        self.in_use.fetch_add(1, Ordering::AcqRel);
        slab
    }

    pub fn release(&self, slab: SlabBuf) {
        let pressure = self.pressure_level();
        self.arena.release(slab, pressure != MemoryPressure::None);
        self.in_use.fetch_sub(1, Ordering::AcqRel);
        if pressure == MemoryPressure::Critical {
            self.arena.purge();
        }
    }

    pub fn purge(&self) {
        self.arena.purge();
    }

    pub fn close(&self) {
        self.arena.close();
    }

    #[inline]
    pub fn in_use(&self) -> i32 {
        self.in_use.load(Ordering::Acquire)
    }

    #[inline]
    pub fn holders(&self) -> i32 {
        self.holders.load(Ordering::Acquire)
    }

    #[inline]
    pub fn pressure_level(&self) -> MemoryPressure {
        match &self.pressure {
            Some(cb) => cb(),
            None => MemoryPressure::None,
        }
    }

    /// Per-holder byte budget under memory pressure (`goSlabPool.shareBytes` parity).
    /// Returns `0` when `MemoryPressure::None` (no pressure cap).
    pub fn share_bytes(&self) -> u64 {
        let min_slabs = (SLAB_SHARE_MIN / (SLAB_SIZE as u64)) as i32;
        let share_slabs = match self.pressure_level() {
            MemoryPressure::None => return 0,
            MemoryPressure::Warning => {
                let in_use = self.in_use.load(Ordering::Acquire).max(0);
                let holders = self.holders.load(Ordering::Acquire).max(1);
                (in_use / holders).max(min_slabs)
            }
            MemoryPressure::Critical => min_slabs,
        };
        (share_slabs as u64) * (SLAB_SIZE as u64)
    }
}

impl Default for SlabPool {
    fn default() -> Self {
        Self::new(None, SLAB_POOL_LOW_WATER)
    }
}
