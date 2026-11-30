//! Platform capacity and buffer tuning profiles (`stack_go_profile_*.go` parity).

#[cfg(target_os = "ios")]
mod inner {
    use std::time::Duration;

    pub const RECEIVE_CAPACITY_BASE: u64 = 32 << 10;
    pub const RECEIVE_CAPACITY_MAX: u64 = 256 << 10;
    pub const TRANSMIT_CAPACITY_MAX: u64 = 512 << 10;
    pub const ENGINE_BURST_BYTES: usize = 256 << 10;
    pub const FLOW_CAPACITY: usize = 1024;
    pub const RECEIVE_BATCH_MIN: usize = 4;
    pub const READ_BATCH: usize = 32;
    pub const READ_BUFFER_IDLE: Duration = Duration::from_millis(250);
    pub const DESCRIPTOR_RING_CAPACITY: usize = 512;
    pub const REASSEMBLY_ENTRIES: usize = 4;
    pub const SLAB_POOL_LOW_WATER: usize = 8;
    pub const UDP_NAT_DEFAULT_MAX: usize = 4096;
}

#[cfg(not(target_os = "ios"))]
mod inner {
    use std::time::Duration;

    pub const RECEIVE_CAPACITY_BASE: u64 = 64 << 10;
    pub const RECEIVE_CAPACITY_MAX: u64 = 4 << 20;
    pub const TRANSMIT_CAPACITY_MAX: u64 = 2 << 20;
    pub const ENGINE_BURST_BYTES: usize = 1 << 20;
    pub const FLOW_CAPACITY: usize = 16384;
    pub const RECEIVE_BATCH_MIN: usize = 8;
    pub const READ_BATCH: usize = 64;
    pub const READ_BUFFER_IDLE: Duration = Duration::from_secs(1);
    pub const DESCRIPTOR_RING_CAPACITY: usize = 2048;
    pub const REASSEMBLY_ENTRIES: usize = 8;
    pub const SLAB_POOL_LOW_WATER: usize = 128;
    pub const UDP_NAT_DEFAULT_MAX: usize = 16384;
}

pub use inner::*;
