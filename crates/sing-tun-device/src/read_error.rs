//! Recoverable TUN read error classification and exponential backoff (`tun_read_error.go`).

use std::io;
use std::thread;
use std::time::Duration;

use sing_tun_core::TunError;

const INITIAL_RETRY_DELAY: Duration = Duration::from_millis(5);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Returns `true` if `err` represents a transient/recoverable TUN read error
/// (`EAGAIN` / `WouldBlock`, `EINTR` / `Interrupted`, `ENOMEM`, `ENOBUFS`),
/// mirroring `IsRecoverableReadError` in `tun_read_error.go`.
pub fn is_recoverable_read_error(err: &TunError) -> bool {
    match err {
        TunError::Io(io_err) => is_recoverable_io_error(io_err),
        _ => false,
    }
}

/// Returns `true` if an [`io::Error`] is a recoverable TUN read error.
pub fn is_recoverable_io_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::OutOfMemory
    ) {
        return true;
    }
    match err.raw_os_error() {
        Some(code) => is_recoverable_errno(code),
        None => false,
    }
}

#[cfg(unix)]
fn is_recoverable_errno(code: i32) -> bool {
    matches!(
        code,
        libc::EAGAIN | libc::EINTR | libc::ENOMEM | libc::ENOBUFS
    )
}

#[cfg(windows)]
fn is_recoverable_errno(code: i32) -> bool {
    // WSAEWOULDBLOCK (10035), WSAEINTR (10004), WSAENOBUFS (10055), ERROR_NOT_ENOUGH_MEMORY (8)
    matches!(code, 8 | 10004 | 10035 | 10055)
}

#[cfg(not(any(unix, windows)))]
fn is_recoverable_errno(_code: i32) -> bool {
    false
}

/// Exponential backoff helper for transient TUN read errors (`tun_read_error.go:ReadRetry`).
///
/// Starts at `5ms` and doubles on each call up to `1s` until [`Self::reset`] is called.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadRetry {
    delay: Duration,
}

impl ReadRetry {
    pub const fn new() -> Self {
        Self {
            delay: Duration::ZERO,
        }
    }

    /// Computes and advances to the next backoff delay without sleeping.
    pub fn next_delay(&mut self) -> Duration {
        if self.delay.is_zero() {
            self.delay = INITIAL_RETRY_DELAY;
        } else {
            self.delay = (self.delay.saturating_mul(2)).min(MAX_RETRY_DELAY);
        }
        self.delay
    }

    /// Advances the backoff delay and sleeps for that duration (`ReadRetry.Wait`).
    pub fn wait(&mut self) {
        let d = self.next_delay();
        thread::sleep(d);
    }

    /// Resets the backoff delay back to zero (`ReadRetry.Reset`).
    pub fn reset(&mut self) {
        self.delay = Duration::ZERO;
    }

    /// Current delay (`Duration::ZERO` when reset).
    pub const fn current_delay(&self) -> Duration {
        self.delay
    }
}
