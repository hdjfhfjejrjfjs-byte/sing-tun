//! Shared wakeup pipe, burst coalescer, and resettable delay scheduler.

use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};

/// Non-blocking self-pipe (`stopfd`) used on Unix to unblock `poll()` cleanly on `close()`.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) struct WakeupPipe {
    read_fd: libc::c_int,
    write_fd: libc::c_int,
}

#[cfg(unix)]
#[allow(unsafe_code)]
impl WakeupPipe {
    pub(crate) fn new() -> std::io::Result<Self> {
        let mut fds = [-1i32; 2];
        // SAFETY: `fds` is a valid 2-element `c_int` array.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let pipe = Self {
            read_fd: fds[0],
            write_fd: fds[1],
        };
        set_cloexec_nonblock(pipe.read_fd)?;
        set_cloexec_nonblock(pipe.write_fd)?;
        Ok(pipe)
    }

    #[inline]
    pub(crate) fn read_fd(&self) -> libc::c_int {
        self.read_fd
    }

    pub(crate) fn wake(&self) {
        let byte = [1u8];
        // SAFETY: `write_fd` is a valid open non-blocking pipe descriptor.
        let _ = unsafe { libc::write(self.write_fd, byte.as_ptr().cast(), 1) };
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
impl Drop for WakeupPipe {
    fn drop(&mut self) {
        if self.read_fd >= 0 {
            // SAFETY: owned file descriptor.
            unsafe {
                libc::close(self.read_fd);
            }
            self.read_fd = -1;
        }
        if self.write_fd >= 0 {
            // SAFETY: owned file descriptor.
            unsafe {
                libc::close(self.write_fd);
            }
            self.write_fd = -1;
        }
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn set_cloexec_nonblock(fd: libc::c_int) -> std::io::Result<()> {
    // SAFETY: `fcntl` on valid `fd`.
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: setting `FD_CLOEXEC` on valid `fd`.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fcntl` on valid `fd`.
    let fl_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl_flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: setting `O_NONBLOCK` on valid `fd`.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Wait on `(target_fd, wakeup_fd)` via `libc::poll`.
/// Returns `Ok(true)` if `target_fd` has events/HUP/ERR, `Ok(false)` if `wakeup_fd` fired.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn poll_with_wakeup(
    target_fd: libc::c_int,
    wakeup_fd: libc::c_int,
) -> std::io::Result<bool> {
    let mut poll_fds = [
        libc::pollfd {
            fd: target_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wakeup_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        // SAFETY: `poll_fds` is a valid 2-element slice on stack.
        let rc = unsafe { libc::poll(poll_fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if poll_fds[1].revents != 0 {
            return Ok(false);
        }
        if poll_fds[0].revents != 0 {
            return Ok(true);
        }
    }
}

#[derive(Default)]
struct CoalescerState {
    signaled: bool,
    closed: bool,
}

struct CoalescerShared {
    mutex: Mutex<CoalescerState>,
    condvar: Condvar,
}

/// Leading-edge + trailing-burst coalescer mirroring `monitor_linux.go:loopUpdate(minDuration)`.
///
/// - Emits immediately on the first notification when idle.
/// - Coalesces any additional notifications arriving within `min_duration` into at most one
///   trailing emission at the end of the cooldown window.
/// - `close()` wakes the worker immediately without waiting for `min_duration`.
pub(crate) struct BurstCoalescer {
    shared: Arc<CoalescerShared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl BurstCoalescer {
    pub(crate) fn new<F>(min_duration: Duration, callback: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        let shared = Arc::new(CoalescerShared {
            mutex: Mutex::new(CoalescerState::default()),
            condvar: Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("sing-tun-coalescer".into())
            .spawn(move || Self::run_loop(worker_shared, min_duration, callback))
            .expect("spawn sing-tun-coalescer thread");
        Self {
            shared,
            worker: Mutex::new(Some(handle)),
        }
    }

    pub(crate) fn notify(&self) {
        let mut state = self.shared.mutex.lock();
        if state.closed {
            return;
        }
        state.signaled = true;
        self.shared.condvar.notify_one();
    }

    pub(crate) fn close(&self) {
        {
            let mut state = self.shared.mutex.lock();
            state.closed = true;
            self.shared.condvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().take() {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }

    fn run_loop<F>(shared: Arc<CoalescerShared>, min_duration: Duration, callback: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        let mut cooldown_until: Option<Instant> = None;
        let mut pending = false;

        loop {
            let should_emit = {
                let mut state = shared.mutex.lock();
                loop {
                    if state.closed {
                        return;
                    }
                    if let Some(deadline) = cooldown_until {
                        if state.signaled {
                            state.signaled = false;
                            pending = true;
                        }
                        let now = Instant::now();
                        if now >= deadline {
                            if pending {
                                pending = false;
                                cooldown_until = Some(now + min_duration);
                                break true;
                            } else {
                                cooldown_until = None;
                                continue;
                            }
                        }
                        shared.condvar.wait_until(&mut state, deadline);
                    } else {
                        if state.signaled {
                            state.signaled = false;
                            pending = false;
                            if !min_duration.is_zero() {
                                cooldown_until = Some(Instant::now() + min_duration);
                            }
                            break true;
                        }
                        shared.condvar.wait(&mut state);
                    }
                }
            };

            if should_emit {
                callback();
            }
        }
    }
}

impl Drop for BurstCoalescer {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Default)]
struct DelayState {
    deadline: Option<Instant>,
    closed: bool,
}

struct DelayShared {
    mutex: Mutex<DelayState>,
    condvar: Condvar,
}

/// Resettable delayed callback timer mirroring Go's `time.AfterFunc` + `Timer.Reset`
/// in `monitor_shared.go:delayCheckUpdate`.
pub(crate) struct DelayScheduler {
    shared: Arc<DelayShared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl DelayScheduler {
    pub(crate) fn new<F>(callback: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        let shared = Arc::new(DelayShared {
            mutex: Mutex::new(DelayState::default()),
            condvar: Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("sing-tun-delay-timer".into())
            .spawn(move || Self::run_loop(worker_shared, callback))
            .expect("spawn sing-tun-delay-timer thread");
        Self {
            shared,
            worker: Mutex::new(Some(handle)),
        }
    }

    pub(crate) fn reset(&self, delay: Duration) {
        let mut state = self.shared.mutex.lock();
        if state.closed {
            return;
        }
        state.deadline = Some(Instant::now() + delay);
        self.shared.condvar.notify_one();
    }

    pub(crate) fn close(&self) {
        {
            let mut state = self.shared.mutex.lock();
            state.closed = true;
            state.deadline = None;
            self.shared.condvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().take() {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }

    fn run_loop<F>(shared: Arc<DelayShared>, callback: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        loop {
            {
                let mut state = shared.mutex.lock();
                loop {
                    if state.closed {
                        return;
                    }
                    match state.deadline {
                        Some(deadline) => {
                            if Instant::now() >= deadline {
                                state.deadline = None;
                                break;
                            }
                            shared.condvar.wait_until(&mut state, deadline);
                        }
                        None => {
                            shared.condvar.wait(&mut state);
                        }
                    }
                }
            }
            callback();
        }
    }
}

impl Drop for DelayScheduler {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn test_burst_coalescer_overrun_and_recovery() {
        let count = Arc::new(AtomicUsize::new(0));
        let count_cb = Arc::clone(&count);
        let coalescer = BurstCoalescer::new(Duration::from_millis(120), move || {
            count_cb.fetch_add(1, Ordering::SeqCst);
        });

        // Simulate a 4096-event receive overrun burst (`monitor_linux_test.go` parity).
        for _ in 0..4096 {
            coalescer.notify();
        }

        // Wait past cooldown so both leading and trailing coalesced notifications fire.
        thread::sleep(Duration::from_millis(260));
        let burst_total = count.load(Ordering::SeqCst);
        assert!(
            (1..=2).contains(&burst_total),
            "4096-event burst should coalesce into 1..=2 callbacks, got {burst_total}"
        );

        // Verify no further spurious callbacks while idle.
        thread::sleep(Duration::from_millis(100));
        assert_eq!(count.load(Ordering::SeqCst), burst_total);

        // Verify a fresh event after cooldown fires immediately again.
        coalescer.notify();
        thread::sleep(Duration::from_millis(40));
        assert_eq!(count.load(Ordering::SeqCst), burst_total + 1);

        // Verify `close()` returns promptly even during active cooldown.
        let start = Instant::now();
        coalescer.close();
        assert!(start.elapsed() < Duration::from_millis(80));
    }

    #[test]
    fn test_delay_scheduler_debounce_and_cancel() {
        let fired = Arc::new(AtomicUsize::new(0));
        let fired_cb = Arc::clone(&fired);
        let scheduler = DelayScheduler::new(move || {
            fired_cb.fetch_add(1, Ordering::SeqCst);
        });

        for _ in 0..5 {
            scheduler.reset(Duration::from_millis(90));
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(fired.load(Ordering::SeqCst), 0);

        thread::sleep(Duration::from_millis(150));
        assert_eq!(fired.load(Ordering::SeqCst), 1);

        // Schedule and immediately close before deadline -> must not fire.
        scheduler.reset(Duration::from_secs(5));
        let start = Instant::now();
        scheduler.close();
        assert!(start.elapsed() < Duration::from_millis(80));
        assert_eq!(fired.load(Ordering::SeqCst), 1);
    }
}
