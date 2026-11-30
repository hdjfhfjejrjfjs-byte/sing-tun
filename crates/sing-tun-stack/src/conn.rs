//! `GoConn` (`TcpStreamConn` + lazy handshake + splice) and `GoListener`
//! (`stack_go_conn.go`, `stack_go_conn_options.go`, `stack_go_listen.go`, `stack_go_splice.go` parity).

use std::collections::VecDeque;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant};

use futures_io::{AsyncRead, AsyncWrite};
use parking_lot::{Condvar, Mutex};
use sing_tun_core::{CancelToken, CloseHandlerFunc, TcpStreamConn, TunError};

use crate::arena::{SlabHolder, SlabPool};
use crate::ring::{AtomicWaker, ReceiveRing, SendRing};

pub const KEEP_ALIVE_DEFAULT_IDLE: Duration = Duration::from_secs(300);
pub const KEEP_ALIVE_DEFAULT_INTERVAL: Duration = Duration::from_secs(75);
pub const KEEP_ALIVE_DEFAULT_COUNT: u8 = 9;
pub const LISTEN_BACKLOG: usize = 4096;

/// Connection handshake lifecycle phase (`goPhase*` parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ConnPhase {
    Judged = 0,
    Engaged = 1,
    Established = 2,
}

/// Linger behavior configured via [`GoConn::set_linger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LingerMode {
    /// Background graceful FIN close without blocking caller (`linger = -1` in Go).
    #[default]
    BackgroundGraceful,
    /// Immediate abortive `RST` (`linger = 0` in Go).
    AbortImmediate,
    /// Graceful FIN close blocking up to `Duration` for `FIN-ACK` (`linger > 0` in Go).
    WaitGraceful(Duration),
}

/// Control notifications sent from user-facing handles (`GoConn`, `GoListener`, `GoUdpConn`)
/// into `GoEngine`.
#[derive(Debug)]
pub enum EngineCommand {
    ConnEngage(u64),
    ConnTransmit(u64),
    ConnWindowUpdate(u64),
    ConnReadShut(u64),
    ConnClose {
        conn_id: u64,
        abort: bool,
        reset_on_data: bool,
    },
    ConnKeepaliveUpdate(u64),
    ListenerClose(SocketAddr),
    UdpSocketClose(SocketAddr),
    UdpSocketSend {
        local: SocketAddr,
        destination: SocketAddr,
        payload: Vec<u8>,
    },
    ResetNetwork,
    Shutdown,
}

/// Non-blocking channel into `GoEngine`'s event loop.
pub trait EngineNotify: Send + Sync {
    fn post_command(&self, cmd: EngineCommand);
    fn is_stack_cancelled(&self) -> bool;
}

#[derive(Debug)]
struct HandshakeState {
    phase: ConnPhase,
    dead: bool,
    err: Option<io::Error>,
}

#[derive(Debug)]
pub(crate) struct ConnOptionsState {
    pub nagle: bool,
    pub linger: LingerMode,
    pub keepalive_enabled: bool,
    pub keepalive_idle: Duration,
    pub keepalive_interval: Duration,
    pub keepalive_count: u8,
}

impl Default for ConnOptionsState {
    fn default() -> Self {
        Self {
            nagle: false,
            linger: LingerMode::BackgroundGraceful,
            keepalive_enabled: true,
            keepalive_idle: Duration::from_secs(2 * 3600 + 4 * 60),
            keepalive_interval: KEEP_ALIVE_DEFAULT_INTERVAL,
            keepalive_count: KEEP_ALIVE_DEFAULT_COUNT,
        }
    }
}

#[derive(Debug, Default)]
struct CloseState {
    user_closed: bool,
    write_shut: bool,
    read_shut: bool,
    fin_acked: bool,
    dead: bool,
    spliced: bool,
}

/// Shared state between `GoEngine` and user-facing [`GoConn`] handles.
pub struct ConnShared {
    pub conn_id: u64,
    /// Wire-perspective local address (`c.local` in Go).
    pub wire_local: SocketAddr,
    /// Wire-perspective peer address (`c.peer` in Go).
    pub wire_peer: SocketAddr,
    /// `true` for sockets created by `dial_tcp` / `listen_tcp`; `false` for intercepted TUN flows.
    pub is_socket: bool,
    pub receive_ring: ReceiveRing,
    pub send_ring: SendRing,
    pub slab_holder: Arc<SlabHolder>,
    handshake: Mutex<HandshakeState>,
    handshake_cv: Condvar,
    handshake_waker: AtomicWaker,
    close_state: Mutex<CloseState>,
    fin_acked_cv: Condvar,
    pub(crate) options: Mutex<ConnOptionsState>,
    notifier: Arc<dyn EngineNotify>,
    user_handles: AtomicUsize,
}

impl ConnShared {
    pub fn new(
        conn_id: u64,
        wire_local: SocketAddr,
        wire_peer: SocketAddr,
        is_socket: bool,
        initial_phase: ConnPhase,
        pool: Arc<SlabPool>,
        notifier: Arc<dyn EngineNotify>,
    ) -> Arc<Self> {
        let holder = Arc::new(SlabHolder::new());
        let receive_ring = ReceiveRing::new(Arc::clone(&pool), Arc::clone(&holder), 1);
        let send_ring = SendRing::new(pool, Arc::clone(&holder), 1);
        Arc::new(Self {
            conn_id,
            wire_local,
            wire_peer,
            is_socket,
            receive_ring,
            send_ring,
            slab_holder: holder,
            handshake: Mutex::new(HandshakeState {
                phase: initial_phase,
                dead: false,
                err: None,
            }),
            handshake_cv: Condvar::new(),
            handshake_waker: AtomicWaker::new(),
            close_state: Mutex::new(CloseState::default()),
            fin_acked_cv: Condvar::new(),
            options: Mutex::new(ConnOptionsState::default()),
            notifier,
            user_handles: AtomicUsize::new(0),
        })
    }

    pub fn set_phase(&self, phase: ConnPhase) {
        {
            let mut hs = self.handshake.lock();
            hs.phase = phase;
        }
        if phase == ConnPhase::Established {
            self.handshake_waker.wake();
            self.handshake_cv.notify_all();
        }
    }

    pub fn phase(&self) -> ConnPhase {
        self.handshake.lock().phase
    }

    pub fn mark_fin_acked(&self) {
        self.close_state.lock().fin_acked = true;
        self.fin_acked_cv.notify_all();
    }

    pub fn mark_dead(&self, err: Option<io::Error>, allow_drain: bool) {
        let err_for_hs = err
            .as_ref()
            .map(|e| io::Error::new(e.kind(), e.to_string()));
        let err_for_tx = err
            .as_ref()
            .map(|e| io::Error::new(e.kind(), e.to_string()));
        {
            let mut hs = self.handshake.lock();
            hs.dead = true;
            if hs.err.is_none() {
                hs.err = err_for_hs;
            }
        }
        {
            let mut cs = self.close_state.lock();
            cs.dead = true;
        }
        self.receive_ring.mark_dead(err, allow_drain);
        self.send_ring.mark_dead(err_for_tx);
        self.handshake_waker.wake();
        self.handshake_cv.notify_all();
        self.fin_acked_cv.notify_all();
    }

    pub fn await_handshake(
        &self,
        cancel: Option<&CancelToken>,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let mut engage_posted = false;
        loop {
            {
                let hs = self.handshake.lock();
                if let Some(err) = &hs.err {
                    return Err(io::Error::new(err.kind(), err.to_string()));
                }
                if hs.phase == ConnPhase::Established {
                    return Ok(());
                }
                if hs.dead {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                }
                if hs.phase == ConnPhase::Judged && !engage_posted {
                    engage_posted = true;
                    drop(hs);
                    self.notifier
                        .post_command(EngineCommand::ConnEngage(self.conn_id));
                    continue;
                }
            }
            if cancel.is_some_and(CancelToken::is_cancelled) || self.notifier.is_stack_cancelled() {
                let err = io::Error::new(io::ErrorKind::Interrupted, "go: handshake cancelled");
                self.fail_from_user(io::Error::new(err.kind(), err.to_string()));
                return Err(err);
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "handshake deadline exceeded",
                    ));
                }
            }
            let mut hs = self.handshake.lock();
            if hs.phase == ConnPhase::Established || hs.dead || hs.err.is_some() {
                continue;
            }
            let wait_slice = match deadline {
                Some(dl) => dl
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(25)),
                None => Duration::from_millis(25),
            };
            let _ = self.handshake_cv.wait_for(&mut hs, wait_slice);
        }
    }

    fn poll_handshake(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let hs = self.handshake.lock();
            if let Some(err) = &hs.err {
                return Poll::Ready(Err(io::Error::new(err.kind(), err.to_string())));
            }
            if hs.phase == ConnPhase::Established {
                return Poll::Ready(Ok(()));
            }
            if hs.dead {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")));
            }
            if hs.phase == ConnPhase::Judged {
                drop(hs);
                self.notifier
                    .post_command(EngineCommand::ConnEngage(self.conn_id));
            }
        }
        self.handshake_waker.register(cx.waker());
        let hs = self.handshake.lock();
        if let Some(err) = &hs.err {
            return Poll::Ready(Err(io::Error::new(err.kind(), err.to_string())));
        }
        if hs.phase == ConnPhase::Established {
            return Poll::Ready(Ok(()));
        }
        if hs.dead {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")));
        }
        Poll::Pending
    }

    pub fn fail_from_user(&self, err: io::Error) {
        {
            let mut hs = self.handshake.lock();
            if hs.err.is_none() {
                hs.err = Some(io::Error::new(err.kind(), err.to_string()));
            }
        }
        self.receive_ring
            .mark_dead(Some(io::Error::new(err.kind(), err.to_string())), false);
        self.send_ring.mark_dead(Some(err));
        self.notifier.post_command(EngineCommand::ConnClose {
            conn_id: self.conn_id,
            abort: true,
            reset_on_data: true,
        });
        self.handshake_waker.wake();
        self.handshake_cv.notify_all();
    }
}

/// Options for [`GoConn::splice`].
#[derive(Default)]
pub struct SpliceOptions {
    pub on_read_bytes: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    pub on_write_bytes: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    pub on_close: Option<CloseHandlerFunc>,
}

/// Userspace TCP stream connection (`GoConn` parity) implementing `Read`, `Write`,
/// `AsyncRead`, `AsyncWrite`, and [`TcpStreamConn`].
pub struct GoConn {
    shared: Arc<ConnShared>,
    read_deadline_cache: Mutex<Option<Instant>>,
    write_deadline_cache: Mutex<Option<Instant>>,
}

impl Clone for GoConn {
    fn clone(&self) -> Self {
        self.shared.user_handles.fetch_add(1, Ordering::AcqRel);
        let rd = *self.read_deadline_cache.lock();
        let wd = *self.write_deadline_cache.lock();
        Self {
            shared: Arc::clone(&self.shared),
            read_deadline_cache: Mutex::new(rd),
            write_deadline_cache: Mutex::new(wd),
        }
    }
}

impl Drop for GoConn {
    fn drop(&mut self) {
        if self.shared.user_handles.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _ = self.close_conn();
        }
    }
}

impl Unpin for GoConn {}

/// Write-half trait for [`GoConn::splice`] / [`GoConn::splice_split`] enabling TCP half-close
/// (`FIN` propagation) when the userspace upload stream reaches `EOF`.
pub trait SpliceWriteHalf: Write + Send + 'static {
    fn close_write_half(&mut self) -> io::Result<()> {
        self.flush()
    }
}

impl SpliceWriteHalf for GoConn {
    fn close_write_half(&mut self) -> io::Result<()> {
        self.close_write()
    }
}

impl SpliceWriteHalf for std::net::TcpStream {
    fn close_write_half(&mut self) -> io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }
}

impl SpliceWriteHalf for Box<dyn TcpStreamConn> {
    fn close_write_half(&mut self) -> io::Result<()> {
        self.close_write()
    }
}

impl GoConn {
    pub(crate) fn from_shared(shared: Arc<ConnShared>) -> Self {
        shared.user_handles.fetch_add(1, Ordering::AcqRel);
        Self {
            shared,
            read_deadline_cache: Mutex::new(None),
            write_deadline_cache: Mutex::new(None),
        }
    }

    pub fn conn_id(&self) -> u64 {
        self.shared.conn_id
    }

    /// Reports whether the 3-way handshake has not yet completed (`NeedHandshakeForRead` parity).
    pub fn need_handshake_for_read(&self) -> bool {
        self.shared.phase() != ConnPhase::Established
    }

    /// Reports whether the 3-way handshake has not yet completed (`NeedHandshakeForWrite` parity).
    pub fn need_handshake_for_write(&self) -> bool {
        self.shared.phase() != ConnPhase::Established
    }

    /// Engages a lazy passive connection (sending `SYN-ACK`) and waits for handshake completion
    /// (`HandshakeSuccess` parity).
    pub fn handshake_success(&self) -> io::Result<()> {
        self.shared.await_handshake(None, None)
    }

    /// Rejects/aborts a connection before or during handshake (`HandshakeFailure` parity).
    pub fn handshake_failure(&self, err: io::Error) -> io::Result<()> {
        {
            let mut cs = self.shared.close_state.lock();
            if cs.dead {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "already closed",
                ));
            }
            cs.user_closed = true;
            cs.write_shut = true;
            cs.read_shut = true;
        }
        self.shared.fail_from_user(err);
        Ok(())
    }

    pub fn set_read_buffer(&self, size: usize) -> io::Result<()> {
        self.shared.receive_ring.set_max_capacity(size);
        Ok(())
    }

    pub fn set_write_buffer(&self, size: usize) -> io::Result<()> {
        self.shared.send_ring.set_capacity(size);
        Ok(())
    }

    pub fn set_keep_alive_config(
        &self,
        enabled: bool,
        idle: Duration,
        interval: Duration,
        count: u8,
    ) -> io::Result<()> {
        {
            let mut opts = self.shared.options.lock();
            opts.keepalive_enabled = enabled;
            opts.keepalive_idle = if idle.is_zero() {
                KEEP_ALIVE_DEFAULT_IDLE
            } else {
                idle
            };
            opts.keepalive_interval = if interval.is_zero() {
                KEEP_ALIVE_DEFAULT_INTERVAL
            } else {
                interval
            };
            opts.keepalive_count = if count == 0 {
                KEEP_ALIVE_DEFAULT_COUNT
            } else {
                count.min(127)
            };
        }
        self.shared
            .notifier
            .post_command(EngineCommand::ConnKeepaliveUpdate(self.shared.conn_id));
        Ok(())
    }

    /// Bidirectionally splices this userspace `GoConn` with a clonable full-duplex `peer`
    /// (such as another [`GoConn`]) using zero-copy slab segments on upload and direct writes on download.
    pub fn splice<S>(&self, peer: S, options: SpliceOptions) -> io::Result<()>
    where
        S: Clone + Read + SpliceWriteHalf,
    {
        let peer_write = peer.clone();
        self.splice_split(peer, peer_write, options)
    }

    /// Bidirectionally splices this userspace `GoConn` with a [`std::net::TcpStream`].
    pub fn splice_tcp(&self, peer: std::net::TcpStream, options: SpliceOptions) -> io::Result<()> {
        let peer_write = peer.try_clone()?;
        self.splice_split(peer, peer_write, options)
    }

    /// Bidirectionally splices this userspace `GoConn` with split `peer_read` and `peer_write` halves.
    pub fn splice_split<R, W>(
        &self,
        mut peer_read: R,
        mut peer_write: W,
        mut options: SpliceOptions,
    ) -> io::Result<()>
    where
        R: Read + Send + 'static,
        W: SpliceWriteHalf,
    {
        self.handshake_success()?;
        {
            let mut cs = self.shared.close_state.lock();
            if cs.dead || cs.user_closed || cs.spliced {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "connection not eligible for splice",
                ));
            }
            cs.spliced = true;
        }

        struct SpliceBarrier {
            remaining: AtomicUsize,
            err: Mutex<Option<TunError>>,
            on_close: Mutex<Option<CloseHandlerFunc>>,
        }

        impl SpliceBarrier {
            fn record_error(&self, e: io::Error) {
                let mut g = self.err.lock();
                if g.is_none() {
                    *g = Some(TunError::Io(e));
                }
            }

            fn finish_half(&self, conn: &GoConn) {
                if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                    conn.shared.close_state.lock().spliced = false;
                    let _ = conn.close_conn();
                    if let Some(cb) = self.on_close.lock().take() {
                        cb(self.err.lock().take());
                    }
                }
            }
        }

        let barrier = Arc::new(SpliceBarrier {
            remaining: AtomicUsize::new(2),
            err: Mutex::new(None),
            on_close: Mutex::new(options.on_close.take()),
        });

        let conn_up = self.clone();
        let barrier_up = Arc::clone(&barrier);
        let on_read = options.on_read_bytes.take();
        thread::spawn(move || {
            let mut scratch = [0u8; 0];
            loop {
                let mut write_err: Option<io::Error> = None;
                let (copied, win_updated) =
                    conn_up
                        .shared
                        .receive_ring
                        .read_with_segments(64 << 10, |segs| {
                            let mut written = 0usize;
                            for seg in segs {
                                match peer_write.write_all(seg) {
                                    Ok(()) => written += seg.len(),
                                    Err(e) => {
                                        write_err = Some(e);
                                        break;
                                    }
                                }
                            }
                            written
                        });
                if win_updated {
                    conn_up
                        .shared
                        .notifier
                        .post_command(EngineCommand::ConnWindowUpdate(conn_up.shared.conn_id));
                }
                if copied > 0 {
                    if let Some(cb) = &on_read {
                        cb(copied);
                    }
                }
                if let Some(e) = write_err {
                    barrier_up.record_error(e);
                    let _ = conn_up.close_read();
                    break;
                }
                if copied > 0 {
                    continue;
                }
                match conn_up.shared.receive_ring.read_blocking(&mut scratch) {
                    Ok((0, _)) => {
                        let (_, _, _, _, fin) = conn_up.shared.receive_ring.snapshot_window();
                        if fin || conn_up.shared.close_state.lock().dead {
                            let _ = peer_write.flush();
                            let _ = peer_write.close_write_half();
                            break;
                        }
                    }
                    Err(e) => {
                        barrier_up.record_error(e);
                        break;
                    }
                    _ => {}
                }
            }
            barrier_up.finish_half(&conn_up);
        });

        let conn_down = self.clone();
        let barrier_down = barrier;
        let on_write = options.on_write_bytes.take();
        thread::spawn(move || {
            let mut down_buf = vec![0u8; 64 << 10];
            let mut conn_writer: &GoConn = &conn_down;
            loop {
                match peer_read.read(&mut down_buf) {
                    Ok(0) => {
                        let _ = conn_down.close_write();
                        break;
                    }
                    Ok(n) => {
                        if let Some(cb) = &on_write {
                            cb(n);
                        }
                        if let Err(e) = conn_writer.write_all(&down_buf[..n]) {
                            barrier_down.record_error(e);
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        barrier_down.record_error(e);
                        let _ = conn_down.close_write();
                        break;
                    }
                }
            }
            barrier_down.finish_half(&conn_down);
        });

        Ok(())
    }
}

impl Read for GoConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }

    fn read_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        let dl = *self.read_deadline_cache.lock();
        self.shared.await_handshake(None, dl)?;
        let (n, win_up) = self.shared.receive_ring.read_vectored_blocking(bufs)?;
        if win_up {
            self.shared
                .notifier
                .post_command(EngineCommand::ConnWindowUpdate(self.shared.conn_id));
        }
        Ok(n)
    }
}

impl Read for &GoConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let dl = *self.read_deadline_cache.lock();
        self.shared.await_handshake(None, dl)?;
        if buf.is_empty() {
            return Ok(0);
        }
        let (n, win_up) = self.shared.receive_ring.read_blocking(buf)?;
        if win_up {
            self.shared
                .notifier
                .post_command(EngineCommand::ConnWindowUpdate(self.shared.conn_id));
        }
        Ok(n)
    }
}

impl Write for GoConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let dl = *self.write_deadline_cache.lock();
        self.shared.await_handshake(None, dl)?;
        let conn_id = self.shared.conn_id;
        let notifier = &self.shared.notifier;
        self.shared.send_ring.write_vectored_blocking(bufs, || {
            notifier.post_command(EngineCommand::ConnTransmit(conn_id));
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for &GoConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let dl = *self.write_deadline_cache.lock();
        self.shared.await_handshake(None, dl)?;
        let conn_id = self.shared.conn_id;
        let notifier = &self.shared.notifier;
        self.shared.send_ring.write_blocking(buf, || {
            notifier.post_command(EngineCommand::ConnTransmit(conn_id));
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl AsyncRead for GoConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match self.shared.poll_handshake(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.shared.receive_ring.poll_read(cx, buf) {
            Poll::Ready(Ok((n, win_up))) => {
                if win_up {
                    self.shared
                        .notifier
                        .post_command(EngineCommand::ConnWindowUpdate(self.shared.conn_id));
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for GoConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.shared.poll_handshake(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let conn_id = self.shared.conn_id;
        let notifier = &self.shared.notifier;
        self.shared.send_ring.poll_write(cx, buf, || {
            notifier.post_command(EngineCommand::ConnTransmit(conn_id));
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.close_conn())
    }
}

impl TcpStreamConn for GoConn {
    fn local_addr(&self) -> SocketAddr {
        if self.shared.is_socket {
            self.shared.wire_local
        } else {
            self.shared.wire_peer
        }
    }

    fn remote_addr(&self) -> SocketAddr {
        if self.shared.is_socket {
            self.shared.wire_peer
        } else {
            self.shared.wire_local
        }
    }

    fn set_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.set_read_deadline(deadline)?;
        self.set_write_deadline(deadline)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        *self.read_deadline_cache.lock() = deadline;
        self.shared.receive_ring.set_deadline(deadline);
        self.shared.handshake_cv.notify_all();
        Ok(())
    }

    fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        *self.write_deadline_cache.lock() = deadline;
        self.shared.send_ring.set_deadline(deadline);
        self.shared.handshake_cv.notify_all();
        Ok(())
    }

    fn set_no_delay(&self, no_delay: bool) -> io::Result<()> {
        self.shared.options.lock().nagle = !no_delay;
        Ok(())
    }

    fn set_keep_alive(&self, keep_alive: Option<Duration>) -> io::Result<()> {
        {
            let mut opts = self.shared.options.lock();
            match keep_alive {
                Some(d) => {
                    opts.keepalive_enabled = true;
                    opts.keepalive_idle = if d.is_zero() {
                        KEEP_ALIVE_DEFAULT_IDLE
                    } else {
                        d
                    };
                }
                None => {
                    opts.keepalive_enabled = false;
                }
            }
        }
        self.shared
            .notifier
            .post_command(EngineCommand::ConnKeepaliveUpdate(self.shared.conn_id));
        Ok(())
    }

    fn set_linger(&self, linger: Option<Duration>) -> io::Result<()> {
        let mut opts = self.shared.options.lock();
        opts.linger = match linger {
            None => LingerMode::BackgroundGraceful,
            Some(d) if d.is_zero() => LingerMode::AbortImmediate,
            Some(d) => LingerMode::WaitGraceful(d),
        };
        Ok(())
    }

    fn close_read(&self) -> io::Result<()> {
        {
            let mut cs = self.shared.close_state.lock();
            if cs.dead || cs.read_shut {
                return Ok(());
            }
            cs.read_shut = true;
        }
        self.shared.receive_ring.close_read(false);
        self.shared
            .notifier
            .post_command(EngineCommand::ConnReadShut(self.shared.conn_id));
        Ok(())
    }

    fn close_write(&self) -> io::Result<()> {
        {
            let mut cs = self.shared.close_state.lock();
            if cs.dead || cs.write_shut {
                return Ok(());
            }
            cs.write_shut = true;
        }
        self.shared.send_ring.close_write();
        self.shared.notifier.post_command(EngineCommand::ConnClose {
            conn_id: self.shared.conn_id,
            abort: false,
            reset_on_data: false,
        });
        Ok(())
    }

    fn close_conn(&self) -> io::Result<()> {
        let linger = self.shared.options.lock().linger;
        let unread = self.shared.receive_ring.unread_bytes();
        let phase = self.shared.phase();

        let graceful = {
            let mut cs = self.shared.close_state.lock();
            if cs.user_closed {
                return Ok(());
            }
            cs.user_closed = true;
            cs.write_shut = true;
            cs.read_shut = true;
            !cs.dead
                && linger != LingerMode::AbortImmediate
                && phase == ConnPhase::Established
                && !cs.spliced
                && unread == 0
        };

        self.shared.receive_ring.mark_user_closed();
        self.shared.send_ring.close_write();

        if graceful {
            self.shared
                .notifier
                .post_command(EngineCommand::ConnReadShut(self.shared.conn_id));
            self.shared.notifier.post_command(EngineCommand::ConnClose {
                conn_id: self.shared.conn_id,
                abort: false,
                // Hiddify `73b1d97` / `h_stack_go_close.go` parity:
                // Application has closed this connection; any subsequent data from the peer
                // triggers an immediate TCP RST at the peer's acknowledged sequence number!
                reset_on_data: true,
            });
            if let LingerMode::WaitGraceful(wait_dur) = linger {
                let deadline = Instant::now() + wait_dur;
                let mut cs = self.shared.close_state.lock();
                while !cs.fin_acked && !cs.dead && Instant::now() < deadline {
                    let _ = self.shared.fin_acked_cv.wait_until(&mut cs, deadline);
                }
            }
        } else {
            self.shared.notifier.post_command(EngineCommand::ConnClose {
                conn_id: self.shared.conn_id,
                abort: true,
                reset_on_data: true,
            });
        }
        Ok(())
    }
}

// ============================================================================
// GoListener (`stack_go_listen.go` parity)
// ============================================================================

struct ListenerInner {
    pending: VecDeque<GoConn>,
    reserved_backlog: usize,
    closed: bool,
    deadline: Option<Instant>,
}

pub(crate) struct ListenerShared {
    pub local: SocketAddr,
    inner: Mutex<ListenerInner>,
    cv: Condvar,
    notifier: Arc<dyn EngineNotify>,
}

impl ListenerShared {
    pub fn new(local: SocketAddr, notifier: Arc<dyn EngineNotify>) -> Arc<Self> {
        Arc::new(Self {
            local,
            inner: Mutex::new(ListenerInner {
                pending: VecDeque::new(),
                reserved_backlog: 0,
                closed: false,
                deadline: None,
            }),
            cv: Condvar::new(),
            notifier,
        })
    }

    pub fn reserve(&self) -> bool {
        let mut g = self.inner.lock();
        if g.closed || g.reserved_backlog >= LISTEN_BACKLOG {
            return false;
        }
        g.reserved_backlog += 1;
        true
    }

    pub fn abandon(&self) {
        let mut g = self.inner.lock();
        g.reserved_backlog = g.reserved_backlog.saturating_sub(1);
    }

    pub fn deliver(&self, conn: GoConn) {
        let reject_conn = {
            let mut g = self.inner.lock();
            if g.closed {
                g.reserved_backlog = g.reserved_backlog.saturating_sub(1);
                Some(conn)
            } else {
                g.pending.push_back(conn);
                None
            }
        };
        if let Some(c) = reject_conn {
            let _ = c.handshake_failure(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
        } else {
            self.cv.notify_one();
        }
    }

    pub fn close_and_drain(&self) -> Vec<GoConn> {
        let drained = {
            let mut g = self.inner.lock();
            g.closed = true;
            let count = g.pending.len();
            g.reserved_backlog = g.reserved_backlog.saturating_sub(count);
            g.pending.drain(..).collect::<Vec<_>>()
        };
        self.cv.notify_all();
        drained
    }
}

/// Userspace TCP listener bound inside `GoStack` (`GoListener` parity).
pub struct GoListener {
    shared: Arc<ListenerShared>,
    closed_flag: AtomicBool,
}

impl GoListener {
    pub(crate) fn new(shared: Arc<ListenerShared>) -> Self {
        Self {
            shared,
            closed_flag: AtomicBool::new(false),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.shared.local
    }

    pub fn set_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.shared.inner.lock().deadline = deadline;
        self.shared.cv.notify_all();
        Ok(())
    }

    pub fn accept_tcp(&self) -> io::Result<GoConn> {
        loop {
            let mut g = self.shared.inner.lock();
            if let Some(conn) = g.pending.pop_front() {
                g.reserved_backlog = g.reserved_backlog.saturating_sub(1);
                return Ok(conn);
            }
            if g.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "listener closed"));
            }
            if let Some(dl) = g.deadline {
                if Instant::now() >= dl {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "accept deadline exceeded",
                    ));
                }
                let res = self.shared.cv.wait_until(&mut g, dl);
                if res.timed_out() && g.pending.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "accept deadline exceeded",
                    ));
                }
            } else {
                self.shared.cv.wait(&mut g);
            }
        }
    }

    pub fn close(&self) -> io::Result<()> {
        if !self.closed_flag.swap(true, Ordering::AcqRel) {
            let drained = self.shared.close_and_drain();
            for conn in drained {
                let _ = conn.handshake_failure(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            self.shared
                .notifier
                .post_command(EngineCommand::ListenerClose(self.shared.local));
        }
        Ok(())
    }
}

impl Drop for GoListener {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
