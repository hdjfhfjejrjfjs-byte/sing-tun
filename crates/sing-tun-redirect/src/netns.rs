//! Linux network namespace (`setns` / `/run/netns/<name>`) helpers and interface finder wrapper
//! (`netns_linux.go` and `netns_other.go` 1:1 port).

use std::sync::Arc;

use sing_tun_core::{InterfaceFinder, NetInterface, Result, TunError};

/// Resolves a network namespace name or path (`"foo"` -> `"/run/netns/foo"`, `"/proc/..."` -> unchanged).
pub fn resolve_netns_path(name_or_path: &str) -> String {
    if name_or_path.is_empty() {
        String::new()
    } else if name_or_path.starts_with('/') {
        name_or_path.to_string()
    } else {
        format!("/run/netns/{name_or_path}")
    }
}

/// Network namespace controller (`NetNs`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetNs {
    name_or_path: String,
}

impl NetNs {
    pub fn new(name_or_path: impl Into<String>) -> Self {
        Self {
            name_or_path: name_or_path.into(),
        }
    }

    pub fn name_or_path(&self) -> &str {
        &self.name_or_path
    }

    pub fn is_empty(&self) -> bool {
        self.name_or_path.is_empty()
    }

    pub fn resolved_path(&self) -> String {
        resolve_netns_path(&self.name_or_path)
    }

    pub fn switch_current_thread(&self) -> Result<()> {
        switch_netns(&self.name_or_path)
    }

    pub fn run<T, F>(&self, block: F) -> Result<T>
    where
        T: Send,
        F: FnOnce() -> Result<T> + Send,
    {
        exec_in_netns(&self.name_or_path, block)
    }
}

/// Switches the calling OS thread into the target network namespace via `setns(fd, CLONE_NEWNET)`.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
pub fn switch_netns(name_or_path: &str) -> Result<()> {
    use std::ffi::CString;
    use std::io;

    if name_or_path.is_empty() {
        return Ok(());
    }
    let path = resolve_netns_path(name_or_path);
    let c_path = CString::new(path.as_bytes())
        .map_err(|_| TunError::invalid(format!("invalid netns path: {name_or_path}")))?;

    // SAFETY: `c_path` is a valid NUL-terminated C string.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(TunError::other(format!(
            "open netns {name_or_path}: {}",
            io::Error::last_os_error()
        )));
    }
    struct CloseGuard(i32);
    impl Drop for CloseGuard {
        fn drop(&mut self) {
            // SAFETY: `fd` was returned by `libc::open`.
            unsafe { libc::close(self.0) };
        }
    }
    let _guard = CloseGuard(fd);

    // SAFETY: `fd` is a valid open netns file descriptor; `CLONE_NEWNET` switches network namespace.
    let rc = unsafe { libc::setns(fd, libc::CLONE_NEWNET) };
    if rc != 0 {
        return Err(TunError::other(format!(
            "set netns to {name_or_path}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn switch_netns(name_or_path: &str) -> Result<()> {
    if name_or_path.is_empty() {
        return Ok(());
    }
    Err(TunError::Unsupported(
        "network namespace switching is only supported on Linux",
    ))
}

/// Executes `block` inside `name_or_path` on a dedicated scoped OS thread so the caller thread's
/// network namespace is never mutated (`execInNetworkNamespace` in `netns_linux.go`).
pub fn exec_in_netns<T, F>(name_or_path: &str, block: F) -> Result<T>
where
    T: Send,
    F: FnOnce() -> Result<T> + Send,
{
    if name_or_path.is_empty() {
        return block();
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::thread::scope(|s| {
            let handle = s.spawn(move || {
                switch_netns(name_or_path)?;
                block()
            });
            handle
                .join()
                .map_err(|_| TunError::other("netns worker thread panicked"))?
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = block;
        Err(TunError::Unsupported(
            "network namespace execution is only supported on Linux",
        ))
    }
}

/// `InterfaceFinder` wrapper executing lookups inside a target network namespace
/// (`networkNamespaceInterfaceFinder` in `netns_linux.go`).
pub struct NetNsInterfaceFinder {
    inner: Arc<dyn InterfaceFinder>,
    net_ns: String,
}

impl NetNsInterfaceFinder {
    pub fn new(inner: Arc<dyn InterfaceFinder>, net_ns: impl Into<String>) -> Self {
        Self {
            inner,
            net_ns: net_ns.into(),
        }
    }
}

impl InterfaceFinder for NetNsInterfaceFinder {
    fn update(&self) -> Result<()> {
        let inner = Arc::clone(&self.inner);
        exec_in_netns(&self.net_ns, move || inner.update())
    }

    fn interfaces(&self) -> Result<Vec<NetInterface>> {
        let inner = Arc::clone(&self.inner);
        exec_in_netns(&self.net_ns, move || inner.interfaces())
    }
}
