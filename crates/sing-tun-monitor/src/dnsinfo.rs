//! System DNS configuration discovery and change watching (`dnsinfo` package parity).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use sing_tun_core::{default_logger, Logger, Result};

/// Default DNS UDP/TCP port.
pub const DEFAULT_DNS_PORT: u16 = 53;

/// Single DNS resolver entry mirroring `dnsinfo.Resolver`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Resolver {
    pub interface_index: u32,
    pub domain: String,
    pub servers: Vec<SocketAddr>,
    pub search: Vec<String>,
    pub timeout: Duration,
}

/// System DNS configuration mirroring `dnsinfo.Configuration`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Configuration {
    pub resolvers: Vec<Resolver>,
    pub scoped_resolvers: Vec<Resolver>,
}

impl Configuration {
    /// Selects the active DNS resolver for `interface_index`, matching `dnsinfo.go:Configuration.Select` 1:1.
    ///
    /// 1. When `interface_index != 0`, looks for the first `scoped_resolvers` entry with matching
    ///    `interface_index` and non-empty `servers`.
    /// 2. Falls back to the first `resolvers` entry with `domain.is_empty()` and non-empty `servers`.
    pub fn select(&self, interface_index: u32) -> Option<Resolver> {
        if interface_index != 0 {
            if let Some(scoped) = self
                .scoped_resolvers
                .iter()
                .find(|it| it.interface_index == interface_index && !it.servers.is_empty())
            {
                return Some(scoped.clone());
            }
        }
        self.resolvers
            .iter()
            .find(|it| it.domain.is_empty() && !it.servers.is_empty())
            .cloned()
    }
}

/// Reads a snapshot of the current system DNS configuration.
pub fn copy() -> Result<Configuration> {
    #[cfg(target_os = "macos")]
    {
        if let Some(cfg) = copy_macos_scutil() {
            if !cfg.resolvers.is_empty() || !cfg.scoped_resolvers.is_empty() {
                return Ok(cfg);
            }
        }
        copy_unix_resolv_conf()
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        copy_unix_resolv_conf()
    }

    #[cfg(not(unix))]
    {
        Ok(Configuration::default())
    }
}

#[cfg(target_os = "macos")]
fn copy_macos_scutil() -> Option<Configuration> {
    use std::process::Command;

    let output = Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .output()
        .or_else(|_| Command::new("scutil").arg("--dns").output())
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Some(parse_scutil_dns(&text))
}

#[cfg(unix)]
fn copy_unix_resolv_conf() -> Result<Configuration> {
    for path in ["/etc/resolv.conf", "/system/etc/resolv.conf"] {
        match std::fs::read_to_string(path) {
            Ok(contents) => return Ok(parse_resolv_conf(&contents)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(Configuration::default())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScutilSection {
    None,
    Default,
    Scoped,
    Ignored,
}

#[derive(Default)]
struct RawScutilResolver {
    if_index: u32,
    if_name: String,
    domain: String,
    port: u16,
    raw_servers: Vec<String>,
    search: Vec<String>,
    timeout: Duration,
}

impl RawScutilResolver {
    fn into_resolver(self) -> Resolver {
        let fallback_port = if self.port == 0 {
            DEFAULT_DNS_PORT
        } else {
            self.port
        };
        let servers = self
            .raw_servers
            .iter()
            .filter_map(|raw| {
                parse_nameserver_addr(raw, fallback_port, self.if_index, &self.if_name)
            })
            .collect();
        Resolver {
            interface_index: self.if_index,
            domain: self.domain,
            servers,
            search: self.search,
            timeout: self.timeout,
        }
    }
}

/// Pure parser for macOS `scutil --dns` output, preserving both global (`DNS configuration`)
/// and interface-scoped (`DNS configuration (for scoped queries)`) resolver tables.
pub fn parse_scutil_dns(output: &str) -> Configuration {
    let mut config = Configuration::default();
    let mut section = ScutilSection::None;
    let mut current: Option<RawScutilResolver> = None;

    let flush =
        |cfg: &mut Configuration, sec: ScutilSection, cur: &mut Option<RawScutilResolver>| {
            if let Some(raw) = cur.take() {
                let resolver = raw.into_resolver();
                match sec {
                    ScutilSection::Default => cfg.resolvers.push(resolver),
                    ScutilSection::Scoped => cfg.scoped_resolvers.push(resolver),
                    ScutilSection::None | ScutilSection::Ignored => {}
                }
            }
        };

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "DNS configuration" {
            flush(&mut config, section, &mut current);
            section = ScutilSection::Default;
            continue;
        }
        if trimmed == "DNS configuration (for scoped queries)" {
            flush(&mut config, section, &mut current);
            section = ScutilSection::Scoped;
            continue;
        }
        if trimmed.starts_with("DNS configuration") {
            flush(&mut config, section, &mut current);
            section = ScutilSection::Ignored;
            continue;
        }
        if matches!(section, ScutilSection::None | ScutilSection::Ignored) {
            continue;
        }
        if trimmed.starts_with("resolver #") {
            flush(&mut config, section, &mut current);
            current = Some(RawScutilResolver::default());
            continue;
        }

        let Some(raw) = current.as_mut() else {
            continue;
        };
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();

        if key == "domain" {
            raw.domain = val.to_string();
        } else if key.starts_with("nameserver[") {
            if !val.is_empty() {
                raw.raw_servers.push(val.to_string());
            }
        } else if key == "port" {
            if let Ok(port) = val.parse::<u16>() {
                raw.port = port;
            }
        } else if key.starts_with("search domain[") {
            if !val.is_empty() {
                raw.search.push(val.to_string());
            }
        } else if key == "timeout" {
            if let Some(secs_tok) = val.split_whitespace().next() {
                if let Ok(secs) = secs_tok.parse::<u64>() {
                    raw.timeout = Duration::from_secs(secs);
                }
            }
        } else if key == "if_index" {
            let mut parts = val.split_whitespace();
            if let Some(idx_str) = parts.next() {
                if let Ok(idx) = idx_str.parse::<u32>() {
                    raw.if_index = idx;
                }
            }
            if let Some(rest) = val.find('(').and_then(|start| {
                val[start + 1..]
                    .find(')')
                    .map(|end| &val[start + 1..start + 1 + end])
            }) {
                let name = rest.trim();
                if !name.is_empty() {
                    raw.if_name = name.to_string();
                }
            }
        }
    }

    flush(&mut config, section, &mut current);
    config
}

/// Strips `/etc/resolv.conf` comments (`;` or `#`), while preserving `addr#port` syntax
/// (e.g. `9.9.9.9#9953`) when `#` is attached to an address and followed by port digits.
fn strip_resolv_conf_comment(raw_line: &str) -> &str {
    let bytes = raw_line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b';' {
            return raw_line[..idx].trim();
        }
        if b == b'#' {
            if idx > 0 && !bytes[idx - 1].is_ascii_whitespace() {
                let after = &bytes[idx + 1..];
                let port_end = after
                    .iter()
                    .position(|c| c.is_ascii_whitespace() || *c == b'#' || *c == b';')
                    .unwrap_or(after.len());
                if port_end > 0 && after[..port_end].iter().all(|c| c.is_ascii_digit()) {
                    continue;
                }
            }
            return raw_line[..idx].trim();
        }
    }
    raw_line.trim()
}

/// Pure parser for Unix `/etc/resolv.conf` contents.
pub fn parse_resolv_conf(contents: &str) -> Configuration {
    let mut servers = Vec::new();
    let mut search = Vec::new();
    let mut explicit_search = false;
    let mut timeout = Duration::ZERO;

    for raw_line in contents.lines() {
        let line = strip_resolv_conf_comment(raw_line);
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(directive) = tokens.next() else {
            continue;
        };
        if directive.eq_ignore_ascii_case("nameserver") {
            if let Some(addr_tok) = tokens.next() {
                if let Some(sa) = parse_nameserver_addr(addr_tok, DEFAULT_DNS_PORT, 0, "") {
                    servers.push(sa);
                }
            }
        } else if directive.eq_ignore_ascii_case("search") {
            let domains: Vec<String> = tokens
                .filter(|t| !t.is_empty())
                .map(|t| t.trim_end_matches('.').to_string())
                .filter(|t| !t.is_empty())
                .collect();
            search = domains;
            explicit_search = true;
        } else if directive.eq_ignore_ascii_case("domain") {
            if !explicit_search {
                if let Some(dom) = tokens.next() {
                    let cleaned = dom.trim_end_matches('.');
                    if !cleaned.is_empty() {
                        search = vec![cleaned.to_string()];
                    }
                }
            }
        } else if directive.eq_ignore_ascii_case("options") {
            for opt in tokens {
                if let Some(rest) = opt.strip_prefix("timeout:") {
                    if let Ok(secs) = rest.parse::<u64>() {
                        timeout = Duration::from_secs(secs);
                    }
                }
            }
        }
    }

    if servers.is_empty() && search.is_empty() && timeout.is_zero() {
        return Configuration::default();
    }

    Configuration {
        resolvers: vec![Resolver {
            interface_index: 0,
            domain: String::new(),
            servers,
            search,
            timeout,
        }],
        scoped_resolvers: Vec::new(),
    }
}

/// Parses a DNS nameserver token (supporting IPv4, IPv6, `[IPv6]:port`, `IPv4:port`, `addr#port`,
/// and IPv6 `%zone` scope identifiers), applying `default_port` (or 53 if 0) when no port is given.
pub fn parse_nameserver_addr(
    raw: &str,
    default_port: u16,
    fallback_if_index: u32,
    fallback_if_name: &str,
) -> Option<SocketAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let fallback_port = if default_port == 0 {
        DEFAULT_DNS_PORT
    } else {
        default_port
    };

    let (host_part, explicit_port) = if let Some(after_open) = s.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let inside = &after_open[..close_idx];
        let rest = after_open[close_idx + 1..].trim();
        if rest.is_empty() {
            (inside, None)
        } else if let Some(port_str) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('#')) {
            let p = port_str.parse::<u16>().ok()?;
            (inside, Some(p))
        } else {
            return None;
        }
    } else if let Some((h, p_str)) = s.rsplit_once('#') {
        let p = p_str.parse::<u16>().ok()?;
        (h, Some(p))
    } else if s.bytes().filter(|&b| b == b':').count() == 1 {
        let (h, p_str) = s.split_once(':')?;
        let p = p_str.parse::<u16>().ok()?;
        (h, Some(p))
    } else {
        (s, None)
    };

    let port = match explicit_port {
        Some(0) | None => fallback_port,
        Some(p) => p,
    };

    if let Some((ip_str, zone_str)) = host_part.split_once('%') {
        let v6: Ipv6Addr = ip_str.parse().ok()?;
        let scope_id = resolve_zone_scope_id(zone_str, fallback_if_index, fallback_if_name);
        return Some(SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope_id)));
    }

    match host_part.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(SocketAddr::V4(SocketAddrV4::new(v4, port))),
        IpAddr::V6(v6) => {
            let scope_id = if is_ipv6_link_local_unicast(&v6) && fallback_if_index != 0 {
                fallback_if_index
            } else {
                0
            };
            Some(SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope_id)))
        }
    }
}

fn is_ipv6_link_local_unicast(v6: &Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

fn resolve_zone_scope_id(zone: &str, fallback_if_index: u32, fallback_if_name: &str) -> u32 {
    if zone.is_empty() {
        return fallback_if_index;
    }
    if let Ok(num) = zone.parse::<u32>() {
        return num;
    }
    if !fallback_if_name.is_empty() && zone == fallback_if_name && fallback_if_index != 0 {
        return fallback_if_index;
    }
    #[cfg(unix)]
    {
        if let Ok(c_name) = std::ffi::CString::new(zone) {
            // SAFETY: `c_name` is NUL-terminated.
            #[allow(unsafe_code)]
            let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            if idx != 0 {
                return idx;
            }
        }
    }
    let _ = Ipv4Addr::UNSPECIFIED;
    fallback_if_index
}

/// DNS configuration change watcher mirroring `dnsinfo.Watcher`.
pub struct Watcher {
    inner: WatcherInner,
}

impl Watcher {
    /// Creates and starts a new DNS configuration watcher invoking `callback` on changes.
    pub fn new<F>(callback: F) -> Result<Self>
    where
        F: Fn() + Send + Sync + 'static,
    {
        new_watcher(callback)
    }

    /// Stops watching DNS configuration changes and releases OS resources.
    pub fn close(&self) -> Result<()> {
        self.inner.close()
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Creates a new `Watcher` with default no-op logger.
pub fn new_watcher<F>(callback: F) -> Result<Watcher>
where
    F: Fn() + Send + Sync + 'static,
{
    new_watcher_with_logger(callback, default_logger())
}

/// Creates a new `Watcher` with an explicit `Logger`.
pub fn new_watcher_with_logger<F>(callback: F, logger: Arc<dyn Logger>) -> Result<Watcher>
where
    F: Fn() + Send + Sync + 'static,
{
    Ok(Watcher {
        inner: WatcherInner::start(Arc::new(callback), logger)?,
    })
}

#[cfg(target_os = "macos")]
use macos_watcher::WatcherInner;

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos_watcher {
    use std::ffi::CStr;
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};

    use parking_lot::Mutex;
    use sing_tun_core::{Logger, Result};

    use crate::wakeup::{poll_with_wakeup, set_cloexec_nonblock, WakeupPipe};

    const NOTIFY_STATUS_OK: u32 = 0;
    const DNS_NOTIFY_KEY: &CStr = c"com.apple.system.SystemConfiguration.dns_configuration";

    extern "C" {
        fn notify_register_file_descriptor(
            name: *const libc::c_char,
            notify_fd: *mut libc::c_int,
            flags: libc::c_int,
            out_token: *mut libc::c_int,
        ) -> u32;
        fn notify_cancel(token: libc::c_int) -> u32;
    }

    struct ActiveNotify {
        token: libc::c_int,
        wakeup: Arc<WakeupPipe>,
        worker: JoinHandle<()>,
    }

    pub(super) struct WatcherInner {
        state: Mutex<Option<ActiveNotify>>,
    }

    impl WatcherInner {
        pub(super) fn start(
            callback: Arc<dyn Fn() + Send + Sync>,
            logger: Arc<dyn Logger>,
        ) -> Result<Self> {
            let mut notify_fd: libc::c_int = -1;
            let mut token: libc::c_int = -1;
            // SAFETY: `DNS_NOTIFY_KEY` is a valid NUL-terminated static C string; out pointers are valid.
            let status = unsafe {
                notify_register_file_descriptor(
                    DNS_NOTIFY_KEY.as_ptr(),
                    &mut notify_fd,
                    0,
                    &mut token,
                )
            };
            if status != NOTIFY_STATUS_OK || notify_fd < 0 {
                // In restricted sandboxes where notifyd is unreachable, degrade gracefully.
                logger.debug(&format!(
                    "dnsinfo notify_register_file_descriptor returned status {status}; using passive watcher"
                ));
                return Ok(Self {
                    state: Mutex::new(None),
                });
            }

            if let Err(err) = set_cloexec_nonblock(notify_fd) {
                // SAFETY: `token` was registered above.
                unsafe {
                    notify_cancel(token);
                }
                return Err(err.into());
            }

            let wakeup = match WakeupPipe::new() {
                Ok(p) => Arc::new(p),
                Err(err) => {
                    // SAFETY: `token` was registered above.
                    unsafe {
                        notify_cancel(token);
                    }
                    return Err(err.into());
                }
            };

            let thread_wakeup = Arc::clone(&wakeup);
            let worker = thread::Builder::new()
                .name("sing-tun-dns-watcher".into())
                .spawn(move || {
                    let mut buf = [0u8; 64];
                    loop {
                        match poll_with_wakeup(notify_fd, thread_wakeup.read_fd()) {
                            Ok(false) => break,
                            Ok(true) => {
                                let mut got_data = false;
                                loop {
                                    // SAFETY: `notify_fd` remains valid until `notify_cancel` after thread join.
                                    let n = unsafe {
                                        libc::read(notify_fd, buf.as_mut_ptr().cast(), buf.len())
                                    };
                                    if n > 0 {
                                        got_data = true;
                                        continue;
                                    }
                                    if n == 0 {
                                        return;
                                    }
                                    let err = std::io::Error::last_os_error();
                                    if err.kind() == std::io::ErrorKind::Interrupted {
                                        continue;
                                    }
                                    if err.kind() == std::io::ErrorKind::WouldBlock {
                                        break;
                                    }
                                    logger.error(&format!(
                                        "read DNS configuration notification: {err}"
                                    ));
                                    return;
                                }
                                if got_data {
                                    callback();
                                }
                            }
                            Err(err) => {
                                logger
                                    .error(&format!("poll DNS configuration notification: {err}"));
                                break;
                            }
                        }
                    }
                })
                .map_err(std::io::Error::other)?;

            Ok(Self {
                state: Mutex::new(Some(ActiveNotify {
                    token,
                    wakeup,
                    worker,
                })),
            })
        }

        pub(super) fn close(&self) -> Result<()> {
            if let Some(active) = self.state.lock().take() {
                active.wakeup.wake();
                if active.worker.thread().id() != thread::current().id() {
                    let _ = active.worker.join();
                }
                // SAFETY: `active.worker` has exited, so `notify_fd` is no longer accessed.
                unsafe {
                    notify_cancel(active.token);
                }
            }
            Ok(())
        }
    }
}

#[cfg(not(target_os = "macos"))]
use stub_watcher::WatcherInner;

#[cfg(not(target_os = "macos"))]
mod stub_watcher {
    use sing_tun_core::{Logger, Result};
    use std::sync::Arc;

    pub(super) struct WatcherInner;

    impl WatcherInner {
        pub(super) fn start(
            _callback: Arc<dyn Fn() + Send + Sync>,
            _logger: Arc<dyn Logger>,
        ) -> Result<Self> {
            Ok(Self)
        }

        pub(super) fn close(&self) -> Result<()> {
            Ok(())
        }
    }
}
