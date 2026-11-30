use std::fmt;
use std::io;
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TunError {
    #[error(transparent)]
    Io(#[from] io::Error),

    #[error("no route to internet")]
    NoRoute,

    #[error("`system` and `mixed` stack are not available when `includeAllNetworks` is enabled. See https://github.com/SagerNet/sing-tun/issues/25")]
    IncludeAllNetworks,

    #[error("unknown stack: {0}")]
    UnknownStack(String),

    #[error("go: unknown congestion control: {0}")]
    UnknownCongestionControl(String),

    #[error("gVisor stack is unsupported on current platform")]
    GVisorUnsupported,

    #[error("address {addr} is already held by active interface {interface}")]
    AddressConflict { addr: IpAddr, interface: String },

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("unsupported on platform: {0}")]
    Unsupported(&'static str),

    #[error("closed")]
    Closed,

    #[error("{0}")]
    Other(String),
}

impl TunError {
    pub fn other(msg: impl Into<String>) -> Self {
        Self::Other(msg.into())
    }

    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::InvalidConfig(msg.into())
    }
}

impl From<TunError> for io::Error {
    fn from(err: TunError) -> Self {
        match err {
            TunError::Io(io_err) => io_err,
            TunError::Closed => io::Error::new(io::ErrorKind::BrokenPipe, "closed"),
            TunError::InvalidConfig(msg) => io::Error::new(io::ErrorKind::InvalidInput, msg),
            other => io::Error::other(other.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, TunError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetOs {
    Linux,
    Android,
    Darwin,
    Ios,
    Windows,
    Other,
}

impl TargetOs {
    pub const fn current() -> Self {
        #[cfg(target_os = "android")]
        {
            Self::Android
        }
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        {
            Self::Linux
        }
        #[cfg(target_os = "macos")]
        {
            Self::Darwin
        }
        #[cfg(target_os = "ios")]
        {
            Self::Ios
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(
            target_os = "android",
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "windows"
        )))]
        {
            Self::Other
        }
    }
}

impl fmt::Display for TargetOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Linux => "linux",
            Self::Android => "android",
            Self::Darwin => "darwin",
            Self::Ios => "ios",
            Self::Windows => "windows",
            Self::Other => "other",
        };
        f.write_str(s)
    }
}
