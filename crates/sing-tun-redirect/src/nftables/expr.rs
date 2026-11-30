//! Pure-Rust nftables AST types and expressions (`github.com/sagernet/nftables` parity).

use std::fmt;

// Linux Netfilter / nf_tables protocol constants
pub const NFPROTO_INET: u8 = 1;
pub const NFPROTO_IPV4: u8 = 2;
pub const NFPROTO_IPV6: u8 = 10;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;

pub const ARPHRD_ETHER: u16 = 1;
pub const RTN_LOCAL: u32 = 2;
pub const TCP_OPTION_MPTCP: u8 = 30;
pub const NFT_EXTHDR_F_PRESENT: u32 = 1;
pub const NF_NAT_RANGE_PROTO_SPECIFIED: u32 = 2;
pub const NFT_QUEUE_FLAG_BYPASS: u16 = 1;
pub const CONNTRACK_STATUS_DST_NAT: u32 = 1 << 5;

pub const PRIORITY_MANGLE: i32 = -150;
pub const PRIORITY_NAT_DEST: i32 = -100;
pub const PRIORITY_FILTER: i32 = 0;

/// Userdata TLV type for rule comments (`NFTNL_UDATA_RULE_COMMENT = 0`).
pub const UDATA_TYPE_COMMENT: u8 = 0;

/// Encodes an interface name as a 16-byte NUL-padded array (`IFNAMSIZ`), matching `nftablesIfname`.
pub fn nftables_ifname(name: &str) -> Vec<u8> {
    let mut buf = vec![0u8; 16];
    let bytes = name.as_bytes();
    let copy_len = bytes.len().min(15);
    buf[..copy_len].copy_from_slice(&bytes[..copy_len]);
    buf
}

/// Decodes a 16-byte NUL-padded interface name back into a `&str`.
pub fn decode_ifname(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

/// Appends a string userdata TLV (`[type, len, bytes..., 0]`), matching `userdata.AppendString`.
pub fn encode_userdata_comment(comment: &str) -> Vec<u8> {
    let bytes = comment.as_bytes();
    let len = (bytes.len() + 1).min(255);
    let mut out = Vec::with_capacity(2 + len);
    out.push(UDATA_TYPE_COMMENT);
    out.push(len as u8);
    out.extend_from_slice(&bytes[..len - 1]);
    out.push(0);
    out
}

/// Extracts a string userdata TLV of type `UDATA_TYPE_COMMENT`, matching `userdata.GetString`.
pub fn decode_userdata_comment(mut data: &[u8]) -> Option<String> {
    while data.len() >= 2 {
        let tlv_type = data[0];
        let tlv_len = data[1] as usize;
        data = &data[2..];
        if data.len() < tlv_len {
            return None;
        }
        let val = &data[..tlv_len];
        if tlv_type == UDATA_TYPE_COMMENT {
            let trimmed = val.strip_suffix(&[0]).unwrap_or(val);
            return std::str::from_utf8(trimmed).ok().map(ToOwned::to_owned);
        }
        data = &data[tlv_len..];
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TableFamily {
    Inet = NFPROTO_INET,
    Ipv4 = NFPROTO_IPV4,
    Ipv6 = NFPROTO_IPV6,
}

impl TableFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inet => "inet",
            Self::Ipv4 => "ip",
            Self::Ipv6 => "ip6",
        }
    }
}

impl fmt::Display for TableFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ChainHook {
    Prerouting = 0,
    Input = 1,
    Forward = 2,
    Output = 3,
    Postrouting = 4,
}

impl ChainHook {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prerouting => "prerouting",
            Self::Input => "input",
            Self::Forward => "forward",
            Self::Output => "output",
            Self::Postrouting => "postrouting",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainType {
    Filter,
    Nat,
    Route,
}

impl ChainType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Filter => "filter",
            Self::Nat => "nat",
            Self::Route => "route",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NftTable {
    pub name: String,
    pub family: TableFamily,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NftChain {
    pub name: String,
    pub table: String,
    pub family: TableFamily,
    pub hook: Option<ChainHook>,
    pub priority: Option<i32>,
    pub chain_type: Option<ChainType>,
    pub policy_accept: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NftSetDatatype {
    IpAddr,
    Ip6Addr,
    InetProto,
    IfName,
    EtherAddr,
    Uid,
    Gid,
}

impl NftSetDatatype {
    pub const fn nft_magic(self) -> u32 {
        match self {
            Self::IpAddr => 7,
            Self::Ip6Addr => 8,
            Self::InetProto => 9,
            Self::IfName => 13,
            Self::EtherAddr => 15,
            Self::Uid => 19,
            Self::Gid => 20,
        }
    }

    pub const fn byte_len(self) -> u32 {
        match self {
            Self::IpAddr => 4,
            Self::Ip6Addr => 16,
            Self::InetProto => 1,
            Self::IfName => 16,
            Self::EtherAddr => 6,
            Self::Uid => 4,
            Self::Gid => 4,
        }
    }

    pub const fn as_nft_str(self) -> &'static str {
        match self {
            Self::IpAddr => "ipv4_addr",
            Self::Ip6Addr => "ipv6_addr",
            Self::InetProto => "inet_proto",
            Self::IfName => "ifname",
            Self::EtherAddr => "ether_addr",
            Self::Uid => "uid",
            Self::Gid => "gid",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NftSetElement {
    pub key: Vec<u8>,
    pub interval_end: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NftSet {
    pub table: String,
    pub family: TableFamily,
    pub id: u32,
    pub name: String,
    pub anonymous: bool,
    pub constant: bool,
    pub interval: bool,
    pub key_type: NftSetDatatype,
    pub elements: Vec<NftSetElement>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum MetaKey {
    Len = 0,
    Protocol = 1,
    Priority = 2,
    Mark = 3,
    Iif = 4,
    Oif = 5,
    Iifname = 6,
    Oifname = 7,
    Iiftype = 8,
    Oiftype = 9,
    Skuid = 10,
    Skgid = 11,
    Nfproto = 15,
    L4proto = 16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum CmpOp {
    Eq = 0,
    Neq = 1,
    Lt = 2,
    Lte = 3,
    Gt = 4,
    Gte = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum PayloadBase {
    LLHeader = 0,
    NetworkHeader = 1,
    TransportHeader = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum VerdictKind {
    Drop = 0,
    Accept = 1,
    Queue = 3,
    Continue = -1,
    Break = -2,
    Jump = -3,
    Goto = -4,
    Return = -5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum CtKey {
    State = 0,
    Direction = 1,
    Status = 2,
    Mark = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum RejectType {
    IcmpUnreach = 0,
    TcpRst = 1,
    IcmpxUnreach = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum NatType {
    Snat = 0,
    Dnat = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ExthdrOp {
    Ipv6 = 0,
    Tcpopt = 1,
}

/// Pure-Rust representation of `nftables/expr.Any`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NftExpr {
    Meta {
        key: MetaKey,
        register: u32,
        source_register: bool,
    },
    Cmp {
        op: CmpOp,
        register: u32,
        data: Vec<u8>,
    },
    Lookup {
        source_register: u32,
        dest_register: u32,
        set_id: u32,
        set_name: String,
        invert: bool,
    },
    PayloadLoad {
        dest_register: u32,
        base: PayloadBase,
        offset: u32,
        len: u32,
    },
    Bitwise {
        source_register: u32,
        dest_register: u32,
        len: u32,
        mask: Vec<u8>,
        xor: Vec<u8>,
    },
    Immediate {
        register: u32,
        data: Vec<u8>,
    },
    Verdict {
        kind: VerdictKind,
        chain: Option<String>,
    },
    Ct {
        key: CtKey,
        register: u32,
        source_register: bool,
    },
    Counter {
        bytes: u64,
        packets: u64,
    },
    Reject {
        reject_type: RejectType,
        icmp_code: u8,
    },
    Queue {
        num: u16,
        total: u16,
        flags: u16,
    },
    Redir {
        register_proto_min: u32,
        register_proto_max: u32,
        flags: u32,
    },
    Nat {
        nat_type: NatType,
        family: u32,
        reg_addr_min: u32,
        reg_addr_max: u32,
        reg_proto_min: u32,
        reg_proto_max: u32,
        flags: u32,
    },
    Masq {
        flags: u32,
        reg_proto_min: u32,
        reg_proto_max: u32,
    },
    TProxy {
        family: u8,
        reg_addr: u32,
        reg_port: u32,
    },
    Fib {
        register: u32,
        flag_saddr: bool,
        flag_daddr: bool,
        flag_mark: bool,
        flag_iif: bool,
        flag_oif: bool,
        result_oif: bool,
        result_oifname: bool,
        result_addrtype: bool,
    },
    Exthdr {
        dest_register: u32,
        ext_type: u8,
        offset: u32,
        len: u32,
        flags: u32,
        op: ExthdrOp,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NftRule {
    pub table: String,
    pub family: TableFamily,
    pub chain: String,
    pub exprs: Vec<NftExpr>,
    pub userdata: Vec<u8>,
    pub handle: u64,
    pub position: u64,
}

impl NftRule {
    pub fn new(
        table: impl Into<String>,
        family: TableFamily,
        chain: impl Into<String>,
        exprs: Vec<NftExpr>,
    ) -> Self {
        Self {
            table: table.into(),
            family,
            chain: chain.into(),
            exprs,
            userdata: Vec::new(),
            handle: 0,
            position: 0,
        }
    }

    pub fn with_comment(mut self, comment: &str) -> Self {
        self.userdata = encode_userdata_comment(comment);
        self
    }

    pub fn comment(&self) -> Option<String> {
        decode_userdata_comment(&self.userdata)
    }
}
