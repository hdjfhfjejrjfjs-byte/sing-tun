//! Complete 1:1 nftables ruleset builder matching `redirect_nftables.go`,
//! `redirect_nftables_exprs.go`, and `redirect_nftables_rules.go`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sing_tun_core::{
    IpPrefix, Options, Result, UidRange, DEFAULT_AUTO_REDIRECT_NFQUEUE, DNS_MODE_HIJACK,
};
use sing_tun_proto::header::{Icmpv4Type, Icmpv6Type};

use crate::ipset::{IpRangeSet, IpRangeSetBuilder};
use crate::nftables::expr::{
    nftables_ifname, ChainHook, ChainType, CmpOp, CtKey, ExthdrOp, MetaKey, NatType, NftChain,
    NftExpr, NftRule, NftSet, NftSetDatatype, NftSetElement, NftTable, PayloadBase, RejectType,
    TableFamily, VerdictKind, ARPHRD_ETHER, CONNTRACK_STATUS_DST_NAT, IPPROTO_ICMP, IPPROTO_ICMPV6,
    IPPROTO_TCP, IPPROTO_UDP, NFT_EXTHDR_F_PRESENT, NFT_QUEUE_FLAG_BYPASS,
    NF_NAT_RANGE_PROTO_SPECIFIED, PRIORITY_FILTER, PRIORITY_MANGLE, PRIORITY_NAT_DEST, RTN_LOCAL,
    TCP_OPTION_MPTCP,
};

pub const LOCAL_ADDRESS_SET_V4_ID: u32 = 5;
pub const LOCAL_ADDRESS_SET_V4_NAME: &str = "inet4_local_address_set";
pub const LOCAL_ADDRESS_SET_V6_ID: u32 = 6;
pub const LOCAL_ADDRESS_SET_V6_NAME: &str = "inet6_local_address_set";
pub const LOOPBACK_REDIRECT_SET_V4_ID: u32 = 7;
pub const LOOPBACK_REDIRECT_SET_V4_NAME: &str = "inet4_local_redirect_address_set";
pub const LOOPBACK_REDIRECT_SET_V6_ID: u32 = 8;
pub const LOOPBACK_REDIRECT_SET_V6_NAME: &str = "inet6_local_redirect_address_set";

/// Configuration snapshot used to construct an [`NftRuleset`].
#[derive(Clone, Debug)]
pub struct NftBuildConfig<'a> {
    pub table_name: &'a str,
    pub tun_options: &'a Options,
    pub enable_ipv4: bool,
    pub enable_ipv6: bool,
    pub redirect_port: u16,
    pub has_redirect_server: bool,
    pub local_addresses: &'a [IpPrefix],
}

/// Complete pure-Rust nftables ruleset (`table inet <name>` with sets, chains, and rules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NftRuleset {
    pub table: NftTable,
    pub sets: Vec<NftSet>,
    pub chains: Vec<NftChain>,
    pub rules: Vec<NftRule>,
}

impl NftRuleset {
    pub fn chain(&self, name: &str) -> Option<&NftChain> {
        self.chains.iter().find(|c| c.name == name)
    }

    pub fn set_by_name(&self, name: &str) -> Option<&NftSet> {
        self.sets.iter().find(|s| s.name == name)
    }

    pub fn rules_for_chain(&self, chain_name: &str) -> Vec<&NftRule> {
        self.rules
            .iter()
            .filter(|r| r.chain == chain_name)
            .collect()
    }
}

/// Reports whether the output chains should be omitted (`redirect_linux.go:shouldSkipOutputChain`).
pub fn should_skip_output_chain(options: &Options) -> bool {
    (!options.include_interface.is_empty() && !options.include_interface.iter().any(|i| i == "lo"))
        || options.exclude_interface.iter().any(|i| i == "lo")
}

/// Returns effective NFQueue number (`redirect_linux.go:effectiveNFQueue`).
pub fn effective_nfqueue(options: &Options) -> u16 {
    if options.auto_redirect_nfqueue != 0 {
        options.auto_redirect_nfqueue
    } else {
        DEFAULT_AUTO_REDIRECT_NFQUEUE
    }
}

/// Builds interval set elements from `prefixes` and optional `sets`, matching `nftablesCreateIPSet` 1:1.
pub fn build_ip_set_elements(
    family: TableFamily,
    sets: &[&IpRangeSet],
    prefixes: &[IpPrefix],
    append_default: bool,
) -> Vec<NftSetElement> {
    let mut builder = IpRangeSetBuilder::new();
    for &p in prefixes {
        builder.add_prefix(p);
    }
    for s in sets {
        builder.add_set(s);
    }
    let ip_set = builder.build();
    let want_v4 = family == TableFamily::Ipv4;
    let mut elements = Vec::new();

    for rr in ip_set.ranges() {
        if want_v4 != rr.is_ipv4() {
            continue;
        }
        let from_bytes = ip_to_vec(rr.from_addr());
        elements.push(NftSetElement {
            key: from_bytes,
            interval_end: false,
        });
        if let Some(next_addr) = rr.next_after_end() {
            elements.push(NftSetElement {
                key: ip_to_vec(next_addr),
                interval_end: true,
            });
        }
    }

    if append_default && elements.is_empty() {
        let unspec = if want_v4 {
            Ipv4Addr::UNSPECIFIED.octets().to_vec()
        } else {
            Ipv6Addr::UNSPECIFIED.octets().to_vec()
        };
        elements.push(NftSetElement {
            key: unspec.clone(),
            interval_end: false,
        });
        elements.push(NftSetElement {
            key: unspec,
            interval_end: true,
        });
    }

    elements
}

/// Builds constant IP address set elements, matching `nftablesCreateIPConst`.
pub fn build_ip_const_elements(addresses: &[IpAddr]) -> Vec<NftSetElement> {
    addresses
        .iter()
        .map(|&a| NftSetElement {
            key: ip_to_vec(a),
            interval_end: false,
        })
        .collect()
}

/// Builds UID or GID interval set elements (`[start, end + 1)` in native endian).
pub fn build_id_range_elements(ranges: &[UidRange]) -> Vec<NftSetElement> {
    let mut out = Vec::with_capacity(ranges.len() * 2);
    for r in ranges {
        out.push(NftSetElement {
            key: r.start.to_ne_bytes().to_vec(),
            interval_end: false,
        });
        out.push(NftSetElement {
            key: r.end.wrapping_add(1).to_ne_bytes().to_vec(),
            interval_end: true,
        });
    }
    out
}

/// Builds destination IP set lookup expressions, matching `nftablesCreateDestinationIPSetExprs`.
pub fn destination_ip_set_exprs(
    set_id: u32,
    set_name: &str,
    family: TableFamily,
    invert: bool,
) -> Vec<NftExpr> {
    let (offset, len) = if family == TableFamily::Ipv4 {
        (16, 4)
    } else {
        (24, 16)
    };
    vec![
        NftExpr::Meta {
            key: MetaKey::Nfproto,
            register: 1,
            source_register: false,
        },
        NftExpr::Cmp {
            op: CmpOp::Eq,
            register: 1,
            data: vec![family as u8],
        },
        NftExpr::PayloadLoad {
            dest_register: 1,
            base: PayloadBase::NetworkHeader,
            offset,
            len,
        },
        NftExpr::Lookup {
            source_register: 1,
            dest_register: 0,
            set_id,
            set_name: set_name.to_string(),
            invert,
        },
    ]
}

/// Helper building GID match expressions (single GID or interval set lookup) for `MetaKey::Skgid`.
pub fn gid_match_exprs(range: UidRange, invert: bool) -> Vec<NftExpr> {
    let op = if invert { CmpOp::Neq } else { CmpOp::Eq };
    vec![
        NftExpr::Meta {
            key: MetaKey::Skgid,
            register: 1,
            source_register: false,
        },
        NftExpr::Cmp {
            op,
            register: 1,
            data: range.start.to_ne_bytes().to_vec(),
        },
        NftExpr::Counter {
            bytes: 0,
            packets: 0,
        },
        NftExpr::Verdict {
            kind: VerdictKind::Return,
            chain: None,
        },
    ]
}

/// Helper building TPROXY statement expressions (`Immediate port -> TProxy`).
pub fn tproxy_port_exprs(family: TableFamily, on_port: u16, tproxy_mark: u32) -> Vec<NftExpr> {
    let mut exprs = Vec::new();
    if tproxy_mark != 0 {
        exprs.push(NftExpr::Immediate {
            register: 1,
            data: tproxy_mark.to_ne_bytes().to_vec(),
        });
        exprs.push(NftExpr::Meta {
            key: MetaKey::Mark,
            register: 1,
            source_register: true,
        });
    }
    exprs.push(NftExpr::Immediate {
        register: 1,
        data: on_port.to_be_bytes().to_vec(),
    });
    exprs.push(NftExpr::TProxy {
        family: family as u8,
        reg_addr: 0,
        reg_port: 1,
    });
    exprs
}

/// Helper building MASQUERADE statement expressions.
pub fn masquerade_exprs() -> Vec<NftExpr> {
    vec![
        NftExpr::Counter {
            bytes: 0,
            packets: 0,
        },
        NftExpr::Masq {
            flags: 0,
            reg_proto_min: 0,
            reg_proto_max: 0,
        },
    ]
}

fn ip_to_vec(addr: IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

struct RulesetBuilder<'a> {
    cfg: &'a NftBuildConfig<'a>,
    table: NftTable,
    sets: Vec<NftSet>,
    chains: Vec<NftChain>,
    rules: Vec<NftRule>,
    next_anon_set_id: u32,
}

impl<'a> RulesetBuilder<'a> {
    fn new(cfg: &'a NftBuildConfig<'a>) -> Self {
        Self {
            cfg,
            table: NftTable {
                name: cfg.table_name.to_string(),
                family: TableFamily::Inet,
            },
            sets: Vec::new(),
            chains: Vec::new(),
            rules: Vec::new(),
            // Explicit set IDs use 5, 6, 7, 8; start anonymous IDs at 9 to prevent any collision.
            next_anon_set_id: 9,
        }
    }

    fn add_anon_set(
        &mut self,
        key_type: NftSetDatatype,
        interval: bool,
        elements: Vec<NftSetElement>,
    ) -> (u32, String) {
        let id = self.next_anon_set_id;
        self.next_anon_set_id += 1;
        let name = format!("__set{id}");
        self.sets.push(NftSet {
            table: self.table.name.clone(),
            family: self.table.family,
            id,
            name: name.clone(),
            anonymous: true,
            constant: true,
            interval,
            key_type,
            elements,
        });
        (id, name)
    }

    fn add_named_set(
        &mut self,
        id: u32,
        name: &str,
        key_type: NftSetDatatype,
        constant: bool,
        interval: bool,
        elements: Vec<NftSetElement>,
    ) {
        self.sets.push(NftSet {
            table: self.table.name.clone(),
            family: self.table.family,
            id,
            name: name.to_string(),
            anonymous: false,
            constant,
            interval,
            key_type,
            elements,
        });
    }

    fn add_chain(
        &mut self,
        name: &str,
        hook: ChainHook,
        priority: i32,
        chain_type: ChainType,
    ) -> NftChain {
        let chain = NftChain {
            name: name.to_string(),
            table: self.table.name.clone(),
            family: self.table.family,
            hook: Some(hook),
            priority: Some(priority),
            chain_type: Some(chain_type),
            policy_accept: None,
        };
        self.chains.push(chain.clone());
        chain
    }

    fn add_rule(&mut self, chain: &NftChain, exprs: Vec<NftExpr>) {
        self.rules.push(NftRule::new(
            self.table.name.clone(),
            self.table.family,
            chain.name.clone(),
            exprs,
        ));
    }

    fn add_rule_with_comment(&mut self, chain: &NftChain, exprs: Vec<NftExpr>, comment: &str) {
        self.rules.push(
            NftRule::new(
                self.table.name.clone(),
                self.table.family,
                chain.name.clone(),
                exprs,
            )
            .with_comment(comment),
        );
    }

    fn create_local_address_sets(&mut self) {
        if self.cfg.enable_ipv4 {
            let v4: Vec<IpPrefix> = self
                .cfg
                .local_addresses
                .iter()
                .copied()
                .filter(IpPrefix::is_ipv4)
                .collect();
            let elems = build_ip_set_elements(TableFamily::Ipv4, &[], &v4, false);
            self.add_named_set(
                LOCAL_ADDRESS_SET_V4_ID,
                LOCAL_ADDRESS_SET_V4_NAME,
                NftSetDatatype::IpAddr,
                false,
                true,
                elems,
            );
        }
        if self.cfg.enable_ipv6 {
            let v6: Vec<IpPrefix> = self
                .cfg
                .local_addresses
                .iter()
                .copied()
                .filter(IpPrefix::is_ipv6)
                .collect();
            let elems = build_ip_set_elements(TableFamily::Ipv6, &[], &v6, false);
            self.add_named_set(
                LOCAL_ADDRESS_SET_V6_ID,
                LOCAL_ADDRESS_SET_V6_NAME,
                NftSetDatatype::Ip6Addr,
                false,
                true,
                elems,
            );
        }
    }

    fn create_loopback_address_sets(&mut self) {
        let opts = self.cfg.tun_options;
        if self.cfg.enable_ipv4 && !opts.inet4_loopback_address.is_empty() {
            let addrs: Vec<IpAddr> = opts
                .inet4_loopback_address
                .iter()
                .copied()
                .map(IpAddr::V4)
                .collect();
            self.add_named_set(
                LOOPBACK_REDIRECT_SET_V4_ID,
                LOOPBACK_REDIRECT_SET_V4_NAME,
                NftSetDatatype::IpAddr,
                true,
                false,
                build_ip_const_elements(&addrs),
            );
        }
        if self.cfg.enable_ipv6 && !opts.inet6_loopback_address.is_empty() {
            let addrs: Vec<IpAddr> = opts
                .inet6_loopback_address
                .iter()
                .copied()
                .map(IpAddr::V6)
                .collect();
            self.add_named_set(
                LOOPBACK_REDIRECT_SET_V6_ID,
                LOOPBACK_REDIRECT_SET_V6_NAME,
                NftSetDatatype::Ip6Addr,
                true,
                false,
                build_ip_const_elements(&addrs),
            );
        }
    }

    fn add_bridge_ingress_return(&mut self, chain: &NftChain) {
        for name in &self.cfg.tun_options.bridge_interface {
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::Iifname,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: nftables_ifname(name),
                    },
                    NftExpr::Verdict {
                        kind: VerdictKind::Return,
                        chain: None,
                    },
                ],
            );
        }
    }

    fn create_pre_match_chains(&mut self) -> Result<()> {
        let prerouting_pre = self.add_chain(
            "prerouting_prematch",
            ChainHook::Prerouting,
            PRIORITY_NAT_DEST - 1,
            ChainType::Filter,
        );
        self.add_pre_match_rules(&prerouting_pre, true)?;

        if self.cfg.tun_options.auto_redirect_mark_mode
            && !should_skip_output_chain(self.cfg.tun_options)
        {
            let output_pre = self.add_chain(
                "output_prematch",
                ChainHook::Output,
                PRIORITY_MANGLE + 1,
                ChainType::Route,
            );
            self.add_pre_match_rules(&output_pre, false)?;
        }
        Ok(())
    }

    fn add_pre_match_rules(&mut self, chain: &NftChain, is_prerouting: bool) -> Result<()> {
        let opts = self.cfg.tun_options;
        let input_mark = opts.auto_redirect_input_mark.to_ne_bytes().to_vec();
        let output_mark = opts.auto_redirect_output_mark.to_ne_bytes().to_vec();
        let reset_mark = opts.auto_redirect_reset_mark.to_ne_bytes().to_vec();

        if is_prerouting {
            if opts.auto_redirect_mark_mode {
                self.add_rule(
                    chain,
                    vec![
                        NftExpr::Meta {
                            key: MetaKey::Iifname,
                            register: 1,
                            source_register: false,
                        },
                        NftExpr::Cmp {
                            op: CmpOp::Eq,
                            register: 1,
                            data: nftables_ifname(&opts.name),
                        },
                        NftExpr::Ct {
                            key: CtKey::Direction,
                            register: 1,
                            source_register: false,
                        },
                        NftExpr::Cmp {
                            op: CmpOp::Eq,
                            register: 1,
                            data: vec![0],
                        },
                        NftExpr::Immediate {
                            register: 1,
                            data: input_mark.clone(),
                        },
                        NftExpr::Ct {
                            key: CtKey::Mark,
                            register: 1,
                            source_register: true,
                        },
                        NftExpr::Counter {
                            bytes: 0,
                            packets: 0,
                        },
                    ],
                );
            }
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::Iifname,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: nftables_ifname(&opts.name),
                    },
                    NftExpr::Verdict {
                        kind: VerdictKind::Return,
                        chain: None,
                    },
                ],
            );
            self.add_bridge_ingress_return(chain);
        } else {
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::L4proto,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Neq,
                        register: 1,
                        data: vec![IPPROTO_ICMP],
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Neq,
                        register: 1,
                        data: vec![IPPROTO_ICMPV6],
                    },
                    NftExpr::Ct {
                        key: CtKey::Direction,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![1],
                    },
                    NftExpr::Ct {
                        key: CtKey::Mark,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: input_mark.clone(),
                    },
                    NftExpr::Meta {
                        key: MetaKey::Mark,
                        register: 1,
                        source_register: true,
                    },
                    NftExpr::Counter {
                        bytes: 0,
                        packets: 0,
                    },
                ],
            );
        }

        self.add_rule(
            chain,
            vec![
                NftExpr::Ct {
                    key: CtKey::Direction,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: vec![1],
                },
                NftExpr::Verdict {
                    kind: VerdictKind::Return,
                    chain: None,
                },
            ],
        );

        for mark_bytes in [output_mark, input_mark] {
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::Mark,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: mark_bytes.clone(),
                    },
                    NftExpr::Ct {
                        key: CtKey::Mark,
                        register: 1,
                        source_register: true,
                    },
                    NftExpr::Counter {
                        bytes: 0,
                        packets: 0,
                    },
                    NftExpr::Verdict {
                        kind: VerdictKind::Return,
                        chain: None,
                    },
                ],
            );
            self.add_rule(
                chain,
                vec![
                    NftExpr::Ct {
                        key: CtKey::Mark,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: mark_bytes,
                    },
                    NftExpr::Meta {
                        key: MetaKey::Mark,
                        register: 1,
                        source_register: true,
                    },
                    NftExpr::Counter {
                        bytes: 0,
                        packets: 0,
                    },
                    NftExpr::Verdict {
                        kind: VerdictKind::Return,
                        chain: None,
                    },
                ],
            );
        }

        if self.cfg.enable_ipv4 != self.cfg.enable_ipv6 {
            let disabled_family = if self.cfg.enable_ipv6 {
                TableFamily::Ipv4
            } else {
                TableFamily::Ipv6
            };
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::Nfproto,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![disabled_family as u8],
                    },
                    NftExpr::Verdict {
                        kind: VerdictKind::Return,
                        chain: None,
                    },
                ],
            );
        }

        let mut proto_elems = vec![NftSetElement {
            key: vec![IPPROTO_TCP],
            interval_end: false,
        }];
        if opts.auto_redirect_mark_mode {
            proto_elems.push(NftSetElement {
                key: vec![IPPROTO_UDP],
                interval_end: false,
            });
            proto_elems.push(NftSetElement {
                key: vec![IPPROTO_ICMP],
                interval_end: false,
            });
            proto_elems.push(NftSetElement {
                key: vec![IPPROTO_ICMPV6],
                interval_end: false,
            });
        }
        let (proto_set_id, proto_set_name) =
            self.add_anon_set(NftSetDatatype::InetProto, false, proto_elems);
        self.add_rule(
            chain,
            vec![
                NftExpr::Meta {
                    key: MetaKey::L4proto,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Lookup {
                    source_register: 1,
                    dest_register: 0,
                    set_id: proto_set_id,
                    set_name: proto_set_name,
                    invert: true,
                },
                NftExpr::Verdict {
                    kind: VerdictKind::Return,
                    chain: None,
                },
            ],
        );

        // TCP non-SYN check
        self.add_rule(
            chain,
            vec![
                NftExpr::Meta {
                    key: MetaKey::L4proto,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: vec![IPPROTO_TCP],
                },
                NftExpr::PayloadLoad {
                    dest_register: 1,
                    base: PayloadBase::TransportHeader,
                    offset: 13,
                    len: 1,
                },
                NftExpr::Bitwise {
                    source_register: 1,
                    dest_register: 1,
                    len: 1,
                    mask: vec![0x12],
                    xor: vec![0x00],
                },
                NftExpr::Cmp {
                    op: CmpOp::Neq,
                    register: 1,
                    data: vec![0x02],
                },
                NftExpr::Verdict {
                    kind: VerdictKind::Return,
                    chain: None,
                },
            ],
        );

        // TCP reset mark -> reject with TCP RST
        self.add_rule(
            chain,
            vec![
                NftExpr::Meta {
                    key: MetaKey::L4proto,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: vec![IPPROTO_TCP],
                },
                NftExpr::Meta {
                    key: MetaKey::Mark,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: reset_mark,
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
                NftExpr::Reject {
                    reject_type: RejectType::TcpRst,
                    icmp_code: 0,
                },
            ],
        );

        self.create_exclude_rules(chain)?;

        let queue_num = effective_nfqueue(opts);
        let queue_expr = NftExpr::Queue {
            num: queue_num,
            total: 0,
            flags: NFT_QUEUE_FLAG_BYPASS,
        };

        self.add_rule(
            chain,
            vec![
                NftExpr::Meta {
                    key: MetaKey::L4proto,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: vec![IPPROTO_TCP],
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
                queue_expr.clone(),
            ],
        );

        if opts.auto_redirect_mark_mode {
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::L4proto,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![IPPROTO_UDP],
                    },
                    NftExpr::Counter {
                        bytes: 0,
                        packets: 0,
                    },
                    queue_expr.clone(),
                ],
            );
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::L4proto,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![IPPROTO_ICMP],
                    },
                    NftExpr::PayloadLoad {
                        dest_register: 1,
                        base: PayloadBase::TransportHeader,
                        offset: 0,
                        len: 2,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![Icmpv4Type::ECHO.as_u8(), 0],
                    },
                    NftExpr::Counter {
                        bytes: 0,
                        packets: 0,
                    },
                    queue_expr.clone(),
                ],
            );
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::L4proto,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![IPPROTO_ICMPV6],
                    },
                    NftExpr::PayloadLoad {
                        dest_register: 1,
                        base: PayloadBase::TransportHeader,
                        offset: 0,
                        len: 2,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![Icmpv6Type::ECHO_REQUEST.as_u8(), 0],
                    },
                    NftExpr::Counter {
                        bytes: 0,
                        packets: 0,
                    },
                    queue_expr,
                ],
            );
        }

        Ok(())
    }

    fn add_exclude_destination_ip_set(
        &mut self,
        chain: &NftChain,
        set_id: u32,
        set_name: &str,
        family: TableFamily,
        invert: bool,
    ) {
        let mut exprs = destination_ip_set_exprs(set_id, set_name, family, invert);
        exprs.push(NftExpr::Counter {
            bytes: 0,
            packets: 0,
        });
        exprs.push(NftExpr::Verdict {
            kind: VerdictKind::Return,
            chain: None,
        });
        self.add_rule(chain, exprs);
    }

    fn create_exclude_rules(&mut self, chain: &NftChain) -> Result<()> {
        let opts = self.cfg.tun_options;
        let chain_hook = chain.hook.unwrap_or(ChainHook::Prerouting);
        let chain_type = chain.chain_type.unwrap_or(ChainType::Filter);
        let input_mark = opts.auto_redirect_input_mark.to_ne_bytes().to_vec();
        let output_mark = opts.auto_redirect_output_mark.to_ne_bytes().to_vec();

        if opts.auto_redirect_mark_mode
            && chain_hook == ChainHook::Output
            && chain_type != ChainType::Filter
            && chain.name != "output_prematch"
        {
            if chain_type == ChainType::Route {
                let (id, name) = self.add_anon_set(
                    NftSetDatatype::InetProto,
                    false,
                    vec![
                        NftSetElement {
                            key: vec![IPPROTO_UDP],
                            interval_end: false,
                        },
                        NftSetElement {
                            key: vec![IPPROTO_ICMP],
                            interval_end: false,
                        },
                        NftSetElement {
                            key: vec![IPPROTO_ICMPV6],
                            interval_end: false,
                        },
                    ],
                );
                self.add_rule(
                    chain,
                    vec![
                        NftExpr::Meta {
                            key: MetaKey::L4proto,
                            register: 1,
                            source_register: false,
                        },
                        NftExpr::Lookup {
                            source_register: 1,
                            dest_register: 0,
                            set_id: id,
                            set_name: name,
                            invert: true,
                        },
                        NftExpr::Verdict {
                            kind: VerdictKind::Return,
                            chain: None,
                        },
                    ],
                );
            }
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::Mark,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: output_mark.clone(),
                    },
                    NftExpr::Counter {
                        bytes: 0,
                        packets: 0,
                    },
                    NftExpr::Verdict {
                        kind: VerdictKind::Return,
                        chain: None,
                    },
                ],
            );
            if chain_type == ChainType::Route {
                self.add_rule(
                    chain,
                    vec![
                        NftExpr::Ct {
                            key: CtKey::Mark,
                            register: 1,
                            source_register: false,
                        },
                        NftExpr::Cmp {
                            op: CmpOp::Eq,
                            register: 1,
                            data: output_mark.clone(),
                        },
                        NftExpr::Counter {
                            bytes: 0,
                            packets: 0,
                        },
                        NftExpr::Verdict {
                            kind: VerdictKind::Return,
                            chain: None,
                        },
                    ],
                );
                self.add_rule(
                    chain,
                    vec![
                        NftExpr::Ct {
                            key: CtKey::Direction,
                            register: 1,
                            source_register: false,
                        },
                        NftExpr::Cmp {
                            op: CmpOp::Eq,
                            register: 1,
                            data: vec![1],
                        },
                        NftExpr::Ct {
                            key: CtKey::Mark,
                            register: 1,
                            source_register: false,
                        },
                        NftExpr::Cmp {
                            op: CmpOp::Neq,
                            register: 1,
                            data: input_mark.clone(),
                        },
                        NftExpr::Counter {
                            bytes: 0,
                            packets: 0,
                        },
                        NftExpr::Verdict {
                            kind: VerdictKind::Return,
                            chain: None,
                        },
                    ],
                );
            }
        }

        if chain_type == ChainType::Nat {
            for mark_bytes in [&output_mark, &input_mark] {
                self.add_rule(
                    chain,
                    vec![
                        NftExpr::Ct {
                            key: CtKey::Mark,
                            register: 1,
                            source_register: false,
                        },
                        NftExpr::Cmp {
                            op: CmpOp::Eq,
                            register: 1,
                            data: mark_bytes.clone(),
                        },
                        NftExpr::Counter {
                            bytes: 0,
                            packets: 0,
                        },
                        NftExpr::Verdict {
                            kind: VerdictKind::Return,
                            chain: None,
                        },
                    ],
                );
            }
        }

        if chain_hook == ChainHook::Prerouting {
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::Iifname,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: nftables_ifname(&opts.name),
                    },
                    NftExpr::Counter {
                        bytes: 0,
                        packets: 0,
                    },
                    NftExpr::Verdict {
                        kind: VerdictKind::Return,
                        chain: None,
                    },
                ],
            );
            self.add_bridge_ingress_return(chain);

            if !opts.include_interface.is_empty() {
                if opts.include_interface.len() > 1 {
                    let elems = opts
                        .include_interface
                        .iter()
                        .map(|i| NftSetElement {
                            key: nftables_ifname(i),
                            interval_end: false,
                        })
                        .collect();
                    let (id, name) = self.add_anon_set(NftSetDatatype::IfName, false, elems);
                    self.add_rule(
                        chain,
                        vec![
                            NftExpr::Meta {
                                key: MetaKey::Iifname,
                                register: 1,
                                source_register: false,
                            },
                            NftExpr::Lookup {
                                source_register: 1,
                                dest_register: 0,
                                set_id: id,
                                set_name: name,
                                invert: true,
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                    );
                } else {
                    self.add_rule(
                        chain,
                        vec![
                            NftExpr::Meta {
                                key: MetaKey::Iifname,
                                register: 1,
                                source_register: false,
                            },
                            NftExpr::Cmp {
                                op: CmpOp::Neq,
                                register: 1,
                                data: nftables_ifname(&opts.include_interface[0]),
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                    );
                }
            }

            if !opts.exclude_interface.is_empty() {
                if opts.exclude_interface.len() > 1 {
                    let elems = opts
                        .exclude_interface
                        .iter()
                        .map(|i| NftSetElement {
                            key: nftables_ifname(i),
                            interval_end: false,
                        })
                        .collect();
                    let (id, name) = self.add_anon_set(NftSetDatatype::IfName, false, elems);
                    self.add_rule(
                        chain,
                        vec![
                            NftExpr::Meta {
                                key: MetaKey::Iifname,
                                register: 1,
                                source_register: false,
                            },
                            NftExpr::Lookup {
                                source_register: 1,
                                dest_register: 0,
                                set_id: id,
                                set_name: name,
                                invert: false,
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                    );
                } else {
                    self.add_rule(
                        chain,
                        vec![
                            NftExpr::Meta {
                                key: MetaKey::Iifname,
                                register: 1,
                                source_register: false,
                            },
                            NftExpr::Cmp {
                                op: CmpOp::Eq,
                                register: 1,
                                data: nftables_ifname(&opts.exclude_interface[0]),
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                    );
                }
            }

            if !opts.include_mac_address.is_empty() {
                self.add_rule(
                    chain,
                    vec![
                        NftExpr::Meta {
                            key: MetaKey::Iiftype,
                            register: 1,
                            source_register: false,
                        },
                        NftExpr::Cmp {
                            op: CmpOp::Neq,
                            register: 1,
                            data: ARPHRD_ETHER.to_ne_bytes().to_vec(),
                        },
                        NftExpr::Counter {
                            bytes: 0,
                            packets: 0,
                        },
                        NftExpr::Verdict {
                            kind: VerdictKind::Return,
                            chain: None,
                        },
                    ],
                );
                if opts.include_mac_address.len() > 1 {
                    let elems = opts
                        .include_mac_address
                        .iter()
                        .map(|m| NftSetElement {
                            key: m.to_vec(),
                            interval_end: false,
                        })
                        .collect();
                    let (id, name) = self.add_anon_set(NftSetDatatype::EtherAddr, false, elems);
                    self.add_rule(
                        chain,
                        vec![
                            NftExpr::PayloadLoad {
                                dest_register: 1,
                                base: PayloadBase::LLHeader,
                                offset: 6,
                                len: 6,
                            },
                            NftExpr::Lookup {
                                source_register: 1,
                                dest_register: 0,
                                set_id: id,
                                set_name: name,
                                invert: true,
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                    );
                } else {
                    self.add_rule(
                        chain,
                        vec![
                            NftExpr::PayloadLoad {
                                dest_register: 1,
                                base: PayloadBase::LLHeader,
                                offset: 6,
                                len: 6,
                            },
                            NftExpr::Cmp {
                                op: CmpOp::Neq,
                                register: 1,
                                data: opts.include_mac_address[0].to_vec(),
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                    );
                }
            }

            if !opts.exclude_mac_address.is_empty() {
                if opts.exclude_mac_address.len() > 1 {
                    let elems = opts
                        .exclude_mac_address
                        .iter()
                        .map(|m| NftSetElement {
                            key: m.to_vec(),
                            interval_end: false,
                        })
                        .collect();
                    let (id, name) = self.add_anon_set(NftSetDatatype::EtherAddr, false, elems);
                    self.add_rule(
                        chain,
                        vec![
                            NftExpr::PayloadLoad {
                                dest_register: 1,
                                base: PayloadBase::LLHeader,
                                offset: 6,
                                len: 6,
                            },
                            NftExpr::Lookup {
                                source_register: 1,
                                dest_register: 0,
                                set_id: id,
                                set_name: name,
                                invert: false,
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                    );
                } else {
                    self.add_rule(
                        chain,
                        vec![
                            NftExpr::PayloadLoad {
                                dest_register: 1,
                                base: PayloadBase::LLHeader,
                                offset: 6,
                                len: 6,
                            },
                            NftExpr::Cmp {
                                op: CmpOp::Eq,
                                register: 1,
                                data: opts.exclude_mac_address[0].to_vec(),
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                    );
                }
            }
        } else {
            // Output hook: UID filters
            if !opts.include_uid.is_empty() {
                if opts.include_uid.len() > 1
                    || opts.include_uid[0].start != opts.include_uid[0].end
                {
                    let elems = build_id_range_elements(&opts.include_uid);
                    let (id, name) = self.add_anon_set(NftSetDatatype::Uid, true, elems);
                    self.add_rule_with_comment(
                        chain,
                        vec![
                            NftExpr::Meta {
                                key: MetaKey::Skuid,
                                register: 1,
                                source_register: false,
                            },
                            NftExpr::Lookup {
                                source_register: 1,
                                dest_register: 0,
                                set_id: id,
                                set_name: name,
                                invert: true,
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                        "not a bug :(",
                    );
                } else {
                    self.add_rule(
                        chain,
                        vec![
                            NftExpr::Meta {
                                key: MetaKey::Skuid,
                                register: 1,
                                source_register: false,
                            },
                            NftExpr::Cmp {
                                op: CmpOp::Neq,
                                register: 1,
                                data: opts.include_uid[0].start.to_ne_bytes().to_vec(),
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                    );
                }
            }

            if !opts.exclude_uid.is_empty() {
                if opts.exclude_uid.len() > 1
                    || opts.exclude_uid[0].start != opts.exclude_uid[0].end
                {
                    let elems = build_id_range_elements(&opts.exclude_uid);
                    let (id, name) = self.add_anon_set(NftSetDatatype::Uid, true, elems);
                    self.add_rule_with_comment(
                        chain,
                        vec![
                            NftExpr::Meta {
                                key: MetaKey::Skuid,
                                register: 1,
                                source_register: false,
                            },
                            NftExpr::Lookup {
                                source_register: 1,
                                dest_register: 0,
                                set_id: id,
                                set_name: name,
                                invert: false,
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                        "not a bug :(",
                    );
                } else {
                    self.add_rule(
                        chain,
                        vec![
                            NftExpr::Meta {
                                key: MetaKey::Skuid,
                                register: 1,
                                source_register: false,
                            },
                            NftExpr::Cmp {
                                op: CmpOp::Eq,
                                register: 1,
                                data: opts.exclude_uid[0].start.to_ne_bytes().to_vec(),
                            },
                            NftExpr::Counter {
                                bytes: 0,
                                packets: 0,
                            },
                            NftExpr::Verdict {
                                kind: VerdictKind::Return,
                                chain: None,
                            },
                        ],
                    );
                }
            }
        }

        if !opts.inet4_route_address.is_empty() {
            let elems =
                build_ip_set_elements(TableFamily::Ipv4, &[], &opts.inet4_route_address, false);
            let (id, name) = self.add_anon_set(NftSetDatatype::IpAddr, true, elems);
            self.add_exclude_destination_ip_set(chain, id, &name, TableFamily::Ipv4, true);
        }

        if !opts.inet6_route_address.is_empty() {
            let elems =
                build_ip_set_elements(TableFamily::Ipv6, &[], &opts.inet6_route_address, false);
            let (id, name) = self.add_anon_set(NftSetDatatype::Ip6Addr, true, elems);
            self.add_exclude_destination_ip_set(chain, id, &name, TableFamily::Ipv6, true);
        }

        if !opts.inet4_route_exclude_address.is_empty() {
            let elems = build_ip_set_elements(
                TableFamily::Ipv4,
                &[],
                &opts.inet4_route_exclude_address,
                false,
            );
            let (id, name) = self.add_anon_set(NftSetDatatype::IpAddr, true, elems);
            self.add_exclude_destination_ip_set(chain, id, &name, TableFamily::Ipv4, false);
        }

        if !opts.inet6_route_exclude_address.is_empty() {
            let elems = build_ip_set_elements(
                TableFamily::Ipv6,
                &[],
                &opts.inet6_route_exclude_address,
                false,
            );
            let (id, name) = self.add_anon_set(NftSetDatatype::Ip6Addr, true, elems);
            self.add_exclude_destination_ip_set(chain, id, &name, TableFamily::Ipv6, false);
        }

        if opts.dns_mode_or_default() == DNS_MODE_HIJACK
            && (chain_type == ChainType::Nat
                || chain_type == ChainType::Filter
                || chain.name == "output_prematch")
            && (chain_hook == ChainHook::Prerouting
                || (opts.auto_redirect_mark_mode && chain_hook == ChainHook::Output))
        {
            if self.cfg.enable_ipv4 {
                self.create_dns_hijack_rules_for_family(
                    chain,
                    TableFamily::Ipv4,
                    LOCAL_ADDRESS_SET_V4_ID,
                    LOCAL_ADDRESS_SET_V4_NAME,
                )?;
            }
            if self.cfg.enable_ipv6 {
                self.create_dns_hijack_rules_for_family(
                    chain,
                    TableFamily::Ipv6,
                    LOCAL_ADDRESS_SET_V6_ID,
                    LOCAL_ADDRESS_SET_V6_NAME,
                )?;
            }
        }

        if self.cfg.enable_ipv4 {
            self.add_exclude_destination_ip_set(
                chain,
                LOCAL_ADDRESS_SET_V4_ID,
                LOCAL_ADDRESS_SET_V4_NAME,
                TableFamily::Ipv4,
                false,
            );
        }
        if self.cfg.enable_ipv6 {
            self.add_exclude_destination_ip_set(
                chain,
                LOCAL_ADDRESS_SET_V6_ID,
                LOCAL_ADDRESS_SET_V6_NAME,
                TableFamily::Ipv6,
                false,
            );
        }

        self.add_rule(
            chain,
            vec![
                NftExpr::Fib {
                    register: 1,
                    flag_saddr: false,
                    flag_daddr: true,
                    flag_mark: false,
                    flag_iif: false,
                    flag_oif: false,
                    result_oif: false,
                    result_oifname: false,
                    result_addrtype: true,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: RTN_LOCAL.to_ne_bytes().to_vec(),
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
                NftExpr::Verdict {
                    kind: VerdictKind::Return,
                    chain: None,
                },
            ],
        );

        if chain_type == ChainType::Nat || opts.exclude_mptcp {
            let mptcp_verdict = if opts.exclude_mptcp {
                VerdictKind::Return
            } else {
                VerdictKind::Drop
            };
            self.add_rule(
                chain,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::L4proto,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![IPPROTO_TCP],
                    },
                    NftExpr::Exthdr {
                        dest_register: 1,
                        ext_type: TCP_OPTION_MPTCP,
                        offset: 0,
                        len: 1,
                        flags: NFT_EXTHDR_F_PRESENT,
                        op: ExthdrOp::Tcpopt,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![1],
                    },
                    NftExpr::Counter {
                        bytes: 0,
                        packets: 0,
                    },
                    NftExpr::Verdict {
                        kind: mptcp_verdict,
                        chain: None,
                    },
                ],
            );
        }

        Ok(())
    }

    fn create_dns_hijack_rules_for_family(
        &mut self,
        chain: &NftChain,
        family: TableFamily,
        set_id: u32,
        set_name: &str,
    ) -> Result<()> {
        let (proto_set_id, proto_set_name) = self.add_anon_set(
            NftSetDatatype::InetProto,
            false,
            vec![
                NftSetElement {
                    key: vec![IPPROTO_TCP],
                    interval_end: false,
                },
                NftSetElement {
                    key: vec![IPPROTO_UDP],
                    interval_end: false,
                },
            ],
        );

        let dns_server_bytes = if family == TableFamily::Ipv4 {
            let servers = self.cfg.tun_options.inet4_dns_address()?;
            match servers.first() {
                Some(ip) => ip.octets().to_vec(),
                None => return Ok(()),
            }
        } else {
            let servers = self.cfg.tun_options.inet6_dns_address()?;
            match servers.first() {
                Some(ip) => ip.octets().to_vec(),
                None => return Ok(()),
            }
        };

        let mut exprs = vec![
            NftExpr::Meta {
                key: MetaKey::Nfproto,
                register: 1,
                source_register: false,
            },
            NftExpr::Cmp {
                op: CmpOp::Eq,
                register: 1,
                data: vec![family as u8],
            },
        ];

        if chain.hook == Some(ChainHook::Output) {
            exprs.push(NftExpr::Meta {
                key: MetaKey::Oifname,
                register: 1,
                source_register: false,
            });
            exprs.push(NftExpr::Cmp {
                op: CmpOp::Neq,
                register: 1,
                data: nftables_ifname("lo"),
            });
        } else {
            let (offset, len) = if family == TableFamily::Ipv4 {
                (12, 4)
            } else {
                (8, 16)
            };
            exprs.push(NftExpr::PayloadLoad {
                dest_register: 1,
                base: PayloadBase::NetworkHeader,
                offset,
                len,
            });
            exprs.push(NftExpr::Lookup {
                source_register: 1,
                dest_register: 0,
                set_id,
                set_name: set_name.to_string(),
                invert: false,
            });
        }

        exprs.extend([
            NftExpr::Meta {
                key: MetaKey::L4proto,
                register: 1,
                source_register: false,
            },
            NftExpr::Lookup {
                source_register: 1,
                dest_register: 0,
                set_id: proto_set_id,
                set_name: proto_set_name,
                invert: false,
            },
            NftExpr::PayloadLoad {
                dest_register: 1,
                base: PayloadBase::TransportHeader,
                offset: 2,
                len: 2,
            },
            NftExpr::Cmp {
                op: CmpOp::Eq,
                register: 1,
                data: 53u16.to_be_bytes().to_vec(),
            },
            NftExpr::Counter {
                bytes: 0,
                packets: 0,
            },
        ]);

        if chain.chain_type != Some(ChainType::Nat) {
            exprs.push(NftExpr::Verdict {
                kind: VerdictKind::Return,
                chain: None,
            });
        } else {
            exprs.push(NftExpr::Immediate {
                register: 1,
                data: dns_server_bytes,
            });
            exprs.push(NftExpr::Nat {
                nat_type: NatType::Dnat,
                family: u32::from(family as u8),
                reg_addr_min: 1,
                reg_addr_max: 0,
                reg_proto_min: 0,
                reg_proto_max: 0,
                flags: 0,
            });
        }

        self.add_rule(chain, exprs);
        Ok(())
    }

    fn create_unreachable(&mut self, chain: &NftChain) {
        if (self.cfg.enable_ipv4 && self.cfg.enable_ipv6) || !self.cfg.tun_options.strict_route {
            return;
        }
        let nf_proto = if self.cfg.enable_ipv4 {
            TableFamily::Ipv6
        } else {
            TableFamily::Ipv4
        };
        self.add_rule(
            chain,
            vec![
                NftExpr::Meta {
                    key: MetaKey::Nfproto,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: vec![nf_proto as u8],
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
                NftExpr::Reject {
                    reject_type: RejectType::IcmpUnreach,
                    icmp_code: 0,
                },
            ],
        );
    }

    fn create_redirect_port_reject(&mut self, chain: &NftChain) {
        self.add_rule(
            chain,
            vec![
                NftExpr::Meta {
                    key: MetaKey::L4proto,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: vec![IPPROTO_TCP],
                },
                NftExpr::PayloadLoad {
                    dest_register: 1,
                    base: PayloadBase::TransportHeader,
                    offset: 2,
                    len: 2,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: self.cfg.redirect_port.to_be_bytes().to_vec(),
                },
                NftExpr::Ct {
                    key: CtKey::Status,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Bitwise {
                    source_register: 1,
                    dest_register: 1,
                    len: 4,
                    mask: CONNTRACK_STATUS_DST_NAT.to_ne_bytes().to_vec(),
                    xor: vec![0; 4],
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: vec![0; 4],
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
                NftExpr::Reject {
                    reject_type: RejectType::TcpRst,
                    icmp_code: 0,
                },
            ],
        );
    }

    fn create_mark(&mut self, chain: &NftChain) {
        self.add_rule(
            chain,
            vec![
                NftExpr::Immediate {
                    register: 1,
                    data: self
                        .cfg
                        .tun_options
                        .auto_redirect_input_mark
                        .to_ne_bytes()
                        .to_vec(),
                },
                NftExpr::Meta {
                    key: MetaKey::Mark,
                    register: 1,
                    source_register: true,
                },
                NftExpr::Meta {
                    key: MetaKey::Mark,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Ct {
                    key: CtKey::Mark,
                    register: 1,
                    source_register: true,
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
                NftExpr::Verdict {
                    kind: VerdictKind::Return,
                    chain: None,
                },
            ],
        );
    }

    fn create_redirect(&mut self, chain: &NftChain, prefix_exprs: Vec<NftExpr>) {
        let opts = self.cfg.tun_options;
        let exprs_redirect = vec![
            NftExpr::Meta {
                key: MetaKey::L4proto,
                register: 1,
                source_register: false,
            },
            NftExpr::Cmp {
                op: CmpOp::Eq,
                register: 1,
                data: vec![IPPROTO_TCP],
            },
            NftExpr::Counter {
                bytes: 0,
                packets: 0,
            },
            NftExpr::Immediate {
                register: 1,
                data: self.cfg.redirect_port.to_be_bytes().to_vec(),
            },
            NftExpr::Redir {
                register_proto_min: 1,
                register_proto_max: 0,
                flags: NF_NAT_RANGE_PROTO_SPECIFIED,
            },
            NftExpr::Verdict {
                kind: VerdictKind::Return,
                chain: None,
            },
        ];

        if opts.inet4_loopback_address.is_empty() && opts.inet6_loopback_address.is_empty() {
            let mut exprs = prefix_exprs;
            if self.cfg.enable_ipv4 && !self.cfg.enable_ipv6 {
                exprs.push(NftExpr::Meta {
                    key: MetaKey::Nfproto,
                    register: 1,
                    source_register: false,
                });
                exprs.push(NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: vec![TableFamily::Ipv4 as u8],
                });
            } else if !self.cfg.enable_ipv4 && self.cfg.enable_ipv6 {
                exprs.push(NftExpr::Meta {
                    key: MetaKey::Nfproto,
                    register: 1,
                    source_register: false,
                });
                exprs.push(NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: vec![TableFamily::Ipv6 as u8],
                });
            }
            exprs.extend(exprs_redirect);
            self.add_rule(chain, exprs);
        } else {
            if self.cfg.enable_ipv4 {
                let mut exprs4 = prefix_exprs.clone();
                if !opts.inet4_loopback_address.is_empty() {
                    exprs4.extend(destination_ip_set_exprs(
                        LOOPBACK_REDIRECT_SET_V4_ID,
                        LOOPBACK_REDIRECT_SET_V4_NAME,
                        TableFamily::Ipv4,
                        true,
                    ));
                } else {
                    exprs4.push(NftExpr::Meta {
                        key: MetaKey::Nfproto,
                        register: 1,
                        source_register: false,
                    });
                    exprs4.push(NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![TableFamily::Ipv4 as u8],
                    });
                }
                exprs4.extend(exprs_redirect.clone());
                self.add_rule(chain, exprs4);
            }
            if self.cfg.enable_ipv6 {
                let mut exprs6 = prefix_exprs;
                if !opts.inet6_loopback_address.is_empty() {
                    exprs6.extend(destination_ip_set_exprs(
                        LOOPBACK_REDIRECT_SET_V6_ID,
                        LOOPBACK_REDIRECT_SET_V6_NAME,
                        TableFamily::Ipv6,
                        true,
                    ));
                } else {
                    exprs6.push(NftExpr::Meta {
                        key: MetaKey::Nfproto,
                        register: 1,
                        source_register: false,
                    });
                    exprs6.push(NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: vec![TableFamily::Ipv6 as u8],
                    });
                }
                exprs6.extend(exprs_redirect);
                self.add_rule(chain, exprs6);
            }
        }
    }

    fn create_loopback_reroute(&mut self, chain: &NftChain) {
        let opts = self.cfg.tun_options;
        let input_mark = opts.auto_redirect_input_mark.to_ne_bytes().to_vec();
        let base_exprs = vec![
            NftExpr::Meta {
                key: MetaKey::L4proto,
                register: 1,
                source_register: false,
            },
            NftExpr::Cmp {
                op: CmpOp::Eq,
                register: 1,
                data: vec![IPPROTO_TCP],
            },
            NftExpr::Meta {
                key: MetaKey::Mark,
                register: 1,
                source_register: false,
            },
            NftExpr::Cmp {
                op: CmpOp::Neq,
                register: 1,
                data: input_mark.clone(),
            },
        ];

        let create_mark_exprs = if chain.hook == Some(ChainHook::Prerouting) {
            vec![
                NftExpr::Immediate {
                    register: 1,
                    data: input_mark,
                },
                NftExpr::Meta {
                    key: MetaKey::Mark,
                    register: 1,
                    source_register: true,
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
            ]
        } else {
            vec![
                NftExpr::Immediate {
                    register: 1,
                    data: input_mark,
                },
                NftExpr::Meta {
                    key: MetaKey::Mark,
                    register: 1,
                    source_register: true,
                },
                NftExpr::Meta {
                    key: MetaKey::Mark,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Ct {
                    key: CtKey::Mark,
                    register: 1,
                    source_register: true,
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
            ]
        };

        if self.cfg.enable_ipv4 && !opts.inet4_loopback_address.is_empty() {
            let mut exprs4 = base_exprs.clone();
            exprs4.extend(destination_ip_set_exprs(
                LOOPBACK_REDIRECT_SET_V4_ID,
                LOOPBACK_REDIRECT_SET_V4_NAME,
                TableFamily::Ipv4,
                false,
            ));
            exprs4.extend(create_mark_exprs.clone());
            self.add_rule(chain, exprs4);
        }
        if self.cfg.enable_ipv6 && !opts.inet6_loopback_address.is_empty() {
            let mut exprs6 = base_exprs;
            exprs6.extend(destination_ip_set_exprs(
                LOOPBACK_REDIRECT_SET_V6_ID,
                LOOPBACK_REDIRECT_SET_V6_NAME,
                TableFamily::Ipv6,
                false,
            ));
            exprs6.extend(create_mark_exprs);
            self.add_rule(chain, exprs6);
        }
    }
}

/// Builds the complete `NftRuleset` for `autoRedirect.setupNFTables()`.
pub fn build_nftables_ruleset(cfg: &NftBuildConfig<'_>) -> Result<NftRuleset> {
    let mut b = RulesetBuilder::new(cfg);
    let opts = cfg.tun_options;

    b.create_local_address_sets();
    b.create_loopback_address_sets();
    b.create_pre_match_chains()?;

    if !should_skip_output_chain(opts) {
        let output_nat_priority = PRIORITY_MANGLE + 2;
        let chain_output = b.add_chain(
            "output",
            ChainHook::Output,
            output_nat_priority,
            ChainType::Nat,
        );
        if opts.auto_redirect_mark_mode {
            b.create_exclude_rules(&chain_output)?;
            b.create_unreachable(&chain_output);
            b.create_redirect(&chain_output, Vec::new());
            if !opts.inet4_loopback_address.is_empty() || !opts.inet6_loopback_address.is_empty() {
                let chain_output_route = b.add_chain(
                    "output_route",
                    ChainHook::Output,
                    output_nat_priority,
                    ChainType::Route,
                );
                b.create_loopback_reroute(&chain_output_route);
            }
            let chain_output_udp = b.add_chain(
                "output_udp_icmp",
                ChainHook::Output,
                output_nat_priority,
                ChainType::Route,
            );
            b.create_exclude_rules(&chain_output_udp)?;
            b.create_unreachable(&chain_output_udp);
            b.create_mark(&chain_output_udp);
        } else {
            b.create_redirect(
                &chain_output,
                vec![
                    NftExpr::Meta {
                        key: MetaKey::Oifname,
                        register: 1,
                        source_register: false,
                    },
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        register: 1,
                        data: nftables_ifname(&opts.name),
                    },
                ],
            );
        }
    }

    if cfg.has_redirect_server {
        let chain_input = b.add_chain(
            "input",
            ChainHook::Input,
            PRIORITY_FILTER,
            ChainType::Filter,
        );
        b.create_redirect_port_reject(&chain_input);
    }

    let prerouting_nat_priority = PRIORITY_NAT_DEST + 2;
    let prerouting_route_priority = PRIORITY_NAT_DEST + 3;
    let chain_prerouting = b.add_chain(
        "prerouting",
        ChainHook::Prerouting,
        prerouting_nat_priority,
        ChainType::Nat,
    );
    b.create_exclude_rules(&chain_prerouting)?;
    b.create_unreachable(&chain_prerouting);
    b.create_redirect(&chain_prerouting, Vec::new());

    if opts.auto_redirect_mark_mode {
        b.create_mark(&chain_prerouting);
        if !opts.inet4_loopback_address.is_empty() || !opts.inet6_loopback_address.is_empty() {
            let chain_prerouting_filter = b.add_chain(
                "prerouting_filter",
                ChainHook::Prerouting,
                prerouting_nat_priority,
                ChainType::Filter,
            );
            b.create_loopback_reroute(&chain_prerouting_filter);
        }
        let chain_prerouting_udp = b.add_chain(
            "prerouting_udp_icmp",
            ChainHook::Prerouting,
            prerouting_route_priority,
            ChainType::Filter,
        );
        let (proto_id, proto_name) = b.add_anon_set(
            NftSetDatatype::InetProto,
            false,
            vec![
                NftSetElement {
                    key: vec![IPPROTO_UDP],
                    interval_end: false,
                },
                NftSetElement {
                    key: vec![IPPROTO_ICMP],
                    interval_end: false,
                },
                NftSetElement {
                    key: vec![IPPROTO_ICMPV6],
                    interval_end: false,
                },
            ],
        );
        b.add_rule(
            &chain_prerouting_udp,
            vec![
                NftExpr::Meta {
                    key: MetaKey::L4proto,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Lookup {
                    source_register: 1,
                    dest_register: 0,
                    set_id: proto_id,
                    set_name: proto_name,
                    invert: true,
                },
                NftExpr::Verdict {
                    kind: VerdictKind::Return,
                    chain: None,
                },
            ],
        );
        b.add_rule(
            &chain_prerouting_udp,
            vec![
                NftExpr::Meta {
                    key: MetaKey::Iifname,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: nftables_ifname(&opts.name),
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
                NftExpr::Verdict {
                    kind: VerdictKind::Return,
                    chain: None,
                },
            ],
        );
        b.add_bridge_ingress_return(&chain_prerouting_udp);
        let input_mark_bytes = opts.auto_redirect_input_mark.to_ne_bytes().to_vec();
        let output_mark_bytes = opts.auto_redirect_output_mark.to_ne_bytes().to_vec();
        b.add_rule(
            &chain_prerouting_udp,
            vec![
                NftExpr::Meta {
                    key: MetaKey::Iifname,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Neq,
                    register: 1,
                    data: nftables_ifname(&opts.name),
                },
                NftExpr::Ct {
                    key: CtKey::Mark,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Eq,
                    register: 1,
                    data: input_mark_bytes.clone(),
                },
                NftExpr::Meta {
                    key: MetaKey::Mark,
                    register: 1,
                    source_register: true,
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
            ],
        );
        b.add_rule(
            &chain_prerouting_udp,
            vec![
                NftExpr::Ct {
                    key: CtKey::Mark,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Cmp {
                    op: CmpOp::Neq,
                    register: 1,
                    data: input_mark_bytes,
                },
                NftExpr::Immediate {
                    register: 1,
                    data: output_mark_bytes,
                },
                NftExpr::Meta {
                    key: MetaKey::Mark,
                    register: 1,
                    source_register: true,
                },
                NftExpr::Meta {
                    key: MetaKey::Mark,
                    register: 1,
                    source_register: false,
                },
                NftExpr::Ct {
                    key: CtKey::Mark,
                    register: 1,
                    source_register: true,
                },
                NftExpr::Counter {
                    bytes: 0,
                    packets: 0,
                },
            ],
        );
    }

    Ok(NftRuleset {
        table: b.table,
        sets: b.sets,
        chains: b.chains,
        rules: b.rules,
    })
}

/// Computes updated local address sets (`inet4_local_address_set` / `inet6_local_address_set`)
/// when local addresses change (`nftablesCreateLocalAddressSets` with non-empty `lastAddresses`).
pub fn build_local_address_sets_update(
    table_name: &str,
    enable_ipv4: bool,
    enable_ipv6: bool,
    new_addresses: &[IpPrefix],
    last_addresses: &[IpPrefix],
) -> Vec<NftSet> {
    let mut updated = Vec::new();
    if enable_ipv4 {
        let new_v4: Vec<IpPrefix> = new_addresses
            .iter()
            .copied()
            .filter(IpPrefix::is_ipv4)
            .collect();
        let old_v4: Vec<IpPrefix> = last_addresses
            .iter()
            .copied()
            .filter(IpPrefix::is_ipv4)
            .collect();
        if last_addresses.is_empty() || new_v4 != old_v4 {
            updated.push(NftSet {
                table: table_name.to_string(),
                family: TableFamily::Inet,
                id: LOCAL_ADDRESS_SET_V4_ID,
                name: LOCAL_ADDRESS_SET_V4_NAME.to_string(),
                anonymous: false,
                constant: false,
                interval: true,
                key_type: NftSetDatatype::IpAddr,
                elements: build_ip_set_elements(TableFamily::Ipv4, &[], &new_v4, false),
            });
        }
    }
    if enable_ipv6 {
        let new_v6: Vec<IpPrefix> = new_addresses
            .iter()
            .copied()
            .filter(IpPrefix::is_ipv6)
            .collect();
        let old_v6: Vec<IpPrefix> = last_addresses
            .iter()
            .copied()
            .filter(IpPrefix::is_ipv6)
            .collect();
        if last_addresses.is_empty() || new_v6 != old_v6 {
            updated.push(NftSet {
                table: table_name.to_string(),
                family: TableFamily::Inet,
                id: LOCAL_ADDRESS_SET_V6_ID,
                name: LOCAL_ADDRESS_SET_V6_NAME.to_string(),
                anonymous: false,
                constant: false,
                interval: true,
                key_type: NftSetDatatype::Ip6Addr,
                elements: build_ip_set_elements(TableFamily::Ipv6, &[], &new_v6, false),
            });
        }
    }
    updated
}
