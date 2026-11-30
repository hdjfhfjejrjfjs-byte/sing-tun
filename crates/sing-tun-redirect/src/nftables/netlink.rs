//! Pure-Rust Netlink (`NETLINK_NETFILTER` / `NFNL_SUBSYS_NFTABLES`) wire encoder, decoder,
//! and Linux kernel executor + generational Docker ruleset monitor.

use sing_tun_core::{Result, TunError};

use crate::nftables::docker::{DockerMonitorEvent, DockerReconcilePlan};
use crate::nftables::expr::{
    ChainHook, ChainType, CmpOp, CtKey, ExthdrOp, MetaKey, NatType, NftChain, NftExpr, NftRule,
    NftSet, NftSetElement, NftTable, PayloadBase, RejectType, TableFamily, VerdictKind,
};
use crate::nftables::rules::NftRuleset;

// Generic Netlink constants
pub const NETLINK_NETFILTER: i32 = 12;
pub const NFNL_SUBSYS_NFTABLES: u16 = 10;
pub const NFNLGRP_NFTABLES: u32 = 7;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_MULTI: u16 = 0x0002;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_DUMP: u16 = 0x0300;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLM_F_APPEND: u16 = 0x0800;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const NLA_F_NESTED: u16 = 0x8000;
pub const NLA_TYPE_MASK: u16 = 0x3fff;

pub const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
pub const NFNL_MSG_BATCH_END: u16 = 0x11;

// nf_tables message types
pub const NFT_MSG_NEWTABLE: u16 = 0;
pub const NFT_MSG_GETTABLE: u16 = 1;
pub const NFT_MSG_DELTABLE: u16 = 2;
pub const NFT_MSG_NEWCHAIN: u16 = 3;
pub const NFT_MSG_GETCHAIN: u16 = 4;
pub const NFT_MSG_DELCHAIN: u16 = 5;
pub const NFT_MSG_NEWRULE: u16 = 6;
pub const NFT_MSG_GETRULE: u16 = 7;
pub const NFT_MSG_DELRULE: u16 = 8;
pub const NFT_MSG_NEWSET: u16 = 9;
pub const NFT_MSG_GETSET: u16 = 10;
pub const NFT_MSG_DELSET: u16 = 11;
pub const NFT_MSG_NEWSETELEM: u16 = 12;
pub const NFT_MSG_GETSETELEM: u16 = 13;
pub const NFT_MSG_DELSETELEM: u16 = 14;

// Table attributes
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_TABLE_FLAGS: u16 = 2;

// Chain attributes
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;

// Set attributes
const NFTA_SET_TABLE: u16 = 1;
const NFTA_SET_NAME: u16 = 2;
const NFTA_SET_FLAGS: u16 = 3;
const NFTA_SET_KEY_TYPE: u16 = 4;
const NFTA_SET_KEY_LEN: u16 = 5;
const NFTA_SET_ID: u16 = 10;

const NFT_SET_ANONYMOUS: u32 = 0x1;
const NFT_SET_CONSTANT: u32 = 0x2;
const NFT_SET_INTERVAL: u32 = 0x4;

// Set elem attributes
const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_SET_ELEM_LIST_SET_ID: u16 = 4;

const NFTA_LIST_ELEM: u16 = 1;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_FLAGS: u16 = 3;
const NFT_SET_ELEM_INTERVAL_END: u32 = 0x1;

// Data / Verdict attributes
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_VERDICT_CHAIN: u16 = 2;

// Rule attributes
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_HANDLE: u16 = 3;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_RULE_POSITION: u16 = 6;
const NFTA_RULE_USERDATA: u16 = 7;

const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;

/// Parsed Netlink header (`nlmsghdr`) + slice view of payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NlMsgView<'a> {
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    pub payload: &'a [u8],
}

/// Decoded high-level nftables Netlink message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedNftMessage {
    BatchBegin,
    BatchEnd,
    NewTable(NftTable),
    DelTable(NftTable),
    NewChain(NftChain),
    NewSet(NftSet),
    NewSetElem {
        table: String,
        family: TableFamily,
        set_name: String,
        set_id: u32,
        elements: Vec<NftSetElement>,
    },
    FlushSet {
        table: String,
        family: TableFamily,
        set_name: String,
    },
    NewRule {
        rule: NftRule,
        append: bool,
    },
    DelRule(NftRule),
    Other(u16),
}

#[inline]
pub(crate) fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

pub(crate) fn push_nla(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let nla_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = nl_align(payload.len()) - payload.len();
    for _ in 0..pad {
        buf.push(0);
    }
}

pub(crate) fn push_nla_str(buf: &mut Vec<u8>, attr_type: u16, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    push_nla(buf, attr_type, &bytes);
}

pub(crate) fn push_nla_be32(buf: &mut Vec<u8>, attr_type: u16, val: u32) {
    push_nla(buf, attr_type, &val.to_be_bytes());
}

pub(crate) fn push_nla_be64(buf: &mut Vec<u8>, attr_type: u16, val: u64) {
    push_nla(buf, attr_type, &val.to_be_bytes());
}

pub(crate) fn push_nla_be16(buf: &mut Vec<u8>, attr_type: u16, val: u16) {
    push_nla(buf, attr_type, &val.to_be_bytes());
}

pub(crate) fn push_nla_nested(buf: &mut Vec<u8>, attr_type: u16, f: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    f(&mut inner);
    push_nla(buf, attr_type | NLA_F_NESTED, &inner);
}

fn push_nlmsg(
    out: &mut Vec<u8>,
    msg_type: u16,
    flags: u16,
    seq: u32,
    family: u8,
    res_id: u16,
    attrs: &[u8],
) {
    let total_len = 16 + 4 + nl_align(attrs.len());
    out.extend_from_slice(&(total_len as u32).to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // pid
                                                // nfgenmsg
    out.push(family);
    out.push(0); // NFNETLINK_V0
    out.extend_from_slice(&res_id.to_be_bytes());
    out.extend_from_slice(attrs);
    let pad = nl_align(attrs.len()) - attrs.len();
    for _ in 0..pad {
        out.push(0);
    }
}

pub const fn nft_nlmsg_type(sub_type: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | sub_type
}

fn push_batch_begin(out: &mut Vec<u8>, seq: &mut u32) {
    push_nlmsg(
        out,
        NFNL_MSG_BATCH_BEGIN,
        NLM_F_REQUEST,
        *seq,
        0,
        NFNL_SUBSYS_NFTABLES,
        &[],
    );
    *seq = seq.wrapping_add(1);
}

fn push_batch_end(out: &mut Vec<u8>, seq: &mut u32) {
    push_nlmsg(
        out,
        NFNL_MSG_BATCH_END,
        NLM_F_REQUEST,
        *seq,
        0,
        NFNL_SUBSYS_NFTABLES,
        &[],
    );
    *seq = seq.wrapping_add(1);
}

pub fn encode_expr(out: &mut Vec<u8>, expr: &NftExpr) {
    push_nla_nested(out, NFTA_LIST_ELEM, |elem| match expr {
        NftExpr::Meta {
            key,
            register,
            source_register,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "meta");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 2, *key as u32); // NFTA_META_KEY
                if *source_register {
                    push_nla_be32(d, 3, *register); // NFTA_META_SREG
                } else {
                    push_nla_be32(d, 1, *register); // NFTA_META_DREG
                }
            });
        }
        NftExpr::Cmp { op, register, data } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "cmp");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 1, *register); // NFTA_CMP_SREG
                push_nla_be32(d, 2, *op as u32); // NFTA_CMP_OP
                push_nla_nested(d, 3, |v| {
                    push_nla(v, NFTA_DATA_VALUE, data);
                });
            });
        }
        NftExpr::Lookup {
            source_register,
            dest_register,
            set_id,
            set_name,
            invert,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "lookup");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_str(d, 1, set_name); // NFTA_LOOKUP_SET
                push_nla_be32(d, 2, *source_register); // NFTA_LOOKUP_SREG
                if *dest_register != 0 {
                    push_nla_be32(d, 3, *dest_register); // NFTA_LOOKUP_DREG
                }
                if *set_id != 0 {
                    push_nla_be32(d, 4, *set_id); // NFTA_LOOKUP_SET_ID
                }
                if *invert {
                    push_nla_be32(d, 5, 1); // NFTA_LOOKUP_FLAGS = NFT_LOOKUP_F_INV
                }
            });
        }
        NftExpr::PayloadLoad {
            dest_register,
            base,
            offset,
            len,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "payload");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 1, *dest_register); // NFTA_PAYLOAD_DREG
                push_nla_be32(d, 2, *base as u32); // NFTA_PAYLOAD_BASE
                push_nla_be32(d, 3, *offset); // NFTA_PAYLOAD_OFFSET
                push_nla_be32(d, 4, *len); // NFTA_PAYLOAD_LEN
            });
        }
        NftExpr::Bitwise {
            source_register,
            dest_register,
            len,
            mask,
            xor,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "bitwise");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 1, *source_register);
                push_nla_be32(d, 2, *dest_register);
                push_nla_be32(d, 3, *len);
                push_nla_nested(d, 4, |v| push_nla(v, NFTA_DATA_VALUE, mask));
                push_nla_nested(d, 5, |v| push_nla(v, NFTA_DATA_VALUE, xor));
            });
        }
        NftExpr::Immediate { register, data } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "immediate");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 1, *register); // NFTA_IMMEDIATE_DREG
                push_nla_nested(d, 2, |v| {
                    push_nla(v, NFTA_DATA_VALUE, data);
                });
            });
        }
        NftExpr::Verdict { kind, chain } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "immediate");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 1, 0); // NFT_REG_VERDICT = 0
                push_nla_nested(d, 2, |v| {
                    push_nla_nested(v, NFTA_DATA_VERDICT, |vd| {
                        push_nla_be32(vd, NFTA_VERDICT_CODE, (*kind as i32) as u32);
                        if let Some(ch) = chain {
                            push_nla_str(vd, NFTA_VERDICT_CHAIN, ch);
                        }
                    });
                });
            });
        }
        NftExpr::Ct {
            key,
            register,
            source_register,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "ct");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 2, *key as u32); // NFTA_CT_KEY
                if *source_register {
                    push_nla_be32(d, 4, *register); // NFTA_CT_SREG
                } else {
                    push_nla_be32(d, 1, *register); // NFTA_CT_DREG
                }
            });
        }
        NftExpr::Counter { bytes, packets } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "counter");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be64(d, 1, *bytes);
                push_nla_be64(d, 2, *packets);
            });
        }
        NftExpr::Reject {
            reject_type,
            icmp_code,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "reject");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 1, *reject_type as u32);
                push_nla(d, 2, &[*icmp_code]);
            });
        }
        NftExpr::Queue { num, total, flags } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "queue");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be16(d, 1, *num);
                if *total != 0 {
                    push_nla_be16(d, 2, *total);
                }
                if *flags != 0 {
                    push_nla_be16(d, 3, *flags);
                }
            });
        }
        NftExpr::Redir {
            register_proto_min,
            register_proto_max,
            flags,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "redir");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                if *register_proto_min != 0 {
                    push_nla_be32(d, 1, *register_proto_min);
                }
                if *register_proto_max != 0 {
                    push_nla_be32(d, 2, *register_proto_max);
                }
                if *flags != 0 {
                    push_nla_be32(d, 3, *flags);
                }
            });
        }
        NftExpr::Nat {
            nat_type,
            family,
            reg_addr_min,
            reg_addr_max,
            reg_proto_min,
            reg_proto_max,
            flags,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "nat");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 1, *nat_type as u32);
                push_nla_be32(d, 2, *family);
                if *reg_addr_min != 0 {
                    push_nla_be32(d, 3, *reg_addr_min);
                }
                if *reg_addr_max != 0 {
                    push_nla_be32(d, 4, *reg_addr_max);
                }
                if *reg_proto_min != 0 {
                    push_nla_be32(d, 5, *reg_proto_min);
                }
                if *reg_proto_max != 0 {
                    push_nla_be32(d, 6, *reg_proto_max);
                }
                if *flags != 0 {
                    push_nla_be32(d, 7, *flags);
                }
            });
        }
        NftExpr::Masq {
            flags,
            reg_proto_min,
            reg_proto_max,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "masq");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                if *flags != 0 {
                    push_nla_be32(d, 1, *flags);
                }
                if *reg_proto_min != 0 {
                    push_nla_be32(d, 2, *reg_proto_min);
                }
                if *reg_proto_max != 0 {
                    push_nla_be32(d, 3, *reg_proto_max);
                }
            });
        }
        NftExpr::TProxy {
            family,
            reg_addr,
            reg_port,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "tproxy");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 1, u32::from(*family));
                if *reg_addr != 0 {
                    push_nla_be32(d, 2, *reg_addr);
                }
                if *reg_port != 0 {
                    push_nla_be32(d, 3, *reg_port);
                }
            });
        }
        NftExpr::Fib {
            register,
            flag_saddr,
            flag_daddr,
            flag_mark,
            flag_iif,
            flag_oif,
            result_oif,
            result_oifname,
            result_addrtype,
        } => {
            let mut flags = 0u32;
            if *flag_saddr {
                flags |= 1;
            }
            if *flag_daddr {
                flags |= 2;
            }
            if *flag_mark {
                flags |= 4;
            }
            if *flag_iif {
                flags |= 8;
            }
            if *flag_oif {
                flags |= 16;
            }
            let result = if *result_oif {
                1u32
            } else if *result_oifname {
                2u32
            } else if *result_addrtype {
                3u32
            } else {
                0u32
            };
            push_nla_str(elem, NFTA_EXPR_NAME, "fib");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 1, *register); // NFTA_FIB_DREG
                push_nla_be32(d, 2, result); // NFTA_FIB_RESULT
                push_nla_be32(d, 3, flags); // NFTA_FIB_FLAGS
            });
        }
        NftExpr::Exthdr {
            dest_register,
            ext_type,
            offset,
            len,
            flags,
            op,
        } => {
            push_nla_str(elem, NFTA_EXPR_NAME, "exthdr");
            push_nla_nested(elem, NFTA_EXPR_DATA, |d| {
                push_nla_be32(d, 1, *dest_register);
                push_nla(d, 2, &[*ext_type]);
                push_nla_be32(d, 3, *offset);
                push_nla_be32(d, 4, *len);
                if *flags != 0 {
                    push_nla_be32(d, 5, *flags);
                }
                if *op != ExthdrOp::Ipv6 {
                    push_nla_be32(d, 6, *op as u32);
                }
            });
        }
    });
}

fn push_new_set_and_elems(out: &mut Vec<u8>, seq: &mut u32, set: &NftSet) {
    let mut attrs = Vec::new();
    push_nla_str(&mut attrs, NFTA_SET_TABLE, &set.table);
    push_nla_str(&mut attrs, NFTA_SET_NAME, &set.name);
    let mut flags = 0u32;
    if set.anonymous {
        flags |= NFT_SET_ANONYMOUS;
    }
    if set.constant {
        flags |= NFT_SET_CONSTANT;
    }
    if set.interval {
        flags |= NFT_SET_INTERVAL;
    }
    push_nla_be32(&mut attrs, NFTA_SET_FLAGS, flags);
    push_nla_be32(&mut attrs, NFTA_SET_KEY_TYPE, set.key_type.nft_magic());
    push_nla_be32(&mut attrs, NFTA_SET_KEY_LEN, set.key_type.byte_len());
    push_nla_be32(&mut attrs, NFTA_SET_ID, set.id);
    push_nlmsg(
        out,
        nft_nlmsg_type(NFT_MSG_NEWSET),
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
        *seq,
        set.family as u8,
        0,
        &attrs,
    );
    *seq = seq.wrapping_add(1);

    push_set_elem_chunks(out, seq, set);
}

fn push_set_elem_chunks(out: &mut Vec<u8>, seq: &mut u32, set: &NftSet) {
    for chunk in set.elements.chunks(1000) {
        let mut attrs = Vec::new();
        push_nla_str(&mut attrs, NFTA_SET_ELEM_LIST_TABLE, &set.table);
        push_nla_str(&mut attrs, NFTA_SET_ELEM_LIST_SET, &set.name);
        push_nla_be32(&mut attrs, NFTA_SET_ELEM_LIST_SET_ID, set.id);
        push_nla_nested(&mut attrs, NFTA_SET_ELEM_LIST_ELEMENTS, |list| {
            for el in chunk {
                push_nla_nested(list, NFTA_LIST_ELEM, |e| {
                    if el.interval_end {
                        push_nla_be32(e, NFTA_SET_ELEM_FLAGS, NFT_SET_ELEM_INTERVAL_END);
                    }
                    push_nla_nested(e, NFTA_SET_ELEM_KEY, |k| {
                        push_nla(k, NFTA_DATA_VALUE, &el.key);
                    });
                });
            }
        });
        push_nlmsg(
            out,
            nft_nlmsg_type(NFT_MSG_NEWSETELEM),
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            *seq,
            set.family as u8,
            0,
            &attrs,
        );
        *seq = seq.wrapping_add(1);
    }
}

fn push_new_rule(out: &mut Vec<u8>, seq: &mut u32, rule: &NftRule, append: bool) {
    let mut attrs = Vec::new();
    push_nla_str(&mut attrs, NFTA_RULE_TABLE, &rule.table);
    push_nla_str(&mut attrs, NFTA_RULE_CHAIN, &rule.chain);
    push_nla_nested(&mut attrs, NFTA_RULE_EXPRESSIONS, |list| {
        for ex in &rule.exprs {
            encode_expr(list, ex);
        }
    });
    if !rule.userdata.is_empty() {
        push_nla(&mut attrs, NFTA_RULE_USERDATA, &rule.userdata);
    }
    if rule.position != 0 {
        push_nla_be64(&mut attrs, NFTA_RULE_POSITION, rule.position);
    }
    let mut flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK;
    if append {
        flags |= NLM_F_APPEND;
    }
    push_nlmsg(
        out,
        nft_nlmsg_type(NFT_MSG_NEWRULE),
        flags,
        *seq,
        rule.family as u8,
        0,
        &attrs,
    );
    *seq = seq.wrapping_add(1);
}

fn push_del_rule(out: &mut Vec<u8>, seq: &mut u32, rule: &NftRule) {
    let mut attrs = Vec::new();
    push_nla_str(&mut attrs, NFTA_RULE_TABLE, &rule.table);
    push_nla_str(&mut attrs, NFTA_RULE_CHAIN, &rule.chain);
    if rule.handle != 0 {
        push_nla_be64(&mut attrs, NFTA_RULE_HANDLE, rule.handle);
    }
    push_nlmsg(
        out,
        nft_nlmsg_type(NFT_MSG_DELRULE),
        NLM_F_REQUEST | NLM_F_ACK,
        *seq,
        rule.family as u8,
        0,
        &attrs,
    );
    *seq = seq.wrapping_add(1);
}

/// Encodes an entire [`NftRuleset`] into an atomic Netlink `NFNL_SUBSYS_NFTABLES` batch buffer.
pub fn encode_setup_ruleset_batch(ruleset: &NftRuleset, start_seq: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(4096);
    let mut seq = start_seq;
    push_batch_begin(&mut out, &mut seq);

    // Table
    let mut table_attrs = Vec::new();
    push_nla_str(&mut table_attrs, NFTA_TABLE_NAME, &ruleset.table.name);
    push_nla_be32(&mut table_attrs, NFTA_TABLE_FLAGS, 0);
    push_nlmsg(
        &mut out,
        nft_nlmsg_type(NFT_MSG_NEWTABLE),
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
        seq,
        ruleset.table.family as u8,
        0,
        &table_attrs,
    );
    seq = seq.wrapping_add(1);

    // Sets
    for set in &ruleset.sets {
        push_new_set_and_elems(&mut out, &mut seq, set);
    }

    // Chains
    for chain in &ruleset.chains {
        let mut attrs = Vec::new();
        push_nla_str(&mut attrs, NFTA_CHAIN_TABLE, &chain.table);
        push_nla_str(&mut attrs, NFTA_CHAIN_NAME, &chain.name);
        if let (Some(hook), Some(prio)) = (chain.hook, chain.priority) {
            push_nla_nested(&mut attrs, NFTA_CHAIN_HOOK, |h| {
                push_nla_be32(h, NFTA_HOOK_HOOKNUM, hook as u32);
                push_nla_be32(h, NFTA_HOOK_PRIORITY, prio as u32);
            });
        }
        if let Some(accept) = chain.policy_accept {
            let pol = if accept { 1u32 } else { 0u32 };
            push_nla_be32(&mut attrs, NFTA_CHAIN_POLICY, pol);
        }
        if let Some(ct) = chain.chain_type {
            push_nla_str(&mut attrs, NFTA_CHAIN_TYPE, ct.as_str());
        }
        push_nlmsg(
            &mut out,
            nft_nlmsg_type(NFT_MSG_NEWCHAIN),
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            seq,
            chain.family as u8,
            0,
            &attrs,
        );
        seq = seq.wrapping_add(1);
    }

    // Rules
    for rule in &ruleset.rules {
        push_new_rule(&mut out, &mut seq, rule, true);
    }

    push_batch_end(&mut out, &mut seq);
    out
}

/// Encodes a batch deleting `table` (`NFT_MSG_DELTABLE`).
pub fn encode_delete_table_batch(table: &NftTable, start_seq: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    let mut seq = start_seq;
    push_batch_begin(&mut out, &mut seq);
    let mut attrs = Vec::new();
    push_nla_str(&mut attrs, NFTA_TABLE_NAME, &table.name);
    push_nlmsg(
        &mut out,
        nft_nlmsg_type(NFT_MSG_DELTABLE),
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        table.family as u8,
        0,
        &attrs,
    );
    seq = seq.wrapping_add(1);
    push_batch_end(&mut out, &mut seq);
    out
}

/// Encodes a batch flushing and repopulating `sets` (`FlushSet` + `SetAddElements` in 1000-element chunks).
pub fn encode_update_sets_batch(sets: &[NftSet], start_seq: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    let mut seq = start_seq;
    push_batch_begin(&mut out, &mut seq);
    for set in sets {
        let mut flush_attrs = Vec::new();
        push_nla_str(&mut flush_attrs, NFTA_SET_ELEM_LIST_TABLE, &set.table);
        push_nla_str(&mut flush_attrs, NFTA_SET_ELEM_LIST_SET, &set.name);
        push_nlmsg(
            &mut out,
            nft_nlmsg_type(NFT_MSG_DELSETELEM),
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            set.family as u8,
            0,
            &flush_attrs,
        );
        seq = seq.wrapping_add(1);
        push_set_elem_chunks(&mut out, &mut seq, set);
    }
    push_batch_end(&mut out, &mut seq);
    out
}

/// Encodes a Docker `DOCKER-USER` reconcile/cleanup plan into an atomic Netlink batch.
pub fn encode_docker_reconcile_batch(plan: &DockerReconcilePlan, start_seq: u32) -> Vec<u8> {
    if plan.rules_to_delete.is_empty() && plan.rules_to_insert.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(512);
    let mut seq = start_seq;
    push_batch_begin(&mut out, &mut seq);
    for rule in &plan.rules_to_delete {
        push_del_rule(&mut out, &mut seq, rule);
    }
    for rule in &plan.rules_to_insert {
        // InsertRule: append == false inserts at the head of DOCKER-USER.
        push_new_rule(&mut out, &mut seq, rule, false);
    }
    push_batch_end(&mut out, &mut seq);
    out
}

// ============================================================================
// Pure-Rust Netlink Decoder (for round-trip tests + kernel dump/event parsing)
// ============================================================================

pub fn iter_nlmsgs(mut buf: &[u8]) -> Vec<NlMsgView<'_>> {
    let mut out = Vec::new();
    while buf.len() >= 16 {
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if len < 16 || len > buf.len() {
            break;
        }
        let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        let flags = u16::from_ne_bytes([buf[6], buf[7]]);
        let seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let pid = u32::from_ne_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let payload = &buf[16..len];
        out.push(NlMsgView {
            msg_type,
            flags,
            seq,
            pid,
            payload,
        });
        let aligned = nl_align(len);
        if aligned >= buf.len() {
            break;
        }
        buf = &buf[aligned..];
    }
    out
}

pub(crate) fn iter_nlas(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let nla_len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        let raw_type = u16::from_ne_bytes([buf[2], buf[3]]);
        if nla_len < 4 || nla_len > buf.len() {
            break;
        }
        out.push((raw_type & NLA_TYPE_MASK, &buf[4..nla_len]));
        let aligned = nl_align(nla_len);
        if aligned >= buf.len() {
            break;
        }
        buf = &buf[aligned..];
    }
    out
}

fn parse_cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn parse_be32(b: &[u8]) -> u32 {
    if b.len() >= 4 {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    } else {
        0
    }
}

fn parse_be64(b: &[u8]) -> u64 {
    if b.len() >= 8 {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        0
    }
}

fn parse_be16(b: &[u8]) -> u16 {
    if b.len() >= 2 {
        u16::from_be_bytes([b[0], b[1]])
    } else {
        0
    }
}

fn family_from_u8(v: u8) -> Option<TableFamily> {
    match v {
        1 => Some(TableFamily::Inet),
        2 => Some(TableFamily::Ipv4),
        10 => Some(TableFamily::Ipv6),
        _ => None,
    }
}

fn decode_expr_elem(buf: &[u8]) -> Option<NftExpr> {
    let mut name = String::new();
    let mut data: &[u8] = &[];
    for (t, v) in iter_nlas(buf) {
        match t {
            NFTA_EXPR_NAME => name = parse_cstr(v),
            NFTA_EXPR_DATA => data = v,
            _ => {}
        }
    }
    let attrs = iter_nlas(data);
    match name.as_str() {
        "meta" => {
            let mut key = 0u32;
            let mut reg = 0u32;
            let mut src = false;
            for (t, v) in attrs {
                match t {
                    1 => reg = parse_be32(v),
                    2 => key = parse_be32(v),
                    3 => {
                        reg = parse_be32(v);
                        src = true;
                    }
                    _ => {}
                }
            }
            let mk = match key {
                0 => MetaKey::Len,
                1 => MetaKey::Protocol,
                2 => MetaKey::Priority,
                3 => MetaKey::Mark,
                4 => MetaKey::Iif,
                5 => MetaKey::Oif,
                6 => MetaKey::Iifname,
                7 => MetaKey::Oifname,
                8 => MetaKey::Iiftype,
                9 => MetaKey::Oiftype,
                10 => MetaKey::Skuid,
                11 => MetaKey::Skgid,
                15 => MetaKey::Nfproto,
                16 => MetaKey::L4proto,
                _ => return None,
            };
            Some(NftExpr::Meta {
                key: mk,
                register: reg,
                source_register: src,
            })
        }
        "cmp" => {
            let mut reg = 0u32;
            let mut op = 0u32;
            let mut val = Vec::new();
            for (t, v) in attrs {
                match t {
                    1 => reg = parse_be32(v),
                    2 => op = parse_be32(v),
                    3 => {
                        for (dt, dv) in iter_nlas(v) {
                            if dt == NFTA_DATA_VALUE {
                                val = dv.to_vec();
                            }
                        }
                    }
                    _ => {}
                }
            }
            let cop = match op {
                0 => CmpOp::Eq,
                1 => CmpOp::Neq,
                2 => CmpOp::Lt,
                3 => CmpOp::Lte,
                4 => CmpOp::Gt,
                5 => CmpOp::Gte,
                _ => CmpOp::Eq,
            };
            Some(NftExpr::Cmp {
                op: cop,
                register: reg,
                data: val,
            })
        }
        "counter" => {
            let mut bytes = 0u64;
            let mut packets = 0u64;
            for (t, v) in attrs {
                match t {
                    1 => bytes = parse_be64(v),
                    2 => packets = parse_be64(v),
                    _ => {}
                }
            }
            Some(NftExpr::Counter { bytes, packets })
        }
        "immediate" => {
            let mut dreg = 0u32;
            let mut raw_val = None;
            let mut verdict = None;
            for (t, v) in attrs {
                match t {
                    1 => dreg = parse_be32(v),
                    2 => {
                        for (dt, dv) in iter_nlas(v) {
                            if dt == NFTA_DATA_VALUE {
                                raw_val = Some(dv.to_vec());
                            } else if dt == NFTA_DATA_VERDICT {
                                let mut code = 0i32;
                                let mut chain = None;
                                for (vt, vv) in iter_nlas(dv) {
                                    if vt == NFTA_VERDICT_CODE {
                                        code = parse_be32(vv) as i32;
                                    } else if vt == NFTA_VERDICT_CHAIN {
                                        chain = Some(parse_cstr(vv));
                                    }
                                }
                                let kind = match code {
                                    0 => VerdictKind::Drop,
                                    1 => VerdictKind::Accept,
                                    3 => VerdictKind::Queue,
                                    -1 => VerdictKind::Continue,
                                    -2 => VerdictKind::Break,
                                    -3 => VerdictKind::Jump,
                                    -4 => VerdictKind::Goto,
                                    -5 => VerdictKind::Return,
                                    _ => VerdictKind::Continue,
                                };
                                verdict = Some((kind, chain));
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some((kind, chain)) = verdict {
                Some(NftExpr::Verdict { kind, chain })
            } else {
                Some(NftExpr::Immediate {
                    register: dreg,
                    data: raw_val.unwrap_or_default(),
                })
            }
        }
        "lookup" => {
            let mut set_name = String::new();
            let mut sreg = 0;
            let mut dreg = 0;
            let mut set_id = 0;
            let mut invert = false;
            for (t, v) in attrs {
                match t {
                    1 => set_name = parse_cstr(v),
                    2 => sreg = parse_be32(v),
                    3 => dreg = parse_be32(v),
                    4 => set_id = parse_be32(v),
                    5 => invert = (parse_be32(v) & 1) != 0,
                    _ => {}
                }
            }
            Some(NftExpr::Lookup {
                source_register: sreg,
                dest_register: dreg,
                set_id,
                set_name,
                invert,
            })
        }
        "payload" => {
            let mut dreg = 0;
            let mut base = PayloadBase::NetworkHeader;
            let mut offset = 0;
            let mut len = 0;
            for (t, v) in attrs {
                match t {
                    1 => dreg = parse_be32(v),
                    2 => {
                        base = match parse_be32(v) {
                            0 => PayloadBase::LLHeader,
                            1 => PayloadBase::NetworkHeader,
                            _ => PayloadBase::TransportHeader,
                        }
                    }
                    3 => offset = parse_be32(v),
                    4 => len = parse_be32(v),
                    _ => {}
                }
            }
            Some(NftExpr::PayloadLoad {
                dest_register: dreg,
                base,
                offset,
                len,
            })
        }
        "ct" => {
            let mut key = CtKey::Mark;
            let mut reg = 0;
            let mut src = false;
            for (t, v) in attrs {
                match t {
                    1 => reg = parse_be32(v),
                    2 => {
                        key = match parse_be32(v) {
                            0 => CtKey::State,
                            1 => CtKey::Direction,
                            2 => CtKey::Status,
                            _ => CtKey::Mark,
                        }
                    }
                    4 => {
                        reg = parse_be32(v);
                        src = true;
                    }
                    _ => {}
                }
            }
            Some(NftExpr::Ct {
                key,
                register: reg,
                source_register: src,
            })
        }
        "queue" => {
            let mut num = 0;
            let mut total = 0;
            let mut flags = 0;
            for (t, v) in attrs {
                match t {
                    1 => num = parse_be16(v),
                    2 => total = parse_be16(v),
                    3 => flags = parse_be16(v),
                    _ => {}
                }
            }
            Some(NftExpr::Queue { num, total, flags })
        }
        "redir" => {
            let mut min = 0;
            let mut max = 0;
            let mut flags = 0;
            for (t, v) in attrs {
                match t {
                    1 => min = parse_be32(v),
                    2 => max = parse_be32(v),
                    3 => flags = parse_be32(v),
                    _ => {}
                }
            }
            Some(NftExpr::Redir {
                register_proto_min: min,
                register_proto_max: max,
                flags,
            })
        }
        "reject" => {
            let mut rt = RejectType::IcmpUnreach;
            let mut code = 0u8;
            for (t, v) in attrs {
                match t {
                    1 => {
                        rt = match parse_be32(v) {
                            1 => RejectType::TcpRst,
                            2 => RejectType::IcmpxUnreach,
                            _ => RejectType::IcmpUnreach,
                        }
                    }
                    2 => {
                        if let Some(&b) = v.first() {
                            code = b;
                        }
                    }
                    _ => {}
                }
            }
            Some(NftExpr::Reject {
                reject_type: rt,
                icmp_code: code,
            })
        }
        "bitwise" => {
            let mut sreg = 0;
            let mut dreg = 0;
            let mut len = 0;
            let mut mask = Vec::new();
            let mut xor = Vec::new();
            for (t, v) in attrs {
                match t {
                    1 => sreg = parse_be32(v),
                    2 => dreg = parse_be32(v),
                    3 => len = parse_be32(v),
                    4 => {
                        for (dt, dv) in iter_nlas(v) {
                            if dt == NFTA_DATA_VALUE {
                                mask = dv.to_vec();
                            }
                        }
                    }
                    5 => {
                        for (dt, dv) in iter_nlas(v) {
                            if dt == NFTA_DATA_VALUE {
                                xor = dv.to_vec();
                            }
                        }
                    }
                    _ => {}
                }
            }
            Some(NftExpr::Bitwise {
                source_register: sreg,
                dest_register: dreg,
                len,
                mask,
                xor,
            })
        }
        "nat" => {
            let mut nt = NatType::Dnat;
            let mut fam = 0;
            let mut amin = 0;
            let mut amax = 0;
            let mut pmin = 0;
            let mut pmax = 0;
            let mut flags = 0;
            for (t, v) in attrs {
                match t {
                    1 => {
                        nt = if parse_be32(v) == 0 {
                            NatType::Snat
                        } else {
                            NatType::Dnat
                        }
                    }
                    2 => fam = parse_be32(v),
                    3 => amin = parse_be32(v),
                    4 => amax = parse_be32(v),
                    5 => pmin = parse_be32(v),
                    6 => pmax = parse_be32(v),
                    7 => flags = parse_be32(v),
                    _ => {}
                }
            }
            Some(NftExpr::Nat {
                nat_type: nt,
                family: fam,
                reg_addr_min: amin,
                reg_addr_max: amax,
                reg_proto_min: pmin,
                reg_proto_max: pmax,
                flags,
            })
        }
        "masq" => {
            let mut flags = 0;
            let mut pmin = 0;
            let mut pmax = 0;
            for (t, v) in attrs {
                match t {
                    1 => flags = parse_be32(v),
                    2 => pmin = parse_be32(v),
                    3 => pmax = parse_be32(v),
                    _ => {}
                }
            }
            Some(NftExpr::Masq {
                flags,
                reg_proto_min: pmin,
                reg_proto_max: pmax,
            })
        }
        "tproxy" => {
            let mut fam = 0u8;
            let mut raddr = 0;
            let mut rport = 0;
            for (t, v) in attrs {
                match t {
                    1 => fam = parse_be32(v) as u8,
                    2 => raddr = parse_be32(v),
                    3 => rport = parse_be32(v),
                    _ => {}
                }
            }
            Some(NftExpr::TProxy {
                family: fam,
                reg_addr: raddr,
                reg_port: rport,
            })
        }
        "fib" => {
            let mut dreg = 0;
            let mut result = 0;
            let mut flags = 0;
            for (t, v) in attrs {
                match t {
                    1 => dreg = parse_be32(v),
                    2 => result = parse_be32(v),
                    3 => flags = parse_be32(v),
                    _ => {}
                }
            }
            Some(NftExpr::Fib {
                register: dreg,
                flag_saddr: (flags & 1) != 0,
                flag_daddr: (flags & 2) != 0,
                flag_mark: (flags & 4) != 0,
                flag_iif: (flags & 8) != 0,
                flag_oif: (flags & 16) != 0,
                result_oif: result == 1,
                result_oifname: result == 2,
                result_addrtype: result == 3,
            })
        }
        "exthdr" => {
            let mut dreg = 0;
            let mut ext_type = 0u8;
            let mut offset = 0;
            let mut len = 0;
            let mut flags = 0;
            let mut op = ExthdrOp::Ipv6;
            for (t, v) in attrs {
                match t {
                    1 => dreg = parse_be32(v),
                    2 => {
                        if let Some(&b) = v.first() {
                            ext_type = b;
                        }
                    }
                    3 => offset = parse_be32(v),
                    4 => len = parse_be32(v),
                    5 => flags = parse_be32(v),
                    6 if parse_be32(v) == 1 => {
                        op = ExthdrOp::Tcpopt;
                    }
                    _ => {}
                }
            }
            Some(NftExpr::Exthdr {
                dest_register: dreg,
                ext_type,
                offset,
                len,
                flags,
                op,
            })
        }
        _ => None,
    }
}

pub fn decode_nft_message(msg: &NlMsgView<'_>) -> Option<DecodedNftMessage> {
    if msg.msg_type == NFNL_MSG_BATCH_BEGIN {
        return Some(DecodedNftMessage::BatchBegin);
    }
    if msg.msg_type == NFNL_MSG_BATCH_END {
        return Some(DecodedNftMessage::BatchEnd);
    }
    if (msg.msg_type >> 8) != NFNL_SUBSYS_NFTABLES || msg.payload.len() < 4 {
        return None;
    }
    let sub = msg.msg_type & 0xff;
    let family = family_from_u8(msg.payload[0])?;
    let attrs = iter_nlas(&msg.payload[4..]);
    match sub {
        NFT_MSG_NEWTABLE | NFT_MSG_DELTABLE => {
            let mut name = String::new();
            for (t, v) in attrs {
                if t == NFTA_TABLE_NAME {
                    name = parse_cstr(v);
                }
            }
            let tbl = NftTable { name, family };
            if sub == NFT_MSG_NEWTABLE {
                Some(DecodedNftMessage::NewTable(tbl))
            } else {
                Some(DecodedNftMessage::DelTable(tbl))
            }
        }
        NFT_MSG_NEWCHAIN => {
            let mut table = String::new();
            let mut name = String::new();
            let mut hook = None;
            let mut priority = None;
            let mut chain_type = None;
            let mut policy_accept = None;
            for (t, v) in attrs {
                match t {
                    NFTA_CHAIN_TABLE => table = parse_cstr(v),
                    NFTA_CHAIN_NAME => name = parse_cstr(v),
                    NFTA_CHAIN_HOOK => {
                        for (ht, hv) in iter_nlas(v) {
                            match ht {
                                NFTA_HOOK_HOOKNUM => {
                                    hook = match parse_be32(hv) {
                                        0 => Some(ChainHook::Prerouting),
                                        1 => Some(ChainHook::Input),
                                        2 => Some(ChainHook::Forward),
                                        3 => Some(ChainHook::Output),
                                        4 => Some(ChainHook::Postrouting),
                                        _ => None,
                                    };
                                }
                                NFTA_HOOK_PRIORITY => priority = Some(parse_be32(hv) as i32),
                                _ => {}
                            }
                        }
                    }
                    NFTA_CHAIN_POLICY => policy_accept = Some(parse_be32(v) == 1),
                    NFTA_CHAIN_TYPE => {
                        chain_type = match parse_cstr(v).as_str() {
                            "filter" => Some(ChainType::Filter),
                            "nat" => Some(ChainType::Nat),
                            "route" => Some(ChainType::Route),
                            _ => None,
                        };
                    }
                    _ => {}
                }
            }
            Some(DecodedNftMessage::NewChain(NftChain {
                name,
                table,
                family,
                hook,
                priority,
                chain_type,
                policy_accept,
            }))
        }
        NFT_MSG_NEWRULE | NFT_MSG_DELRULE => {
            let mut table = String::new();
            let mut chain = String::new();
            let mut handle = 0u64;
            let mut position = 0u64;
            let mut userdata = Vec::new();
            let mut exprs = Vec::new();
            for (t, v) in attrs {
                match t {
                    NFTA_RULE_TABLE => table = parse_cstr(v),
                    NFTA_RULE_CHAIN => chain = parse_cstr(v),
                    NFTA_RULE_HANDLE => handle = parse_be64(v),
                    NFTA_RULE_POSITION => position = parse_be64(v),
                    NFTA_RULE_USERDATA => userdata = v.to_vec(),
                    NFTA_RULE_EXPRESSIONS => {
                        for (et, ev) in iter_nlas(v) {
                            if et == NFTA_LIST_ELEM {
                                if let Some(ex) = decode_expr_elem(ev) {
                                    exprs.push(ex);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            let rule = NftRule {
                table,
                family,
                chain,
                exprs,
                userdata,
                handle,
                position,
            };
            if sub == NFT_MSG_NEWRULE {
                Some(DecodedNftMessage::NewRule {
                    rule,
                    append: (msg.flags & NLM_F_APPEND) != 0,
                })
            } else {
                Some(DecodedNftMessage::DelRule(rule))
            }
        }
        NFT_MSG_NEWSETELEM => {
            let mut table = String::new();
            let mut set_name = String::new();
            let mut set_id = 0u32;
            let mut elements = Vec::new();
            for (t, v) in attrs {
                match t {
                    NFTA_SET_ELEM_LIST_TABLE => table = parse_cstr(v),
                    NFTA_SET_ELEM_LIST_SET => set_name = parse_cstr(v),
                    NFTA_SET_ELEM_LIST_SET_ID => set_id = parse_be32(v),
                    NFTA_SET_ELEM_LIST_ELEMENTS => {
                        for (et, ev) in iter_nlas(v) {
                            if et == NFTA_LIST_ELEM {
                                let mut key = Vec::new();
                                let mut interval_end = false;
                                for (st, sv) in iter_nlas(ev) {
                                    match st {
                                        NFTA_SET_ELEM_FLAGS => {
                                            interval_end =
                                                (parse_be32(sv) & NFT_SET_ELEM_INTERVAL_END) != 0;
                                        }
                                        NFTA_SET_ELEM_KEY => {
                                            for (kt, kv) in iter_nlas(sv) {
                                                if kt == NFTA_DATA_VALUE {
                                                    key = kv.to_vec();
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                elements.push(NftSetElement { key, interval_end });
                            }
                        }
                    }
                    _ => {}
                }
            }
            Some(DecodedNftMessage::NewSetElem {
                table,
                family,
                set_name,
                set_id,
                elements,
            })
        }
        NFT_MSG_DELSETELEM => {
            let mut table = String::new();
            let mut set_name = String::new();
            for (t, v) in attrs {
                match t {
                    NFTA_SET_ELEM_LIST_TABLE => table = parse_cstr(v),
                    NFTA_SET_ELEM_LIST_SET => set_name = parse_cstr(v),
                    _ => {}
                }
            }
            Some(DecodedNftMessage::FlushSet {
                table,
                family,
                set_name,
            })
        }
        other => Some(DecodedNftMessage::Other(other)),
    }
}

/// Decodes all nftables messages in a Netlink buffer.
pub fn decode_nft_batch(buf: &[u8]) -> Vec<DecodedNftMessage> {
    iter_nlmsgs(buf)
        .iter()
        .filter_map(decode_nft_message)
        .collect()
}

/// Converts a decoded Netlink notification into a [`DockerMonitorEvent`].
pub fn monitor_event_from_nlmsg(msg: &NlMsgView<'_>) -> DockerMonitorEvent {
    match decode_nft_message(msg) {
        Some(DecodedNftMessage::NewTable(t) | DecodedNftMessage::DelTable(t)) => {
            DockerMonitorEvent::Table(t)
        }
        Some(DecodedNftMessage::NewChain(c)) => DockerMonitorEvent::Chain(c),
        Some(DecodedNftMessage::NewRule { rule, .. } | DecodedNftMessage::DelRule(rule)) => {
            DockerMonitorEvent::Rule(rule)
        }
        _ => {
            // Handle DELCHAIN notifications too
            if (msg.msg_type >> 8) == NFNL_SUBSYS_NFTABLES
                && (msg.msg_type & 0xff) == NFT_MSG_DELCHAIN
                && msg.payload.len() >= 4
            {
                if let Some(family) = family_from_u8(msg.payload[0]) {
                    let mut table = String::new();
                    let mut name = String::new();
                    for (t, v) in iter_nlas(&msg.payload[4..]) {
                        match t {
                            NFTA_CHAIN_TABLE => table = parse_cstr(v),
                            NFTA_CHAIN_NAME => name = parse_cstr(v),
                            _ => {}
                        }
                    }
                    return DockerMonitorEvent::Chain(NftChain {
                        name,
                        table,
                        family,
                        hook: None,
                        priority: None,
                        chain_type: None,
                        policy_accept: None,
                    });
                }
            }
            DockerMonitorEvent::Other
        }
    }
}

// ============================================================================
// Linux Kernel Netlink Socket Executor & Docker Monitor
// ============================================================================

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
mod linux_exec {
    use super::*;
    use std::io;
    use std::os::fd::RawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};

    use crate::nftables::docker::{
        is_docker_firewall_event_relevant, plan_cleanup_docker_firewall_rules,
        plan_reconcile_docker_firewall_rules, DOCKER_FILTER_TABLE, DOCKER_USER_CHAIN,
    };

    const SOL_NETLINK: libc::c_int = 270;
    const NETLINK_ADD_MEMBERSHIP: libc::c_int = 1;

    pub struct NftNetlinkSocket {
        fd: RawFd,
        seq: u32,
    }

    impl NftNetlinkSocket {
        pub fn open() -> Result<Self> {
            // SAFETY: `socket` with valid `AF_NETLINK` parameters.
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    NETLINK_NETFILTER,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as u16;
            // SAFETY: `bind` with initialized `sockaddr_nl`.
            let rc = unsafe {
                libc::bind(
                    fd,
                    &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err.into());
            }
            Ok(Self { fd, seq: 1 })
        }

        pub fn send_and_check_acks(&mut self, batch: &[u8]) -> Result<()> {
            if batch.is_empty() {
                return Ok(());
            }
            // SAFETY: `send` on valid Netlink socket fd.
            let sent = unsafe {
                libc::send(
                    self.fd,
                    batch.as_ptr() as *const libc::c_void,
                    batch.len(),
                    0,
                )
            };
            if sent < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut buf = vec![0u8; 65536];
            loop {
                // SAFETY: `recv` with `MSG_DONTWAIT` after synchronous batch execution in kernel.
                let n = unsafe {
                    libc::recv(
                        self.fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    return Err(err.into());
                }
                if n == 0 {
                    break;
                }
                for msg in iter_nlmsgs(&buf[..n as usize]) {
                    if msg.msg_type == NLMSG_ERROR && msg.payload.len() >= 4 {
                        let code = i32::from_ne_bytes([
                            msg.payload[0],
                            msg.payload[1],
                            msg.payload[2],
                            msg.payload[3],
                        ]);
                        if code < 0 {
                            return Err(io::Error::from_raw_os_error(-code).into());
                        }
                    }
                }
            }
            Ok(())
        }

        pub fn dump_messages(
            &mut self,
            msg_type: u16,
            family: TableFamily,
            attrs: &[u8],
        ) -> Result<Vec<DecodedNftMessage>> {
            let seq = self.seq;
            self.seq = self.seq.wrapping_add(1);
            let mut req = Vec::with_capacity(64);
            super::push_nlmsg(
                &mut req,
                nft_nlmsg_type(msg_type),
                NLM_F_REQUEST | NLM_F_DUMP,
                seq,
                family as u8,
                0,
                attrs,
            );
            // SAFETY: `send` on valid Netlink socket fd.
            let sent =
                unsafe { libc::send(self.fd, req.as_ptr() as *const libc::c_void, req.len(), 0) };
            if sent < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut out = Vec::new();
            let mut buf = vec![0u8; 65536];
            'outer: loop {
                // SAFETY: `recv` on valid Netlink socket fd.
                let n = unsafe {
                    libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
                };
                if n < 0 {
                    return Err(io::Error::last_os_error().into());
                }
                if n == 0 {
                    break;
                }
                for msg in iter_nlmsgs(&buf[..n as usize]) {
                    if msg.msg_type == NLMSG_DONE {
                        break 'outer;
                    }
                    if msg.msg_type == NLMSG_ERROR && msg.payload.len() >= 4 {
                        let code = i32::from_ne_bytes([
                            msg.payload[0],
                            msg.payload[1],
                            msg.payload[2],
                            msg.payload[3],
                        ]);
                        if code < 0 {
                            return Err(io::Error::from_raw_os_error(-code).into());
                        }
                        break 'outer;
                    }
                    if let Some(decoded) = decode_nft_message(&msg) {
                        out.push(decoded);
                    }
                }
            }
            Ok(out)
        }

        pub fn list_tables_of_family(&mut self, family: TableFamily) -> Result<Vec<NftTable>> {
            let msgs = self.dump_messages(NFT_MSG_GETTABLE, family, &[])?;
            Ok(msgs
                .into_iter()
                .filter_map(|m| match m {
                    DecodedNftMessage::NewTable(t) => Some(t),
                    _ => None,
                })
                .collect())
        }

        pub fn table_exists(&mut self, name: &str, family: TableFamily) -> Result<bool> {
            Ok(self
                .list_tables_of_family(family)?
                .iter()
                .any(|t| t.name == name))
        }

        pub fn chain_exists(
            &mut self,
            table: &str,
            chain: &str,
            family: TableFamily,
        ) -> Result<bool> {
            let msgs = self.dump_messages(NFT_MSG_GETCHAIN, family, &[])?;
            Ok(msgs.into_iter().any(|m| match m {
                DecodedNftMessage::NewChain(c) => c.table == table && c.name == chain,
                _ => false,
            }))
        }

        pub fn get_rules(
            &mut self,
            table: &str,
            chain: &str,
            family: TableFamily,
        ) -> Result<Vec<NftRule>> {
            let mut attrs = Vec::new();
            push_nla_str(&mut attrs, NFTA_RULE_TABLE, table);
            push_nla_str(&mut attrs, NFTA_RULE_CHAIN, chain);
            let msgs = self.dump_messages(NFT_MSG_GETRULE, family, &attrs)?;
            Ok(msgs
                .into_iter()
                .filter_map(|m| match m {
                    DecodedNftMessage::NewRule { rule, .. }
                        if rule.table == table && rule.chain == chain =>
                    {
                        Some(rule)
                    }
                    _ => None,
                })
                .collect())
        }
    }

    impl Drop for NftNetlinkSocket {
        fn drop(&mut self) {
            if self.fd >= 0 {
                // SAFETY: `self.fd` is owned by `NftNetlinkSocket`.
                unsafe { libc::close(self.fd) };
            }
        }
    }

    pub fn probe_nftables_support() -> Result<()> {
        let mut sock = NftNetlinkSocket::open()?;
        let _ = sock.list_tables_of_family(TableFamily::Ipv4)?;
        Ok(())
    }

    pub fn apply_docker_firewall(
        table_name: &str,
        tun_name: &str,
        enable_ipv4: bool,
        enable_ipv6: bool,
        cleanup: bool,
    ) -> Result<()> {
        let mut sock = NftNetlinkSocket::open()?;
        for (enabled, family) in [
            (enable_ipv4, TableFamily::Ipv4),
            (enable_ipv6, TableFamily::Ipv6),
        ] {
            if !enabled {
                continue;
            }
            if !sock
                .table_exists(DOCKER_FILTER_TABLE, family)
                .unwrap_or(false)
            {
                continue;
            }
            if !sock
                .chain_exists(DOCKER_FILTER_TABLE, DOCKER_USER_CHAIN, family)
                .unwrap_or(false)
            {
                continue;
            }
            let rules = sock.get_rules(DOCKER_FILTER_TABLE, DOCKER_USER_CHAIN, family)?;
            let plan = if cleanup {
                plan_cleanup_docker_firewall_rules(table_name, &rules)
            } else {
                plan_reconcile_docker_firewall_rules(table_name, tun_name, family, &rules)
            };
            let batch = encode_docker_reconcile_batch(&plan, sock.seq);
            sock.seq = sock.seq.wrapping_add(32);
            if !batch.is_empty() {
                sock.send_and_check_acks(&batch)?;
            }
        }
        Ok(())
    }

    pub struct DockerFirewallMonitor {
        fd: RawFd,
        closed: Arc<AtomicBool>,
        join: Option<JoinHandle<()>>,
    }

    impl DockerFirewallMonitor {
        pub fn start(
            table_name: String,
            tun_name: String,
            enable_ipv4: bool,
            enable_ipv6: bool,
            logger: Arc<dyn sing_tun_core::Logger>,
        ) -> Result<Self> {
            // SAFETY: open AF_NETLINK socket for NFNLGRP_NFTABLES multicast notifications.
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    NETLINK_NETFILTER,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as u16;
            let rc = unsafe {
                libc::bind(
                    fd,
                    &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err.into());
            }
            let group: libc::c_int = NFNLGRP_NFTABLES as libc::c_int;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    SOL_NETLINK,
                    NETLINK_ADD_MEMBERSHIP,
                    &group as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err.into());
            }

            let closed = Arc::new(AtomicBool::new(false));
            let closed_bg = Arc::clone(&closed);
            let join = thread::spawn(move || {
                let mut buf = vec![0u8; 32768];
                while !closed_bg.load(Ordering::Acquire) {
                    // SAFETY: blocking `recv` woken by `shutdown` / `close` in `stop()`.
                    let n = unsafe {
                        libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
                    };
                    if n <= 0 {
                        if closed_bg.load(Ordering::Acquire) {
                            break;
                        }
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        logger.warn(&format!("nftables monitor closed: {err}"));
                        break;
                    }
                    let relevant = iter_nlmsgs(&buf[..n as usize])
                        .iter()
                        .map(monitor_event_from_nlmsg)
                        .any(|ev| is_docker_firewall_event_relevant(&ev));
                    if relevant {
                        if let Err(e) = apply_docker_firewall(
                            &table_name,
                            &tun_name,
                            enable_ipv4,
                            enable_ipv6,
                            false,
                        ) {
                            logger.warn(&format!("update docker firewall: {e}"));
                        }
                    }
                }
            });

            Ok(Self {
                fd,
                closed,
                join: Some(join),
            })
        }

        pub fn stop(&mut self) {
            self.closed.store(true, Ordering::Release);
            if self.fd >= 0 {
                // SAFETY: `shutdown` wakes blocking `recv`, then thread joins before `close`.
                unsafe { libc::shutdown(self.fd, libc::SHUT_RDWR) };
            }
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
            if self.fd >= 0 {
                unsafe { libc::close(self.fd) };
                self.fd = -1;
            }
        }
    }

    impl Drop for DockerFirewallMonitor {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux_exec::{
    apply_docker_firewall, probe_nftables_support, DockerFirewallMonitor, NftNetlinkSocket,
};

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn probe_nftables_support() -> Result<()> {
    Err(TunError::Unsupported(
        "nftables netlink sockets are only supported on Linux",
    ))
}
