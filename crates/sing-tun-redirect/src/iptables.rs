//! Complete 1:1 `iptables` / `ip6tables` rule builder, local address chain updater,
//! and chain cleanup (`redirect_iptables.go` parity).

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use sing_tun_core::{IpPrefix, Options, Result, TargetOs, TunError, UidRange, DNS_MODE_HIJACK};
use sing_tun_proto::header::{Icmpv4Type, Icmpv6Type};

use crate::ipset::is_ipv4_in_ipv6;
use crate::nftables::openwrt::look_path;
use crate::nftables::rules::{effective_nfqueue, should_skip_output_chain};

pub const IPTABLES_TABLE_NAT: &str = "nat";
pub const IPTABLES_TABLE_MANGLE: &str = "mangle";
pub const IPTABLES_TABLE_FILTER: &str = "filter";

pub const ANDROID_SECURE_VPN_MASK: u32 = 0x2_0000;

const IPTABLES_CHAIN_SUFFIXES: &[&str] = &[
    "forward",
    "input",
    "output",
    "output-loopback",
    "output-mark",
    "output-prematch",
    "output-protect",
    "output-tproxy",
    "postrouting",
    "prerouting",
    "prerouting-local",
    "prerouting-loopback",
    "prerouting-mark",
    "prerouting-prematch",
    "prerouting-tproxy",
    "reset",
    "unreachable-forward",
    "unreachable-output",
];

const IPTABLES_BRANCH_PREFIXES: &[&str] = &["cont", "include", "local", "redirect"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IptablesHook {
    Output,
    Prerouting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IptablesChainKind {
    Nat,
    Route,
    Filter,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IptablesFamily {
    pub path: String,
    pub is_ipv6: bool,
    pub tproxy: bool,
    pub dns_server: Option<IpAddr>,
    pub chain_counter: u32,
}

impl IptablesFamily {
    pub fn new(path: impl Into<String>, is_ipv6: bool, tproxy: bool) -> Self {
        Self {
            path: path.into(),
            is_ipv6,
            tproxy,
            dns_server: None,
            chain_counter: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IptablesLocalChain {
    pub path: String,
    pub is_ipv6: bool,
    pub dns_server: Option<IpAddr>,
    pub table: String,
    pub name: String,
    pub next: String,
    pub hook: IptablesHook,
    pub kind: IptablesChainKind,
    pub dns_hijack: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IptablesInvocation {
    pub binary: String,
    pub args: Vec<String>,
}

/// Execution backend for `iptables` / `ip6tables` commands, enabling deterministic unit testing on any OS.
pub trait IptablesExecutor {
    fn run(&mut self, path: &str, args: &[String]) -> Result<()>;
    fn run_output(&mut self, path: &str, args: &[String]) -> Result<String>;
}

/// Production OS executor invoking `iptables -w ...` / `ip6tables -w ...`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemIptablesExecutor;

impl IptablesExecutor for SystemIptablesExecutor {
    fn run(&mut self, path: &str, args: &[String]) -> Result<()> {
        let mut full_args = Vec::with_capacity(args.len() + 1);
        full_args.push("-w".to_string());
        full_args.extend_from_slice(args);
        let output = Command::new(path)
            .args(&full_args)
            .output()
            .map_err(|e| TunError::other(format!("{path} {}: {e}", full_args.join(" "))))?;
        if !output.status.success() {
            let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
            if !output.stderr.is_empty() {
                if !combined.is_empty() {
                    combined.push(' ');
                }
                combined.push_str(&String::from_utf8_lossy(&output.stderr));
            }
            return Err(TunError::other(format!(
                "{path} {}: {}",
                full_args.join(" "),
                combined.trim()
            )));
        }
        Ok(())
    }

    fn run_output(&mut self, path: &str, args: &[String]) -> Result<String> {
        let mut full_args = Vec::with_capacity(args.len() + 1);
        full_args.push("-w".to_string());
        full_args.extend_from_slice(args);
        let output = Command::new(path)
            .args(&full_args)
            .output()
            .map_err(|e| TunError::other(format!("{path} {}: {e}", full_args.join(" "))))?;
        if !output.status.success() {
            return Err(TunError::other(format!("{path} {}", full_args.join(" "))));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// In-memory recorder for unit testing exact `iptables`/`ip6tables` command sequences.
#[derive(Clone, Debug, Default)]
pub struct RecordingIptablesExecutor {
    pub invocations: Vec<IptablesInvocation>,
    pub canned_outputs: HashMap<(String, Vec<String>), String>,
}

impl RecordingIptablesExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_save_output(mut self, path: &str, table: &str, output: impl Into<String>) -> Self {
        self.canned_outputs.insert(
            (
                path.to_string(),
                vec![
                    "-w".to_string(),
                    "-t".to_string(),
                    table.to_string(),
                    "-S".to_string(),
                ],
            ),
            output.into(),
        );
        self
    }
}

impl IptablesExecutor for RecordingIptablesExecutor {
    fn run(&mut self, path: &str, args: &[String]) -> Result<()> {
        let mut full_args = Vec::with_capacity(args.len() + 1);
        full_args.push("-w".to_string());
        full_args.extend_from_slice(args);
        self.invocations.push(IptablesInvocation {
            binary: path.to_string(),
            args: full_args,
        });
        Ok(())
    }

    fn run_output(&mut self, path: &str, args: &[String]) -> Result<String> {
        let mut full_args = Vec::with_capacity(args.len() + 1);
        full_args.push("-w".to_string());
        full_args.extend_from_slice(args);
        self.invocations.push(IptablesInvocation {
            binary: path.to_string(),
            args: full_args.clone(),
        });
        self.canned_outputs
            .get(&(path.to_string(), full_args))
            .cloned()
            .ok_or_else(|| TunError::other("no canned output"))
    }
}

pub fn iptables_hex(value: u32) -> String {
    format!("0x{value:x}")
}

pub fn iptables_mark(value: u32, mask: u32) -> String {
    format!("{}/{}", iptables_hex(value), iptables_hex(mask))
}

pub fn iptables_uid_range(range: UidRange) -> String {
    if range.start == range.end {
        range.start.to_string()
    } else {
        format!("{}-{}", range.start, range.end)
    }
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub const fn effective_mark_mask(options: &Options) -> u32 {
    options.auto_redirect_input_mark
        | options.auto_redirect_output_mark
        | options.auto_redirect_reset_mark
        | options.auto_redirect_tproxy_mark
}

/// Checks whether `name` belongs to our `table_name` (`ownsIPTablesChain`).
pub fn owns_iptables_chain(table_name: &str, name: &str) -> bool {
    let prefix = format!("{table_name}-");
    let Some(suffix) = name.strip_prefix(&prefix) else {
        return false;
    };
    if IPTABLES_CHAIN_SUFFIXES.contains(&suffix) {
        return true;
    }
    let Some((branch_prefix, counter)) = suffix.split_once('-') else {
        return false;
    };
    if !IPTABLES_BRANCH_PREFIXES.contains(&branch_prefix) {
        return false;
    }
    counter.parse::<u32>().is_ok()
}

/// Locates `iptables` or `ip6tables` (`findIPTablesBinary`).
pub fn find_iptables_binary_for_os(is_ipv6: bool, os: TargetOs) -> Result<String> {
    let name = if is_ipv6 { "ip6tables" } else { "iptables" };
    if os == TargetOs::Android {
        let path = format!("/system/bin/{name}");
        if Path::new(&path).exists() {
            return Ok(path);
        }
        return Err(TunError::other(format!("{path} not found")));
    }
    look_path(name).ok_or_else(|| TunError::other(format!("{name} not found in PATH")))
}

pub fn find_iptables_binary(is_ipv6: bool) -> Result<String> {
    find_iptables_binary_for_os(is_ipv6, TargetOs::current())
}

#[derive(Clone, Debug)]
struct IptablesMatch {
    positive: Vec<String>,
    negative: Vec<String>,
}

#[derive(Clone, Debug)]
struct IptablesInsert {
    table: String,
    base: String,
    args: Vec<String>,
}

/// Configuration for planning / executing `setupIPTables` and `updateIPTablesLocalAddresses`.
#[derive(Clone, Debug)]
pub struct IptablesConfig<'a> {
    pub table_name: &'a str,
    pub tun_options: &'a Options,
    pub redirect_port: u16,
    pub android_vpn_service: bool,
    pub target_os: TargetOs,
    pub enable_ipv4: bool,
    pub enable_ipv6: bool,
    pub tproxy: bool,
    pub iptables_path: &'a str,
    pub ip6tables_path: &'a str,
    pub local_addresses: &'a [IpPrefix],
}

fn svec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

/// Populates a single local-address gate chain (`iptablesFillLocalChain`).
pub fn fill_local_chain<E: IptablesExecutor>(
    exec: &mut E,
    chain: &IptablesLocalChain,
    addresses: &[IpPrefix],
    target_os: TargetOs,
) -> Result<()> {
    let prefixes: Vec<IpPrefix> = addresses
        .iter()
        .copied()
        .filter(|it| match it {
            IpPrefix::V4 { .. } => !chain.is_ipv6,
            IpPrefix::V6 { addr, .. } => chain.is_ipv6 && !is_ipv4_in_ipv6(*addr),
        })
        .collect();

    if chain.dns_hijack {
        let action = |protocol: &str| -> Vec<String> {
            if chain.kind == IptablesChainKind::Filter {
                return svec(&["-j", "RETURN"]);
            }
            if chain.kind == IptablesChainKind::Nat && !chain.is_ipv6 && protocol == "udp" {
                if let Some(dns) = chain.dns_server {
                    return vec![
                        "-j".to_string(),
                        "DNAT".to_string(),
                        "--to-destination".to_string(),
                        dns.to_string(),
                    ];
                }
            }
            vec!["-g".to_string(), chain.next.clone()]
        };

        if chain.hook == IptablesHook::Prerouting {
            for prefix in &prefixes {
                for protocol in ["udp", "tcp"] {
                    let mut args = vec![
                        "-t".to_string(),
                        chain.table.clone(),
                        "-A".to_string(),
                        chain.name.clone(),
                        "-s".to_string(),
                        prefix.to_string(),
                        "-p".to_string(),
                        protocol.to_string(),
                        "--dport".to_string(),
                        "53".to_string(),
                    ];
                    args.extend(action(protocol));
                    exec.run(&chain.path, &args)?;
                }
            }
        } else {
            for protocol in ["udp", "tcp"] {
                let mut args = vec![
                    "-t".to_string(),
                    chain.table.clone(),
                    "-A".to_string(),
                    chain.name.clone(),
                    "!".to_string(),
                    "-o".to_string(),
                    "lo".to_string(),
                    "-p".to_string(),
                    protocol.to_string(),
                    "--dport".to_string(),
                    "53".to_string(),
                ];
                args.extend(action(protocol));
                exec.run(&chain.path, &args)?;
            }
        }
    }

    for prefix in &prefixes {
        exec.run(
            &chain.path,
            &[
                "-t".to_string(),
                chain.table.clone(),
                "-A".to_string(),
                chain.name.clone(),
                "-d".to_string(),
                prefix.to_string(),
                "-j".to_string(),
                "RETURN".to_string(),
            ],
        )?;
    }

    if target_os != TargetOs::Android {
        exec.run(
            &chain.path,
            &svec(&[
                "-t",
                &chain.table,
                "-A",
                &chain.name,
                "-m",
                "addrtype",
                "--dst-type",
                "LOCAL",
                "-j",
                "RETURN",
            ]),
        )?;
    }

    exec.run(
        &chain.path,
        &[
            "-t".to_string(),
            chain.table.clone(),
            "-A".to_string(),
            chain.name.clone(),
            "-j".to_string(),
            chain.next.clone(),
        ],
    )
}

/// Refreshes all tracked [`IptablesLocalChain`]s when host interface addresses change.
pub fn refresh_local_chains<E: IptablesExecutor>(
    exec: &mut E,
    local_chains: &[IptablesLocalChain],
    local_addresses: &[IpPrefix],
    target_os: TargetOs,
) -> Result<()> {
    for chain in local_chains {
        exec.run(
            &chain.path,
            &[
                "-t".to_string(),
                chain.table.clone(),
                "-F".to_string(),
                chain.name.clone(),
            ],
        )?;
        fill_local_chain(exec, chain, local_addresses, target_os)?;
    }
    Ok(())
}

struct ChainBuilder<'a, 'b, E: IptablesExecutor> {
    cfg: &'a IptablesConfig<'a>,
    exec: &'b mut E,
    family: &'b mut IptablesFamily,
    local_chains: &'b mut Vec<IptablesLocalChain>,
    table: String,
    name: String,
    chain: String,
}

impl<'a, 'b, E: IptablesExecutor> ChainBuilder<'a, 'b, E> {
    fn create(
        cfg: &'a IptablesConfig<'a>,
        exec: &'b mut E,
        family: &'b mut IptablesFamily,
        local_chains: &'b mut Vec<IptablesLocalChain>,
        table: &str,
        name: String,
    ) -> Result<Self> {
        exec.run(
            &family.path,
            &[
                "-t".to_string(),
                table.to_string(),
                "-N".to_string(),
                name.clone(),
            ],
        )?;
        Ok(Self {
            cfg,
            exec,
            family,
            local_chains,
            table: table.to_string(),
            chain: name.clone(),
            name,
        })
    }

    fn add(&mut self, args: &[&str]) -> Result<()> {
        let mut full = Vec::with_capacity(4 + args.len());
        full.push("-t".to_string());
        full.push(self.table.clone());
        full.push("-A".to_string());
        full.push(self.chain.clone());
        for a in args {
            full.push((*a).to_string());
        }
        self.exec.run(&self.family.path, &full)
    }

    fn add_owned(&mut self, args: Vec<String>) -> Result<()> {
        let mut full = Vec::with_capacity(4 + args.len());
        full.push("-t".to_string());
        full.push(self.table.clone());
        full.push("-A".to_string());
        full.push(self.chain.clone());
        full.extend(args);
        self.exec.run(&self.family.path, &full)
    }

    fn new_chain(&mut self, prefix: &str) -> Result<String> {
        self.family.chain_counter += 1;
        let name = format!(
            "{}-{prefix}-{}",
            self.cfg.table_name, self.family.chain_counter
        );
        self.exec.run(
            &self.family.path,
            &[
                "-t".to_string(),
                self.table.clone(),
                "-N".to_string(),
                name.clone(),
            ],
        )?;
        Ok(name)
    }

    fn include_only(&mut self, matches: Vec<IptablesMatch>) -> Result<()> {
        if matches.is_empty() {
            return Ok(());
        }
        if matches.len() == 1 && !matches[0].negative.is_empty() {
            let mut args = matches[0].negative.clone();
            args.push("-j".to_string());
            args.push("RETURN".to_string());
            return self.add_owned(args);
        }
        let next = self.new_chain("include")?;
        for m in matches {
            let mut args = m.positive;
            args.push("-j".to_string());
            args.push(next.clone());
            self.add_owned(args)?;
        }
        self.chain = next;
        Ok(())
    }

    fn local_gate(
        &mut self,
        hook: IptablesHook,
        kind: IptablesChainKind,
        dns_hijack: bool,
    ) -> Result<()> {
        let next = self.new_chain("cont")?;
        let name = self.new_chain("local")?;
        self.add(&["-j", &name])?;
        let lc = IptablesLocalChain {
            path: self.family.path.clone(),
            is_ipv6: self.family.is_ipv6,
            dns_server: self.family.dns_server,
            table: self.table.clone(),
            name,
            next: next.clone(),
            hook,
            kind,
            dns_hijack,
        };
        fill_local_chain(self.exec, &lc, self.cfg.local_addresses, self.cfg.target_os)?;
        self.local_chains.push(lc);
        self.chain = next;
        Ok(())
    }

    fn add_vpn_service_gate(&mut self) -> Result<()> {
        if self.cfg.android_vpn_service {
            self.add(&["!", "-o", &self.cfg.tun_options.name, "-j", "RETURN"])?;
        }
        Ok(())
    }

    fn add_own_ingress_return(&mut self) -> Result<()> {
        self.add(&["-i", &self.cfg.tun_options.name, "-j", "RETURN"])?;
        for bridge in &self.cfg.tun_options.bridge_interface {
            self.add(&["-i", bridge, "-j", "RETURN"])?;
        }
        Ok(())
    }

    fn add_redirect(&mut self) -> Result<()> {
        let port_str = self.cfg.redirect_port.to_string();
        let redirect_args = vec![
            "-p".to_string(),
            "tcp".to_string(),
            "-j".to_string(),
            "REDIRECT".to_string(),
            "--to-ports".to_string(),
            port_str,
        ];
        let loopback_strs: Vec<String> = if self.family.is_ipv6 {
            self.cfg
                .tun_options
                .inet6_loopback_address
                .iter()
                .map(ToString::to_string)
                .collect()
        } else {
            self.cfg
                .tun_options
                .inet4_loopback_address
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        if loopback_strs.is_empty() {
            return self.add_owned(redirect_args);
        }
        let name = self.new_chain("redirect")?;
        self.add(&["-j", &name])?;
        let parent = std::mem::replace(&mut self.chain, name);
        for addr in loopback_strs {
            self.add(&["-d", &addr, "-j", "RETURN"])?;
        }
        self.add_owned(redirect_args)?;
        self.chain = parent;
        Ok(())
    }

    fn add_exclude_rules(
        &mut self,
        hook: IptablesHook,
        kind: IptablesChainKind,
        dns_hijack: bool,
    ) -> Result<()> {
        let opts = self.cfg.tun_options;
        let mask = effective_mark_mask(opts);
        let output_mark = iptables_mark(opts.auto_redirect_output_mark, mask);
        let input_mark = iptables_mark(opts.auto_redirect_input_mark, mask);

        if hook == IptablesHook::Output && kind != IptablesChainKind::Filter {
            self.add(&["-m", "mark", "--mark", &output_mark, "-j", "RETURN"])?;
            if kind == IptablesChainKind::Route {
                self.add(&["-m", "connmark", "--mark", &output_mark, "-j", "RETURN"])?;
                self.add(&[
                    "-m",
                    "conntrack",
                    "--ctdir",
                    "REPLY",
                    "-m",
                    "connmark",
                    "!",
                    "--mark",
                    &input_mark,
                    "-j",
                    "RETURN",
                ])?;
            }
        }
        if kind == IptablesChainKind::Nat {
            self.add(&["-m", "connmark", "--mark", &output_mark, "-j", "RETURN"])?;
            self.add(&[
                "-p",
                "tcp",
                "-m",
                "connmark",
                "--mark",
                &input_mark,
                "-j",
                "RETURN",
            ])?;
        }

        if hook == IptablesHook::Prerouting {
            self.add_own_ingress_return()?;
            let if_matches = opts
                .include_interface
                .iter()
                .map(|it| IptablesMatch {
                    positive: vec!["-i".to_string(), it.clone()],
                    negative: vec!["!".to_string(), "-i".to_string(), it.clone()],
                })
                .collect();
            self.include_only(if_matches)?;
            for name in &opts.exclude_interface {
                self.add(&["-i", name, "-j", "RETURN"])?;
            }
            // xt_mac has no negative form so non-ethernet ingress isn't kept included.
            let mac_matches = opts
                .include_mac_address
                .iter()
                .map(|mac| IptablesMatch {
                    positive: vec![
                        "-m".to_string(),
                        "mac".to_string(),
                        "--mac-source".to_string(),
                        format_mac(mac),
                    ],
                    negative: Vec::new(),
                })
                .collect();
            self.include_only(mac_matches)?;
            for mac in &opts.exclude_mac_address {
                let m = format_mac(mac);
                self.add(&["-m", "mac", "--mac-source", &m, "-j", "RETURN"])?;
            }
        } else {
            let uid_matches = opts
                .include_uid
                .iter()
                .map(|r| {
                    let u = iptables_uid_range(*r);
                    IptablesMatch {
                        positive: vec![
                            "-m".to_string(),
                            "owner".to_string(),
                            "--uid-owner".to_string(),
                            u.clone(),
                        ],
                        negative: vec![
                            "-m".to_string(),
                            "owner".to_string(),
                            "!".to_string(),
                            "--uid-owner".to_string(),
                            u,
                        ],
                    }
                })
                .collect();
            self.include_only(uid_matches)?;
            for r in &opts.exclude_uid {
                let u = iptables_uid_range(*r);
                self.add(&["-m", "owner", "--uid-owner", &u, "-j", "RETURN"])?;
            }
        }

        let (route_addr, route_excl) = if self.family.is_ipv6 {
            (&opts.inet6_route_address, &opts.inet6_route_exclude_address)
        } else {
            (&opts.inet4_route_address, &opts.inet4_route_exclude_address)
        };
        let addr_matches = route_addr
            .iter()
            .map(|p| {
                let ps = p.to_string();
                IptablesMatch {
                    positive: vec!["-d".to_string(), ps.clone()],
                    negative: vec!["!".to_string(), "-d".to_string(), ps],
                }
            })
            .collect();
        self.include_only(addr_matches)?;
        for p in route_excl {
            let ps = p.to_string();
            self.add(&["-d", &ps, "-j", "RETURN"])?;
        }

        self.local_gate(hook, kind, dns_hijack)
    }

    fn add_pre_match_rules(&mut self, hook: IptablesHook, dns_hijack: bool) -> Result<()> {
        let opts = self.cfg.tun_options;
        let mask = effective_mark_mask(opts);
        let mask_val = iptables_hex(mask);
        let input_mark = iptables_mark(opts.auto_redirect_input_mark, mask);
        let output_mark = iptables_mark(opts.auto_redirect_output_mark, mask);
        let reset_mark = iptables_mark(opts.auto_redirect_reset_mark, mask);

        if hook == IptablesHook::Output {
            if self.cfg.android_vpn_service {
                self.add(&["!", "-o", &opts.name, "-j", "RETURN"])?;
            }
            let icmp_proto = if self.family.is_ipv6 {
                "icmpv6"
            } else {
                "icmp"
            };
            self.add(&[
                "!",
                "-p",
                icmp_proto,
                "-m",
                "conntrack",
                "--ctdir",
                "REPLY",
                "-m",
                "connmark",
                "--mark",
                &input_mark,
                "-j",
                "MARK",
                "--set-xmark",
                &input_mark,
            ])?;
        } else {
            self.add(&["-i", "lo", "-j", "RETURN"])?;
            self.add(&[
                "-i",
                &opts.name,
                "-m",
                "conntrack",
                "--ctdir",
                "ORIGINAL",
                "-j",
                "CONNMARK",
                "--set-xmark",
                &input_mark,
            ])?;
            self.add_own_ingress_return()?;
        }

        self.add(&["-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"])?;

        if self.family.tproxy {
            let tproxy_mark = iptables_mark(opts.auto_redirect_tproxy_mark, mask);
            self.add(&["-m", "connmark", "--mark", &tproxy_mark, "-j", "RETURN"])?;
            self.add(&[
                "-m",
                "mark",
                "--mark",
                &tproxy_mark,
                "-j",
                "CONNMARK",
                "--save-mark",
                "--nfmask",
                &mask_val,
                "--ctmask",
                &mask_val,
            ])?;
            self.add(&["-m", "mark", "--mark", &tproxy_mark, "-j", "RETURN"])?;
        }

        for mark in [&output_mark, &input_mark] {
            self.add(&[
                "-m",
                "mark",
                "--mark",
                mark,
                "-j",
                "CONNMARK",
                "--save-mark",
                "--nfmask",
                &mask_val,
                "--ctmask",
                &mask_val,
            ])?;
            self.add(&["-m", "mark", "--mark", mark, "-j", "RETURN"])?;
            self.add(&[
                "-m",
                "connmark",
                "--mark",
                mark,
                "-j",
                "CONNMARK",
                "--restore-mark",
                "--nfmask",
                &mask_val,
                "--ctmask",
                &mask_val,
            ])?;
            self.add(&["-m", "connmark", "--mark", mark, "-j", "RETURN"])?;
        }

        self.add(&[
            "-p",
            "tcp",
            "-m",
            "mark",
            "--mark",
            &reset_mark,
            "-j",
            "RETURN",
        ])?;
        self.add(&[
            "-p",
            "tcp",
            "!",
            "--tcp-flags",
            "SYN,ACK",
            "SYN",
            "-j",
            "RETURN",
        ])?;

        self.add_exclude_rules(hook, IptablesChainKind::Filter, dns_hijack)?;

        let qnum = effective_nfqueue(opts).to_string();
        self.add(&[
            "-p",
            "tcp",
            "-j",
            "NFQUEUE",
            "--queue-num",
            &qnum,
            "--queue-bypass",
        ])?;
        self.add(&[
            "-p",
            "udp",
            "-j",
            "NFQUEUE",
            "--queue-num",
            &qnum,
            "--queue-bypass",
        ])?;
        if self.family.is_ipv6 {
            let t = Icmpv6Type::ECHO_REQUEST.as_u8().to_string();
            self.add(&[
                "-p",
                "icmpv6",
                "--icmpv6-type",
                &t,
                "-j",
                "NFQUEUE",
                "--queue-num",
                &qnum,
                "--queue-bypass",
            ])?;
        } else {
            let t = Icmpv4Type::ECHO.as_u8().to_string();
            self.add(&[
                "-p",
                "icmp",
                "--icmp-type",
                &t,
                "-j",
                "NFQUEUE",
                "--queue-num",
                &qnum,
                "--queue-bypass",
            ])?;
        }
        Ok(())
    }

    fn add_mark_rules(&mut self) -> Result<()> {
        let opts = self.cfg.tun_options;
        let mask = effective_mark_mask(opts);
        let mask_val = iptables_hex(mask);
        let input_mark = iptables_mark(opts.auto_redirect_input_mark, mask);
        self.add(&["-j", "MARK", "--set-xmark", &input_mark])?;
        self.add(&[
            "-j",
            "CONNMARK",
            "--save-mark",
            "--nfmask",
            &mask_val,
            "--ctmask",
            &mask_val,
        ])
    }

    fn add_loopback_reroute(&mut self, hook: IptablesHook) -> Result<()> {
        let opts = self.cfg.tun_options;
        let mask = effective_mark_mask(opts);
        let mask_val = iptables_hex(mask);
        let input_mark = iptables_mark(opts.auto_redirect_input_mark, mask);
        let addrs: Vec<String> = if self.family.is_ipv6 {
            opts.inet6_loopback_address
                .iter()
                .map(ToString::to_string)
                .collect()
        } else {
            opts.inet4_loopback_address
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        for addr in addrs {
            self.add(&[
                "-p",
                "tcp",
                "-d",
                &addr,
                "-m",
                "mark",
                "!",
                "--mark",
                &input_mark,
                "-j",
                "MARK",
                "--set-xmark",
                &input_mark,
            ])?;
            if hook == IptablesHook::Output {
                self.add(&[
                    "-p",
                    "tcp",
                    "-d",
                    &addr,
                    "-m",
                    "mark",
                    "--mark",
                    &input_mark,
                    "-j",
                    "CONNMARK",
                    "--save-mark",
                    "--nfmask",
                    &mask_val,
                    "--ctmask",
                    &mask_val,
                ])?;
            }
        }
        Ok(())
    }
}

fn mark_protocols(family: &IptablesFamily) -> Vec<&'static str> {
    let mut protocols = if family.is_ipv6 {
        vec!["udp", "icmpv6"]
    } else {
        vec!["udp", "icmp"]
    };
    if family.is_ipv6 && !family.tproxy {
        protocols.push("tcp");
    }
    protocols
}

fn setup_family<E: IptablesExecutor>(
    cfg: &IptablesConfig<'_>,
    exec: &mut E,
    family: &mut IptablesFamily,
    local_chains: &mut Vec<IptablesLocalChain>,
) -> Result<()> {
    let opts = cfg.tun_options;
    let mask = effective_mark_mask(opts);
    let mask_val = iptables_hex(mask);
    let input_mark = iptables_mark(opts.auto_redirect_input_mark, mask);
    let output_mark = iptables_mark(opts.auto_redirect_output_mark, mask);
    let reset_mark = iptables_mark(opts.auto_redirect_reset_mark, mask);
    let tproxy_mark = iptables_mark(opts.auto_redirect_tproxy_mark, mask);
    let zero_mark = iptables_mark(0, mask);

    let has_loopback = if family.is_ipv6 {
        !opts.inet6_loopback_address.is_empty()
    } else {
        !opts.inet4_loopback_address.is_empty()
    };

    let mut dns_hijack = opts.dns_mode_or_default() == DNS_MODE_HIJACK;
    if dns_hijack {
        if family.is_ipv6 {
            let servers = opts.inet6_dns_address()?;
            if let Some(&s) = servers.first() {
                family.dns_server = Some(IpAddr::V6(s));
            } else {
                dns_hijack = false;
            }
        } else {
            let servers = opts.inet4_dns_address()?;
            if let Some(&s) = servers.first() {
                family.dns_server = Some(IpAddr::V4(s));
            } else {
                dns_hijack = false;
            }
        }
    }

    let skip_output = should_skip_output_chain(opts);
    let protocols = mark_protocols(family);
    let mut inserts: Vec<IptablesInsert> = Vec::new();

    if has_loopback {
        if !skip_output {
            let mut b = ChainBuilder::create(
                cfg,
                exec,
                family,
                local_chains,
                IPTABLES_TABLE_MANGLE,
                format!("{}-output-loopback", cfg.table_name),
            )?;
            b.add_loopback_reroute(IptablesHook::Output)?;
            inserts.push(IptablesInsert {
                table: IPTABLES_TABLE_MANGLE.to_string(),
                base: "OUTPUT".to_string(),
                args: vec!["-j".to_string(), b.name],
            });
        }
        let mut b = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_MANGLE,
            format!("{}-prerouting-loopback", cfg.table_name),
        )?;
        b.add_loopback_reroute(IptablesHook::Prerouting)?;
        inserts.push(IptablesInsert {
            table: IPTABLES_TABLE_MANGLE.to_string(),
            base: "PREROUTING".to_string(),
            args: vec!["-j".to_string(), b.name],
        });
    }

    if !skip_output {
        let mut b = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_MANGLE,
            format!("{}-output-prematch", cfg.table_name),
        )?;
        b.add_pre_match_rules(IptablesHook::Output, dns_hijack)?;
        inserts.push(IptablesInsert {
            table: IPTABLES_TABLE_MANGLE.to_string(),
            base: "OUTPUT".to_string(),
            args: vec!["-j".to_string(), b.name],
        });
    }

    {
        let mut b = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_MANGLE,
            format!("{}-prerouting-prematch", cfg.table_name),
        )?;
        b.add_pre_match_rules(IptablesHook::Prerouting, dns_hijack)?;
        inserts.push(IptablesInsert {
            table: IPTABLES_TABLE_MANGLE.to_string(),
            base: "PREROUTING".to_string(),
            args: vec!["-j".to_string(), b.name],
        });
    }

    if !skip_output {
        let mut b = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_MANGLE,
            format!("{}-output-mark", cfg.table_name),
        )?;
        b.add_vpn_service_gate()?;
        if b.family.is_ipv6 && !b.family.tproxy {
            b.add(&[
                "-p",
                "tcp",
                "-m",
                "mark",
                "--mark",
                &reset_mark,
                "-j",
                "RETURN",
            ])?;
        }
        b.add_exclude_rules(IptablesHook::Output, IptablesChainKind::Route, dns_hijack)?;
        b.add_mark_rules()?;
        let chain_name = b.name;
        for proto in &protocols {
            inserts.push(IptablesInsert {
                table: IPTABLES_TABLE_MANGLE.to_string(),
                base: "OUTPUT".to_string(),
                args: vec![
                    "-p".to_string(),
                    (*proto).to_string(),
                    "-j".to_string(),
                    chain_name.clone(),
                ],
            });
        }
    }

    {
        let mut b = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_MANGLE,
            format!("{}-prerouting-mark", cfg.table_name),
        )?;
        b.add_own_ingress_return()?;
        if b.family.is_ipv6 && !b.family.tproxy {
            b.add(&[
                "-p",
                "tcp",
                "-m",
                "mark",
                "--mark",
                &reset_mark,
                "-j",
                "RETURN",
            ])?;
        }
        b.add(&[
            "-m",
            "connmark",
            "--mark",
            &input_mark,
            "-j",
            "MARK",
            "--set-xmark",
            &input_mark,
        ])?;
        b.add(&["-m", "connmark", "--mark", &input_mark, "-j", "RETURN"])?;
        b.add(&[
            "-m",
            "connmark",
            "--mark",
            &output_mark,
            "-j",
            "MARK",
            "--set-xmark",
            &output_mark,
        ])?;
        b.add(&["-m", "connmark", "--mark", &output_mark, "-j", "RETURN"])?;

        // branch("include")
        let include_name = b.new_chain("include")?;
        b.add(&["-j", &include_name])?;
        let saved_chain = std::mem::replace(&mut b.chain, include_name);
        b.add_exclude_rules(
            IptablesHook::Prerouting,
            IptablesChainKind::Route,
            dns_hijack,
        )?;
        b.add_mark_rules()?;
        b.chain = saved_chain;

        b.add(&["-m", "mark", "--mark", &input_mark, "-j", "RETURN"])?;
        b.add(&["-j", "MARK", "--set-xmark", &output_mark])?;
        b.add(&[
            "-j",
            "CONNMARK",
            "--save-mark",
            "--nfmask",
            &mask_val,
            "--ctmask",
            &mask_val,
        ])?;
        let chain_name = b.name;
        for proto in &protocols {
            inserts.push(IptablesInsert {
                table: IPTABLES_TABLE_MANGLE.to_string(),
                base: "PREROUTING".to_string(),
                args: vec![
                    "-p".to_string(),
                    (*proto).to_string(),
                    "-j".to_string(),
                    chain_name.clone(),
                ],
            });
        }
    }

    if cfg.android_vpn_service && !family.is_ipv6 {
        let mut b = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_MANGLE,
            format!("{}-prerouting-local", cfg.table_name),
        )?;
        b.add_own_ingress_return()?;
        b.add(&["-m", "connmark", "!", "--mark", &zero_mark, "-j", "RETURN"])?;
        b.add(&["-j", "MARK", "--set-xmark", &output_mark])?;

        let local_include = b.new_chain("include")?;
        b.add(&["-j", &local_include])?;
        let saved_chain = std::mem::replace(&mut b.chain, local_include);
        b.add_exclude_rules(
            IptablesHook::Prerouting,
            IptablesChainKind::Route,
            dns_hijack,
        )?;
        b.add(&["-j", "MARK", "--set-xmark", &zero_mark])?;
        b.chain = saved_chain;

        b.add(&[
            "-m",
            "mark",
            "--mark",
            &output_mark,
            "-j",
            "CONNMARK",
            "--save-mark",
            "--nfmask",
            &mask_val,
            "--ctmask",
            &mask_val,
        ])?;
        inserts.push(IptablesInsert {
            table: IPTABLES_TABLE_MANGLE.to_string(),
            base: "PREROUTING".to_string(),
            args: vec![
                "-p".to_string(),
                "tcp".to_string(),
                "-m".to_string(),
                "mark".to_string(),
                "--mark".to_string(),
                zero_mark,
                "-j".to_string(),
                b.name,
            ],
        });
    }

    if !family.is_ipv6 {
        if !skip_output {
            let mut b = ChainBuilder::create(
                cfg,
                exec,
                family,
                local_chains,
                IPTABLES_TABLE_NAT,
                format!("{}-output", cfg.table_name),
            )?;
            b.add_vpn_service_gate()?;
            b.add_exclude_rules(IptablesHook::Output, IptablesChainKind::Nat, dns_hijack)?;
            b.add_redirect()?;
            inserts.push(IptablesInsert {
                table: IPTABLES_TABLE_NAT.to_string(),
                base: "OUTPUT".to_string(),
                args: vec!["-j".to_string(), b.name],
            });
        }
        {
            let mut b = ChainBuilder::create(
                cfg,
                exec,
                family,
                local_chains,
                IPTABLES_TABLE_NAT,
                format!("{}-prerouting", cfg.table_name),
            )?;
            b.add(&[
                "-p",
                "tcp",
                "-m",
                "mark",
                "--mark",
                &reset_mark,
                "-j",
                "RETURN",
            ])?;
            b.add_exclude_rules(IptablesHook::Prerouting, IptablesChainKind::Nat, dns_hijack)?;
            b.add_redirect()?;
            b.add_mark_rules()?;
            inserts.push(IptablesInsert {
                table: IPTABLES_TABLE_NAT.to_string(),
                base: "PREROUTING".to_string(),
                args: vec!["-j".to_string(), b.name],
            });
        }
        if cfg.android_vpn_service {
            let mut post_nat = ChainBuilder::create(
                cfg,
                exec,
                family,
                local_chains,
                IPTABLES_TABLE_NAT,
                format!("{}-postrouting", cfg.table_name),
            )?;
            for prefix in &opts.inet4_address {
                let masked = prefix.masked().to_string();
                post_nat.add(&[
                    "-s",
                    &masked,
                    "!",
                    "-o",
                    &opts.name,
                    "-m",
                    "mark",
                    "--mark",
                    &output_mark,
                    "-j",
                    "MASQUERADE",
                ])?;
            }
            inserts.push(IptablesInsert {
                table: IPTABLES_TABLE_NAT.to_string(),
                base: "POSTROUTING".to_string(),
                args: vec!["-j".to_string(), post_nat.name],
            });

            let mut post_mangle = ChainBuilder::create(
                cfg,
                exec,
                family,
                local_chains,
                IPTABLES_TABLE_MANGLE,
                format!("{}-postrouting", cfg.table_name),
            )?;
            for prefix in &opts.inet4_address {
                let masked = prefix.masked().to_string();
                post_mangle.add(&[
                    "-s",
                    &masked,
                    "!",
                    "-o",
                    &opts.name,
                    "-p",
                    "tcp",
                    "--tcp-flags",
                    "SYN,RST",
                    "SYN",
                    "-m",
                    "mark",
                    "--mark",
                    &output_mark,
                    "-j",
                    "TCPMSS",
                    "--clamp-mss-to-pmtu",
                ])?;
            }
            inserts.push(IptablesInsert {
                table: IPTABLES_TABLE_MANGLE.to_string(),
                base: "POSTROUTING".to_string(),
                args: vec!["-j".to_string(), post_mangle.name],
            });
        }
    }

    if cfg.android_vpn_service && (!family.is_ipv6 || family.tproxy) {
        let mut b = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_MANGLE,
            format!("{}-output-protect", cfg.table_name),
        )?;
        let protect_mark = iptables_mark(ANDROID_SECURE_VPN_MASK, ANDROID_SECURE_VPN_MASK);
        if b.family.is_ipv6 {
            b.add(&[
                "-m",
                "connmark",
                "--mark",
                &tproxy_mark,
                "-m",
                "conntrack",
                "--ctdir",
                "REPLY",
                "-j",
                "MARK",
                "--set-xmark",
                &protect_mark,
            ])?;
        } else {
            let port_str = cfg.redirect_port.to_string();
            b.add(&[
                "-p",
                "tcp",
                "--sport",
                &port_str,
                "-j",
                "MARK",
                "--set-xmark",
                &protect_mark,
            ])?;
        }
        inserts.push(IptablesInsert {
            table: IPTABLES_TABLE_MANGLE.to_string(),
            base: "OUTPUT".to_string(),
            args: vec![
                "-p".to_string(),
                "tcp".to_string(),
                "-j".to_string(),
                b.name,
            ],
        });
    }

    if family.tproxy {
        let port_str = cfg.redirect_port.to_string();
        if !skip_output {
            let mut b = ChainBuilder::create(
                cfg,
                exec,
                family,
                local_chains,
                IPTABLES_TABLE_MANGLE,
                format!("{}-output-tproxy", cfg.table_name),
            )?;
            b.add_vpn_service_gate()?;
            b.add(&["-m", "mark", "--mark", &reset_mark, "-j", "RETURN"])?;
            b.add(&[
                "-m",
                "connmark",
                "--mark",
                &tproxy_mark,
                "-m",
                "conntrack",
                "--ctdir",
                "ORIGINAL",
                "-j",
                "MARK",
                "--set-xmark",
                &tproxy_mark,
            ])?;
            b.add(&["-m", "mark", "--mark", &tproxy_mark, "-j", "RETURN"])?;
            b.add_exclude_rules(IptablesHook::Output, IptablesChainKind::Nat, dns_hijack)?;
            b.add(&["-j", "MARK", "--set-xmark", &tproxy_mark])?;
            b.add(&["-j", "CONNMARK", "--set-xmark", &tproxy_mark])?;
            inserts.push(IptablesInsert {
                table: IPTABLES_TABLE_MANGLE.to_string(),
                base: "OUTPUT".to_string(),
                args: vec![
                    "-p".to_string(),
                    "tcp".to_string(),
                    "-j".to_string(),
                    b.name,
                ],
            });
        }
        let mut b = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_MANGLE,
            format!("{}-prerouting-tproxy", cfg.table_name),
        )?;
        b.add(&[
            "-m",
            "mark",
            "--mark",
            &tproxy_mark,
            "-p",
            "tcp",
            "-j",
            "TPROXY",
            "--on-port",
            &port_str,
            "--tproxy-mark",
            &tproxy_mark,
        ])?;
        b.add(&["-m", "mark", "--mark", &output_mark, "-j", "RETURN"])?;
        b.add(&["-m", "mark", "--mark", &reset_mark, "-j", "RETURN"])?;
        b.add(&[
            "-m",
            "connmark",
            "--mark",
            &tproxy_mark,
            "-m",
            "conntrack",
            "--ctdir",
            "ORIGINAL",
            "-p",
            "tcp",
            "-j",
            "TPROXY",
            "--on-port",
            &port_str,
            "--tproxy-mark",
            &tproxy_mark,
        ])?;
        b.add_exclude_rules(IptablesHook::Prerouting, IptablesChainKind::Nat, dns_hijack)?;
        b.add(&["-j", "CONNMARK", "--set-xmark", &tproxy_mark])?;
        b.add(&[
            "-p",
            "tcp",
            "-j",
            "TPROXY",
            "--on-port",
            &port_str,
            "--tproxy-mark",
            &tproxy_mark,
        ])?;
        inserts.push(IptablesInsert {
            table: IPTABLES_TABLE_MANGLE.to_string(),
            base: "PREROUTING".to_string(),
            args: vec![
                "-p".to_string(),
                "tcp".to_string(),
                "-j".to_string(),
                b.name,
            ],
        });
    }

    {
        let mut input = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_FILTER,
            format!("{}-input", cfg.table_name),
        )?;
        let port_str = cfg.redirect_port.to_string();
        let mut reject_args = vec![
            "-p".to_string(),
            "tcp".to_string(),
            "--dport".to_string(),
            port_str,
            "-m".to_string(),
            "conntrack".to_string(),
            "!".to_string(),
            "--ctstate".to_string(),
            "DNAT".to_string(),
        ];
        if input.family.tproxy {
            reject_args.extend(svec(&["-m", "connmark", "!", "--mark"]));
            reject_args.push(tproxy_mark);
        }
        reject_args.extend(svec(&["-j", "REJECT", "--reject-with", "tcp-reset"]));
        input.add_owned(reject_args)?;
        inserts.push(IptablesInsert {
            table: IPTABLES_TABLE_FILTER.to_string(),
            base: "INPUT".to_string(),
            args: vec!["-j".to_string(), input.name],
        });
    }

    {
        let mut reset = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_FILTER,
            format!("{}-reset", cfg.table_name),
        )?;
        reset.add(&[
            "-p",
            "tcp",
            "!",
            "--tcp-flags",
            "RST",
            "RST",
            "-m",
            "mark",
            "--mark",
            &reset_mark,
            "-j",
            "REJECT",
            "--reject-with",
            "tcp-reset",
        ])?;
        for base in ["INPUT", "OUTPUT", "FORWARD"] {
            inserts.push(IptablesInsert {
                table: IPTABLES_TABLE_FILTER.to_string(),
                base: base.to_string(),
                args: vec!["-j".to_string(), reset.name.clone()],
            });
        }
    }

    if cfg.target_os == TargetOs::Android {
        let mut forward = ChainBuilder::create(
            cfg,
            exec,
            family,
            local_chains,
            IPTABLES_TABLE_FILTER,
            format!("{}-forward", cfg.table_name),
        )?;
        forward.add(&[
            "-o",
            &opts.name,
            "-m",
            "mark",
            "--mark",
            &input_mark,
            "-j",
            "ACCEPT",
        ])?;
        forward.add(&[
            "-i",
            &opts.name,
            "-m",
            "connmark",
            "--mark",
            &input_mark,
            "-j",
            "ACCEPT",
        ])?;
        inserts.push(IptablesInsert {
            table: IPTABLES_TABLE_FILTER.to_string(),
            base: "FORWARD".to_string(),
            args: vec!["-j".to_string(), forward.name],
        });
    }

    for insert in inserts.into_iter().rev() {
        let mut args = vec![
            "-t".to_string(),
            insert.table,
            "-I".to_string(),
            insert.base,
        ];
        args.extend(insert.args);
        exec.run(&family.path, &args)?;
    }

    Ok(())
}

/// Executes full `setupIPTables` across enabled IPv4/IPv6 families plus strict-route unreachable chains,
/// returning all created [`IptablesLocalChain`] descriptors for future network updates.
pub fn setup_iptables<E: IptablesExecutor>(
    cfg: &IptablesConfig<'_>,
    exec: &mut E,
    disabled_family_binary: Option<&str>,
) -> Result<Vec<IptablesLocalChain>> {
    let mut local_chains = Vec::new();
    if cfg.enable_ipv4 {
        let mut fam = IptablesFamily::new(cfg.iptables_path, false, false);
        setup_family(cfg, exec, &mut fam, &mut local_chains)?;
    }
    if cfg.enable_ipv6 {
        let mut fam = IptablesFamily::new(cfg.ip6tables_path, true, cfg.tproxy);
        setup_family(cfg, exec, &mut fam, &mut local_chains)?;
    }

    // setupIPTablesUnreachable
    if cfg.tun_options.strict_route && (cfg.enable_ipv4 != cfg.enable_ipv6) {
        if let Some(disabled_path) = disabled_family_binary {
            let mut fam = IptablesFamily::new(disabled_path, cfg.enable_ipv4, false);
            let output_name = format!("{}-unreachable-output", cfg.table_name);
            {
                let mut out_b = ChainBuilder::create(
                    cfg,
                    exec,
                    &mut fam,
                    &mut local_chains,
                    IPTABLES_TABLE_FILTER,
                    output_name.clone(),
                )?;
                out_b.add_exclude_rules(IptablesHook::Output, IptablesChainKind::Filter, false)?;
                out_b.add(&["-j", "REJECT"])?;
            }
            let forward_name = format!("{}-unreachable-forward", cfg.table_name);
            {
                let mut fwd_b = ChainBuilder::create(
                    cfg,
                    exec,
                    &mut fam,
                    &mut local_chains,
                    IPTABLES_TABLE_FILTER,
                    forward_name.clone(),
                )?;
                fwd_b.add_exclude_rules(
                    IptablesHook::Prerouting,
                    IptablesChainKind::Filter,
                    false,
                )?;
                fwd_b.add(&["-j", "REJECT"])?;
            }
            exec.run(
                disabled_path,
                &svec(&[
                    "-t",
                    IPTABLES_TABLE_FILTER,
                    "-I",
                    "OUTPUT",
                    "-j",
                    &output_name,
                ]),
            )?;
            exec.run(
                disabled_path,
                &svec(&[
                    "-t",
                    IPTABLES_TABLE_FILTER,
                    "-I",
                    "FORWARD",
                    "-j",
                    &forward_name,
                ]),
            )?;
        }
    }

    Ok(local_chains)
}

/// Parses `iptables -t <table> -S` output and computes the exact teardown arguments
/// (`-D` references, `-F` chains, `-X` chains) matching `cleanupIPTablesForFamily`.
pub fn parse_cleanup_commands(
    table_name: &str,
    table: &str,
    save_output: &str,
) -> Vec<Vec<String>> {
    let mut chains = Vec::new();
    let mut references: Vec<Vec<String>> = Vec::new();

    for line in save_output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        match fields[0] {
            "-N" => {
                if owns_iptables_chain(table_name, fields[1]) {
                    chains.push(fields[1].to_string());
                }
            }
            "-A" => {
                if owns_iptables_chain(table_name, fields[1]) {
                    continue;
                }
                for idx in 2..fields.len().saturating_sub(1) {
                    if fields[idx] == "-j" && owns_iptables_chain(table_name, fields[idx + 1]) {
                        references.push(fields[1..].iter().map(|s| (*s).to_string()).collect());
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    let mut cmds = Vec::with_capacity(references.len() + chains.len() * 2);
    for reference in references {
        let mut args = vec!["-t".to_string(), table.to_string(), "-D".to_string()];
        args.extend(reference);
        cmds.push(args);
    }
    for chain in &chains {
        cmds.push(vec![
            "-t".to_string(),
            table.to_string(),
            "-F".to_string(),
            chain.clone(),
        ]);
    }
    for chain in &chains {
        cmds.push(vec![
            "-t".to_string(),
            table.to_string(),
            "-X".to_string(),
            chain.clone(),
        ]);
    }
    cmds
}

/// Runs `cleanupIPTablesForFamily` against `exec` for a single binary (`iptables` or `ip6tables`).
pub fn cleanup_iptables_for_family<E: IptablesExecutor>(
    exec: &mut E,
    iptables_path: &str,
    table_name: &str,
) {
    for table in [
        IPTABLES_TABLE_NAT,
        IPTABLES_TABLE_MANGLE,
        IPTABLES_TABLE_FILTER,
    ] {
        let Ok(output) = exec.run_output(
            iptables_path,
            &["-t".to_string(), table.to_string(), "-S".to_string()],
        ) else {
            continue;
        };
        for cmd in parse_cleanup_commands(table_name, table, &output) {
            let _ = exec.run(iptables_path, &cmd);
        }
    }
}

/// Cleans up all owned chains across `iptables` and `ip6tables` on the current host.
pub fn cleanup_all_iptables(table_name: &str) {
    let mut paths = Vec::new();
    for is_ipv6 in [false, true] {
        if let Ok(p) = find_iptables_binary(is_ipv6) {
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
    }
    let mut exec = SystemIptablesExecutor;
    for path in paths {
        cleanup_iptables_for_family(&mut exec, &path, table_name);
    }
}
