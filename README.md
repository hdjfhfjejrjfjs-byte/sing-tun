# sing-tun

Pure-Rust transparent proxy & high-performance userspace TCP/IP network stack library for Linux, Android, Windows, macOS, and iOS.

## Workspace Crates

- `sing-tun`: Unified public library API (`Options`, `Tun`, `Stack`, `new_tun`, `new_stack`, `gtcpip`, `dnsinfo`, `ping`, `monitor`, `redirect`, `flow`, `device`, `stack`).
- `sing-tun-proto`: Zero-copy `gtcpip` protocol headers (IPv4, IPv6, TCP, UDP, ICMPv4/v6, NDP, Ethernet), RFC 1071 SIMD-friendly checksums, and modular TCP `seqnum`.
- `sing-tun-core`: Core traits, host-preserving `IpPrefix`, headroom `PacketBuf`, `Options`, and cross-platform interface discovery.
- `sing-tun-flow`: L3/L4 packet & fragment parser, cache-line sharded NAT, incremental checksum rewriter, `ForwardDispatcher`, `UDPNat` (3×3 RFC 4787 mapping/filtering), and `UDPEgress`.
- `sing-tun-stack`: Userspace TCP/IP & UDP stack (`Go`, `GVisor`, `System`, `Mixed`) featuring off-heap `mmap` `SlabArena` with zero-panic low-memory fallback, hierarchical timing wheel, SACK/DSACK, RACK-TLP, Reno/CUBIC/BBRv1/PRR congestion control, zero-copy `Splice`, and resilient `System` listener auto-recovery.
- `sing-tun-device`: Cross-platform TUN drivers (`utun` on macOS/iOS, `/dev/net/tun` + MultiQueue + VirtioNet GSO/GRO + Netlink on Linux/Android, embedded `wintun.dll` + `iphlpapi` + WFP on Windows, and userspace `MemoryTun` / `VirtualWire`).
- `sing-tun-redirect`: Linux/Android transparent redirection (`nftables` Netlink batch codec, Docker/OpenWrt compatibility, `iptables`/`ip6tables`, `TPROXY`, `NFQueue`, `netns`, and `cleanup_leftovers`).
- `sing-tun-monitor`: Route & default interface monitors (`PF_ROUTE`, `NETLINK_ROUTE`, `iphlpapi`), Android `packages.xml`/`ABX` UID scanner, and `dnsinfo` system resolver discovery.
- `sing-tun-ping`: Privileged & unprivileged ICMPv4/ICMPv6 ping sockets, ancillary TTL/HopLimit `cmsg`, Linux cBPF identifier filter, and flow `ping::Port`.
- `sing-tun-ffi`: C-ABI static/dynamic library (`include/sing_tun.h`).

## Build & Test

```sh
cargo build --workspace --release
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## License

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.
```
