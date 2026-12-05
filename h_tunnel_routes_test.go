package tun

import (
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/control"

	"github.com/stretchr/testify/require"
)

func TestH_TunnelRoutes(t *testing.T) {
	interfaces := []control.Interface{
		{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback},
		{Index: 2, Name: "wlan0", Flags: net.FlagUp | net.FlagBroadcast},
		{Index: 3, Name: "tun0", Flags: net.FlagUp | net.FlagPointToPoint},
		{Index: 4, Name: "hiddify-tun", Flags: net.FlagUp | net.FlagPointToPoint},
		{Index: 5, Name: "wg0", Flags: net.FlagUp | net.FlagPointToPoint},
	}
	prefix := netip.MustParsePrefix
	routes := []hMainRoute{
		{Destination: prefix("0.0.0.0/0"), Links: []int{2}},       // the default route
		{Destination: prefix("192.168.1.0/24"), Links: []int{2}},  // the LAN
		{Destination: prefix("100.64.0.0/10"), Links: []int{2}},   // pushed by DHCP (option 121)
		{Destination: prefix("10.10.1.7/16"), Links: []int{3}},    // OpenVPN, host bits set
		{Destination: prefix("10.200.205.0/25"), Links: []int{3}}, // OpenVPN's own subnet
		{Destination: prefix("172.19.0.0/30"), Links: []int{4}},   // our own TUN
		{Destination: prefix("fd00:1::/64"), Links: []int{5}},     // WireGuard, IPv6
		{Destination: prefix("10.30.0.0/16"), Links: []int{3, 5}}, // multipath, both tunnels
		{Destination: prefix("10.40.0.0/16"), Links: []int{3, 2}}, // multipath, one hop not a tunnel
		{Destination: prefix("10.50.0.0/16"), Links: []int{9}},    // an interface gone meanwhile
		{Destination: prefix("10.60.0.0/16")},                     // no interface (blackhole-like)
		{Destination: prefix("10.10.0.0/16"), Links: []int{3}},    // the same route twice
		{Destination: prefix("::/0"), Links: []int{5}},            // a default route over a tunnel
	}
	require.Equal(t, []netip.Prefix{
		prefix("10.10.0.0/16"),
		prefix("10.30.0.0/16"),
		prefix("10.200.205.0/25"),
		prefix("fd00:1::/64"),
	}, hTunnelRoutes(routes, interfaces, "hiddify-tun"))
	require.Empty(t, hTunnelRoutes(routes, nil, "hiddify-tun"))
}
