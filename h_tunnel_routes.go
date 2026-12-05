package tun

import (
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/sing/common/control"
)

// hMainRoute is a route of the main routing table: where it goes and the interfaces that carry it
// (more than one for a multipath route).
type hMainRoute struct {
	Destination netip.Prefix
	Links       []int
}

// hTunnelRoutes picks the destinations that the main table sends through another tunnel, such as
// an OpenVPN or WireGuard interface, so that auto_redirect leaves them out as it leaves out the
// addresses of the local networks. Without auto_redirect the TUN's ip rules look up the main table
// first, without its default route (suppress_prefixlength 0), so such a route wins there; this keeps
// the same with auto_redirect, whose nftables rules take the packet before any route is looked up
// (hiddify-app #2489).
//
// Only a point-to-point interface counts, which is what a VPN's tunnel is. A route over an Ethernet
// or Wi-Fi interface does not: a network can push one by DHCP (option 121) to draw traffic out of
// the TUN. A default route, a route over our own TUN, and a route over an interface we do not
// know are left out.
func hTunnelRoutes(routes []hMainRoute, interfaces []control.Interface, tunName string) []netip.Prefix {
	tunnels := make(map[int]bool, len(interfaces))
	for _, it := range interfaces {
		if it.Flags&net.FlagPointToPoint != 0 && it.Name != tunName {
			tunnels[it.Index] = true
		}
	}
	var prefixes []netip.Prefix
	for _, route := range routes {
		if !route.Destination.IsValid() || route.Destination.Bits() == 0 || len(route.Links) == 0 {
			continue
		}
		if !slices.ContainsFunc(route.Links, func(link int) bool { return !tunnels[link] }) {
			prefixes = append(prefixes, route.Destination.Masked())
		}
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(prefixes)
}
