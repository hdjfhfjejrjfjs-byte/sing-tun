package tun

import (
	"net/netip"
	"runtime"

	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

// hWithTunnelRoutes adds to the local addresses that auto_redirect leaves out the destinations
// that the main table sends through another tunnel (see hTunnelRoutes). Android keeps the routes
// of a VPN in tables of its own, not in main.
func (r *autoRedirect) hWithTunnelRoutes(localAddresses []netip.Prefix) []netip.Prefix {
	if runtime.GOOS == "android" {
		return localAddresses
	}
	var routes []hMainRoute
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		familyRoutes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			// IPv6 can be off in the kernel; the other family's routes still count.
			if r.logger != nil {
				r.logger.Debug("list main routes: ", err)
			}
			continue
		}
		routes = append(routes, hMainRoutes(familyRoutes)...)
	}
	return append(localAddresses, hTunnelRoutes(routes, r.interfaceFinder.Interfaces(), r.tunOptions.Name)...)
}

func hMainRoutes(routes []netlink.Route) []hMainRoute {
	mainRoutes := make([]hMainRoute, 0, len(routes))
	for _, route := range routes {
		if route.Type != unix.RTN_UNICAST || route.Dst == nil {
			continue
		}
		destination, ok := netip.AddrFromSlice(route.Dst.IP)
		if !ok {
			continue
		}
		bits, _ := route.Dst.Mask.Size()
		mainRoute := hMainRoute{Destination: netip.PrefixFrom(destination.Unmap(), bits)}
		if route.LinkIndex > 0 {
			mainRoute.Links = append(mainRoute.Links, route.LinkIndex)
		}
		for _, hop := range route.MultiPath {
			mainRoute.Links = append(mainRoute.Links, hop.LinkIndex)
		}
		mainRoutes = append(mainRoutes, mainRoute)
	}
	return mainRoutes
}
