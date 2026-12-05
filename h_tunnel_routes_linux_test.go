package tun

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing/common/control"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// hTestTunnel makes a point-to-point interface, as OpenVPN or WireGuard would, and routes
// 10.177.0.0/16 through it by a gateway, as OpenVPN pushes a route.
func hTestTunnel(t *testing.T) *netlink.Tuntap {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	link := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "htr" + strconv.Itoa(os.Getpid()%10000)}, Mode: netlink.TUNTAP_MODE_TUN, Flags: netlink.TUNTAP_DEFAULTS}
	require.NoError(t, netlink.LinkAdd(link))
	t.Cleanup(func() { _ = netlink.LinkDel(link) })
	require.NoError(t, netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(10, 178, 0, 2), Mask: net.CIDRMask(25, 32)}}))
	require.NoError(t, netlink.LinkSetUp(link))
	return link
}

func hTestTunnelRoute(link *netlink.Tuntap) *netlink.Route {
	return &netlink.Route{
		LinkIndex: link.Index,
		Dst:       &net.IPNet{IP: net.IPv4(10, 177, 0, 0), Mask: net.CIDRMask(16, 32)},
		Gw:        net.IPv4(10, 178, 0, 1),
		Protocol:  unix.RTPROT_BOOT,
		Flags:     int(netlink.FLAG_ONLINK),
	}
}

func TestH_TunnelRoutesFromKernel(t *testing.T) {
	link := hTestTunnel(t)
	require.NoError(t, netlink.RouteAdd(hTestTunnelRoute(link)))
	finder := control.NewDefaultInterfaceFinder()
	require.NoError(t, finder.Update())
	r := &autoRedirect{interfaceFinder: finder, tunOptions: &Options{Name: "hiddify-tun"}}
	require.Contains(t, r.hWithTunnelRoutes(nil), netip.MustParsePrefix("10.177.0.0/16"))

	// the same interface as our own TUN: its routes stay in
	r.tunOptions.Name = link.Name
	require.NotContains(t, r.hWithTunnelRoutes(nil), netip.MustParsePrefix("10.177.0.0/16"))
}

// A route that a VPN adds with a gateway to the main table, after the TUN started, is a network
// update: auto_redirect has to leave it out from then on.
func TestH_TunnelRouteIsNetworkUpdate(t *testing.T) {
	link := hTestTunnel(t)
	socket, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	require.NoError(t, err)
	defer unix.Close(socket)
	require.NoError(t, unix.Bind(socket, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: unix.RTMGRP_IPV4_ROUTE}))
	require.NoError(t, unix.SetsockoptTimeval(socket, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}))
	require.NoError(t, netlink.RouteAdd(hTestTunnelRoute(link)))
	buffer := make([]byte, os.Getpagesize())
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		n, _, err := unix.Recvfrom(socket, buffer, 0)
		require.NoError(t, err)
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		require.NoError(t, err)
		for _, message := range messages {
			if message.Header.Type != unix.RTM_NEWROUTE {
				continue
			}
			attributes, err := syscall.ParseNetlinkRouteAttr(&message)
			require.NoError(t, err)
			for _, attribute := range attributes {
				if attribute.Attr.Type == unix.RTA_DST && net.IP(attribute.Value).Equal(net.IPv4(10, 177, 0, 0)) {
					require.True(t, isNetworkUpdate(buffer[:n]))
					return
				}
			}
		}
	}
	t.Fatal("no RTM_NEWROUTE for 10.177.0.0/16")
}
