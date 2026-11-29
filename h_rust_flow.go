package tun

/*
#cgo CFLAGS: -I${SRCDIR}/../../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"
	"unsafe"

	"github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/contrab/maphash"
)

func rsTunTakeBytes(buf C.HiddifyBuf) []byte {
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(buf)
	return C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
}

func rsTunSlicePtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func rsAddrFromC(ipVersion uint8, raw [16]C.uint8_t) netip.Addr {
	if ipVersion == 4 {
		var a [4]byte
		for i := 0; i < 4; i++ {
			a[i] = byte(raw[i])
		}
		return netip.AddrFrom4(a)
	}
	var a [16]byte
	for i := 0; i < 16; i++ {
		a[i] = byte(raw[i])
	}
	return netip.AddrFrom16(a)
}

func rsAddrToC(addr netip.Addr) (C.uint8_t, [16]C.uint8_t) {
	var raw [16]C.uint8_t
	if addr.Is4() {
		a4 := addr.As4()
		for i := 0; i < 4; i++ {
			raw[i] = C.uint8_t(a4[i])
		}
		return 0, raw
	}
	a16 := addr.As16()
	for i := 0; i < 16; i++ {
		raw[i] = C.uint8_t(a16[i])
	}
	return 1, raw
}

// =========================================================================
// 1. Flow Packet Parser (replaces flow_parse.go)
// =========================================================================

type flowKey struct {
	protocol    uint8
	source      netip.AddrPort
	destination netip.AddrPort
}

func (k flowKey) reversed() flowKey {
	return flowKey{protocol: k.protocol, source: k.destination, destination: k.source}
}

func (k flowKey) toC() C.CTunFlowKey {
	isV6, s := rsAddrToC(k.source.Addr())
	_, d := rsAddrToC(k.destination.Addr())
	return C.CTunFlowKey{
		protocol: C.uint8_t(k.protocol),
		is_v6:    isV6,
		src_addr: s,
		src_port: C.uint16_t(k.source.Port()),
		dst_addr: d,
		dst_port: C.uint16_t(k.destination.Port()),
	}
}

type forwardPacket struct {
	ipVersion       uint8
	protocol        uint8
	network         []byte
	transport       []byte
	transportOffset int
	source          netip.AddrPort
	destination     netip.AddrPort
	tcpFlags        header.TCPFlags
	icmpType        uint8
	fragment        bool
	hasFlow         bool
	verdict         FlowVerdict
}

func (p *forwardPacket) flowKey() flowKey {
	return flowKey{protocol: p.protocol, source: p.source, destination: p.destination}
}

func (p *forwardPacket) addressSlices() ([]byte, []byte) {
	if p.ipVersion == 4 {
		ipHdr := header.IPv4(p.network)
		return ipHdr.SourceAddressSlice(), ipHdr.DestinationAddressSlice()
	}
	ipHdr := header.IPv6(p.network)
	return ipHdr.SourceAddressSlice(), ipHdr.DestinationAddressSlice()
}

func (p *forwardPacket) isTCPSyn() bool {
	return p.protocol == uint8(header.TCPProtocolNumber) && p.tcpFlags&header.TCPFlagSyn != 0
}

func parseForwardPacket(packet []byte) (forwardPacket, bool) {
	if len(packet) == 0 {
		return forwardPacket{}, false
	}
	pp, pl := rsTunSlicePtr(packet)
	var out C.CTunForwardPacket
	if C.hiddify_tun_parse_forward(pp, pl, &out) == 0 {
		return forwardPacket{}, false
	}
	srcAddr := rsAddrFromC(uint8(out.ip_version), out.src_addr)
	dstAddr := rsAddrFromC(uint8(out.ip_version), out.dst_addr)
	var transport []byte
	toff := int(out.transport_offset)
	tlen := int(out.transport_len)
	if tlen > 0 || toff > 0 {
		if toff+tlen <= len(packet) {
			transport = packet[toff : toff+tlen]
		}
	}
	return forwardPacket{
		ipVersion:       uint8(out.ip_version),
		protocol:        uint8(out.protocol),
		network:         packet,
		transport:       transport,
		transportOffset: toff,
		source:          netip.AddrPortFrom(srcAddr, uint16(out.src_port)),
		destination:     netip.AddrPortFrom(dstAddr, uint16(out.dst_port)),
		tcpFlags:        header.TCPFlags(out.tcp_flags),
		icmpType:        uint8(out.icmp_type),
		fragment:        out.fragment != 0,
		hasFlow:         out.has_flow != 0,
	}, true
}

func skipIPv6ExtensionHeaders(protocol uint8, payload []byte) (uint8, []byte, bool, bool) {
	pp, pl := rsTunSlicePtr(payload)
	var outProto, outFrag, outPresent C.uint8_t
	var outSkip C.size_t
	C.hiddify_tun_skip_ipv6_ext(C.uint8_t(protocol), pp, pl, &outProto, &outSkip, &outFrag, &outPresent)
	return uint8(outProto), payload[int(outSkip):], outFrag != 0, outPresent != 0
}

func (p *forwardPacket) parseTransportAt(offset, length int) {
	pp, pl := rsTunSlicePtr(p.network)
	_, sa := rsAddrToC(p.source.Addr())
	_, da := rsAddrToC(p.destination.Addr())
	io := C.CTunForwardPacket{
		ip_version: C.uint8_t(p.ipVersion),
		protocol:   C.uint8_t(p.protocol),
		src_addr:   sa,
		dst_addr:   da,
		src_port:   C.uint16_t(p.source.Port()),
		dst_port:   C.uint16_t(p.destination.Port()),
	}
	C.hiddify_tun_parse_transport(pp, pl, C.size_t(offset), C.size_t(length), &io)
	p.transportOffset = int(io.transport_offset)
	if offset+length <= len(p.network) {
		p.transport = p.network[offset : offset+length]
	}
	p.source = netip.AddrPortFrom(p.source.Addr(), uint16(io.src_port))
	p.destination = netip.AddrPortFrom(p.destination.Addr(), uint16(io.dst_port))
	p.tcpFlags = header.TCPFlags(io.tcp_flags)
	p.icmpType = uint8(io.icmp_type)
	p.hasFlow = io.has_flow != 0
}

func (p *forwardPacket) isICMPError() bool {
	switch p.protocol {
	case uint8(header.ICMPv4ProtocolNumber):
		switch header.ICMPv4Type(p.icmpType) {
		case header.ICMPv4DstUnreachable, header.ICMPv4SrcQuench, header.ICMPv4Redirect, header.ICMPv4TimeExceeded, header.ICMPv4ParamProblem:
			return true
		}
		return false
	case uint8(header.ICMPv6ProtocolNumber):
		return header.ICMPv6Type(p.icmpType).IsErrorType()
	default:
		return false
	}
}

func (p *forwardPacket) icmpErrorInner() ([]byte, bool) {
	var innerOffset int
	switch p.protocol {
	case uint8(header.ICMPv4ProtocolNumber):
		innerOffset = header.ICMPv4MinimumSize
	case uint8(header.ICMPv6ProtocolNumber):
		innerOffset = header.ICMPv6ErrorHeaderSize
	default:
		return nil, false
	}
	if len(p.transport) <= innerOffset {
		return nil, false
	}
	return p.transport[innerOffset:], true
}

type embeddedPacket struct {
	ipVersion     uint8
	raw           []byte
	payloadOffset int
	network       header.Network
	payload       []byte
	protocol      uint8
	source        netip.AddrPort
	destination   netip.AddrPort
}

func (p *embeddedPacket) flowKey() flowKey {
	return flowKey{protocol: p.protocol, source: p.source, destination: p.destination}
}

func parseEmbedded(inner []byte) (embeddedPacket, bool) {
	if len(inner) == 0 {
		return embeddedPacket{}, false
	}
	pp, pl := rsTunSlicePtr(inner)
	var out C.CTunEmbeddedPacket
	if C.hiddify_tun_parse_embedded(pp, pl, &out) == 0 {
		return embeddedPacket{}, false
	}
	ipVer := uint8(out.ip_version)
	var netHdr header.Network
	if ipVer == 4 {
		netHdr = header.IPv4(inner)
	} else {
		netHdr = header.IPv6(inner)
	}
	poff := int(out.payload_offset)
	srcAddr := rsAddrFromC(ipVer, out.src_addr)
	dstAddr := rsAddrFromC(ipVer, out.dst_addr)
	return embeddedPacket{
		ipVersion:     ipVer,
		raw:           inner,
		payloadOffset: poff,
		network:       netHdr,
		payload:       inner[poff:],
		protocol:      uint8(out.protocol),
		source:        netip.AddrPortFrom(srcAddr, uint16(out.src_port)),
		destination:   netip.AddrPortFrom(dstAddr, uint16(out.dst_port)),
	}, true
}

// =========================================================================
// 2. Fragment Tracking Table (replaces flow_fragment.go)
// =========================================================================

const (
	fragmentTimeout       = 30 * time.Second
	fragmentSweepInterval = time.Second
	fragmentTableCapacity = 4096
)

type fragmentKey struct {
	source      netip.Addr
	destination netip.Addr
	protocol    uint8
	id          uint32
}

func (k fragmentKey) toC() C.CTunFragmentKey {
	isV6, s := rsAddrToC(k.source)
	_, d := rsAddrToC(k.destination)
	return C.CTunFragmentKey{
		is_v6:    isV6,
		src:      s,
		dst:      d,
		protocol: C.uint8_t(k.protocol),
		id:       C.uint32_t(k.id),
	}
}

type fragmentEntry struct {
	flow *forwardFlow
	rule *rewriteRule
}

type rsFragTableCore struct {
	h C.uintptr_t
}

func freeFragTableCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_tun_frag_table_free(h)
	}
}

type fragmentTable struct {
	access  sync.Mutex
	core    *rsFragTableCore
	nextID  uint64
	byID    map[uint64]*fragmentEntry
	entries map[fragmentKey]*fragmentEntry // kept for struct literal compatibility
}

func (t *fragmentTable) ensureCoreLocked() *rsFragTableCore {
	if t.core == nil {
		h := C.hiddify_tun_frag_table_new()
		c := &rsFragTableCore{h: h}
		runtime.AddCleanup(c, freeFragTableCore, h)
		t.core = c
		t.byID = make(map[uint64]*fragmentEntry)
	}
	return t.core
}

func (t *fragmentTable) insert(key fragmentKey, flow *forwardFlow, rule *rewriteRule, received int, now int64) {
	t.access.Lock()
	defer t.access.Unlock()
	c := t.ensureCoreLocked()
	t.nextID++
	id := t.nextID
	var evictedBuf C.HiddifyBuf
	ok := C.hiddify_tun_frag_table_insert(c.h, key.toC(), C.uint64_t(id), C.size_t(received), C.int64_t(now), &evictedBuf) != 0
	runtime.KeepAlive(c)
	evicted := rsTunTakeBytes(evictedBuf)
	for off := 0; off+8 <= len(evicted); off += 8 {
		delete(t.byID, binary.LittleEndian.Uint64(evicted[off:off+8]))
	}
	if ok {
		t.byID[id] = &fragmentEntry{flow: flow, rule: rule}
	}
}

func (t *fragmentTable) remove(key fragmentKey) {
	t.access.Lock()
	defer t.access.Unlock()
	if t.core == nil {
		return
	}
	var removedID C.uint64_t
	if C.hiddify_tun_frag_table_remove(t.core.h, key.toC(), &removedID) != 0 {
		delete(t.byID, uint64(removedID))
	}
	runtime.KeepAlive(t.core)
}

func (t *fragmentTable) lookup(key fragmentKey, info fragmentInfo, now int64) *fragmentEntry {
	t.access.Lock()
	defer t.access.Unlock()
	if t.core == nil {
		return nil
	}
	var moreFlag C.uint8_t
	if info.more {
		moreFlag = 1
	}
	var entryID C.uint64_t
	var removed C.uint8_t
	found := C.hiddify_tun_frag_table_lookup(
		t.core.h,
		key.toC(),
		C.size_t(info.offset),
		C.size_t(len(info.payload)),
		moreFlag,
		C.int64_t(now),
		&entryID,
		&removed,
	) != 0
	runtime.KeepAlive(t.core)
	if !found {
		if removed != 0 {
			delete(t.byID, uint64(entryID))
		}
		return nil
	}
	entry := t.byID[uint64(entryID)]
	if removed != 0 {
		delete(t.byID, uint64(entryID))
	}
	return entry
}

type fragmentInfo struct {
	protocol      uint8
	id            uint32
	offset        int
	more          bool
	payloadOffset int
	payload       []byte
}

func parseFragment(parsed *forwardPacket) (fragmentInfo, bool) {
	if len(parsed.network) == 0 {
		return fragmentInfo{}, false
	}
	pp, pl := rsTunSlicePtr(parsed.network)
	var out C.CTunFragmentInfo
	if C.hiddify_tun_parse_fragment(pp, pl, &out) == 0 {
		return fragmentInfo{}, false
	}
	poff := int(out.payload_offset)
	plen := int(out.payload_len)
	if poff+plen > len(parsed.network) {
		return fragmentInfo{}, false
	}
	return fragmentInfo{
		protocol:      uint8(out.protocol),
		id:            uint32(out.id),
		offset:        int(out.offset),
		more:          out.more != 0,
		payloadOffset: poff,
		payload:       parsed.network[poff : poff+plen],
	}, true
}

func (r *portReturn) classifyFragment(parsed *forwardPacket, now int64) (returnDecision, *forwardFlow, *rewriteRule) {
	info, ok := parseFragment(parsed)
	if !ok {
		return returnPass, nil, nil
	}
	key := fragmentKey{
		source:      parsed.source.Addr(),
		destination: parsed.destination.Addr(),
		protocol:    info.protocol,
		id:          info.id,
	}
	if info.offset == 0 {
		parsed.protocol = info.protocol
		parsed.parseTransportAt(info.payloadOffset, len(info.payload))
		var (
			flow *forwardFlow
			rule *rewriteRule
		)
		if parsed.hasFlow {
			flow, rule = r.matchReverse(parsed)
		}
		if flow == nil {
			r.fragments.remove(key)
			return returnPass, nil, nil
		}
		if info.more {
			r.fragments.insert(key, flow, rule, len(info.payload), now)
		}
		if flow.closed.Load() {
			return returnDrop, nil, nil
		}
		flow.observeReverse(parsed, now)
		return returnWrite, flow, rule
	}
	entry := r.fragments.lookup(key, info, now)
	if entry == nil {
		return returnPass, nil, nil
	}
	if entry.flow.closed.Load() {
		return returnDrop, nil, nil
	}
	entry.flow.lastReverse.Store(now)
	return returnWrite, entry.flow, entry.rule
}

// =========================================================================
// 3. Port NAT & Sharded Rust FlowTable (replaces flow_nat.go)
// =========================================================================

const (
	natSelectorMin = 49152
	natSelectorMax = 65535
)

var (
	natDefaultRanges = []SelectorRange{{Start: natSelectorMin, Count: natSelectorMax - natSelectorMin + 1}}

	portNATAccess sync.Mutex
	portNATs      = make(map[Port]*portNAT)
)

type rsFlowTableCore struct {
	h C.uintptr_t
}

func freeFlowTableCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_tun_flow_table_free(h)
	}
}

type natShard struct {
	access sync.RWMutex
	core   *rsFlowTableCore
	nextID uint64
	byID   map[uint64]*forwardFlow
}

type portNAT struct {
	port       Port
	routed     bool
	references int
	hasher     maphash.Hasher[flowKey]
	shardMask  uint32
	shards     []natShard

	access         sync.RWMutex
	selectors      map[natSelectorKey]*natSelector
	mappings       map[natMappingKey]*natMapping
	counter        uint32
	mappingCounter uint32
}

type natSelectorKey struct {
	protocol    uint8
	portAddress netip.Addr
	selector    uint16
}

type natSelector struct {
	references uint32
	mapping    *natMapping
}

type natMappingKey struct {
	dispatcher  *ForwardDispatcher
	portAddress netip.Addr
	client      netip.AddrPort
	server      netip.AddrPort
}

type natMapping struct {
	key         natMappingKey
	selector    uint16
	reverseRule rewriteRule
	flows       []*forwardFlow
	anchor      *forwardFlow
}

type natReservation struct {
	selectorKey natSelectorKey
	reverseKey  flowKey
	mapping     *natMapping
}

func acquirePortNAT(port Port) *portNAT {
	portNATAccess.Lock()
	defer portNATAccess.Unlock()
	nat, loaded := portNATs[port]
	if !loaded {
		shardCount := 1
		for shardCount < runtime.GOMAXPROCS(0) {
			shardCount <<= 1
		}
		_, routed := port.(RoutedPort)
		nat = &portNAT{
			port:      port,
			routed:    routed,
			hasher:    maphash.NewHasher[flowKey](),
			shardMask: uint32(shardCount - 1),
			shards:    make([]natShard, shardCount),
			selectors: make(map[natSelectorKey]*natSelector),
			mappings:  make(map[natMappingKey]*natMapping),
		}
		for i := range nat.shards {
			h := C.hiddify_tun_flow_table_new()
			core := &rsFlowTableCore{h: h}
			runtime.AddCleanup(core, freeFlowTableCore, h)
			nat.shards[i].core = core
			nat.shards[i].byID = make(map[uint64]*forwardFlow)
		}
		portNATs[port] = nat
	}
	nat.references++
	return nat
}

func releasePortNAT(nat *portNAT) {
	portNATAccess.Lock()
	defer portNATAccess.Unlock()
	nat.references--
	if nat.references == 0 {
		delete(portNATs, nat.port)
	}
}

func (n *portNAT) shard(key flowKey) *natShard {
	return &n.shards[n.hasher.Hash32(key)&n.shardMask]
}

func (n *portNAT) lookup(key flowKey) *forwardFlow {
	shard := n.shard(key)
	shard.access.RLock()
	var fid C.uint64_t
	var flow *forwardFlow
	if C.hiddify_tun_flow_table_lookup(shard.core.h, key.toC(), &fid) != 0 {
		if fid != 0 {
			flow = shard.byID[uint64(fid)]
		}
	}
	runtime.KeepAlive(shard.core)
	shard.access.RUnlock()
	return flow
}

func (n *portNAT) insertIfAbsent(key flowKey, flow *forwardFlow) bool {
	shard := n.shard(key)
	shard.access.Lock()
	defer shard.access.Unlock()
	var id uint64
	if flow != nil {
		shard.nextID++
		id = shard.nextID
	}
	ok := C.hiddify_tun_flow_table_insert_if_absent(shard.core.h, key.toC(), C.uint64_t(id)) != 0
	runtime.KeepAlive(shard.core)
	if ok && flow != nil {
		shard.byID[id] = flow
	}
	return ok
}

func (n *portNAT) replace(key flowKey, flow *forwardFlow) {
	shard := n.shard(key)
	shard.access.Lock()
	var oldID C.uint64_t
	if C.hiddify_tun_flow_table_lookup(shard.core.h, key.toC(), &oldID) != 0 && oldID != 0 {
		delete(shard.byID, uint64(oldID))
	}
	var id uint64
	if flow != nil {
		shard.nextID++
		id = shard.nextID
		shard.byID[id] = flow
	}
	C.hiddify_tun_flow_table_replace(shard.core.h, key.toC(), C.uint64_t(id))
	runtime.KeepAlive(shard.core)
	shard.access.Unlock()
}

func (n *portNAT) delete(key flowKey, flow *forwardFlow) {
	shard := n.shard(key)
	shard.access.Lock()
	var curID C.uint64_t
	if C.hiddify_tun_flow_table_lookup(shard.core.h, key.toC(), &curID) != 0 {
		if (curID == 0 && flow == nil) || (curID != 0 && shard.byID[uint64(curID)] == flow) {
			C.hiddify_tun_flow_table_delete(shard.core.h, key.toC(), curID)
			if curID != 0 {
				delete(shard.byID, uint64(curID))
			}
		}
	}
	runtime.KeepAlive(shard.core)
	shard.access.Unlock()
}

func (n *portNAT) reverseKeyFor(protocol uint8, portAddress netip.Addr, server netip.AddrPort, selector uint16) flowKey {
	if isICMPProtocol(protocol) {
		return flowKey{
			protocol:    protocol,
			source:      netip.AddrPortFrom(server.Addr(), selector),
			destination: netip.AddrPortFrom(portAddress, selector),
		}
	}
	return flowKey{
		protocol:    protocol,
		source:      server,
		destination: netip.AddrPortFrom(portAddress, selector),
	}
}

func (n *portNAT) selectorRanges(protocol uint8) (ranges []SelectorRange, ranged bool) {
	if isICMPProtocol(protocol) {
		return natDefaultRanges, false
	}
	rangedPort, isRanged := portCapability[PortWithSelectorRange](n.port)
	if !isRanged {
		return natDefaultRanges, false
	}
	return rangedPort.PortSelectorRanges(protocol), true
}

func withinRanges(ranges []SelectorRange, selector uint16) bool {
	if len(ranges) == 0 {
		return false
	}
	cRanges := make([]C.CTunSelectorRange, len(ranges))
	for i, r := range ranges {
		cRanges[i] = C.CTunSelectorRange{start: C.uint16_t(r.Start), count: C.uint16_t(r.Count)}
	}
	return C.hiddify_tun_within_ranges(&cRanges[0], C.size_t(len(cRanges)), C.uint16_t(selector)) != 0
}

func allocateSelector(ranges []SelectorRange, counter *uint32, claim func(candidate uint16) bool) bool {
	var total uint32
	for _, selectorRange := range ranges {
		total += uint32(selectorRange.Count)
	}
	for range total {
		*counter++
		index := *counter % total
		for _, selectorRange := range ranges {
			if index < uint32(selectorRange.Count) {
				if claim(selectorRange.Start + uint16(index)) {
					return true
				}
				break
			}
			index -= uint32(selectorRange.Count)
		}
	}
	return false
}

func (n *portNAT) reserve(dispatcher *ForwardDispatcher, protocol uint8, portAddress netip.Addr, client netip.AddrPort, server netip.AddrPort) (natReservation, bool) {
	reservation := natReservation{
		selectorKey: natSelectorKey{protocol: protocol, portAddress: portAddress},
	}
	isUDP := protocol == uint8(header.UDPProtocolNumber)
	var mappingKey natMappingKey
	if isUDP {
		mappingKey = natMappingKey{
			dispatcher:  dispatcher,
			portAddress: portAddress,
			client:      client,
		}
		switch dispatcher.udpMapping {
		case NATMappingAddressDependent:
			mappingKey.server = netip.AddrPortFrom(server.Addr(), 0)
		case NATMappingAddressAndPortDependent:
			mappingKey.server = server
		}
	}
	n.access.Lock()
	defer n.access.Unlock()
	var existingMapping *natMapping
	if isUDP {
		existingMapping = n.mappings[mappingKey]
		if existingMapping != nil {
			reverseKey := n.reverseKeyFor(protocol, portAddress, server, existingMapping.selector)
			if n.insertIfAbsent(reverseKey, nil) {
				reservation.selectorKey.selector = existingMapping.selector
				reservation.reverseKey = reverseKey
				reservation.mapping = existingMapping
				n.selectors[reservation.selectorKey].references++
				return reservation, true
			}
		}
	}
	ranges, ranged := n.selectorRanges(protocol)
	var (
		reserver    PortWithSelectorReservation
		hasReserver bool
	)
	if !n.routed {
		reserver, hasReserver = portCapability[PortWithSelectorReservation](n.port)
	}
	claim := func(candidate uint16) bool {
		selectorKey := natSelectorKey{protocol: protocol, portAddress: portAddress, selector: candidate}
		reverseKey := n.reverseKeyFor(protocol, portAddress, server, candidate)
		entry := n.selectors[selectorKey]
		if entry != nil {
			if isUDP || !n.insertIfAbsent(reverseKey, nil) {
				return false
			}
			entry.references++
		} else {
			address := netip.AddrPortFrom(portAddress, candidate)
			if hasReserver && !reserver.ReserveSelector(protocol, address) {
				return false
			}
			if !n.insertIfAbsent(reverseKey, nil) {
				if hasReserver {
					reserver.ReleaseSelector(protocol, address)
				}
				return false
			}
			n.selectors[selectorKey] = &natSelector{references: 1}
		}
		reservation.selectorKey = selectorKey
		reservation.reverseKey = reverseKey
		return true
	}
	claimed := client.Port() != 0 && (!ranged || withinRanges(ranges, client.Port())) && claim(client.Port())
	if !claimed {
		counter := &n.counter
		if isUDP {
			counter = &n.mappingCounter
		}
		claimed = allocateSelector(ranges, counter, claim)
	}
	if !claimed {
		return reservation, false
	}
	if isUDP && existingMapping == nil {
		reservation.mapping = &natMapping{
			key:      mappingKey,
			selector: reservation.selectorKey.selector,
			reverseRule: rewriteRule{
				destinationAddress:     addrToTCPIP(client.Addr()),
				destinationPort:        client.Port(),
				rewriteDestinationPort: true,
			},
		}
		n.mappings[mappingKey] = reservation.mapping
		n.selectors[reservation.selectorKey].mapping = reservation.mapping
	}
	return reservation, true
}

func (n *portNAT) publish(flow *forwardFlow, reservation natReservation) {
	flow.selectorKey = reservation.selectorKey
	flow.reverseKey = reservation.reverseKey
	flow.forwardRule.sourcePort = reservation.selectorKey.selector
	mapping := reservation.mapping
	if mapping == nil {
		n.replace(reservation.reverseKey, flow)
		return
	}
	n.access.Lock()
	defer n.access.Unlock()
	flow.mapping = mapping
	mapping.flows = append(mapping.flows, flow)
	if mapping.anchor == nil || mapping.anchor.closed.Load() {
		mapping.anchor = flow
	}
	n.replace(reservation.reverseKey, flow)
}

func (n *portNAT) release(flow *forwardFlow) {
	n.delete(flow.reverseKey, flow)
	n.access.Lock()
	defer n.access.Unlock()
	entry := n.selectors[flow.selectorKey]
	mapping := flow.mapping
	if mapping != nil {
		mapping.flows = slices.DeleteFunc(mapping.flows, func(owned *forwardFlow) bool { return owned == flow })
		if mapping.anchor == flow {
			mapping.anchor = mapping.liveFlowLocked()
		}
	}
	entry.references--
	if entry.references > 0 {
		return
	}
	delete(n.selectors, flow.selectorKey)
	if mapping != nil {
		delete(n.mappings, mapping.key)
	}
	if n.routed {
		return
	}
	reserver, hasReserver := portCapability[PortWithSelectorReservation](n.port)
	if hasReserver {
		reserver.ReleaseSelector(flow.protocol, netip.AddrPortFrom(flow.selectorKey.portAddress, flow.selectorKey.selector))
	}
}

func (m *natMapping) liveFlowLocked() *forwardFlow {
	var fallback *forwardFlow
	for _, flow := range m.flows {
		if !flow.closed.Load() {
			return flow
		}
		fallback = flow
	}
	return fallback
}

func (n *portNAT) lookupMapping(portAddress netip.Addr, selector uint16, peer netip.Addr) (*natMapping, *forwardFlow) {
	n.access.RLock()
	defer n.access.RUnlock()
	entry := n.selectors[natSelectorKey{protocol: uint8(header.UDPProtocolNumber), portAddress: portAddress, selector: selector}]
	if entry == nil || entry.mapping == nil {
		return nil, nil
	}
	mapping := entry.mapping
	switch mapping.key.dispatcher.udpFiltering {
	case NATFilteringAddressAndPortDependent:
		return nil, nil
	case NATFilteringAddressDependent:
		if !slices.ContainsFunc(mapping.flows, func(flow *forwardFlow) bool { return flow.serverAddress == peer }) {
			return nil, nil
		}
	}
	flow := mapping.anchor
	if flow == nil || flow.closed.Load() {
		flow = mapping.liveFlowLocked()
	}
	if flow == nil {
		return nil, nil
	}
	return mapping, flow
}

// =========================================================================
// 4. Packet Rewrite, MSS Clamp & Checksum (replaces flow_rewrite.go)
// =========================================================================

type rewriteRule struct {
	sourceAddress          tcpip.Address
	sourcePort             uint16
	rewriteSourcePort      bool
	destinationAddress     tcpip.Address
	destinationPort        uint16
	rewriteDestinationPort bool
}

func (r *rewriteRule) toC() C.CTunRewriteRule {
	var out C.CTunRewriteRule
	if r.sourceAddress.Len() > 0 {
		out.has_src_addr = 1
		s := r.sourceAddress.AsSlice()
		out.src_addr_len = C.size_t(len(s))
		for i := 0; i < len(s) && i < 16; i++ {
			out.src_addr[i] = C.uint8_t(s[i])
		}
	}
	out.src_port = C.uint16_t(r.sourcePort)
	if r.rewriteSourcePort {
		out.rewrite_src_port = 1
	}
	if r.destinationAddress.Len() > 0 {
		out.has_dst_addr = 1
		d := r.destinationAddress.AsSlice()
		out.dst_addr_len = C.size_t(len(d))
		for i := 0; i < len(d) && i < 16; i++ {
			out.dst_addr[i] = C.uint8_t(d[i])
		}
	}
	out.dst_port = C.uint16_t(r.destinationPort)
	if r.rewriteDestinationPort {
		out.rewrite_dst_port = 1
	}
	return out
}

func applyRewriteAddresses(packet *forwardPacket, rule *rewriteRule) uint64 {
	if len(packet.network) == 0 {
		return 0
	}
	return uint64(C.hiddify_tun_rewrite_addresses(
		(*C.uint8_t)(unsafe.Pointer(&packet.network[0])),
		C.size_t(len(packet.network)),
		C.uint8_t(packet.ipVersion),
		rule.toC(),
	))
}

func applyRewrite(packet *forwardPacket, rule *rewriteRule) {
	if len(packet.network) == 0 {
		return
	}
	C.hiddify_tun_rewrite(
		(*C.uint8_t)(unsafe.Pointer(&packet.network[0])),
		C.size_t(len(packet.network)),
		C.uint8_t(packet.ipVersion),
		C.uint8_t(packet.protocol),
		C.size_t(packet.transportOffset),
		C.size_t(len(packet.transport)),
		rule.toC(),
	)
}

func applyRewriteRaw(packet *forwardPacket, rule *rewriteRule) {
	if len(packet.network) == 0 {
		return
	}
	C.hiddify_tun_rewrite_raw(
		(*C.uint8_t)(unsafe.Pointer(&packet.network[0])),
		C.size_t(len(packet.network)),
		C.uint8_t(packet.ipVersion),
		C.uint8_t(packet.protocol),
		C.size_t(packet.transportOffset),
		C.size_t(len(packet.transport)),
		rule.toC(),
	)
}

func clampTCPMSS(packet *forwardPacket, effectiveMTU uint32) {
	if len(packet.network) == 0 || effectiveMTU == 0 {
		return
	}
	C.hiddify_tun_clamp_mss(
		(*C.uint8_t)(unsafe.Pointer(&packet.network[0])),
		C.size_t(len(packet.network)),
		C.uint8_t(packet.protocol),
		C.size_t(packet.transportOffset),
		C.size_t(len(packet.transport)),
		C.uint32_t(effectiveMTU),
	)
}

func recomputeChecksums(packet *forwardPacket) {
	if len(packet.network) == 0 {
		return
	}
	C.hiddify_tun_recompute_checksums(
		(*C.uint8_t)(unsafe.Pointer(&packet.network[0])),
		C.size_t(len(packet.network)),
		C.uint8_t(packet.ipVersion),
		C.uint8_t(packet.protocol),
		C.size_t(packet.transportOffset),
		C.size_t(len(packet.transport)),
	)
}

func rewriteEmbeddedDestination(embedded *embeddedPacket, destination tcpip.Address, selector uint16, remapSelector bool) {
	if len(embedded.raw) == 0 {
		return
	}
	addr := destination.AsSlice()
	ap, al := rsTunSlicePtr(addr)
	var remap C.uint8_t
	if remapSelector {
		remap = 1
	}
	C.hiddify_tun_rewrite_embedded(
		(*C.uint8_t)(unsafe.Pointer(&embedded.raw[0])),
		C.size_t(len(embedded.raw)),
		C.uint8_t(embedded.ipVersion),
		C.uint8_t(embedded.protocol),
		C.size_t(embedded.payloadOffset),
		ap, al,
		C.uint16_t(selector),
		remap,
		1,
	)
}

func rewriteEmbeddedSource(embedded *embeddedPacket, source tcpip.Address, selector uint16, remapSelector bool) {
	if len(embedded.raw) == 0 {
		return
	}
	addr := source.AsSlice()
	ap, al := rsTunSlicePtr(addr)
	var remap C.uint8_t
	if remapSelector {
		remap = 1
	}
	C.hiddify_tun_rewrite_embedded(
		(*C.uint8_t)(unsafe.Pointer(&embedded.raw[0])),
		C.size_t(len(embedded.raw)),
		C.uint8_t(embedded.ipVersion),
		C.uint8_t(embedded.protocol),
		C.size_t(embedded.payloadOffset),
		ap, al,
		C.uint16_t(selector),
		remap,
		0,
	)
}

// =========================================================================
// 5. ICMP Error Synthesizer & IP Transport Protocol (replaces icmp_error.go)
// =========================================================================

type ICMPError uint8

const (
	ICMPErrorNoRoute ICMPError = iota
	ICMPErrorAddressUnreachable
	ICMPErrorPortUnreachable
	ICMPErrorSourcePolicy
	ICMPErrorHopLimitExceeded
	ICMPErrorPacketTooBig
)

func BuildICMPError(packet []byte, errorType ICMPError, source netip.Addr, mtu uint32, headroom int) ([]byte, bool) {
	if len(packet) == 0 {
		return nil, false
	}
	pp, pl := rsTunSlicePtr(packet)
	var hasSrc, isV6 C.uint8_t
	var srcRaw [16]C.uint8_t
	if source.IsValid() {
		hasSrc = 1
		if source.Is4() {
			a4 := source.As4()
			for i := 0; i < 4; i++ {
				srcRaw[i] = C.uint8_t(a4[i])
			}
		} else if source.Is6() && !source.Is4In6() {
			isV6 = 1
			a16 := source.As16()
			for i := 0; i < 16; i++ {
				srcRaw[i] = C.uint8_t(a16[i])
			}
		} else {
			hasSrc = 0
		}
	}
	var outBuf C.HiddifyBuf
	ok := C.hiddify_tun_build_icmp_error(
		pp, pl,
		C.uint8_t(errorType),
		hasSrc, isV6,
		&srcRaw[0],
		C.uint32_t(mtu),
		C.size_t(headroom),
		&outBuf,
	) != 0
	if !ok {
		return nil, false
	}
	return rsTunTakeBytes(outBuf), true
}

func buildICMPv4Error(packet header.IPv4, errorType ICMPError, source netip.Addr, mtu uint32, headroom int) []byte {
	pp, pl := rsTunSlicePtr(packet)
	_, srcRaw := rsAddrToC(source)
	var outBuf C.HiddifyBuf
	C.hiddify_tun_build_icmp_error_direct(pp, pl, 0, C.uint8_t(errorType), &srcRaw[0], C.uint32_t(mtu), C.size_t(headroom), &outBuf)
	return rsTunTakeBytes(outBuf)
}

func buildICMPv6Error(packet header.IPv6, errorType ICMPError, source netip.Addr, mtu uint32, headroom int) []byte {
	pp, pl := rsTunSlicePtr(packet)
	_, srcRaw := rsAddrToC(source)
	var outBuf C.HiddifyBuf
	C.hiddify_tun_build_icmp_error_direct(pp, pl, 1, C.uint8_t(errorType), &srcRaw[0], C.uint32_t(mtu), C.size_t(headroom), &outBuf)
	return rsTunTakeBytes(outBuf)
}

func IPTransportProtocol(packet []byte) (uint8, bool) {
	if len(packet) == 0 {
		return 0, false
	}
	pp, pl := rsTunSlicePtr(packet)
	var outProto C.uint8_t
	if C.hiddify_tun_ip_transport_proto(pp, pl, &outProto) == 0 {
		return 0, false
	}
	return uint8(outProto), true
}
