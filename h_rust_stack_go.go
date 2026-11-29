package tun

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"net/netip"
	"time"
	"unsafe"

	"github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/header"
)

func rsEncodeNetworkHeader(packet []byte, ipVersion uint8, protocol tcpip.TransportProtocolNumber, source netip.Addr, destination netip.Addr, transportLength int, ident uint16) uint16 {
	if len(packet) == 0 {
		return 0
	}
	src := source.AsSlice()
	dst := destination.AsSlice()
	return uint16(C.hiddify_tun_encode_network_header(
		(*C.uint8_t)(unsafe.Pointer(&packet[0])),
		C.size_t(len(packet)),
		C.uint8_t(ipVersion),
		C.uint8_t(protocol),
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.size_t(len(src)),
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
		C.uint16_t(transportLength),
		C.uint16_t(ident),
	))
}

func (c *GoConn) rsEncodeTCPFrameHeaders(packet []byte, layout *goFrameLayout, segment *goSegment, control bool) uint16 {
	receiveAck := c.receiveNextAck.Load()
	edge := c.receiveEdge.Load()
	var window uint16
	if edge > receiveAck {
		window = uint16(min((edge-receiveAck)>>c.localWindowShift, 0xffff))
	}
	if control {
		c.sentEdge = max(c.sentEdge, edge)
	} else if edge > c.dataSentEdge.Load() {
		c.dataSentEdge.Store(edge)
	}

	var tsEnabled C.uint8_t
	var tsVal, tsEcr C.uint32_t
	if layout.timestampLength > 0 {
		tsEnabled = 1
		tsVal = C.uint32_t(goTimestampAt(int64(time.Since(c.engine.epoch))))
		tsEcr = C.uint32_t(c.tsRecent.Load())
	}

	var sackStarts [goMaxSackBlocksSent]C.uint64_t
	var sackEnds [goMaxSackBlocksSent]C.uint64_t
	sackCount := len(layout.sackBlocks)
	if sackCount > goMaxSackBlocksSent {
		sackCount = goMaxSackBlocksSent
	}
	for i := 0; i < sackCount; i++ {
		sackStarts[i] = C.uint64_t(layout.sackBlocks[i].start)
		sackEnds[i] = C.uint64_t(layout.sackBlocks[i].end)
	}
	var ssPtr, sePtr *C.uint64_t
	if sackCount > 0 {
		ssPtr = &sackStarts[0]
		sePtr = &sackEnds[0]
	}

	src := c.local.Addr.AsSlice()
	dst := c.peer.Addr.AsSlice()
	var outHdrLen C.size_t
	return uint16(C.hiddify_tun_encode_tcp_frame_headers(
		(*C.uint8_t)(unsafe.Pointer(&packet[0])),
		C.size_t(len(packet)),
		C.uint8_t(c.ipVersion),
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.size_t(len(src)),
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
		C.uint16_t(c.local.Port),
		C.uint16_t(c.peer.Port),
		C.uint32_t(uint32(uint64(c.sendISN)+segment.offset)),
		C.uint32_t(uint32(uint64(c.clientISN)+receiveAck)),
		C.uint8_t(segment.flags),
		C.uint16_t(window),
		C.size_t(segment.length),
		C.uint16_t(c.ident.Add(1)),
		tsEnabled,
		tsVal,
		tsEcr,
		ssPtr,
		sePtr,
		C.size_t(sackCount),
		C.uint32_t(c.clientISN),
		&outHdrLen,
	))
}

func (c *GoConn) rsBuildHandshake(localMSS uint16, windowScale bool, sackPermitted bool, flags header.TCPFlags, ackNumber uint32) {
	var wsFlag, sackFlag, tsFlag C.uint8_t
	if windowScale {
		wsFlag = 1
	}
	if sackPermitted {
		sackFlag = 1
	}
	var tsVal, tsEcr C.uint32_t
	if c.timestampsEnabled {
		tsFlag = 1
		tsVal = C.uint32_t(goTimestampAt(int64(time.Since(c.engine.epoch))))
		tsEcr = C.uint32_t(c.tsRecent.Load())
	}
	src := c.local.Addr.AsSlice()
	dst := c.peer.Addr.AsSlice()
	total := C.hiddify_tun_build_handshake_packet(
		(*C.uint8_t)(unsafe.Pointer(&c.handshakeImage[0])),
		C.size_t(len(c.handshakeImage)),
		C.uint8_t(c.ipVersion),
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.size_t(len(src)),
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
		C.uint16_t(c.local.Port),
		C.uint16_t(c.peer.Port),
		C.uint32_t(c.sendISN),
		C.uint32_t(ackNumber),
		C.uint8_t(flags),
		C.uint16_t(min(c.receiveCapacity, 0xffff)),
		C.uint16_t(localMSS),
		wsFlag,
		C.uint8_t(c.localWindowShift),
		sackFlag,
		tsFlag,
		tsVal,
		tsEcr,
		C.uint16_t(c.ident.Add(1)),
	)
	c.handshakeLength = uint8(total)
}

func rsBuildNoFlowReset(scratch []byte, parsed *forwardPacket, ident uint16) ([]byte, bool) {
	if len(scratch) == 0 || len(parsed.transport) < header.TCPMinimumSize {
		return nil, false
	}
	src := parsed.destination.Addr().AsSlice()
	dst := parsed.source.Addr().AsSlice()
	n := int(C.hiddify_tun_build_no_flow_reset(
		(*C.uint8_t)(unsafe.Pointer(&scratch[0])),
		C.size_t(len(scratch)),
		C.uint8_t(parsed.ipVersion),
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.size_t(len(src)),
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
		(*C.uint8_t)(unsafe.Pointer(&parsed.transport[0])),
		C.size_t(len(parsed.transport)),
		C.uint16_t(ident),
	))
	if n == 0 {
		return nil, false
	}
	return scratch[:n], true
}

func rsParseSackBlocks(tcpHdr header.TCP, dataOffset int, conn *GoConn, blocks *[goMaxSackBlocks]goRawSackBlock) int {
	if dataOffset <= header.TCPMinimumSize || dataOffset > len(tcpHdr) {
		return 0
	}
	options := tcpHdr[header.TCPMinimumSize:dataOffset]
	var starts [goMaxSackBlocks]C.int64_t
	var ends [goMaxSackBlocks]C.int64_t
	n := int(C.hiddify_tun_parse_sack_blocks(
		(*C.uint8_t)(unsafe.Pointer(&options[0])),
		C.size_t(len(options)),
		C.uint32_t(conn.sendISN),
		C.uint64_t(conn.sendUnacked.Load()),
		&starts[0],
		&ends[0],
	))
	for i := 0; i < n; i++ {
		blocks[i] = goRawSackBlock{start: int64(starts[i]), end: int64(ends[i])}
	}
	return n
}

func rsEncodeUDPHeader(packet []byte, ipVersion uint8, srcAddr netip.Addr, dstAddr netip.Addr, srcPort uint16, dstPort uint16, payload []byte, ident uint16, checksumOffload bool) bool {
	if len(packet) == 0 {
		return false
	}
	src := srcAddr.AsSlice()
	dst := dstAddr.AsSlice()
	var payloadPtr *C.uint8_t
	if len(payload) > 0 {
		payloadPtr = (*C.uint8_t)(unsafe.Pointer(&payload[0]))
	}
	var offloadFlag C.uint8_t
	if checksumOffload {
		offloadFlag = 1
	}
	return C.hiddify_tun_encode_udp_header(
		(*C.uint8_t)(unsafe.Pointer(&packet[0])),
		C.size_t(len(packet)),
		C.uint8_t(ipVersion),
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.size_t(len(src)),
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
		C.uint16_t(srcPort),
		C.uint16_t(dstPort),
		payloadPtr,
		C.size_t(len(payload)),
		C.uint16_t(ident),
		offloadFlag,
	) != 0
}

func rsSummarizeFlight(entries []goSentDescriptor, sackPermitted bool, renoSacked uint32) goFlightSummary {
	var ptr *C.CTunSentDescriptor
	if len(entries) > 0 {
		ptr = (*C.CTunSentDescriptor)(unsafe.Pointer(&entries[0]))
	}
	var sackFlag C.uint8_t
	if sackPermitted {
		sackFlag = 1
	}
	var out C.CTunFlightSummary
	C.hiddify_tun_summarize_flight(ptr, C.size_t(len(entries)), sackFlag, C.uint32_t(renoSacked), &out)
	return goFlightSummary{
		packetsOut:    uint32(out.packets_out),
		sackedOut:     uint32(out.sacked_out),
		lostOut:       uint32(out.lost_out),
		retransmitOut: uint32(out.retransmit_out),
		retransmitted: uint32(out.retransmitted),
	}
}

func rsUpdateRttRto(sequenceRoundTrip int64, conn *GoConn) {
	srtt := C.int32_t(conn.smoothedRoundTrip)
	rttvar := C.int32_t(conn.roundTripVariance)
	rto := C.int32_t(conn.retransmitTimeout)
	C.hiddify_tun_update_rtt_rto(C.int64_t(sequenceRoundTrip), &srtt, &rttvar, &rto)
	conn.smoothedRoundTrip = int32(srtt)
	conn.roundTripVariance = int32(rttvar)
	conn.retransmitTimeout = int32(rto)
}
