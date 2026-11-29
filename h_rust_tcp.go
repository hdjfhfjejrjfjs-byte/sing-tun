package tun

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"runtime"
	"time"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"
)

// =========================================================================
// 1. Hierarchical Timing Wheel (replaces stack_go_wheel.go)
// =========================================================================

const (
	goWheelTick          = int64(time.Millisecond)
	goWheelLevel0Slots   = 128
	goWheelLevel1Slots   = 64
	goWheelLevel1Ticks   = goWheelLevel0Slots
	goWheelRotationTicks = goWheelLevel1Slots * goWheelLevel1Ticks
)

var rsWheelScheduledSentinel *goWheelNode

type goWheelNode struct {
	id       uint64
	slot     **goWheelNode
	deadline int64
	expire   func(now int64)
}

type rsWheelCore struct {
	h C.uintptr_t
}

func freeWheelCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_tun_wheel_free(h)
	}
}

type goWheel struct {
	core        *rsWheelCore
	currentTick int64
	nextID      uint64
	byID        map[uint64]*goWheelNode
}

func (w *goWheel) ensureCore() *rsWheelCore {
	if w.core == nil {
		h := C.hiddify_tun_wheel_new(C.int64_t(w.currentTick))
		c := &rsWheelCore{h: h}
		runtime.AddCleanup(c, freeWheelCore, h)
		w.core = c
		w.byID = make(map[uint64]*goWheelNode)
	}
	return w.core
}

func (w *goWheel) schedule(node *goWheelNode, deadline int64) {
	c := w.ensureCore()
	if node.id == 0 {
		w.nextID++
		node.id = w.nextID
	}
	node.deadline = deadline
	node.slot = &rsWheelScheduledSentinel
	w.byID[node.id] = node
	C.hiddify_tun_wheel_schedule(c.h, C.uint64_t(node.id), C.int64_t(deadline))
	runtime.KeepAlive(c)
}

func (w *goWheel) cancel(node *goWheelNode) {
	if node.slot == nil || w.core == nil {
		return
	}
	node.slot = nil
	delete(w.byID, node.id)
	C.hiddify_tun_wheel_cancel(w.core.h, C.uint64_t(node.id))
	runtime.KeepAlive(w.core)
}

func (w *goWheel) advance(now int64) {
	c := w.ensureCore()
	var outIDs C.HiddifyBuf
	w.currentTick = int64(C.hiddify_tun_wheel_advance(c.h, C.int64_t(now), &outIDs))
	runtime.KeepAlive(c)
	raw := rsTunTakeBytes(outIDs)
	for off := 0; off+8 <= len(raw); off += 8 {
		id := binary.LittleEndian.Uint64(raw[off : off+8])
		node := w.byID[id]
		if node != nil {
			delete(w.byID, id)
			node.slot = nil
			node.expire(now)
		}
	}
}

func (w *goWheel) nextDeadline() (int64, bool) {
	if w.core == nil || len(w.byID) == 0 {
		return 0, false
	}
	var dl C.int64_t
	ok := C.hiddify_tun_wheel_next_deadline(w.core.h, &dl) != 0
	runtime.KeepAlive(w.core)
	return int64(dl), ok
}

// =========================================================================
// 2. OOO RangeSet (replaces goRangeSet in stack_go_ring.go)
// =========================================================================

type rsRangeSetCore struct {
	h C.uintptr_t
}

func freeRangeSetCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_tun_rangeset_free(h)
	}
}

type goRangeSet struct {
	core  *rsRangeSetCore
	count int
}

func (s *goRangeSet) ensureCore() *rsRangeSetCore {
	if s.core == nil {
		h := C.hiddify_tun_rangeset_new()
		c := &rsRangeSetCore{h: h}
		runtime.AddCleanup(c, freeRangeSetCore, h)
		s.core = c
	}
	return s.core
}

func (s *goRangeSet) insert(start uint64, end uint64, fin bool) bool {
	c := s.ensureCore()
	var f C.uint8_t
	if fin {
		f = 1
	}
	ok := C.hiddify_tun_rangeset_insert(c.h, C.uint64_t(start), C.uint64_t(end), f) != 0
	s.count = int(C.hiddify_tun_rangeset_count(c.h))
	runtime.KeepAlive(c)
	return ok
}

func (s *goRangeSet) first() (goRange, bool) {
	if s.core == nil || s.count == 0 {
		return goRange{}, false
	}
	var out C.CTunOooRange
	ok := C.hiddify_tun_rangeset_first(s.core.h, &out) != 0
	runtime.KeepAlive(s.core)
	if !ok {
		return goRange{}, false
	}
	return goRange{start: uint64(out.start), end: uint64(out.end), fin: out.fin != 0}, true
}

func (s *goRangeSet) removeBelow(offset uint64) {
	if s.core == nil || s.count == 0 {
		return
	}
	C.hiddify_tun_rangeset_remove_below(s.core.h, C.uint64_t(offset))
	s.count = int(C.hiddify_tun_rangeset_count(s.core.h))
	runtime.KeepAlive(s.core)
}

func (s *goRangeSet) overlap(start uint64, end uint64) (uint64, uint64, bool) {
	if s.core == nil || s.count == 0 {
		return 0, 0, false
	}
	var os, oe C.uint64_t
	ok := C.hiddify_tun_rangeset_overlap(s.core.h, C.uint64_t(start), C.uint64_t(end), &os, &oe) != 0
	runtime.KeepAlive(s.core)
	return uint64(os), uint64(oe), ok
}

func (s *goRangeSet) bytes() uint64 {
	if s.core == nil || s.count == 0 {
		return 0
	}
	n := uint64(C.hiddify_tun_rangeset_bytes(s.core.h))
	runtime.KeepAlive(s.core)
	return n
}

func (s *goRangeSet) blocks(out *[goMaxSackBlocks]goSackBlock, base int) int {
	if s.core == nil || s.count == 0 {
		return base
	}
	var cBlocks [goMaxSackBlocks]C.CTunSackBlock
	for i := 0; i < base && i < goMaxSackBlocks; i++ {
		cBlocks[i] = C.CTunSackBlock{start: C.uint64_t(out[i].start), end: C.uint64_t(out[i].end)}
	}
	emitted := int(C.hiddify_tun_rangeset_blocks(s.core.h, &cBlocks[0], C.size_t(base)))
	runtime.KeepAlive(s.core)
	for i := base; i < emitted && i < goMaxSackBlocks; i++ {
		out[i] = goSackBlock{start: uint64(cBlocks[i].start), end: uint64(cBlocks[i].end)}
	}
	return emitted
}

// =========================================================================
// 3. MinMax, Congestion Control Core, PRR & Pacing (replaces stack_go_tcp_cong.go)
// =========================================================================

const (
	goCongestionOpen uint8 = iota
	goCongestionDisorder
	goCongestionCWR
	goCongestionRecovery
	goCongestionLoss
)

const (
	goCongestionEventWindowRestart uint8 = iota
	goCongestionEventCompleteCWR
	goCongestionEventLoss
)

const (
	goInfiniteSlowStartThreshold = 0x7fffffff
	goInitialReordering          = 3
	goMaxReordering              = 300
	goMinRoundTripWindow         = 300 * time.Second
	goPacingSlowStartRatio       = 200
	goPacingAvoidanceRatio       = 120
	goMinTSOSegments             = 2
	goTSORoundTripShift          = 9
	goPacingShift                = 10
	goPacingUnpacedSegments      = 10
	goRackRecoveryThreshold      = 16
	goRackTimeoutMinMicros       = 2000
)

type goAckFlags uint32

const (
	goAckData goAckFlags = 1 << iota
	goAckWindowUpdate
	goAckDataAcked
	goAckRetransmittedAcked
	goAckDataSacked
	goAckOriginalSacked
	goAckUnackedAdvanced
	goAckDSACK
	goAckMaybeDelayed
	goAckDSACKProbe
	goAckReneging
	goAckKeepTimer
)

const (
	goAckNotDuplicate    = goAckData | goAckWindowUpdate | goAckDataAcked
	goAckAlert           = goAckDataSacked | goAckDSACK
	goAckForwardProgress = goAckDataAcked | goAckDataSacked
)

const (
	goRexmitNone uint8 = iota
	goRexmitLost
	goRexmitNew
)

type goAckSample struct {
	packetsAcked    uint32
	roundTripMicros int64
	inFlightBytes   uint64
}

type goRateSample struct {
	valid                 bool
	priorStamp            int32
	priorDelivered        uint32
	delivered             int64
	intervalMicros        int64
	sendIntervalMicros    int64
	receiveIntervalMicros int64
	roundTripMicros       int64
	losses                uint32
	ackedSacked           uint32
	priorInFlight         uint32
	lastEndOffset         uint64
	appLimited            bool
	retransmitted         bool
	ackDelayed            bool
}

type goFlightSummary struct {
	packetsEnd    uint64
	packetsOut    uint32
	sackedOut     uint32
	lostOut       uint32
	retransmitOut uint32
	retransmitted uint32
}

func (s *goFlightSummary) inFlight() uint32 {
	return s.packetsOut - s.sackedOut - s.lostOut + s.retransmitOut
}

func (s *goFlightSummary) leftOut() uint32 {
	return s.sackedOut + s.lostOut
}

type goCongestionOps struct {
	name               string
	init               func(conn *GoConn)
	release            func(conn *GoConn)
	slowStartThreshold func(conn *GoConn) uint32
	congAvoid          func(conn *GoConn, acked uint32)
	congControl        func(conn *GoConn, flags goAckFlags, sample *goRateSample)
	undoWindow         func(conn *GoConn) uint32
	setState           func(conn *GoConn, state uint8)
	windowEvent        func(conn *GoConn, event uint8)
	windowEventTxStart func(conn *GoConn, idleNanos int64)
	packetsAcked       func(conn *GoConn, sample *goAckSample)
	minTSOSegments     func(conn *GoConn) uint32
	pacing             bool
}

var goCongestionRegistry = map[string]*goCongestionOps{
	goRenoOps.name:  &goRenoOps,
	goCubicOps.name: &goCubicOps,
	goBBROps.name:   &goBBROps,
}

func goLookupCongestionControl(name string) (*goCongestionOps, error) {
	if name == "" {
		name = goCubicOps.name
	}
	ops, found := goCongestionRegistry[name]
	if !found {
		return nil, E.New("go: unknown congestion control: ", name)
	}
	return ops, nil
}

func (c *GoConn) initCongestionControl(ops *goCongestionOps) {
	c.congestion = ops
	c.congestionWindow = goInitialWindow
	c.slowStartThreshold = goInfiniteSlowStartThreshold
	c.congestionClamp = max(uint32(goMaxCongestionSize/uint64(c.effectiveMSS.Load())), 2)
	c.reordering = goInitialReordering
	c.reorderWindowSteps = 1
	c.deliveredTime = c.engine.coarseTime.Load()
	c.undoRetransmits = -1
	c.priorSlowStartThreshold = 0
	c.roundTripMin.reset(0, ^uint32(0))
	if ops.init != nil {
		ops.init(c)
	}
}

func (c *GoConn) releaseCongestionControl() {
	if c.congestion != nil && c.congestion.release != nil {
		c.congestion.release(c)
	}
	c.congestionPrivate = nil
}

func (c *GoConn) setCAState(state uint8) {
	if c.congestion.setState != nil {
		c.congestion.setState(c, state)
	}
	c.congestionState = state
}

func (c *GoConn) congestionEvent(event uint8) {
	if c.congestion.windowEvent != nil {
		c.congestion.windowEvent(c, event)
	}
}

func (c *GoConn) inSlowStart() bool {
	return c.congestionWindow < c.slowStartThreshold
}

func (c *GoConn) inWindowReduction() bool {
	return c.congestionState == goCongestionCWR || c.congestionState == goCongestionRecovery
}

func (c *GoConn) currentSlowStartThreshold() uint32 {
	if c.inWindowReduction() {
		return c.slowStartThreshold
	}
	return max(c.slowStartThreshold, c.congestionWindow>>1+c.congestionWindow>>2)
}

func (c *GoConn) setCongestionWindow(window uint32) {
	c.congestionWindow = min(max(window, 1), c.congestionClamp)
}

func (c *GoConn) isWindowLimited() bool {
	if c.windowLimited {
		return true
	}
	if c.inSlowStart() {
		return c.congestionWindow < 2*c.maxPacketsOut
	}
	return false
}

func (c *GoConn) slowStart(acked uint32) uint32 {
	window := min(c.congestionWindow+acked, c.slowStartThreshold)
	acked -= window - c.congestionWindow
	c.setCongestionWindow(window)
	return acked
}

func (c *GoConn) congAvoidAI(w uint32, acked uint32) {
	if c.congestionWindowCount >= w {
		c.congestionWindowCount = 0
		c.setCongestionWindow(c.congestionWindow + 1)
	}
	c.congestionWindowCount += acked
	if c.congestionWindowCount >= w {
		delta := c.congestionWindowCount / w
		c.congestionWindowCount -= delta * w
		c.setCongestionWindow(c.congestionWindow + delta)
	}
}

func goRenoCongAvoid(c *GoConn, acked uint32) {
	if !c.isWindowLimited() {
		return
	}
	if c.inSlowStart() {
		acked = c.slowStart(acked)
		if acked == 0 {
			return
		}
	}
	c.congAvoidAI(c.congestionWindow, acked)
}

func goRenoSlowStartThreshold(c *GoConn) uint32 {
	return max(c.congestionWindow>>1, 2)
}

func goRenoUndoWindow(c *GoConn) uint32 {
	return max(c.congestionWindow, c.priorCongestionWindow)
}

var goRenoOps = goCongestionOps{
	name:               "reno",
	slowStartThreshold: goRenoSlowStartThreshold,
	congAvoid:          goRenoCongAvoid,
	undoWindow:         goRenoUndoWindow,
}

func (e *goEngine) initUndo(conn *GoConn) {
	conn.undoMarker = conn.sendUnacked.Load()
	conn.undoRetransmits = int32(conn.flight.retransmitOut)
	if conn.probeHighSeq != 0 && conn.probeRetransmitted {
		conn.undoRetransmits++
	}
	if conn.undoRetransmits == 0 {
		conn.undoRetransmits = -1
	}
}

func (e *goEngine) initWindowReduction(conn *GoConn) {
	conn.highSeq = conn.sentTail.Load()
	conn.probeHighSeq = 0
	conn.congestionWindowCount = 0
	conn.priorCongestionWindow = conn.congestionWindow
	conn.reductionDelivered = 0
	conn.reductionRetransmits = 0
	conn.reductionSegmentsOut = conn.dataSegmentsOut.Load()
	conn.slowStartThreshold = conn.congestion.slowStartThreshold(conn)
}

func (c *GoConn) reductionOut() uint32 {
	return c.reductionRetransmits + c.dataSegmentsOut.Load() - c.reductionSegmentsOut
}

func (e *goEngine) reduceWindow(conn *GoConn, newlyAckedSacked uint32, newlyLost uint32, flags goAckFlags) {
	if newlyAckedSacked == 0 || conn.priorCongestionWindow == 0 {
		return
	}
	conn.reductionDelivered += newlyAckedSacked
	var unackedAdv C.uint8_t
	if flags&goAckUnackedAdvanced != 0 {
		unackedAdv = 1
	}
	cwnd := uint32(C.hiddify_tun_prr_reduce(
		C.uint32_t(conn.flight.inFlight()),
		C.uint32_t(conn.slowStartThreshold),
		C.uint32_t(conn.priorCongestionWindow),
		C.uint32_t(conn.reductionDelivered),
		C.uint32_t(conn.reductionOut()),
		C.uint32_t(newlyAckedSacked),
		C.uint32_t(newlyLost),
		unackedAdv,
		C.uint32_t(conn.congestionClamp),
	))
	conn.congestionWindow = cwnd
}

func (e *goEngine) endWindowReduction(conn *GoConn) {
	if conn.congestion.congControl != nil {
		return
	}
	if conn.slowStartThreshold < goInfiniteSlowStartThreshold && (conn.congestionState == goCongestionCWR || conn.undoMarker != 0) {
		conn.setCongestionWindow(conn.slowStartThreshold)
		conn.congestionWindowStamp = e.coarseTime.Load()
	}
	conn.congestionEvent(goCongestionEventCompleteCWR)
}

func (e *goEngine) enterCWR(conn *GoConn) {
	conn.priorSlowStartThreshold = 0
	if conn.congestionState < goCongestionCWR {
		conn.undoMarker = 0
		e.initWindowReduction(conn)
		conn.setCAState(goCongestionCWR)
	}
}

func (e *goEngine) enterRecovery(conn *GoConn) {
	if !e.anyRetransmitDone(conn) {
		conn.retransmitStamp = 0
	}
	conn.priorSlowStartThreshold = 0
	e.initUndo(conn)
	if !conn.inWindowReduction() {
		conn.priorSlowStartThreshold = conn.currentSlowStartThreshold()
		e.initWindowReduction(conn)
	}
	conn.setCAState(goCongestionRecovery)
}

func (e *goEngine) enterLoss(conn *GoConn) {
	newRecovery := conn.congestionState < goCongestionRecovery
	unacked := conn.sendUnacked.Load()
	sent := conn.sentTail.Load()
	reneging := len(conn.scoreboard.entries) > 0 && conn.scoreboard.entries[0].flags&goDescriptorSacked != 0
	if reneging {
		conn.highestSacked = unacked
		conn.sackReneging = true
	} else if !conn.sackPermitted {
		conn.renoSacked = 0
	}
	now := e.coarseTime.Load()
	for index := range conn.scoreboard.entries {
		descriptor := &conn.scoreboard.entries[index]
		if reneging {
			descriptor.flags &^= goDescriptorSacked
		} else if index != 0 && e.rackDescriptorTimeout(conn, descriptor, 0, now) > 0 {
			continue
		}
		e.markLost(conn, descriptor)
	}
	e.summarizeFlight(conn)
	if conn.congestionState <= goCongestionDisorder || unacked >= conn.highSeq || (conn.congestionState == goCongestionLoss && conn.retransmitAttempts == 0) {
		conn.priorSlowStartThreshold = conn.currentSlowStartThreshold()
		conn.priorCongestionWindow = conn.congestionWindow
		conn.slowStartThreshold = conn.congestion.slowStartThreshold(conn)
		conn.congestionEvent(goCongestionEventLoss)
		e.initUndo(conn)
	}
	conn.setCongestionWindow(conn.flight.inFlight() + 1)
	conn.congestionWindowCount = 0
	conn.congestionWindowStamp = e.coarseTime.Load()
	if conn.congestionState <= goCongestionDisorder && conn.flight.sackedOut >= goInitialReordering {
		conn.reordering = min(conn.reordering, goInitialReordering)
	}
	conn.setCAState(goCongestionLoss)
	conn.highSeq = sent
	conn.probeHighSeq = 0
	conn.frto = conn.sackPermitted && (newRecovery || conn.retransmitAttempts > 0)
}

func (e *goEngine) anyRetransmitDone(conn *GoConn) bool {
	if conn.flight.retransmitOut > 0 {
		return true
	}
	return len(conn.scoreboard.entries) > 0 && conn.scoreboard.entries[0].flags&goDescriptorRetransmitted != 0
}

func (c *GoConn) packetDelayed(flags goAckFlags) bool {
	if c.retransmitStamp != 0 {
		return c.echoedTimestampBefore(c.retransmitStamp)
	}
	if !c.sackPermitted && c.sendUnacked.Load() >= c.highSeq {
		return false
	}
	return true
}

func (c *GoConn) echoedTimestampBefore(stamp uint32) bool {
	return c.timestampsEnabled && c.lastTimestampEcho != 0 && int32(c.lastTimestampEcho-stamp) < 0
}

func (c *GoConn) mayUndo(flags goAckFlags) bool {
	return c.undoMarker != 0 && (c.undoRetransmits == 0 || c.packetDelayed(flags))
}

func (e *goEngine) undoWindowReduction(conn *GoConn, unmarkLoss bool) {
	if unmarkLoss {
		for index := range conn.scoreboard.entries {
			conn.scoreboard.entries[index].flags &^= goDescriptorLost
		}
		e.summarizeFlight(conn)
	}
	if conn.priorSlowStartThreshold != 0 {
		conn.setCongestionWindow(conn.congestion.undoWindow(conn))
		if conn.priorSlowStartThreshold > conn.slowStartThreshold {
			conn.slowStartThreshold = conn.priorSlowStartThreshold
		}
	}
	conn.congestionWindowStamp = e.coarseTime.Load()
	conn.undoMarker = 0
	conn.rackAdvanced = true
}

func (e *goEngine) nonSackPreventingReopen(conn *GoConn) bool {
	if !conn.sackPermitted && conn.sendUnacked.Load() == conn.highSeq {
		if !e.anyRetransmitDone(conn) {
			conn.retransmitStamp = 0
		}
		return true
	}
	return false
}

func (e *goEngine) tryUndoRecovery(conn *GoConn, flags goAckFlags) bool {
	if conn.mayUndo(flags) {
		e.undoWindowReduction(conn, false)
	} else if conn.reorderWindowPersist > 0 {
		conn.reorderWindowPersist--
	}
	if e.nonSackPreventingReopen(conn) {
		return true
	}
	conn.setCAState(goCongestionOpen)
	conn.sackReneging = false
	return false
}

func (e *goEngine) tryUndoDSACK(conn *GoConn) bool {
	if conn.undoMarker != 0 && conn.undoRetransmits == 0 {
		conn.reorderWindowPersist = min(goRackRecoveryThreshold, conn.reorderWindowPersist+1)
		e.undoWindowReduction(conn, false)
		return true
	}
	return false
}

func (e *goEngine) tryUndoLoss(conn *GoConn, flags goAckFlags, frtoUndo bool) bool {
	if !frtoUndo && !conn.mayUndo(flags) {
		return false
	}
	e.undoWindowReduction(conn, true)
	conn.retransmitAttempts = 0
	if e.nonSackPreventingReopen(conn) {
		return true
	}
	if frtoUndo || conn.sackPermitted {
		conn.setCAState(goCongestionOpen)
		conn.sackReneging = false
	}
	return true
}

func (e *goEngine) tryUndoPartial(conn *GoConn, flags goAckFlags, priorUnacked uint64) bool {
	if conn.undoMarker == 0 || !conn.packetDelayed(flags) {
		return false
	}
	e.checkSackReordering(conn, priorUnacked)
	if conn.flight.retransmitOut > 0 {
		return true
	}
	if !e.anyRetransmitDone(conn) {
		conn.retransmitStamp = 0
	}
	e.undoWindowReduction(conn, true)
	e.tryKeepOpen(conn)
	return false
}

func (e *goEngine) tryKeepOpen(conn *GoConn) {
	state := goCongestionOpen
	if conn.flight.leftOut() != 0 || e.anyRetransmitDone(conn) {
		state = goCongestionDisorder
	}
	if conn.congestionState != state {
		conn.setCAState(state)
		conn.highSeq = conn.sentTail.Load()
	}
}

func (e *goEngine) tryToOpen(conn *GoConn) {
	if !e.anyRetransmitDone(conn) {
		conn.retransmitStamp = 0
	}
	if conn.congestionState != goCongestionCWR {
		e.tryKeepOpen(conn)
	}
}

func (e *goEngine) checkSackReordering(conn *GoConn, lowOffset uint64) {
	fack := conn.highestSacked
	if lowOffset >= fack {
		return
	}
	metric := fack - lowOffset
	mss := uint64(conn.effectiveMSS.Load())
	if metric > uint64(conn.reordering)*mss {
		conn.reordering = uint32(min((metric+mss-1)/mss, goMaxReordering))
	}
	conn.reorderingSeen++
}

func (e *goEngine) mayRaiseWindow(conn *GoConn, flags goAckFlags) bool {
	if conn.reordering > goInitialReordering {
		return flags&goAckForwardProgress != 0
	}
	return flags&goAckDataAcked != 0
}

func (e *goEngine) congestionControl(conn *GoConn, ackedSacked uint32, flags goAckFlags, sample *goRateSample) {
	if conn.congestion.congControl != nil {
		conn.congestion.congControl(conn, flags, sample)
		return
	}
	if conn.inWindowReduction() {
		e.reduceWindow(conn, ackedSacked, sample.losses, flags)
	} else if e.mayRaiseWindow(conn, flags) {
		conn.congestion.congAvoid(conn, ackedSacked)
		conn.congestionWindowStamp = e.coarseTime.Load()
	}
	e.updatePacingRate(conn)
}

func (e *goEngine) updatePacingRate(conn *GoConn) {
	rate := uint64(C.hiddify_tun_pacing_rate(
		C.uint32_t(conn.effectiveMSS.Load()),
		C.uint32_t(conn.congestionWindow),
		C.uint32_t(conn.slowStartThreshold),
		C.uint32_t(conn.flight.packetsOut),
		C.int64_t(conn.smoothedRoundTrip),
	))
	conn.pacingRate.Store(rate)
}

func (e *goEngine) validateWindow(conn *GoConn) {
	limited := conn.windowLimitedSince.Swap(false)
	peak := conn.peakFlight.Swap(0)
	if peak == 0 && !limited {
		return
	}
	peakPackets := uint32(peak)
	if conn.sendUnacked.Load() >= conn.windowUsageSeq || limited || (!conn.windowLimited && peakPackets > conn.maxPacketsOut) {
		conn.windowLimited = limited
		conn.maxPacketsOut = peakPackets
		conn.windowUsageSeq = conn.sentTail.Load()
	}
	now := e.coarseTime.Load()
	if conn.isWindowLimited() {
		conn.congestionWindowUsed = 0
		conn.congestionWindowStamp = now
		return
	}
	if peakPackets > conn.congestionWindowUsed {
		conn.congestionWindowUsed = peakPackets
	}
	if conn.congestion.congControl == nil && now-conn.congestionWindowStamp >= int64(conn.retransmitTimeout)*int64(time.Microsecond) {
		e.applicationLimitedWindow(conn, now)
	}
}

func (e *goEngine) armIdleRestart(conn *GoConn) {
	if conn.congestion.congControl != nil || conn.congestionState != goCongestionOpen || conn.congestionWindow <= goInitialWindow {
		conn.idleDeadline = 0
		return
	}
	conn.idleDeadline = e.coarseTime.Load() + int64(conn.retransmitTimeout)*int64(time.Microsecond)
}

func (e *goEngine) expireIdleRestart(conn *GoConn, now int64) {
	conn.idleDeadline = 0
	if conn.hasOutstanding() || conn.congestionState != goCongestionOpen || conn.congestion.congControl != nil {
		e.rearmTimer(conn)
		return
	}
	conn.congestionEvent(goCongestionEventWindowRestart)
	conn.slowStartThreshold = conn.currentSlowStartThreshold()
	restart := min(uint32(goInitialWindow), conn.congestionWindow)
	conn.setCongestionWindow(max(conn.congestionWindow>>1, restart))
	conn.congestionWindowStamp = now
	conn.congestionWindowUsed = 0
	e.summarizeFlight(conn)
	conn.publishPermit(conn.sendUnacked.Load())
	e.armIdleRestart(conn)
	e.rearmTimer(conn)
}

func (e *goEngine) applicationLimitedWindow(conn *GoConn, now int64) {
	if conn.congestionState == goCongestionOpen {
		used := max(conn.congestionWindowUsed, uint32(goInitialWindow))
		if used < conn.congestionWindow {
			conn.slowStartThreshold = conn.currentSlowStartThreshold()
			conn.setCongestionWindow((conn.congestionWindow + used) >> 1)
		}
		conn.congestionWindowUsed = 0
	}
	conn.congestionWindowStamp = now
}

type goMinMax struct {
	raw C.CTunMinMax
}

func (m *goMinMax) get() uint32 {
	return uint32(m.raw.samples[0].value)
}

func (m *goMinMax) reset(t uint32, value uint32) uint32 {
	return uint32(C.hiddify_tun_minmax_reset(&m.raw, C.uint32_t(t), C.uint32_t(value)))
}

func (m *goMinMax) runningMax(window uint32, t uint32, value uint32) uint32 {
	return uint32(C.hiddify_tun_minmax_running_max(&m.raw, C.uint32_t(window), C.uint32_t(t), C.uint32_t(value)))
}

func (m *goMinMax) runningMin(window uint32, t uint32, value uint32) uint32 {
	return uint32(C.hiddify_tun_minmax_running_min(&m.raw, C.uint32_t(window), C.uint32_t(t), C.uint32_t(value)))
}

// =========================================================================
// 4. Rust-backed TCP CUBIC (replaces stack_go_tcp_cubic.go)
// =========================================================================

type rsCubicCore struct {
	h C.uintptr_t
}

func freeCubicCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_tun_cubic_free(h)
	}
}

func goCubicInit(c *GoConn) {
	h := C.hiddify_tun_cubic_new(C.int64_t(c.engine.coarseTime.Load()), C.uint64_t(c.sentTail.Load()))
	core := &rsCubicCore{h: h}
	runtime.AddCleanup(core, freeCubicCore, h)
	c.congestionPrivate = core
}

func goCubicTxStart(c *GoConn, idleNanos int64) {
	core := c.congestionPrivate.(*rsCubicCore)
	C.hiddify_tun_cubic_tx_start(core.h, C.int64_t(c.engine.coarseTime.Load()), C.int64_t(idleNanos))
	runtime.KeepAlive(core)
}

func goCubicCongAvoid(c *GoConn, acked uint32) {
	core := c.congestionPrivate.(*rsCubicCore)
	if !c.isWindowLimited() {
		return
	}
	if c.inSlowStart() {
		acked = c.slowStart(acked)
		if acked == 0 {
			return
		}
	}
	count := uint32(C.hiddify_tun_cubic_update(core.h, C.int64_t(c.engine.coarseTime.Load()), C.uint32_t(c.congestionWindow), C.uint32_t(acked)))
	runtime.KeepAlive(core)
	c.congAvoidAI(count, acked)
}

func goCubicSlowStartThreshold(c *GoConn) uint32 {
	core := c.congestionPrivate.(*rsCubicCore)
	res := uint32(C.hiddify_tun_cubic_ssthresh(core.h, C.uint32_t(c.congestionWindow)))
	runtime.KeepAlive(core)
	return res
}

func goCubicSetState(c *GoConn, newState uint8) {
	core := c.congestionPrivate.(*rsCubicCore)
	C.hiddify_tun_cubic_set_state(core.h, C.uint8_t(newState), C.int64_t(c.engine.coarseTime.Load()), C.uint64_t(c.sentTail.Load()))
	runtime.KeepAlive(core)
}

func goCubicHystartAckDelay(c *GoConn) uint32 {
	rate := c.pacingRate.Load()
	if rate == 0 {
		return 0
	}
	return uint32(min(uint64(time.Second/time.Microsecond)/1000, uint64(c.gsoMaxSize(c.effectiveMSS.Load()))*4*uint64(time.Second/time.Microsecond)/rate))
}

func goCubicAcked(c *GoConn, sample *goAckSample) {
	core := c.congestionPrivate.(*rsCubicCore)
	var inSS, pacing C.uint8_t
	if c.inSlowStart() {
		inSS = 1
	}
	if c.congestion.pacing {
		pacing = 1
	}
	var newSS C.uint32_t
	if C.hiddify_tun_cubic_acked(
		core.h,
		C.int64_t(c.engine.coarseTime.Load()),
		C.int64_t(sample.roundTripMicros),
		C.uint64_t(c.sendUnacked.Load()),
		C.uint64_t(c.sentTail.Load()),
		C.uint32_t(c.congestionWindow),
		inSS,
		pacing,
		C.uint32_t(goCubicHystartAckDelay(c)),
		&newSS,
	) != 0 {
		c.slowStartThreshold = uint32(newSS)
	}
	runtime.KeepAlive(core)
}

var goCubicOps = goCongestionOps{
	name:               "cubic",
	init:               goCubicInit,
	slowStartThreshold: goCubicSlowStartThreshold,
	congAvoid:          goCubicCongAvoid,
	setState:           goCubicSetState,
	undoWindow:         goRenoUndoWindow,
	windowEventTxStart: goCubicTxStart,
	packetsAcked:       goCubicAcked,
}

// =========================================================================
// 5. Rust-backed TCP BBRv1 (replaces stack_go_tcp_bbr.go)
// =========================================================================

type rsBbrCore struct {
	h C.uintptr_t
}

func freeBbrCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_tun_bbr_free(h)
	}
}

func bbrCtxFromConn(c *GoConn) C.CTunBbrConnCtx {
	return C.CTunBbrConnCtx{
		now_ns:            C.int64_t(c.engine.coarseTime.Load()),
		delivered_time_ns: C.int64_t(c.deliveredTime),
		pacing_stamp_ns:   C.int64_t(c.pacingStamp.Load()),
		pacing_rate:       C.uint64_t(c.pacingRate.Load()),
		effective_mss:     C.uint32_t(c.effectiveMSS.Load()),
		smoothed_rtt_us:   C.int64_t(c.smoothedRoundTrip),
		cwnd:              C.uint32_t(c.congestionWindow),
		cwnd_clamp:        C.uint32_t(c.congestionClamp),
		ssthresh:          C.uint32_t(c.slowStartThreshold),
		delivered:         C.uint32_t(c.delivered),
		lost:              C.uint32_t(c.lost),
		in_flight:         C.uint32_t(c.flight.inFlight()),
		app_limited:       C.uint32_t(c.appLimited.Load()),
		ca_state:          C.uint8_t(c.congestionState),
	}
}

func bbrApplyCtxToConn(c *GoConn, ctx *C.CTunBbrConnCtx) {
	c.pacingRate.Store(uint64(ctx.pacing_rate))
	c.congestionWindow = uint32(ctx.cwnd)
	c.slowStartThreshold = uint32(ctx.ssthresh)
	if uint32(ctx.app_limited) != c.appLimited.Load() {
		c.appLimited.Store(uint32(ctx.app_limited))
	}
}

func goBBRInit(c *GoConn) {
	ctx := bbrCtxFromConn(c)
	h := C.hiddify_tun_bbr_new(&ctx, C.uint32_t(c.roundTripMin.get()))
	bbrApplyCtxToConn(c, &ctx)
	core := &rsBbrCore{h: h}
	runtime.AddCleanup(core, freeBbrCore, h)
	c.congestionPrivate = core
}

func goBBRMain(c *GoConn, _ goAckFlags, sample *goRateSample) {
	core := c.congestionPrivate.(*rsBbrCore)
	ctx := bbrCtxFromConn(c)
	var appLim, ackDel C.uint8_t
	if sample.appLimited {
		appLim = 1
	}
	if sample.ackDelayed {
		ackDel = 1
	}
	cs := C.CTunBbrRateSample{
		prior_delivered: C.uint32_t(sample.priorDelivered),
		delivered:       C.int64_t(sample.delivered),
		interval_us:     C.int64_t(sample.intervalMicros),
		rtt_us:          C.int64_t(sample.roundTripMicros),
		losses:          C.uint32_t(sample.losses),
		acked_sacked:    C.uint32_t(sample.ackedSacked),
		prior_in_flight: C.uint32_t(sample.priorInFlight),
		app_limited:     appLim,
		ack_delayed:     ackDel,
	}
	C.hiddify_tun_bbr_main(core.h, &ctx, &cs)
	runtime.KeepAlive(core)
	bbrApplyCtxToConn(c, &ctx)
}

func goBBRTxStart(c *GoConn, _ int64) {
	core := c.congestionPrivate.(*rsBbrCore)
	ctx := bbrCtxFromConn(c)
	C.hiddify_tun_bbr_tx_start(core.h, &ctx)
	runtime.KeepAlive(core)
	bbrApplyCtxToConn(c, &ctx)
}

func goBBRUndoWindow(c *GoConn) uint32 {
	core := c.congestionPrivate.(*rsBbrCore)
	ctx := bbrCtxFromConn(c)
	res := uint32(C.hiddify_tun_bbr_undo_window(core.h, &ctx))
	runtime.KeepAlive(core)
	return res
}

func goBBRSlowStartThreshold(c *GoConn) uint32 {
	core := c.congestionPrivate.(*rsBbrCore)
	ctx := bbrCtxFromConn(c)
	res := uint32(C.hiddify_tun_bbr_ssthresh(core.h, &ctx))
	runtime.KeepAlive(core)
	return res
}

func goBBRSetState(c *GoConn, newState uint8) {
	core := c.congestionPrivate.(*rsBbrCore)
	ctx := bbrCtxFromConn(c)
	C.hiddify_tun_bbr_set_state(core.h, &ctx, C.uint8_t(newState))
	runtime.KeepAlive(core)
}

func goBBRMinTSOSegments(c *GoConn) uint32 {
	return uint32(C.hiddify_tun_bbr_min_tso_segs(C.uint64_t(c.pacingRate.Load())))
}

var goBBROps = goCongestionOps{
	name:               "bbr",
	init:               goBBRInit,
	congControl:        goBBRMain,
	undoWindow:         goBBRUndoWindow,
	windowEventTxStart: goBBRTxStart,
	slowStartThreshold: goBBRSlowStartThreshold,
	minTSOSegments:     goBBRMinTSOSegments,
	setState:           goBBRSetState,
	pacing:             true,
}

func rsParseTimestampOption(options []byte) (uint32, uint32, bool) {
	if len(options) == 0 {
		return 0, 0, false
	}
	var val, ecr C.uint32_t
	ok := C.hiddify_tun_parse_ts_opt(
		(*C.uint8_t)(unsafe.Pointer(&options[0])),
		C.size_t(len(options)),
		&val,
		&ecr,
	) != 0
	return uint32(val), uint32(ecr), ok
}
