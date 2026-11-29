package tun

/*
#include "hiddify_rs.h"
*/
import "C"

import "time"

// Rust-backed delivery rate estimator (replaces stack_go_tcp_rate.go).

func goStampMicros(units int32) int64 {
	return int64(units) * goTimeUnit / int64(time.Microsecond)
}

func goStampAfter(stamp1 int32, stamp2 int32, offset1 uint64, offset2 uint64) bool {
	delta := stamp1 - stamp2
	return delta > 0 || (delta == 0 && offset1 > offset2)
}

func goPackDelivery(delivered uint32, stamp int32) uint64 {
	return uint64(delivered)<<32 | uint64(uint32(stamp))
}

func goUnpackDelivery(state uint64) (uint32, int32) {
	return uint32(state >> 32), int32(uint32(state))
}

func (c *GoConn) snapshotDelivery(sentAt int32, flightEmpty bool) (uint32, int32, int32, bool) {
	if flightEmpty {
		for {
			state := c.deliveryState.Load()
			delivered, _ := goUnpackDelivery(state)
			if c.deliveryState.CompareAndSwap(state, goPackDelivery(delivered, sentAt)) {
				break
			}
		}
		c.firstSentStamp.Store(sentAt)
	}
	delivered, deliveredStamp := goUnpackDelivery(c.deliveryState.Load())
	return delivered, deliveredStamp, c.firstSentStamp.Load(), c.appLimited.Load() != 0
}

func goRateSampleToC(s *goRateSample) C.CTunRateSample {
	var appLim, rex, del, valid C.uint8_t
	if s.appLimited {
		appLim = 1
	}
	if s.retransmitted {
		rex = 1
	}
	if s.ackDelayed {
		del = 1
	}
	if s.valid {
		valid = 1
	}
	return C.CTunRateSample{
		delivered:               C.int64_t(s.delivered),
		interval_micros:         C.int64_t(s.intervalMicros),
		send_interval_micros:    C.int64_t(s.sendIntervalMicros),
		receive_interval_micros: C.int64_t(s.receiveIntervalMicros),
		round_trip_micros:       C.int64_t(s.roundTripMicros),
		prior_delivered:         C.uint32_t(s.priorDelivered),
		prior_stamp:             C.int32_t(s.priorStamp),
		prior_in_flight:         C.uint32_t(s.priorInFlight),
		acked_sacked:            C.uint32_t(s.ackedSacked),
		losses:                  C.uint32_t(s.losses),
		last_end_offset:         C.uint64_t(s.lastEndOffset),
		app_limited:             appLim,
		retransmitted:           rex,
		ack_delayed:             del,
		valid:                   valid,
	}
}

func goRateSampleFromC(dst *goRateSample, c *C.CTunRateSample) {
	dst.delivered = int64(c.delivered)
	dst.intervalMicros = int64(c.interval_micros)
	dst.sendIntervalMicros = int64(c.send_interval_micros)
	dst.receiveIntervalMicros = int64(c.receive_interval_micros)
	dst.roundTripMicros = int64(c.round_trip_micros)
	dst.priorDelivered = uint32(c.prior_delivered)
	dst.priorStamp = int32(c.prior_stamp)
	dst.priorInFlight = uint32(c.prior_in_flight)
	dst.ackedSacked = uint32(c.acked_sacked)
	dst.losses = uint32(c.losses)
	dst.lastEndOffset = uint64(c.last_end_offset)
	dst.appLimited = c.app_limited != 0
	dst.retransmitted = c.retransmitted != 0
	dst.ackDelayed = c.ack_delayed != 0
	dst.valid = c.valid != 0
}

func (e *goEngine) rateDescriptorDelivered(conn *GoConn, descriptor *goSentDescriptor, sample *goRateSample) {
	flags := C.uint16_t(descriptor.flags)
	firstSent := C.int32_t(conn.firstSentStamp.Load())
	cs := goRateSampleToC(sample)
	C.hiddify_tun_rate_descriptor_delivered(
		&flags,
		C.int32_t(descriptor.sentAt),
		C.uint32_t(descriptor.delivered),
		C.int32_t(descriptor.deliveredStamp),
		C.int32_t(descriptor.firstSentStamp),
		C.uint64_t(descriptor.endOffset),
		&firstSent,
		&cs,
	)
	descriptor.flags = uint16(flags)
	conn.firstSentStamp.Store(int32(firstSent))
	goRateSampleFromC(sample, &cs)
}

func (e *goEngine) rateGenerate(conn *GoConn, sample *goRateSample, delivered uint32, lost uint32, now int64) {
	appLimited := conn.appLimited.Load()
	if appLimited != 0 && int32(conn.delivered-appLimited) > 0 {
		conn.appLimited.CompareAndSwap(appLimited, 0)
	}
	stamp := conn.stamp(now)
	if delivered > 0 {
		conn.deliveredTime = now
		conn.deliveredStamp = stamp
		conn.publishDelivery()
	}
	cs := goRateSampleToC(sample)
	rateDel := C.uint32_t(conn.rateDelivered)
	rateInt := C.uint32_t(conn.rateIntervalMicros)
	var rateApp C.uint8_t
	if conn.rateAppLimited {
		rateApp = 1
	}
	var reneging C.uint8_t
	if conn.sackReneging {
		reneging = 1
	}
	C.hiddify_tun_rate_generate(
		&cs,
		C.uint32_t(conn.delivered),
		C.int32_t(stamp),
		C.uint32_t(conn.roundTripMin.get()),
		C.uint32_t(delivered),
		C.uint32_t(lost),
		reneging,
		&rateDel,
		&rateInt,
		&rateApp,
	)
	goRateSampleFromC(sample, &cs)
	conn.rateDelivered = uint32(rateDel)
	conn.rateIntervalMicros = uint32(rateInt)
	conn.rateAppLimited = rateApp != 0
}

func (c *GoConn) countDelivered(packets uint32) {
	c.delivered += packets
	c.deliveredTime = c.engine.coarseTime.Load()
	c.deliveredStamp = c.stamp(c.deliveredTime)
	c.publishDelivery()
}

func (c *GoConn) publishDelivery() {
	for {
		state := c.deliveryState.Load()
		_, stamp := goUnpackDelivery(state)
		if c.deliveredStamp-stamp > 0 {
			stamp = c.deliveredStamp
		}
		if c.deliveryState.CompareAndSwap(state, goPackDelivery(c.delivered, stamp)) {
			return
		}
	}
}

func (c *GoConn) checkAppLimited(pending uint64, permit uint64, sent uint64) {
	segments := c.dataSegmentsOut.Load()
	if pending >= uint64(c.effectiveMSS.Load()) || permit <= sent || int32(c.sendPacketPermit.Load()-segments) <= 0 || c.writerWaiting.Load() != 0 {
		return
	}
	c.access.Lock()
	writing := c.writing
	c.access.Unlock()
	if writing {
		return
	}
	inFlight := segments - c.packetCreditBase.Load()
	delivered, _ := goUnpackDelivery(c.deliveryState.Load())
	c.appLimited.Store(max(delivered+inFlight, 1))
}
