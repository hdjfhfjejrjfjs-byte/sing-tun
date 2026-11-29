//go:build darwin || linux

package tun

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"runtime"
	"sync"
	"unsafe"
)

const (
	goSlabChunkSlabs = 32
	goSlabChunkSize  = goSlabChunkSlabs * goSlabSize
)

func newGoSlabStore(lowWater int) goSlabStore {
	if !goArenaEnabled() {
		return goHeapSlabStore{}
	}
	h := C.hiddify_tun_arena_new(C.size_t(lowWater))
	core := &rsArenaCore{h: h}
	runtime.AddCleanup(core, freeArenaCore, h)
	return &goArenaSlabStore{core: core}
}

func goRegionMap(size int) []byte {
	var outLen C.size_t
	ptr := C.hiddify_tun_region_map(C.size_t(size), &outLen)
	if ptr == nil || outLen == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(ptr)), int(outLen))
}

func goRegionUnmap(memory []byte) {
	if len(memory) == 0 {
		return
	}
	C.hiddify_tun_region_unmap((*C.uint8_t)(unsafe.Pointer(&memory[0])), C.size_t(len(memory)))
}

type rsArenaCore struct {
	h C.uintptr_t
}

func freeArenaCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_tun_arena_free(h)
	}
}

type goArenaSlabStore struct {
	access sync.Mutex
	core   *rsArenaCore
}

func (s *goArenaSlabStore) acquire() *goSlab {
	s.access.Lock()
	ptr := C.hiddify_tun_arena_acquire(s.core.h)
	runtime.KeepAlive(s.core)
	s.access.Unlock()
	return (*goSlab)(unsafe.Pointer(ptr))
}

func (s *goArenaSlabStore) release(slab *goSlab, discard bool) {
	if slab == nil {
		return
	}
	var d C.uint8_t
	if discard {
		d = 1
	}
	s.access.Lock()
	C.hiddify_tun_arena_release(s.core.h, (*C.uint8_t)(unsafe.Pointer(slab)), d)
	runtime.KeepAlive(s.core)
	s.access.Unlock()
}

func (s *goArenaSlabStore) purge() {
	s.access.Lock()
	C.hiddify_tun_arena_purge(s.core.h)
	runtime.KeepAlive(s.core)
	s.access.Unlock()
}

func (s *goArenaSlabStore) close() {
	s.access.Lock()
	C.hiddify_tun_arena_close(s.core.h)
	runtime.KeepAlive(s.core)
	s.access.Unlock()
}
