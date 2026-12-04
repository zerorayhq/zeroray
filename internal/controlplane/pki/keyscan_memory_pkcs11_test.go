//go:build pkcs11

package pki

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// memoryScan is the result of a process memory scan.
type memoryScan struct {
	// found lists key material outside the token module's own state.
	found []string
	// inSignalFrames lists raw keys found only in register slots of signal
	// frames of the machine's frame size (signalFrames, ADR-0071); they are
	// not failures.
	inSignalFrames []string
	// frameSize is the machine's signal frame XSAVE size (0: none seen).
	frameSize int
	scanned   int64
}

// memRegion is the snapshot of one writable mapping.
type memRegion struct {
	addr uint64
	data []byte
	name string
}

// snapshotMemory copies every readable and writable mapping of this process
// (heap, stacks, anonymous and data mappings of the binary and of loaded
// modules such as the PKCS#11 library) from /proc/self/mem into one private
// anonymous mapping outside the Go heap, before any matching starts. The
// scan then reads only the snapshot: copies of a key that the scanner itself
// makes while matching (parsed keys, byte-reversed windows on goroutine
// stacks) arise after the snapshot and cannot be reported.
func snapshotMemory() (regions []memRegion, release func(), err error) {
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return nil, nil, err
	}
	type mapping struct {
		start, end uint64
		name       string
	}
	var list []mapping
	var total uint64
	sc := bufio.NewScanner(strings.NewReader(string(maps)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// Keys created at run time live in writable memory; read-only and
		// executable mappings hold code and constants loaded from files.
		if len(f) < 2 || f[1][0] != 'r' || f[1][1] != 'w' {
			continue
		}
		name := mappingName(f)
		if name == "[vvar]" || name == "[vsyscall]" || name == "[vvar_vclock]" {
			continue
		}
		var m mapping
		if _, err := fmt.Sscanf(f[0], "%x-%x", &m.start, &m.end); err != nil {
			continue
		}
		m.name = name
		list = append(list, m)
		total += m.end - m.start
	}
	snap, err := syscall.Mmap(-1, 0, int(total), syscall.PROT_READ|syscall.PROT_WRITE, // #nosec G115 -- test process size
		syscall.MAP_PRIVATE|syscall.MAP_ANON|syscall.MAP_NORESERVE)
	if err != nil {
		return nil, nil, err
	}
	release = func() { _ = syscall.Munmap(snap) }
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		release()
		return nil, nil, err
	}
	defer func() { _ = mem.Close() }()
	snapStart := uint64(uintptr(unsafe.Pointer(&snap[0])))
	off := uint64(0)
	for _, m := range list {
		if m.start < snapStart+total && snapStart < m.end {
			continue // the snapshot itself
		}
		n, _ := mem.ReadAt(snap[off:off+m.end-m.start], int64(m.start)) // #nosec G115 -- user-space addresses fit in int64
		if n <= 0 {
			continue
		}
		regions = append(regions, memRegion{addr: m.start, data: snap[off : off+uint64(n)], name: m.name})
		off += uint64(n)
	}
	return regions, release, nil
}

// scanProcessMemory snapshots this process's writable memory and scans the
// snapshot in parallel (Linux only).
func (k *keyScanner) scanProcessMemory() (res memoryScan, err error) {
	regions, release, err := snapshotMemory()
	if err != nil {
		return res, err
	}
	defer release()
	type chunk struct {
		region    memRegion
		off, lead int // the chunk starts at off, its context at off-lead
		end       int // end of the view (overlap included)
		anonymous bool
		label     string
	}
	const chunkSize = 4 << 20
	// Chunks overlap by, and are viewed with context of, more than the
	// largest signal frame, so every frame is complete in the view of each
	// chunk whose raw windows it holds.
	const overlap = maxXStateSize + 4<<10
	var chunks []chunk
	for _, r := range regions {
		for off := 0; off < len(r.data); off += chunkSize {
			chunks = append(chunks, chunk{region: r, off: off, lead: min(overlap, off), end: min(off+chunkSize+overlap, len(r.data)),
				anonymous: anonymousMapping(r.name), label: fmt.Sprintf("%s@%#x", r.name, r.addr+uint64(off))})
		}
	}
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		hits  []frameHit
		sizes []int
		next  = make(chan chunk)
	)
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range next {
				view := c.region.data[c.off-c.lead : c.end]
				f, h, s := k.scanMemory(view, c.region.addr+uint64(c.off-c.lead), c.lead, chunkSize, c.anonymous)
				mu.Lock()
				res.scanned += int64(min(c.end-c.off, chunkSize))
				for _, x := range f {
					res.found = append(res.found, c.label+": "+x)
				}
				for _, x := range h {
					hits = append(hits, frameHit{finding: c.label + ": " + x.finding, size: x.size})
				}
				sizes = append(sizes, s...)
				mu.Unlock()
			}
		}()
	}
	for _, c := range chunks {
		next <- c
	}
	close(next)
	wg.Wait()
	more, exempt, machine := settleFrames(hits, sizes, maxSignalFrameXState())
	res.found = append(res.found, more...)
	res.inSignalFrames, res.frameSize = exempt, machine
	slices.Sort(res.found)
	res.found = slices.Compact(res.found)
	slices.Sort(res.inSignalFrames)
	res.inSignalFrames = slices.Compact(res.inSignalFrames)
	return res, nil
}

// atMinSigStkSz is the auxiliary vector entry with the kernel's minimum
// signal stack size, which covers the largest signal frame (linux/auxvec.h).
const atMinSigStkSz = 51

// maxSignalFrameXState returns an upper bound for the XSAVE area of a signal
// frame of this process, from AT_MINSIGSTKSZ in /proc/self/auxv, or 0 when
// the kernel does not report it.
func maxSignalFrameXState() int {
	auxv, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return 0
	}
	for i := 0; i+16 <= len(auxv); i += 16 {
		if binary.LittleEndian.Uint64(auxv[i:]) == atMinSigStkSz {
			return int(binary.LittleEndian.Uint64(auxv[i+8:])) // #nosec G115 -- small kernel constant
		}
	}
	return 0
}
