//go:build pkcs11

package pki

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// memoryScan is the result of a process memory scan.
type memoryScan struct {
	// found lists key material outside the token module's own state.
	found []string
	// inSignalFrames lists raw keys found only in the registers a signal
	// frame saved (signalFrameRegisters); they are not failures.
	inSignalFrames []string
	scanned        int64
}

// scanMemory is scan for process memory. b is a copy of memory starting at
// address base; its first lead bytes are context in front of the region
// (for recognizing a signal frame that starts there) and are not scanned.
// Raw windows are tested at 8-byte alignment and only where they start in
// the first span bytes of the region; later ones belong to the next region,
// which overlaps this one. Raw keys inside a saved signal frame go to
// inFrames instead of found.
func (k *keyScanner) scanMemory(b []byte, base uint64, lead, span int) (found, inFrames []string) {
	frames := signalFrameRegisters(b, base)
	region := b[lead:]
	found = k.scanStructured(region)
	raw := region[:min(len(region), span+31)]
	found = append(found, k.scanRaw(raw, 8, func(i int, f string) bool {
		if inFrame(frames, lead+i) {
			inFrames = append(inFrames, f)
			return true
		}
		return false
	})...)
	for _, d := range decodedRuns(region) {
		for _, f := range append(k.scanStructured(d), k.scanRaw(d, 1, nil)...) {
			found = append(found, "encoded: "+f)
		}
	}
	return found, inFrames
}

// scanProcessMemory reads every readable and writable mapping of this
// process (heap, stacks, anonymous and data mappings of the binary and of
// loaded modules such as the PKCS#11 library) from /proc/self/mem and scans
// it in parallel (Linux only).
func (k *keyScanner) scanProcessMemory() (res memoryScan, err error) {
	maps, err := os.Open("/proc/self/maps")
	if err != nil {
		return res, err
	}
	defer func() { _ = maps.Close() }()
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		return res, err
	}
	defer func() { _ = mem.Close() }()
	type chunk struct {
		addr, size uint64 // region scanned
		lead       uint64 // context read in front of addr
		name       string
	}
	const chunkSize = 4 << 20
	// Regions overlap by, and are read with context of, more than the
	// largest signal frame, so every frame is complete in the copy of each
	// region whose raw windows it holds.
	const overlap = maxXStateSize + 4<<10
	var chunks []chunk
	sc := bufio.NewScanner(maps)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// Keys created at run time live in writable memory; read-only and
		// executable mappings hold code and constants loaded from files.
		if len(f) < 2 || f[1][0] != 'r' || f[1][1] != 'w' {
			continue
		}
		name := ""
		if len(f) >= 6 {
			name = f[5]
		}
		if name == "[vvar]" || name == "[vsyscall]" || name == "[vvar_vclock]" {
			continue
		}
		var start, end uint64
		if _, err := fmt.Sscanf(f[0], "%x-%x", &start, &end); err != nil {
			continue
		}
		for off := start; off < end; off += chunkSize {
			chunks = append(chunks, chunk{addr: off, size: min(chunkSize+overlap, end-off), lead: min(overlap, off-start), name: name})
		}
	}
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		next = make(chan chunk)
	)
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, overlap+chunkSize+overlap)
			for c := range next {
				got, _ := mem.ReadAt(buf[:c.lead+c.size], int64(c.addr-c.lead)) // #nosec G115 -- user-space addresses fit in int64
				if got <= int(c.lead) {
					continue
				}
				f, inFrames := k.scanMemory(buf[:got], c.addr-c.lead, int(c.lead), chunkSize)
				mu.Lock()
				res.scanned += int64(min(got-int(c.lead), chunkSize))
				for _, s := range f {
					res.found = append(res.found, fmt.Sprintf("%s@%#x: %s", c.name, c.addr, s))
				}
				for _, s := range inFrames {
					res.inSignalFrames = append(res.inSignalFrames, fmt.Sprintf("%s@%#x: %s", c.name, c.addr, s))
				}
				mu.Unlock()
			}
		}()
	}
	for _, c := range chunks {
		next <- c
	}
	close(next)
	wg.Wait()
	slices.Sort(res.found)
	res.found = slices.Compact(res.found)
	slices.Sort(res.inSignalFrames)
	res.inSignalFrames = slices.Compact(res.inSignalFrames)
	return res, nil
}
