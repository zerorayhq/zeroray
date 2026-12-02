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

// scanMemory is scan for process memory: raw windows at 8-byte alignment.
func (k *keyScanner) scanMemory(b []byte) []string {
	found := k.scanStructured(b)
	found = append(found, k.scanRaw(b, 8)...)
	for _, d := range decodedRuns(b) {
		for _, f := range append(k.scanStructured(d), k.scanRaw(d, 1)...) {
			found = append(found, "encoded: "+f)
		}
	}
	return found
}

// scanDatabase dumps every row of every table in the public schema as text
// scanProcessMemory reads every readable and writable mapping of this
// process (heap, stacks, anonymous and data mappings of the binary and of
// loaded modules such as the PKCS#11 library) from /proc/self/mem and scans
// it in parallel (Linux only).
func (k *keyScanner) scanProcessMemory() (found []string, scanned int64, err error) {
	maps, err := os.Open("/proc/self/maps")
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = maps.Close() }()
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = mem.Close() }()
	type chunk struct {
		addr, size uint64
		name       string
	}
	const chunkSize = 4 << 20
	const overlap = 4096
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
			chunks = append(chunks, chunk{addr: off, size: min(chunkSize+overlap, end-off), name: name})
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
			buf := make([]byte, chunkSize+overlap)
			for c := range next {
				got, _ := mem.ReadAt(buf[:c.size], int64(c.addr)) // #nosec G115 -- user-space addresses fit in int64
				if got <= 0 {
					continue
				}
				f := k.scanMemory(buf[:got])
				mu.Lock()
				scanned += int64(min(got, chunkSize))
				for _, s := range f {
					found = append(found, fmt.Sprintf("%s@%#x: %s", c.name, c.addr, s))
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
	slices.Sort(found)
	return slices.Compact(found), scanned, nil
}

// TestKeyScannerFindsSoftwareKeys is the positive control of the key
// material scan (FR-CRT-04): software P-256 and Ed25519 keys are found in
// PKCS#8, SEC 1, PEM and raw form, base64, base64url and hex encoded, and
// in the environment; keys not in the set are ignored. The live-object
// memory control is TestKeyScannerFindsLiveSoftwareKeys (pkcs11 tag, run by
