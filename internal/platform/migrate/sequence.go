// Package migrate applies the forward-only SQL migrations of all workstreams
// in the global order fixed by db/migrations/SEQUENCE.md (specification
// section 7.1, NFR-OPS-01, ADR-0006).
//
// Layout, relative to the migrations root:
//
//	SEQUENCE.md                 the global order (see ParseSequence)
//	<workstream>/NNNN_name.sql  one file per migration, NNNN = global sequence
//
// The control plane runs Up at startup. A PostgreSQL advisory lock makes sure
// only one replica migrates at a time; the others wait and then find nothing
// to do. Each migration runs in its own transaction together with its
// bookkeeping row in schema_migrations, unless its first line is
// "-- zeroray:no-transaction" (needed for CREATE INDEX CONCURRENTLY). A
// no-transaction file of named CREATE INDEX CONCURRENTLY statements resumes
// after an interrupted build (see resume.go).
package migrate

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// SequenceFile is the name of the ordering file in the migrations root.
const SequenceFile = "SEQUENCE.md"

// Markers delimit the machine-read table inside SEQUENCE.md.
const (
	beginMarker = "<!-- migrations:begin -->"
	endMarker   = "<!-- migrations:end -->"
)

// NoTransactionMarker as the first line runs a migration outside a transaction.
const NoTransactionMarker = "-- zeroray:no-transaction"

var (
	workstreamRe = regexp.MustCompile(`^ws(0|[1-9][0-9]?)$`)
	fileRe       = regexp.MustCompile(`^([0-9]{4})_[a-z0-9_]+\.sql$`)
)

// Entry is one row of the SEQUENCE.md table.
type Entry struct {
	Seq         int
	Workstream  string
	File        string
	Description string
}

// Path returns the file path relative to the migrations root.
func (e Entry) Path() string { return path.Join(e.Workstream, e.File) }

// Migration is an entry with its SQL loaded.
type Migration struct {
	Entry
	SQL string
	// Checksum is the hex SHA-256 of the file; a changed applied file is an
	// error, because migrations are forward-only.
	Checksum string
	NoTx     bool
}

// ParseSequence reads the table between the markers in SEQUENCE.md:
//
//	<!-- migrations:begin -->
//	| Seq | Workstream | File | Description |
//	| --- | --- | --- | --- |
//	| 0001 | ws0 | 0001_init.sql | Baseline |
//	<!-- migrations:end -->
//
// Sequence numbers start at 1 and have no gaps, each file name starts with
// its four-digit sequence number, and the workstream is ws0 to ws99.
func ParseSequence(raw []byte) ([]Entry, error) {
	var (
		entries []Entry
		inTable bool
		seen    bool
		header  int
	)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		switch {
		case text == beginMarker:
			if seen {
				return nil, fmt.Errorf("%s:%d: second %s", SequenceFile, line, beginMarker)
			}
			inTable, seen = true, true
			continue
		case text == endMarker:
			if !inTable {
				return nil, fmt.Errorf("%s:%d: %s without %s", SequenceFile, line, endMarker, beginMarker)
			}
			inTable = false
			continue
		case !inTable || text == "":
			continue
		}
		if !strings.HasPrefix(text, "|") || !strings.HasSuffix(text, "|") {
			return nil, fmt.Errorf("%s:%d: expected a table row", SequenceFile, line)
		}
		cells := strings.Split(strings.Trim(text, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if len(cells) != 4 {
			return nil, fmt.Errorf("%s:%d: want 4 columns (Seq, Workstream, File, Description), got %d", SequenceFile, line, len(cells))
		}
		if header < 2 {
			if header == 0 && (cells[0] != "Seq" || cells[1] != "Workstream" || cells[2] != "File" || cells[3] != "Description") {
				return nil, fmt.Errorf("%s:%d: header must be | Seq | Workstream | File | Description |", SequenceFile, line)
			}
			header++
			continue
		}
		seq, err := strconv.Atoi(cells[0])
		if err != nil || len(cells[0]) != 4 {
			return nil, fmt.Errorf("%s:%d: sequence %q is not a four-digit number", SequenceFile, line, cells[0])
		}
		if want := len(entries) + 1; seq != want {
			return nil, fmt.Errorf("%s:%d: sequence %04d out of order, want %04d", SequenceFile, line, seq, want)
		}
		if !workstreamRe.MatchString(cells[1]) {
			return nil, fmt.Errorf("%s:%d: workstream %q is not ws<N>", SequenceFile, line, cells[1])
		}
		m := fileRe.FindStringSubmatch(cells[2])
		if m == nil {
			return nil, fmt.Errorf("%s:%d: file %q must match NNNN_name.sql (lowercase)", SequenceFile, line, cells[2])
		}
		if m[1] != cells[0] {
			return nil, fmt.Errorf("%s:%d: file %q must start with its sequence number %s", SequenceFile, line, cells[2], cells[0])
		}
		if cells[3] == "" {
			return nil, fmt.Errorf("%s:%d: description is required", SequenceFile, line)
		}
		entries = append(entries, Entry{Seq: seq, Workstream: cells[1], File: cells[2], Description: cells[3]})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !seen {
		return nil, fmt.Errorf("%s: no %s marker", SequenceFile, beginMarker)
	}
	if inTable {
		return nil, fmt.Errorf("%s: missing %s", SequenceFile, endMarker)
	}
	return entries, nil
}

// Load reads SEQUENCE.md and every migration from fsys, which is rooted at the
// migrations directory. Every listed file must exist and every .sql file
// under a workstream directory must be listed.
func Load(fsys fs.FS) ([]Migration, error) {
	raw, err := fs.ReadFile(fsys, SequenceFile)
	if err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	entries, err := ParseSequence(raw)
	if err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	listed := make(map[string]bool, len(entries))
	migs := make([]Migration, 0, len(entries))
	for _, e := range entries {
		listed[e.Path()] = true
		body, err := fs.ReadFile(fsys, e.Path())
		if err != nil {
			return nil, fmt.Errorf("migrate: %04d: %w", e.Seq, err)
		}
		if len(bytes.TrimSpace(body)) == 0 {
			return nil, fmt.Errorf("migrate: %s is empty", e.Path())
		}
		sum := sha256.Sum256(body)
		first, _, _ := strings.Cut(string(body), "\n")
		noTx := strings.TrimSpace(first) == NoTransactionMarker
		if noTx {
			if err := checkIndexNames(string(body)); err != nil {
				return nil, fmt.Errorf("migrate: %s: %w", e.Path(), err)
			}
		}
		migs = append(migs, Migration{
			Entry:    e,
			SQL:      string(body),
			Checksum: hex.EncodeToString(sum[:]),
			NoTx:     noTx,
		})
	}
	var unlisted []string
	err = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".sql") && !listed[p] {
			unlisted = append(unlisted, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if len(unlisted) > 0 {
		sort.Strings(unlisted)
		return nil, fmt.Errorf("migrate: files not listed in %s: %s", SequenceFile, strings.Join(unlisted, ", "))
	}
	return migs, nil
}

// ErrChecksum reports an applied migration whose file has changed.
var ErrChecksum = errors.New("migrate: applied migration was modified")

// ErrOutOfOrder reports a pending migration numbered below one already applied.
var ErrOutOfOrder = errors.New("migrate: pending migration is older than an applied one")
