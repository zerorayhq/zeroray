package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	vectorCheckpointID   = "0193a6f1-1000-7000-8000-00000000000c"
	vectorCheckpointHash = "3066180e25d3b3c134d8e76ea8c3cfe4cec21b099f47c3694f502eb78d490850"
	vectorThroughHash    = "51761d7d90ee7aa998db6c4d56881ccf3e39ff8c08da8dc714286243b3ee211e"
)

func exportVector(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "api", "spec", "testdata", "audit-export", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// TestParseExternalCheckpoints_FR_AUD_03 reads the checkpoint of the IF-8
// export vectors as a SIEM keeps it (issue #279): key-value and CEF lines,
// with and without the RFC 5424 header, IF-8 JSON, other events and noise
// skipped, a redelivered checkpoint counted once and a copy that holds the
// same checkpoint with another hash reported.
func TestParseExternalCheckpoints_FR_AUD_03(t *testing.T) {
	kv := exportVector(t, "12-system-checkpoint.kv")
	cef := exportVector(t, "12-system-checkpoint.cef")
	header := "<110>1 2026-11-24T00:00:00.000Z cp-0 zeroray - system.checkpoint - "
	input := strings.Join([]string{
		"",
		"not an event",
		exportVector(t, "02-access-deny.kv"),
		exportVector(t, "02-access-deny.cef"),
		header + kv,
		kv, // redelivered (at least once)
		header + cef,
		`{"id":"0193a6f1-1000-7000-8000-0000000000ff","class":"system","action":"checkpoint","details":{"through_hash":"` +
			strings.Repeat("a", 64) + `","event_count":42},"hash":"` + strings.Repeat("b", 64) + `"}`,
		strings.Replace(kv, vectorCheckpointHash, strings.Repeat("c", 64), 1),
	}, "\n")
	got, bad, err := ParseExternalCheckpoints(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("checkpoints = %+v, want the vector and the JSON one", got)
	}
	want := ExternalCheckpoint{ID: vectorCheckpointID, Hash: vectorCheckpointHash, ThroughHash: vectorThroughHash, EventCount: 11, Time: time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC), Line: 5}
	if got[0] != want {
		t.Errorf("kv checkpoint = %+v, want %+v", got[0], want)
	}
	if got[1].ID != "0193a6f1-1000-7000-8000-0000000000ff" || got[1].EventCount != 42 || got[1].ThroughHash != strings.Repeat("a", 64) {
		t.Errorf("JSON checkpoint = %+v", got[1])
	}
	if len(bad) != 1 || bad[0].Reason != AnchorDuplicateDifferent || bad[0].Line != 9 {
		t.Errorf("mismatches = %+v, want duplicate_differs on line 9", bad)
	}

	// CEF alone: id, hash and the complete details from msg.
	got, _, err = ParseExternalCheckpoints(strings.NewReader(cef))
	if err != nil {
		t.Fatal(err)
	}
	want.Line = 1
	if len(got) != 1 || got[0] != want {
		t.Errorf("CEF checkpoint = %+v, want %+v", got, want)
	}
	// A truncated msg still anchors by id and hash.
	cut := cef[:strings.Index(cef, "msg=")] + `msg={"event_count":11,"signature":{"alg"...[truncated]`
	got, _, _ = ParseExternalCheckpoints(strings.NewReader(cut))
	if len(got) != 1 || got[0].Hash != vectorCheckpointHash || got[0].EventCount != 0 || got[0].ThroughHash != "" {
		t.Errorf("truncated CEF checkpoint = %+v", got)
	}
}

// TestVerifyAnchors_FR_AUD_03 compares external copies with a stored chain
// (issue #279): a complete copy verifies, an older copy reports the newer
// checkpoints as unanchored, and a copy whose checkpoint the store does not
// hold or holds with another hash or position fails, as does an empty copy.
func TestVerifyAnchors_FR_AUD_03(t *testing.T) {
	c := startCluster(t)
	d := c.newDBWith(t, func(o *Options) {
		o.Signer = newVectorSigner(t)
		o.Now = func() time.Time { return signerTime }
	})
	appendDenies(t, d, 3)
	first := checkpoint(t, d)
	appendDenies(t, d, 2)
	second := checkpoint(t, d)
	appendDenies(t, d, 1)
	line := func(id string) string {
		var s string
		if err := d.app.QueryRow(t.Context(), "SELECT event FROM audit_events WHERE id = $1", id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	run := func(copyText string) AnchorReport {
		t.Helper()
		ext, bad, err := ParseExternalCheckpoints(strings.NewReader(copyText))
		if err != nil {
			t.Fatal(err)
		}
		rep, err := d.store.VerifyAnchors(t.Context(), ext, bad)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	rep := run(line(first) + "\n" + line(second))
	if !rep.Valid || rep.Checked != 2 || rep.Anchored != 2 || rep.NewestAnchoredID != second || rep.Unanchored != 0 || !rep.Chain.Valid {
		t.Fatalf("complete copy: %+v", rep)
	}
	rep = run(line(first))
	if !rep.Valid || rep.NewestAnchoredID != first || rep.Unanchored != 1 {
		t.Fatalf("older copy: %+v, want valid with one unanchored checkpoint", rep)
	}

	ev := line(second)
	var stored string
	if err := d.app.QueryRow(t.Context(), "SELECT hash FROM audit_checkpoints WHERE event_id = $1", second).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		text   string
		reason string
	}{
		"other hash":     {strings.Replace(ev, stored, strings.Repeat("d", 64), 1), AnchorHashMismatch},
		"unknown":        {strings.Replace(ev, second, "0193a6f1-1000-7000-8000-0000000000ee", 1), AnchorMissing},
		"other position": {strings.Replace(ev, `"event_count":6`, `"event_count":7`, 1), AnchorCountMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.text == ev {
				t.Fatal("the test input was not changed")
			}
			rep := run(line(first) + "\n" + tc.text)
			if rep.Valid || len(rep.Mismatches) != 1 || rep.Mismatches[0].Reason != tc.reason || rep.Mismatches[0].Line != 2 {
				t.Fatalf("report %+v, want %s on line 2", rep, tc.reason)
			}
		})
	}
	if rep := run("nothing exported\n"); rep.Valid || rep.Checked != 0 || rep.Unanchored != 2 {
		t.Fatalf("empty copy: %+v, want invalid with both checkpoints unanchored", rep)
	}
	// A checkpoint line the parser cannot read fails the comparison.
	unreadable := strings.Replace(line(second), `"hash":"`, `"hash":"X`, 1)
	if rep := run(line(first) + "\n" + unreadable); rep.Valid || len(rep.Mismatches) != 1 || rep.Mismatches[0].Reason != AnchorUnreadable {
		t.Fatalf("unreadable checkpoint line: %+v", rep)
	}
	// The same checkpoint in upper case counts once.
	if rep := run(line(first) + "\n" + strings.Replace(line(first), first, strings.ToUpper(first), 1)); !rep.Valid || rep.Checked != 1 {
		t.Fatalf("upper-case duplicate: %+v", rep)
	}
}

// TestVerifyAnchorsRebuiltChain_FR_AUD_03 is the attack the comparison
// exists for (issue #279): the database owner deletes the chain, keeps the
// old checkpoint index rows and lets the control plane write a new chain
// with a fresh checkpoint. The copy's checkpoints are still indexed with
// their hashes, but their events are gone, which legitimate pruning never
// leaves behind, so the comparison fails.
func TestVerifyAnchorsRebuiltChain_FR_AUD_03(t *testing.T) {
	c := startCluster(t)
	d := c.newDBWith(t, func(o *Options) {
		o.Signer = newVectorSigner(t)
		o.Now = func() time.Time { return signerTime }
	})
	appendDenies(t, d, 3)
	first := checkpoint(t, d)
	appendDenies(t, d, 2)
	second := checkpoint(t, d)
	var copyText string
	for _, id := range []string{first, second} {
		var s string
		if err := d.app.QueryRow(t.Context(), "SELECT event FROM audit_events WHERE id = $1", id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		copyText += s + "\n"
	}
	d.ownerExec(t, "ALTER TABLE audit_events DISABLE TRIGGER USER")
	d.ownerExec(t, "DELETE FROM audit_events")
	d.ownerExec(t, "ALTER TABLE audit_events ENABLE TRIGGER USER")
	appendDenies(t, d, 4)
	checkpoint(t, d)

	ext, bad, err := ParseExternalCheckpoints(strings.NewReader(copyText))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := d.store.VerifyAnchors(t.Context(), ext, bad)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Valid || rep.Anchored != 0 || len(rep.Mismatches) != 2 ||
		rep.Mismatches[0].Reason != AnchorEventMissing || rep.Mismatches[1].Reason != AnchorEventMissing {
		t.Fatalf("rebuilt chain: %+v, want event_missing for both exported checkpoints", rep)
	}
}

// TestVerifyAnchorsAfterPruning_FR_AUD_03 checks that checkpoints removed
// by retention are reported as pruned, not as missing, and that the copy
// still anchors the chain through the pruning checkpoint (issue #279).
func TestVerifyAnchorsAfterPruning_FR_AUD_03(t *testing.T) {
	c := startCluster(t)
	d := c.newDBWith(t, func(o *Options) {
		o.Signer = newVectorSigner(t)
		o.Now = func() time.Time { return signerTime }
	})
	appendDenies(t, d, 5)
	cpA := checkpoint(t, d)
	appendDenies(t, d, 3)
	cpB := checkpoint(t, d)
	appendDenies(t, d, 2)
	var copyText string
	for _, id := range []string{cpA, cpB} {
		var s string
		if err := d.app.QueryRow(t.Context(), "SELECT event FROM audit_events WHERE id = $1", id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		copyText += s + "\n"
	}
	d.age(t, d.seqOf(t, cpB), 500)
	if res, err := d.store.Prune(t.Context()); err != nil || res.Checkpoint != cpB {
		t.Fatalf("prune: %+v %v", res, err)
	}
	ext, bad, err := ParseExternalCheckpoints(strings.NewReader(copyText))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := d.store.VerifyAnchors(t.Context(), ext, bad)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Valid || rep.Anchored != 1 || len(rep.Pruned) != 1 || rep.Pruned[0] != cpA || rep.NewestAnchoredID != cpB {
		t.Fatalf("after pruning: %+v, want cpA pruned and cpB anchored", rep)
	}
	// Without details (a truncated CEF copy) the time decides: the pruned
	// checkpoint is older than the pruning checkpoint.
	for i := range ext {
		ext[i].EventCount, ext[i].ThroughHash = 0, ""
		ext[i].Time = signerTime.Add(time.Duration(i) * time.Second)
	}
	// Both checkpoints share the store's fixed clock, so neither is
	// strictly older: the unproven one counts as missing (fail closed).
	rep, err = d.store.VerifyAnchors(t.Context(), ext, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Valid || len(rep.Mismatches) != 1 || rep.Mismatches[0].Reason != AnchorMissing {
		t.Fatalf("pruned checkpoint without details at the same time: %+v, want missing", rep)
	}
}

// TestVerifyAnchorsForgedPruningBase_FR_AUD_03 covers two attacks on the
// pruned classification (issue #279): after legitimate pruning, the
// database owner deletes the newest exported checkpoint and everything
// after it, then either inserts a fake index row that looks like a pruning
// base far in the future, or moves the real base row's time forward for a
// copy without details. The pruning base comes from the verified chain and
// a deleted checkpoint newer than an anchored one is never pruned, so both
// fail.
func TestVerifyAnchorsForgedPruningBase_FR_AUD_03(t *testing.T) {
	c := startCluster(t)
	setup := func(t *testing.T) (*testDB, []ExternalCheckpoint, string, string) {
		d := c.newDBWith(t, func(o *Options) {
			o.Signer = newVectorSigner(t)
			o.Now = func() time.Time { return signerTime }
		})
		var ids []string
		for _, n := range []int{5, 3, 2, 2} {
			appendDenies(t, d, n)
			ids = append(ids, checkpoint(t, d))
		}
		appendDenies(t, d, 2)
		var copyText string
		for _, id := range ids {
			var s string
			if err := d.app.QueryRow(t.Context(), "SELECT event FROM audit_events WHERE id = $1", id).Scan(&s); err != nil {
				t.Fatal(err)
			}
			copyText += s + "\n"
		}
		d.age(t, d.seqOf(t, ids[1]), 500)
		if res, err := d.store.Prune(t.Context()); err != nil || res.Checkpoint != ids[1] {
			t.Fatalf("prune: %+v %v", res, err)
		}
		ext, bad, err := ParseExternalCheckpoints(strings.NewReader(copyText))
		if err != nil || len(bad) != 0 {
			t.Fatal(err, bad)
		}
		// Honest state: the first checkpoint is pruned, the rest anchored.
		rep, err := d.store.VerifyAnchors(t.Context(), ext, nil)
		if err != nil || !rep.Valid || len(rep.Pruned) != 1 || rep.Pruned[0] != ids[0] || rep.Anchored != 3 {
			t.Fatalf("honest state: %+v %v", rep, err)
		}
		seqC := itoa64(d.seqOf(t, ids[2]))
		d.ownerExec(t, "DELETE FROM audit_events WHERE seq > "+seqC, "DELETE FROM audit_checkpoints WHERE event_seq > "+seqC)
		return d, ext, ids[1], ids[3]
	}
	check := func(t *testing.T, d *testDB, ext []ExternalCheckpoint, deleted string) {
		t.Helper()
		rep, err := d.store.VerifyAnchors(t.Context(), ext, nil)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Valid || len(rep.Mismatches) != 1 || rep.Mismatches[0].ID != deleted || rep.Mismatches[0].Reason != AnchorMissing {
			t.Fatalf("report %+v, want the deleted checkpoint %s missing", rep, deleted)
		}
	}

	t.Run("fake base row", func(t *testing.T) {
		d, ext, _, deleted := setup(t)
		var firstPrev string
		if err := d.app.QueryRow(t.Context(), "SELECT prev_hash FROM audit_events ORDER BY seq LIMIT 1").Scan(&firstPrev); err != nil {
			t.Fatal(err)
		}
		d.ownerExec(t, "INSERT INTO audit_checkpoints VALUES ('00000000-0000-7000-8000-000000000001', -5, '2100-01-01', "+
			"'00000000-0000-7000-8000-000000000002', -6, '"+firstPrev+"', 1000000000000, '"+strings.Repeat("e", 64)+"')")
		check(t, d, ext, deleted)
	})
	t.Run("base row time moved, copy without details", func(t *testing.T) {
		d, ext, base, deleted := setup(t)
		for i := range ext {
			ext[i].EventCount, ext[i].ThroughHash = 0, ""
			ext[i].Time = signerTime.Add(time.Duration(i) * time.Second)
		}
		d.ownerExec(t, "UPDATE audit_checkpoints SET time = '2100-01-01' WHERE event_id = '"+base+"'")
		rep, err := d.store.VerifyAnchors(t.Context(), ext, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range rep.Pruned {
			if id == deleted {
				t.Fatalf("deleted checkpoint reported pruned: %+v", rep)
			}
		}
		if rep.Valid {
			t.Fatalf("report %+v, want invalid", rep)
		}
	})
}
