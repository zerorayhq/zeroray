package migrate

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

const header = "<!-- migrations:begin -->\n| Seq | Workstream | File | Description |\n| --- | --- | --- | --- |\n"
const footer = "<!-- migrations:end -->\n"

func seq(rows ...string) string {
	return "# Sequence\n\nprose | with pipes |\n\n" + header + strings.Join(rows, "\n") + "\n" + footer + "\ntrailing text\n"
}

func TestParseSequence(t *testing.T) {
	entries, err := ParseSequence([]byte(seq(
		"| 0001 | ws0 | 0001_init.sql | Baseline |",
		"| 0002 | ws1 | 0002_applications.sql | Applications table |",
	)))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[1].Path() != "ws1/0002_applications.sql" || entries[1].Description != "Applications table" {
		t.Fatalf("got %+v", entries)
	}
	if e, err := ParseSequence([]byte(seq())); err != nil || len(e) != 0 {
		t.Fatalf("empty table: %v %v", e, err)
	}
}

func TestParseSequenceErrors(t *testing.T) {
	cases := map[string]string{
		"no marker":       "| Seq | Workstream | File | Description |\n",
		"no end":          header + "| 0001 | ws0 | 0001_a.sql | x |\n",
		"bad header":      strings.Replace(seq(), "| Seq |", "| Num |", 1),
		"gap":             seq("| 0001 | ws0 | 0001_a.sql | x |", "| 0003 | ws1 | 0003_b.sql | y |"),
		"duplicate":       seq("| 0001 | ws0 | 0001_a.sql | x |", "| 0001 | ws1 | 0001_b.sql | y |"),
		"not from one":    seq("| 0002 | ws0 | 0002_a.sql | x |"),
		"short number":    seq("| 1 | ws0 | 0001_a.sql | x |"),
		"bad workstream":  seq("| 0001 | core | 0001_a.sql | x |"),
		"prefix mismatch": seq("| 0001 | ws0 | 0002_a.sql | x |"),
		"uppercase file":  seq("| 0001 | ws0 | 0001_Init.sql | x |"),
		"no description":  seq("| 0001 | ws0 | 0001_a.sql |  |"),
		"three columns":   seq("| 0001 | ws0 | 0001_a.sql |"),
		"not a row":       seq("0001 ws0 0001_a.sql x"),
		"second begin":    seq() + header + footer,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseSequence([]byte(in)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestLoad(t *testing.T) {
	fsys := fstest.MapFS{
		"SEQUENCE.md":       {Data: []byte(seq("| 0001 | ws0 | 0001_a.sql | x |", "| 0002 | ws3 | 0002_b.sql | y |"))},
		"ws0/0001_a.sql":    {Data: []byte("CREATE TABLE a (id int);\n")},
		"ws3/0002_b.sql":    {Data: []byte(NoTransactionMarker + "\nCREATE INDEX CONCURRENTLY b ON a (id);\n")},
		"ws0/README.md":     {Data: []byte("not a migration")},
		"ws3/notes/x.txt":   {Data: []byte("ignored")},
		"ws0/0001_a.sql.bk": {Data: []byte("ignored")},
	}
	migs, err := Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if len(migs) != 2 || migs[0].NoTx || !migs[1].NoTx || len(migs[0].Checksum) != 64 {
		t.Fatalf("got %+v", migs)
	}

	unlisted := fstest.MapFS{
		"SEQUENCE.md":    fsys["SEQUENCE.md"],
		"ws0/0001_a.sql": fsys["ws0/0001_a.sql"],
		"ws3/0002_b.sql": fsys["ws3/0002_b.sql"],
		"ws9/0003_c.sql": {Data: []byte("SELECT 1;")},
	}
	if _, err := Load(unlisted); err == nil || !strings.Contains(err.Error(), "ws9/0003_c.sql") {
		t.Fatalf("unlisted file not reported: %v", err)
	}
	missing := fstest.MapFS{"SEQUENCE.md": fsys["SEQUENCE.md"], "ws0/0001_a.sql": fsys["ws0/0001_a.sql"]}
	if _, err := Load(missing); err == nil {
		t.Fatal("missing file accepted")
	}
	empty := fstest.MapFS{"SEQUENCE.md": {Data: []byte(seq("| 0001 | ws0 | 0001_a.sql | x |"))}, "ws0/0001_a.sql": {Data: []byte(" \n")}}
	if _, err := Load(empty); err == nil {
		t.Fatal("empty file accepted")
	}
}

// TestRepositoryMigrationsLoad covers NFR-OPS-01: the migrations committed in
// db/migrations parse and are complete, so the control plane can apply them.
func TestRepositoryMigrationsLoad(t *testing.T) {
	migs, err := Load(os.DirFS("../../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if len(migs) == 0 || migs[0].Path() != "ws0/0001_init.sql" {
		t.Fatalf("unexpected first migration: %+v", migs)
	}
}
