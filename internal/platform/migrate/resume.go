package migrate

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Resuming an interrupted concurrent index build (issue #130, NFR-OPS-01,
// ADR-0073).
//
// CREATE INDEX CONCURRENTLY commits in several steps. When the session ends
// part way (the pod is killed, the statement is cancelled, the connection
// drops), PostgreSQL leaves an INVALID index of that name behind; when it
// ends after the last step but before the bookkeeping row is written, the
// index is valid and the migration is not recorded. Either way running the
// file again fails with "relation already exists" (or, with IF NOT EXISTS,
// silently records an INVALID index). Before running a no-transaction
// migration whose statements are all named CREATE INDEX CONCURRENTLY
// statements, the runner therefore looks for an existing relation of each
// name in the schema of the indexed table:
//
//   - none: the statement runs;
//   - an INVALID index on the same table: it is dropped concurrently and the
//     statement runs again;
//   - a valid index on the same table: the statement is skipped, and the
//     migration is recorded once every statement is done;
//   - anything else (a table or sequence of that name, an index on another
//     table): the runner stops with ErrIndexConflict and says what to do.

// ErrIndexConflict reports a relation that blocks a concurrent index
// migration and that the runner does not remove on its own.
var ErrIndexConflict = errors.New("migrate: existing relation blocks a concurrent index migration")

// indexStmt is one CREATE INDEX CONCURRENTLY statement of a migration.
type indexStmt struct {
	SQL string
	// Name is the index name as written (an SQL identifier, maybe quoted).
	Name string
	// Table is the indexed table as written (maybe schema-qualified).
	Table string
}

// maxIdentLen is PostgreSQL's identifier limit in bytes (NAMEDATALEN - 1).
const maxIdentLen = 63

const ident = `(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`

var (
	createIndexRe = regexp.MustCompile(`(?is)^CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+` +
		`(?:IF\s+NOT\s+EXISTS\s+)?(` + ident + `)\s+ON\s+(?:ONLY\s+)?(` + ident + `(?:\s*\.\s*` + ident + `)?)[\s(]`)
	concurrentIndexRe = regexp.MustCompile(`(?is)^CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b`)
	anyIndexRe        = regexp.MustCompile(`(?is)\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b`)
)

// splitStatements removes comments from sql and splits it at semicolons,
// honouring single- and double-quoted strings. ok is false when the text
// uses dollar quoting or an unterminated quote or comment, which this small
// scanner does not follow.
func splitStatements(sql string) (stmts []string, ok bool) {
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			stmts = append(stmts, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		switch {
		case c == '-' && i+1 < len(sql) && sql[i+1] == '-':
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			cur.WriteByte('\n')
		case c == '/' && i+1 < len(sql) && sql[i+1] == '*':
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 {
				return nil, false
			}
			i += end + 3
			cur.WriteByte(' ')
		case c == '\'' || c == '"':
			end := i + 1
			for {
				if end >= len(sql) {
					return nil, false
				}
				if sql[end] == c {
					if end+1 < len(sql) && sql[end+1] == c {
						end += 2
						continue
					}
					break
				}
				end++
			}
			cur.WriteString(sql[i : end+1])
			i = end
		case c == '$':
			return nil, false
		case c == ';':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return stmts, true
}

// indexStatements returns the statements of a no-transaction migration when
// every one of them is a named CREATE INDEX CONCURRENTLY, so that the runner
// can resume it. Otherwise it returns nil and the migration runs as written.
func indexStatements(sql string) []indexStmt {
	stmts, ok := splitStatements(sql)
	if !ok || len(stmts) == 0 {
		return nil
	}
	out := make([]indexStmt, 0, len(stmts))
	for _, s := range stmts {
		m := createIndexRe.FindStringSubmatch(s + " ")
		if m == nil {
			return nil
		}
		out = append(out, indexStmt{SQL: s, Name: m[1], Table: m[2]})
	}
	return out
}

// checkIndexNames reports a CREATE INDEX CONCURRENTLY statement that the
// runner could not resume, so Load refuses it before it reaches a database:
// the index must be named and the file must contain only such statements.
func checkIndexNames(sql string) error {
	stmts, ok := splitStatements(sql)
	if !ok {
		if anyIndexRe.MatchString(sql) {
			return errors.New("a file with CREATE INDEX CONCURRENTLY must not use dollar quoting or an unterminated quote or comment")
		}
		return nil
	}
	anyIndex := false
	for _, s := range stmts {
		if concurrentIndexRe.MatchString(s) {
			anyIndex = true
			m := createIndexRe.FindStringSubmatch(s + " ")
			if m == nil {
				return errors.New("CREATE INDEX CONCURRENTLY must name its index, so an interrupted build can be resumed")
			}
			// PostgreSQL truncates longer names, and the runner would then
			// look for a name that does not exist.
			if n := unquoteIdent(m[1]); len(n) > maxIdentLen {
				return fmt.Errorf("index name %s is %d bytes, PostgreSQL allows %d", m[1], len(n), maxIdentLen)
			}
		}
	}
	if anyIndex && indexStatements(sql) == nil {
		return errors.New("a file with CREATE INDEX CONCURRENTLY must contain only such statements, so an interrupted build can be resumed")
	}
	return nil
}

// unquoteIdent folds an SQL identifier the way PostgreSQL does: quoted
// identifiers keep their case, unquoted ones are lowercased.
func unquoteIdent(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strings.ReplaceAll(s[1:len(s)-1], `""`, `"`)
	}
	return strings.ToLower(s)
}

// existingIndex describes a relation that carries the name of an index a
// migration creates.
type existingIndex struct {
	schema, name string
	relkind      string
	sameTable    bool
	valid        bool
	table        string
}

// lookupIndex finds the relation named like st's index in the schema of
// st's table. It returns nil when there is none, or when the table does not
// resolve (the statement then fails with PostgreSQL's own error).
func lookupIndex(ctx context.Context, conn *pgx.Conn, st indexStmt) (*existingIndex, error) {
	const q = `
SELECT n.nspname, c.relname, c.relkind::text,
       coalesce(i.indrelid = t.oid, false),
       coalesce(i.indisvalid AND i.indisready AND i.indislive, false),
       CASE WHEN it.oid IS NULL THEN '' ELSE format('%I.%I', tn.nspname, it.relname) END
FROM pg_class t
JOIN pg_class c ON c.relnamespace = t.relnamespace AND c.relname = $2
JOIN pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_index i ON i.indexrelid = c.oid
LEFT JOIN pg_class it ON it.oid = i.indrelid
LEFT JOIN pg_namespace tn ON tn.oid = it.relnamespace
WHERE t.oid = to_regclass($1)`
	var e existingIndex
	err := conn.QueryRow(ctx, q, st.Table, unquoteIdent(st.Name)).Scan(&e.schema, &e.name, &e.relkind, &e.sameTable, &e.valid, &e.table)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// applyIndexes runs the CREATE INDEX CONCURRENTLY statements of m one at a
// time, resuming an earlier interrupted run as described above.
func (r *Runner) applyIndexes(ctx context.Context, conn *pgx.Conn, m Migration, stmts []indexStmt) error {
	log := r.logger()
	for _, st := range stmts {
		e, err := lookupIndex(ctx, conn, st)
		if err != nil {
			return fmt.Errorf("migrate: %04d %s: look up index %s: %w", m.Seq, m.Path(), st.Name, err)
		}
		if e != nil {
			qualified := pgx.Identifier{e.schema, e.name}.Sanitize()
			switch {
			case (e.relkind != "i" && e.relkind != "I") || !e.sameTable:
				what := "a relation of kind " + e.relkind
				if e.relkind == "i" || e.relkind == "I" {
					what = "an index on " + e.table
				}
				return fmt.Errorf("%w: %04d %s creates index %s on %s, but %s already exists as %s. "+
					"This is not a leftover of an interrupted build, so the control plane does not remove it. "+
					"Rename or drop %s with the migration role (see docs/operations/upgrade.md, \"Interrupted migrations\"); "+
					"the chart's migrate init container retries with back-off, or delete the control plane pod to retry at once",
					ErrIndexConflict, m.Seq, m.Path(), st.Name, st.Table, qualified, what, qualified)
			case e.valid:
				log.WarnContext(ctx, "index of an interrupted migration already exists and is valid; keeping it",
					"seq", m.Seq, "file", m.Path(), "index", qualified)
				continue
			default:
				log.WarnContext(ctx, "dropping INVALID index left by an interrupted migration; building it again",
					"seq", m.Seq, "file", m.Path(), "index", qualified)
				if _, err := conn.Exec(ctx, "DROP INDEX CONCURRENTLY IF EXISTS "+qualified); err != nil {
					return fmt.Errorf("migrate: %04d %s: drop INVALID index %s: %w", m.Seq, m.Path(), qualified, err)
				}
			}
		}
		if _, err := conn.Exec(ctx, st.SQL); err != nil {
			return fmt.Errorf("migrate: %04d %s: %w (the next start resumes the index build; see docs/operations/upgrade.md, \"Interrupted migrations\")", m.Seq, m.Path(), err)
		}
	}
	return nil
}
