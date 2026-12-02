// Package reqtrace maps requirement IDs (FR-*, NFR-*) to the automated tests
// that name them. It is the tooling base for NFR-QA-01: every requirement
// marked M or V1 must be covered by at least one automated test that names
// its ID. WS13 builds the traceability report on top of it.
//
// A Go test names a requirement when the ID appears in the test function's
// name (with underscores, for example TestGrant_FR_CON_04), in its doc
// comment, or in a string literal inside the function body (for example a
// t.Run subtest name). A test that mentions IDs only as data opts out with a
// //reqtrace:ignore directive in its doc comment.
//
// ScanTypeScript does the same for TypeScript tests (*.test.ts, *.spec.ts
// and their .tsx forms, as run by Vitest and Playwright). A test names a
// requirement when the ID appears in the title of a test(...) or it(...)
// call, in the comment lines directly above it, in its body (the lines
// indented deeper than the call), or in the title or comment of an
// enclosing describe block. Skipped and fixme tests and describe blocks do
// not count, and a comment line "// reqtrace:ignore" above a test or
// describe opts it out. The scan is line based: titles must be plain string
// literals on the line that opens the call, so test.each(...), interpolated
// and wrapped titles are not recognized (their IDs are not credited to any
// test). Scan stays Go only because the traceability report (WS13) maps its
// entries to go test results.
package reqtrace

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// idPattern matches requirement IDs such as FR-CON-04 or NFR-SEC-01, also
// written with underscores as in Go identifiers. Go's \b treats '_' as a
// word character, so the boundaries are spelled out explicitly.
var idPattern = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(N?FR)[-_]([A-Z]+)[-_](\d{2})(?:$|[^0-9])`)

// Test identifies one automated test.
type Test struct {
	File string `json:"file"`
	Name string `json:"name"`
	Line int    `json:"line"`
}

// Report maps requirement IDs to the tests that name them.
type Report map[string][]Test

// IDsIn returns the normalized requirement IDs found in s, sorted and unique.
func IDsIn(s string) []string {
	seen := map[string]bool{}
	// Matches consume one boundary character, so scan overlapping windows.
	for i := 0; i < len(s); {
		loc := idPattern.FindStringSubmatchIndex(s[i:])
		if loc == nil {
			break
		}
		m := s[i:]
		seen[m[loc[2]:loc[3]]+"-"+m[loc[4]:loc[5]]+"-"+m[loc[6]:loc[7]]] = true
		i += loc[7]
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Scan walks root and collects requirement IDs from Go test functions.
// Directories named vendor, node_modules, testdata or starting with a dot
// are skipped.
func Scan(root string) (Report, error) {
	r := Report{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			n := d.Name()
			if path != root && (n == "vendor" || n == "node_modules" || n == "testdata" || strings.HasPrefix(n, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path) //nolint:gosec // path comes from walking the tree the caller asked to scan
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !isTestName(fn.Name.Name) || ignored(fn) {
				continue
			}
			var text strings.Builder
			text.WriteString(fn.Name.Name)
			text.WriteByte('\n')
			if fn.Doc != nil {
				text.WriteString(fn.Doc.Text())
			}
			if fn.Body != nil {
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil {
							text.WriteString(s)
							text.WriteByte('\n')
						}
					}
					return true
				})
			}
			t := Test{File: filepath.ToSlash(rel), Name: fn.Name.Name, Line: fset.Position(fn.Pos()).Line}
			for _, id := range IDsIn(text.String()) {
				r[id] = append(r[id], t)
			}
		}
		return nil
	})
	return r, err
}

// ignored reports whether the test opts out with a //reqtrace:ignore
// directive, for tests that mention IDs only as data.
func ignored(fn *ast.FuncDecl) bool {
	if fn.Doc == nil {
		return false
	}
	for _, c := range fn.Doc.List {
		if strings.TrimSpace(c.Text) == "//reqtrace:ignore" {
			return true
		}
	}
	return false
}

func isTestName(name string) bool {
	for _, p := range []string{"Test", "Fuzz", "Example"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// Missing returns the IDs in required that have no test in r, sorted.
func (r Report) Missing(required []string) []string {
	var out []string
	for _, id := range required {
		if len(r[id]) == 0 {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// ScanTypeScript walks root like Scan and collects requirement IDs from
// TypeScript test files (see the package documentation).
func ScanTypeScript(root string) (Report, error) {
	r := Report{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			n := d.Name()
			if path != root && (n == "vendor" || n == "node_modules" || n == "testdata" || strings.HasPrefix(n, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !isTSTest(path) {
			return nil
		}
		return scanTS(root, path, r)
	})
	return r, err
}

// Merge adds the tests of o to r.
func (r Report) Merge(o Report) {
	for id, tests := range o {
		r[id] = append(r[id], tests...)
	}
}

// isTSTest reports whether path is a TypeScript test file.
func isTSTest(path string) bool {
	for _, suffix := range []string{".test.ts", ".spec.ts", ".test.tsx", ".spec.tsx"} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

// A quoted title in single, double or back quotes (no interpolation).
const tsTitle = `\(\s*(?:'([^']*)'|"([^"]*)"|` + "`([^`$]*)`" + `)`

var (
	tsTestPattern     = regexp.MustCompile(`^(\s*)(?:test|it)(?:\.(?:only|slow))?` + tsTitle)
	tsSkipPattern     = regexp.MustCompile(`^\s*(?:test|it)\.(?:skip|fixme|fail|todo)` + tsTitle)
	tsDescribePattern = regexp.MustCompile(`^(\s*)(?:test\.)?describe(?:\.(\w+))?` + tsTitle)
)

// tsBlock is an enclosing describe block.
type tsBlock struct {
	indent int
	text   string
	ignore bool
}

// tsTest is a test whose body is still being collected. The body runs from
// line from up to the first non-blank line indented no deeper than the call
// (its closing line, a hook, a helper or the next test).
type tsTest struct {
	test   Test
	text   strings.Builder
	from   int
	indent int
}

// scanTS adds the TypeScript tests in path to r. It works on lines rather
// than a full parse: test frameworks' titles are plain string literals on
// the line that opens the call.
func scanTS(root, path string, r Report) error {
	src, err := os.ReadFile(path) //nolint:gosec // path comes from walking the tree the caller asked to scan
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}
	rel = filepath.ToSlash(rel)
	lines := strings.Split(string(src), "\n")
	var blocks []tsBlock
	var cur *tsTest
	flush := func(end int) {
		if cur == nil {
			return
		}
		if end > cur.from {
			cur.text.WriteString(strings.Join(lines[cur.from:end], "\n"))
		}
		for _, id := range IDsIn(cur.text.String()) {
			r[id] = append(r[id], cur.test)
		}
		cur = nil
	}
	for i, line := range lines {
		d := tsDescribePattern.FindStringSubmatch(line)
		t := tsTestPattern.FindStringSubmatch(line)
		skip := tsSkipPattern.MatchString(line)
		if d == nil && t == nil && !skip {
			if cur != nil && strings.TrimSpace(line) != "" && indentOf(line) <= cur.indent {
				flush(i)
			}
			continue
		}
		commentStart := commentStartAbove(lines, i)
		flush(commentStart)
		comment := strings.Join(lines[commentStart:i], "\n") + "\n"
		ignore := strings.Contains(comment, "reqtrace:ignore")
		switch {
		case d != nil:
			indent := len(d[1])
			blocks = popBlocks(blocks, indent)
			skipped := d[2] == "skip" || d[2] == "fixme"
			blocks = append(blocks, tsBlock{indent: indent, text: describeTitle(d) + "\n" + comment, ignore: ignore || skipped})
		case t != nil:
			indent := len(t[1])
			blocks = popBlocks(blocks, indent)
			if ignore || blocksIgnored(blocks) {
				continue
			}
			cur = &tsTest{test: Test{File: rel, Name: title(t), Line: i + 1}, from: i + 1, indent: indent}
			for _, b := range blocks {
				cur.text.WriteString(b.text)
				cur.text.WriteByte('\n')
			}
			cur.text.WriteString(comment)
			cur.text.WriteString(line)
			cur.text.WriteByte('\n')
		}
	}
	flush(len(lines))
	return nil
}

// title returns the matched test title from one of the three quote groups.
func title(m []string) string {
	return m[2] + m[3] + m[4]
}

// describeTitle is title for tsDescribePattern, which has a modifier group.
func describeTitle(m []string) string {
	return m[3] + m[4] + m[5]
}

// indentOf returns the number of leading spaces and tabs of line.
func indentOf(line string) int {
	return len(line) - len(strings.TrimLeft(line, " \t"))
}

// commentStartAbove returns the index of the first comment line of the
// block directly above line i, or i when there is none.
func commentStartAbove(lines []string, i int) int {
	start := i
	for start > 0 {
		l := strings.TrimSpace(lines[start-1])
		if !strings.HasPrefix(l, "//") && !strings.HasPrefix(l, "/*") && !strings.HasPrefix(l, "*") {
			break
		}
		start--
	}
	return start
}

// popBlocks drops the describe blocks a line at indent is no longer inside.
func popBlocks(blocks []tsBlock, indent int) []tsBlock {
	for len(blocks) > 0 && blocks[len(blocks)-1].indent >= indent {
		blocks = blocks[:len(blocks)-1]
	}
	return blocks
}

func blocksIgnored(blocks []tsBlock) bool {
	for _, b := range blocks {
		if b.ignore {
			return true
		}
	}
	return false
}
