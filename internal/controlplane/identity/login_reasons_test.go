package identity

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"

	platformmetrics "github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// TestLoginFailureReasonsNamed_FR_MON_05 guards
// zeroray_controlplane_login_failures_total: every reason that
// completeLogin passes to fail or failWith, or sets directly, is one of
// the reasons observability.md section 3.4 names, so no failure is
// counted as other by mistake (ADR-0077). "idp_error:<code>" counts as
// idp_error.
func TestLoginFailureReasonsNamed_FR_MON_05(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "login.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "completeLogin" {
			fn = fd
		}
	}
	if fn == nil {
		t.Fatal("completeLogin not found in login.go")
	}
	literal := func(e ast.Expr) (string, bool) {
		if b, ok := e.(*ast.BinaryExpr); ok && b.Op == token.ADD {
			e = b.X // "idp_error:" + code
		}
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(lit.Value)
		if err != nil {
			return "", false
		}
		if strings.HasPrefix(v, "idp_error:") {
			v = "idp_error"
		}
		return v, true
	}
	var found []string
	check := func(e ast.Expr, where token.Pos) {
		v, ok := literal(e)
		if !ok {
			if id, isIdent := e.(*ast.Ident); isIdent && id.Name == "reason" {
				return // the parameter of failWith itself
			}
			t.Errorf("%s: reason is not a string literal", fset.Position(where))
			return
		}
		found = append(found, v)
		if !slices.Contains(platformmetrics.LoginFailureReasons, v) {
			t.Errorf("%s: login failure reason %q is not named in observability.md section 3.4 (metrics.LoginFailureReasons)", fset.Position(where), v)
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			id, ok := n.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			switch {
			case id.Name == "fail" && len(n.Args) == 3:
				check(n.Args[1], n.Pos())
			case id.Name == "failWith" && len(n.Args) == 4:
				check(n.Args[2], n.Pos())
			}
		case *ast.AssignStmt:
			if len(n.Lhs) == 1 && len(n.Rhs) == 1 {
				if id, ok := n.Lhs[0].(*ast.Ident); ok && id.Name == "failed" {
					if v, ok := literal(n.Rhs[0]); ok && v == "" {
						return true // the initial value
					}
					check(n.Rhs[0], n.Pos())
				}
			}
		}
		return true
	})
	for _, want := range []string{"invalid_state", "idp_error", "rate_limited", "no_admin_role", "reauthentication_failed"} {
		if !slices.Contains(found, want) {
			t.Errorf("guard found no %q in completeLogin (found %v); the parser no longer matches the code", want, found)
		}
	}
}
