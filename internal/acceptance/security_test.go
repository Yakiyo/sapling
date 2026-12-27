package acceptance

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Yakiyo/sapling/internal/auth"
	"github.com/Yakiyo/sapling/internal/db"
)

// queryArg gives the position of the SQL text in each database/sql method.
var queryArg = map[string]int{
	"Exec": 0, "Query": 0, "QueryRow": 0, "Prepare": 0,
	"ExecContext": 1, "QueryContext": 1, "QueryRowContext": 1, "PrepareContext": 1,
}

// Every SQL statement in internal/secure must be a constant, so no user input
// can become part of it, and the package must not use any vulnerable code.
func TestAudit_SecureSQLIsConstant(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "secure", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			if strings.Contains(imp.Path.Value, "internal/vuln") || strings.Contains(imp.Path.Value, "internal/db") {
				t.Errorf("%s imports %s", file, imp.Path.Value)
			}
		}

		constants, variables := map[string]bool{}, map[string]bool{}
		ast.Inspect(parsed, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.GenDecl:
				for _, spec := range n.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok {
						for _, name := range v.Names {
							constants[name.Name] = constants[name.Name] || n.Tok == token.CONST
							variables[name.Name] = variables[name.Name] || n.Tok == token.VAR
						}
					}
				}
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						variables[id.Name] = true
					}
				}
			case *ast.Field:
				for _, name := range n.Names {
					variables[name.Name] = true
				}
			}
			return true
		})
		ast.Inspect(parsed, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			arg, ok := queryArg[sel.Sel.Name]
			if !ok || len(call.Args) <= arg {
				return true
			}
			calls++
			id, ok := call.Args[arg].(*ast.Ident)
			if !ok || !constants[id.Name] || variables[id.Name] {
				t.Errorf("%s: the SQL passed to %s is not a constant", fset.Position(call.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
	if calls == 0 {
		t.Error("found no SQL calls; the audit is looking in the wrong place")
	}
}

func TestAudit_SecurePagesNeedTheirOwnLogin(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	before := l.snapshot()

	// Admin of the vulnerable app, reusing that session ID for the secure app too.
	b := l.browser()
	b.vulnLogin(payloadAdminLogin, "")
	sid := b.cookie(auth.VulnCookieName)
	if sid == "" {
		t.Fatal("no vulnerable session to test with")
	}
	for _, path := range []string{"/secure/home", "/secure/profile/edit"} {
		req, err := http.NewRequest(http.MethodGet, l.url+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: auth.SecureCookieName, Value: sid})
		p := b.read(b.c.Do(req))
		if p.path != "/secure/login" {
			t.Errorf("a vulnerable session opens %s", path)
		}
		wantNoRecords(t, p.body)
	}
	for _, path := range []string{"/secure/profile/edit", "/secure/profile/password"} {
		if p := b.post(path, profileForm("x")); p.path != "/secure/login" {
			t.Errorf("POST %s works without a secure login: status %d at %s", path, p.status, p.path)
		}
	}
	l.wantChanged(before)

	// An ordinary employee sees only their own record.
	alice := l.browser()
	p := alice.secureLogin("Alice", "seedalice")
	wantContains(t, p.body, aliceSSN)
	if strings.Contains(p.body, bobySSN) || strings.Contains(p.body, adminSSN) {
		t.Error("Alice sees other employees in the secure app")
	}
}

func TestAudit_ResponseHeaders(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	b := l.browser()
	b.secureLogin("Alice", "seedalice")
	for _, path := range []string{"/", "/index.html", "/secure/login", "/secure/home", "/static/js/app.js", "/nope"} {
		h := b.get(path).header
		if h.Get("X-Frame-Options") != "DENY" || !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") || h.Get("Referrer-Policy") != "same-origin" {
			t.Errorf("%s is missing security headers: %v", path, h)
		}
	}
	// Otherwise the Back button shows the records again after logging out.
	for _, path := range []string{"/secure/home", "/secure/profile/edit"} {
		if cc := b.get(path).header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s has Cache-Control %q, want no-store", path, cc)
		}
	}
}

// Passwords and hashes must never appear in the secure app, inspector included.
func TestAudit_SecureAppHidesPasswords(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	b := l.browser()
	pages := []page{b.secureLogin("Admin", "wrong-guess-1"), b.secureLogin("Admin", "seedadmin")}
	for _, path := range []string{"/secure/home", "/secure/profile/edit"} {
		pages = append(pages, b.get(path))
	}
	for i, p := range pages {
		if i > 0 && strings.Contains(p.body, "seedadmin") { // the login page lists the sample accounts
			t.Errorf("%s shows the password just used", p.path)
		}
		for _, secret := range []string{"wrong-guess-1", db.SHA1Hex("seedadmin"), "$2a$"} {
			if strings.Contains(p.body, secret) {
				t.Errorf("%s shows %q", p.path, secret)
			}
		}
	}
	wantContains(t, pages[1].body, "[REDACTED]", adminSSN)
}

// The fixtures are SEED's fictional people. Contact details stay blank, and SSNs
// are 8 digits, one short of a real one.
func TestAudit_NoRealPersonalData(t *testing.T) {
	ssn := regexp.MustCompile(`^\d{8}$`)
	for _, f := range db.CanonicalFixtures() {
		if !ssn.MatchString(f.SSN) || f.Email != "" || f.PhoneNumber != "" || f.Address != "" {
			t.Errorf("%s has personal data that is not in the SEED file: %+v", f.Name, f)
		}
	}
}
