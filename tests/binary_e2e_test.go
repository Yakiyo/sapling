//go:build e2e

// Package tests checks the finished program the way a student uses it: copied to
// an empty folder and started, with no Go, database, or other tool in reach.
//
//	go test -tags=e2e -v ./tests/...
//
// It builds the program first. To test one that is already built, such as a
// release download, put its absolute path in SAPLING_BIN.
package tests

import (
	"bytes"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	ssns = []string{"10211002", "10213352", "98993524", "32193525", "32111111", "43254314"}

	listening = regexp.MustCompile(`listening on (http://127\.0\.0\.1:\d+)`)
	csrfField = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
)

const newBobyHash = "c8168d45d28ce8b1ea8790c22eb88ad45c3fd4d8"

// install puts the program into an empty folder and returns its path.
func install(t *testing.T) string {
	t.Helper()
	name := "sapling"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := filepath.Join(t.TempDir(), name)

	source := os.Getenv("SAPLING_BIN")
	if source == "" {
		cmd := exec.Command("go", "build", "-o", bin, "..")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, out)
		}
		return bin
	}
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// command runs the program from its own folder with a nearly empty environment:
// no PATH, so it cannot depend on anything installed on this machine.
func command(bin string, args ...string) *exec.Cmd {
	cmd := exec.Command(bin, args...)
	cmd.Dir = filepath.Dir(bin)
	cmd.Env = []string{"SAPLING_PORT=0"} // any free port
	if root := os.Getenv("SYSTEMROOT"); root != "" {
		cmd.Env = append(cmd.Env, "SYSTEMROOT="+root) // Windows networking needs it
	}
	return cmd
}

func output(t *testing.T, bin string, args ...string) string {
	t.Helper()
	out, err := command(bin, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("sapling %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// start launches the server and returns its address and a function that stops it
// as Ctrl+C would.
func start(t *testing.T, bin string, args ...string) (addr string, stop func()) {
	t.Helper()
	cmd := command(bin, args...)
	prepareStop(cmd)
	log := &logBuffer{}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	stopped := false
	t.Cleanup(func() {
		if !stopped {
			_ = cmd.Process.Kill()
			<-exited
		}
	})

	deadline := time.After(30 * time.Second) // the first start hashes passwords
	for addr == "" {
		if m := listening.FindStringSubmatch(log.String()); m != nil {
			addr = m[1]
			break
		}
		select {
		case err := <-exited:
			stopped = true
			t.Fatalf("the server stopped by itself: %v\n%s", err, log)
		case <-deadline:
			t.Fatalf("the server did not start\n%s", log)
		case <-time.After(50 * time.Millisecond):
		}
	}

	return addr, func() {
		t.Helper()
		http.DefaultClient.CloseIdleConnections()
		if err := requestStop(cmd); err != nil {
			t.Fatalf("send interrupt: %v", err)
		}
		select {
		case err := <-exited:
			stopped = true
			if err != nil || !strings.Contains(log.String(), "Shutting down gracefully") {
				t.Errorf("unclean shutdown: %v\n%s", err, log)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("the server ignored the interrupt\n%s", log)
		}
	}
}

// student is a browser with its own cookies.
type student struct {
	t    *testing.T
	addr string
	c    *http.Client
}

func newStudent(t *testing.T, addr string) *student {
	jar, _ := cookiejar.New(nil) // the error is always nil
	return &student{t: t, addr: addr, c: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
}

func (s *student) read(resp *http.Response, err error) (int, string) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func (s *student) get(path string) (int, string) {
	s.t.Helper()
	return s.read(s.c.Get(s.addr + path))
}

// submit posts a form, taking the CSRF token from the page the form is on.
func (s *student) submit(formPage, action string, form url.Values) (int, string) {
	s.t.Helper()
	if _, body := s.get(formPage); form != nil {
		if m := csrfField.FindStringSubmatch(body); m != nil {
			form.Set("csrf_token", m[1])
		}
	}
	return s.read(s.c.PostForm(s.addr+action, form))
}

func (s *student) login(user, password string) (int, string) {
	s.t.Helper()
	return s.get("/unsafe_home.php?" + url.Values{"username": {user}, "Password": {password}}.Encode())
}

func (s *student) editNickname(nick string) {
	s.t.Helper()
	if status, _ := s.submit("/unsafe_edit_frontend.php", "/unsafe_edit_backend.php", url.Values{
		"NickName": {nick}, "Email": {""}, "Address": {""}, "PhoneNumber": {""}, "Password": {""},
	}); status != http.StatusOK {
		s.t.Errorf("saving nickname %q: status %d", nick, status)
	}
}

func (s *student) reset() {
	s.t.Helper()
	if status, body := s.submit("/", "/lab/reset", url.Values{}); status != http.StatusOK || !strings.Contains(body, "Database reset") {
		s.t.Fatalf("reset: status %d", status)
	}
}

func want(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Errorf("missing %q", p)
		}
	}
}

func TestBinary_SEEDLab(t *testing.T) {
	bin := install(t)
	if v := output(t, bin, "version"); !strings.HasPrefix(v, "sapling ") {
		t.Errorf("version prints %q", v)
	}

	// No arguments, as when double-clicking the file.
	addr, stop := start(t, bin)
	if _, err := os.Stat(filepath.Join(filepath.Dir(bin), "data", "sapling.db")); err != nil {
		t.Errorf("no database next to the program: %v", err)
	}

	t.Run("pages", func(t *testing.T) {
		s := newStudent(t, addr)
		for path, text := range map[string]string{
			"/": "Start the Exercises", "/exercises": "Task 3.3", "/exercises/task-2-1": "Show solution",
			"/static/css/style.css": ".topbar", "/static/js/app.js": "data-copy-code",
		} {
			status, body := s.get(path)
			if status != http.StatusOK {
				t.Errorf("GET %s: status %d", path, status)
			}
			want(t, body, text)
		}
	})
	t.Run("BinE2E-1", func(t *testing.T) {
		const query = "SELECT * FROM credential WHERE Name='Alice';"
		_, body := newStudent(t, addr).submit("/sql", "/sql", url.Values{"query": {query}})
		want(t, body, "1 row(s) returned", ssns[0], "20000")
		// The command line works while the server is running.
		want(t, output(t, bin, "sql", query), "Alice", ssns[0], "(1 row(s))")
	})
	t.Run("BinE2E-2.1", func(t *testing.T) {
		_, body := newStudent(t, addr).login("Admin'#", "wrong")
		want(t, body, append(ssns, "Welcome, Admin")...)
	})
	t.Run("BinE2E-2.2", func(t *testing.T) {
		curl, err := exec.LookPath("curl")
		if err != nil {
			t.Skip("curl is not installed")
		}
		out, err := exec.Command(curl, "-s", addr+"/unsafe_home.php?username=Admin%27%23&Password=").Output()
		if err != nil {
			t.Fatal(err)
		}
		want(t, string(out), append(ssns, "Welcome, Admin")...)
	})
	t.Run("BinE2E-2.3", func(t *testing.T) {
		status, body := newStudent(t, addr).login("Admin'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; #", "")
		if status != http.StatusBadRequest {
			t.Errorf("status %d, want 400", status)
		}
		want(t, body, "multi-statement")
		_, body = newStudent(t, addr).login("Alice", "seedalice")
		want(t, body, "$20000")
	})
	t.Run("BinE2E-3.1", func(t *testing.T) {
		s := newStudent(t, addr)
		s.login("Alice", "seedalice")
		s.editNickname("AliceNew', Salary=100000 WHERE Name='Alice' #")
		_, body := s.get("/unsafe_home.php")
		want(t, body, "$100000")
	})
	t.Run("BinE2E-3.2", func(t *testing.T) {
		s := newStudent(t, addr)
		s.login("Alice", "seedalice")
		s.editNickname("BobyPoor', Salary=1 WHERE Name='Boby' #")
		_, body := newStudent(t, addr).login("Boby", "seedboby")
		want(t, body, "Welcome, Boby", "$1<")
	})
	t.Run("BinE2E-3.3", func(t *testing.T) {
		for _, assignment := range []string{"SHA1('newboby123')", "'" + newBobyHash + "'"} {
			newStudent(t, addr).reset()
			s := newStudent(t, addr)
			s.login("Alice", "seedalice")
			s.editNickname("Hacked', Password=" + assignment + " WHERE Name='Boby' #")
			if status, _ := newStudent(t, addr).login("Boby", "seedboby"); status != http.StatusUnauthorized {
				t.Errorf("%s: the old password still works", assignment)
			}
			_, body := newStudent(t, addr).login("Boby", "newboby123")
			want(t, body, "Welcome, Boby")
		}
	})
	t.Run("BinE2E-4", func(t *testing.T) {
		const path = "/exercises/prepared-statement"
		_, body := newStudent(t, addr).submit(path, path, url.Values{
			"query": {"SELECT name FROM credential WHERE name = ? AND Password = ?"},
			"bind1": {"$input_uname"}, "bind2": {"$hashed_pwd"},
		})
		want(t, body, "Fixed.")
	})
	t.Run("BinE2E-QL", func(t *testing.T) {
		_, body := newStudent(t, addr).login("Admin'#", "")
		want(t, body, "SQL Query Inspector", "Executed SQL", "&#39;Admin&#39;--")
	})
	t.Run("secure app", func(t *testing.T) {
		status, body := newStudent(t, addr).submit("/secure/login", "/secure/login", url.Values{"username": {"Admin'#"}, "Password": {"x"}})
		if status != http.StatusUnauthorized {
			t.Errorf("status %d, want 401", status)
		}
		want(t, body, "Invalid username or password.")
		_, body = newStudent(t, addr).submit("/secure/login", "/secure/login", url.Values{"username": {"Admin"}, "Password": {"seedadmin"}})
		want(t, body, append(ssns, "Welcome, Admin")...)
	})
	t.Run("BinE2E-RST", func(t *testing.T) {
		s := newStudent(t, addr)
		s.submit("/sql", "/sql", url.Values{"query": {"DROP TABLE credential"}})
		s.reset()
		_, body := s.login("Admin", "seedadmin")
		want(t, body, append(ssns, "$20000", "$30000")...)
	})

	stop()

	// Changes survive a restart, and "sapling reset" undoes them.
	output(t, bin, "sql", "UPDATE credential SET Salary=7 WHERE Name='Alice'")
	want(t, output(t, bin, "sql", "SELECT Salary FROM credential WHERE Name='Alice'"), "7")
	output(t, bin, "reset")
	want(t, output(t, bin, "sql", "SELECT Salary FROM credential WHERE Name='Alice'"), "20000")
}

func TestBinary_Safety(t *testing.T) {
	bin := install(t)

	if out, err := command(bin, "serve", "--host", "0.0.0.0").CombinedOutput(); err == nil || !strings.Contains(string(out), "refusing to bind") {
		t.Errorf("--host 0.0.0.0 must be refused: %v\n%s", err, out)
	}

	addr, stop := start(t, bin, "--secure-only")
	s := newStudent(t, addr)
	for _, path := range []string{"/index.html", "/unsafe_home.php", "/vuln/login", "/sql", "/exercises/prepared-statement"} {
		if status, _ := s.get(path); status != http.StatusNotFound {
			t.Errorf("--secure-only: GET %s returned %d", path, status)
		}
	}
	_, body := s.submit("/secure/login", "/secure/login", url.Values{"username": {"Alice"}, "Password": {"seedalice"}})
	want(t, body, "Welcome, Alice")
	stop()
}
