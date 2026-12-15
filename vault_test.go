package main

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type fixture struct {
	*vault
	t     *testing.T
	sec   int64
	proof string
}

func fresh(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	v, err := openVault(filepath.Join(root, "data"), filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{vault: v, t: t, sec: 1800000000}
	f.now = f.clock
	t.Cleanup(func() { f.lock.Close() })
	b, err := os.ReadFile(filepath.Join(v.keys, "setup.txt"))
	if err != nil {
		t.Fatal(err)
	}
	f.proof = strings.TrimSpace(string(b))
	return f
}
func (f *fixture) clock() time.Time { return time.Unix(f.sec, 0) }
func (f *fixture) restart() {
	f.lock.Close()
	v, err := openVault(f.data, f.keys)
	if err != nil {
		f.t.Fatal(err)
	}
	f.vault = v
	v.now = f.clock
}
func (f *fixture) must(q request) object {
	f.t.Helper()
	out, err := f.run(q)
	if err != nil {
		f.t.Fatalf("%s: %v", q.Op, err)
	}
	return out
}
func (f *fixture) expect(q request, want error) {
	f.t.Helper()
	if _, err := f.run(q); !errors.Is(err, want) {
		f.t.Fatalf("%s: got %v, want %v", q.Op, err, want)
	}
}
func (f *fixture) current() string { return otp(f.s.Secret, f.sec/30) }
func (f *fixture) next() string    { f.sec += 30; return f.current() }
func (f *fixture) do(q request) object {
	f.t.Helper()
	q.Code = f.next()
	return f.must(q)
}
func (f *fixture) bind(proof string) string {
	f.t.Helper()
	a := f.must(request{Op: "begin", Proof: proof})
	sec, err := base32.StdEncoding.DecodeString(a["secret"].(string))
	if err != nil || len(sec) != 20 || a["qr"] == "" {
		f.t.Fatal("invalid pairing response")
	}
	f.must(request{Op: "confirm", ID: a["id"].(string), Code: otp(sec, f.sec/30)})
	return a["recovery"].(string)
}
func bound(t *testing.T) *fixture { f := fresh(t); f.bind(f.proof); return f }

var sample = record{"Example-test", "https://example.test", "test-user", "FAKE-only,\"x", "note\n第二行"}

func TestRFC6238(t *testing.T) {
	// Published RFC test vector, truncated to six digits.
	if otp([]byte("12345678901234567890"), 59/30) != "287082" {
		t.Fatal("RFC vector")
	}
}
func TestPairRebindAndReplay(t *testing.T) {
	f := fresh(t)
	f.expect(request{Op: "list", Code: "000000"}, errDenied)
	f.expect(request{Op: "begin", Proof: "bad"}, errDenied)
	a := f.must(request{Op: "begin", Proof: f.proof})
	f.expect(request{Op: "confirm", ID: a["id"].(string), Code: "bad"}, errDenied)
	f.sec += 300
	f.expect(request{Op: "confirm", ID: a["id"].(string)}, errPending)
	recovery := f.bind(f.proof)
	if _, err := os.Stat(filepath.Join(f.keys, "setup.txt")); !os.IsNotExist(err) {
		t.Fatal("setup file")
	}
	f.expect(request{Op: "list", Code: f.current()}, errUsed)
	f.expect(request{Op: "begin", Proof: f.proof}, errDenied)
	id := f.do(request{Op: "add", Record: sample})["id"].(string)
	f.restart()
	f.expect(request{Op: "get", ID: id, Code: f.current()}, errUsed)
	old := f.s.Secret
	f.sec += 30
	f.expect(request{Op: "get", ID: id, Code: recovery}, errDenied)
	f.bind(recovery)
	f.expect(request{Op: "begin", Proof: recovery}, errDenied)
	f.sec += 30
	if f.current() != otp(old, f.sec/30) {
		f.expect(request{Op: "get", ID: id, Code: otp(old, f.sec/30)}, errDenied)
	}
	if f.must(request{Op: "get", ID: id, Code: f.current()})["record"] != sample {
		t.Fatal("rebind lost record")
	}
}
func TestCRUDAndEncryption(t *testing.T) {
	f := bound(t)
	if _, err := openVault(f.data, f.keys); err == nil {
		t.Fatal("second writer")
	}
	id := f.do(request{Op: "add", Record: sample})["id"].(string)
	for _, path := range []string{filepath.Join(f.data, "vault.enc"), filepath.Join(f.keys, "master.key"), filepath.Join(f.data, "vault.lock")} {
		fi, err := os.Stat(path)
		if err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0600 {
			t.Fatal("file permissions")
		}
	}
	dbPath := filepath.Join(f.data, "vault.enc")
	b, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{sample.Name, sample.Username, "FAKE-only", id, string(f.s.Secret)} {
		if bytes.Contains(b, []byte(s)) {
			t.Fatal("plaintext on disk")
		}
	}
	f.restart()
	bList, _ := json.Marshal(f.do(request{Op: "list"}))
	if !bytes.Contains(bList, []byte(id)) || bytes.Contains(bList, []byte(sample.Username)) || bytes.Contains(bList, []byte("password")) {
		t.Fatal("list scope")
	}
	q := request{Op: "get", ID: id, Code: f.current()}
	f.sec += 30
	if q.Code != f.current() {
		f.expect(q, errDenied)
	}
	q.Code = f.current()
	if f.must(q)["record"] != sample {
		t.Fatal("wrong record")
	}
	updated := sample
	updated.Note = "changed"
	f.do(request{Op: "update", ID: id, Record: updated})
	if f.do(request{Op: "get", ID: id})["record"] != updated {
		t.Fatal("wrong update")
	}
	f.do(request{Op: "delete", ID: id})
	f.expect(request{Op: "get", ID: id, Code: f.next()}, errMissing)
	f.lock.Close()
	b[len(b)-1] ^= 1
	if os.WriteFile(dbPath, b, 0600) != nil {
		t.Fatal("test write")
	}
	if _, err := openVault(f.data, f.keys); err == nil {
		t.Fatal("damaged file accepted")
	}
}
func TestLockPersistsAcrossRestart(t *testing.T) {
	f := bound(t)
	f.sec += 30
	wrong := "000000"
	if f.current() == wrong {
		wrong = "000001"
	}
	for i, op := range []string{"list", "get", "add", "import", "export"} {
		want := errDenied
		if i == 4 {
			want = errLocked
		}
		f.expect(request{Op: op, Code: wrong}, want)
	}
	f.restart()
	f.expect(request{Op: "list", Code: f.current()}, errLocked)
	f.expect(request{Op: "begin", Proof: f.proof}, errLocked)
	f.sec += 300
	f.must(request{Op: "list", Code: f.current()})
}
func TestConcurrentConsumption(t *testing.T) {
	f := bound(t)
	q := request{Op: "add", Record: sample, Code: f.next()}
	var group sync.WaitGroup
	for range 12 {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := f.run(q)
			if err != nil && err != errUsed {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if len(f.s.Items) != 1 {
		t.Fatal("not exactly one")
	}
}
func TestGoogleCSV(t *testing.T) {
	f := bound(t)
	csv := "\ufeffusername,password,url,name,note,extra\r\nuser,\"P,word\",https://example.test,示例,\"a\r\nb\",x\r\n"
	q := request{Op: "import", CSV: csv}
	if f.do(q)["added"] != 1 || f.do(q)["skipped"] != 1 {
		t.Fatal("deduplication")
	}
	q.CSV += "test,ok,https://example2.test,second,n,a\nbad,,u,s,n,a\n"
	q.Code = f.next()
	if _, err := f.run(q); err == nil || len(f.s.Items) != 1 {
		t.Fatal("partial import")
	}
	data := f.do(request{Op: "export"})["csv"].(string)
	if !strings.HasPrefix(data, "name,url,username,password,note\n") {
		t.Fatal("header")
	}
	rows, err := parseCSV(data)
	if err != nil || rows[0] != (record{"示例", "https://example.test", "user", "P,word", "a\nb"}) {
		t.Fatal("round trip")
	}
	for _, bad := range []string{"name,username,password\na,b,c", "url,username,password,password\na,b,c,d", "url,username,password\n\xff,b,c"} {
		if _, err := parseCSV(bad); err == nil {
			t.Fatal("bad CSV")
		}
	}
}
func TestHTTPBoundary(t *testing.T) {
	f := bound(t)
	const host = "127.0.0.1:17863"
	const origin = "http://" + host
	h := f.handler(host)
	for _, tc := range []struct {
		path, host, origin, header, body string
		status                           int
	}{
		{"/api", host, origin, "1", `{"op":"status"}`, 200},
		{"/api", host, origin, "1", `{"op":"status","extra":1}`, 400},
		{"/api", host, origin, "1", `{"op":"status"}{}`, 400},
		{"/api", host, "", "1", "{}", 403},
		{"/api", host, "https://example.test", "1", "{}", 403},
		{"/api", "example.test", origin, "1", "{}", 403},
		{"/api", host, origin, "", "{}", 403},
		{"/mcp", host, origin, "", "{}", 403},
		{"/mcp", host, "", "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202},
		{"/mcp", host, "", "", strings.Repeat("x", 129<<10), 413},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		r.Host = tc.host
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("X-Vault", tc.header)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("HTTP %s got %d, want %d", tc.path, w.Code, tc.status)
		}
	}
}
