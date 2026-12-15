package main

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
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
	t        *testing.T
	sec      int64
	proof    string
	recovery string
}

func fresh(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	v, err := openVault(filepath.Join(root, "data"), filepath.Join(root, "keys"), false)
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
	v, err := openVault(f.data, f.keys, true)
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
func bound(t *testing.T) *fixture {
	f := fresh(t)
	f.recovery = f.bind(f.proof)
	return f
}

var sample = record{"Example-test", "https://example.test", "test-user", "FAKE-only,\"x", "note\n第二行"}

func TestRFC6238(t *testing.T) {
	// Published RFC test vector, truncated to six digits.
	if otp([]byte("12345678901234567890"), 59/30) != "287082" {
		t.Fatal("RFC vector")
	}
}

func TestRandomFailuresFailClosed(t *testing.T) {
	old := secureRandomRead
	secureRandomRead = func([]byte) (int, error) { return 0, errors.New("random source unavailable") }
	t.Cleanup(func() { secureRandomRead = old })

	if _, err := randomBytes(32); !errors.Is(err, errStorage) {
		t.Fatalf("randomBytes error = %v, want errStorage", err)
	}
	func() {
		defer func() {
			if recovered := recover(); recovered == nil {
				t.Fatal("token returned a value when secure entropy failed")
			}
		}()
		if got := token(); got != "" {
			t.Fatalf("token unexpectedly returned %q", got)
		}
	}()

	root := t.TempDir()
	data, keys := filepath.Join(root, "data"), filepath.Join(root, "keys")
	if _, err := openVault(data, keys, false); !errors.Is(err, errStorage) {
		t.Fatalf("openVault error = %v, want errStorage", err)
	}
	for _, path := range []string{
		filepath.Join(keys, "master.key"),
		filepath.Join(keys, "setup.txt"),
		filepath.Join(data, "vault.enc"),
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("entropy failure left secret state at %q: %v", path, err)
		}
	}

	secureRandomRead = old
	f := bound(t)
	for failAt := 1; failAt <= 3; failAt++ {
		readCount := 0
		secureRandomRead = func(b []byte) (int, error) {
			readCount++
			if readCount == failAt {
				return 0, errors.New("random source unavailable")
			}
			return old(b)
		}
		pendingBefore := f.pending
		stepBefore := f.s.LastStep
		if _, err := f.run(request{Op: "begin", Proof: f.recovery}); !errors.Is(err, errStorage) {
			t.Fatalf("begin entropy step %d error = %v, want errStorage", failAt, err)
		}
		if f.pending != pendingBefore || f.s.LastStep != stepBefore {
			t.Fatalf("failed entropy step %d changed pending pairing or verification state", failAt)
		}
	}
}

func TestRandomBytesCompletesShortReads(t *testing.T) {
	old := secureRandomRead
	t.Cleanup(func() { secureRandomRead = old })
	offset := 0
	secureRandomRead = func(p []byte) (int, error) {
		if offset >= 32 {
			return 0, errors.New("unexpected extra entropy read")
		}
		p[0] = byte(offset + 1)
		offset++
		return 1, nil
	}
	got, err := randomBytes(32)
	if err != nil {
		t.Fatalf("short entropy reads failed: %v", err)
	}
	for i, value := range got {
		if value != byte(i+1) {
			t.Fatalf("byte %d = %d, want %d", i, value, i+1)
		}
	}
}

func TestRecoveryConfirmationCannotReuseConsumedStep(t *testing.T) {
	f := bound(t)
	recovery := f.recovery
	f.do(request{Op: "add", Record: sample})

	pairing, err := f.run(request{Op: "begin", Proof: recovery})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.DecodeString(pairing["secret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	sameStep := request{Op: "confirm", ID: pairing["id"].(string), Code: otp(secret, f.sec/30)}
	f.expect(sameStep, errUsed)
	if f.pending == nil {
		t.Fatal("replayed confirmation discarded the pending pairing")
	}

	f.sec += 30
	sameStep.Code = otp(secret, f.sec/30)
	f.must(sameStep)
}

func capacityFixture(t *testing.T, f *fixture) (state, record) {
	t.Helper()
	large := record{
		Name:     "quota-test",
		Password: strings.Repeat("p", 4096),
		Note:     strings.Repeat("n", 16384),
	}
	next := f.s
	next.Items = []sealed{}
	base, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	example, err := json.Marshal(f.seal(strings.Repeat("A", 32), large))
	if err != nil {
		t.Fatal(err)
	}
	available := maxVault - stateHeadroom - f.envelope.Overhead() - len(base) + 1
	count := available / (len(example) + 1)
	if count <= 0 || count >= maxItems {
		t.Fatalf("capacity fixture count out of range: %d", count)
	}
	next.Items = make([]sealed, 0, count)
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("%032d", i)
		next.Items = append(next.Items, f.seal(id, large))
	}
	encoded, err := json.Marshal(next)
	if err != nil || len(encoded)+f.envelope.Overhead() > maxVault-stateHeadroom {
		t.Fatalf("near-capacity fixture exceeds limit: bytes=%d err=%v", len(encoded), err)
	}
	if len(next.Items) == 0 || len(next.Items) >= maxItems {
		t.Fatalf("failed to construct near-capacity fixture (%d items)", len(next.Items))
	}
	return next, large
}

func TestOverflowConsumesCodeBeforeReturningSizeError(t *testing.T) {
	f := bound(t)
	next, large := capacityFixture(t, f)
	if err := f.save(next); err != nil {
		t.Fatalf("near-capacity fixture rejected: %v", err)
	}
	before := len(f.s.Items)
	req := request{Op: "add", Record: large, Code: f.next()}
	if _, err := f.run(req); !errors.Is(err, errSize) {
		t.Fatalf("add error = %v, want errSize", err)
	}
	if !strings.Contains(errSize.Error(), "验证码已使用") {
		t.Fatal("capacity error does not tell the user that the code was consumed")
	}
	if len(f.s.Items) != before || f.s.LastStep != f.sec/30 {
		t.Fatal("oversized add partially changed data or failed to consume its code")
	}
	f.restart()
	f.expect(req, errUsed)
}

func TestLegacyCapacityAllowsAuthenticationAndReduction(t *testing.T) {
	f := bound(t)
	legacy, _ := capacityFixture(t, f)
	legacy.Failures = 4
	// v1.0.0 accepted a 24 MiB envelope. Pad the last valid record to
	// within one base64 block of that limit, without using the new save rule.
	id := token()
	last := record{Name: "legacy-last", Password: "fixture-only"}
	base, _ := json.Marshal(legacy)
	entry, _ := json.Marshal(f.seal(id, last))
	free := maxVault - f.envelope.Overhead() - len(base) - len(entry) - 1
	last.Note = strings.Repeat("z", free/4*3)
	legacy.Items = append(legacy.Items, f.seal(id, last))
	raw, err := json.Marshal(legacy)
	if err != nil || !last.valid() {
		t.Fatal("invalid legacy fixture")
	}
	db := f.envelope.Seal(nil, nil, raw, []byte("vault-v1"))
	if len(db) > maxVault || len(db) <= maxVault-4 {
		t.Fatalf("unexpected legacy size: %d", len(db))
	}
	path := filepath.Join(f.data, "vault.enc")
	if err := atomicFile(path, db); err != nil {
		t.Fatal(err)
	}
	f.restart()
	f.sec += 30
	f.expect(request{Op: "list", Code: "bad"}, errLocked)
	if info, err := os.Stat(path); err != nil || info.Size() <= maxVault {
		t.Fatal("lock timestamp should need extra space")
	}
	f.restart()
	f.expect(request{Op: "export", Code: f.current()}, errLocked)
	f.sec += 300
	out := f.must(request{Op: "export", Code: f.current()})
	if out["count"] != len(legacy.Items) || !strings.Contains(out["csv"].(string), last.Name) {
		t.Fatal("legacy CSV export was incomplete")
	}
	f.expect(request{Op: "export", Code: f.current()}, errUsed)
	last.Note = last.Note[12:]
	f.do(request{Op: "update", ID: id, Record: last})
	larger := last
	larger.Note += "more"
	f.expect(request{Op: "update", ID: id, Record: larger, Code: f.next()}, errSize)
	f.do(request{Op: "delete", ID: id})
	if len(f.s.Items) != len(legacy.Items)-1 {
		t.Fatal("failed to shrink legacy vault")
	}
}

func TestLockFileMustStayPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file mode bits are not the Windows ACL")
	}
	f := bound(t)
	path := filepath.Join(f.data, "vault.lock")
	if err := f.lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := openVault(f.data, f.keys, true); !errors.Is(err, errStorage) {
		t.Fatalf("openVault with a public lock file returned %v, want errStorage", err)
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
	if _, err := openVault(f.data, f.keys, true); err == nil {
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
	if _, err := openVault(f.data, f.keys, true); err == nil {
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

func TestGoogleCSVLimits(t *testing.T) {
	const header = "url,username,password\n"
	const line = "https://example.test/,demo,fake-only\n"
	full := header + strings.Repeat(line, maxCSVRows)
	rows, err := parseCSV(full)
	if err != nil || len(rows) != maxCSVRows {
		t.Fatal("exact row limit")
	}
	for _, data := range []string{full + line, strings.Repeat("x", maxCSV+1)} {
		if _, err := parseCSV(data); err != errCSVSize {
			t.Fatal("over-limit file should prompt splitting")
		}
	}
	longURL := "https://example.test/" + strings.Repeat("x", maxNameBytes)
	rows, err = parseCSV(header + longURL + ",user,fake-only\n")
	if err != nil || rows[0].URL != longURL || rows[0].Name != "example.test" {
		t.Fatal("missing name on long login URL")
	}
	if _, err := parseCSV(header + line + "https://example.test/,invalid\n"); err == nil || !strings.Contains(err.Error(), "第 2 条") {
		t.Fatal("row number missing")
	}
}

func TestRequireExistingDoesNotInitialize(t *testing.T) {
	root := t.TempDir()
	data, keys := filepath.Join(root, "data"), filepath.Join(root, "keys")
	for _, dir := range []string{data, keys} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if v, err := openVault(data, keys, true); err != errStorage {
		if v != nil {
			v.lock.Close()
		}
		t.Fatal("empty vault should not open in existing-only mode")
	}
	for _, dir := range []string{data, keys} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatal("existing-only mode should leave empty directories untouched")
		}
	}
}

func TestIncompleteRestore(t *testing.T) {
	for _, missing := range []string{"vault.enc", "master.key", "setup.txt", "both"} {
		t.Run(missing, func(t *testing.T) {
			f := fresh(t)
			f.lock.Close()
			dir := map[string]string{"vault.enc": f.data, "master.key": f.keys, "setup.txt": f.keys}
			for name, path := range dir {
				if name == missing || missing == "both" && name != "setup.txt" {
					if err := os.Rename(filepath.Join(path, name), filepath.Join(path, name+".away")); err != nil {
						t.Fatal(err)
					}
				}
			}
			if v, err := openVault(f.data, f.keys, false); err != errStorage {
				if v != nil {
					v.lock.Close()
				}
				t.Fatal("incomplete vault should not open")
			}
			for name, path := range dir {
				p := filepath.Join(path, name)
				if _, err := os.Stat(p + ".away"); err == nil {
					if _, err := os.Stat(p); !os.IsNotExist(err) {
						t.Fatal("missing file was re-created")
					}
					if err := os.Rename(p+".away", p); err != nil {
						t.Fatal(err)
					}
				}
			}
			f.restart()
			f.bind(f.proof)
		})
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
