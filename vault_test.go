package main

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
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

func TestMoreThanTenThousandRecordsPersist(t *testing.T) {
	f := bound(t)
	next := f.s
	next.Items = make([]sealed, 0, 10005)
	for i := range 10005 {
		r := record{Name: fmt.Sprintf("service-%d", i), Username: fmt.Sprintf("user-%d", i), Password: "fake-only"}
		next.Items = append(next.Items, f.seal(token(), r))
	}
	if err := f.save(next); err != nil {
		t.Fatalf("save large record set: %v", err)
	}
	f.restart()
	if len(f.s.Items) != 10005 {
		t.Fatalf("loaded %d records", len(f.s.Items))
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
	if !bytes.Contains(bList, []byte(id)) || !bytes.Contains(bList, []byte(sample.Username)) || bytes.Contains(bList, []byte(sample.Password)) {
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
func TestGoogleCSVAndMultipleFiles(t *testing.T) {
	f := bound(t)
	first := "\ufeffusername,password,url,name,note,extra\r\nuser,\"P,word\",https://example.test,示例,\"a\r\nb\",x\r\n"
	if out := f.do(request{Op: "import", CSV: first}); out["added"] != 1 || out["duplicates"] != 0 {
		t.Fatalf("first import: %#v", out)
	}
	files := []string{
		"url,username,password,name,note\nhttps://EXAMPLE.test/,user,new-password,别名,another note\nhttps://example2.test,second,fake-only,Second,\n",
		"name,url,username,password,note\nThird,https://example3.test,third,fake-only,\n",
	}
	out := f.do(request{Op: "import", CSVs: files})
	if out["added"] != 2 || out["duplicates"] != 1 || out["files"] != 2 || len(f.s.Items) != 3 {
		t.Fatalf("multi-file import: %#v, items=%d", out, len(f.s.Items))
	}
	data := f.do(request{Op: "export"})["csv"].(string)
	if !strings.HasPrefix(data, "name,url,username,password,note\n") {
		t.Fatal("header")
	}
	rows, err := parseCSV(data)
	if err != nil || rows[0] != (record{"示例", "https://example.test", "user", "P,word", "a\nb"}) {
		t.Fatalf("round trip: %#v, %v", rows, err)
	}
	for _, bad := range []string{"name,username\na,b", "url,username,password,password\na,b,c,d", "url,username,password\n\xff,b,c"} {
		if _, err := parseCSV(bad); err == nil {
			t.Fatalf("expected invalid csv error for %q", bad)
		}
	}
}

func TestImportDedupIsConservativeForCaseSensitiveAndBlankAccounts(t *testing.T) {
	f := bound(t)
	first := "url,username,password,name,note\nhttps://EXAMPLE.test/a,User,fake,First,\nhttps://example.test/b,user,fake,Second,\nhttps://blank.test,,fake,Blank 1,\n"
	out := f.do(request{Op: "import", CSV: first})
	if out["added"] != 3 {
		t.Fatalf("initial import: %#v", out)
	}
	second := "url,username,password,name,note\nhttps://example.test/,User,new,Alias,\nhttps://example.test/,USER,new,Alias,\nhttps://blank.test,,new,Blank 2,\n"
	out = f.do(request{Op: "import", CSV: second})
	if out["added"] != 2 || out["duplicates"] != 1 || len(f.s.Items) != 5 {
		t.Fatalf("import discarded distinct case-sensitive or blank accounts: %#v, total=%d", out, len(f.s.Items))
	}
}

func TestChromeCSVRowFiftyAndNoArbitraryFileLimit(t *testing.T) {
	const header = "name,url,username,password,note\n"
	var b strings.Builder
	b.WriteString(header)
	for i := range 5005 {
		if i == 49 {
			// Chrome exports may omit optional columns for an individual row.
			b.WriteString("Service 50,https://fifty.example.test,user-50,fake-only\n")
			continue
		}
		fmt.Fprintf(&b, "Service %d,https://example.test/%d,user-%d,fake-only,\n", i, i, i)
	}
	rows, err := parseCSV(b.String())
	if err != nil || len(rows) != 5005 || rows[49].Name != "Service 50" {
		t.Fatalf("Chrome CSV row 50: rows=%d err=%v", len(rows), err)
	}
	large := header + "Large,https://large.example.test,user,fake-only," + strings.Repeat("x", 6<<20) + "\n"
	rows, err = parseCSV(large)
	if err != nil || len(rows) != 1 || len(rows[0].Note) != 6<<20 {
		t.Fatalf("large CSV rejected: rows=%d err=%v", len(rows), err)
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

func TestAuthenticatedSessionRemovesRepeatedTOTPAndExpires(t *testing.T) {
	f := bound(t)
	id := f.do(request{Op: "add", Record: sample})["id"].(string)
	f.expect(request{Op: "list"}, errSession)
	login := f.do(request{Op: "login"})
	session := login["session"].(string)
	if len(session) != 32 || login["expiresIn"] != int(sessionIdle.Seconds()) {
		t.Fatal("bad session token or idle expiry")
	}
	listed := f.must(request{Op: "list", Session: session})["items"].([]object)
	if len(listed) != 1 || listed[0]["id"] != id || listed[0]["username"] != sample.Username {
		t.Fatalf("session list: %#v", listed)
	}
	got := f.must(request{Op: "get", ID: id, Session: session})["record"]
	if got != sample {
		t.Fatal("session should allow read without another code")
	}
	f.sec += int64((14 * time.Minute) / time.Second)
	if len(f.must(request{Op: "requests", Session: session})["items"].([]object)) != 0 {
		t.Fatal("empty request queue")
	}
	if f.must(request{Op: "status", Session: session})["authenticated"] != true {
		t.Fatal("session expired before idle timeout")
	}
	f.sec += int64(time.Minute / time.Second)
	if f.must(request{Op: "status", Session: session})["authenticated"] != false {
		t.Fatal("background status or request polling extended the idle timeout")
	}

	session = f.do(request{Op: "login"})["session"].(string)
	f.sec += int64((14 * time.Minute) / time.Second)
	f.must(request{Op: "list", Session: session})
	f.sec += int64((14 * time.Minute) / time.Second)
	if f.must(request{Op: "status", Session: session})["authenticated"] != true {
		t.Fatal("interactive use did not extend the idle timeout")
	}
	f.sec += int64((2 * time.Minute) / time.Second)
	if f.must(request{Op: "status", Session: session})["authenticated"] != false {
		t.Fatal("session remained valid past the last interactive use")
	}
	session = f.do(request{Op: "login"})["session"].(string)
	if f.must(request{Op: "logout", Session: session})["loggedOut"] != true {
		t.Fatal("logout failed")
	}
	if f.must(request{Op: "status", Session: session})["authenticated"] != false {
		t.Fatal("logout left a valid session")
	}
}

func TestSessionHasAnAbsoluteExpiry(t *testing.T) {
	f := bound(t)
	session := f.do(request{Op: "login"})["session"].(string)
	f.sec += int64((sessionAbsolute + time.Second) / time.Second)
	if f.must(request{Op: "status", Session: session})["authenticated"] != false {
		t.Fatal("session exceeded its absolute expiry")
	}
}

func TestHTTPLoginCookieAndMultipleFilesWithoutRepeatCode(t *testing.T) {
	f := bound(t)
	addr := "127.0.0.1:17863"
	h := f.handler(addr)
	post := func(body string, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://"+addr+"/api", strings.NewReader(body))
		r.Host = addr
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Vault", "1")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	var sessionCookie *http.Cookie
	upload := func(files ...string) *httptest.ResponseRecorder {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		for i, content := range files {
			part, err := writer.CreateFormFile("files", fmt.Sprintf("%d.csv", i+1))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := part.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "http://"+addr+"/import", &body)
		r.Host = addr
		r.Header.Set("Content-Type", writer.FormDataContentType())
		r.Header.Set("Origin", "http://"+addr)
		r.Header.Set("X-Vault", "1")
		if sessionCookie != nil {
			r.AddCookie(sessionCookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	// upload closes over the cookie after the login response is received.
	badOrigin := post(`{"op":"status"}`, nil, "http://evil.example")
	if badOrigin.Code != 403 {
		t.Fatalf("CSRF origin accepted: %d", badOrigin.Code)
	}
	code := f.next()
	login := post(`{"op":"login","code":"`+code+`"}`, nil, "http://"+addr)
	if login.Code != 200 {
		t.Fatalf("login status %d body %s", login.Code, login.Body.String())
	}
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "tv_session" || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie attributes: %#v", cookies)
	}
	if strings.Contains(login.Body.String(), cookies[0].Value) {
		t.Fatal("session token leaked into response body")
	}
	sessionCookie = cookies[0]
	large := "Large," + "https://large.example," + "user-large,fake-only," + strings.Repeat("x", 6<<20) + "\n"
	imported := upload("url,username,password,name,note\nhttps://one.example,u,fake,One,\n", "url,username,password,name,note\nhttps://two.example,v,fake,Two,\n", "name,url,username,password,note\n"+large)
	if imported.Code != 200 {
		t.Fatalf("import without repeated OTP: %d %s", imported.Code, imported.Body.String())
	}
	var result object
	if json.Unmarshal(imported.Body.Bytes(), &result) != nil || result["added"] != float64(3) || result["files"] != float64(3) {
		t.Fatalf("multi file result %#v", result)
	}
	foundLarge := false
	for _, item := range f.s.Items {
		r, err := f.reveal(item)
		if err != nil {
			t.Fatal(err)
		}
		if r.Name == "Large" {
			foundLarge = len(r.Note) == 6<<20
		}
	}
	if !foundLarge {
		t.Fatal("large multipart CSV field was not preserved")
	}
	list := post(`{"op":"list"}`, cookies[0], "http://"+addr)
	if list.Code != 200 || !strings.Contains(list.Body.String(), "One") {
		t.Fatalf("authenticated list %d: %s", list.Code, list.Body.String())
	}
	logout := post(`{"op":"logout"}`, cookies[0], "http://"+addr)
	if logout.Code != 200 || len(logout.Result().Cookies()) == 0 || logout.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("logout cookie not cleared")
	}
	unauth := post(`{"op":"list"}`, cookies[0], "http://"+addr)
	if unauth.Code != 401 {
		t.Fatalf("logged-out cookie accepted: %d", unauth.Code)
	}
}
