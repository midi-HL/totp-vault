package main

import (
	"crypto/hmac"
	"crypto/sha1" // RFC 6238, interoperable with Google Authenticator
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	qrcode "github.com/skip2/go-qrcode"
)

type object = map[string]any

const maxNameBytes = 512

type record struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
	Note     string `json:"note"`
}
type request struct {
	Op         string   `json:"op"`
	Code       string   `json:"code"`
	ID         string   `json:"id"`
	Proof      string   `json:"proof"`
	Record     record   `json:"record"`
	CSV        string   `json:"csv"`
	CSVs       []string `json:"csvs"`
	CSVRows    []record `json:"-"`
	CSVIssues  []string `json:"-"`
	CSVInvalid int      `json:"-"`
	CSVFiles   int      `json:"-"`
	IDs        []string `json:"-"`
	Purpose    string   `json:"purpose"`
	Response   string   `json:"response"`
	Session    string   `json:"-"`
}
type pairing struct {
	id       string
	secret   []byte
	recovery [32]byte
	expires  time.Time
}

var (
	errDenied  = errors.New("验证码或配对凭据无效，请核对时间和输入")
	errLocked  = errors.New("连续验证失败，已锁定，请稍后再试")
	errUsed    = errors.New("本轮验证码已用过，请等下一个新码")
	errMissing = errors.New("找不到这条记录")
	errInput   = errors.New("请检查输入、必填字段和长度")
	errPending = errors.New("请求不存在、已完成或已过期")
	errSession = errors.New("登录已过期，请重新输入验证器六位码")
	errChanged = errors.New("账号记录已变化，请让助手重新申请后再批准")
)

func otp(secret []byte, step int64) string {
	h := hmac.New(sha1.New, secret)
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(step)))
	b := h.Sum(nil)
	offset := b[len(b)-1] & 15
	n := binary.BigEndian.Uint32(b[offset:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}
func validCode(secret []byte, step int64, code string) bool {
	return len(secret) == 20 && len(code) == 6 && subtle.ConstantTimeCompare([]byte(otp(secret, step)), []byte(code)) == 1
}
func (v *vault) fail(now time.Time) error {
	s := v.s
	s.Failures++
	if s.Failures >= 5 {
		s.Until = now.Unix() + 300
		s.Failures = 0
	}
	if err := v.save(s); err != nil {
		return err
	}
	if s.Until > now.Unix() {
		return errLocked
	}
	return errDenied
}
func (v *vault) begin(proof string, now time.Time) (object, error) {
	hash := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(proof))))
	if !hmac.Equal(hash[:], v.s.Proof[:]) {
		return nil, v.fail(now)
	}
	secret, err := randomBytes(20)
	if err != nil {
		return nil, err
	}
	text := base32.StdEncoding.EncodeToString(secret)
	uri := "otpauth://totp/TOTP%20Vault:Local?secret=" + text + "&issuer=TOTP%20Vault&algorithm=SHA1&digits=6&period=30"
	png, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		clear(secret)
		return nil, errStorage
	}
	recovery, err := randomToken()
	if err != nil {
		clear(secret)
		return nil, err
	}
	id, err := randomToken()
	if err != nil {
		clear(secret)
		return nil, err
	}
	p := &pairing{id, secret, sha256.Sum256([]byte(recovery)), now.Add(5 * time.Minute)}
	v.pending = p
	return object{"id": p.id, "secret": text, "qr": base64.StdEncoding.EncodeToString(png), "recovery": recovery}, nil
}
func (v *vault) confirm(q request, now time.Time) (object, error) {
	p := v.pending
	if p == nil || !now.Before(p.expires) || !hmac.Equal([]byte(p.id), []byte(q.ID)) {
		return nil, errPending
	}
	step := now.Unix() / 30
	if len(v.s.Secret) != 0 && step <= v.s.LastStep {
		return nil, errUsed
	}
	if !validCode(p.secret, step, q.Code) {
		return nil, v.fail(now)
	}
	next := state{Secret: p.secret, Proof: p.recovery, LastStep: step, Items: v.s.Items}
	if err := v.save(next); err != nil {
		return nil, err
	}
	v.pending = nil
	clear(v.jobs)
	clear(v.sessions)
	// Even if unlink fails, the original setup proof is no longer accepted.
	os.Remove(filepath.Join(v.keys, "setup.txt"))
	return object{"bound": true}, nil
}
func (r record) valid() bool {
	return strings.TrimSpace(r.Name) != "" && r.Password != "" && len(r.Name) <= maxNameBytes && !strings.ContainsAny(r.Name+r.URL+r.Username+r.Password, "\x00\r\n") && !strings.ContainsRune(r.Note, 0) && utf8.ValidString(r.Name+r.URL+r.Username+r.Password+r.Note)
}

func (v *vault) sessionKey(token string) ([32]byte, bool) {
	if len(token) < 32 || len(token) > 64 {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(token)), true
}

func (v *vault) sessionValid(token string, now time.Time, touch bool) bool {
	key, ok := v.sessionKey(token)
	if !ok {
		return false
	}
	if v.sessions == nil {
		return false
	}
	s, ok := v.sessions[key]
	if !ok || !now.Before(s.idleExpiry) || !now.Before(s.absoluteExpiry) {
		delete(v.sessions, key)
		return false
	}
	if touch {
		s.idleExpiry = now.Add(sessionIdle)
		if s.absoluteExpiry.Before(s.idleExpiry) {
			s.idleExpiry = s.absoluteExpiry
		}
		v.sessions[key] = s
	}
	return true
}

func (v *vault) newSession(now time.Time) (string, error) {
	if v.sessions == nil {
		v.sessions = make(map[[32]byte]webSession)
	}
	for key, s := range v.sessions {
		if !now.Before(s.idleExpiry) || !now.Before(s.absoluteExpiry) {
			delete(v.sessions, key)
		}
	}
	if len(v.sessions) >= 128 {
		return "", errors.New("登录会话较多，请稍后再试")
	}
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	key, _ := v.sessionKey(token)
	v.sessions[key] = webSession{now.Add(sessionIdle), now.Add(sessionAbsolute)}
	return token, nil
}

func (v *vault) endSession(token string) {
	if key, ok := v.sessionKey(token); ok {
		delete(v.sessions, key)
	}
}

func (v *vault) run(q request) (object, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.broken {
		return nil, errStorage
	}
	now := v.now()
	step := now.Unix() / 30
	if q.Op == "status" {
		// Status polling must not keep an idle browser session alive.
		return object{"bound": len(v.s.Secret) != 0, "authenticated": v.sessionValid(q.Session, now, false), "time": now.Unix(), "locked": max(0, v.s.Until-now.Unix()), "used": step <= v.s.LastStep}, nil
	}
	if q.Op == "login" || q.Op == "touch" || q.Op == "logout" || q.Op == "requests" || q.Op == "allow" || q.Op == "deny" || q.Op == "ask" || q.Op == "list" || q.Op == "get" || q.Op == "add" || q.Op == "update" || q.Op == "delete" || q.Op == "import" || q.Op == "export" || q.Op == "get_all" {
		// Background refresh of the request queue is read-only and must not
		// extend an idle login. Other authenticated user operations do.
		touch := q.Op != "requests"
		if q.Op != "login" && v.sessionValid(q.Session, now, touch) {
			switch q.Op {
			case "touch":
				return object{"authenticated": true}, nil
			case "logout":
				v.endSession(q.Session)
				return object{"loggedOut": true}, nil
			case "requests":
				return v.pendingRequests(now)
			case "allow":
				return v.allow(q.ID, now)
			case "deny":
				return v.deny(q.ID, now)
			case "ask":
				return v.ask(q.ID, q.Response, now)
			default:
				return v.execute(q)
			}
		}
	}
	if now.Unix() < v.s.Until {
		return nil, errLocked
	}
	switch q.Op {
	case "begin":
		return v.begin(q.Proof, now)
	case "confirm":
		return v.confirm(q, now)
	case "preview":
		return v.preview(q.ID, now)
	case "login", "touch", "logout", "approve", "requests", "allow", "deny", "ask", "list", "get", "add", "update", "delete", "import", "export", "get_all":
	default:
		return nil, errInput
	}
	if len(v.s.Secret) == 0 {
		return nil, errDenied
	}
	if q.Code == "" {
		return nil, errSession
	}
	if step <= v.s.LastStep {
		return nil, errUsed
	}
	if !validCode(v.s.Secret, step, q.Code) {
		return nil, v.fail(now)
	}
	// Persist one-time-code consumption before returning a session or touching
	// decrypted data, so replay protection remains effective across restarts.
	next := v.s
	next.Failures, next.Until, next.LastStep = 0, 0, step
	if err := v.save(next); err != nil {
		return nil, err
	}
	if q.Op == "login" {
		token, err := v.newSession(now)
		if err != nil {
			return nil, err
		}
		return object{"session": token, "expiresIn": int(sessionIdle.Seconds())}, nil
	}
	if q.Op == "approve" {
		return v.approve(q.ID, now)
	}
	return v.execute(q)
}

// execute is called only from run, under the lock and after consumption of a fresh TOTP.
func (v *vault) execute(q request) (object, error) {
	next := v.s
	switch q.Op {
	case "list":
		names := make([]object, 0, len(next.Items))
		selected := next.Items
		if q.IDs != nil {
			byID := make(map[string]sealed, len(next.Items))
			for _, item := range next.Items {
				byID[item.ID] = item
			}
			selected = make([]sealed, 0, len(q.IDs))
			for _, id := range q.IDs {
				item, ok := byID[id]
				if !ok {
					return nil, errMissing
				}
				selected = append(selected, item)
			}
		}
		for _, s := range selected {
			r, err := v.reveal(s)
			if err != nil {
				return nil, err
			}
			names = append(names, object{"id": s.ID, "name": r.Name, "username": r.Username})
		}
		return object{"items": names}, nil
	case "get_all":
		items := make([]object, 0, len(next.Items))
		selected := next.Items
		if q.IDs != nil {
			byID := make(map[string]sealed, len(next.Items))
			for _, item := range next.Items {
				byID[item.ID] = item
			}
			selected = make([]sealed, 0, len(q.IDs))
			for _, id := range q.IDs {
				item, ok := byID[id]
				if !ok {
					return nil, errMissing
				}
				selected = append(selected, item)
			}
		}
		for _, s := range selected {
			r, err := v.reveal(s)
			if err != nil {
				return nil, err
			}
			items = append(items, object{"id": s.ID, "record": r})
		}
		return object{"items": items}, nil
	case "get", "update", "delete":
		i := slices.IndexFunc(next.Items, func(s sealed) bool { return s.ID == q.ID })
		if i < 0 {
			return nil, errMissing
		}
		if q.Op == "get" {
			r, err := v.reveal(next.Items[i])
			if err != nil {
				return nil, err
			}
			return object{"record": r}, nil
		}
		next.Items = slices.Clone(next.Items)
		if q.Op == "delete" {
			next.Items = slices.Delete(next.Items, i, i+1)
		} else {
			if !q.Record.valid() {
				return nil, errInput
			}
			next.Items[i] = v.seal(q.ID, q.Record)
		}
		return object{"id": q.ID}, v.save(next)
	case "add":
		if !q.Record.valid() {
			return nil, errInput
		}
		id := token()
		next.Items = append(slices.Clip(next.Items), v.seal(id, q.Record))
		return object{"id": id}, v.save(next)
	case "import":
		if q.CSVFiles > 0 {
			return v.importCSVRecords(q.CSVRows, q.CSVIssues, q.CSVInvalid, q.CSVFiles)
		}
		if len(q.CSVs) > 0 {
			return v.importCSVFiles(q.CSVs)
		}
		return v.importCSV(q.CSV)
	case "export":
		return v.exportCSV()
	}
	return nil, errInput
}
