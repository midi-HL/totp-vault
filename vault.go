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
	Op     string `json:"op"`
	Code   string `json:"code"`
	ID     string `json:"id"`
	Proof  string `json:"proof"`
	Record record `json:"record"`
	CSV    string `json:"csv"`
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
	// Even if unlink fails, the original setup proof is no longer accepted.
	os.Remove(filepath.Join(v.keys, "setup.txt"))
	return object{"bound": true}, nil
}
func (r record) valid() bool {
	return strings.TrimSpace(r.Name) != "" && r.Password != "" && len(r.Name) <= maxNameBytes && len(r.Username) <= 2048 && len(r.Password) <= 4096 && len(r.URL) <= 4096 && len(r.Note) <= 16384 &&
		!strings.ContainsAny(r.Name+r.URL+r.Username+r.Password, "\x00\r\n") && !strings.ContainsRune(r.Note, 0) && utf8.ValidString(r.Name+r.URL+r.Username+r.Password+r.Note)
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
		return object{"bound": len(v.s.Secret) != 0, "time": now.Unix(), "locked": max(0, v.s.Until-now.Unix()), "used": step <= v.s.LastStep}, nil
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
	case "approve", "list", "get", "add", "update", "delete", "import", "export":
	default:
		return nil, errInput
	}
	if len(v.s.Secret) == 0 {
		return nil, errDenied
	}
	if step <= v.s.LastStep {
		return nil, errUsed
	}
	if !validCode(v.s.Secret, step, q.Code) {
		return nil, v.fail(now)
	}
	// Persist consumption before decrypting anything, even on a read or a later error.
	next := v.s
	next.Failures, next.Until, next.LastStep = 0, 0, step
	if err := v.save(next); err != nil {
		return nil, err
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
		for _, s := range next.Items {
			r, err := v.reveal(s)
			if err != nil {
				return nil, err
			}
			names = append(names, object{"id": s.ID, "name": r.Name})
		}
		return object{"items": names}, nil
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
		if len(next.Items) >= maxItems {
			return nil, errSize
		}
		id := token()
		next.Items = append(slices.Clip(next.Items), v.seal(id, q.Record))
		return object{"id": id}, v.save(next)
	case "import":
		return v.importCSV(q.CSV)
	case "export":
		return v.exportCSV()
	}
	return nil, errInput
}
