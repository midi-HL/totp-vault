package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const maxVault = 24 << 20
const stateHeadroom = 512

// A v1.0.0 vault could already occupy all 24 MiB before writing a lockout
// timestamp or changing the authenticator. Always allow that metadata to fit.
const maxStoredVault = maxVault + stateHeadroom

var errStorage = errors.New("无法安全读写密码库，请检查文件、权限和磁盘空间")
var errSize = errors.New("超出密码库容量，请分批处理或清理记录。当前验证码已使用，请等待下一轮再试")

// Keep entropy acquisition injectable for tests. No caller may substitute a
// predictable value when the operating system random source fails.
var secureRandomRead = rand.Read

func randomBytes(size int) ([]byte, error) {
	b := make([]byte, size)
	n, err := io.ReadFull(randomReader{read: secureRandomRead}, b)
	if err != nil || n != size {
		clear(b)
		return nil, errStorage
	}
	return b, nil
}

type randomReader struct {
	read func([]byte) (int, error)
}

func (r randomReader) Read(p []byte) (int, error) {
	return r.read(p)
}

func randomToken() (string, error) {
	b, err := randomBytes(20)
	if err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// Only this envelope is opened at startup. Items stay independently sealed.
type state struct {
	Secret   []byte
	Proof    [32]byte // digest of either initial pairing code or recovery code
	LastStep int64
	Failures int
	Until    int64
	Items    []sealed
}
type sealed struct {
	ID   string
	Data []byte
}
type vault struct {
	mu             sync.Mutex
	data, keys     string
	envelope, item cipher.AEAD
	s              state
	pending        *pairing
	jobs           map[string]*job
	now            func() time.Time
	lock           *os.File
	broken         bool
}

func token() string {
	t, err := randomToken()
	if err != nil {
		// Token callers cannot safely continue without unpredictable IDs and
		// approval capabilities. A panic is fail-closed and net/http recovers it.
		panic(err)
	}
	return t
}
func privateDir(path string, requireExisting bool) error {
	if !requireExisting && os.MkdirAll(path, 0700) != nil {
		return errStorage
	}
	f, err := os.Lstat(path)
	if err != nil || !f.IsDir() || runtime.GOOS != "windows" && f.Mode().Perm() != 0700 {
		return errStorage
	}
	return nil
}
func readPrivate(path string) ([]byte, error) {
	f, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !f.Mode().IsRegular() || f.Size() > maxStoredVault || runtime.GOOS != "windows" && f.Mode().Perm() != 0600 {
		return nil, errStorage
	}
	return os.ReadFile(path)
}
func atomicFile(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".write-")
	if err != nil {
		return errStorage
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); e != nil || err != nil {
		return errStorage
	}
	if os.Rename(f.Name(), path) != nil {
		return errStorage
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(dir)
		if e != nil {
			return errStorage
		}
		defer d.Close()
		if d.Sync() != nil {
			return errStorage
		}
	}
	return nil
}
func derive(key []byte, purpose string) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, key, nil, "totp-vault/v1/"+purpose, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func openVault(data, keys string, requireExisting bool) (*vault, error) {
	if privateDir(data, requireExisting) != nil || privateDir(keys, requireExisting) != nil {
		return nil, errStorage
	}
	dbPath, keyPath := filepath.Join(data, "vault.enc"), filepath.Join(keys, "master.key")
	if requireExisting {
		// Reject missing storage before creating even a lock file.
		for _, path := range []string{dbPath, keyPath} {
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() {
				return nil, errStorage
			}
		}
	}
	file, err := lockDir(filepath.Join(data, "vault.lock"))
	if err != nil {
		return nil, errors.New("密码库已在使用或无法锁定目录")
	}
	ok := false
	defer func() {
		if !ok {
			file.Close()
		}
	}()
	lockInfo, err := os.Lstat(filepath.Join(data, "vault.lock"))
	if err != nil || !lockInfo.Mode().IsRegular() || runtime.GOOS != "windows" && lockInfo.Mode().Perm() != 0600 {
		return nil, errStorage
	}
	v := &vault{data: data, keys: keys, now: time.Now, lock: file}
	db, de := readPrivate(dbPath)
	key, ke := readPrivate(keyPath)
	// Enforce the same policy under the lock, even if files disappeared
	// between the preflight check and the actual reads.
	fresh := !requireExisting && os.IsNotExist(de) && os.IsNotExist(ke)
	var initialSetup string
	if fresh {
		// A retained pairing file indicates an incomplete previous installation.
		// Don't silently replace it with a new identity during a restore.
		if _, err := os.Lstat(filepath.Join(keys, "setup.txt")); !os.IsNotExist(err) {
			return nil, errStorage
		}
		key, err = randomBytes(32)
		if err != nil {
			return nil, err
		}
		initialSetup, err = randomToken()
		if err != nil {
			clear(key)
			return nil, err
		}
		if atomicFile(keyPath, key) != nil {
			clear(key)
			return nil, errStorage
		}
		if atomicFile(filepath.Join(keys, "setup.txt"), []byte(initialSetup+"\n")) != nil {
			clear(key)
			return nil, errStorage
		}
	} else if de != nil || ke != nil || len(key) != 32 {
		return nil, errStorage
	}
	v.envelope, err = derive(key, "envelope")
	if err != nil {
		return nil, errStorage
	}
	v.item, err = derive(key, "item")
	if err != nil {
		return nil, errStorage
	}
	clear(key)
	if fresh {
		if err := v.save(state{Proof: sha256.Sum256([]byte(initialSetup))}); err != nil {
			return nil, err
		}
	} else {
		raw, err := v.envelope.Open(nil, nil, db, []byte("vault-v1"))
		if err != nil || json.Unmarshal(raw, &v.s) != nil {
			return nil, errStorage
		}
		if len(v.s.Secret) == 0 {
			t, err := readPrivate(filepath.Join(keys, "setup.txt"))
			proof := sha256.Sum256([]byte(strings.TrimSpace(string(t))))
			if err != nil || !hmac.Equal(proof[:], v.s.Proof[:]) {
				return nil, errStorage
			}
		}
	}
	ok = true
	return v, nil
}

// Above the normal write limit, permit only authentication changes, deletion
// and non-growing edits. Updates keep each sealed record's ID and position.
func growsRecords(before, after []sealed) bool {
	if len(before) != len(after) {
		return len(after) > len(before)
	}
	for i := range after {
		if len(after[i].Data) > len(before[i].Data) {
			return true
		}
	}
	return false
}

func (v *vault) save(next state) error {
	b, err := json.Marshal(next)
	if err != nil {
		return errStorage
	}
	size := len(b) + v.envelope.Overhead()
	if size > maxStoredVault || size > maxVault-stateHeadroom && growsRecords(v.s.Items, next.Items) {
		return errSize
	}
	data := v.envelope.Seal(nil, nil, b, []byte("vault-v1"))
	if err := atomicFile(filepath.Join(v.data, "vault.enc"), data); err != nil {
		// A directory sync failure can leave two plausible versions. Stop serving.
		v.broken = true
		return errStorage
	}
	v.s = next
	return nil
}
func (v *vault) seal(id string, r record) sealed {
	b, _ := json.Marshal(r)
	return sealed{id, v.item.Seal(nil, nil, b, []byte(id))}
}
func (v *vault) reveal(s sealed) (r record, err error) {
	b, err := v.item.Open(nil, nil, s.Data, []byte(s.ID))
	if err != nil || json.Unmarshal(b, &r) != nil {
		return record{}, errStorage
	}
	return r, nil
}
