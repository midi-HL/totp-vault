package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const maxVault = 24 << 20

var errStorage = errors.New("无法安全读写密码库，请检查文件、权限和磁盘空间")
var errSize = errors.New("超出密码库容量，请分批处理或清理记录")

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
	b := make([]byte, 20)
	rand.Read(b)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}
func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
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
	if !f.Mode().IsRegular() || f.Size() > maxVault || runtime.GOOS != "windows" && f.Mode().Perm() != 0600 {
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
func openVault(data, keys string) (*vault, error) {
	if privateDir(data) != nil || privateDir(keys) != nil {
		return nil, errStorage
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
	v := &vault{data: data, keys: keys, now: time.Now, lock: file}
	db, de := readPrivate(filepath.Join(data, "vault.enc"))
	key, ke := readPrivate(filepath.Join(keys, "master.key"))
	fresh := os.IsNotExist(de) && os.IsNotExist(ke)
	if fresh {
		key = make([]byte, 32)
		rand.Read(key)
		if atomicFile(filepath.Join(keys, "master.key"), key) != nil {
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
		setup := token()
		if atomicFile(filepath.Join(keys, "setup.txt"), []byte(setup+"\n")) != nil {
			return nil, errStorage
		}
		if err := v.save(state{Proof: sha256.Sum256([]byte(setup))}); err != nil {
			return nil, err
		}
	} else {
		raw, err := v.envelope.Open(nil, nil, db, []byte("vault-v1"))
		if err != nil || json.Unmarshal(raw, &v.s) != nil {
			return nil, errStorage
		}
		if len(v.s.Secret) == 0 {
			t, err := readPrivate(filepath.Join(keys, "setup.txt"))
			if err != nil || sha256.Sum256([]byte(strings.TrimSpace(string(t)))) != v.s.Proof {
				return nil, errStorage
			}
		}
	}
	ok = true
	return v, nil
}
func (v *vault) save(next state) error {
	b, err := json.Marshal(next)
	if err != nil {
		return errStorage
	}
	if len(b)+v.envelope.Overhead() > maxVault {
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
