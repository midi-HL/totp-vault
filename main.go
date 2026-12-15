package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
	"unicode/utf8"
)

//go:embed web/*
var web embed.FS
var version = "dev"

func strictJSON(b []byte, dst any) error {
	if !utf8.Valid(b) {
		return errInput
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return errInput
	}
	return nil
}
func respond(w http.ResponseWriter, status int, obj object) {
	if status >= 400 {
		// Never echo request bodies, parsing errors, paths or form values.
		obj = object{"error": obj["error"]}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(obj)
}
func (v *vault) handler(addr string) http.Handler {
	slots := make(chan struct{}, 4)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		origin := r.Header.Get("Origin")
		if r.Host != addr || r.URL.RawQuery != "" || origin != "" && origin != "http://"+addr {
			w.WriteHeader(403)
			return
		}
		path := r.URL.Path
		if r.Method == "GET" && (path == "/" || path == "/app.js" || path == "/style.css" || path == "/mark.svg") {
			if path == "/" {
				path = "/index.html"
			}
			data, err := web.ReadFile("web" + path)
			if err != nil {
				w.WriteHeader(404)
				return
			}
			h.Set("Content-Type", mime.TypeByExtension(filepath.Ext(path)))
			w.Write(data)
			return
		}
		if path != "/api" && path != "/mcp" {
			w.WriteHeader(404)
			return
		}
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media != "application/json" || path == "/api" && (origin != "http://"+addr || r.Header.Get("X-Vault") != "1") || path == "/mcp" && (origin != "" || r.Header.Get("Sec-Fetch-Site") != "") {
			w.WriteHeader(403)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(503)
			return
		}
		limit := int64(128 << 10)
		if path == "/api" {
			limit = 12 << 20
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			respond(w, 413, object{"error": "请求过大或不完整"})
			return
		}
		if path == "/mcp" {
			reply := v.rpc(b)
			if reply == nil {
				w.WriteHeader(202)
				return
			}
			respond(w, 200, reply)
			return
		}
		var q request
		if strictJSON(b, &q) != nil {
			respond(w, 400, object{"error": errInput.Error()})
			return
		}
		out, err := v.run(q)
		if err != nil {
			status := 400
			switch err {
			case errDenied:
				status = 401
			case errLocked:
				status = 429
			case errUsed:
				status = 409
			case errStorage:
				status = 500
			}
			respond(w, status, object{"error": err.Error()})
			return
		}
		respond(w, 200, out)
	})
}
func start() error {
	home, homeErr := os.UserConfigDir()
	root := filepath.Join(home, "totp-vault")
	port := flag.Int("port", 17863, "local port")
	initOnly := flag.Bool("init-only", false, "initialize or verify the vault without serving HTTP")
	requireExisting := flag.Bool("require-existing", false, "fail instead of initializing missing vault files")
	setupDisplay := flag.String("setup-display", "", "operator-visible path for the one-time pairing code")
	data := flag.String("data", filepath.Join(root, "data"), "encrypted data directory")
	keys := flag.String("keys", filepath.Join(root, "keys"), "key directory")
	mcp := flag.Bool("mcp", false, "run the MCP stdio bridge")
	flag.Parse()
	if *port < 1 || *port > 65535 {
		return errors.New("invalid port")
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(*port))
	if *mcp {
		if *initOnly || *requireExisting {
			return errors.New("-mcp cannot be combined with vault initialization flags")
		}
		return bridge(addr)
	}
	if homeErr != nil && (!filepath.IsAbs(*data) || !filepath.IsAbs(*keys)) {
		return errors.New("no home directory, provide absolute -keys and -data paths")
	}
	v, err := openVault(*data, *keys, *requireExisting)
	if err != nil {
		return err
	}
	defer v.lock.Close()
	if *initOnly {
		return nil
	}
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	defer l.Close()
	fmt.Printf("TOTP Vault %s · http://%s/\n", version, addr)
	if len(v.s.Secret) == 0 {
		display := *setupDisplay
		if display == "" {
			display = filepath.Join(*keys, "setup.txt")
		}
		fmt.Println("Pairing code file:", display)
	}
	srv := &http.Server{Handler: v.handler(addr), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0)}
	return srv.Serve(l)
}
func main() {
	if err := start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
