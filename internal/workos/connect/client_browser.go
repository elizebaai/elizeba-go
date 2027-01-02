package connect

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/elizebaai/elizeba-go/internal/oauth"
)

// Login opens a public-client authorization flow on a temporary loopback port.
func (s *Source) Login(ctx context.Context, open func(string) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.ClientSecret != "" || open == nil {
		return errors.New("a public client and browser are required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return errors.New("cannot start loopback sign-in listener")
	}
	defer func() { _ = ln.Close() }()
	host := ln.Addr().String()
	redirect := "http://" + host + "/auth/callback"
	state := rand.Text()
	verifier, challenge := oauth.PKCE()
	params := url.Values{"response_type": {"code"}, "client_id": {s.cfg.ClientID}, "redirect_uri": {redirect}, "state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "scope": {"openid offline_access " + catalogScope}}
	result := make(chan string, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		q := r.URL.Query()
		if r.Host != host || r.Method != "GET" || r.URL.Path != "/auth/callback" || len(q["state"]) != 1 || q.Get("state") != state || len(q["iss"]) != 1 || q.Get("iss") != s.cfg.Issuer {
			http.Error(w, "Invalid callback", http.StatusBadRequest)
			return
		}
		code := ""
		if len(q["code"]) == 1 && !q.Has("error") {
			code = q.Get("code")
		}
		select {
		case result <- code:
			_, _ = io.WriteString(w, "Return to Elizeba to check sign-in. You can close this tab.")
		default:
			http.Error(w, "Callback already received", http.StatusConflict)
		}
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	stopped := make(chan struct{})
	go func() { _ = server.Serve(ln); close(stopped) }()
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if server.Shutdown(cleanup) != nil {
			_ = server.Close()
		}
	}()
	if err := open(s.cfg.Issuer + "/oauth2/authorize?" + params.Encode()); err != nil {
		return errors.New("cannot open the system browser")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-stopped:
		return errors.New("sign-in listener stopped")
	case code := <-result:
		if code == "" {
			return errors.New("browser sign-in was denied or incomplete")
		}
		unlock, err := s.store.Lock()
		if err != nil {
			return err
		}
		defer unlock()
		out, err := s.endpoint().AuthorizationCode(ctx, code, redirect, verifier)
		if err == nil && out.Refresh == "" {
			return errors.New("missing refresh token, enable offline_access")
		}
		return s.accept(out, err)
	}
}
