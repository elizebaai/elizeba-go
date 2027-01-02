package connect

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type memoryStore struct{ value string }

func (m *memoryStore) Lock() (func(), error) { return func() {}, nil }
func (m *memoryStore) Read() (string, error) { return m.value, nil }
func (m *memoryStore) Write(v string) error  { m.value = v; return nil }
func (m *memoryStore) Delete() error         { m.value = ""; return nil }

func TestBrowser(t *testing.T) {
	challenge := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/oauth2/token" || r.FormValue("client_secret") != "" || r.FormValue("client_id") != "client_cli" {
			t.Error("wrong public request")
		}
		switch r.FormValue("grant_type") {
		case "authorization_code":
			sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != <-challenge || r.FormValue("code") != "fixture" {
				t.Error("invalid code exchange")
			}
		case "refresh_token":
			if r.FormValue("refresh_token") != "first" {
				t.Error("refresh token missing")
			}
		default:
			t.Error("wrong grant")
		}
		w.Header().Set("Content-Type", "application/json")
		refresh := "first"
		if r.FormValue("grant_type") == "refresh_token" {
			refresh = "second"
		}
		if _, err := fmt.Fprintf(w, `{"access_token":"synthetic","token_type":"Bearer","expires_in":3600,"refresh_token":"%s"}`, refresh); err != nil {
			t.Error("could not write fixture response")
		}
	}))
	defer server.Close()
	store := &memoryStore{}
	src := &Source{cfg: ClientConfig{Issuer: server.URL, ClientID: "client_cli"}, store: store, httpClient: server.Client()}
	err := src.Login(t.Context(), func(target string) error {
		u, err := url.Parse(target)
		if err != nil {
			return err
		}
		q := u.Query()
		if u.Path != "/oauth2/authorize" || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Has("client_secret") || !strings.Contains(q.Get("scope"), catalogScope) {
			t.Fatal("invalid authorization")
		}
		challenge <- q.Get("code_challenge")
		for _, check := range []struct {
			state, issuer string
			status        int
		}{{"wrong", server.URL, 400}, {q.Get("state"), "wrong", 400}, {q.Get("state"), server.URL, 200}} {
			params := url.Values{"state": {check.state}, "iss": {check.issuer}, "code": {"fixture"}}
			resp, err := http.Get(q.Get("redirect_uri") + "?" + params.Encode())
			if err != nil {
				return err
			}
			if err := resp.Body.Close(); err != nil {
				return err
			}
			if resp.StatusCode != check.status {
				t.Fatal("wrong callback status")
			}
		}
		return nil
	})
	if err != nil || store.value != "first" {
		t.Fatal("browser login failed", err)
	}
	src.until = time.Time{}
	if v, err := src.Token(t.Context()); err != nil || v == "" || store.value != "second" {
		t.Fatal("refresh failed", err)
	}
	if src.Logout() != nil || store.value != "" {
		t.Fatal("logout failed")
	}
	if _, err := src.Token(t.Context()); err == nil {
		t.Fatal("token survived logout")
	}
}

func TestMachine(t *testing.T) {
	calls := make(chan bool, 3)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- true
		if r.FormValue("grant_type") != "client_credentials" || r.FormValue("client_secret") != "fixture" || r.FormValue("client_id") != "client_ci" {
			t.Error("wrong machine credentials")
		}
		w.Header().Set("Content-Type", "application/json")
		if len(calls) > 1 {
			http.Error(w, "fixture", http.StatusUnauthorized)
			return
		}
		if _, err := fmt.Fprint(w, `{"access_token":"synthetic","token_type":"Bearer","expires_in":3600}`); err != nil {
			t.Error("could not write fixture response")
		}
	}))
	defer server.Close()
	src := &Source{cfg: ClientConfig{Issuer: server.URL, ClientID: "client_ci", ClientSecret: "fixture"}, httpClient: server.Client()}
	for range 2 {
		if _, err := src.Token(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(calls) != 1 {
		t.Fatal("expected a cached access token")
	}
	src.until = time.Time{}
	if v, err := src.Token(t.Context()); v != "" || err == nil || strings.Contains(err.Error(), "fixture") {
		t.Fatal("failed exchange exposed credentials")
	}
}

func TestClientStoreBoundary(t *testing.T) {
	cfg := ClientConfig{Endpoint: "https://api.example.invalid", Issuer: "https://issuer.example.invalid", ClientID: "client_cli"}
	if _, err := NewClient(cfg, nil); err == nil {
		t.Fatal("missing credential store")
	}
	if _, err := NewClient(cfg, &memoryStore{}); err != nil {
		t.Fatal(err)
	}
	cfg.ClientSecret = "fixture"
	src, err := NewClient(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if src.Login(t.Context(), func(string) error { t.Fatal("machine opened browser"); return nil }) == nil || src.Logout() == nil {
		t.Fatal("machine used interactive session")
	}
}
