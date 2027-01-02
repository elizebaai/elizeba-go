package secrets

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	v3 "resty.dev/v3"

	"github.com/elizebaai/elizeba-go/secrets/messages"
)

func TestPatch(t *testing.T) {
	id, target := uuid.New(), uuid.New()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != "PATCH" || r.URL.Path != "/secrets/"+id.String()+"/targets/"+target.String() || strings.TrimSpace(string(b)) != `{"position":0}` || r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("wrong wire request")
		}
		if r.Header.Get("If-Match") != `"2"` {
			http.Error(w, "private details", http.StatusPreconditionFailed)
			return
		}
		w.Header().Set("ETag", `"3"`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"`+target.String()+`","position":0}`)
	}))
	defer s.Close()
	transport := v3.NewWithClient(s.Client()).SetBaseURL(s.URL)
	defer func() { _ = transport.Close() }()
	c := NewClientFromResty(transport, "synthetic")
	zero := 0
	in := messages.TargetRequest{Position: &zero}
	got, err := c.PatchTarget(t.Context(), id, target, `"2"`, in)
	if err != nil || got.Value.ID != target || got.ETag != `"3"` {
		t.Fatal("unexpected response", err)
	}
	_, err = c.PatchTarget(t.Context(), id, target, `"1"`, in)
	var status *HTTPError
	if !errors.As(err, &status) || status.Status != 412 || err.Error() != "catalog request failed (HTTP 412)" {
		t.Fatal("unexpected conflict")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = c.ListSecrets(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("expected cancellation")
	}
}

func TestCatalogCRUD(t *testing.T) {
	id := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	child := uuid.MustParse("00000000-0000-4000-8000-000000000002")
	root := "/secrets/" + id.String()
	targets := root + "/targets"
	item := targets + "/" + child.String()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("missing identity")
		}
		if r.Method != "GET" && r.URL.Path != "/secrets" && r.Header.Get("If-Match") != `"1"` {
			t.Error("missing revision")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"1"`)
		if r.Method == "DELETE" {
			if r.URL.Path != root && r.URL.Path != item {
				t.Error("wrong delete path")
			}
			w.WriteHeader(204)
			return
		}
		if r.Method == "POST" {
			w.WriteHeader(201)
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /secrets", "GET " + targets:
			_, _ = io.WriteString(w, "[]")
		case "POST /secrets", "GET " + root, "PATCH " + root:
			if r.Method == "PATCH" {
				b, _ := io.ReadAll(r.Body)
				if strings.TrimSpace(string(b)) != `{"rotation_policy":null}` {
					t.Error("unexpected patch")
				}
			}
			_, _ = io.WriteString(w, `{"id":"`+id.String()+`"}`)
		case "POST " + targets, "GET " + item:
			_, _ = io.WriteString(w, `{"id":"`+child.String()+`"}`)
		default:
			t.Error("unexpected route")
		}
	}))
	defer srv.Close()
	transport := v3.NewWithClient(srv.Client()).SetBaseURL(srv.URL)
	defer func() { _ = transport.Close() }()
	c := NewClientFromResty(transport, "synthetic")
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := c.ListSecrets(ctx)
	check(err)
	created, err := c.CreateSecret(ctx, messages.SecretRequest{})
	check(err)
	got, err := c.GetSecret(ctx, created.Value.ID)
	check(err)
	_, err = c.PatchSecret(ctx, id, got.ETag, messages.SecretRequest{RotationPolicy: []byte("null")})
	check(err)
	list, err := c.ListTargets(ctx, id)
	check(err)
	target, err := c.CreateTarget(ctx, id, list.ETag, messages.TargetRequest{})
	check(err)
	read, err := c.GetTarget(ctx, id, target.Value.ID)
	check(err)
	_, err = c.DeleteTarget(ctx, id, read.Value.ID, read.ETag)
	check(err)
	_, err = c.DeleteSecret(ctx, id, got.ETag)
	check(err)
}

type changingToken struct{ token string }

func (s *changingToken) Token(context.Context) (string, error) { return s.token, nil }
func TestTokenSource(t *testing.T) {
	headers := make(chan string, 3)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"1"`)
		_, _ = io.WriteString(w, "[]")
	}))
	defer server.Close()
	transport := v3.NewWithClient(server.Client()).SetBaseURL(server.URL)
	defer func() { _ = transport.Close() }()
	source := &changingToken{}
	api := NewClientWithTokenSource(transport, source)
	for _, value := range []string{"first", "second"} {
		source.token = value
		if _, err := api.ListSecrets(t.Context()); err != nil {
			t.Fatal(err)
		}
		if <-headers != "Bearer "+value {
			t.Fatal("stale authorization")
		}
	}
	source.token = ""
	if _, err := api.ListSecrets(t.Context()); err == nil || len(headers) > 0 {
		t.Fatal("request without credentials")
	}
}
