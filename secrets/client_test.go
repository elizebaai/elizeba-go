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
