// Package secrets manages secret metadata and ordered targets without accessing values.
package secrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	v3 "resty.dev/v3"

	"github.com/elizebaai/elizeba-go/resty"
	"github.com/elizebaai/elizeba-go/secrets/messages"
)

// Result carries the aggregate ETag required for the next configuration write.
type Result[T any] struct {
	Value T
	ETag  string
}

type HTTPError struct{ Status int }

func (e *HTTPError) Error() string { return fmt.Sprintf("catalog request failed (HTTP %d)", e.Status) }

type httpClient struct {
	http   *v3.Client
	token  string
	source TokenSource
}

// NewClientFromResty uses a caller-owned client. Configure HTTPS and disable redirects and retries.
func NewClientFromResty(c *v3.Client, token string) Client { return &httpClient{http: c, token: token} }

// TokenSource supplies credentials for a catalog request.
type TokenSource interface {
	Token(context.Context) (string, error)
}

func NewClientWithTokenSource(c *v3.Client, source TokenSource) Client {
	return &httpClient{http: c, source: source}
}

func send[T any](ctx context.Context, c *httpClient, method, path string, id, target uuid.UUID, tag string, body any, opts []resty.RequestOption) (Result[T], error) {
	var result Result[T]
	if c.http == nil || (c.source == nil && c.token == "") || (path != "/secrets" && id == uuid.Nil) ||
		(path == "/secrets/{id}/targets/{target}" && target == uuid.Nil) ||
		(method != http.MethodGet && path != "/secrets" && tag == "") {
		return result, errors.New("missing catalog client, identity or revision")
	}
	token := c.token
	if c.source != nil {
		var err error
		token, err = c.source.Token(ctx)
		if err != nil || token == "" {
			return result, errors.New("catalog authentication failed")
		}
	}
	req := c.http.R().SetContext(ctx).SetMethod(method).SetURL(path).SetPathParam("id", id.String()).SetPathParam("target", target.String()).SetAuthToken(token)
	if body != nil {
		req.SetBody(body)
	}
	if tag != "" {
		req.SetHeader("If-Match", tag)
	}
	if method != http.MethodDelete {
		req.SetResult(&result.Value)
	}
	resp, err := resty.WithRequestOptions(opts...)(req).Send()
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if resp != nil && resp.StatusCode() >= 400 {
		return result, &HTTPError{resp.StatusCode()}
	}
	if err != nil || resp == nil {
		return result, errors.New("catalog transport or decoding error")
	}
	want := http.StatusOK
	switch method {
	case http.MethodPost:
		want = http.StatusCreated
	case http.MethodDelete:
		want = http.StatusNoContent
	}
	if resp.StatusCode() != want {
		return result, &HTTPError{resp.StatusCode()}
	}
	result.ETag = resp.Header().Get("ETag")
	if path != "/secrets" && method != http.MethodDelete && result.ETag == "" {
		return result, errors.New("missing catalog revision")
	}
	return result, nil
}

func (c *httpClient) ListSecrets(ctx context.Context, opts ...resty.RequestOption) (Result[[]messages.PlatformSecret], error) {
	return send[[]messages.PlatformSecret](ctx, c, "GET", "/secrets", uuid.Nil, uuid.Nil, "", nil, opts)
}

func (c *httpClient) GetSecret(ctx context.Context, id uuid.UUID, opts ...resty.RequestOption) (Result[messages.PlatformSecret], error) {
	return send[messages.PlatformSecret](ctx, c, "GET", "/secrets/{id}", id, uuid.Nil, "", nil, opts)
}

func (c *httpClient) CreateSecret(ctx context.Context, in messages.SecretRequest, opts ...resty.RequestOption) (Result[messages.PlatformSecret], error) {
	return send[messages.PlatformSecret](ctx, c, "POST", "/secrets", uuid.Nil, uuid.Nil, "", in, opts)
}

func (c *httpClient) PatchSecret(ctx context.Context, id uuid.UUID, etag string, in messages.SecretRequest, opts ...resty.RequestOption) (Result[messages.PlatformSecret], error) {
	return send[messages.PlatformSecret](ctx, c, "PATCH", "/secrets/{id}", id, uuid.Nil, etag, in, opts)
}

func (c *httpClient) DeleteSecret(ctx context.Context, id uuid.UUID, etag string, opts ...resty.RequestOption) (Result[struct{}], error) {
	return send[struct{}](ctx, c, "DELETE", "/secrets/{id}", id, uuid.Nil, etag, nil, opts)
}

func (c *httpClient) ListTargets(ctx context.Context, id uuid.UUID, opts ...resty.RequestOption) (Result[[]messages.Target], error) {
	return send[[]messages.Target](ctx, c, "GET", "/secrets/{id}/targets", id, uuid.Nil, "", nil, opts)
}

func (c *httpClient) GetTarget(ctx context.Context, id uuid.UUID, target uuid.UUID, opts ...resty.RequestOption) (Result[messages.Target], error) {
	return send[messages.Target](ctx, c, "GET", "/secrets/{id}/targets/{target}", id, target, "", nil, opts)
}

func (c *httpClient) CreateTarget(ctx context.Context, id uuid.UUID, etag string, in messages.TargetRequest, opts ...resty.RequestOption) (Result[messages.Target], error) {
	return send[messages.Target](ctx, c, "POST", "/secrets/{id}/targets", id, uuid.Nil, etag, in, opts)
}

func (c *httpClient) PatchTarget(ctx context.Context, id uuid.UUID, target uuid.UUID, etag string, in messages.TargetRequest, opts ...resty.RequestOption) (Result[messages.Target], error) {
	return send[messages.Target](ctx, c, "PATCH", "/secrets/{id}/targets/{target}", id, target, etag, in, opts)
}

func (c *httpClient) DeleteTarget(ctx context.Context, id uuid.UUID, target uuid.UUID, etag string, opts ...resty.RequestOption) (Result[struct{}], error) {
	return send[struct{}](ctx, c, "DELETE", "/secrets/{id}/targets/{target}", id, target, etag, nil, opts)
}

type Client interface {
	ListSecrets(ctx context.Context, opts ...resty.RequestOption) (Result[[]messages.PlatformSecret], error)
	GetSecret(ctx context.Context, id uuid.UUID, opts ...resty.RequestOption) (Result[messages.PlatformSecret], error)
	CreateSecret(ctx context.Context, in messages.SecretRequest, opts ...resty.RequestOption) (Result[messages.PlatformSecret], error)
	PatchSecret(ctx context.Context, id uuid.UUID, etag string, in messages.SecretRequest, opts ...resty.RequestOption) (Result[messages.PlatformSecret], error)
	DeleteSecret(ctx context.Context, id uuid.UUID, etag string, opts ...resty.RequestOption) (Result[struct{}], error)
	ListTargets(ctx context.Context, id uuid.UUID, opts ...resty.RequestOption) (Result[[]messages.Target], error)
	GetTarget(ctx context.Context, id uuid.UUID, target uuid.UUID, opts ...resty.RequestOption) (Result[messages.Target], error)
	CreateTarget(ctx context.Context, id uuid.UUID, etag string, in messages.TargetRequest, opts ...resty.RequestOption) (Result[messages.Target], error)
	PatchTarget(ctx context.Context, id uuid.UUID, target uuid.UUID, etag string, in messages.TargetRequest, opts ...resty.RequestOption) (Result[messages.Target], error)
	DeleteTarget(ctx context.Context, id uuid.UUID, target uuid.UUID, etag string, opts ...resty.RequestOption) (Result[struct{}], error)
}
