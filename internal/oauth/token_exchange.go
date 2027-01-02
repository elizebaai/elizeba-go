package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"resty.dev/v3"
)

// PKCE returns an independent verifier and its S256 challenge.
func PKCE() (string, string) {
	verifier := rand.Text() + rand.Text()
	digest := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(digest[:])
}

type TokenEndpoint struct {
	URL        string
	ClientID   string
	HTTPClient *http.Client
}

func (e TokenEndpoint) AuthorizationCode(ctx context.Context, code, redirect, verifier string) (Tokens, error) {
	return e.exchange(ctx, map[string]string{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": verifier})
}
func (e TokenEndpoint) Refresh(ctx context.Context, refresh string) (Tokens, error) {
	return e.exchange(ctx, map[string]string{"grant_type": "refresh_token", "refresh_token": refresh})
}
func (e TokenEndpoint) ClientCredentials(ctx context.Context, secret string) (Tokens, error) {
	return e.exchange(ctx, map[string]string{"grant_type": "client_credentials", "client_secret": secret})
}

type Tokens struct {
	Access     string    `json:"access_token"`
	Refresh    string    `json:"refresh_token"`
	Type       string    `json:"token_type"`
	ValidUntil time.Time `json:"-"`
	Expires    int64     `json:"expires_in"`
}

func (e TokenEndpoint) exchange(ctx context.Context, fields map[string]string) (Tokens, error) {
	u, err := url.Parse(e.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || e.ClientID == "" {
		return Tokens{}, errors.New("invalid OAuth token endpoint")
	}
	fields["client_id"] = e.ClientID
	var client *resty.Client
	if e.HTTPClient != nil {
		client = resty.NewWithClient(e.HTTPClient)
	} else {
		client = resty.New()
	}
	defer func() { _ = client.Close() }()
	client.SetRedirectPolicy(resty.RedirectNoPolicy()).SetRetryCount(0).SetTimeout(15 * time.Second).SetResponseBodyLimit(1 << 20)
	var out Tokens
	start := time.Now()
	r, err := client.R().SetContext(ctx).SetFormData(fields).SetResult(&out).Post(e.URL)
	if ctx.Err() != nil {
		return Tokens{}, ctx.Err()
	}
	if err != nil || r.StatusCode() != http.StatusOK || !strings.EqualFold(out.Type, "Bearer") || out.Access == "" || out.Expires <= 0 || out.Expires > 86400 {
		return Tokens{}, errors.New("OAuth token exchange failed")
	}
	out.ValidUntil = start.Add(time.Duration(out.Expires)*time.Second - 30*time.Second)
	return out, nil
}
