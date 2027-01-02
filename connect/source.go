package connect

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"resty.dev/v3"
)

type credentialStore interface {
	Lock() (func(), error)
	Read() (string, error)
	Write(string) error
	Delete() error
}

type Source struct {
	cfg        Config
	store      credentialStore
	mu         sync.Mutex
	token      string
	until      time.Time
	httpClient *http.Client
}

type response struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Type    string `json:"token_type"`
	Expires int64  `json:"expires_in"`
}

func (s *Source) exchange(ctx context.Context, fields map[string]string) error {
	fields["client_id"] = s.cfg.ClientID
	var client *resty.Client
	if s.httpClient != nil {
		client = resty.NewWithClient(s.httpClient)
	} else {
		client = resty.New()
	}
	defer client.Close()
	client.SetRedirectPolicy(resty.RedirectNoPolicy()).SetRetryCount(0).SetTimeout(15 * time.Second).SetResponseBodyLimit(1 << 20)
	var out response
	start := time.Now()
	r, err := client.R().SetContext(ctx).SetFormData(fields).SetResult(&out).Post(s.cfg.Issuer + "/oauth2/token")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || r.StatusCode() != http.StatusOK || !strings.EqualFold(out.Type, "Bearer") || out.Access == "" || out.Expires <= 0 || out.Expires > 86400 {
		return errors.New("WorkOS Connect authentication failed")
	}
	if s.cfg.ClientSecret == "" {
		if out.Refresh == "" && fields["grant_type"] == "authorization_code" {
			return errors.New("missing refresh token, enable offline_access")
		}
		if out.Refresh != "" {
			if err := s.store.Write(out.Refresh); err != nil {
				return err
			}
		}
	}
	s.token = out.Access
	s.until = start.Add(time.Duration(out.Expires)*time.Second - 30*time.Second)
	return nil
}

// Token refreshes before expiry and never switches identities after a failure.
func (s *Source) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if time.Now().Before(s.until) {
		return s.token, nil
	}
	fields := map[string]string{}
	if s.cfg.ClientSecret != "" {
		fields["grant_type"] = "client_credentials"
		fields["client_secret"] = s.cfg.ClientSecret
	} else {
		unlock, err := s.store.Lock()
		if err != nil {
			return "", err
		}
		defer unlock()
		token, err := s.store.Read()
		if err != nil {
			return "", err
		}
		if token == "" {
			return "", errors.New("run elizeba auth login first")
		}
		fields["grant_type"] = "refresh_token"
		fields["refresh_token"] = token
	}
	if err := s.exchange(ctx, fields); err != nil {
		return "", err
	}
	return s.token, nil
}

// Logout clears local credentials. It does not revoke a remote grant.
func (s *Source) Logout() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.ClientSecret != "" {
		return errors.New("machine credentials do not use local login")
	}
	unlock, err := s.store.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.token = ""
	s.until = time.Time{}
	return s.store.Delete()
}
