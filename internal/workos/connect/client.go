package connect

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/elizebaai/elizeba-go/internal/oauth"
)

type CredentialStore interface {
	Lock() (func(), error)
	Read() (string, error)
	Write(string) error
	Delete() error
}

type Source struct {
	cfg        ClientConfig
	store      CredentialStore
	mu         sync.Mutex
	token      string
	until      time.Time
	httpClient *http.Client
}

// NewClient requires a credential store only for a public client.
func NewClient(c ClientConfig, store CredentialStore) (*Source, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.ClientSecret == "" && store == nil {
		return nil, errors.New("interactive login requires a credential store")
	}
	return &Source{cfg: c, store: store}, nil
}

func (s *Source) endpoint() oauth.TokenEndpoint {
	return oauth.TokenEndpoint{ClientID: s.cfg.ClientID, URL: s.cfg.Issuer + "/oauth2/token", HTTPClient: s.httpClient}
}

func (s *Source) accept(out oauth.Tokens, err error) error {
	if err != nil {
		return err
	}
	if s.cfg.ClientSecret == "" && out.Refresh != "" {
		if err := s.store.Write(out.Refresh); err != nil {
			return err
		}
	}
	s.token = out.Access
	s.until = out.ValidUntil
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
	if s.cfg.ClientSecret != "" {
		return s.cached(s.endpoint().ClientCredentials(ctx, s.cfg.ClientSecret))
	}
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
	return s.cached(s.endpoint().Refresh(ctx, token))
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

func (s *Source) cached(out oauth.Tokens, err error) (string, error) {
	if err := s.accept(out, err); err != nil {
		return "", err
	}
	return s.token, nil
}
