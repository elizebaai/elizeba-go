// Package connect binds WorkOS Connect to the local OS keychain.
package connect

import (
	"github.com/elizebaai/elizeba-go/internal/keychain"
	workos "github.com/elizebaai/elizeba-go/internal/workos/connect"
)

type Config = workos.ClientConfig
type Source = workos.Source

// New separates browser sessions by endpoint, issuer and application.
func New(c Config) (*Source, error) {
	if c.ClientSecret != "" {
		return workos.NewClient(c, nil)
	}
	return workos.NewClient(c, keychain.New("connect\x00"+c.Endpoint+"\x00"+c.Issuer, c.ClientID))
}
