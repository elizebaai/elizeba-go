// Package connect obtains WorkOS Connect access tokens for the Elizeba catalog.
package connect

import (
	"errors"
	"net/url"
	"regexp"

	"github.com/elizebaai/elizeba-go/internal/keychain"
)

const catalogScope = "secrets:catalog:manage:platform"

type Config struct {
	Endpoint     string
	Issuer       string
	ClientID     string
	ClientSecret string
}

var clientID = regexp.MustCompile("^client_[a-zA-Z0-9]+$")

func (c Config) Validate() error {
	issuer, err := url.Parse(c.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || c.Issuer != "https://"+issuer.Host || !clientID.MatchString(c.ClientID) {
		return errors.New("invalid WorkOS Connect HTTPS origin or application ID")
	}
	api, err := url.Parse(c.Endpoint)
	if err != nil || api.Scheme != "https" || api.Hostname() == "" || api.User != nil || api.RawQuery != "" || api.ForceQuery || api.Fragment != "" {
		return errors.New("invalid Elizeba HTTPS endpoint")
	}
	return nil
}

// New uses a separate OS credential per endpoint, issuer and public client.
// Supplying a client secret selects machine authentication exclusively.
func New(c Config) (*Source, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &Source{cfg: c, store: keychain.New("connect\x00"+c.Endpoint+"\x00"+c.Issuer, c.ClientID)}, nil
}
