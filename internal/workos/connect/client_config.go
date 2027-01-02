// Package connect obtains WorkOS Connect access tokens for the Elizeba catalog.
package connect

import (
	"errors"
	"net/url"
	"regexp"
)

const catalogScope = "secrets:catalog:manage:platform"

type ClientConfig struct {
	Endpoint     string
	Issuer       string
	ClientID     string
	ClientSecret string
}

var applicationID = regexp.MustCompile("^client_[a-zA-Z0-9]+$")

func (c ClientConfig) Validate() error {
	issuer, err := url.Parse(c.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || c.Issuer != "https://"+issuer.Host || !applicationID.MatchString(c.ClientID) {
		return errors.New("invalid WorkOS Connect HTTPS origin or application ID")
	}
	api, err := url.Parse(c.Endpoint)
	if err != nil || api.Scheme != "https" || api.Hostname() == "" || api.User != nil || api.RawQuery != "" || api.ForceQuery || api.Fragment != "" {
		return errors.New("invalid Elizeba HTTPS endpoint")
	}
	return nil
}
