package oauth

import (
	"context"
	"testing"
)

func TestUnsafeTokenEndpoint(t *testing.T) {
	for _, address := range []string{"http://example.invalid", "https://user@example.invalid", "https://example.invalid?key=test"} {
		e := TokenEndpoint{URL: address, ClientID: "example"}
		if _, err := e.ClientCredentials(context.Background(), "fixture"); err == nil {
			t.Fatal("unsafe endpoint")
		}
	}
}
