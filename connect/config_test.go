package connect

import "testing"

func TestConfig(t *testing.T) {
	c := Config{Endpoint: "https://api.example.test", Issuer: "https://login.example.test", ClientID: "client_cli"}
	if _, err := New(c); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "http://api.test", "https://a@b", "https://host?key=test"} {
		invalid := c
		invalid.Endpoint = bad
		if invalid.Validate() == nil {
			t.Fatal("unsafe endpoint")
		}
		invalid = c
		invalid.Issuer = bad
		if invalid.Validate() == nil {
			t.Fatal("unsafe issuer")
		}
	}
	c.ClientID = ""
	if c.Validate() == nil {
		t.Fatal("empty client")
	}
}
