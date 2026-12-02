package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/indexyz/osmium/internal/authz"
	"github.com/indexyz/osmium/internal/config"
)

// The shipped examples must stay loadable.
func TestExamplesLoad(t *testing.T) {
	if _, err := config.LoadServer("../../examples/server.example.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadAgent("../../examples/agent.example.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadAgent("../../examples/agent-authkey.example.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := authz.LoadFile("../../examples/policy.example.json"); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAgentAuthModes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, raw string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Missing both mTLS and auth_key must fail.
	if _, err := config.LoadAgent(write("none.json", `{"server_url":"wss://s:8443"}`)); err == nil {
		t.Fatal("accepted agent config with no credential")
	}
	// Half mTLS must fail.
	if _, err := config.LoadAgent(write("half.json", `{"server_url":"wss://s:8443","client_cert":"/c.pem"}`)); err == nil {
		t.Fatal("accepted agent config with client_cert but no client_key")
	}
	// Both auth_key and auth_key_file together must fail.
	if _, err := config.LoadAgent(write("both-ak.json", `{"server_url":"wss://s:8443","auth_key":"osm_ak_example","auth_key_file":"/k"}`)); err == nil {
		t.Fatal("accepted agent config with both auth_key and auth_key_file")
	}
}
