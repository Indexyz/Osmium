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
	// Both token_file and auth_key_file together must fail.
	if _, err := config.LoadAgent(write("both-tok.json", `{"server_url":"wss://s:8443","token_file":"/t","auth_key_file":"/k"}`)); err == nil {
		t.Fatal("accepted agent config with both token_file and auth_key_file")
	}
	// Valid token_file + node_labels + node_labels_file must succeed.
	cfg, err := config.LoadAgent(write("tok.json", `{"server_url":"wss://s:8443","token_file":"/run/secrets/tok","node_labels":{"role":"worker"},"node_labels_file":"/run/osmium/labels"}`))
	if err != nil {
		t.Fatalf("LoadAgent(token_file+node_labels_file) failed: %v", err)
	}
	if cfg.TokenFile != "/run/secrets/tok" || cfg.NodeLabelsFile != "/run/osmium/labels" || cfg.NodeLabels["role"] != "worker" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	// Invalid inline node_labels key or control-character value must fail.
	if _, err := config.LoadAgent(write("bad-lbl-key.json", `{"server_url":"wss://s:8443","token_file":"/t","node_labels":{"bad key!":"v"}}`)); err == nil {
		t.Fatal("accepted invalid inline node_labels key")
	}
	if _, err := config.LoadAgent(write("bad-lbl-val.json", `{"server_url":"wss://s:8443","token_file":"/t","node_labels":{"az":"bad\nval"}}`)); err == nil {
		t.Fatal("accepted control character in inline node_labels value")
	}
	// Valid dns_server (IP and IP:port) must succeed; hostname or bad port must fail.
	if cfg, err := config.LoadAgent(write("dns-ok.json", `{"server_url":"wss://s:8443","token_file":"/t","dns_server":"127.0.0.1:5353"}`)); err != nil || cfg.DNSServer != "127.0.0.1:5353" {
		t.Fatalf("LoadAgent(dns_server) got cfg=%+v err=%v", cfg, err)
	}
	if _, err := config.LoadAgent(write("dns-bad-host.json", `{"server_url":"wss://s:8443","token_file":"/t","dns_server":"dns.example.com:53"}`)); err == nil {
		t.Fatal("accepted hostname in dns_server")
	}
	if _, err := config.LoadAgent(write("dns-bad-port.json", `{"server_url":"wss://s:8443","token_file":"/t","dns_server":"127.0.0.1:99999"}`)); err == nil {
		t.Fatal("accepted out-of-range port in dns_server")
	}
}
