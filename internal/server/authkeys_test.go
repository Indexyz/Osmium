package server_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/indexyz/osmium/internal/authz"
	"github.com/indexyz/osmium/internal/server"
)

func server_DirectCertDefaults() server.DirectCertConfig {
	return server.DirectCertConfig{
		DefaultHostTTL: 60 * time.Second,
		DefaultRoleTTL: 4 * time.Hour,
		MaxRoleTTL:     8 * time.Hour,
	}
}

func newTestAuthKeyManager() (*authz.AuthKeyManager, error) {
	return authz.NewAuthKeyManager(nil)
}

func mustGrant(t *testing.T, raw string) authz.Grant {
	t.Helper()
	var g authz.Grant
	if err := json.Unmarshal([]byte(raw), &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func enrollViaManager(m *authz.AuthKeyManager, rawKey string, st *authz.Store, hostID, hk string) (*authz.EnrollResult, error) {
	return m.EnrollNode(time.Now(), rawKey, st, authz.EnrollRequest{
		HostID:      hostID,
		SSHHostKeys: []string{hk},
	})
}

func TestAdminAuthKeysAPIAndHostProvenance(t *testing.T) {
	f := newDirectFixture(t, server_DirectCertDefaults())
	authKeys, err := newTestAuthKeyManager()
	if err != nil {
		t.Fatal(err)
	}
	f.srv.AuthKeys = authKeys
	f.hub.SetAuthKeys(authKeys)

	aliceC, aliceCSRF, _ := f.login(t, "alice", "ops")
	adminC, adminCSRF, _ := f.login(t, "root", "admins")

	doJSON := func(c *http.Client, method, path, csrf, body string) (*http.Response, []byte) {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, f.web.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
			req.Header.Set("Origin", f.web.URL)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	// 1. Negative: non-admin rejected on GET/POST/DELETE, and admin without CSRF rejected on POST.
	if r, _ := doJSON(aliceC, http.MethodGet, "/api/v1/admin/auth-keys", "", ""); r.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin list auth-keys: %d, want 403", r.StatusCode)
	}
	if r, _ := doJSON(aliceC, http.MethodPost, "/api/v1/admin/auth-keys", aliceCSRF, `{"name":"x","reusable":true}`); r.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin create auth-key: %d, want 403", r.StatusCode)
	}
	if r, _ := doJSON(adminC, http.MethodPost, "/api/v1/admin/auth-keys", "", `{"name":"x","reusable":true}`); r.StatusCode != http.StatusForbidden {
		t.Fatalf("admin create without CSRF: %d, want 403", r.StatusCode)
	}

	// 2. Create a reusable ephemeral Auth Key with TTL and preset policy_labels + allowed_login_users.
	r, b := doJSON(adminC, http.MethodPost, "/api/v1/admin/auth-keys", adminCSRF, `{
		"name": "k8s-ephemeral-nodes",
		"ttl": "24h",
		"reusable": true,
		"ephemeral": true,
		"policy_labels": {"env": "prod", "role": "worker"},
		"allowed_login_users": ["ops"]
	}`)
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create auth key failed: %d %s", r.StatusCode, b)
	}
	var created struct {
		Key     string `json:"key"`
		AuthKey struct {
			ID         string            `json:"id"`
			Name       string            `json:"name"`
			KeyPrefix  string            `json:"key_prefix"`
			Status     string            `json:"status"`
			Reusable   bool              `json:"reusable"`
			Ephemeral  bool              `json:"ephemeral"`
			Labels     map[string]string `json:"policy_labels"`
			LoginUsers []string          `json:"allowed_login_users"`
		} `json:"auth_key"`
	}
	if err := json.Unmarshal(b, &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Key, "osm_ak_") || created.AuthKey.Status != "active" || !created.AuthKey.Ephemeral {
		t.Fatalf("unexpected created auth key: %+v", created)
	}

	// Enroll a host using this Auth Key, add a label grant for ops, and verify GET /api/v1/hosts
	// exposes auth_key_id & ephemeral while GET /api/v1/admin/auth-keys reports active_node_count=1 and never leaks raw key!
	if _, err := f.store.UpsertGrant(mustGrant(t, `{"id":"g-workers","subjects":[{"group":"ops"},{"group":"admins"}],"hosts":{"labels":{"env":"prod","role":"worker"}},"logins":["ops"]}`)); err != nil {
		t.Fatal(err)
	}
	enrolled, err := enrollViaManager(authKeys, created.Key, f.store, "worker-01", srvHostKey)
	if err != nil {
		t.Fatal(err)
	}

	rList, bList := doJSON(adminC, http.MethodGet, "/api/v1/admin/auth-keys", "", "")
	if rList.StatusCode != http.StatusOK || strings.Contains(string(bList), created.Key) {
		t.Fatalf("list auth keys leaked raw key or failed: %d %s", rList.StatusCode, bList)
	}
	var listOut struct {
		Items []struct {
			ID              string `json:"id"`
			Status          string `json:"status"`
			UsedCount       int    `json:"used_count"`
			ActiveNodeCount int    `json:"active_node_count"`
		} `json:"items"`
	}
	_ = json.Unmarshal(bList, &listOut)
	if len(listOut.Items) != 1 || listOut.Items[0].UsedCount != 1 || listOut.Items[0].ActiveNodeCount != 1 {
		t.Fatalf("unexpected list items: %+v", listOut.Items)
	}

	rHosts, bHosts := doJSON(aliceC, http.MethodGet, "/api/v1/hosts?label=role=worker", "", "")
	if rHosts.StatusCode != http.StatusOK {
		t.Fatalf("list hosts failed: %d %s", rHosts.StatusCode, bHosts)
	}
	var hostsOut struct {
		Items []struct {
			ID        string `json:"id"`
			AuthKeyID string `json:"auth_key_id"`
			Ephemeral bool   `json:"ephemeral"`
		} `json:"items"`
	}
	_ = json.Unmarshal(bHosts, &hostsOut)
	if len(hostsOut.Items) != 1 || hostsOut.Items[0].ID != "worker-01" || hostsOut.Items[0].AuthKeyID != created.AuthKey.ID || !hostsOut.Items[0].Ephemeral {
		t.Fatalf("host provenance missing from /api/v1/hosts: %+v", hostsOut.Items)
	}

	// Admin updating worker-01 via PUT /api/v1/admin/hosts/worker-01 without sending token_hash
	// must preserve Agent.TokenHash + AuthKeyID internally while redacting token_hash in HTTP JSON!
	rUpd, bUpd := doJSON(adminC, http.MethodPut, "/api/v1/admin/hosts/worker-01", adminCSRF, `{
		"display_name": "Worker 01 Updated",
		"policy_labels": {"env": "prod", "role": "worker", "zone": "ap-east"},
		"allowed_login_users": ["ops"],
		"ephemeral": true,
		"ssh_host_keys": ["`+srvHostKey+`"]
	}`)
	if rUpd.StatusCode != http.StatusOK {
		t.Fatalf("admin update enrolled host failed: %d %s", rUpd.StatusCode, bUpd)
	}
	if strings.Contains(string(bUpd), "token_hash") {
		t.Fatalf("PUT /api/v1/admin/hosts leaked token_hash: %s", bUpd)
	}
	afterHost, _ := f.store.Current().Host("worker-01")
	if afterHost.AuthKeyID != created.AuthKey.ID || afterHost.Agent.TokenHash != enrolled.Host.Agent.TokenHash {
		t.Fatalf("admin update lost provenance or token_hash: %+v", afterHost)
	}

	// Revoke & Delete Auth Key.
	rRev, bRev := doJSON(adminC, http.MethodPost, "/api/v1/admin/auth-keys/"+created.AuthKey.ID+"/revoke", adminCSRF, "")
	if rRev.StatusCode != http.StatusOK || !strings.Contains(string(bRev), `"status":"revoked"`) {
		t.Fatalf("revoke failed: %d %s", rRev.StatusCode, bRev)
	}
	rDel, _ := doJSON(adminC, http.MethodDelete, "/api/v1/admin/auth-keys/"+created.AuthKey.ID, adminCSRF, "")
	if rDel.StatusCode != http.StatusOK {
		t.Fatalf("delete failed: %d", rDel.StatusCode)
	}
}
