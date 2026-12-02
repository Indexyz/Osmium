package authz

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthKeyLifecycleAndNegativeCases(t *testing.T) {
	st := NewStore(mustParse(t, doc(`{"id":"g-prod","subjects":[{"user_id":"u-alice"}],"hosts":{"labels":{"env":"prod","tier":"edge"}},"logins":["ops","ubuntu"]}`)))
	mgr, err := NewAuthKeyManager(nil)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Negative Create validations: past expiry, invalid label key, invalid login user.
	past := now.Add(-time.Minute)
	if _, _, err := mgr.Create(now, CreateAuthKeyParams{Name: "past", ExpiresAt: &past}); err == nil {
		t.Fatal("accepted past expires_at")
	}
	if _, _, err := mgr.Create(now, CreateAuthKeyParams{Name: "bad-label", PolicyLabels: map[string]string{"bad key!": "v"}}); err == nil {
		t.Fatal("accepted invalid label key")
	}
	if _, _, err := mgr.Create(now, CreateAuthKeyParams{Name: "bad-login", AllowedLoginUsers: []string{"RootUpper"}}); err == nil {
		t.Fatal("accepted invalid login user")
	}

	// 1. Single-use, non-expiring Auth Key with preset labels + allowed_login_users.
	singleMeta, singleRaw, err := mgr.Create(now, CreateAuthKeyParams{
		Name:              "bootstrap-single",
		CreatedBy:         "u-admin",
		ExpiresAt:         nil, // never expires
		Reusable:          false,
		Ephemeral:         false,
		PolicyLabels:      map[string]string{"env": "prod", "tier": "edge"},
		AllowedLoginUsers: []string{"ubuntu", "ops", "ops"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(singleRaw, AuthKeyPrefix) || singleMeta.ExpiresAt != nil {
		t.Fatalf("unexpected single key: meta=%+v", singleMeta)
	}
	// JSON serialization of AuthKey must never contain raw secret or full hash.
	marshaled, _ := json.Marshal(singleMeta)
	if strings.Contains(string(marshaled), singleRaw) {
		t.Fatal("AuthKey JSON leaked raw key")
	}

	// Missing ssh_host_keys when no Host CA is configured must fail WITHOUT burning the single-use key!
	if _, err := mgr.EnrollNode(now, singleRaw, st, EnrollRequest{HostID: "edge-node-1"}); err == nil {
		t.Fatal("enrolled host without ssh_host_keys when no Host CA configured")
	}

	// Concurrent single-use race: 12 goroutines try to enroll with singleRaw simultaneously;
	// exactly 1 must succeed and 11 must fail with ErrAuthKeyExhausted.
	var (
		wg       sync.WaitGroup
		okCount  atomic.Int32
		exCount  atomic.Int32
		firstRes *EnrollResult
		resMu    sync.Mutex
	)
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := mgr.EnrollNode(now.AddDate(10, 0, 0), singleRaw, st, EnrollRequest{
				HostID:      "edge-single",
				DisplayName: "Edge Single",
				SSHHostKeys: []string{hostKey},
			})
			if err == nil {
				okCount.Add(1)
				resMu.Lock()
				firstRes = res
				resMu.Unlock()
			} else if errors.Is(err, ErrAuthKeyExhausted) {
				exCount.Add(1)
			} else {
				t.Errorf("unexpected error in goroutine %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
	if okCount.Load() != 1 || exCount.Load() != 11 {
		t.Fatalf("single-use race failed: ok=%d exhausted=%d", okCount.Load(), exCount.Load())
	}

	// Verify provenance, preset PolicyLabels, AllowedLoginUsers, and dynamic grant matching!
	enrolledHost, ok := st.Current().Host(firstRes.Host.ID)
	if !ok {
		t.Fatal("enrolled host missing from snapshot")
	}
	if enrolledHost.AuthKeyID != singleMeta.ID || enrolledHost.Ephemeral {
		t.Fatalf("unexpected provenance: %+v", enrolledHost)
	}
	if d := st.Current().Check(alice, enrolledHost.ID, "ubuntu"); !d.Allowed {
		t.Fatalf("alice should be granted ubuntu via AuthKey policy_labels+allowed_login_users: %+v", d)
	}
	if d := st.Current().Check(alice, enrolledHost.ID, "root"); d.Allowed {
		t.Fatal("root must not be allowed")
	}
	if got, ok := st.Current().HostByAgentTokenHash(HashSecret(firstRes.NodeToken)); !ok || got.ID != enrolledHost.ID {
		t.Fatal("HostByAgentTokenHash lookup failed")
	}

	// 2. Host ID collision must NEVER overwrite existing static host-123!
	exp := now.Add(time.Hour)
	reusableMeta, reusableRaw, err := mgr.Create(now, CreateAuthKeyParams{
		Name:              "autoscaling-ephemeral",
		CreatedBy:         "u-admin",
		ExpiresAt:         &exp,
		Reusable:          true,
		Ephemeral:         true,
		PolicyLabels:      map[string]string{"env": "prod", "tier": "edge"},
		AllowedLoginUsers: []string{"ops"},
	})
	if err != nil {
		t.Fatal(err)
	}
	collided, err := mgr.EnrollNode(now.Add(5*time.Minute), reusableRaw, st, EnrollRequest{
		HostID:      "host-123", // already exists in doc()!
		SSHHostKeys: []string{hostKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	if collided.Host.ID == "host-123" || !strings.HasPrefix(collided.Host.ID, "host-123-") {
		t.Fatalf("collision overwrote or misnamed host: %q", collided.Host.ID)
	}
	orig123, _ := st.Current().Host("host-123")
	if orig123.Agent.ClientCertCN != "agent-123" || orig123.AuthKeyID != "" {
		t.Fatalf("static host-123 was mutated: %+v", orig123)
	}

	// Reusable key can enroll a second node before expiry.
	ephem2, err := mgr.EnrollNode(now.Add(10*time.Minute), reusableRaw, st, EnrollRequest{
		HostID:      "ephem-worker",
		SSHHostKeys: []string{hostKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	counts := st.Current().CountHostsByAuthKey()
	if counts[singleMeta.ID] != 1 || counts[reusableMeta.ID] != 2 {
		t.Fatalf("unexpected counts by auth key: %+v", counts)
	}

	// Expired key is rejected at or after ExpiresAt.
	if _, err := mgr.EnrollNode(exp, reusableRaw, st, EnrollRequest{HostID: "late-node", SSHHostKeys: []string{hostKey}}); !errors.Is(err, ErrAuthKeyExpired) {
		t.Fatalf("expected ErrAuthKeyExpired, got %v", err)
	}

	// Revoked key is rejected even before ExpiresAt.
	if _, err := mgr.Revoke(now.Add(15*time.Minute), reusableMeta.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.EnrollNode(now.Add(20*time.Minute), reusableRaw, st, EnrollRequest{HostID: "revoked-node", SSHHostKeys: []string{hostKey}}); !errors.Is(err, ErrAuthKeyRevoked) {
		t.Fatalf("expected ErrAuthKeyRevoked, got %v", err)
	}

	// DeleteEphemeralHost respects agentID TOCTOU guard and refuses non-ephemeral hosts.
	if _, deleted, _ := st.DeleteEphemeralHost(enrolledHost.ID, enrolledHost.Agent.ID); deleted {
		t.Fatal("DeleteEphemeralHost deleted a non-ephemeral host")
	}
	if _, deleted, _ := st.DeleteEphemeralHost(ephem2.Host.ID, "agent-wrong"); deleted {
		t.Fatal("DeleteEphemeralHost ignored mismatched agentID")
	}
	if _, deleted, err := st.DeleteEphemeralHost(ephem2.Host.ID, ephem2.Host.Agent.ID); err != nil || !deleted {
		t.Fatalf("DeleteEphemeralHost failed: deleted=%v err=%v", deleted, err)
	}

	// ReloadPreservingEnrolled keeps Auth-Key-enrolled hosts across SIGHUP file reloads,
	// and PruneEphemeralHosts removes remaining ephemeral hosts.
	reloadedFile := mustParse(t, doc(`{"id":"g-prod","subjects":[{"user_id":"u-alice"}],"hosts":{"labels":{"env":"prod"}},"logins":["ops"]}`))
	merged, err := st.ReloadPreservingEnrolled(reloadedFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := merged.Host(enrolledHost.ID); !ok {
		t.Fatal("ReloadPreservingEnrolled dropped enrolled host")
	}
	pruned, err := st.PruneEphemeralHosts()
	if err != nil || len(pruned) != 1 || pruned[0] != collided.Host.ID {
		t.Fatalf("PruneEphemeralHosts: pruned=%v err=%v", pruned, err)
	}
}

func TestAuthKeySevenDayAutoCleanup(t *testing.T) {
	st := NewStore(mustParse(t, doc(``)))
	mgr, err := NewAuthKeyManager(nil)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	// 1. Active non-expiring reusable key (must NEVER be auto-cleaned).
	keepMeta, _, err := mgr.Create(t0, CreateAuthKeyParams{Name: "keep-forever", Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	// 2. Single-use key used at t0 + 1h -> auto-cleaned at t0 + 1h + 7d.
	usedMeta, usedRaw, err := mgr.Create(t0, CreateAuthKeyParams{Name: "single-used", Reusable: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.EnrollNode(t0.Add(time.Hour), usedRaw, st, EnrollRequest{HostID: "u-node", SSHHostKeys: []string{hostKey}}); err != nil {
		t.Fatal(err)
	}
	// 3. Expiring key expiring at t0 + 2h -> auto-cleaned at t0 + 2h + 7d.
	expAt := t0.Add(2 * time.Hour)
	expMeta, _, err := mgr.Create(t0, CreateAuthKeyParams{Name: "short-ttl", Reusable: true, ExpiresAt: &expAt})
	if err != nil {
		t.Fatal(err)
	}
	// 4. Revoked key revoked at t0 + 3h -> auto-cleaned at t0 + 3h + 7d.
	revMeta, _, err := mgr.Create(t0, CreateAuthKeyParams{Name: "revoked-key", Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Revoke(t0.Add(3*time.Hour), revMeta.ID); err != nil {
		t.Fatal(err)
	}

	// At t0 + 7d (before +1h/+2h/+3h), all 4 keys still exist.
	if got := mgr.ListAt(t0.Add(7 * 24 * time.Hour)); len(got) != 4 {
		t.Fatalf("expected 4 keys before 7d threshold, got %d", len(got))
	}
	// At t0 + 7d + 1h: single-used is auto-pruned; 3 remain.
	if got := mgr.ListAt(t0.Add(7*24*time.Hour + time.Hour)); len(got) != 3 {
		t.Fatalf("expected 3 keys after single-used 7d cleanup, got %d", len(got))
	}
	if _, ok := mgr.Get(usedMeta.ID); ok {
		t.Fatal("exhausted single-use key was not pruned after 7 days")
	}
	// At t0 + 7d + 2h: expired key is auto-pruned; 2 remain.
	if got := mgr.ListAt(t0.Add(7*24*time.Hour + 2*time.Hour)); len(got) != 2 {
		t.Fatalf("expected 2 keys after expired 7d cleanup, got %d", len(got))
	}
	if _, ok := mgr.Get(expMeta.ID); ok {
		t.Fatal("expired key was not pruned after 7 days")
	}
	// At t0 + 7d + 3h: revoked key is auto-pruned; only keep-forever remains!
	if got := mgr.ListAt(t0.Add(7*24*time.Hour + 3*time.Hour)); len(got) != 1 || got[0].ID != keepMeta.ID {
		t.Fatalf("expected only keep-forever after 7d cleanup, got %+v", got)
	}
}

func TestNodeLabelsMergePrecedenceAndDynamicSync(t *testing.T) {
	st := NewStore(mustParse(t, doc(
		`{"id":"g-gpu","subjects":[{"user_id":"u-alice"}],"hosts":{"labels":{"env":"prod","gpu":"h100"}},"logins":["ops"]}`,
	)))
	mgr, err := NewAuthKeyManager(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

	// Auth Key pins env=prod; Agent tries to override env=dev while supplying gpu=h100 + az=ap-east-1a.
	_, akRaw, err := mgr.Create(now, CreateAuthKeyParams{
		Name:              "gpu-pool",
		CreatedBy:         "u-admin",
		Reusable:          true,
		PolicyLabels:      map[string]string{"env": "prod"},
		AllowedLoginUsers: []string{"ops"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Negative check: invalid node label key must fail without burning a single-use key.
	if _, err := mgr.EnrollNode(now, akRaw, st, EnrollRequest{
		HostID:      "gpu-node-bad",
		SSHHostKeys: []string{hostKey},
		NodeLabels:  map[string]string{"bad key!": "v"},
	}); err == nil {
		t.Fatal("accepted invalid node label key")
	}

	res, err := mgr.EnrollNode(now, akRaw, st, EnrollRequest{
		HostID:      "gpu-node-1",
		SSHHostKeys: []string{hostKey},
		NodeLabels:  map[string]string{"env": "dev", "gpu": "h100", "az": "ap-east-1a"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := st.Current().Host(res.Host.ID)
	if h.PolicyLabels["env"] != "prod" || h.PolicyLabels["gpu"] != "h100" || h.PolicyLabels["az"] != "ap-east-1a" {
		t.Fatalf("unexpected enrolled PolicyLabels: %+v", h.PolicyLabels)
	}
	if _, pinned := h.AgentLabels["env"]; pinned {
		t.Fatalf("AuthKey-pinned env must not be tracked as Agent-owned: %+v", h.AgentLabels)
	}
	if d := st.Current().Check(alice, res.Host.ID, "ops"); !d.Allowed {
		t.Fatalf("expected alice to match g-gpu via merged PolicyLabels: %+v", d)
	}

	// Unchanged reconnect must be a fast no-op (changed == false).
	if _, changed, err := st.SyncAgentLabels(res.Host.ID, res.Host.Agent.ID, map[string]string{"env": "forged", "gpu": "h100", "az": "ap-east-1a"}); err != nil || changed {
		t.Fatalf("expected unchanged SyncAgentLabels no-op, got changed=%v err=%v", changed, err)
	}

	// Reconnect removing gpu=h100 and adding cordoned=true must revoke g-gpu while keeping pinned env=prod!
	if _, changed, err := st.SyncAgentLabels(res.Host.ID, res.Host.Agent.ID, map[string]string{"env": "forged", "az": "ap-east-1b", "cordoned": "true"}); err != nil || !changed {
		t.Fatalf("expected changed SyncAgentLabels, got changed=%v err=%v", changed, err)
	}
	hAfter, _ := st.Current().Host(res.Host.ID)
	if hAfter.PolicyLabels["env"] != "prod" || hAfter.PolicyLabels["az"] != "ap-east-1b" || hAfter.PolicyLabels["cordoned"] != "true" {
		t.Fatalf("unexpected updated PolicyLabels: %+v", hAfter.PolicyLabels)
	}
	if _, hasGPU := hAfter.PolicyLabels["gpu"]; hasGPU {
		t.Fatalf("stale Agent label gpu was not removed: %+v", hAfter.PolicyLabels)
	}
	if d := st.Current().Check(alice, res.Host.ID, "ops"); d.Allowed {
		t.Fatal("alice should lose g-gpu access after gpu=h100 was removed on reconnect")
	}
}
