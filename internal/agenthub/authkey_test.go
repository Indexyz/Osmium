package agenthub_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/indexyz/osmium/internal/agent"
	"github.com/indexyz/osmium/internal/agenthub"
	"github.com/indexyz/osmium/internal/authz"
	"github.com/indexyz/osmium/internal/devpki"
	"github.com/indexyz/osmium/internal/protocol"
)

func startHybridHubServer(t *testing.T, cfg agenthub.Config) (*agenthub.Hub, *httptest.Server, *devpki.CA, *authz.Store, *authz.AuthKeyManager) {
	t.Helper()
	store := authz.NewStore(buildPolicy(t, 1))
	authKeys, err := authz.NewAuthKeyManager(nil)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hub := agenthub.New(cfg, store, nil, log)
	hub.SetAuthKeys(authKeys)
	store.OnHostChange(func(snap *authz.Snapshot, agentIDs []string) {
		for _, id := range agentIDs {
			hub.ReconcileHost(snap, id)
		}
	})
	t.Cleanup(func() {
		hub.Shutdown()
		hub.Wait(3 * time.Second)
	})

	pki, err := devpki.NewCA("agent-ca")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.Issue("server", []string{"127.0.0.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.TunnelPath, hub.HandleTunnel)
	mux.HandleFunc("POST "+protocol.RegisterPath, hub.HandleRegister)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{leaf.TLS()},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pki.Pool(),
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return hub, srv, pki, store, authKeys
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}

func TestAuthKeyPersistentAgentAndMTLS(t *testing.T) {
	hub, srv, pki, store, authKeys := startHybridHubServer(t, agenthub.Config{
		PingInterval:     500 * time.Millisecond,
		HeartbeatTimeout: 2 * time.Second,
		MuxIdleTTL:       200 * time.Millisecond,
	})
	target := startEchoTCP(t)

	// 1. Existing mTLS agent continues to work over VerifyClientCertIfGiven.
	mtlsLeaf, _ := pki.Issue("agent-001", nil, true)
	mtlsReady := make(chan uint64, 2)
	mtlsCtx, mtlsCancel := context.WithCancel(context.Background())
	t.Cleanup(mtlsCancel)
	go agent.Run(mtlsCtx, agent.Options{
		ServerURL:       "wss://" + srv.Listener.Addr().String(),
		TLS:             &tls.Config{Certificates: []tls.Certificate{mtlsLeaf.TLS()}, RootCAs: pki.Pool()},
		SSHTarget:       target,
		ReconnectJitter: -1,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnReady:         func(ep uint64) { mtlsReady <- ep },
	})
	select {
	case <-mtlsReady:
	case <-time.After(3 * time.Second):
		t.Fatal("mTLS agent failed to register")
	}

	// 2. Single-use non-expiring Auth Key enrolls a persistent node and writes state_file (0600).
	akMeta, akRaw, err := authKeys.Create(time.Now(), authz.CreateAuthKeyParams{
		Name:              "prod-bootstrap",
		CreatedBy:         "u-admin",
		Reusable:          false,
		Ephemeral:         false,
		PolicyLabels:      map[string]string{"env": "prod"},
		AllowedLoginUsers: []string{"ops"},
	})
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "ssh_host_ed25519_key.pub")
	if err := os.WriteFile(keyFile, []byte(testKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(tmpDir, "agent-state.json")

	akReady := make(chan uint64, 4)
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		_ = agent.Run(ctx1, agent.Options{
			ServerURL:       "wss://" + srv.Listener.Addr().String(),
			TLS:             &tls.Config{RootCAs: pki.Pool()},
			AuthKey:         akRaw,
			StateFile:       stateFile,
			HostID:          "enrolled-prod-1",
			DisplayName:     "Prod Node 1",
			SSHHostKeyFiles: []string{keyFile},
			SSHTarget:       target,
			ReconnectJitter: -1,
			Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
			OnReady:         func(ep uint64) { akReady <- ep },
		})
	}()
	select {
	case <-akReady:
	case <-time.After(3 * time.Second):
		t.Fatal("auth-key agent failed to enroll and connect")
	}

	h, ok := store.Current().Host("enrolled-prod-1")
	if !ok || h.AuthKeyID != akMeta.ID || h.Ephemeral || h.PolicyLabels["env"] != "prod" {
		t.Fatalf("unexpected enrolled host: %+v", h)
	}
	if hub.Status(h) != "ready" {
		t.Fatalf("expected status ready, got %s", hub.Status(h))
	}
	stInfo, err := os.Stat(stateFile)
	if err != nil || stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("state_file stat err=%v mode=%v", err, stInfo.Mode().Perm())
	}

	// Verify smux v2 stream relay works end-to-end on the Auth-Key enrolled node!
	sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
	st, err := hub.OpenStream(sctx, "enrolled-prod-1", "sess-ak-1", "att-ak-1")
	scancel()
	if err != nil {
		t.Fatalf("OpenStream on enrolled host failed: %v", err)
	}
	payload := []byte("hello-auth-key-smux")
	if _, err := st.Write(payload); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(st, echo); err != nil || !bytes.Equal(echo, payload) {
		t.Fatalf("echo mismatch: %q err=%v", echo, err)
	}
	_ = st.Close()

	// Stop the Agent: persistent node MUST remain in store, and restarting the Agent
	// without AuthKey (using only StateFile, since single-use AuthKey is already used!)
	// must reconnect cleanly!
	cancel1()
	<-done1
	waitFor(t, 2*time.Second, func() bool {
		cur, exists := store.Current().Host("enrolled-prod-1")
		return exists && hub.Status(cur) == "offline"
	})

	ctx2, cancel2 := context.WithCancel(context.Background())
	t.Cleanup(cancel2)
	go agent.Run(ctx2, agent.Options{
		ServerURL:       "wss://" + srv.Listener.Addr().String(),
		TLS:             &tls.Config{RootCAs: pki.Pool()},
		StateFile:       stateFile, // no AuthKey needed after initial enrollment!
		SSHTarget:       target,
		ReconnectJitter: -1,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnReady:         func(ep uint64) { akReady <- ep },
	})
	select {
	case <-akReady:
	case <-time.After(3 * time.Second):
		t.Fatal("persistent agent failed to reconnect from state_file")
	}

	// Admin DeleteHost must immediately reconcile and drop the token-authenticated Agent!
	if _, deleted, err := store.DeleteHost("enrolled-prod-1"); err != nil || !deleted {
		t.Fatalf("DeleteHost failed: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return hub.Count() == 1 // only agent-001 (mTLS) remains
	})
}

func TestEphemeralNodeAutoDeleteAndAutoReRegister(t *testing.T) {
	hub, srv, pki, store, authKeys := startHybridHubServer(t, agenthub.Config{
		PingInterval:          400 * time.Millisecond,
		HeartbeatTimeout:      2 * time.Second,
		EphemeralConnectGrace: 2 * time.Second,
	})
	target := startEchoTCP(t)

	akMeta, akRaw, err := authKeys.Create(time.Now(), authz.CreateAuthKeyParams{
		Name:              "ci-ephemeral",
		CreatedBy:         "u-admin",
		Reusable:          true,
		Ephemeral:         true,
		PolicyLabels:      map[string]string{"env": "ci"},
		AllowedLoginUsers: []string{"ops"},
	})
	if err != nil {
		t.Fatal(err)
	}

	stateFile := filepath.Join(t.TempDir(), "ephem-state.json")
	ready := make(chan uint64, 4)

	// 1. First boot of ephemeral Agent: enrolls and connects.
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		_ = agent.Run(ctx1, agent.Options{
			ServerURL:       "wss://" + srv.Listener.Addr().String(),
			TLS:             &tls.Config{RootCAs: pki.Pool()},
			AuthKey:         akRaw,
			StateFile:       stateFile,
			HostID:          "ci-runner-1",
			SSHHostKeys:     []string{testKey},
			SSHTarget:       target,
			ReconnectJitter: -1,
			Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
			OnReady:         func(ep uint64) { ready <- ep },
		})
	}()
	var ep1 uint64
	select {
	case ep1 = <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("ephemeral agent failed initial registration")
	}

	h1, ok := store.Current().Host("ci-runner-1")
	if !ok || !h1.Ephemeral || h1.AuthKeyID != akMeta.ID || hub.Status(h1) != "ready" {
		t.Fatalf("unexpected ephemeral host state: %+v status=%v", h1, hub.Status(h1))
	}
	firstAgentID := h1.Agent.ID
	if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
		t.Fatal("ephemeral agent should not leave state_file on disk")
	}

	// 2. Disconnect WebSocket: Server MUST automatically delete ci-runner-1!
	cancel1()
	<-done1
	waitFor(t, 2*time.Second, func() bool {
		_, exists := store.Current().Host("ci-runner-1")
		return !exists
	})
	if counts := store.Current().CountHostsByAuthKey(); counts[akMeta.ID] != 0 {
		t.Fatalf("expected 0 active hosts for %s after disconnect, got %d", akMeta.ID, counts[akMeta.ID])
	}

	// 3. Next startup (or reconnect with stale node token -> 401 -> re-enroll):
	// Pass a stale NodeToken to also prove in-memory reconnect handles 401 by re-enrolling!
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		_ = agent.Run(ctx2, agent.Options{
			ServerURL:       "wss://" + srv.Listener.Addr().String(),
			TLS:             &tls.Config{RootCAs: pki.Pool()},
			AuthKey:         akRaw,
			NodeToken:       protocol.NodeTokenPrefix + "deadbeef000000000000000000000000", // simulates stale deleted token!
			HostID:          "ci-runner-1",
			SSHHostKeys:     []string{testKey},
			SSHTarget:       target,
			ReconnectJitter: -1,
			Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
			OnReady:         func(ep uint64) { ready <- ep },
		})
	}()
	var ep2 uint64
	select {
	case ep2 = <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("ephemeral agent failed to auto-re-register on next connect")
	}
	if ep2 <= ep1 {
		t.Fatalf("expected higher epoch %d > %d", ep2, ep1)
	}
	h2, ok := store.Current().Host("ci-runner-1")
	if !ok || !h2.Ephemeral || h2.AuthKeyID != akMeta.ID || h2.Agent.ID == firstAgentID {
		t.Fatalf("re-enrolled host invalid: %+v (firstAgentID=%s)", h2, firstAgentID)
	}
	akUpdated, _ := authKeys.Get(akMeta.ID)
	if akUpdated.UsedCount != 2 {
		t.Fatalf("expected UsedCount=2 after re-registration, got %d", akUpdated.UsedCount)
	}
	cancel2()
	<-done2
}
