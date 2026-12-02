// Package agent is the host Agent runtime: it maintains a single mTLS
// WebSocket (/agent/v1/tunnel) to the Server, keeps it alive via WebSocket
// Ping/Pong when idle, activates smux v2 on demand when the Server sends
// mux.open, hibernates smux on mux.close, and forwards each accepted stream
// strictly to the locally configured loopback sshd.
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/xtaci/smux"

	"github.com/indexyz/osmium/internal/protocol"
	"github.com/indexyz/osmium/internal/tunnel"
)

var errNodeTokenRejected = errors.New("agent: server rejected node token (401)")

var defaultSSHHostKeyPaths = []string{
	"/etc/ssh/ssh_host_ed25519_key.pub",
	"/etc/ssh/ssh_host_ecdsa_key.pub",
	"/etc/ssh/ssh_host_rsa_key.pub",
}

// Options configures the Agent.
type Options struct {
	ServerURL       string // wss://server:8443 (no path)
	TLS             *tls.Config
	AuthKey         string   // optional plaintext osm_ak_... for self-registration
	AuthKeyFile     string   // optional path to file containing osm_ak_...
	NodeToken       string   // optional pre-enrolled osm_nt_... token
	StateFile       string   // optional file persisting enrolled node credentials (0600)
	HostID          string   // optional requested host ID (defaults to sanitized hostname)
	DisplayName     string   // optional human-readable display name
	SSHHostKeys     []string // optional inline OpenSSH host public keys
	SSHHostKeyFiles []string // optional paths to ssh_host_*_key.pub (auto-discovers /etc/ssh/* when empty)
	SSHTarget       string
	Labels          map[string]string
	Version         string
	MaxStreams      int
	Heartbeat       time.Duration // fallback ping interval when server does not dictate one
	StreamOpen      time.Duration
	TCPDial         time.Duration
	RelayDrain      time.Duration
	ReconnectJitter time.Duration // uniform jitter after healthy epoch ends (anti-thundering-herd); negative disables jitter
	ReconnectMax    time.Duration
	Mux             tunnel.MuxConfig
	Log             *slog.Logger
	// OnReady is called (if set) when an epoch finishes registration.
	OnReady func(epoch uint64)
}

func (o *Options) defaults() error {
	if !strings.HasPrefix(o.ServerURL, "wss://") {
		return errors.New("agent: server_url must be wss://")
	}
	o.ServerURL = strings.TrimRight(o.ServerURL, "/")
	if err := tunnel.ValidateTarget(o.SSHTarget); err != nil {
		return err
	}
	if o.MaxStreams <= 0 {
		o.MaxStreams = 32
	}
	if o.Heartbeat <= 0 {
		o.Heartbeat = 45 * time.Second
	}
	if o.StreamOpen <= 0 {
		o.StreamOpen = 10 * time.Second
	}
	if o.TCPDial <= 0 {
		o.TCPDial = 5 * time.Second
	}
	if o.RelayDrain <= 0 {
		o.RelayDrain = 5 * time.Second
	}
	if o.ReconnectJitter == 0 {
		o.ReconnectJitter = 30 * time.Second
	}
	if o.ReconnectMax <= 0 {
		o.ReconnectMax = time.Minute
	}
	if o.Mux == (tunnel.MuxConfig{}) {
		o.Mux = tunnel.DefaultMuxConfig()
	}
	if o.Labels == nil {
		o.Labels = map[string]string{}
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return nil
}

type persistedState struct {
	HostID    string `json:"host_id"`
	AgentID   string `json:"agent_id"`
	NodeToken string `json:"node_token"`
}

func loadStateFile(path string) (persistedState, bool) {
	if path == "" {
		return persistedState{}, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return persistedState{}, false
	}
	var st persistedState
	if err := json.Unmarshal(b, &st); err != nil || st.NodeToken == "" {
		return persistedState{}, false
	}
	return st, true
}

func saveStateFile(path string, st persistedState) error {
	if path == "" {
		return nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func sanitizeHostname(raw string) string {
	s := strings.TrimSpace(raw)
	var b strings.Builder
	lastDash := false
	for i := 0; i < len(s) && b.Len() < 64; i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
			lastDash = (c == '-')
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-.")
}

func resolveAuthKey(o Options) (string, error) {
	if o.AuthKeyFile != "" {
		b, err := os.ReadFile(o.AuthKeyFile)
		if err != nil {
			return "", fmt.Errorf("read auth_key_file: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(o.AuthKey), nil
}

func collectSSHHostKeys(o Options) ([]string, error) {
	var out []string
	for _, k := range o.SSHHostKeys {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, k)
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	if len(o.SSHHostKeyFiles) > 0 {
		for _, p := range o.SSHHostKeyFiles {
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, fmt.Errorf("read ssh_host_key_file %s: %w", p, err)
			}
			for _, line := range strings.Split(string(b), "\n") {
				if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
					out = append(out, line)
				}
			}
		}
		return out, nil
	}
	for _, p := range defaultSSHHostKeyPaths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				out = append(out, line)
			}
		}
	}
	return out, nil
}

func enrollWithAuthKey(ctx context.Context, client *http.Client, o Options, preferredHostID string) (protocol.RegisterResponse, error) {
	rawKey, err := resolveAuthKey(o)
	if err != nil {
		return protocol.RegisterResponse{}, err
	}
	if rawKey == "" {
		return protocol.RegisterResponse{}, errors.New("agent: node not enrolled and no auth_key configured")
	}
	hostKeys, err := collectSSHHostKeys(o)
	if err != nil {
		return protocol.RegisterResponse{}, err
	}
	hostID := strings.TrimSpace(o.HostID)
	if hostID == "" {
		hostID = preferredHostID
	}
	if hostID == "" {
		if hn, err := os.Hostname(); err == nil {
			hostID = sanitizeHostname(hn)
		}
	}
	bodyBytes, err := json.Marshal(protocol.RegisterRequest{
		HostID:         hostID,
		DisplayName:    o.DisplayName,
		SSHHostKeys:    hostKeys,
		ReportedLabels: o.Labels,
	})
	if err != nil {
		return protocol.RegisterResponse{}, err
	}
	regURL := "https://" + strings.TrimPrefix(o.ServerURL, "wss://") + protocol.RegisterPath
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, regURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return protocol.RegisterResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+rawKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return protocol.RegisterResponse{}, fmt.Errorf("enroll request: %w", err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, protocol.MaxControlMessage))
	if err != nil {
		return protocol.RegisterResponse{}, fmt.Errorf("enroll read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(respBytes))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return protocol.RegisterResponse{}, fmt.Errorf("enroll rejected (%d): %s", resp.StatusCode, msg)
	}
	var out protocol.RegisterResponse
	if err := json.Unmarshal(respBytes, &out); err != nil || out.NodeToken == "" || out.HostID == "" {
		return protocol.RegisterResponse{}, errors.New("enroll returned invalid response")
	}
	return out, nil
}

// Run keeps the Agent registered until ctx ends, reconnecting with anti-herd
// random jitter and exponential backoff. Every reconnect is a new epoch; old
// streams are never migrated.
func Run(ctx context.Context, o Options) error {
	if err := o.defaults(); err != nil {
		return err
	}
	tr := &http.Transport{TLSClientConfig: o.TLS, Proxy: http.ProxyFromEnvironment}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		// Never follow redirects: prevents credential/redirect abuse.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	usesMTLS := o.TLS != nil && (len(o.TLS.Certificates) > 0 || o.TLS.GetClientCertificate != nil)
	nodeToken := strings.TrimSpace(o.NodeToken)
	preferredHostID := strings.TrimSpace(o.HostID)
	if !usesMTLS && nodeToken == "" {
		if st, ok := loadStateFile(o.StateFile); ok {
			nodeToken = st.NodeToken
			if preferredHostID == "" {
				preferredHostID = st.HostID
			}
		}
	}

	enrollAndSave := func() error {
		reg, err := enrollWithAuthKey(ctx, client, o, preferredHostID)
		if err != nil {
			return err
		}
		nodeToken = reg.NodeToken
		if o.HostID == "" {
			preferredHostID = reg.HostID
		}
		if reg.Ephemeral {
			if o.StateFile != "" {
				_ = os.Remove(o.StateFile)
			}
		} else if o.StateFile != "" {
			if err := saveStateFile(o.StateFile, persistedState{
				HostID:    reg.HostID,
				AgentID:   reg.AgentID,
				NodeToken: reg.NodeToken,
			}); err != nil {
				o.Log.Warn("failed to persist agent state_file", "path", o.StateFile, "err", err)
			}
		}
		o.Log.Info("agent enrolled via auth key", "host_id", reg.HostID, "agent_id", reg.AgentID, "ephemeral", reg.Ephemeral)
		return nil
	}

	backoff := time.Second
	for {
		start := time.Now()
		var err error
		if !usesMTLS && nodeToken == "" {
			err = enrollAndSave()
		}
		if err == nil {
			err = runEpoch(ctx, client, o, nodeToken)
			if errors.Is(err, errNodeTokenRejected) && !usesMTLS {
				// Node was deleted on the server (e.g. ephemeral node disconnected
				// or removed by admin). Clear token and re-enroll immediately if an
				// Auth Key is available.
				nodeToken = ""
				if o.StateFile != "" {
					_ = os.Remove(o.StateFile)
				}
				if o.AuthKey != "" || o.AuthKeyFile != "" {
					o.Log.Info("node registration no longer present on server; re-enrolling with auth key")
					if regErr := enrollAndSave(); regErr != nil {
						err = regErr
					} else {
						err = runEpoch(ctx, client, o, nodeToken)
					}
				}
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var wait time.Duration
		if time.Since(start) > 2*time.Minute {
			backoff = time.Second
			if o.ReconnectJitter > 0 {
				// Spread 50k+ fleet reconnects evenly over [0, ReconnectJitter]
				// after a server restart or network flap.
				wait = rand.N(o.ReconnectJitter + 1)
			} else {
				wait = backoff/2 + rand.N(backoff/2+1)
			}
		} else {
			wait = backoff/2 + rand.N(backoff/2+1)
			backoff = min(backoff*2, o.ReconnectMax)
		}
		o.Log.Warn("agent epoch ended; reconnecting", "err", err, "in", wait)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

type agentMux struct {
	gen           uint32
	mux           *smux.Session
	expectedClose atomic.Bool
}

func runEpoch(parent context.Context, client *http.Client, o Options, nodeToken string) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	dialOpts := &websocket.DialOptions{
		HTTPClient:      client,
		Subprotocols:    []string{protocol.SubprotocolTunnel},
		CompressionMode: websocket.CompressionDisabled,
	}
	if nodeToken != "" {
		dialOpts.HTTPHeader = http.Header{"Authorization": []string{"Bearer " + nodeToken}}
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, 15*time.Second)
	ws, resp, err := websocket.Dial(dialCtx, o.ServerURL+protocol.TunnelPath, dialOpts)
	dialCancel()
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusUnauthorized && nodeToken != "" {
			return fmt.Errorf("%w: %v", errNodeTokenRejected, err)
		}
		return fmt.Errorf("tunnel dial: %w", err)
	}
	defer ws.CloseNow()
	if ws.Subprotocol() != protocol.SubprotocolTunnel {
		return errors.New("server did not accept tunnel subprotocol")
	}
	ws.SetReadLimit(protocol.MaxControlMessage)

	helloBytes, err := protocol.Encode(protocol.TypeHello, protocol.Hello{AgentVersion: o.Version, ReportedLabels: o.Labels})
	if err != nil {
		return fmt.Errorf("encode hello: %w", err)
	}
	hctx, hcancel := context.WithTimeout(ctx, 15*time.Second)
	err = ws.Write(hctx, websocket.MessageText, helloBytes)
	hcancel()
	if err != nil {
		return fmt.Errorf("hello: %w", err)
	}

	wctx, wcancel := context.WithTimeout(ctx, 15*time.Second)
	typ, data, err := ws.Read(wctx)
	wcancel()
	if err != nil || typ != websocket.MessageText {
		return fmt.Errorf("welcome: %w", err)
	}
	mt, payload, err := protocol.Decode(data)
	if err != nil || mt != protocol.TypeWelcome {
		return fmt.Errorf("invalid welcome: %v", err)
	}
	w := payload.(*protocol.Welcome)
	log := o.Log.With("host_id", w.HostID, "epoch", w.Epoch)

	demux := tunnel.NewDemux(ctx, ws, protocol.MaxControlMessage, protocol.MaxBinaryMessage)
	defer demux.Close()

	reg := tunnel.NewRegistry(o.MaxStreams)
	binding := tunnel.Binding{HostID: w.HostID, Epoch: w.Epoch}
	rejectSem := make(chan struct{}, 8)

	var (
		muxMu    sync.Mutex
		curMux   *agentMux
		handlers sync.WaitGroup
	)
	closeCurrentMux := func() {
		muxMu.Lock()
		am := curMux
		curMux = nil
		muxMu.Unlock()
		if am != nil {
			am.expectedClose.Store(true)
			_ = am.mux.Close()
			demux.Deactivate(am.gen)
		}
	}
	defer func() {
		cancel()
		reg.CloseAll()
		closeCurrentMux()
		done := make(chan struct{})
		go func() { handlers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			log.Warn("stream handlers still draining after epoch end")
		}
	}()

	// Keepalive via WebSocket native Ping/Pong (zero JSON traffic when idle).
	pingInterval := time.Duration(w.PingIntervalMs) * time.Millisecond
	if pingInterval <= 0 {
		pingInterval = o.Heartbeat
	}
	pingTimeout := time.Duration(w.PingTimeoutMs) * time.Millisecond
	if pingTimeout <= pingInterval {
		pingTimeout = pingInterval * 2
	}
	go func() {
		// Add small jitter so pings across 50k agents stay desynchronized.
		for {
			jitter := time.Duration(0)
			if j := pingInterval / 5; j > 0 {
				jitter = rand.N(j) - j/2
			}
			timer := time.NewTimer(pingInterval + jitter)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			pctx, pcancel := context.WithTimeout(ctx, min(pingTimeout/2, 15*time.Second))
			err := ws.Ping(pctx)
			pcancel()
			if err != nil {
				log.Warn("tunnel ping failed", "err", err)
				cancel()
				return
			}
		}
	}()

	log.Info("agent tunnel ready")
	if o.OnReady != nil {
		o.OnReady(w.Epoch)
	}

	return demux.Run(func(msg []byte) error {
		mt, payload, err := protocol.Decode(msg)
		if err != nil {
			return fmt.Errorf("control: %w", err)
		}
		switch v := payload.(type) {
		case *protocol.MuxOpen:
			if v.Epoch != w.Epoch {
				return fmt.Errorf("control: mux.open for wrong epoch %d", v.Epoch)
			}
			smuxCfg := tunnel.MuxConfig{
				MaxFrameSize:      v.Smux.MaxFrameSize,
				MaxReceiveBuffer:  v.Smux.MaxReceiveBuffer,
				MaxStreamBuffer:   v.Smux.MaxStreamBuffer,
				KeepAliveInterval: time.Duration(v.Smux.KeepAliveIntervalMs) * time.Millisecond,
				KeepAliveTimeout:  time.Duration(v.Smux.KeepAliveTimeoutMs) * time.Millisecond,
			}
			closeCurrentMux()
			pipeBuf := min(smuxCfg.MaxReceiveBuffer, 256*1024)
			// Must activate synchronously inside the read loop so the very next
			// binary frame carrying mux_gen=v.MuxGen is routed immediately.
			gc, err := demux.Activate(v.MuxGen, pipeBuf)
			if err != nil {
				return fmt.Errorf("control: activate mux gen %d: %w", v.MuxGen, err)
			}
			mux, err := tunnel.NewAgentMuxConn(gc, smuxCfg)
			if err != nil {
				demux.Deactivate(v.MuxGen)
				return fmt.Errorf("control: start smux gen %d: %w", v.MuxGen, err)
			}
			am := &agentMux{gen: v.MuxGen, mux: mux}
			muxMu.Lock()
			curMux = am
			muxMu.Unlock()
			handlers.Add(1)
			go func(am *agentMux) {
				defer handlers.Done()
				for {
					st, err := am.mux.AcceptStream()
					if err != nil {
						if !am.expectedClose.Load() && ctx.Err() == nil {
							log.Warn("smux generation ended unexpectedly", "gen", am.gen, "err", err)
							cancel()
						}
						return
					}
					if !reg.Reserve() {
						select {
						case rejectSem <- struct{}{}:
							handlers.Add(1)
							go func() {
								defer handlers.Done()
								defer func() { <-rejectSem }()
								tunnel.RejectStream(st, tunnel.CodeTooManyStreams, 2*time.Second)
							}()
						default:
							_ = st.Close()
						}
						continue
					}
					handlers.Add(1)
					go func() {
						defer handlers.Done()
						defer reg.Unreserve()
						err := tunnel.ServeSSHStream(ctx, st, tunnel.AgentOptions{
							Binding: binding, Target: o.SSHTarget, OpenTimeout: o.StreamOpen, DialTimeout: o.TCPDial, DrainTimeout: o.RelayDrain, Registry: reg,
						})
						if err != nil {
							log.Debug("stream ended", "code", tunnel.ErrorCode(err), "err", err)
						}
					}()
				}
			}(am)
			return nil

		case *protocol.MuxClose:
			if v.Epoch != w.Epoch {
				return nil
			}
			muxMu.Lock()
			var target *agentMux
			if curMux != nil && curMux.gen == v.MuxGen {
				target = curMux
				curMux = nil
			}
			muxMu.Unlock()
			if target != nil {
				target.expectedClose.Store(true)
				_ = target.mux.Close()
				demux.Deactivate(target.gen)
			}
			return nil

		case *protocol.SessionClose:
			if mt != protocol.TypeClose {
				return errors.New("control: unexpected session.closed from server")
			}
			if v.Epoch != w.Epoch {
				return nil // stale epoch command: never touches this epoch
			}
			reg.Close(v.SessionID, v.AttemptID)
			// Send the receipt asynchronously so the read loop can never block
			// waiting on writeMu while TCP backpressure builds up.
			receipt, err := protocol.Encode(protocol.TypeClosed, protocol.SessionClose{
				Epoch: w.Epoch, SessionID: v.SessionID, AttemptID: v.AttemptID, Reason: v.Reason,
			})
			if err == nil {
				go func() {
					sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
					defer scancel()
					_ = demux.SendText(sctx, receipt)
				}()
			}
			return nil

		default:
			return fmt.Errorf("control: unexpected %s", mt)
		}
	}, nil)
}
