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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/xtaci/smux"

	"github.com/indexyz/osmium/internal/protocol"
	"github.com/indexyz/osmium/internal/tunnel"
)

const (
	maxTokenFileBytes  = 8 * 1024
	maxLabelsFileBytes = 64 * 1024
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
	DNSServer       string // optional upstream DNS IP or IP:port used when dialing ServerURL
	TLS             *tls.Config
	Token           string   // optional osm_ak_... or osm_nt_...
	TokenFile       string   // optional path to file containing osm_ak_... or osm_nt_... (re-read on connect/reconnect)
	AuthKey         string   // optional plaintext osm_ak_... for self-registration
	AuthKeyFile     string   // optional path to file containing osm_ak_...
	NodeToken       string   // optional pre-enrolled osm_nt_... token
	StateFile       string   // optional file persisting enrolled node credentials (0600)
	HostID          string   // optional requested host ID (defaults to sanitized hostname)
	DisplayName     string   // optional human-readable display name
	SSHHostKeys     []string // optional inline OpenSSH host public keys
	SSHHostKeyFiles []string // optional paths to ssh_host_*_key.pub (auto-discovers /etc/ssh/* when empty)
	SSHTarget       string
	NodeLabels      map[string]string // optional node policy_labels (merged beneath NodeLabelsFile and Server/AuthKey pinned labels)
	NodeLabelsFile  string            // optional path to JSON or key=value file, re-read on each connect/reconnect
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
	// OnMuxOpen is called (if set) when the Server activates a smux generation,
	// i.e. when the idle Agent starts carrying SSH sessions.
	OnMuxOpen func()
	// OnMuxClosed is called (if set) after a smux generation is torn down
	// (hibernation or epoch end), when its buffers have become garbage.
	OnMuxClosed func()
}

func (o *Options) defaults() error {
	if !strings.HasPrefix(o.ServerURL, "wss://") {
		return errors.New("agent: server_url must be wss://")
	}
	o.ServerURL = strings.TrimRight(o.ServerURL, "/")
	if o.DNSServer != "" {
		ns, err := tunnel.NormalizeDNSServer(o.DNSServer)
		if err != nil {
			return fmt.Errorf("agent: dns_server: %w", err)
		}
		o.DNSServer = ns
	}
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

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("exceeds %d bytes", maxBytes)
	}
	return b, nil
}

func classifyToken(raw, source string) (authKey string, nodeToken string, err error) {
	tok := strings.TrimSpace(raw)
	if tok == "" {
		return "", "", fmt.Errorf("agent: %s is empty", source)
	}
	if len(tok) > 256 {
		return "", "", fmt.Errorf("agent: %s exceeds maximum token length", source)
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] <= 0x20 || tok[i] >= 0x7f {
			return "", "", fmt.Errorf("agent: %s contains whitespace or control characters", source)
		}
	}
	switch {
	case strings.HasPrefix(tok, protocol.AuthKeyPrefix) && len(tok) > len(protocol.AuthKeyPrefix):
		return tok, "", nil
	case strings.HasPrefix(tok, protocol.NodeTokenPrefix) && len(tok) > len(protocol.NodeTokenPrefix):
		return "", tok, nil
	default:
		return "", "", fmt.Errorf("agent: %s must start with %s or %s", source, protocol.AuthKeyPrefix, protocol.NodeTokenPrefix)
	}
}

func resolveConfiguredCredential(o Options) (authKey string, nodeToken string, err error) {
	switch {
	case o.TokenFile != "":
		b, err := readBoundedFile(o.TokenFile, maxTokenFileBytes)
		if err != nil {
			return "", "", fmt.Errorf("read token_file: %w", err)
		}
		return classifyToken(string(b), "token_file")
	case o.Token != "":
		return classifyToken(o.Token, "token")
	case o.AuthKeyFile != "":
		b, err := readBoundedFile(o.AuthKeyFile, maxTokenFileBytes)
		if err != nil {
			return "", "", fmt.Errorf("read auth_key_file: %w", err)
		}
		key := strings.TrimSpace(string(b))
		if key == "" {
			return "", "", errors.New("agent: auth_key_file is empty")
		}
		return key, "", nil
	case o.AuthKey != "":
		return strings.TrimSpace(o.AuthKey), "", nil
	default:
		return "", "", nil
	}
}

// ParseNodeLabels parses node policy labels from either a JSON object
// (`{"k":"v"}`) or line-oriented `key=value` text (ignoring blank lines and `#`
// comments, with optional `export ` prefix and single/double-quoted values).
func ParseNodeLabels(raw []byte) (map[string]string, error) {
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	trimmed := bytes.TrimSpace(raw)
	out := make(map[string]string)
	if len(trimmed) == 0 {
		return out, nil
	}
	if trimmed[0] == '{' {
		var rawMap map[string]any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&rawMap); err != nil {
			return nil, fmt.Errorf("invalid JSON node labels: %w", err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, errors.New("trailing data after JSON node labels")
		}
		for k, v := range rawMap {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("node label %q must have a string value", k)
			}
			out[k] = s
		}
	} else {
		lines := strings.Split(string(raw), "\n")
		for idx, rawLine := range lines {
			line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, "export ") || strings.HasPrefix(line, "export\t") {
				line = strings.TrimSpace(line[len("export"):])
			}
			eq := strings.IndexByte(line, '=')
			if eq <= 0 {
				return nil, fmt.Errorf("line %d: expected key=value", idx+1)
			}
			key := strings.TrimSpace(line[:eq])
			val := strings.TrimSpace(line[eq+1:])
			if strings.HasPrefix(val, "\"") {
				unq, err := strconv.Unquote(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid quoted value for %q: %w", idx+1, key, err)
				}
				val = unq
			} else if strings.HasPrefix(val, "'") {
				if len(val) < 2 || !strings.HasSuffix(val, "'") {
					return nil, fmt.Errorf("line %d: unterminated single-quoted value for %q", idx+1, key)
				}
				val = val[1 : len(val)-1]
			}
			out[key] = val
		}
	}
	if len(out) > 64 {
		return nil, errors.New("too many node labels (max 64)")
	}
	for k, v := range out {
		if !tunnel.ValidLabelKey(k) {
			return nil, fmt.Errorf("invalid node label key %q", k)
		}
		if !tunnel.ValidLabelValue(v) {
			return nil, fmt.Errorf("invalid value for node label %q", k)
		}
	}
	return out, nil
}

// LoadNodeLabelsFile reads and parses a node labels file (JSON or key=value).
func LoadNodeLabelsFile(path string) (map[string]string, error) {
	b, err := readBoundedFile(path, maxLabelsFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read node_labels_file: %w", err)
	}
	labels, err := ParseNodeLabels(b)
	if err != nil {
		return nil, fmt.Errorf("parse node_labels_file: %w", err)
	}
	return labels, nil
}

func resolveNodeLabels(o Options) (map[string]string, error) {
	if len(o.NodeLabels) == 0 && o.NodeLabelsFile == "" {
		return nil, nil
	}
	merged := make(map[string]string, len(o.NodeLabels))
	for k, v := range o.NodeLabels {
		if !tunnel.ValidLabelKey(k) || !tunnel.ValidLabelValue(v) {
			return nil, fmt.Errorf("agent: invalid node label %q", k)
		}
		merged[k] = v
	}
	if o.NodeLabelsFile != "" {
		fromFile, err := LoadNodeLabelsFile(o.NodeLabelsFile)
		if err != nil {
			return nil, err
		}
		for k, v := range fromFile {
			merged[k] = v
		}
	}
	if len(merged) > 64 {
		return nil, errors.New("agent: combined node_labels exceed limit (max 64)")
	}
	return merged, nil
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

func enrollWithAuthKey(ctx context.Context, client *http.Client, o Options, rawKey, preferredHostID string) (protocol.RegisterResponse, error) {
	if rawKey == "" {
		return protocol.RegisterResponse{}, errors.New("agent: node not enrolled and no auth_key configured")
	}
	nodeLabels, err := resolveNodeLabels(o)
	if err != nil {
		return protocol.RegisterResponse{}, err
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
		NodeLabels:     nodeLabels,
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

func newHTTPTransport(o Options) *http.Transport {
	tr := &http.Transport{TLSClientConfig: o.TLS, Proxy: http.ProxyFromEnvironment}
	if o.DNSServer != "" {
		dnsTarget := o.DNSServer
		dnsTimeout := o.TCPDial
		if dnsTimeout <= 0 {
			dnsTimeout = 5 * time.Second
		}
		dnsDialer := &net.Dialer{Timeout: dnsTimeout}
		dialer := &net.Dialer{
			Resolver: &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					proto := "udp"
					if strings.HasPrefix(network, "tcp") {
						proto = "tcp"
					}
					return dnsDialer.DialContext(ctx, proto, dnsTarget)
				},
			},
		}
		tr.DialContext = dialer.DialContext
	}
	return tr
}

// Run keeps the Agent registered until ctx ends, reconnecting with anti-herd
// random jitter and exponential backoff. Every reconnect is a new epoch; old
// streams are never migrated.
func Run(ctx context.Context, o Options) error {
	if err := o.defaults(); err != nil {
		return err
	}
	tr := newHTTPTransport(o)
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		// Never follow redirects: prevents credential/redirect abuse.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	usesMTLS := o.TLS != nil && (len(o.TLS.Certificates) > 0 || o.TLS.GetClientCertificate != nil)
	enrolledToken := strings.TrimSpace(o.NodeToken)
	preferredHostID := strings.TrimSpace(o.HostID)
	if !usesMTLS && enrolledToken == "" {
		if st, ok := loadStateFile(o.StateFile); ok {
			enrolledToken = st.NodeToken
			if preferredHostID == "" {
				preferredHostID = st.HostID
			}
		}
	}

	enrollAndSave := func(rawAuthKey string) error {
		reg, err := enrollWithAuthKey(ctx, client, o, rawAuthKey, preferredHostID)
		if err != nil {
			return err
		}
		enrolledToken = reg.NodeToken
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
		var (
			activeToken string
			err         error
		)
		if !usesMTLS {
			cfgAuthKey, cfgNodeToken, tokErr := resolveConfiguredCredential(o)
			if tokErr != nil && !(enrolledToken != "" && errors.Is(tokErr, os.ErrNotExist)) {
				err = tokErr
			} else if cfgNodeToken != "" {
				activeToken = cfgNodeToken
			} else {
				if enrolledToken == "" {
					err = enrollAndSave(cfgAuthKey)
				}
				activeToken = enrolledToken
			}
		}
		if err == nil {
			err = runEpoch(ctx, client, o, activeToken)
			if errors.Is(err, errNodeTokenRejected) && !usesMTLS {
				// Node was deleted on the server (e.g. ephemeral node disconnected
				// or removed by admin) or token rotated. Re-read configured token
				// and either connect with rotated osm_nt_... or re-enroll with osm_ak_....
				wasEnrolled := enrolledToken != "" && activeToken == enrolledToken
				if wasEnrolled {
					enrolledToken = ""
					if o.StateFile != "" {
						_ = os.Remove(o.StateFile)
					}
				}
				reAuthKey, reNodeToken, reErr := resolveConfiguredCredential(o)
				if reErr == nil && reNodeToken != "" && reNodeToken != activeToken {
					err = runEpoch(ctx, client, o, reNodeToken)
				} else if reErr == nil && reAuthKey != "" {
					o.Log.Info("node registration no longer present on server; re-enrolling with auth key")
					if regErr := enrollAndSave(reAuthKey); regErr != nil {
						err = regErr
					} else {
						err = runEpoch(ctx, client, o, enrolledToken)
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
	nodeLabels, err := resolveNodeLabels(o)
	if err != nil {
		return err
	}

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

	helloBytes, err := protocol.Encode(protocol.TypeHello, protocol.Hello{
		AgentVersion:   o.Version,
		ReportedLabels: o.Labels,
		NodeLabels:     nodeLabels,
	})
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
	retireMux := func(am *agentMux) {
		if am == nil {
			return
		}
		am.expectedClose.Store(true)
		_ = am.mux.Close()
		demux.Deactivate(am.gen)
		if o.OnMuxClosed != nil {
			o.OnMuxClosed()
		}
	}
	closeCurrentMux := func() {
		muxMu.Lock()
		am := curMux
		curMux = nil
		muxMu.Unlock()
		retireMux(am)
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
			if o.OnMuxOpen != nil {
				o.OnMuxOpen()
			}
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
			retireMux(target)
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
