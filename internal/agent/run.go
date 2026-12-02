package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/indexyz/osmium/internal/config"
)

// certReloader caches the Agent's mTLS client certificate pair and reloads it
// automatically whenever either file's modification time or size changes, so
// certificate rotation across large fleets needs no process restart.
type certReloader struct {
	certPath string
	keyPath  string
	log      *slog.Logger

	mu       sync.Mutex
	cert     *tls.Certificate
	certTime time.Time
	certSize int64
	keyTime  time.Time
	keySize  int64
}

func newCertReloader(certPath, keyPath string, log *slog.Logger) (*certReloader, error) {
	r := &certReloader{certPath: certPath, keyPath: keyPath, log: log}
	if _, err := r.reload(true); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return r.reload(false)
}

func (r *certReloader) reload(force bool) (*tls.Certificate, error) {
	cs, cerr := os.Stat(r.certPath)
	ks, kerr := os.Stat(r.keyPath)

	r.mu.Lock()
	defer r.mu.Unlock()
	if cerr != nil || kerr != nil {
		if r.cert != nil {
			if r.log != nil {
				r.log.Warn("agent mTLS cert stat failed; keeping cached certificate", "cert_err", cerr, "key_err", kerr)
			}
			return r.cert, nil
		}
		if cerr != nil {
			return nil, cerr
		}
		return nil, kerr
	}
	if !force && r.cert != nil &&
		cs.ModTime().Equal(r.certTime) && cs.Size() == r.certSize &&
		ks.ModTime().Equal(r.keyTime) && ks.Size() == r.keySize {
		return r.cert, nil
	}
	pair, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		if r.cert != nil {
			if r.log != nil {
				r.log.Error("agent mTLS cert reload failed; keeping cached certificate", "err", err)
			}
			return r.cert, nil
		}
		return nil, err
	}
	r.cert = &pair
	r.certTime, r.certSize = cs.ModTime(), cs.Size()
	r.keyTime, r.keySize = ks.ModTime(), ks.Size()
	if !force && r.log != nil {
		r.log.Info("reloaded rotated agent mTLS client certificate")
	}
	return r.cert, nil
}

// CLIOptions holds optional command-line flag overrides applied on top of (or
// in place of) agent.json before validation.
type CLIOptions struct {
	ServerURL      string
	ServerCA       string
	ServerName     string
	DNSServer      string
	TokenFile      string
	NodeLabelsFile string
	StateFile      string
	HostID         string
	DisplayName    string
	SSHTarget      string
}

// LoadEffectiveConfig loads path (allowing path to be absent when !cfgExplicit
// and cli.ServerURL is provided), applies non-empty CLI overrides, and validates
// the merged Agent configuration.
func LoadEffectiveConfig(path string, cfgExplicit bool, cli CLIOptions) (*config.Agent, error) {
	var (
		cfg *config.Agent
		err error
	)
	if cfgExplicit {
		cfg, err = config.LoadAgentRaw(path)
		if err != nil {
			return nil, err
		}
	} else {
		cfg, err = config.LoadAgentRaw(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && cli.ServerURL != "" {
				cfg = &config.Agent{}
			} else {
				return nil, err
			}
		}
	}
	if cli.ServerURL != "" {
		cfg.ServerURL = cli.ServerURL
	}
	if cli.ServerCA != "" {
		cfg.ServerCA = cli.ServerCA
	}
	if cli.ServerName != "" {
		cfg.ServerName = cli.ServerName
	}
	if cli.DNSServer != "" {
		cfg.DNSServer = cli.DNSServer
	}
	if cli.TokenFile != "" {
		cfg.TokenFile = cli.TokenFile
		cfg.Token = ""
		cfg.AuthKey = ""
		cfg.AuthKeyFile = ""
	}
	if cli.NodeLabelsFile != "" {
		cfg.NodeLabelsFile = cli.NodeLabelsFile
	}
	if cli.StateFile != "" {
		cfg.StateFile = cli.StateFile
	}
	if cli.HostID != "" {
		cfg.HostID = cli.HostID
	}
	if cli.DisplayName != "" {
		cfg.DisplayName = cli.DisplayName
	}
	if cli.SSHTarget != "" {
		cfg.SSHTarget = cli.SSHTarget
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// RunConfig loads the Agent config file, builds the TLS/mTLS client config
// (with hot certificate reload when client_cert+client_key are set, or token /
// Auth Key self-registration otherwise) and runs until SIGINT/SIGTERM.
func RunConfig(path, version string, log *slog.Logger) error {
	return RunWithCLI(path, true, CLIOptions{}, version, log)
}

// agentGCPercent trades a little GC work for a smaller heap while sessions
// are active: the Agent runs on low-memory edge devices and its data path
// allocates almost nothing. It also lowers the runtime's minimum heap target
// from 4 MiB to 1 MiB.
const agentGCPercent = 25

// footprint keeps the Agent's resident memory small around SSH sessions.
type footprint struct {
	tune  sync.Once
	mu    sync.Mutex
	timer *time.Timer
}

// sessionsStarting applies the GC setting on the first mux activation rather
// than at startup: an Agent that has never carried a session stays below the
// default 4 MiB heap target without ever starting the GC workers, which is
// its smallest possible state. An explicit GOGC environment variable wins.
func (f *footprint) sessionsStarting() {
	f.tune.Do(func() {
		if os.Getenv("GOGC") == "" {
			debug.SetGCPercent(agentGCPercent)
		}
	})
}

// sessionsEnded returns freed heap to the OS shortly after a mux generation is
// torn down. A plain GC cycle only makes the memory reusable by Go; without
// this the idle Agent keeps the RSS of its busiest moment.
func (f *footprint) sessionsEnded() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.timer == nil {
		f.timer = time.AfterFunc(time.Second, debug.FreeOSMemory)
		return
	}
	f.timer.Reset(time.Second)
}

// RunWithCLI loads the Agent config merged with CLI overrides and runs until
// SIGINT/SIGTERM. Shared by `osmium agent` and standalone `osmium-agent`.
func RunWithCLI(path string, cfgExplicit bool, cli CLIOptions, version string, log *slog.Logger) error {
	cfg, err := LoadEffectiveConfig(path, cfgExplicit, cli)
	if err != nil {
		return err
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: cfg.ServerName,
	}
	if cfg.ClientCert != "" && cfg.ClientKey != "" {
		reloader, err := newCertReloader(cfg.ClientCert, cfg.ClientKey, log)
		if err != nil {
			return err
		}
		tlsCfg.GetClientCertificate = reloader.GetClientCertificate
	}
	if cfg.ServerCA != "" {
		pem, err := os.ReadFile(cfg.ServerCA)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("server_ca contains no certificates")
		}
		tlsCfg.RootCAs = pool
	}
	var fp footprint
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = Run(ctx, Options{
		ServerURL:       cfg.ServerURL,
		DNSServer:       cfg.DNSServer,
		TLS:             tlsCfg,
		Token:           cfg.Token,
		TokenFile:       cfg.TokenFile,
		AuthKey:         cfg.AuthKey,
		AuthKeyFile:     cfg.AuthKeyFile,
		StateFile:       cfg.StateFile,
		HostID:          cfg.HostID,
		DisplayName:     cfg.DisplayName,
		SSHHostKeyFiles: cfg.SSHHostKeyFiles,
		SSHTarget:       cfg.SSHTarget,
		NodeLabels:      cfg.NodeLabels,
		NodeLabelsFile:  cfg.NodeLabelsFile,
		Labels:          cfg.Labels,
		Version:         version,
		MaxStreams:      cfg.MaxStreams,
		Heartbeat:       cfg.Heartbeat.D(),
		StreamOpen:      cfg.StreamOpen.D(),
		TCPDial:         cfg.TCPDial.D(),
		RelayDrain:      cfg.RelayDrain.D(),
		ReconnectJitter: cfg.ReconnectJitter.D(),
		ReconnectMax:    cfg.ReconnectMax.D(),
		Mux:             cfg.Smux.Mux(),
		Log:             log,
		OnMuxOpen:       fp.sessionsStarting,
		OnMuxClosed:     fp.sessionsEnded,
	})
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
