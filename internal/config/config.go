// Package config loads the Server and Agent JSON configuration files.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/indexyz/osmium/internal/tunnel"
)

// Duration is a time.Duration encoded as a Go duration string ("30s").
type Duration time.Duration

// UnmarshalJSON parses "10s" style strings.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON renders the duration string.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// D returns the time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Smux mirrors tunnel.MuxConfig; zero values fall back to defaults. The Server
// distributes these parameters dynamically in mux.open when activating smux.
type Smux struct {
	MaxFrameSize      int      `json:"max_frame_size"`
	MaxReceiveBuffer  int      `json:"max_receive_buffer"`
	MaxStreamBuffer   int      `json:"max_stream_buffer"`
	KeepAliveInterval Duration `json:"keepalive_interval"`
	KeepAliveTimeout  Duration `json:"keepalive_timeout"`
}

// Mux converts to tunnel.MuxConfig.
func (s Smux) Mux() tunnel.MuxConfig {
	c := tunnel.DefaultMuxConfig()
	if s.MaxFrameSize > 0 {
		c.MaxFrameSize = s.MaxFrameSize
	}
	if s.MaxReceiveBuffer > 0 {
		c.MaxReceiveBuffer = s.MaxReceiveBuffer
	}
	if s.MaxStreamBuffer > 0 {
		c.MaxStreamBuffer = s.MaxStreamBuffer
	}
	if s.KeepAliveInterval > 0 {
		c.KeepAliveInterval = s.KeepAliveInterval.D()
	}
	if s.KeepAliveTimeout > 0 {
		c.KeepAliveTimeout = s.KeepAliveTimeout.D()
	}
	return c
}

// OIDC configures the identity provider.
type OIDC struct {
	Issuer           string   `json:"issuer"`
	ClientID         string   `json:"client_id"`
	ClientSecretFile string   `json:"client_secret_file"`
	RedirectURL      string   `json:"redirect_url"`
	Scopes           []string `json:"scopes"`
	GroupsClaim      string   `json:"groups_claim"`
}

// CA configures step-ca.
type CA struct {
	URL                   string   `json:"url"`
	RootCAFile            string   `json:"root_ca_file"`
	ProvisionerName       string   `json:"provisioner_name"`
	JWKFile               string   `json:"jwk_file"`
	JWKPasswordFile       string   `json:"jwk_password_file"`
	Audience              string   `json:"audience"`
	SignPath              string   `json:"sign_path"`
	ValidBefore           string   `json:"valid_before"`
	Timeout               Duration `json:"timeout"`
	UserCAPublicKeyFile   string   `json:"user_ca_public_key_file"`
	MaxCertLifetime       Duration `json:"max_cert_lifetime"`
	AllowedExtensions     []string `json:"allowed_extensions"`
	RequiredSourceAddress string   `json:"required_source_address"`
}

// DirectCA configures the optional dedicated step-ca provisioner and policy
// used for issuing direct (agentless) SSH user certificates. Separating it from
// the tunnel CA allows independent TTLs (e.g. 4h for role certs vs 60s for
// tunnel attempts) and independent source-address rules.
type DirectCA struct {
	CA
	DefaultHostTTL     Duration `json:"default_host_ttl"`     // default 60s
	DefaultRoleTTL     Duration `json:"default_role_ttl"`     // default 4h
	MaxRoleTTL         Duration `json:"max_role_ttl"`         // default 8h
	SourceAddressMode  string   `json:"source_address_mode"`  // "", "none", "static", "client_ip"
	SourceAddressCIDRs string   `json:"source_address_cidrs"` // used when source_address_mode == "static"
	TrustedProxies     []string `json:"trusted_proxies"`      // CIDRs allowed to supply X-Forwarded-For in client_ip mode
}

// Sessions holds session policy knobs.
type Sessions struct {
	AttachTimeout      Duration `json:"attach_timeout"`
	SSHHandshake       Duration `json:"ssh_handshake"`
	MaxSessionDuration Duration `json:"max_session_duration"`
	IdleTimeout        Duration `json:"idle_timeout"`
	MaxPerUser         int      `json:"max_per_user"`
	MaxTotal           int      `json:"max_total"`
	MaxConcurrentSigns int      `json:"max_concurrent_signs"`
	RevokeActive       *bool    `json:"revoke_active"`
}

// Audit configures the persistent audit log.
type Audit struct {
	Dir       string   `json:"dir"`       // dedicated directory: all segments, or only those not yet uploaded
	Retention Duration `json:"retention"` // 0 keeps everything
	Stdout    bool     `json:"stdout"`    // also mirror every event to stdout
	S3        *AuditS3 `json:"s3"`        // optional S3-compatible storage (AWS S3, MinIO, RustFS)
}

// AuditS3 uploads sealed audit segments to an S3-compatible bucket.
type AuditS3 struct {
	Endpoint            string   `json:"endpoint"` // http(s)://host[:port]
	Bucket              string   `json:"bucket"`
	Prefix              string   `json:"prefix"`
	Region              string   `json:"region"`
	AccessKeyID         string   `json:"access_key_id"` // empty: AWS_* / MINIO_* env, then IAM
	SecretAccessKeyFile string   `json:"secret_access_key_file"`
	CAFile              string   `json:"ca_file"`
	SegmentInterval     Duration `json:"segment_interval"`  // default 5m
	SegmentMaxBytes     int64    `json:"segment_max_bytes"` // default 8 MiB
}

// Server is the server configuration.
type Server struct {
	ServerID   string `json:"server_id"`
	Listen     string `json:"listen"`
	TLSCert    string `json:"tls_cert"`
	TLSKey     string `json:"tls_key"`
	PublicURL  string `json:"public_url"`
	PolicyFile string `json:"policy_file"`
	StateDB    string `json:"state_db"` // optional embedded SQLite WAL database path
	// PolicyFileReload selects what policy_file contributes when state_db is
	// set: "admins" (default) syncs only admins and disabled_users on SIGHUP;
	// "declarative" additionally applies the hosts, grants, cert roles and Host
	// CAs the file declares, at startup and on SIGHUP, on top of the objects
	// kept in state_db. Ignored without state_db (the file is the whole policy).
	PolicyFileReload string `json:"policy_file_reload"`

	AgentListen   string `json:"agent_listen"`
	AgentTLSCert  string `json:"agent_tls_cert"`
	AgentTLSKey   string `json:"agent_tls_key"`
	AgentClientCA string `json:"agent_client_ca"`

	OIDC         *OIDC    `json:"oidc"`
	DevLogin     bool     `json:"dev_login"`
	SecureCookie *bool    `json:"secure_cookie"`
	WebSession   Duration `json:"web_session_ttl"`

	Audit    Audit     `json:"audit"`
	CA       CA        `json:"ca"`
	DirectCA *DirectCA `json:"direct_ca,omitempty"`
	Sessions Sessions  `json:"sessions"`
	Smux     Smux      `json:"smux"`

	TicketTTL         Duration `json:"tunnel_ticket_ttl"` // deprecated; ignored in single-WSS protocol
	PingInterval      Duration `json:"ping_interval"`
	HeartbeatTimeout  Duration `json:"heartbeat_timeout"`
	MuxIdleTTL        Duration `json:"mux_idle_ttl"`
	StreamOpen        Duration `json:"stream_open_timeout"`
	MaxStreams        int      `json:"max_streams_per_agent"`
	MaxPendingStreams int      `json:"max_pending_streams_per_agent"`
	AgentAcceptRate   float64  `json:"agent_accept_rate"`
	AgentAcceptBurst  int      `json:"agent_accept_burst"`
}

// Agent is the agent configuration.
type Agent struct {
	ServerURL       string            `json:"server_url"` // wss://server:8443
	ServerCA        string            `json:"server_ca"`
	ServerName      string            `json:"server_name"`
	DNSServer       string            `json:"dns_server,omitempty"`
	ClientCert      string            `json:"client_cert"`
	ClientKey       string            `json:"client_key"`
	Token           string            `json:"token,omitempty"`
	TokenFile       string            `json:"token_file,omitempty"`
	AuthKey         string            `json:"auth_key,omitempty"`
	AuthKeyFile     string            `json:"auth_key_file,omitempty"`
	StateFile       string            `json:"state_file,omitempty"`
	HostID          string            `json:"host_id,omitempty"`
	DisplayName     string            `json:"display_name,omitempty"`
	SSHHostKeyFiles []string          `json:"ssh_host_key_files,omitempty"`
	SSHTarget       string            `json:"ssh_target"`
	NodeLabels      map[string]string `json:"node_labels,omitempty"`
	NodeLabelsFile  string            `json:"node_labels_file,omitempty"`
	Labels          map[string]string `json:"reported_labels"`
	MaxStreams      int               `json:"max_concurrent_streams"`
	Heartbeat       Duration          `json:"heartbeat_interval"`
	StreamOpen      Duration          `json:"stream_open_timeout"`
	TCPDial         Duration          `json:"tcp_dial_timeout"`
	RelayDrain      Duration          `json:"relay_drain_timeout"`
	ReconnectJitter Duration          `json:"reconnect_jitter"`
	ReconnectMax    Duration          `json:"reconnect_max_backoff"`
	Smux            Smux              `json:"smux"`
}

func decode(path string, dst any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// LoadServer reads and validates a server config.
func LoadServer(path string) (*Server, error) {
	var c Server
	if err := decode(path, &c); err != nil {
		return nil, err
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.AgentListen == "" {
		c.AgentListen = ":8443"
	}
	if (c.PolicyFile == "" && c.StateDB == "") || c.PublicURL == "" {
		return nil, errors.New("config: public_url and at least one of policy_file or state_db are required")
	}
	switch c.PolicyFileReload {
	case "":
		c.PolicyFileReload = PolicyReloadAdmins
	case PolicyReloadAdmins, PolicyReloadDeclarative:
	default:
		return nil, fmt.Errorf("config: policy_file_reload must be %q or %q", PolicyReloadAdmins, PolicyReloadDeclarative)
	}
	if c.AgentTLSCert == "" || c.AgentTLSKey == "" || c.AgentClientCA == "" {
		return nil, errors.New("config: agent_tls_cert, agent_tls_key and agent_client_ca are required (Agent mTLS)")
	}
	if c.Audit.Dir == "" {
		return nil, errors.New("config: audit.dir is required")
	}
	if s := c.Audit.S3; s != nil {
		if s.Endpoint == "" || s.Bucket == "" {
			return nil, errors.New("config: audit.s3.endpoint and audit.s3.bucket are required")
		}
		if (s.AccessKeyID == "") != (s.SecretAccessKeyFile == "") {
			return nil, errors.New("config: audit.s3.access_key_id and audit.s3.secret_access_key_file go together")
		}
		if s.SegmentInterval == 0 {
			s.SegmentInterval = Duration(5 * time.Minute)
		}
		if s.SegmentMaxBytes == 0 {
			s.SegmentMaxBytes = 8 << 20
		}
		if s.SegmentInterval.D() < time.Second || s.SegmentMaxBytes < 0 {
			return nil, errors.New("config: audit.s3.segment_interval must be at least 1s and segment_max_bytes positive")
		}
	}
	if c.OIDC == nil && !c.DevLogin {
		return nil, errors.New("config: oidc is required (dev_login is for local development only)")
	}
	return &c, nil
}

// LoadAgentRaw decodes an agent config JSON file without running required-field
// validation yet, allowing CLI flags to override fields before Validate.
func LoadAgentRaw(path string) (*Agent, error) {
	var c Agent
	if err := decode(path, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks required Agent settings and fills defaults.
func (c *Agent) Validate() error {
	if c.ServerURL == "" {
		return errors.New("config: server_url is required")
	}
	if c.DNSServer != "" {
		if _, err := tunnel.NormalizeDNSServer(c.DNSServer); err != nil {
			return fmt.Errorf("config: dns_server: %w", err)
		}
	}
	hasMTLS := c.ClientCert != "" || c.ClientKey != ""
	if hasMTLS && (c.ClientCert == "" || c.ClientKey == "") {
		return errors.New("config: client_cert and client_key must be set together")
	}
	tokenSources := 0
	for _, s := range []string{c.Token, c.TokenFile, c.AuthKey, c.AuthKeyFile} {
		if s != "" {
			tokenSources++
		}
	}
	if tokenSources > 1 {
		return errors.New("config: set at most one of token, token_file, auth_key, or auth_key_file")
	}
	hasTokenOrState := tokenSources > 0 || c.StateFile != ""
	if !hasMTLS && !hasTokenOrState {
		return errors.New("config: either client_cert+client_key or token_file/auth_key_file is required")
	}
	if len(c.NodeLabels) > 64 {
		return errors.New("config: too many node_labels (max 64)")
	}
	for k, v := range c.NodeLabels {
		if !tunnel.ValidLabelKey(k) || !tunnel.ValidLabelValue(v) {
			return fmt.Errorf("config: invalid node_labels entry %q", k)
		}
	}
	if c.SSHTarget == "" {
		c.SSHTarget = "127.0.0.1:22"
	}
	if err := tunnel.ValidateTarget(c.SSHTarget); err != nil {
		return fmt.Errorf("config: ssh_target: %w", err)
	}
	if c.Labels == nil {
		c.Labels = map[string]string{}
	}
	return nil
}

// LoadAgent reads and validates an agent config.
func LoadAgent(path string) (*Agent, error) {
	c, err := LoadAgentRaw(path)
	if err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Values of Server.PolicyFileReload.
const (
	PolicyReloadAdmins      = "admins"
	PolicyReloadDeclarative = "declarative"
)
