// Package authz holds the trusted inventory (hosts, their Agent identities,
// direct SSH addresses, pinned SSH host keys and optional SSH Host CAs),
// access grants, and direct SSH certificate roles. Browser/CLI input never
// feeds into authorization decisions except as the requested target.
//
// Snapshots pre-build sorted host slices, per-grant ID sets, and inverted label
// indexes so cursor-paginated queries over 50,000+ hosts run in microseconds.
package authz

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	idRe        = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	loginRe     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	labelRe     = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,63}$`)
	principalRe = regexp.MustCompile(`^[A-Za-z0-9._:@-]{1,128}$`)
	sshHostRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$`)
)

// Connection modes for a host entry.
const (
	ConnModeTunnel = "tunnel" // reverse mTLS WSS via osmium-agent (default)
	ConnModeDirect = "direct" // direct SSH to agentless sshd using issued certs
	ConnModeBoth   = "both"   // supports tunnel when agent is online, and direct fallback/choice
)

var validCertExtensions = map[string]bool{
	"permit-pty":              true,
	"permit-user-rc":          true,
	"permit-port-forwarding":  true,
	"permit-X11-forwarding":   true,
	"permit-agent-forwarding": true,
}

// ValidLogin reports whether s is an acceptable Linux login name.
func ValidLogin(s string) bool { return loginRe.MatchString(s) }

// ValidID reports whether s is an acceptable opaque identifier.
func ValidID(s string) bool { return idRe.MatchString(s) }

// ValidPrincipal reports whether s is a safe SSH certificate principal (no
// wildcards, whitespace or control characters).
func ValidPrincipal(s string) bool { return principalRe.MatchString(s) }

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validLabelValue(v string) bool {
	if len(v) > 256 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			return false
		}
	}
	return true
}

// mergeAgentLabels computes the effective PolicyLabels and AgentLabels for a
// host given its current PolicyLabels, previously synced AgentLabels, and
// newly received nodeLabels from the Agent. Operator/Auth-Key pinned keys
// (keys in curPolicy not managed by curAgent) always take precedence.
func mergeAgentLabels(curPolicy, curAgent, nodeLabels map[string]string) (map[string]string, map[string]string) {
	base := make(map[string]string, len(curPolicy))
	for k, v := range curPolicy {
		if _, managedByAgent := curAgent[k]; !managedByAgent {
			base[k] = v
		}
	}
	newPolicy := make(map[string]string, len(base)+len(nodeLabels))
	maps.Copy(newPolicy, base)
	var newAgent map[string]string
	for k, v := range nodeLabels {
		if _, pinned := base[k]; pinned {
			continue
		}
		if newAgent == nil {
			newAgent = make(map[string]string, len(nodeLabels))
		}
		newPolicy[k] = v
		newAgent[k] = v
	}
	return newPolicy, newAgent
}

// ValidateSSHAddress checks that addr is a safe host:port literal for direct
// SSH connections (no whitespace, leading '-', '%', '@' or shell metacharacters).
func ValidateSSHAddress(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid ssh_address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid ssh_address port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}
	if !sshHostRe.MatchString(host) {
		return fmt.Errorf("invalid ssh_address host %q", host)
	}
	return nil
}

// Subject is the trusted identity of a Web/CLI user, taken from the login session.
type Subject struct {
	UserID  string
	Issuer  string
	Sub     string
	Groups  []string
	IsAdmin bool
	// Name is the IdP display name, for audit and UI only; never used to
	// authorize.
	Name string
}

// SubjectSelector matches users. Exactly one form must be set.
type SubjectSelector struct {
	UserID  string `json:"user_id,omitempty"`
	Issuer  string `json:"issuer,omitempty"`
	Subject string `json:"subject,omitempty"`
	Group   string `json:"group,omitempty"`
}

func (s SubjectSelector) validate() error {
	n := 0
	if s.UserID != "" {
		n++
	}
	if s.Issuer != "" || s.Subject != "" {
		if s.Issuer == "" || s.Subject == "" {
			return errors.New("issuer and subject must be set together")
		}
		n++
	}
	if s.Group != "" {
		n++
	}
	if n != 1 {
		return errors.New("exactly one of user_id, issuer+subject or group required")
	}
	return nil
}

func (s SubjectSelector) matches(u Subject) bool {
	switch {
	case s.UserID != "":
		return s.UserID == u.UserID
	case s.Issuer != "":
		return s.Issuer == u.Issuer && s.Subject == u.Sub
	case s.Group != "":
		return slices.Contains(u.Groups, s.Group)
	}
	return false
}

// AgentBinding is the machine credential bound to a tunnel-capable host.
// TokenHash holds the lowercase hex SHA-256 of a per-node token for Agents
// enrolled via an Auth Key (mutually compatible with mTLS ClientCertCN).
type AgentBinding struct {
	ID           string `json:"id,omitempty"`
	ClientCertCN string `json:"client_cert_cn,omitempty"`
	TokenHash    string `json:"token_hash,omitempty"`
}

// Host is a trusted inventory entry. Operator-configured and Auth-Key-preset
// PolicyLabels always take precedence over Agent-synced node_labels (tracked in
// AgentLabels); informational reported_labels never land here.
type Host struct {
	ID                 string            `json:"id"`
	DisplayName        string            `json:"display_name"`
	ConnectionMode     string            `json:"connection_mode,omitempty"` // "tunnel" (default), "direct", "both"
	SSHAddress         string            `json:"ssh_address,omitempty"`     // trusted host:port for direct/both
	PolicyLabels       map[string]string `json:"policy_labels"`
	AgentLabels        map[string]string `json:"agent_labels,omitempty"` // subset of PolicyLabels managed by Agent node_labels
	AllowedLoginUsers  []string          `json:"allowed_login_users"`
	SSHHostKeys        []string          `json:"ssh_host_keys,omitempty"`
	HostCertPrincipals []string          `json:"host_cert_principals,omitempty"`
	Disabled           bool              `json:"disabled"`
	AuthKeyID          string            `json:"auth_key_id,omitempty"`   // ID of the Auth Key that enrolled this node
	Ephemeral          bool              `json:"ephemeral,omitempty"`     // when true, auto-deleted when Agent tunnel disconnects
	RegisteredAt       *time.Time        `json:"registered_at,omitempty"` // enrollment timestamp for Auth Key nodes
	Agent              AgentBinding      `json:"agent,omitempty"`

	hostKeys   []ssh.PublicKey
	allowedSet map[string]struct{}
	lowerID    string
	lowerName  string
	// lowerLabelValues holds the lowercased PolicyLabels values for keyword search.
	lowerLabelValues []string
}

// matchesKeyword reports whether the lowercased needle is a substring of the
// host ID, display name or any policy label value.
func (h *Host) matchesKeyword(needle string) bool {
	if strings.Contains(h.lowerID, needle) || strings.Contains(h.lowerName, needle) {
		return true
	}
	for _, v := range h.lowerLabelValues {
		if strings.Contains(v, needle) {
			return true
		}
	}
	return false
}

// EffectiveMode returns the normalized connection mode ("tunnel", "direct", or "both").
func (h *Host) EffectiveMode() string {
	switch h.ConnectionMode {
	case ConnModeDirect, ConnModeBoth:
		return h.ConnectionMode
	default:
		return ConnModeTunnel
	}
}

// AllowsDirect reports whether this host accepts direct (agentless) SSH connections.
func (h *Host) AllowsDirect() bool {
	m := h.EffectiveMode()
	return m == ConnModeDirect || m == ConnModeBoth
}

// AllowsTunnel reports whether this host uses an osmium-agent reverse tunnel.
func (h *Host) AllowsTunnel() bool {
	m := h.EffectiveMode()
	return m == ConnModeTunnel || m == ConnModeBoth
}

// HostKeys returns the pinned SSH plain host keys.
func (h *Host) HostKeys() []ssh.PublicKey { return h.hostKeys }

// CertPrincipals returns the acceptable SSH Host Certificate principals for h.
// Defaults to [h.ID] when HostCertPrincipals is unset.
func (h *Host) CertPrincipals() []string {
	if len(h.HostCertPrincipals) > 0 {
		return h.HostCertPrincipals
	}
	return []string{h.ID}
}

func cloneHost(src *Host) *Host {
	cp := *src
	cp.PolicyLabels = make(map[string]string, len(src.PolicyLabels))
	for k, v := range src.PolicyLabels {
		cp.PolicyLabels[k] = v
	}
	if len(src.AgentLabels) > 0 {
		cp.AgentLabels = make(map[string]string, len(src.AgentLabels))
		maps.Copy(cp.AgentLabels, src.AgentLabels)
	} else {
		cp.AgentLabels = nil
	}
	cp.AllowedLoginUsers = slices.Clone(src.AllowedLoginUsers)
	cp.SSHHostKeys = slices.Clone(src.SSHHostKeys)
	cp.HostCertPrincipals = slices.Clone(src.HostCertPrincipals)
	if src.RegisteredAt != nil {
		t := *src.RegisteredAt
		cp.RegisteredAt = &t
	}
	cp.hostKeys = nil
	cp.allowedSet = nil
	return &cp
}

// HostSelector matches hosts by ID list and/or policy labels (AND).
type HostSelector struct {
	IDs    []string          `json:"ids,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`

	idSet map[string]struct{}
}

func (s HostSelector) matches(h *Host) bool {
	if len(s.idSet) > 0 {
		if _, ok := s.idSet[h.ID]; !ok {
			return false
		}
	} else if len(s.IDs) > 0 && !slices.Contains(s.IDs, h.ID) {
		return false
	}
	for k, v := range s.Labels {
		if h.PolicyLabels[k] != v {
			return false
		}
	}
	return true
}

// Grant allows the matched subjects to use the listed logins on matched hosts.
type Grant struct {
	ID       string            `json:"id"`
	Subjects []SubjectSelector `json:"subjects"`
	Hosts    HostSelector      `json:"hosts"`
	Logins   []string          `json:"logins"`
}

func cloneGrant(g Grant) Grant {
	cp := Grant{
		ID:       g.ID,
		Subjects: slices.Clone(g.Subjects),
		Hosts: HostSelector{
			IDs:    slices.Clone(g.Hosts.IDs),
			Labels: make(map[string]string, len(g.Hosts.Labels)),
		},
		Logins: slices.Clone(g.Logins),
	}
	for k, v := range g.Hosts.Labels {
		cp.Hosts.Labels[k] = v
	}
	return cp
}

// CertRole grants matched subjects direct (agentless) role/group-level SSH
// certificate principals and bounded TTL/extensions (used by osmium ssh-agent
// and osmium cert login).
type CertRole struct {
	ID         string            `json:"id"`
	Subjects   []SubjectSelector `json:"subjects"`
	Principals []string          `json:"principals"`
	MaxTTL     string            `json:"max_ttl,omitempty"`    // Go duration e.g. "4h" (1m..24h)
	Extensions []string          `json:"extensions,omitempty"` // optional subset of allowed SSH extensions

	maxTTLDuration time.Duration
}

func cloneCertRole(r CertRole) CertRole {
	return CertRole{
		ID:             r.ID,
		Subjects:       slices.Clone(r.Subjects),
		Principals:     slices.Clone(r.Principals),
		MaxTTL:         r.MaxTTL,
		Extensions:     slices.Clone(r.Extensions),
		maxTTLDuration: r.maxTTLDuration,
	}
}

// Document is the on-disk / persisted policy document.
type Document struct {
	Scope            string            `json:"scope"`
	Admins           []SubjectSelector `json:"admins"`
	DisabledUsers    []SubjectSelector `json:"disabled_users,omitempty"`
	HostCAPublicKeys []string          `json:"host_ca_public_keys,omitempty"`
	Hosts            []*Host           `json:"hosts"`
	Grants           []Grant           `json:"grants"`
	CertRoles        []CertRole        `json:"cert_roles,omitempty"`
}

// Snapshot is an immutable, validated and indexed policy revision.
type Snapshot struct {
	Revision         uint64
	Scope            string
	admins           []SubjectSelector
	disabled         []SubjectSelector
	hostCAPublicKeys []string
	hostCAs          []ssh.PublicKey
	hosts            map[string]*Host
	byCN             map[string]*Host
	byTokenHash      map[string]*Host
	byAgentID        map[string]*Host
	sortedHosts      []*Host
	labelIndex       map[string]map[string][]*Host
	grants           []Grant
	certRoles        []CertRole
}

// HostCAs returns the parsed trusted SSH Host CA public keys.
func (s *Snapshot) HostCAs() []ssh.PublicKey { return s.hostCAs }

// HostCAPublicKeys returns the authorized_keys lines of the trusted Host CAs.
func (s *Snapshot) HostCAPublicKeys() []string { return slices.Clone(s.hostCAPublicKeys) }

// HostCount returns total hosts in the inventory.
func (s *Snapshot) HostCount() int { return len(s.sortedHosts) }

// Document exports an immutable deep copy of the snapshot as a Document.
func (s *Snapshot) Document() Document {
	hosts := make([]*Host, 0, len(s.sortedHosts))
	for _, h := range s.sortedHosts {
		hosts = append(hosts, cloneHost(h))
	}
	grants := make([]Grant, 0, len(s.grants))
	for _, g := range s.grants {
		grants = append(grants, cloneGrant(g))
	}
	roles := make([]CertRole, 0, len(s.certRoles))
	for _, r := range s.certRoles {
		roles = append(roles, cloneCertRole(r))
	}
	return Document{
		Scope:            s.Scope,
		Admins:           slices.Clone(s.admins),
		DisabledUsers:    slices.Clone(s.disabled),
		HostCAPublicKeys: slices.Clone(s.hostCAPublicKeys),
		Hosts:            hosts,
		Grants:           grants,
		CertRoles:        roles,
	}
}

// Build validates and compiles an in-memory Document into an indexed Snapshot.
func Build(doc Document) (*Snapshot, error) {
	if doc.Scope == "" {
		doc.Scope = "default"
	}
	if !idRe.MatchString(doc.Scope) || bytes.ContainsAny([]byte(doc.Scope), ":") {
		return nil, errors.New("policy: invalid scope")
	}
	s := &Snapshot{
		Scope:            doc.Scope,
		admins:           slices.Clone(doc.Admins),
		disabled:         slices.Clone(doc.DisabledUsers),
		hostCAPublicKeys: slices.Clone(doc.HostCAPublicKeys),
		hosts:            make(map[string]*Host, len(doc.Hosts)),
		byCN:             make(map[string]*Host, len(doc.Hosts)),
		byTokenHash:      make(map[string]*Host),
		byAgentID:        make(map[string]*Host, len(doc.Hosts)),
		sortedHosts:      make([]*Host, 0, len(doc.Hosts)),
		labelIndex:       make(map[string]map[string][]*Host),
		grants:           make([]Grant, 0, len(doc.Grants)),
		certRoles:        make([]CertRole, 0, len(doc.CertRoles)),
	}
	for i, a := range s.admins {
		if err := a.validate(); err != nil {
			return nil, fmt.Errorf("policy: admins[%d]: %w", i, err)
		}
	}
	for i, d := range s.disabled {
		if err := d.validate(); err != nil {
			return nil, fmt.Errorf("policy: disabled_users[%d]: %w", i, err)
		}
	}
	for i, line := range s.hostCAPublicKeys {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("policy: host_ca_public_keys[%d]: %w", i, err)
		}
		if _, isCert := k.(*ssh.Certificate); isCert {
			return nil, fmt.Errorf("policy: host_ca_public_keys[%d]: must be a plain CA public key, not a certificate", i)
		}
		s.hostCAs = append(s.hostCAs, k)
	}

	for _, rawH := range doc.Hosts {
		if rawH == nil {
			return nil, errors.New("policy: nil host entry")
		}
		h := cloneHost(rawH)
		if err := validateAndCompileHost(h, len(s.hostCAs) > 0); err != nil {
			return nil, err
		}
		if s.hosts[h.ID] != nil {
			return nil, fmt.Errorf("policy: duplicate host %q", h.ID)
		}
		if h.Agent.ID != "" {
			if s.byAgentID[h.Agent.ID] != nil ||
				(h.Agent.ClientCertCN != "" && s.byCN[h.Agent.ClientCertCN] != nil) ||
				(h.Agent.TokenHash != "" && s.byTokenHash[h.Agent.TokenHash] != nil) {
				return nil, fmt.Errorf("policy: agent identity of host %q is not unique", h.ID)
			}
			s.byAgentID[h.Agent.ID] = h
			if h.Agent.ClientCertCN != "" {
				s.byCN[h.Agent.ClientCertCN] = h
			}
			if h.Agent.TokenHash != "" {
				s.byTokenHash[h.Agent.TokenHash] = h
			}
		}
		s.hosts[h.ID] = h
		s.sortedHosts = append(s.sortedHosts, h)
	}
	sort.Slice(s.sortedHosts, func(i, j int) bool { return s.sortedHosts[i].ID < s.sortedHosts[j].ID })

	for _, h := range s.sortedHosts {
		for k, v := range h.PolicyLabels {
			byVal := s.labelIndex[k]
			if byVal == nil {
				byVal = make(map[string][]*Host)
				s.labelIndex[k] = byVal
			}
			byVal[v] = append(byVal[v], h)
		}
	}

	for i, rawG := range doc.Grants {
		g := cloneGrant(rawG)
		if err := validateAndCompileGrant(&g, i); err != nil {
			return nil, err
		}
		s.grants = append(s.grants, g)
	}

	seenRoleIDs := make(map[string]bool, len(doc.CertRoles))
	for i, rawR := range doc.CertRoles {
		r := cloneCertRole(rawR)
		if err := validateAndCompileCertRole(&r, i); err != nil {
			return nil, err
		}
		if seenRoleIDs[r.ID] {
			return nil, fmt.Errorf("policy: duplicate cert_role %q", r.ID)
		}
		seenRoleIDs[r.ID] = true
		s.certRoles = append(s.certRoles, r)
	}
	return s, nil
}

func validateAndCompileHost(h *Host, hasHostCA bool) error {
	if !idRe.MatchString(h.ID) {
		return fmt.Errorf("policy: invalid host id %q", h.ID)
	}
	if h.DisplayName == "" {
		h.DisplayName = h.ID
	}
	switch h.ConnectionMode {
	case "", ConnModeTunnel:
		h.ConnectionMode = ConnModeTunnel
	case ConnModeDirect, ConnModeBoth:
	default:
		return fmt.Errorf("policy: host %q has invalid connection_mode %q", h.ID, h.ConnectionMode)
	}
	if h.AllowsDirect() {
		if h.SSHAddress == "" {
			return fmt.Errorf("policy: direct host %q requires ssh_address", h.ID)
		}
		if err := ValidateSSHAddress(h.SSHAddress); err != nil {
			return fmt.Errorf("policy: host %q: %w", h.ID, err)
		}
	} else if h.SSHAddress != "" {
		if err := ValidateSSHAddress(h.SSHAddress); err != nil {
			return fmt.Errorf("policy: host %q: %w", h.ID, err)
		}
	}
	if h.PolicyLabels == nil {
		h.PolicyLabels = map[string]string{}
	}
	if len(h.PolicyLabels) > 64 {
		return fmt.Errorf("policy: host %q has too many labels", h.ID)
	}
	for k, v := range h.PolicyLabels {
		if !labelRe.MatchString(k) || !validLabelValue(v) {
			return fmt.Errorf("policy: host %q has invalid label %q", h.ID, k)
		}
	}
	if len(h.AgentLabels) > 64 {
		return fmt.Errorf("policy: host %q has too many agent_labels", h.ID)
	}
	for k, v := range h.AgentLabels {
		if !labelRe.MatchString(k) || !validLabelValue(v) {
			return fmt.Errorf("policy: host %q has invalid agent_label %q", h.ID, k)
		}
		if pv, ok := h.PolicyLabels[k]; !ok || pv != v {
			delete(h.AgentLabels, k)
		}
	}
	if len(h.AgentLabels) == 0 {
		h.AgentLabels = nil
	}
	h.allowedSet = make(map[string]struct{}, len(h.AllowedLoginUsers))
	for _, l := range h.AllowedLoginUsers {
		if !loginRe.MatchString(l) {
			return fmt.Errorf("policy: host %q has invalid login %q", h.ID, l)
		}
		h.allowedSet[l] = struct{}{}
	}
	for _, p := range h.HostCertPrincipals {
		if !idRe.MatchString(p) {
			return fmt.Errorf("policy: host %q has invalid host_cert_principal %q", h.ID, p)
		}
	}
	if len(h.SSHHostKeys) == 0 && !hasHostCA {
		return fmt.Errorf("policy: host %q has no pinned ssh_host_keys (and no host_ca_public_keys configured)", h.ID)
	}
	h.hostKeys = h.hostKeys[:0]
	for _, line := range h.SSHHostKeys {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return fmt.Errorf("policy: host %q: bad ssh host key: %w", h.ID, err)
		}
		if _, isCert := k.(*ssh.Certificate); isCert {
			return fmt.Errorf("policy: host %q: pin plain host keys, not certificates", h.ID)
		}
		h.hostKeys = append(h.hostKeys, k)
	}
	if h.AllowsTunnel() {
		if !idRe.MatchString(h.Agent.ID) || (h.Agent.ClientCertCN == "" && !isSHA256Hex(h.Agent.TokenHash)) {
			return fmt.Errorf("policy: host %q needs agent.id and agent.client_cert_cn (or enrolled token_hash)", h.ID)
		}
		if h.Agent.TokenHash != "" && !isSHA256Hex(h.Agent.TokenHash) {
			return fmt.Errorf("policy: host %q has invalid agent.token_hash", h.ID)
		}
	} else if h.Agent.ID != "" || h.Agent.ClientCertCN != "" || h.Agent.TokenHash != "" {
		if !idRe.MatchString(h.Agent.ID) || (h.Agent.ClientCertCN == "" && !isSHA256Hex(h.Agent.TokenHash)) {
			return fmt.Errorf("policy: host %q has incomplete agent binding", h.ID)
		}
		if h.Agent.TokenHash != "" && !isSHA256Hex(h.Agent.TokenHash) {
			return fmt.Errorf("policy: host %q has invalid agent.token_hash", h.ID)
		}
	}
	h.lowerID = strings.ToLower(h.ID)
	h.lowerName = strings.ToLower(h.DisplayName)
	h.lowerLabelValues = h.lowerLabelValues[:0]
	for _, v := range h.PolicyLabels {
		if v != "" {
			h.lowerLabelValues = append(h.lowerLabelValues, strings.ToLower(v))
		}
	}
	return nil
}

func validateAndCompileGrant(g *Grant, idx int) error {
	if len(g.Subjects) == 0 || len(g.Logins) == 0 {
		return fmt.Errorf("policy: grants[%d] needs subjects and logins", idx)
	}
	if len(g.Hosts.IDs) == 0 && len(g.Hosts.Labels) == 0 {
		return fmt.Errorf("policy: grants[%d] needs a host selector (ids or labels)", idx)
	}
	for _, sub := range g.Subjects {
		if err := sub.validate(); err != nil {
			return fmt.Errorf("policy: grants[%d]: %w", idx, err)
		}
	}
	for _, l := range g.Logins {
		if !loginRe.MatchString(l) {
			return fmt.Errorf("policy: grants[%d] invalid login %q", idx, l)
		}
	}
	if len(g.Hosts.IDs) > 0 {
		g.Hosts.idSet = make(map[string]struct{}, len(g.Hosts.IDs))
		for _, id := range g.Hosts.IDs {
			g.Hosts.idSet[id] = struct{}{}
		}
	}
	return nil
}

func validateAndCompileCertRole(r *CertRole, idx int) error {
	if !idRe.MatchString(r.ID) {
		return fmt.Errorf("policy: cert_roles[%d] invalid id %q", idx, r.ID)
	}
	if len(r.Subjects) == 0 || len(r.Principals) == 0 || len(r.Principals) > 32 {
		return fmt.Errorf("policy: cert_roles[%d] needs subjects and 1..32 principals", idx)
	}
	for _, sub := range r.Subjects {
		if err := sub.validate(); err != nil {
			return fmt.Errorf("policy: cert_roles[%d]: %w", idx, err)
		}
	}
	for _, p := range r.Principals {
		if !principalRe.MatchString(p) {
			return fmt.Errorf("policy: cert_roles[%d] invalid principal %q", idx, p)
		}
	}
	if r.MaxTTL != "" {
		d, err := time.ParseDuration(r.MaxTTL)
		if err != nil || d < time.Minute || d > 24*time.Hour {
			return fmt.Errorf("policy: cert_roles[%d] max_ttl must be 1m..24h", idx)
		}
		r.maxTTLDuration = d
	}
	for _, ext := range r.Extensions {
		if !validCertExtensions[ext] {
			return fmt.Errorf("policy: cert_roles[%d] unsupported extension %q", idx, ext)
		}
	}
	return nil
}

// Parse validates a JSON policy document.
func Parse(r io.Reader) (*Snapshot, error) {
	var doc Document
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&doc); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return Build(doc)
}

// IsDisabled reports whether u is explicitly disabled by policy.
func (s *Snapshot) IsDisabled(u Subject) bool {
	for _, d := range s.disabled {
		if d.matches(u) {
			return true
		}
	}
	return false
}

// IsAdmin reports whether u is an active administrator. Disabled users are
// never treated as administrators even if matched by admins.
func (s *Snapshot) IsAdmin(u Subject) bool {
	if s.IsDisabled(u) {
		return false
	}
	for _, a := range s.admins {
		if a.matches(u) {
			return true
		}
	}
	return false
}

// Host returns the host by ID.
func (s *Snapshot) Host(id string) (*Host, bool) {
	h, ok := s.hosts[id]
	return h, ok
}

// HostByAgentCN maps a verified Agent client certificate CN to its host.
func (s *Snapshot) HostByAgentCN(cn string) (*Host, bool) {
	h, ok := s.byCN[cn]
	return h, ok
}

// HostByAgentTokenHash maps the SHA-256 hex digest of an enrolled node token to its host.
func (s *Snapshot) HostByAgentTokenHash(hash string) (*Host, bool) {
	h, ok := s.byTokenHash[hash]
	return h, ok
}

// HostByAgentID maps an Agent ID to its host.
func (s *Snapshot) HostByAgentID(agentID string) (*Host, bool) {
	h, ok := s.byAgentID[agentID]
	return h, ok
}

// CountHostsByAuthKey returns active inventory counts grouped by AuthKeyID.
func (s *Snapshot) CountHostsByAuthKey() map[string]int {
	counts := make(map[string]int)
	for _, h := range s.sortedHosts {
		if h.AuthKeyID != "" {
			counts[h.AuthKeyID]++
		}
	}
	return counts
}

// matchingGrants returns only the grants whose subject selector matches u.
func (s *Snapshot) matchingGrants(u Subject) []Grant {
	var out []Grant
	for _, g := range s.grants {
		for _, sel := range g.Subjects {
			if sel.matches(u) {
				out = append(out, g)
				break
			}
		}
	}
	return out
}

func allowedLoginsFromGrants(grants []Grant, h *Host) []string {
	if h.Disabled || len(grants) == 0 || len(h.allowedSet) == 0 {
		return nil
	}
	var out []string
	var set map[string]struct{}
	for _, g := range grants {
		if !g.Hosts.matches(h) {
			continue
		}
		for _, l := range g.Logins {
			if _, ok := h.allowedSet[l]; !ok {
				continue
			}
			if set == nil {
				set = make(map[string]struct{}, len(g.Logins))
			}
			if _, dup := set[l]; !dup {
				set[l] = struct{}{}
				out = append(out, l)
			}
		}
	}
	if len(out) > 1 {
		sort.Strings(out)
	}
	return out
}

// AllowedLogins returns the logins u may use on h, sorted.
func (s *Snapshot) AllowedLogins(u Subject, h *Host) []string {
	if h.Disabled || s.IsDisabled(u) {
		return nil
	}
	return allowedLoginsFromGrants(s.matchingGrants(u), h)
}

// Decision is the result of an access check.
type Decision struct {
	Allowed   bool
	Reason    string
	Revision  uint64
	Principal string
}

// Check decides whether u may open login on hostID.
func (s *Snapshot) Check(u Subject, hostID, login string) Decision {
	d := Decision{Revision: s.Revision}
	if s.IsDisabled(u) {
		d.Reason = "user_disabled"
		return d
	}
	h, ok := s.hosts[hostID]
	switch {
	case !ok:
		d.Reason = "unknown_host"
	case h.Disabled:
		d.Reason = "host_disabled"
	case !loginRe.MatchString(login):
		d.Reason = "invalid_login"
	case !s.hasLoginGrant(u, h, login):
		d.Reason = "not_granted"
	default:
		d.Allowed = true
		d.Principal = Principal(s.Scope, h.ID, login)
	}
	return d
}

// CheckDirectHost checks whether u may obtain a single-host direct SSH
// certificate for (hostID, login).
func (s *Snapshot) CheckDirectHost(u Subject, hostID, login string) (Decision, *Host) {
	d := s.Check(u, hostID, login)
	if !d.Allowed {
		return d, nil
	}
	h := s.hosts[hostID]
	if !h.AllowsDirect() {
		return Decision{Revision: s.Revision, Reason: "direct_not_enabled"}, nil
	}
	return d, h
}

// DirectCertDecision holds the server-computed role/group principals, TTL cap
// and allowed extensions for a direct (agentless) multi-host certificate.
type DirectCertDecision struct {
	Allowed    bool
	Reason     string
	Revision   uint64
	Principals []string
	MaxTTL     time.Duration // 0 means defer to CA/server default
	Extensions []string      // nil means defer to CA/server default
}

// DirectCertPolicy evaluates all CertRoles matching u. If requestedPrincipals
// is non-empty, every requested principal must be within the authorized set
// (fail-closed if any unauthorized principal is requested).
func (s *Snapshot) DirectCertPolicy(u Subject, requestedPrincipals []string) DirectCertDecision {
	d := DirectCertDecision{Revision: s.Revision}
	if s.IsDisabled(u) {
		d.Reason = "user_disabled"
		return d
	}
	pSet := make(map[string]struct{})
	extSet := make(map[string]struct{})
	hasExplicitExt := false
	var minCap time.Duration

	for _, r := range s.certRoles {
		if !slices.ContainsFunc(r.Subjects, func(sel SubjectSelector) bool { return sel.matches(u) }) {
			continue
		}
		for _, p := range r.Principals {
			pSet[p] = struct{}{}
		}
		if r.maxTTLDuration > 0 && (minCap == 0 || r.maxTTLDuration < minCap) {
			minCap = r.maxTTLDuration
		}
		if len(r.Extensions) > 0 {
			hasExplicitExt = true
			for _, ext := range r.Extensions {
				extSet[ext] = struct{}{}
			}
		}
	}
	if len(pSet) == 0 {
		d.Reason = "no_cert_roles"
		return d
	}

	var finalPrincipals []string
	if len(requestedPrincipals) > 0 {
		seen := make(map[string]bool, len(requestedPrincipals))
		for _, rp := range requestedPrincipals {
			if _, ok := pSet[rp]; !ok {
				d.Reason = "principal_not_granted"
				return d
			}
			if !seen[rp] {
				seen[rp] = true
				finalPrincipals = append(finalPrincipals, rp)
			}
		}
	} else {
		for p := range pSet {
			finalPrincipals = append(finalPrincipals, p)
		}
	}
	sort.Strings(finalPrincipals)
	if len(finalPrincipals) > 32 {
		finalPrincipals = finalPrincipals[:32]
	}

	d.Allowed = true
	d.Principals = finalPrincipals
	d.MaxTTL = minCap
	if hasExplicitExt {
		for ext := range extSet {
			d.Extensions = append(d.Extensions, ext)
		}
		sort.Strings(d.Extensions)
	}
	return d
}

func (s *Snapshot) hasLoginGrant(u Subject, h *Host, login string) bool {
	if _, ok := h.allowedSet[login]; !ok {
		return false
	}
	for _, g := range s.grants {
		if !slices.Contains(g.Logins, login) {
			continue
		}
		if !slices.ContainsFunc(g.Subjects, func(sel SubjectSelector) bool { return sel.matches(u) }) {
			continue
		}
		if g.Hosts.matches(h) {
			return true
		}
	}
	return false
}

// VisibleHosts returns hosts on which u has at least one login, sorted by ID.
func (s *Snapshot) VisibleHosts(u Subject) []*Host {
	if s.IsDisabled(u) {
		return nil
	}
	grants := s.matchingGrants(u)
	if len(grants) == 0 {
		return nil
	}
	var out []*Host
	for _, h := range s.sortedHosts {
		if len(allowedLoginsFromGrants(grants, h)) > 0 {
			out = append(out, h)
		}
	}
	return out
}

// HostPageQuery filters and paginates visible hosts for a user.
type HostPageQuery struct {
	Labels     map[string]string
	Query      string // case-insensitive substring on ID, DisplayName or any policy label value
	Status     string // optional: "ready", "direct", "offline", "disabled"
	TunnelOnly bool   // omit direct-only hosts and report offline dual-mode hosts as "offline"
	Cursor     string // exclusive lower bound on host.ID
	Limit      int    // 1..500 (default 50)
}

// VisibleHostEntry pairs an authorized host with its pre-computed logins and
// status so callers never re-evaluate AllowedLogins or Status twice.
type VisibleHostEntry struct {
	Host          *Host
	Status        string
	AllowedLogins []string
}

// HostPageResult holds one page of authorized hosts.
type HostPageResult struct {
	Items      []VisibleHostEntry
	NextCursor string
	Total      int
}

func (s *Snapshot) candidatesForFilter(labels map[string]string) []*Host {
	if len(labels) == 0 {
		return s.sortedHosts
	}
	var best []*Host
	for k, v := range labels {
		list := s.labelIndex[k][v]
		if len(list) == 0 {
			return nil
		}
		if best == nil || len(list) < len(best) {
			best = list
		}
	}
	return best
}

// VisibleHostsPage authorizes, filters and cursor-paginates hosts for u in a
// single pass. Filters never widen visibility beyond authorized grants.
func (s *Snapshot) VisibleHostsPage(u Subject, q HostPageQuery, statusFn func(*Host) string) HostPageResult {
	if q.Limit <= 0 {
		q.Limit = 50
	}
	if q.Limit > 500 {
		q.Limit = 500
	}
	if s.IsDisabled(u) {
		return HostPageResult{}
	}
	grants := s.matchingGrants(u)
	if len(grants) == 0 {
		return HostPageResult{}
	}
	candidates := s.candidatesForFilter(q.Labels)
	if len(candidates) == 0 {
		return HostPageResult{}
	}
	needle := strings.ToLower(strings.TrimSpace(q.Query))
	statusFilter := strings.TrimSpace(q.Status)

	var res HostPageResult
	hasMore := false
	for _, h := range candidates {
		if q.TunnelOnly && !h.AllowsTunnel() {
			continue
		}
		if len(q.Labels) > 1 {
			ok := true
			for k, v := range q.Labels {
				if h.PolicyLabels[k] != v {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
		}
		if needle != "" && !h.matchesKeyword(needle) {
			continue
		}
		logins := allowedLoginsFromGrants(grants, h)
		if len(logins) == 0 {
			continue
		}
		st := ""
		if statusFn != nil {
			st = statusFn(h)
		}
		if q.TunnelOnly && st == "direct" {
			st = "offline"
		}
		if statusFilter != "" && st != statusFilter {
			continue
		}
		res.Total++
		if q.Cursor != "" && h.ID <= q.Cursor {
			continue
		}
		if len(res.Items) < q.Limit {
			res.Items = append(res.Items, VisibleHostEntry{
				Host:          h,
				Status:        st,
				AllowedLogins: logins,
			})
		} else {
			hasMore = true
		}
	}
	if hasMore && len(res.Items) > 0 {
		res.NextCursor = res.Items[len(res.Items)-1].Host.ID
	}
	return res
}

// Principal is the canonical target principal for (scope, host, login). All
// parts are validated identifiers without ':' so the result is unambiguous.
func Principal(scope, hostID, login string) string {
	return "tenant:" + scope + ":host:" + hostID + ":login:" + login
}

// Persister optionally persists policy mutations (implemented by internal/storage).
type Persister interface {
	SaveDocument(doc Document) error
	UpsertHost(h *Host) error
	DeleteHost(hostID string) error
	UpsertGrant(g Grant) error
	DeleteGrant(grantID string) error
	UpsertCertRole(r CertRole) error
	DeleteCertRole(roleID string) error
	SaveHostCAs(keys []string) error
	SaveDisabledUsers(disabled []SubjectSelector) error
	SaveAdminsAndDisabledUsers(admins, disabled []SubjectSelector) error
	SaveDeclarative(doc Document, managed FileManaged) error
}

// Store holds the current snapshot, persists incremental mutations if a
// Persister is attached, and notifies listeners on change.
type Store struct {
	mu            sync.RWMutex
	cur           *Snapshot
	rev           uint64
	persister     Persister
	listeners     []func(*Snapshot)
	hostListeners []func(snap *Snapshot, agentIDs []string)
	fileManaged   FileManaged // objects declared by policy_file (declarative reload)
}

// NewStore creates a store with an initial snapshot.
func NewStore(s *Snapshot) *Store {
	st := &Store{}
	st.Replace(s)
	return st
}

// SetPersister attaches an optional persistent backing store (e.g. SQLite WAL).
func (st *Store) SetPersister(p Persister) {
	st.mu.Lock()
	st.persister = p
	st.mu.Unlock()
}

// Current returns the current snapshot.
func (st *Store) Current() *Snapshot {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.cur
}

// Replace installs a new snapshot with the next revision and notifies all
// listeners. If a Persister is attached, it also persists the full document.
func (st *Store) Replace(s *Snapshot) {
	st.mu.Lock()
	st.rev++
	s.Revision = st.rev
	st.cur = s
	p := st.persister
	ls := slices.Clone(st.listeners)
	st.mu.Unlock()
	if p != nil {
		_ = p.SaveDocument(s.Document())
	}
	for _, l := range ls {
		l(s)
	}
}

// OnChange registers a listener invoked after policy changes.
func (st *Store) OnChange(f func(*Snapshot)) {
	st.mu.Lock()
	st.listeners = append(st.listeners, f)
	st.mu.Unlock()
}

// OnHostChange registers a fine-grained listener invoked for incremental single
// host updates with only the affected Agent IDs.
func (st *Store) OnHostChange(f func(snap *Snapshot, agentIDs []string)) {
	st.mu.Lock()
	st.hostListeners = append(st.hostListeners, f)
	st.mu.Unlock()
}

// UpsertHost atomically validates, persists and installs an updated or new host.
func (st *Store) UpsertHost(h *Host) (*Snapshot, error) {
	st.mu.Lock()
	doc := st.cur.Document()
	var affectedAgents []string
	replaced := false
	for i, existing := range doc.Hosts {
		if existing.ID == h.ID {
			if existing.Agent.ID != "" {
				affectedAgents = append(affectedAgents, existing.Agent.ID)
			}
			doc.Hosts[i] = cloneHost(h)
			replaced = true
			break
		}
	}
	if !replaced {
		doc.Hosts = append(doc.Hosts, cloneHost(h))
	}
	if h.Agent.ID != "" && !slices.Contains(affectedAgents, h.Agent.ID) {
		affectedAgents = append(affectedAgents, h.Agent.ID)
	}
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, err
	}
	if st.persister != nil {
		if err := st.persister.UpsertHost(snap.hosts[h.ID]); err != nil {
			st.mu.Unlock()
			return nil, err
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	hls := slices.Clone(st.hostListeners)
	st.mu.Unlock()

	if len(affectedAgents) > 0 {
		for _, hl := range hls {
			hl(snap, affectedAgents)
		}
	}
	for _, l := range ls {
		l(snap)
	}
	return snap, nil
}

// DeleteHost removes a single host and notifies listeners.
func (st *Store) DeleteHost(hostID string) (*Snapshot, bool, error) {
	st.mu.Lock()
	doc := st.cur.Document()
	idx := -1
	var agentID string
	for i, existing := range doc.Hosts {
		if existing.ID == hostID {
			idx = i
			agentID = existing.Agent.ID
			break
		}
	}
	if idx < 0 {
		st.mu.Unlock()
		return st.cur, false, nil
	}
	doc.Hosts = append(doc.Hosts[:idx], doc.Hosts[idx+1:]...)
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, false, err
	}
	if st.persister != nil {
		if err := st.persister.DeleteHost(hostID); err != nil {
			st.mu.Unlock()
			return nil, false, err
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	hls := slices.Clone(st.hostListeners)
	st.mu.Unlock()

	if agentID != "" {
		for _, hl := range hls {
			hl(snap, []string{agentID})
		}
	}
	for _, l := range ls {
		l(snap)
	}
	return snap, true, nil
}

// EnrollHost inserts a newly self-registered host without ever overwriting an
// existing host ID. If h.ID already exists, a random suffix is appended inside
// the store lock to prevent hijacking or concurrent collision races.
func (st *Store) EnrollHost(h *Host) (*Snapshot, *Host, error) {
	st.mu.Lock()
	cp := cloneHost(h)
	baseID := cp.ID
	explicitName := cp.DisplayName != "" && cp.DisplayName != baseID
	for attempt := 0; st.cur.hosts[cp.ID] != nil; attempt++ {
		if attempt >= 16 {
			st.mu.Unlock()
			return nil, nil, errors.New("policy: unable to allocate unique host id")
		}
		prefix := baseID
		if len(prefix) > 120 {
			prefix = prefix[:120]
		}
		cp.ID = prefix + "-" + randHex(3)
		if !explicitName {
			cp.DisplayName = cp.ID
		}
	}
	for st.cur.byAgentID[cp.Agent.ID] != nil {
		cp.Agent.ID = "agent-" + randHex(8)
	}
	doc := st.cur.Document()
	doc.Hosts = append(doc.Hosts, cp)
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, nil, err
	}
	enrolled := snap.hosts[cp.ID]
	if st.persister != nil {
		if err := st.persister.UpsertHost(enrolled); err != nil {
			st.mu.Unlock()
			return nil, nil, err
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	hls := slices.Clone(st.hostListeners)
	st.mu.Unlock()

	if enrolled.Agent.ID != "" {
		for _, hl := range hls {
			hl(snap, []string{enrolled.Agent.ID})
		}
	}
	for _, l := range ls {
		l(snap)
	}
	return snap, cloneHost(enrolled), nil
}

// DeleteEphemeralHost deletes hostID only if it is currently marked Ephemeral
// and (when agentID != "") still bound to agentID.
func (st *Store) DeleteEphemeralHost(hostID, agentID string) (*Snapshot, bool, error) {
	st.mu.Lock()
	curH := st.cur.hosts[hostID]
	if curH == nil || !curH.Ephemeral || (agentID != "" && curH.Agent.ID != agentID) {
		snap := st.cur
		st.mu.Unlock()
		return snap, false, nil
	}
	doc := st.cur.Document()
	idx := -1
	for i, existing := range doc.Hosts {
		if existing.ID == hostID {
			idx = i
			break
		}
	}
	if idx < 0 {
		snap := st.cur
		st.mu.Unlock()
		return snap, false, nil
	}
	removedAgentID := doc.Hosts[idx].Agent.ID
	doc.Hosts = append(doc.Hosts[:idx], doc.Hosts[idx+1:]...)
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, false, err
	}
	if st.persister != nil {
		if err := st.persister.DeleteHost(hostID); err != nil {
			st.mu.Unlock()
			return nil, false, err
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	hls := slices.Clone(st.hostListeners)
	st.mu.Unlock()

	if removedAgentID != "" {
		for _, hl := range hls {
			hl(snap, []string{removedAgentID})
		}
	}
	for _, l := range ls {
		l(snap)
	}
	return snap, true, nil
}

// PruneEphemeralHosts removes all ephemeral hosts (used on Server startup after
// a restart when no WebSocket tunnels exist yet).
func (st *Store) PruneEphemeralHosts() ([]string, error) {
	st.mu.Lock()
	var removedIDs []string
	var affectedAgents []string
	for _, h := range st.cur.sortedHosts {
		if h.Ephemeral {
			removedIDs = append(removedIDs, h.ID)
			if h.Agent.ID != "" {
				affectedAgents = append(affectedAgents, h.Agent.ID)
			}
		}
	}
	if len(removedIDs) == 0 {
		st.mu.Unlock()
		return nil, nil
	}
	doc := st.cur.Document()
	kept := make([]*Host, 0, len(doc.Hosts)-len(removedIDs))
	for _, h := range doc.Hosts {
		if !h.Ephemeral {
			kept = append(kept, h)
		}
	}
	doc.Hosts = kept
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, err
	}
	if st.persister != nil {
		for _, id := range removedIDs {
			if err := st.persister.DeleteHost(id); err != nil {
				st.mu.Unlock()
				return nil, err
			}
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	hls := slices.Clone(st.hostListeners)
	st.mu.Unlock()

	if len(affectedAgents) > 0 {
		for _, hl := range hls {
			hl(snap, affectedAgents)
		}
	}
	for _, l := range ls {
		l(snap)
	}
	return removedIDs, nil
}

// SyncAgentLabels reconciles Agent-supplied node_labels onto hostID while
// strictly preserving any operator-configured or Auth-Key-stamped PolicyLabels.
// When labels are unchanged (the common reconnect path across 50k+ hosts), it
// returns without acquiring the store write lock or touching SQLite.
func (st *Store) SyncAgentLabels(hostID, agentID string, nodeLabels map[string]string) (*Snapshot, bool, error) {
	if len(nodeLabels) > 64 {
		return nil, false, errors.New("policy: too many node_labels (max 64)")
	}
	for k, v := range nodeLabels {
		if !labelRe.MatchString(k) || !validLabelValue(v) {
			return nil, false, fmt.Errorf("policy: invalid node label %q", k)
		}
	}

	cur := st.Current()
	if curH, ok := cur.Host(hostID); ok && curH.Agent.ID == agentID && !curH.Disabled && curH.AllowsTunnel() {
		if len(curH.AgentLabels) == 0 && len(nodeLabels) == 0 {
			return cur, false, nil
		}
		wantPolicy, wantAgent := mergeAgentLabels(curH.PolicyLabels, curH.AgentLabels, nodeLabels)
		if len(wantPolicy) <= 64 && maps.Equal(curH.PolicyLabels, wantPolicy) && maps.Equal(curH.AgentLabels, wantAgent) {
			return cur, false, nil
		}
	}

	st.mu.Lock()
	curH := st.cur.hosts[hostID]
	if curH == nil || curH.Agent.ID != agentID || curH.Disabled || !curH.AllowsTunnel() {
		st.mu.Unlock()
		return nil, false, errors.New("policy: host is not active for agent")
	}
	wantPolicy, wantAgent := mergeAgentLabels(curH.PolicyLabels, curH.AgentLabels, nodeLabels)
	if len(wantPolicy) > 64 {
		st.mu.Unlock()
		return nil, false, errors.New("policy: combined host labels exceed limit (max 64)")
	}
	if maps.Equal(curH.PolicyLabels, wantPolicy) && maps.Equal(curH.AgentLabels, wantAgent) {
		snap := st.cur
		st.mu.Unlock()
		return snap, false, nil
	}

	doc := st.cur.Document()
	for _, dh := range doc.Hosts {
		if dh.ID == hostID {
			dh.PolicyLabels = wantPolicy
			dh.AgentLabels = wantAgent
			break
		}
	}
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, false, err
	}
	if st.persister != nil {
		if err := st.persister.UpsertHost(snap.hosts[hostID]); err != nil {
			st.mu.Unlock()
			return nil, false, err
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	st.mu.Unlock()

	for _, l := range ls {
		l(snap)
	}
	return snap, true, nil
}

// ReloadPreservingEnrolled replaces static policy rules from fileSnap while
// keeping dynamically Auth-Key-enrolled hosts that do not collide with fileSnap.
func (st *Store) ReloadPreservingEnrolled(fileSnap *Snapshot) (*Snapshot, error) {
	st.mu.Lock()
	doc := fileSnap.Document()
	for _, fh := range doc.Hosts {
		curH := st.cur.hosts[fh.ID]
		if curH == nil || curH.AuthKeyID != "" || curH.Agent.ID != fh.Agent.ID || len(curH.AgentLabels) == 0 {
			continue
		}
		mergedPolicy, mergedAgent := mergeAgentLabels(fh.PolicyLabels, nil, curH.AgentLabels)
		if len(mergedPolicy) <= 64 {
			fh.PolicyLabels = mergedPolicy
			fh.AgentLabels = mergedAgent
		}
	}
	hasHostCA := len(doc.HostCAPublicKeys) > 0
	for _, h := range st.cur.sortedHosts {
		if h.AuthKeyID == "" {
			continue
		}
		if fileSnap.hosts[h.ID] != nil {
			continue
		}
		if h.Agent.ID != "" && fileSnap.byAgentID[h.Agent.ID] != nil {
			continue
		}
		if h.Agent.ClientCertCN != "" && fileSnap.byCN[h.Agent.ClientCertCN] != nil {
			continue
		}
		if h.Agent.TokenHash != "" && fileSnap.byTokenHash[h.Agent.TokenHash] != nil {
			continue
		}
		if len(h.SSHHostKeys) == 0 && !hasHostCA {
			continue
		}
		doc.Hosts = append(doc.Hosts, cloneHost(h))
	}
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, err
	}
	// Persist before activating, under the lock like the incremental mutators:
	// a failed write must not leave a revision that only exists in memory (and
	// silently reverts on restart), and a concurrent enrollment must not be
	// overwritten by a stale full-document save.
	if st.persister != nil {
		if err := st.persister.SaveDocument(snap.Document()); err != nil {
			st.mu.Unlock()
			return nil, fmt.Errorf("authz: persist reloaded policy: %w", err)
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	st.mu.Unlock()
	for _, l := range ls {
		l(snap)
	}
	return snap, nil
}

// FileManaged records which objects policy_file declared at the last
// declarative reload, so that an object later removed from the file is removed
// from the policy too, while objects created through the admin API or by Auth
// Key enrollment are left alone.
type FileManaged struct {
	Hosts     []string `json:"hosts,omitempty"`
	Grants    []string `json:"grants,omitempty"`
	CertRoles []string `json:"cert_roles,omitempty"`
	HostCAs   []string `json:"host_cas,omitempty"`
}

// SetFileManaged installs the record loaded from persistent storage at startup.
func (st *Store) SetFileManaged(m FileManaged) {
	st.mu.Lock()
	st.fileManaged = m
	st.mu.Unlock()
}

// ReloadDeclarative applies policy_file as a declarative layer on top of the
// policy kept in the persistent store:
//
//   - every host, grant, cert role and Host CA the file declares is installed
//     as declared (the file wins over an API edit of the same ID);
//   - objects the file declared at the previous reload but no longer does are
//     removed;
//   - everything else — created through the admin API or enrolled with an Auth
//     Key — stays in effect;
//   - scope, admins and disabled_users come from the file.
//
// Grants in the file need unique non-empty IDs: without one a grant cannot be
// tracked across reloads.
func (st *Store) ReloadDeclarative(fileSnap *Snapshot) (*Snapshot, error) {
	file := fileSnap.Document()
	seenGrant := make(map[string]struct{}, len(file.Grants))
	for i, g := range file.Grants {
		if g.ID == "" {
			return nil, fmt.Errorf("policy: declarative reload: grant #%d has no id", i)
		}
		if _, dup := seenGrant[g.ID]; dup {
			return nil, fmt.Errorf("policy: declarative reload: duplicate grant id %q", g.ID)
		}
		seenGrant[g.ID] = struct{}{}
	}
	set := func(ids []string) map[string]struct{} {
		m := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			m[id] = struct{}{}
		}
		return m
	}
	managed := FileManaged{HostCAs: slices.Clone(file.HostCAPublicKeys)}
	for _, h := range file.Hosts {
		managed.Hosts = append(managed.Hosts, h.ID)
	}
	for _, g := range file.Grants {
		managed.Grants = append(managed.Grants, g.ID)
	}
	for _, r := range file.CertRoles {
		managed.CertRoles = append(managed.CertRoles, r.ID)
	}

	st.mu.Lock()
	cur := st.cur.Document()
	prev := st.fileManaged
	// kept reports whether a current object survives: not redeclared by the
	// file (the file's version is used instead) and not dropped from it.
	kept := func(id string, now, before map[string]struct{}) bool {
		_, declared := now[id]
		_, was := before[id]
		return !declared && !was
	}
	doc := file
	for _, fh := range doc.Hosts {
		curH := st.cur.hosts[fh.ID]
		if curH == nil || curH.AuthKeyID != "" || curH.Agent.ID != fh.Agent.ID || len(curH.AgentLabels) == 0 {
			continue
		}
		mergedPolicy, mergedAgent := mergeAgentLabels(fh.PolicyLabels, nil, curH.AgentLabels)
		if len(mergedPolicy) <= 64 {
			fh.PolicyLabels = mergedPolicy
			fh.AgentLabels = mergedAgent
		}
	}
	nowCAs, wasCAs := set(managed.HostCAs), set(prev.HostCAs)
	for _, key := range cur.HostCAPublicKeys {
		if kept(key, nowCAs, wasCAs) {
			doc.HostCAPublicKeys = append(doc.HostCAPublicKeys, key)
		}
	}
	hasHostCA := len(doc.HostCAPublicKeys) > 0
	nowHosts, wasHosts := set(managed.Hosts), set(prev.Hosts)
	for _, h := range cur.Hosts {
		if !kept(h.ID, nowHosts, wasHosts) {
			continue
		}
		if h.AuthKeyID != "" {
			// An enrolled node gives way to a declared host claiming the same
			// agent identity, as in ReloadPreservingEnrolled.
			if h.Agent.ID != "" && fileSnap.byAgentID[h.Agent.ID] != nil {
				continue
			}
			if h.Agent.ClientCertCN != "" && fileSnap.byCN[h.Agent.ClientCertCN] != nil {
				continue
			}
			if h.Agent.TokenHash != "" && fileSnap.byTokenHash[h.Agent.TokenHash] != nil {
				continue
			}
			if len(h.SSHHostKeys) == 0 && !hasHostCA {
				continue
			}
		}
		doc.Hosts = append(doc.Hosts, h)
	}
	nowGrants, wasGrants := set(managed.Grants), set(prev.Grants)
	for _, g := range cur.Grants {
		if kept(g.ID, nowGrants, wasGrants) {
			doc.Grants = append(doc.Grants, g)
		}
	}
	nowRoles, wasRoles := set(managed.CertRoles), set(prev.CertRoles)
	for _, r := range cur.CertRoles {
		if kept(r.ID, nowRoles, wasRoles) {
			doc.CertRoles = append(doc.CertRoles, r)
		}
	}
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, err
	}
	if st.persister != nil {
		if err := st.persister.SaveDeclarative(snap.Document(), managed); err != nil {
			st.mu.Unlock()
			return nil, fmt.Errorf("authz: persist declarative policy: %w", err)
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	st.fileManaged = managed
	ls := slices.Clone(st.listeners)
	st.mu.Unlock()
	for _, l := range ls {
		l(snap)
	}
	return snap, nil
}

// ReloadAdminsAndDisabled takes only `admins` and `disabled_users` from
// fileSnap and keeps everything else (hosts, grants, cert roles, Host CAs,
// scope) from the running policy. It is the reload used when a Persister owns
// the policy: those objects are managed through the admin API, and a full file
// sync would revert API changes — including restoring revoked grants. The two
// selector lists have no API, so the file stays their source.
func (st *Store) ReloadAdminsAndDisabled(fileSnap *Snapshot) (*Snapshot, error) {
	st.mu.Lock()
	doc := st.cur.Document()
	doc.Admins = slices.Clone(fileSnap.admins)
	doc.DisabledUsers = slices.Clone(fileSnap.disabled)
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, err
	}
	if st.persister != nil {
		if err := st.persister.SaveAdminsAndDisabledUsers(snap.admins, snap.disabled); err != nil {
			st.mu.Unlock()
			return nil, fmt.Errorf("authz: persist admins and disabled_users: %w", err)
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	st.mu.Unlock()
	for _, l := range ls {
		l(snap)
	}
	return snap, nil
}

// ReloadDiff lists what a full policy reload added and removed, by ID, so an
// operator can see when a file reload reverts changes made through the admin API.
type ReloadDiff struct {
	HostsAdded, HostsRemoved         []string
	GrantsAdded, GrantsRemoved       []string
	CertRolesAdded, CertRolesRemoved []string
}

// Empty reports whether no object was added or removed.
func (d ReloadDiff) Empty() bool {
	return len(d.HostsAdded)+len(d.HostsRemoved)+len(d.GrantsAdded)+len(d.GrantsRemoved)+len(d.CertRolesAdded)+len(d.CertRolesRemoved) == 0
}

// DiffReload compares two snapshots by object ID.
func DiffReload(before, after *Snapshot) ReloadDiff {
	ids := func(s *Snapshot) (hosts, grants, roles []string) {
		doc := s.Document()
		for _, h := range doc.Hosts {
			hosts = append(hosts, h.ID)
		}
		for _, g := range doc.Grants {
			grants = append(grants, g.ID)
		}
		for _, r := range doc.CertRoles {
			roles = append(roles, r.ID)
		}
		return
	}
	diff := func(a, b []string) (added, removed []string) {
		for _, id := range b {
			if !slices.Contains(a, id) {
				added = append(added, id)
			}
		}
		for _, id := range a {
			if !slices.Contains(b, id) {
				removed = append(removed, id)
			}
		}
		return
	}
	bh, bg, br := ids(before)
	ah, ag, ar := ids(after)
	var d ReloadDiff
	d.HostsAdded, d.HostsRemoved = diff(bh, ah)
	d.GrantsAdded, d.GrantsRemoved = diff(bg, ag)
	d.CertRolesAdded, d.CertRolesRemoved = diff(br, ar)
	return d
}

// UpsertGrant atomically validates, persists and activates a single grant.
func (st *Store) UpsertGrant(g Grant) (*Snapshot, error) {
	if !ValidID(g.ID) {
		return nil, fmt.Errorf("policy: invalid grant id %q", g.ID)
	}
	st.mu.Lock()
	doc := st.cur.Document()
	replaced := false
	for i, existing := range doc.Grants {
		if existing.ID == g.ID {
			doc.Grants[i] = cloneGrant(g)
			replaced = true
			break
		}
	}
	if !replaced {
		doc.Grants = append(doc.Grants, cloneGrant(g))
	}
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, err
	}
	if st.persister != nil {
		if err := st.persister.UpsertGrant(g); err != nil {
			st.mu.Unlock()
			return nil, err
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	st.mu.Unlock()

	for _, l := range ls {
		l(snap)
	}
	return snap, nil
}

// DeleteGrant removes one grant by ID and notifies listeners.
func (st *Store) DeleteGrant(grantID string) (*Snapshot, bool, error) {
	st.mu.Lock()
	doc := st.cur.Document()
	idx := -1
	for i, existing := range doc.Grants {
		if existing.ID == grantID {
			idx = i
			break
		}
	}
	if idx < 0 {
		st.mu.Unlock()
		return st.cur, false, nil
	}
	doc.Grants = append(doc.Grants[:idx], doc.Grants[idx+1:]...)
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, false, err
	}
	if st.persister != nil {
		if err := st.persister.DeleteGrant(grantID); err != nil {
			st.mu.Unlock()
			return nil, false, err
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	st.mu.Unlock()

	for _, l := range ls {
		l(snap)
	}
	return snap, true, nil
}

// UpsertCertRole atomically validates, persists and activates a direct cert role.
func (st *Store) UpsertCertRole(r CertRole) (*Snapshot, error) {
	if !ValidID(r.ID) {
		return nil, fmt.Errorf("policy: invalid cert_role id %q", r.ID)
	}
	st.mu.Lock()
	doc := st.cur.Document()
	replaced := false
	for i, existing := range doc.CertRoles {
		if existing.ID == r.ID {
			doc.CertRoles[i] = cloneCertRole(r)
			replaced = true
			break
		}
	}
	if !replaced {
		doc.CertRoles = append(doc.CertRoles, cloneCertRole(r))
	}
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, err
	}
	if st.persister != nil {
		if err := st.persister.UpsertCertRole(r); err != nil {
			st.mu.Unlock()
			return nil, err
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	st.mu.Unlock()

	for _, l := range ls {
		l(snap)
	}
	return snap, nil
}

// DeleteCertRole removes one direct cert role by ID.
func (st *Store) DeleteCertRole(roleID string) (*Snapshot, bool, error) {
	st.mu.Lock()
	doc := st.cur.Document()
	idx := -1
	for i, existing := range doc.CertRoles {
		if existing.ID == roleID {
			idx = i
			break
		}
	}
	if idx < 0 {
		st.mu.Unlock()
		return st.cur, false, nil
	}
	doc.CertRoles = append(doc.CertRoles[:idx], doc.CertRoles[idx+1:]...)
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, false, err
	}
	if st.persister != nil {
		if err := st.persister.DeleteCertRole(roleID); err != nil {
			st.mu.Unlock()
			return nil, false, err
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	st.mu.Unlock()

	for _, l := range ls {
		l(snap)
	}
	return snap, true, nil
}

// SetHostCAs updates the trusted SSH Host CA public keys. Fails closed if
// removing all CAs leaves any host without pinned ssh_host_keys.
func (st *Store) SetHostCAs(keys []string) (*Snapshot, error) {
	st.mu.Lock()
	doc := st.cur.Document()
	doc.HostCAPublicKeys = slices.Clone(keys)
	snap, err := Build(doc)
	if err != nil {
		st.mu.Unlock()
		return nil, err
	}
	if st.persister != nil {
		if err := st.persister.SaveHostCAs(doc.HostCAPublicKeys); err != nil {
			st.mu.Unlock()
			return nil, err
		}
	}
	st.rev++
	snap.Revision = st.rev
	st.cur = snap
	ls := slices.Clone(st.listeners)
	st.mu.Unlock()

	for _, l := range ls {
		l(snap)
	}
	return snap, nil
}

// LoadFile parses a policy file.
func LoadFile(path string) (*Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f)
}
