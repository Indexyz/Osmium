package authz

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// AuthKeyPrefix identifies Agent self-registration Auth Keys.
	AuthKeyPrefix = "osm_ak_"
	// NodeTokenPrefix identifies per-node tunnel credentials issued upon enrollment.
	NodeTokenPrefix = "osm_nt_"
	// AuthKeyInactiveRetention is how long revoked, exhausted single-use, or
	// expired Auth Keys are kept before automatic cleanup.
	AuthKeyInactiveRetention = 7 * 24 * time.Hour

	maxAuthKeys = 10000
)

var (
	ErrAuthKeyInvalid   = errors.New("authz: invalid auth key")
	ErrAuthKeyExpired   = errors.New("authz: auth key expired")
	ErrAuthKeyRevoked   = errors.New("authz: auth key revoked")
	ErrAuthKeyExhausted = errors.New("authz: single-use auth key already used")
	ErrAuthKeyNotFound  = errors.New("authz: auth key not found")
)

// HashSecret returns the lowercase SHA-256 hex digest of a raw secret string.
func HashSecret(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// AuthKey describes an Agent self-registration credential. The raw secret and
// its SHA-256 hash are never stored inside AuthKey so JSON marshaling cannot
// leak secret material.
type AuthKey struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	KeyPrefix         string            `json:"key_prefix"`
	CreatedBy         string            `json:"created_by"`
	CreatedAt         time.Time         `json:"created_at"`
	ExpiresAt         *time.Time        `json:"expires_at,omitempty"`
	Reusable          bool              `json:"reusable"`
	Ephemeral         bool              `json:"ephemeral"`
	PolicyLabels      map[string]string `json:"policy_labels"`
	AllowedLoginUsers []string          `json:"allowed_login_users"`
	Revoked           bool              `json:"revoked"`
	RevokedAt         *time.Time        `json:"revoked_at,omitempty"`
	UsedCount         int               `json:"used_count"`
	LastUsedAt        *time.Time        `json:"last_used_at,omitempty"`
}

func cloneAuthKey(src *AuthKey) AuthKey {
	cp := *src
	cp.PolicyLabels = make(map[string]string, len(src.PolicyLabels))
	maps.Copy(cp.PolicyLabels, src.PolicyLabels)
	cp.AllowedLoginUsers = slices.Clone(src.AllowedLoginUsers)
	if src.ExpiresAt != nil {
		t := *src.ExpiresAt
		cp.ExpiresAt = &t
	}
	if src.RevokedAt != nil {
		t := *src.RevokedAt
		cp.RevokedAt = &t
	}
	if src.LastUsedAt != nil {
		t := *src.LastUsedAt
		cp.LastUsedAt = &t
	}
	return cp
}

// InactiveCleanupAt reports when an inactive Auth Key (revoked, exhausted
// single-use, or expired) will be automatically cleaned up (7 days after it
// first became inactive). Active keys return (nil, false).
func (ak AuthKey) InactiveCleanupAt(now time.Time) (*time.Time, bool) {
	now = now.UTC()
	var earliest time.Time
	consider := func(t time.Time) {
		t = t.UTC()
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}
	if ak.Revoked {
		if ak.RevokedAt != nil {
			consider(*ak.RevokedAt)
		} else {
			consider(ak.CreatedAt)
		}
	}
	if !ak.Reusable && ak.UsedCount >= 1 {
		if ak.LastUsedAt != nil {
			consider(*ak.LastUsedAt)
		} else {
			consider(ak.CreatedAt)
		}
	}
	if ak.ExpiresAt != nil && !now.Before(*ak.ExpiresAt) {
		consider(*ak.ExpiresAt)
	}
	if earliest.IsZero() {
		return nil, false
	}
	cleanupAt := earliest.Add(AuthKeyInactiveRetention)
	return &cleanupAt, true
}

// AuthKeyStore optionally persists Auth Keys across Server restarts
// (implemented by internal/storage). keyHex is always SHA-256 hex, never raw.
type AuthKeyStore interface {
	LoadAuthKeys() (map[string]*AuthKey, error)
	SaveAuthKey(keyHex string, ak *AuthKey) error
	DeleteAuthKey(id string) error
}

// CreateAuthKeyParams specifies options when minting a new Auth Key.
type CreateAuthKeyParams struct {
	Name              string
	CreatedBy         string
	ExpiresAt         *time.Time // nil means never expires
	Reusable          bool
	Ephemeral         bool
	PolicyLabels      map[string]string
	AllowedLoginUsers []string
}

// EnrollRequest contains the Agent-supplied fields for self-registration.
// Preset PolicyLabels and AllowedLoginUsers stamped on the AuthKey always take
// precedence; non-conflicting Agent NodeLabels are merged beneath them.
type EnrollRequest struct {
	HostID      string
	DisplayName string
	SSHHostKeys []string
	NodeLabels  map[string]string
}

// EnrollResult holds the newly registered Host and its dedicated per-node token.
type EnrollResult struct {
	Host      *Host
	AuthKeyID string
	NodeToken string
	Revision  uint64
}

type authKeyEntry struct {
	keyHash string
	key     AuthKey
}

// AuthKeyManager manages Auth Keys in memory with optional SQLite persistence.
type AuthKeyManager struct {
	mu     sync.Mutex
	store  AuthKeyStore
	byHash map[string]*authKeyEntry
	byID   map[string]*authKeyEntry
}

// NewAuthKeyManager creates an AuthKeyManager and loads persisted keys if store != nil.
func NewAuthKeyManager(store AuthKeyStore) (*AuthKeyManager, error) {
	m := &AuthKeyManager{
		store:  store,
		byHash: make(map[string]*authKeyEntry),
		byID:   make(map[string]*authKeyEntry),
	}
	if store != nil {
		loaded, err := store.LoadAuthKeys()
		if err != nil {
			return nil, fmt.Errorf("load auth keys: %w", err)
		}
		for keyHex, ak := range loaded {
			if !isSHA256Hex(keyHex) || ak == nil || !ValidID(ak.ID) {
				continue
			}
			cp := cloneAuthKey(ak)
			if cp.PolicyLabels == nil {
				cp.PolicyLabels = map[string]string{}
			}
			if cp.AllowedLoginUsers == nil {
				cp.AllowedLoginUsers = []string{}
			}
			ent := &authKeyEntry{keyHash: keyHex, key: cp}
			m.byHash[keyHex] = ent
			m.byID[cp.ID] = ent
		}
		m.pruneInactiveLocked(time.Now().UTC())
	}
	return m, nil
}

func (m *AuthKeyManager) pruneInactiveLocked(now time.Time) int {
	now = now.UTC()
	pruned := 0
	for id, ent := range m.byID {
		cleanupAt, inactive := ent.key.InactiveCleanupAt(now)
		if !inactive || now.Before(*cleanupAt) {
			continue
		}
		if m.store != nil {
			if err := m.store.DeleteAuthKey(id); err != nil {
				continue
			}
		}
		delete(m.byHash, ent.keyHash)
		delete(m.byID, id)
		pruned++
	}
	return pruned
}

// PruneInactive deletes revoked, exhausted single-use, or expired Auth Keys
// that have been inactive for at least AuthKeyInactiveRetention (7 days).
func (m *AuthKeyManager) PruneInactive(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneInactiveLocked(now)
}

// StartGC periodically cleans up inactive Auth Keys older than 7 days until ctx ends.
func (m *AuthKeyManager) StartGC(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				m.PruneInactive(now)
			}
		}
	}()
}

// Create validates p, generates a one-time plaintext Auth Key ("osm_ak_..."),
// persists only its SHA-256 digest, and returns the metadata plus raw key.
func (m *AuthKeyManager) Create(now time.Time, p CreateAuthKeyParams) (AuthKey, string, error) {
	now = now.UTC()
	name := strings.TrimSpace(p.Name)
	if len(name) > 128 {
		return AuthKey{}, "", errors.New("authz: auth key name too long (max 128 chars)")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return AuthKey{}, "", errors.New("authz: auth key name contains control characters")
		}
	}
	if p.ExpiresAt != nil && !p.ExpiresAt.After(now) {
		return AuthKey{}, "", errors.New("authz: expires_at must be in the future")
	}
	if len(p.PolicyLabels) > 64 {
		return AuthKey{}, "", errors.New("authz: too many policy_labels (max 64)")
	}
	labels := make(map[string]string, len(p.PolicyLabels))
	for k, v := range p.PolicyLabels {
		if !labelRe.MatchString(k) || !validLabelValue(v) {
			return AuthKey{}, "", fmt.Errorf("authz: invalid policy label %q", k)
		}
		labels[k] = v
	}
	if len(p.AllowedLoginUsers) > 64 {
		return AuthKey{}, "", errors.New("authz: too many allowed_login_users (max 64)")
	}
	loginSet := make(map[string]struct{}, len(p.AllowedLoginUsers))
	logins := make([]string, 0, len(p.AllowedLoginUsers))
	for _, rawL := range p.AllowedLoginUsers {
		l := strings.TrimSpace(rawL)
		if l == "" {
			continue
		}
		if !ValidLogin(l) {
			return AuthKey{}, "", fmt.Errorf("authz: invalid login user %q", l)
		}
		if _, dup := loginSet[l]; !dup {
			loginSet[l] = struct{}{}
			logins = append(logins, l)
		}
	}
	sort.Strings(logins)

	secretHex := randHex(32)
	rawKey := AuthKeyPrefix + secretHex
	keyHash := HashSecret(rawKey)
	prefix := AuthKeyPrefix + secretHex[:6]

	var expPtr *time.Time
	if p.ExpiresAt != nil {
		exp := p.ExpiresAt.UTC()
		expPtr = &exp
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneInactiveLocked(now)
	if len(m.byID) >= maxAuthKeys {
		return AuthKey{}, "", errors.New("authz: auth key limit reached")
	}
	id := "ak-" + randHex(8)
	for m.byID[id] != nil {
		id = "ak-" + randHex(8)
	}
	ak := AuthKey{
		ID:                id,
		Name:              name,
		KeyPrefix:         prefix,
		CreatedBy:         p.CreatedBy,
		CreatedAt:         now,
		ExpiresAt:         expPtr,
		Reusable:          p.Reusable,
		Ephemeral:         p.Ephemeral,
		PolicyLabels:      labels,
		AllowedLoginUsers: logins,
	}
	if m.store != nil {
		cp := cloneAuthKey(&ak)
		if err := m.store.SaveAuthKey(keyHash, &cp); err != nil {
			return AuthKey{}, "", err
		}
	}
	ent := &authKeyEntry{keyHash: keyHash, key: cloneAuthKey(&ak)}
	m.byHash[keyHash] = ent
	m.byID[id] = ent
	return cloneAuthKey(&ak), rawKey, nil
}

// List returns all non-pruned Auth Keys sorted newest-first.
func (m *AuthKeyManager) List() []AuthKey {
	return m.ListAt(time.Now().UTC())
}

// ListAt prunes keys inactive for >= 7 days as of now and returns the remaining keys sorted newest-first.
func (m *AuthKeyManager) ListAt(now time.Time) []AuthKey {
	m.mu.Lock()
	m.pruneInactiveLocked(now)
	out := make([]AuthKey, 0, len(m.byID))
	for _, ent := range m.byID {
		out = append(out, cloneAuthKey(&ent.key))
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Get returns one Auth Key by ID.
func (m *AuthKeyManager) Get(id string) (AuthKey, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ent, ok := m.byID[id]
	if !ok {
		return AuthKey{}, false
	}
	return cloneAuthKey(&ent.key), true
}

// Revoke disables future enrollments with id while keeping the record for audit/provenance.
func (m *AuthKeyManager) Revoke(now time.Time, id string) (AuthKey, error) {
	now = now.UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	ent, ok := m.byID[id]
	if !ok {
		return AuthKey{}, ErrAuthKeyNotFound
	}
	if ent.key.Revoked {
		return cloneAuthKey(&ent.key), nil
	}
	cp := cloneAuthKey(&ent.key)
	cp.Revoked = true
	cp.RevokedAt = &now
	if m.store != nil {
		if err := m.store.SaveAuthKey(ent.keyHash, &cp); err != nil {
			return AuthKey{}, err
		}
	}
	ent.key = cp
	return cloneAuthKey(&ent.key), nil
}

// Delete removes an Auth Key record permanently. Already-enrolled persistent
// hosts keep their AuthKeyID string and dedicated NodeToken unless deleted separately.
func (m *AuthKeyManager) Delete(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ent, ok := m.byID[id]
	if !ok {
		return false, nil
	}
	if m.store != nil {
		if err := m.store.DeleteAuthKey(id); err != nil {
			return false, err
		}
	}
	delete(m.byHash, ent.keyHash)
	delete(m.byID, id)
	return true, nil
}

// SanitizeHostID converts an arbitrary machine hostname into a valid Osmium host ID.
func SanitizeHostID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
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
	out := strings.Trim(b.String(), "-.")
	if !ValidID(out) {
		return ""
	}
	return out
}

// EnrollNode validates rawAuthKey, checks revocation/expiry/reusability, creates
// a dedicated per-node token, and atomically registers the Host in store.
func (m *AuthKeyManager) EnrollNode(now time.Time, rawAuthKey string, store *Store, req EnrollRequest) (*EnrollResult, error) {
	now = now.UTC()
	if !strings.HasPrefix(rawAuthKey, AuthKeyPrefix) || len(rawAuthKey) <= len(AuthKeyPrefix) || len(rawAuthKey) > 256 {
		return nil, ErrAuthKeyInvalid
	}
	hostID := strings.TrimSpace(req.HostID)
	if hostID == "" {
		hostID = "node-" + randHex(4)
	} else if !ValidID(hostID) {
		return nil, fmt.Errorf("authz: invalid host_id %q", hostID)
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if len(displayName) > 128 {
		return nil, errors.New("authz: display_name too long (max 128 chars)")
	}
	for _, r := range displayName {
		if r < 0x20 || r == 0x7f {
			return nil, errors.New("authz: display_name contains control characters")
		}
	}
	if len(req.SSHHostKeys) > 16 {
		return nil, errors.New("authz: too many ssh_host_keys (max 16)")
	}
	hostKeys := make([]string, 0, len(req.SSHHostKeys))
	for _, hk := range req.SSHHostKeys {
		hk = strings.TrimSpace(hk)
		if hk == "" {
			continue
		}
		if len(hk) > 8192 {
			return nil, errors.New("authz: ssh_host_key entry too large")
		}
		hostKeys = append(hostKeys, hk)
	}
	if len(req.NodeLabels) > 64 {
		return nil, errors.New("authz: too many node_labels (max 64)")
	}
	for k, v := range req.NodeLabels {
		if !labelRe.MatchString(k) || !validLabelValue(v) {
			return nil, fmt.Errorf("authz: invalid node label %q", k)
		}
	}

	keyHash := HashSecret(rawAuthKey)

	m.mu.Lock()
	defer m.mu.Unlock()

	ent, ok := m.byHash[keyHash]
	if !ok {
		return nil, ErrAuthKeyInvalid
	}
	if ent.key.Revoked {
		return nil, ErrAuthKeyRevoked
	}
	if ent.key.ExpiresAt != nil && !now.Before(*ent.key.ExpiresAt) {
		return nil, ErrAuthKeyExpired
	}
	if !ent.key.Reusable && ent.key.UsedCount >= 1 {
		return nil, ErrAuthKeyExhausted
	}

	labels, agentLabels := mergeAgentLabels(ent.key.PolicyLabels, nil, req.NodeLabels)
	if len(labels) > 64 {
		return nil, errors.New("authz: combined policy_labels exceed limit (max 64)")
	}

	nodeToken := NodeTokenPrefix + randHex(32)
	nodeTokenHash := HashSecret(nodeToken)

	regAt := now
	candidate := &Host{
		ID:                hostID,
		DisplayName:       displayName,
		ConnectionMode:    ConnModeTunnel,
		PolicyLabels:      labels,
		AgentLabels:       agentLabels,
		AllowedLoginUsers: slices.Clone(ent.key.AllowedLoginUsers),
		SSHHostKeys:       hostKeys,
		AuthKeyID:         ent.key.ID,
		Ephemeral:         ent.key.Ephemeral,
		RegisteredAt:      &regAt,
		Agent: AgentBinding{
			ID:        "agent-" + randHex(8),
			TokenHash: nodeTokenHash,
		},
	}

	snap, enrolled, err := store.EnrollHost(candidate)
	if err != nil {
		return nil, err
	}

	updatedKey := cloneAuthKey(&ent.key)
	updatedKey.UsedCount++
	updatedKey.LastUsedAt = &regAt
	if m.store != nil {
		if err := m.store.SaveAuthKey(ent.keyHash, &updatedKey); err != nil {
			// Roll back host enrollment if Auth Key usage state failed to persist,
			// so a single-use key can never enroll twice after a disk error.
			_, _, _ = store.DeleteHost(enrolled.ID)
			return nil, err
		}
	}
	ent.key = updatedKey

	return &EnrollResult{
		Host:      enrolled,
		AuthKeyID: ent.key.ID,
		NodeToken: nodeToken,
		Revision:  snap.Revision,
	}, nil
}
