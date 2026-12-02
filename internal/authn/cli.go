package authn

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/indexyz/osmium/internal/audit"
)

const (
	cliCodeTTL    = 2 * time.Minute
	cliTokenPfx   = "osm_"
	maxPendingCLI = 10000
)

type cliCode struct {
	user      User
	challenge string
	expires   time.Time
}

// CLIToken is a CLI Bearer credential.
type CLIToken struct {
	ID         string
	User       User
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt time.Time
}

// CLITokenInfo is the admin-visible metadata of an active CLI token. Neither
// the raw token nor its hash is ever exposed.
type CLITokenInfo struct {
	ID          string    `json:"id"`
	UserID      string    `json:"user_id"`
	DisplayName string    `json:"display_name,omitempty"`
	Issuer      string    `json:"issuer,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	LastUsedAt  time.Time `json:"last_used_at,omitzero"`
}

// SafeNext returns p if it is a same-origin absolute path, else "/".
func SafeNext(p string) string {
	if p == "" || len(p) > 2048 || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "\\") {
		return "/"
	}
	// Browsers strip TAB/CR/LF before resolving a URL, so "/\t/evil.example"
	// would become the scheme-relative "//evil.example". Reject every control
	// character rather than a list of known-bad ones.
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return "/"
		}
	}
	if u, err := url.Parse(p); err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return p
}

type cliParams struct {
	Port      int
	State     string
	Challenge string
}

func urlSafe(s string, min, max int) bool {
	if len(s) < min || len(s) > max {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func parseCLIParams(get func(string) string) (cliParams, bool) {
	port, err := strconv.Atoi(get("port"))
	p := cliParams{Port: port, State: get("state"), Challenge: get("code_challenge")}
	if err != nil || port < 1024 || port > 65535 || !urlSafe(p.State, 16, 128) || !urlSafe(p.Challenge, 43, 43) {
		return p, false
	}
	return p, true
}

const cliPageStyle = `:root{--sidebar-bg:#f8f8fa;--bg:#ffffff;--surface:#ffffff;--surface-alt:#f4f4f5;--fg:#09090b;--muted:#71717a;--line:#e4e4e7;--line-strong:#d4d4d8;--primary:#18181b;--primary-fg:#ffffff;--primary-hover:#27272a;--ok:#047857;--ok-bg:#ecfdf5;--ok-border:#a7f3d0;--warn:#b45309;--warn-bg:#fffbeb;--warn-border:#fde68a;--info:#3b82f6;--bad:#be123c;--bad-bg:#fff1f2;--bad-border:#fecdd3;--card-shadow:0 12px 32px -12px rgba(9,9,11,.08);--btn-shadow:inset 0 1px 0 rgba(255,255,255,.16),0 1px 2px rgba(9,9,11,.14);--font-sans:system-ui,-apple-system,BlinkMacSystemFont,"Inter","PingFang SC","Segoe UI",sans-serif;--font-mono:ui-monospace,SFMono-Regular,"Geist Mono",Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--sidebar-bg:#0e0e11;--bg:#141417;--surface:#18181c;--surface-alt:#101013;--fg:#f4f4f5;--muted:#8b8b95;--line:#26262c;--line-strong:#32323a;--primary:#f4f4f5;--primary-fg:#09090b;--primary-hover:#e4e4e7;--ok:#6ee7b7;--ok-bg:rgba(16,185,129,.12);--ok-border:rgba(16,185,129,.28);--warn:#fcd34d;--warn-bg:rgba(245,158,11,.12);--warn-border:rgba(245,158,11,.28);--info:#8da8ff;--bad:#fda4af;--bad-bg:rgba(244,63,94,.12);--bad-border:rgba(244,63,94,.3);--card-shadow:0 16px 40px -12px rgba(0,0,0,.5);--btn-shadow:inset 0 1px 0 rgba(255,255,255,.35),0 1px 2px rgba(0,0,0,.4)}}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{background:var(--sidebar-bg);color:var(--fg);font:14px/1.5 var(--font-sans);-webkit-font-smoothing:antialiased}
.app-shell{display:flex;flex-direction:column;min-height:100%}
.topbar{align-items:center;background:var(--surface);border-bottom:1px solid var(--line);display:flex;gap:10px;padding:11px 20px}
.topbar__brand{color:var(--fg);font-family:var(--font-mono);font-size:15px;font-weight:600;letter-spacing:-.01em;text-decoration:none}
.topbar__tag{background:var(--surface-alt);border:1px solid var(--line);border-radius:5px;color:var(--muted);font-family:var(--font-mono);font-size:11.5px;padding:1px 6px}
.topbar__who{color:var(--muted);font-size:13px;margin-left:auto}
.page-main{flex:1 1 auto;margin:0 auto;max-width:1120px;padding:24px 18px;width:100%}
.verify-shell{display:grid;min-height:68vh;place-items:center}
.verify-card{background:var(--surface);border:1px solid var(--line);border-radius:12px;box-shadow:var(--card-shadow);max-width:496px;overflow:hidden;width:100%}
.verify-card--narrow{max-width:440px;padding:24px}
.verify-card__head{align-items:flex-start;border-bottom:1px solid var(--line);display:flex;gap:14px;padding:22px 24px 18px}
.verify-icon{align-items:center;background:var(--surface-alt);border:1px solid var(--line);border-radius:9px;color:var(--fg);display:flex;flex:0 0 auto;height:40px;justify-content:center;width:40px}
.verify-card__title{font-size:18px;font-weight:600;letter-spacing:-.02em;margin:0 0 3px}
.verify-card__subtitle{color:var(--muted);font-size:13px;margin:0}
.verify-card__body{padding:20px 24px 24px}
.kv-panel{background:var(--surface-alt);border:1px solid var(--line);border-radius:9px;margin-bottom:16px}
.kv-row{align-items:baseline;border-bottom:1px solid var(--line);display:grid;gap:12px;grid-template-columns:112px 1fr;padding:9px 14px}
.kv-row:last-child{border-bottom:none}
.kv-key{color:var(--muted);font-size:12px}
.kv-val{color:var(--fg);font-size:13px;min-width:0;overflow-wrap:anywhere}
.kv-val--mono{font-family:var(--font-mono);font-size:12px}
.kv-sub{color:var(--muted);font-family:var(--font-mono);font-size:11px;margin-left:6px}
.pill-ok{align-items:center;color:var(--ok);display:inline-flex;font-family:var(--font-mono);font-size:12px;gap:5px}
.pill-ok::before{background:#10b981;border-radius:999px;content:"";height:6px;width:6px}
.warn-box{background:var(--warn-bg);border:1px solid var(--warn-border);border-radius:8px;color:var(--warn);font-size:13px;line-height:1.55;margin-bottom:20px;padding:10px 12px}
.warn-box code,p code{background:var(--surface);border:1px solid var(--line);border-radius:5px;color:var(--fg);font-family:var(--font-mono);font-size:12px;padding:1px 5px}
.status-pill{align-items:center;border-radius:6px;display:inline-flex;font-family:var(--font-mono);font-size:11.5px;font-weight:500;gap:6px;margin-bottom:12px;padding:2px 8px}
.status-pill__dot{border-radius:999px;height:6px;width:6px}
.status-pill--bad{background:var(--bad-bg);border:1px solid var(--bad-border);color:var(--bad)}
.status-pill--bad .status-pill__dot{background:#f43f5e}
.status-pill--warn{background:var(--warn-bg);border:1px solid var(--warn-border);color:var(--warn)}
.status-pill--warn .status-pill__dot{background:#f59e0b}
.banner-error{background:var(--bad-bg);border:1px solid var(--bad-border);border-radius:8px;color:var(--bad);font-size:13px;margin:10px 0 14px;padding:10px 12px}
.cmd-block{background:var(--surface-alt);border:1px solid var(--line);border-radius:8px;color:var(--fg);font-family:var(--font-mono);font-size:12px;margin-bottom:16px;padding:10px 12px}
.state-desc{color:var(--muted);margin:0 0 16px}
.verify-actions{display:flex;gap:10px}
.btn{align-items:center;background:var(--surface);border:1px solid var(--line);border-radius:8px;box-shadow:0 1px 2px rgba(9,9,11,.05);color:var(--fg);cursor:pointer;display:inline-flex;font:inherit;font-size:13.5px;font-weight:500;justify-content:center;padding:8px 14px;text-decoration:none;transition:background-color 120ms ease}
.btn:hover{background:var(--surface-alt)}
.btn--primary{background:var(--primary);border-color:var(--primary);box-shadow:var(--btn-shadow);color:var(--primary-fg);flex:1 1 auto}
.btn--primary:hover{background:var(--primary-hover);border-color:var(--primary-hover)}
.btn--full{width:100%}
.btn:focus-visible{outline:2px solid var(--info);outline-offset:1px}`

func formatShortDuration(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	d = d.Round(time.Second)
	var b strings.Builder
	if h := d / time.Hour; h > 0 {
		b.WriteString(strconv.FormatInt(int64(h), 10))
		b.WriteByte('h')
		d -= h * time.Hour
	}
	if m := d / time.Minute; m > 0 {
		b.WriteString(strconv.FormatInt(int64(m), 10))
		b.WriteByte('m')
		d -= m * time.Minute
	}
	if s := d / time.Second; s > 0 || b.Len() == 0 {
		b.WriteString(strconv.FormatInt(int64(s), 10))
		b.WriteByte('s')
	}
	return b.String()
}

func writeCLIPage(w io.Writer, sessionUser, cardHTML string) {
	who := ""
	if sessionUser != "" {
		who = `<span class="topbar__who">` + html.EscapeString(sessionUser) + `（已验证 Web 会话）</span>`
	}
	_, _ = io.WriteString(w, `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>授权 osmium CLI</title>
<style>`+cliPageStyle+`</style></head>
<body>
<div class="app-shell">
<header class="topbar">
<a class="topbar__brand" href="/">Osmium</a>
<span class="topbar__tag">/auth/cli</span>`+who+`
</header>
<main class="page-main"><section class="verify-shell">`+cardHTML+`</section></main>
</div>
</body></html>`)
}

func cliMessage(msg string) string {
	return `<div class="verify-card verify-card--narrow">` +
		`<span class="status-pill status-pill--bad"><span class="status-pill__dot" aria-hidden="true"></span>HTTP 400 · INVALID_REQUEST</span>` +
		`<h1 class="verify-card__title">授权请求无效</h1>` +
		`<div class="banner-error" role="alert">` + html.EscapeString(msg) + `</div>` +
		`<div class="cmd-block">$ osmium login</div>` +
		`<a class="btn btn--full" href="/">返回 Web 首页</a>` +
		`</div>` + "\n"
}

func cliLoginRequired(msg string) string {
	return `<div class="verify-card verify-card--narrow">` +
		`<span class="status-pill status-pill--warn"><span class="status-pill__dot" aria-hidden="true"></span>需要 Web 会话认证</span>` +
		`<h1 class="verify-card__title">请先登录 Osmium</h1>` +
		`<p class="state-desc">` + html.EscapeString(msg) + `</p>` +
		`<a class="btn btn--primary btn--full" href="/">前往 Web 界面登录</a>` +
		`</div>` + "\n"
}

func cliConfirm(user, csrf string, p cliParams) string {
	return cliConfirmSession(User{DisplayName: user}, 0, csrf, p)
}

func cliConfirmSession(u User, ttl time.Duration, csrf string, p cliParams) string {
	name := u.DisplayName
	if name == "" {
		name = u.ID
	}
	input := func(k, v string) string {
		return `<input type="hidden" name="` + k + `" value="` + html.EscapeString(v) + `">` + "\n"
	}
	userSub := ""
	if u.ID != "" && u.ID != name {
		userSub = `<span class="kv-sub">` + html.EscapeString(u.ID) + `</span>`
	}
	issuerRow := ""
	if u.Issuer != "" {
		issuerRow = `<div class="kv-row"><span class="kv-key">OIDC 发行方</span><span class="kv-val kv-val--mono">` + html.EscapeString(u.Issuer) + `</span></div>`
	}
	ttlSub := ""
	if s := formatShortDuration(ttl); s != "" {
		ttlSub = `<span class="kv-sub">Bearer 有效期 ` + html.EscapeString(s) + `</span>`
	}
	callbackURL := "http://127.0.0.1:" + strconv.Itoa(p.Port) + "/callback"

	return `<div class="verify-card">` +
		`<div class="verify-card__head">` +
		`<div class="verify-icon" aria-hidden="true"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"></polyline><line x1="12" y1="19" x2="20" y2="19"></line></svg></div>` +
		`<div><h1 class="verify-card__title">授权 osmium CLI</h1><p class="verify-card__subtitle">本机命令行客户端请求获取与你当前身份绑定的 CLI 访问凭证</p></div>` +
		`</div>` +
		`<div class="verify-card__body">` +
		`<div class="kv-panel">` +
		`<div class="kv-row"><span class="kv-key">授权身份</span><span class="kv-val"><strong>` + html.EscapeString(name) + `</strong>` + userSub + `</span></div>` +
		issuerRow +
		`<div class="kv-row"><span class="kv-key">本机回环回调</span><span class="kv-val kv-val--mono">` + html.EscapeString(callbackURL) + `</span></div>` +
		`<div class="kv-row"><span class="kv-key">校验与有效期</span><span class="kv-val"><span class="pill-ok">PKCE S256 已绑定</span>` + ttlSub + `</span></div>` +
		`</div>` +
		`<div class="warn-box" role="note">只有在你本人刚刚于本机终端运行了 <code>osmium login</code> 时才应该批准。若你并未发起此操作，请直接点击取消。</div>` +
		`<form method="post" action="/auth/cli">` + "\n" +
		input("csrf", csrf) + input("port", strconv.Itoa(p.Port)) + input("state", p.State) + input("code_challenge", p.Challenge) +
		`<div class="verify-actions"><button type="submit" class="btn btn--primary">批准并授权本机 CLI</button><a href="/" class="btn">取消返回</a></div>` +
		"\n</form></div></div>\n"
}

// HandleCLIAuthorize shows the confirmation page (GET /auth/cli).
func (a *Authenticator) HandleCLIAuthorize(w http.ResponseWriter, r *http.Request) {
	p, ok := parseCLIParams(r.URL.Query().Get)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		writeCLIPage(w, "", cliMessage("无效的 CLI 登录请求，请重新运行 osmium login。"))
		return
	}
	s, ok := a.Lookup(r)
	if !ok {
		if a.oauth != nil {
			http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		writeCLIPage(w, "", cliLoginRequired("请先在此浏览器中登录 Web 界面，然后重新运行 osmium login。"))
		return
	}
	name := s.User.DisplayName
	if name == "" {
		name = s.User.ID
	}
	writeCLIPage(w, name, cliConfirmSession(s.User, a.cfg.SessionTTL, s.CSRF, p))
}

// HandleCLIApprove issues a one-time code (POST /auth/cli). The caller must
// enforce a same-origin Origin header.
func (a *Authenticator) HandleCLIApprove(w http.ResponseWriter, r *http.Request) {
	s, ok := a.Lookup(r)
	if !ok {
		http.Error(w, "login required", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if c := r.PostForm.Get("csrf"); c == "" || subtle.ConstantTimeCompare([]byte(c), []byte(s.CSRF)) != 1 {
		http.Error(w, "csrf", http.StatusForbidden)
		return
	}
	p, ok := parseCLIParams(r.PostForm.Get)
	if !ok {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	code := random(32)
	k := key(code)
	now := time.Now()
	a.mu.Lock()
	for len(a.cliCodes) >= maxPendingCLI && len(a.cliCodeOrder) > 0 {
		oldest := a.cliCodeOrder[0]
		if c, ok := a.cliCodes[oldest]; ok && !now.After(c.expires) {
			break
		}
		a.cliCodeOrder = a.cliCodeOrder[1:]
		delete(a.cliCodes, oldest)
	}
	if len(a.cliCodes) >= maxPendingCLI {
		a.mu.Unlock()
		http.Error(w, "too many pending CLI logins", http.StatusServiceUnavailable)
		return
	}
	a.cliCodes[k] = cliCode{user: s.User, challenge: p.Challenge, expires: now.Add(cliCodeTTL)}
	a.cliCodeOrder = append(a.cliCodeOrder, k)
	a.mu.Unlock()
	a.audit.Record(audit.Event{Actor: "user:" + s.User.ID, User: s.User.DisplayName, Action: "cli.authorize", Result: "ok"})
	// Only ever redirect to the loopback interface of the user's machine.
	q := url.Values{"code": {code}, "state": {p.State}}
	http.Redirect(w, r, "http://127.0.0.1:"+strconv.Itoa(p.Port)+"/callback?"+q.Encode(), http.StatusSeeOther)
}

// HandleCLIToken exchanges a code + PKCE verifier for a Bearer token
// (POST /auth/cli/token).
func (a *Authenticator) HandleCLIToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code     string `json:"code"`
		Verifier string `json:"code_verifier"`
	}
	d := json.NewDecoder(io.LimitReader(r.Body, 4096))
	d.DisallowUnknownFields()
	if err := d.Decode(&body); err != nil || !urlSafe(body.Code, 16, 128) || !urlSafe(body.Verifier, 43, 128) {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	ck := key(body.Code)
	a.mu.Lock()
	c, ok := a.cliCodes[ck]
	delete(a.cliCodes, ck) // single use, even on failure
	a.mu.Unlock()
	sum := sha256.Sum256([]byte(body.Verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if !ok || time.Now().After(c.expires) || subtle.ConstantTimeCompare([]byte(challenge), []byte(c.challenge)) != 1 {
		a.audit.Record(audit.Event{Action: "cli.token", Result: "denied"})
		writeErr(w, http.StatusBadRequest, "INVALID_GRANT")
		return
	}
	tok := cliTokenPfx + random(32)
	tk := key(tok)
	now := time.Now().UTC()
	t := &CLIToken{ID: "ct-" + random(9), User: c.user, CreatedAt: now, ExpiresAt: now.Add(a.cfg.SessionTTL)}
	var evicted []string
	a.mu.Lock()
	for len(a.cliTokens) >= maxCLITokens && len(a.cliTokenOrder) > 0 {
		oldest := a.cliTokenOrder[0]
		a.cliTokenOrder = a.cliTokenOrder[1:]
		if _, exists := a.cliTokens[oldest]; exists {
			delete(a.cliTokens, oldest)
			evicted = append(evicted, oldest)
		}
	}
	a.cliTokens[tk] = t
	a.cliTokenOrder = append(a.cliTokenOrder, tk)
	a.mu.Unlock()
	if a.store != nil {
		for _, ek := range evicted {
			_ = a.store.DeleteCLIToken(ek)
		}
		if err := a.store.SaveCLIToken(tk, t); err != nil && a.log != nil {
			a.log.Error("persist cli token failed", "err", err)
		}
	}
	a.audit.Record(audit.Event{Actor: "user:" + c.user.ID, User: c.user.DisplayName, Action: "cli.token", Result: "ok", Extra: map[string]any{"token_id": t.ID}})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer", "expires_at": t.ExpiresAt, "user": c.user})
}

func writeErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code})
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return ""
	}
	t := strings.TrimSpace(h[7:])
	if !strings.HasPrefix(t, cliTokenPfx) {
		return ""
	}
	return t
}

// HasBearer reports whether the request carries a CLI Bearer token.
func HasBearer(r *http.Request) bool { return bearer(r) != "" }

// LookupBearer returns the CLI token of the request.
func (a *Authenticator) LookupBearer(r *http.Request) (*CLIToken, bool) {
	t := bearer(r)
	if t == "" {
		return nil, false
	}
	tk := key(t)
	now := time.Now().UTC()
	a.mu.Lock()
	c, ok := a.cliTokens[tk]
	if !ok || now.After(c.ExpiresAt) {
		delete(a.cliTokens, tk)
		a.mu.Unlock()
		if ok && a.store != nil {
			_ = a.store.DeleteCLIToken(tk)
		}
		return nil, false
	}
	shouldTouch := now.Sub(c.LastUsedAt) >= time.Minute
	c.LastUsedAt = now
	cp := *c
	a.mu.Unlock()
	if shouldTouch && a.store != nil {
		_ = a.store.TouchCLIToken(tk, now)
	}
	return &cp, true
}

// RevokeBearer deletes the request's CLI token.
func (a *Authenticator) RevokeBearer(r *http.Request) {
	if t := bearer(r); t != "" {
		tk := key(t)
		a.mu.Lock()
		delete(a.cliTokens, tk)
		a.mu.Unlock()
		if a.store != nil {
			_ = a.store.DeleteCLIToken(tk)
		}
	}
}

func tokenInfo(c *CLIToken) CLITokenInfo {
	return CLITokenInfo{
		ID:          c.ID,
		UserID:      c.User.ID,
		DisplayName: c.User.DisplayName,
		Issuer:      c.User.Issuer,
		CreatedAt:   c.CreatedAt,
		ExpiresAt:   c.ExpiresAt,
		LastUsedAt:  c.LastUsedAt,
	}
}

// ListCLITokens returns metadata for all non-expired CLI tokens, newest first.
func (a *Authenticator) ListCLITokens() []CLITokenInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now().UTC()
	out := make([]CLITokenInfo, 0, len(a.cliTokens))
	for k, c := range a.cliTokens {
		if now.After(c.ExpiresAt) {
			delete(a.cliTokens, k)
			continue
		}
		out = append(out, tokenInfo(c))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// RevokeCLITokenByID removes one CLI token by its non-secret metadata ID.
func (a *Authenticator) RevokeCLITokenByID(id string) (CLITokenInfo, bool) {
	a.mu.Lock()
	var rmKey string
	var info CLITokenInfo
	for k, c := range a.cliTokens {
		if c.ID == id {
			info = tokenInfo(c)
			rmKey = k
			delete(a.cliTokens, k)
			break
		}
	}
	a.mu.Unlock()
	if rmKey == "" {
		return CLITokenInfo{}, false
	}
	if a.store != nil {
		_ = a.store.DeleteCLIToken(rmKey)
	}
	return info, true
}
