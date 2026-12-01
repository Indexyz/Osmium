package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"golang.org/x/oauth2"
)

// LoginOptions configures Login.
type LoginOptions struct {
	Server string
	CAFile string
	// Open is called with the URL the user must visit (e.g. open a browser).
	Open    func(url string) error
	Timeout time.Duration
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

const callbackPageStyle = `:root{--bg:#101418;--surface:#161c22;--surface-alt:#18212a;--fg:#d8e0e7;--muted:#8c9aa8;--line:#273340;--ok:#67c58f;--bad:#ff8b8b;--font-sans:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;--font-mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--fg);font:14px/1.5 var(--font-sans)}
.app-shell{display:flex;flex-direction:column;min-height:100%}
.topbar{align-items:center;background:var(--surface);border-bottom:1px solid var(--line);display:flex;gap:12px;padding:10px 18px}
.topbar__brand{color:var(--fg);font-family:var(--font-mono);font-size:15px;font-weight:700;letter-spacing:.02em}
.topbar__tag{background:var(--surface-alt);border:1px solid var(--line);border-radius:4px;color:var(--muted);font-family:var(--font-mono);font-size:12px;padding:1px 6px}
.page-main{display:grid;flex:1 1 auto;min-height:68vh;padding:24px 18px;place-items:center}
.cli-card{background:var(--surface);border:1px solid var(--line);border-radius:8px;max-width:440px;padding:24px;width:100%}
.status-pill{align-items:center;border-radius:4px;display:inline-flex;font-family:var(--font-mono);font-size:12px;gap:6px;margin-bottom:12px;padding:2px 8px}
.status-pill__dot{border-radius:999px;height:6px;width:6px}
.status-pill--ok{background:#16211d;border:1px solid #294236;color:var(--ok)}
.status-pill--ok .status-pill__dot{background:var(--ok)}
.status-pill--bad{background:#271b1d;border:1px solid #573138;color:var(--bad)}
.status-pill--bad .status-pill__dot{background:var(--bad)}
.cli-card h1{font-family:var(--font-mono);font-size:19px;margin:0 0 8px}
.cli-card p{color:var(--muted);margin:0 0 16px}
.banner-error{background:#271b1d;border:1px solid #573138;border-radius:6px;color:var(--bad);font-size:13px;margin-bottom:14px;padding:10px 12px}
.cmd-block{background:var(--bg);border:1px solid var(--line);border-radius:6px;color:var(--fg);font-family:var(--font-mono);font-size:12px;padding:10px 12px}`

func renderCallbackPage(ok bool, msg string) string {
	escaped := html.EscapeString(msg)
	var body string
	if ok {
		body = `<span class="status-pill status-pill--ok"><span class="status-pill__dot" aria-hidden="true"></span>CLI 已完成授权</span>` +
			`<h1>登录成功</h1>` +
			`<p>` + escaped + `</p>` +
			`<div class="cmd-block">$ osmium ssh &lt;host&gt;</div>`
	} else {
		body = `<span class="status-pill status-pill--bad"><span class="status-pill__dot" aria-hidden="true"></span>State 校验不匹配</span>` +
			`<h1>无效的回调</h1>` +
			`<div class="banner-error" role="alert">` + escaped + `</div>` +
			`<div class="cmd-block">$ osmium login</div>`
	}
	return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>osmium CLI 登录</title><style>` +
		callbackPageStyle + `</style></head><body><div class="app-shell"><header class="topbar"><span class="topbar__brand">Osmium</span><span class="topbar__tag">127.0.0.1 callback</span></header><main class="page-main"><div class="cli-card">` +
		body + `</div></main></div></body></html>`
}

// Login runs the browser + loopback + PKCE flow and saves credentials.
func Login(ctx context.Context, o LoginOptions) (*Credentials, error) {
	srv, err := CheckServerURL(o.Server)
	if err != nil {
		return nil, err
	}
	hc, err := HTTPClient(o.CAFile)
	if err != nil {
		return nil, err
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	state, verifier := randomString(24), oauth2.GenerateVerifier()

	type result struct {
		code string
		err  error
	}
	got := make(chan result, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 || q.Get("code") == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, renderCallbackPage(false, "无效的回调，请重新运行 osmium login。"))
			return
		}
		_, _ = io.WriteString(w, renderCallbackPage(true, "登录成功，可以关闭此页面回到终端。"))
		select {
		case got <- result{code: q.Get("code")}:
		default:
		}
	})
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = hs.Serve(ln) }()
	defer hs.Close()

	q := url.Values{"port": {strconv.Itoa(port)}, "state": {state}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}}
	authURL := srv.String() + "/auth/cli?" + q.Encode()
	if o.Open != nil {
		if err := o.Open(authURL); err != nil {
			return nil, err
		}
	}
	var res result
	select {
	case res = <-got:
	case <-ctx.Done():
		return nil, errors.New("timed out waiting for browser authorization")
	}
	if res.err != nil {
		return nil, res.err
	}

	b, _ := json.Marshal(map[string]string{"code": res.code, "code_verifier": verifier})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.String()+"/auth/cli/token", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token exchange failed: %d", resp.StatusCode)
	}
	var c Credentials
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&c); err != nil || c.Token == "" {
		return nil, errors.New("invalid token response")
	}
	c.Server, c.CAFile = srv.String(), o.CAFile
	if err := c.Save(); err != nil {
		return nil, err
	}
	return &c, nil
}
