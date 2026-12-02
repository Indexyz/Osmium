package authn

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/indexyz/osmium/internal/authz"
)

func TestCLIPageEscapes(t *testing.T) {
	evil := `"><script>alert(1)</script>`
	body := cliConfirmSession(
		User{
			ID:          `u-<img src=x onerror=alert(1)>`,
			Issuer:      `https://idp.example.com/"onload="alert(1)`,
			DisplayName: evil,
		},
		8*time.Hour,
		`x"y`,
		cliParams{Port: 4242, State: "s<t", Challenge: "c&d"},
	)
	for _, forbidden := range []string{"<script>", "<img ", `"onload="`, `x"y`, "s<t", "c&d"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("unescaped %q in page:\n%s", forbidden, body)
		}
	}
	for _, want := range []string{
		"&lt;script&gt;",
		"&lt;img src=x onerror=alert(1)&gt;",
		"https://idp.example.com/&#34;onload=&#34;alert(1)",
		"http://127.0.0.1:4242/callback",
		"Bearer 有效期 8h",
		`value="x&#34;y"`,
		`name="port" value="4242"`,
		`value="c&amp;d"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	if m := cliMessage("<b>"); !strings.Contains(m, "&lt;b&gt;") {
		t.Errorf("message not escaped: %s", m)
	}
	if m := cliLoginRequired("<svg/onload=1>"); !strings.Contains(m, "&lt;svg/onload=1&gt;") {
		t.Errorf("login required message not escaped: %s", m)
	}
}

func TestHandleCLIAuthorizeStates(t *testing.T) {
	au, err := New(context.Background(), Config{DevLogin: true, SessionTTL: 8 * time.Hour}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	validQuery := "/auth/cli?port=54321&state=1234567890abcdef&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	// 1. Negative: invalid port (< 1024) returns 400 with dark-theme error card.
	w400 := httptest.NewRecorder()
	au.HandleCLIAuthorize(w400, httptest.NewRequest(http.MethodGet, "/auth/cli?port=80&state=1234567890abcdef&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", nil))
	if w400.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", w400.Code)
	}
	if got := w400.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q, want no-store", got)
	}
	if !strings.Contains(w400.Body.String(), "无效的 CLI 登录请求") {
		t.Fatalf("unexpected 400 body: %s", w400.Body.String())
	}

	// 2. Negative: unauthenticated request without OIDC returns 401 login prompt.
	w401 := httptest.NewRecorder()
	au.HandleCLIAuthorize(w401, httptest.NewRequest(http.MethodGet, validQuery, nil))
	if w401.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d, want 401", w401.Code)
	}
	if !strings.Contains(w401.Body.String(), "请先登录 Osmium") {
		t.Fatalf("unexpected 401 body: %s", w401.Body.String())
	}

	// 3. Authenticated session renders Variant B security verification context without leaking cookie secret.
	alice := User{
		ID:          UserID("https://idp.example.com", "alice-sub"),
		Issuer:      "https://idp.example.com",
		Subject:     "alice-sub",
		DisplayName: `Alice <Ops>`,
	}
	wLogin := httptest.NewRecorder()
	au.startSession(wLogin, alice)
	cookie := wLogin.Result().Cookies()[0]

	reqOK := httptest.NewRequest(http.MethodGet, validQuery, nil)
	reqOK.AddCookie(cookie)
	w200 := httptest.NewRecorder()
	au.HandleCLIAuthorize(w200, reqOK)
	if w200.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", w200.Code)
	}
	htmlOut := w200.Body.String()
	if strings.Contains(htmlOut, cookie.Value) || strings.Contains(htmlOut, "Alice <Ops>") {
		t.Fatalf("raw cookie or unescaped display name leaked in HTML:\n%s", htmlOut)
	}
	for _, want := range []string{
		"Alice &lt;Ops&gt;（已验证 Web 会话）",
		alice.ID,
		"https://idp.example.com",
		"http://127.0.0.1:54321/callback",
		"PKCE S256 已绑定",
		"Bearer 有效期 8h",
		"批准并授权本机 CLI",
	} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("missing %q in 200 HTML", want)
		}
	}
}

func TestTokenInventoryAndRevocation(t *testing.T) {
	au, err := New(context.Background(), Config{DevLogin: true, SessionTTL: time.Hour}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	alice := User{ID: UserID("dev", "alice"), Issuer: "dev", Subject: "alice", DisplayName: "Alice", Groups: []string{"ops"}}
	bob := User{ID: UserID("dev", "bob"), Issuer: "dev", Subject: "bob", DisplayName: "Bob", Groups: []string{"ops"}}

	w1 := httptest.NewRecorder()
	au.startSession(w1, alice)
	aliceCookie := w1.Result().Cookies()[0]

	w2 := httptest.NewRecorder()
	au.startSession(w2, bob)
	bobCookie := w2.Result().Cookies()[0]

	aliceTok := "osm_alice_secret_token_value_123456"
	bobTok := "osm_bob_secret_token_value_654321"
	now := time.Now().UTC()
	au.mu.Lock()
	au.cliTokens[key(aliceTok)] = &CLIToken{ID: "ct-alice-1", User: alice, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	au.cliTokens[key(bobTok)] = &CLIToken{ID: "ct-bob-1", User: bob, CreatedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour)}
	au.mu.Unlock()

	list := au.ListCLITokens()
	if len(list) != 2 {
		t.Fatalf("expected 2 tokens, got %d", len(list))
	}
	rawJSON, _ := json.Marshal(list)
	if strings.Contains(string(rawJSON), "secret_token") || strings.Contains(string(rawJSON), "osm_") {
		t.Fatalf("ListCLITokens leaked raw token: %s", rawJSON)
	}

	if info, ok := au.RevokeCLITokenByID("ct-bob-1"); !ok || info.UserID != bob.ID {
		t.Fatalf("revoke by id failed: %v %+v", ok, info)
	}
	reqBob := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBob.Header.Set("Authorization", "Bearer "+bobTok)
	if _, ok := au.LookupBearer(reqBob); ok {
		t.Fatal("revoked CLI token still accepted")
	}

	webN, cliN := au.RevokeUser(alice.ID)
	if webN != 1 || cliN != 1 {
		t.Fatalf("RevokeUser counts web=%d cli=%d, want 1,1", webN, cliN)
	}
	reqAliceWeb := httptest.NewRequest(http.MethodGet, "/", nil)
	reqAliceWeb.AddCookie(aliceCookie)
	if _, ok := au.Lookup(reqAliceWeb); ok {
		t.Fatal("revoked web session still accepted")
	}
	reqAliceCLI := httptest.NewRequest(http.MethodGet, "/", nil)
	reqAliceCLI.Header.Set("Authorization", "Bearer "+aliceTok)
	if _, ok := au.LookupBearer(reqAliceCLI); ok {
		t.Fatal("revoked alice CLI token still accepted")
	}

	// Bob's web session was unaffected until RevokeMatching matches him.
	reqBobWeb := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBobWeb.AddCookie(bobCookie)
	if _, ok := au.Lookup(reqBobWeb); !ok {
		t.Fatal("bob web session unexpectedly revoked")
	}
	webN, _ = au.RevokeMatching(func(u authz.Subject) bool { return u.Sub == "bob" })
	if webN != 1 {
		t.Fatalf("RevokeMatching web=%d, want 1", webN)
	}
	if _, ok := au.Lookup(reqBobWeb); ok {
		t.Fatal("bob web session survived RevokeMatching")
	}
}

func TestSafeNextRejectsCrossOriginForms(t *testing.T) {
	for _, ok := range []string{"/", "/hosts", "/auth/cli?port=1234&state=abc", "/a/b#frag"} {
		if got := SafeNext(ok); got != ok {
			t.Errorf("SafeNext(%q) = %q, want unchanged", ok, got)
		}
	}
	for _, bad := range []string{
		"", "hosts", "//evil.example/x", "https://evil.example/x", "/\\evil.example",
		"/\t/evil.example/x", "/\n/evil.example", "/\r/evil.example", "/\x00/evil.example", "/\x7f/evil.example",
		"/\t\t//evil.example",
	} {
		if got := SafeNext(bad); got != "/" {
			t.Errorf("SafeNext(%q) = %q, want /", bad, got)
		}
	}
}
