export type ThemeMode = "light" | "dark" | "system";

interface Props {
  theme?: ThemeMode;
  onToggleTheme?(): void;
}

export default function LoginView({ theme = "light", onToggleTheme }: Props) {
  return (
    <div className="login-canvas">
      <header className="login-topbar">
        <div style={{ display: "flex", alignItems: "center", gap: "9px" }}>
          <span className="sidebar-brand__mark">Os</span>
          <span className="sidebar-brand__name">Osmium</span>
        </div>
        {onToggleTheme ? (
          <button type="button" className="coss-btn coss-btn--sm" onClick={onToggleTheme}>
            {theme === "dark" ? "浅色模式" : "深色模式"}
          </button>
        ) : null}
      </header>

      <main className="login-center">
        <div className="login-frame">
          <div className="login-panel">
            <div className="login-mark" aria-hidden="true">
              Os
            </div>
            <h1 className="login-title">登录 Osmium 控制台</h1>
            <p className="login-sub">
              使用组织统一身份（OpenID Connect）认证，按策略访问已授权主机的短期证书 Web SSH 终端。
            </p>
            <a id="oidc-login" className="coss-btn coss-btn--primary login-cta" href="/auth/login">
              使用 OIDC 登录
            </a>
          </div>
          <div className="login-foot">
            <span>60s Ephemeral SSH Cert</span>
            <span className="cell-mono">mTLS + Host CA</span>
          </div>
        </div>
      </main>
    </div>
  );
}
