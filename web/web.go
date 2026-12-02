// Package web embeds the built React + ghostty-web browser UI (web/dist).
package web

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
)

//go:embed dist
var distFS embed.FS

func init() {
	_ = mime.AddExtensionType(".wasm", "application/wasm")
}

// ContentSecurityPolicy allows local scripts/styles and Ghostty's embedded
// WebAssembly module (loaded via data: URL + WebAssembly.compile) with no
// third-party CDN origins.
const ContentSecurityPolicy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self' data:; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// spaRoutes lists top-level client routes that render index.html directly on
// browser refresh while keeping "./assets/..." relative URLs at root depth.
var spaRoutes = map[string]bool{
	"/devices":   true,
	"/sessions":  true,
	"/keys":      true,
	"/auth-keys": true,
	"/users":     true,
	"/settings":  true,
}

// Handler serves the embedded UI bundle.
func Handler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		panic(err)
	}
	files := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", ContentSecurityPolicy)
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && spaRoutes[r.URL.Path] {
			r2 := r.Clone(r.Context())
			u := *r.URL
			u.Path = "/"
			r2.URL = &u
			files.ServeHTTP(w, r2)
			return
		}
		files.ServeHTTP(w, r)
	})
}
