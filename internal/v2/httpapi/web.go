package httpapi

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed web/*
var webFiles embed.FS

func (s *Server) web(w http.ResponseWriter, r *http.Request) {
	name := path.Base(r.URL.Path)
	if r.URL.Path == "/" || r.URL.Path == "/traces" || strings.HasPrefix(r.URL.Path, "/traces/") || r.URL.Path == "/ingress" || strings.HasPrefix(r.URL.Path, "/ingress/") || r.URL.Path == "/system" || strings.HasPrefix(r.URL.Path, "/system/") || name == "" || name == "." {
		shell(w)
		return
	}
	if name == "dashboard.js" || name == "dashboard.css" {
		fileServer, err := fs.Sub(webFiles, "web")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		http.FileServer(http.FS(fileServer)).ServeHTTP(w, r)
		return
	}
	shell(w)
}

func shell(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Agent Audit</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%23409eff'/%3E%3Cpath fill='%23fff' d='M16 4.2 25.6 7.6v7.4c0 5.6-3.7 9.4-9.6 11.9C10.1 24.4 6.4 20.6 6.4 15V7.6L16 4.2Zm0 2.8-7.1 2.5v5.5c0 4.2 2.6 7.1 7.1 9.2 4.5-2.1 7.1-5 7.1-9.2v-5.5L16 7Z'/%3E%3Cpath fill='none' stroke='%23fff' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round' d='M11.2 16.1 14.4 19.2 21 12.4'/%3E%3C/svg%3E"><link rel="stylesheet" href="/dashboard.css"></head><body><div id="app"></div><script type="module" src="/dashboard.js"></script></body></html>`))
}
