// Package web 提供 Web 管理界面。
//
// 功能：
//   - 仪表盘：显示代理运行状态、活跃会话数、流量统计
//   - 会话列表：实时查看所有 SSH 会话
//   - 命令审计：查看被拦截/放行的命令记录
//   - 后端管理：查看后端服务器配置
//
// 使用 net/http 标准库实现，模板使用 html/template。
// 通过嵌入模板文件系统支持单二进制部署。
package web

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"time"

	"ssh-proxy/internal/config"
	"ssh-proxy/internal/filter"
	"ssh-proxy/internal/logger"
	"ssh-proxy/internal/proxy"
)

//go:embed templates/*
var templateFS embed.FS

// Server Web 管理服务器
type Server struct {
	log        *logger.Logger
	cfgMgr     *config.Manager
	sessionMgr *proxy.SessionManager
	filterEng  *filter.Engine
	tmpl       *template.Template
	authUser   string
	authPass   string
}

// NewServer 创建 Web 管理服务器
func NewServer(
	log *logger.Logger,
	cfgMgr *config.Manager,
	proxyServer *proxy.Server,
) *Server {
	cfg := cfgMgr.Get()

	s := &Server{
		log:        log,
		cfgMgr:     cfgMgr,
		sessionMgr: proxyServer.GetSessionManager(),
		filterEng:  proxyServer.GetFilterEngine(),
		authUser:   cfg.WebUI.Username,
		authPass:   cfg.WebUI.Password,
	}

	// 加载模板
	tmpl := template.New("").Funcs(template.FuncMap{
		"formatTime": formatTime,
		"formatBytes": formatBytes,
	})
	tmpl = template.Must(tmpl.ParseFS(templateFS, "templates/*.html"))
	s.tmpl = tmpl

	return s
}

// Start 启动 Web 服务器
func (s *Server) Start(addr string) error {
	mux := http.NewServeMux()

	// 页面路由
	mux.HandleFunc("/", s.authMiddleware(s.handleDashboard))
	mux.HandleFunc("/sessions", s.authMiddleware(s.handleSessions))
	mux.HandleFunc("/audit", s.authMiddleware(s.handleAudit))
	mux.HandleFunc("/backends", s.authMiddleware(s.handleBackends))

	// API 路由
	mux.HandleFunc("/api/stats", s.authMiddleware(s.handleStatsAPI))
	mux.HandleFunc("/api/sessions", s.authMiddleware(s.handleSessionsAPI))
	mux.HandleFunc("/api/audit", s.authMiddleware(s.handleAuditAPI))
	mux.HandleFunc("/api/config", s.authMiddleware(s.handleConfigAPI))

	// 静态资源
	mux.HandleFunc("/login", s.handleLogin)

	s.log.Info("Web UI listening on %s", addr)

	server := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	go func() {
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			s.log.Error("Web server: %v", err)
		}
	}()

	return nil
}

// ---- 认证中间件 ----

func (s *Server) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 简单的基础认证 (Basic Auth)
		user, pass, ok := r.BasicAuth()
		if !ok || user != s.authUser || pass != s.authPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="SSH Proxy"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		s.render(w, "login.html", nil)
		return
	}
	if r.Method == "POST" {
		user := r.FormValue("username")
		pass := r.FormValue("password")
		if user == s.authUser && pass == s.authPass {
			w.Header().Set("Set-Cookie", fmt.Sprintf("auth=%s:%s", user, pass))
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		s.render(w, "login.html", map[string]string{"Error": "Invalid credentials"})
		return
	}
}

// ---- 页面处理器 ----

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	stats := s.sessionMgr.Stats()
	stats["command_log_count"] = s.filterEng.LogCount()
	stats["uptime"] = time.Now().Format("2006-01-02 15:04:05")

	cfg := s.cfgMgr.Get()
	stats["listen_addr"] = cfg.ListenAddr
	stats["proxy_version"] = "1.0.0"

	s.render(w, "dashboard.html", stats)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	sessions := s.sessionMgr.List()
	s.render(w, "sessions.html", map[string]interface{}{
		"Sessions": sessions,
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	logs := s.filterEng.GetLogs(200)
	s.render(w, "audit.html", map[string]interface{}{
		"Logs": logs,
	})
}

func (s *Server) handleBackends(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfgMgr.Get()
	s.render(w, "backends.html", map[string]interface{}{
		"Backends": cfg.Backends,
		"Rules":    cfg.FilterRules,
	})
}

// ---- API 处理器 ----

func (s *Server) handleStatsAPI(w http.ResponseWriter, r *http.Request) {
	stats := s.sessionMgr.Stats()
	stats["command_log_count"] = s.filterEng.LogCount()
	s.json(w, stats)
}

func (s *Server) handleSessionsAPI(w http.ResponseWriter, r *http.Request) {
	sessions := s.sessionMgr.List()
	s.json(w, sessions)
}

func (s *Server) handleAuditAPI(w http.ResponseWriter, r *http.Request) {
	logs := s.filterEng.GetLogs(500)
	s.json(w, logs)
}

func (s *Server) handleConfigAPI(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfgMgr.Get()
	switch r.Method {
	case "GET":
		s.json(w, cfg)
	case "POST":
		var newCfg config.Config
		if err := json.NewDecoder(r.Body).Decode(&newCfg); err != nil {
			s.jsonError(w, "invalid config: "+err.Error(), 400)
			return
		}
		if err := s.cfgMgr.Update(&newCfg); err != nil {
			s.jsonError(w, "update config: "+err.Error(), 400)
			return
		}
		s.json(w, map[string]string{"status": "ok"})
	default:
		s.jsonError(w, "method not allowed", 405)
	}
}

// ---- 辅助方法 ----

func (s *Server) render(w http.ResponseWriter, name string, data interface{}) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil {
		s.log.Error("render template %s: %v", name, err)
		http.Error(w, "Internal Server Error", 500)
	}
}

func (s *Server) json(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func (s *Server) jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// 模板函数

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02 15:04:05")
}

func formatBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	if n < 1024*1024 {
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	if n < 1024*1024*1024 {
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	}
	return fmt.Sprintf("%.1f GB", float64(n)/(1024*1024*1024))
}
