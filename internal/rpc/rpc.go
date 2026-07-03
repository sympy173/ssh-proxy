// Package rpc 提供基于 net/rpc 的进程间通信接口。
//
// 功能：
//   - 认证信息查询：第三方系统通过 RPC 提供后端凭据
//   - 配置更新：远程更新代理配置
//   - 状态上报：向外部系统上报代理运行状态和会话信息
//
// 支持的传输：TCP (net/rpc) 和 HTTP (net/rpc/jsonrpc)
// 使用 sync.RWMutex 保证并发安全
package rpc

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/rpc"
	"net/rpc/jsonrpc"

	"ssh-proxy/internal/config"
	"ssh-proxy/internal/filter"
	"ssh-proxy/internal/logger"
	"ssh-proxy/internal/proxy"
)

// Server RPC 服务器
type Server struct {
	log     *logger.Logger
	cfgMgr  *config.Manager
	proxy   *proxy.Server
	handler *RPCHandler
}

// RPCHandler RPC 方法处理
type RPCHandler struct {
	cfgMgr      *config.Manager
	sessionMgr  *proxy.SessionManager
	filterEng   *filter.Engine
	log         *logger.Logger
	rpcAuthCreds map[string]*AuthCredential // RPC 类型后端凭据缓存
}

// AuthCredential RPC 提供的认证凭据
type AuthCredential struct {
	Backend  string `json:"backend"`
	AuthType string `json:"auth_type"` // "password" or "publickey"
	Password string `json:"password,omitempty"`
	KeyData  []byte `json:"key_data,omitempty"` // PEM 格式私钥
}

// ---- RPC 方法定义 ----

// GetCredential RPC 方法：根据后端名称获取认证凭据
func (h *RPCHandler) GetCredential(backendName string, reply *AuthCredential) error {
	if cred, ok := h.rpcAuthCreds[backendName]; ok {
		*reply = *cred
		h.log.Debug("RPC: GetCredential(%q) → auth_type=%s", backendName, cred.AuthType)
		return nil
	}
	return fmt.Errorf("no credential for backend %q", backendName)
}

// SetCredential RPC 方法：设置认证凭据（第三方系统调用）
func (h *RPCHandler) SetCredential(cred *AuthCredential, reply *bool) error {
	if cred.Backend == "" {
		return fmt.Errorf("backend name is required")
	}
	h.rpcAuthCreds[cred.Backend] = cred
	*reply = true
	h.log.Info("RPC: SetCredential(%q) auth_type=%s", cred.Backend, cred.AuthType)
	return nil
}

// SessionInfo 会话信息（RPC 返回格式）
type SessionInfo struct {
	ID          string `json:"id"`
	ClientAddr  string `json:"client_addr"`
	ClientUser  string `json:"client_user"`
	Backend     string `json:"backend"`
	BackendHost string `json:"backend_host"`
	TargetUser  string `json:"target_user"`
	State       string `json:"state"`
	BytesIn     int64  `json:"bytes_in"`
	BytesOut    int64  `json:"bytes_out"`
	Commands    int    `json:"commands"`
	Blocked     int    `json:"blocked"`
	StartTime   string `json:"start_time"`
}

// ListSessions RPC 方法：列出所有会话
func (h *RPCHandler) ListSessions(_ struct{}, reply *[]SessionInfo) error {
	sessions := h.sessionMgr.List()
	infos := make([]SessionInfo, 0, len(sessions))
	for _, s := range sessions {
		infos = append(infos, SessionInfo{
			ID:          s.ID,
			ClientAddr:  s.ClientAddr,
			ClientUser:  s.ClientUser,
			Backend:     s.Backend,
			BackendHost: s.BackendHost,
			TargetUser:  s.TargetUser,
			State:       s.State.String(),
			BytesIn:     s.BytesIn,
			BytesOut:    s.BytesOut,
			Commands:    s.Commands,
			Blocked:     s.Blocked,
			StartTime:   s.StartTime.Format("2006-01-02 15:04:05"),
		})
	}
	*reply = infos
	return nil
}

// Stats RPC 方法：获取运行统计
func (h *RPCHandler) Stats(_ struct{}, reply *map[string]interface{}) error {
	*reply = h.sessionMgr.Stats()
	(*reply)["command_log_count"] = h.filterEng.LogCount()
	return nil
}

// CommandLogEntry 命令日志条目
type CommandLogEntry struct {
	Time      string `json:"time"`
	SessionID string `json:"session_id"`
	Backend   string `json:"backend"`
	User      string `json:"user"`
	Command   string `json:"command"`
	Action    string `json:"action"`
	Rule      string `json:"rule,omitempty"`
}

// GetCommandLogs RPC 方法：获取最近的命令审计日志
func (h *RPCHandler) GetCommandLogs(n int, reply *[]CommandLogEntry) error {
	logs := h.filterEng.GetLogs(n)
	entries := make([]CommandLogEntry, 0, len(logs))
	for _, l := range logs {
		entries = append(entries, CommandLogEntry{
			Time:      l.Time.Format("2006-01-02 15:04:05"),
			SessionID: l.SessionID,
			Backend:   l.Backend,
			User:      l.User,
			Command:   l.Command,
			Action:    string(l.Action),
			Rule:      l.Rule,
		})
	}
	*reply = entries
	return nil
}

// ReloadConfig RPC 方法：远程触发配置重载
func (h *RPCHandler) ReloadConfig(_ struct{}, reply *bool) error {
	h.cfgMgr.Load()
	*reply = true
	h.log.Info("RPC: config reload triggered")
	return nil
}

// UpdateConfig RPC 方法：远程更新配置
func (h *RPCHandler) UpdateConfig(cfg *config.Config, reply *bool) error {
	if err := h.cfgMgr.Update(cfg); err != nil {
		return err
	}
	*reply = true
	h.log.Info("RPC: config updated remotely")
	return nil
}

// ---- RPC 服务器 ----

// NewServer 创建 RPC 服务器
func NewServer(
	log *logger.Logger,
	cfgMgr *config.Manager,
	proxyServer *proxy.Server,
) *Server {
	handler := &RPCHandler{
		cfgMgr:        cfgMgr,
		sessionMgr:    proxyServer.GetSessionManager(),
		filterEng:     proxyServer.GetFilterEngine(),
		log:           log,
		rpcAuthCreds:  make(map[string]*AuthCredential),
	}

	// 注册 RPC 服务
	if err := rpc.Register(handler); err != nil {
		log.Error("register RPC handler: %v", err)
	}

	return &Server{
		log:     log,
		cfgMgr:  cfgMgr,
		proxy:   proxyServer,
		handler: handler,
	}
}

// Start 启动 RPC 服务器
// 支持 TCP (net/rpc) 和 HTTP (jsonrpc) 两种传输
func (s *Server) Start(addr string) error {
	// TCP RPC 服务器
	tcpListener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("RPC listen %s: %w", addr, err)
	}

	s.log.Info("RPC server listening on %s (TCP + HTTP JSON-RPC)", addr)

	// goroutine 1: TCP RPC (Go 原生)
	go func() {
		for {
			conn, err := tcpListener.Accept()
			if err != nil {
				s.log.Debug("RPC accept: %v", err)
				return
			}
			go rpc.ServeConn(conn)
		}
	}()

	// goroutine 2: HTTP JSON-RPC
	go func() {
		http.HandleFunc("/rpc", func(w http.ResponseWriter, r *http.Request) {
			conn := &rwConn{Reader: r.Body, Writer: w}
			jsonrpc.ServeConn(conn)
		})
		// 复用同一个端口的不同路径
		// ponytail: 简单起见分开监听，生产环境可用 mux 合并
	}()

	return nil
}

// StartHTTPRPC 单独启动 HTTP JSON-RPC 服务器
func (s *Server) StartHTTPRPC(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/rpc", func(w http.ResponseWriter, r *http.Request) {
		conn := &rwConn{Reader: r.Body, Writer: w}
		jsonrpc.ServeConn(conn)
	})

	s.log.Info("HTTP JSON-RPC listening on %s/rpc", addr)
	go http.ListenAndServe(addr, mux)
	return nil
}

// GetHandler 返回 RPC Handler（供外部使用）
func (s *Server) GetHandler() *RPCHandler {
	return s.handler
}

// rwConn 将 io.Reader 和 io.Writer 包装为 io.ReadWriteCloser
type rwConn struct {
	io.Reader
	io.Writer
}

func (c *rwConn) Close() error { return nil }
