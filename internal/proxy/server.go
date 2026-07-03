// Package proxy 实现 SSH 代理核心。
// server.go: SSH 代理服务器 — 接受客户端连接、会话路由、后端连接管理。
//
// 架构：
//   客户端 --SSH--> 代理服务器(本进程) --SSH--> 后端服务器
//
// 并发模型：
//   每个客户端连接在独立的 goroutine 中处理。
//   每个 SSH 通道的 I/O 在独立的 goroutine 中处理。
//   使用 sync.RWMutex 保护共享状态（会话表、计数器）。
package proxy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"ssh-proxy/internal/auth"
	"ssh-proxy/internal/config"
	"ssh-proxy/internal/filter"
	"ssh-proxy/internal/logger"

	"golang.org/x/crypto/ssh"
)

// Server SSH 代理服务器
type Server struct {
	mu     sync.RWMutex
	log    *logger.Logger

	cfgManager *config.Manager
	authMgr    *auth.Manager
	sessions   *SessionManager

	filterEngine *filter.Engine

	sshConfig *ssh.ServerConfig
	listener  net.Listener

	// 控制
	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewServer 创建代理服务器
func NewServer(
	cfgMgr *config.Manager,
	authMgr *auth.Manager,
	log *logger.Logger,
) *Server {
	s := &Server{
		log:          log,
		cfgManager:   cfgMgr,
		authMgr:      authMgr,
		sessions:     NewSessionManager(),
		filterEngine: filter.NewEngine(10000),
		stopCh:       make(chan struct{}),
	}

	// 加载过滤规则
	cfg := cfgMgr.Get()
	if err := s.filterEngine.LoadRules(cfg.FilterRules); err != nil {
		log.Error("load filter rules: %v", err)
	}

	return s
}

// Start 启动代理服务器
func (s *Server) Start() error {
	cfg := s.cfgManager.Get()

	// 加载或生成 SSH 主机密钥
	signer, err := s.loadOrGenerateHostKey(cfg.HostKeyFile)
	if err != nil {
		return fmt.Errorf("host key: %w", err)
	}

	// 配置 SSH 服务器
	s.sshConfig = &ssh.ServerConfig{
		PasswordCallback:            s.authMgr.AuthenticateClient,
		PublicKeyCallback:           s.authMgr.PublicKeyCallback,
		KeyboardInteractiveCallback: s.authMgr.KeyboardInteractiveCallback,
		ServerVersion:               "SSH-2.0-SSH-Proxy",
		MaxAuthTries:                3,
		AuthLogCallback:             s.authLogCallback,
	}
	s.sshConfig.AddHostKey(signer)

	// 监听
	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.ListenAddr, err)
	}
	s.listener = listener

	s.log.Info("SSH proxy listening on %s", cfg.ListenAddr)

	// 接受连接主循环
	s.wg.Add(1)
	go s.acceptLoop()

	return nil
}

// acceptLoop 接受连接的主循环
func (s *Server) acceptLoop() {
	defer s.wg.Done()

	for {
		select {
		case <-s.stopCh:
			return
		default:
		}

		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
				s.log.Error("accept connection: %v", err)
				continue
			}
		}

		s.wg.Add(1)
		go s.handleConnection(conn)
	}
}

// handleConnection 处理单个客户端连接
func (s *Server) handleConnection(rawConn net.Conn) {
	defer s.wg.Done()
	defer rawConn.Close()

	remoteAddr := rawConn.RemoteAddr().String()
	s.log.Info("new connection from %s", remoteAddr)

	// 设置连接超时
	rawConn.SetDeadline(time.Now().Add(30 * time.Second))

	// SSH 握手（代理作为服务端）
	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, s.sshConfig)
	if err != nil {
		s.log.Warn("SSH handshake failed from %s: %v", remoteAddr, err)
		return
	}
	defer sshConn.Close()

	// 清除超时
	rawConn.SetDeadline(time.Time{})

	clientUser := sshConn.User()
	s.log.Info("connection established: user=%q from=%s", clientUser, remoteAddr)

	// 解析目标后端
	// 客户端用户名格式: backend_name 或 backend_name@target_user
	backendName, targetUser := parseUser(clientUser)

	// 查找后端配置
	backend, ok := s.cfgManager.FindBackend(backendName)
	if !ok {
		s.log.Warn("unknown backend %q from user %q", backendName, clientUser)
		sshConn.Close()
		return
	}

		// 如果客户端未指定目标用户，使用后端配置的默认用户
		if targetUser == "" {
			targetUser = backend.User
		}

	// 获取认证凭据
	cred, err := s.authMgr.GetCredential(backendName)
	if err != nil {
		s.log.Error("get credential for backend %q: %v", backendName, err)
		sshConn.Close()
		return
	}

		// 如果客户端未指定目标用户，使用后端配置的默认用户
		if targetUser == "" {
			targetUser = backend.User
		}

	// 连接到后端服务器
	backendClient, err := auth.ConnectBackend(
		backend.Host, backend.Port, targetUser,
		cred, 10*time.Second,
	)
	if err != nil {
		s.log.Error("connect to backend %q (%s:%d): %v",
			backendName, backend.Host, backend.Port, err)
		sshConn.Close()
		return
	}

		// 如果客户端未指定目标用户，使用后端配置的默认用户
		if targetUser == "" {
			targetUser = backend.User
		}
	defer backendClient.Close()

	// 创建会话记录
	sessID := s.sessions.GenerateID()
	sess := &Session{
		ID:          sessID,
		ClientAddr:  remoteAddr,
		ClientUser:  clientUser,
		Backend:     backendName,
		BackendHost: fmt.Sprintf("%s:%d", backend.Host, backend.Port),
		TargetUser:  targetUser,
		State:       StateActive,
		StartTime:   time.Now(),
	}
	s.sessions.Add(sess)

	s.log.Info("session %s: proxy %s@%s → %s@%s:%d",
		sessID, clientUser, remoteAddr,
		targetUser, backend.Host, backend.Port)

	// 处理全局请求（如 tcpip-forward 用于端口转发）
	s.wg.Add(1)
	go s.handleGlobalRequests(sess, sshConn, backendClient, reqs)

	// 处理通道请求（session 通道）
	s.handleChannels(sess, sshConn, backendClient, chans)

	// 会话结束
	s.sessions.UpdateState(sessID, StateClosed)
	s.log.Info("session %s: closed (in=%d out=%d cmds=%d blocked=%d)",
		sessID, sess.BytesIn, sess.BytesOut, sess.Commands, sess.Blocked)
}

// handleGlobalRequests 处理全局 SSH 请求
func (s *Server) handleGlobalRequests(
	sess *Session,
	clientConn *ssh.ServerConn,
	backendConn *ssh.Client,
	reqs <-chan *ssh.Request,
) {
	defer s.wg.Done()

	for req := range reqs {
		s.log.Debug("session %s: global request type=%q", sess.ID, req.Type)

		// 将全局请求转发到后端
		ok, payload, err := backendConn.SendRequest(req.Type, req.WantReply, req.Payload)
		if err != nil {
			s.log.Debug("session %s: forward global request %q: %v", sess.ID, req.Type, err)
			if req.WantReply {
				req.Reply(false, nil)
			}
			continue
		}
		if req.WantReply {
			req.Reply(ok, payload)
		}
	}
}

// handleChannels 处理 SSH 通道（session）
func (s *Server) handleChannels(
	sess *Session,
	clientConn *ssh.ServerConn,
	backendConn *ssh.Client,
	chans <-chan ssh.NewChannel,
) {
	for newCh := range chans {
		s.log.Debug("session %s: new channel type=%q", sess.ID, newCh.ChannelType())

		switch newCh.ChannelType() {
		case "session":
			s.handleSessionChannel(sess, clientConn, backendConn, newCh)
		case "direct-tcpip":
			// 端口转发通道
			s.handleDirectTCPIP(sess, backendConn, newCh)
		default:
			newCh.Reject(ssh.UnknownChannelType,
				fmt.Sprintf("unsupported channel type: %s", newCh.ChannelType()))
		}
	}
}

// handleSessionChannel 处理 session 类型的通道
func (s *Server) handleSessionChannel(
	sess *Session,
	clientConn *ssh.ServerConn,
	backendConn *ssh.Client,
	newCh ssh.NewChannel,
) {
	// 接受客户端通道
	clientCh, clientReqs, err := newCh.Accept()
	if err != nil {
		s.log.Error("session %s: accept client channel: %v", sess.ID, err)
		return
	}
	defer clientCh.Close()

	// 打开到后端的 session 通道
	backendCh, backendReqs, err := backendConn.OpenChannel("session", nil)
	if err != nil {
		s.log.Error("session %s: open backend channel: %v", sess.ID, err)
		return
	}
	defer backendCh.Close()

	// 双向转发
	s.forwardSession(sess, clientCh, clientReqs, backendCh, backendReqs)
}

// handleDirectTCPIP 处理 direct-tcpip 通道（端口转发）
func (s *Server) handleDirectTCPIP(
	sess *Session,
	backendConn *ssh.Client,
	newCh ssh.NewChannel,
) {
	// 解析 direct-tcpip 请求
	var d struct {
		DestAddr   string
		DestPort   uint32
		SourceAddr string
		SourcePort uint32
	}
	if err := ssh.Unmarshal(newCh.ExtraData(), &d); err != nil {
		newCh.Reject(ssh.ConnectionFailed, "failed to parse direct-tcpip")
		return
	}

	s.log.Info("session %s: direct-tcpip %s:%d → %s:%d",
		sess.ID, d.SourceAddr, d.SourcePort, d.DestAddr, d.DestPort)

	clientCh, clientReqs, err := newCh.Accept()
	if err != nil {
		s.log.Error("session %s: accept direct-tcpip: %v", sess.ID, err)
		return
	}
	defer clientCh.Close()

	// 通过后端 SSH 连接转发 TCP
	destAddr := net.JoinHostPort(d.DestAddr, fmt.Sprintf("%d", d.DestPort))
	remoteConn, err := backendConn.Dial("tcp", destAddr)
	if err != nil {
		s.log.Error("session %s: backend dial %s: %v", sess.ID, destAddr, err)
		return
	}
	defer remoteConn.Close()

	// 处理请求
	go ssh.DiscardRequests(clientReqs)

	// 双向拷贝
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(remoteConn, clientCh)
	}()
	go func() {
		defer wg.Done()
		io.Copy(clientCh, remoteConn)
	}()
	wg.Wait()
}

// authLogCallback 认证日志回调
func (s *Server) authLogCallback(conn ssh.ConnMetadata, method string, err error) {
	if err != nil {
		s.log.Warn("auth attempt: user=%q method=%s from=%s error=%v",
			conn.User(), method, conn.RemoteAddr(), err)
	} else {
		s.log.Info("auth success: user=%q method=%s from=%s",
			conn.User(), method, conn.RemoteAddr())
	}
}

// loadOrGenerateHostKey 加载或生成 SSH 主机密钥
func (s *Server) loadOrGenerateHostKey(path string) (ssh.Signer, error) {
	// 尝试加载已有密钥
	if keyData, err := os.ReadFile(path); err == nil {
		signer, err := ssh.ParsePrivateKey(keyData)
		if err == nil {
			s.log.Info("loaded host key from %s", path)
			return signer, nil
		}
		s.log.Warn("failed to parse host key, regenerating: %v", err)
	}

	// 生成 RSA 2048 密钥
	s.log.Info("generating new RSA 2048 host key...")
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate RSA key: %w", err)
	}

	// 保存 PEM 格式
	pemData := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})
	if err := os.WriteFile(path, pemData, 0600); err != nil {
		return nil, fmt.Errorf("write host key: %w", err)
	}

	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("create signer: %w", err)
	}

	s.log.Info("host key generated and saved to %s", path)
	return signer, nil
}

// Stop 优雅关闭代理服务器
func (s *Server) Stop() {
	s.log.Info("shutting down SSH proxy...")
	close(s.stopCh)

	if s.listener != nil {
		s.listener.Close()
	}

	// 等待所有连接完成（带超时）
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		s.log.Info("all connections closed gracefully")
	case <-time.After(10 * time.Second):
		s.log.Warn("shutdown timeout, forcing close")
	}
}

// ReloadConfig 重新加载配置（支持 SIGHUP 热加载）
func (s *Server) ReloadConfig() error {
	if err := s.cfgManager.Load(); err != nil {
		return fmt.Errorf("reload config: %w", err)
	}

	// 重新加载过滤规则
	cfg := s.cfgManager.Get()
	if err := s.filterEngine.LoadRules(cfg.FilterRules); err != nil {
		s.log.Error("reload filter rules: %v", err)
	}

	s.log.Info("configuration reloaded")
	return nil
}

// GetSessionManager 返回会话管理器（供 RPC/Web 使用）
func (s *Server) GetSessionManager() *SessionManager {
	return s.sessions
}

// GetFilterEngine 返回过滤引擎（供 RPC/Web 使用）
func (s *Server) GetFilterEngine() *filter.Engine {
	return s.filterEngine
}

// GetConfigManager 返回配置管理器
func (s *Server) GetConfigManager() *config.Manager {
	return s.cfgManager
}

// parseUser 解析客户端用户名
// 格式: "backend_name" 或 "backend_name@target_user"
// 例如: "web-server" → backend="web-server", target=""
//
//	"web-server@deploy" → backend="web-server", target="deploy"
func parseUser(user string) (backend, targetUser string) {
	parts := strings.SplitN(user, "@", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return user, ""
}
