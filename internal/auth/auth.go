// Package auth 提供认证代填功能。
// 管理后端服务器的认证凭据（密码、公钥），支持本地存储和 RPC 远程获取。
// 客户端连接代理时也需要认证。
package auth

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Credential 保存认证凭据
type Credential struct {
	AuthType string // "password", "publickey"
	Password string
	Key      ssh.Signer
}

// Provider 认证凭据提供者接口
// 实现类：LocalProvider（本地配置），RPCProvider（远程获取）
type Provider interface {
	GetCredential(backendName string) (*Credential, error)
}

// LocalProvider 从本地配置提供凭据
type LocalProvider struct {
	mu         sync.RWMutex
	passwords  map[string]string   // backend -> password
	keys       map[string]ssh.Signer // backend -> signer
	keyPaths   map[string]string
}

// NewLocalProvider 创建本地凭据提供者
func NewLocalProvider() *LocalProvider {
	return &LocalProvider{
		passwords: make(map[string]string),
		keys:      make(map[string]ssh.Signer),
		keyPaths:  make(map[string]string),
	}
}

// AddPassword 添加密码凭据
func (p *LocalProvider) AddPassword(backend, password string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.passwords[backend] = password
}

// AddKey 从文件加载私钥
func (p *LocalProvider) AddKey(backend, keyPath string) error {
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read key file %s: %w", keyPath, err)
	}

	signer, err := ssh.ParsePrivateKey(keyData)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys[backend] = signer
	p.keyPaths[backend] = keyPath
	return nil
}

// GetCredential 获取凭据
func (p *LocalProvider) GetCredential(backendName string) (*Credential, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if signer, ok := p.keys[backendName]; ok {
		return &Credential{AuthType: "publickey", Key: signer}, nil
	}
	if password, ok := p.passwords[backendName]; ok {
		return &Credential{AuthType: "password", Password: password}, nil
	}
	return nil, fmt.Errorf("no credential found for backend %q", backendName)
}

// RPCProvider 通过 RPC 从第三方系统获取凭据
type RPCProvider struct {
	mu      sync.RWMutex
	clients map[string]AuthRPCClient // backend -> RPC client
}

// AuthRPCClient RPC 认证客户端接口
type AuthRPCClient interface {
	GetPassword(backendName string) (string, error)
	GetPublicKey(backendName string) ([]byte, error)
}

// NewRPCProvider 创建 RPC 凭据提供者
func NewRPCProvider() *RPCProvider {
	return &RPCProvider{
		clients: make(map[string]AuthRPCClient),
	}
}

// RegisterClient 注册 RPC 认证客户端
func (p *RPCProvider) RegisterClient(addr string, client AuthRPCClient) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clients[addr] = client
}

// GetCredential 通过 RPC 获取凭据
func (p *RPCProvider) GetCredential(backendName string) (*Credential, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	// 遍历所有 RPC 客户端尝试获取凭据
	var lastErr error
	for addr, client := range p.clients {
		// 先尝试获取密码
		password, err := client.GetPassword(backendName)
		if err == nil && password != "" {
			return &Credential{AuthType: "password", Password: password}, nil
		}
		lastErr = err

		// 再尝试获取公钥
		keyData, err := client.GetPublicKey(backendName)
		if err == nil && len(keyData) > 0 {
			signer, err := ssh.ParsePrivateKey(keyData)
			if err != nil {
				lastErr = fmt.Errorf("rpc(%s): parse key: %w", addr, err)
				continue
			}
			return &Credential{AuthType: "publickey", Key: signer}, nil
		}
		lastErr = err
	}

	if lastErr != nil {
		return nil, fmt.Errorf("rpc credential lookup failed: %w", lastErr)
	}
	return nil, fmt.Errorf("no credential found via RPC for backend %q", backendName)
}

// Manager 认证管理器，组合多个 Provider
type Manager struct {
	mu        sync.RWMutex
	providers map[string]Provider // backend -> provider
	// 代理自身认证
	proxyPassword string
	proxySigner   ssh.Signer
}

// NewManager 创建认证管理器
func NewManager() *Manager {
	return &Manager{
		providers: make(map[string]Provider),
	}
}

// RegisterProvider 为后端注册凭据提供者
func (m *Manager) RegisterProvider(backendName string, provider Provider) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.providers[backendName] = provider
}

// SetProxyPassword 设置代理自身的密码认证
func (m *Manager) SetProxyPassword(password string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxyPassword = password
}

// SetProxyKey 设置代理自身的公钥认证
func (m *Manager) SetProxyKey(keyPath string) error {
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read proxy key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(keyData)
	if err != nil {
		return fmt.Errorf("parse proxy key: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxySigner = signer
	return nil
}

// GetCredential 获取后端凭据
func (m *Manager) GetCredential(backendName string) (*Credential, error) {
	m.mu.RLock()
	provider, ok := m.providers[backendName]
	m.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("no auth provider for backend %q", backendName)
	}
	return provider.GetCredential(backendName)
}

// AuthenticateClient 认证连接到代理的客户端
func (m *Manager) AuthenticateClient(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// 优先密码认证
	if m.proxyPassword != "" {
		if string(password) == m.proxyPassword {
			return &ssh.Permissions{
				Extensions: map[string]string{"user": conn.User()},
			}, nil
		}
		return nil, errors.New("authentication failed: invalid password")
	}

	return nil, errors.New("no proxy authentication configured")
}

// KeyboardInteractiveCallback 供 SSH server 使用的 keyboard-interactive 回调
func (m *Manager) KeyboardInteractiveCallback(conn ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.proxyPassword != "" {
		answers, err := client("SSH Proxy Authentication", "Enter proxy password",
			[]string{"Password:"}, []bool{false})
		if err != nil {
			return nil, err
		}
		if len(answers) > 0 && answers[0] == m.proxyPassword {
			return &ssh.Permissions{
				Extensions: map[string]string{"user": conn.User()},
			}, nil
		}
		return nil, errors.New("authentication failed: invalid password")
	}

	return nil, errors.New("no proxy authentication configured")
}

// PublicKeyCallback 供 SSH server 使用的公钥回调
func (m *Manager) PublicKeyCallback(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.proxySigner != nil {
		// 简单比较公钥
		if string(key.Marshal()) == string(m.proxySigner.PublicKey().Marshal()) {
			return &ssh.Permissions{
				Extensions: map[string]string{"user": conn.User()},
			}, nil
		}
	}
	return nil, errors.New("authentication failed: unknown public key")
}

// SSHAuthMethods 构建用于连接后端的 SSH 认证方法列表
func SSHAuthMethods(cred *Credential) ([]ssh.AuthMethod, error) {
	switch cred.AuthType {
	case "password":
		// Windows SSH: password + keyboard-interactive 双保险
		return []ssh.AuthMethod{
			ssh.Password(cred.Password),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = cred.Password
				}
				return answers, nil
			}),
		}, nil
	case "publickey":
		return []ssh.AuthMethod{ssh.PublicKeys(cred.Key)}, nil
	default:
		return nil, fmt.Errorf("unknown auth type: %s", cred.AuthType)
	}
}

// ConnectBackend 使用凭据连接后端 SSH 服务器
func ConnectBackend(host string, port int, user string, cred *Credential, timeout time.Duration) (*ssh.Client, error) {
	methods, err := SSHAuthMethods(cred)
	if err != nil {
		return nil, err
	}

	config := &ssh.ClientConfig{
		User:            user,
		Auth:            methods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // ponytail: 课设简化，生产环境应验证主机密钥
		Timeout:         timeout,
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	client, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		return nil, fmt.Errorf("dial backend %s: %w", addr, err)
	}
	return client, nil
}
