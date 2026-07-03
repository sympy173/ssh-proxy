// Package config 提供配置管理功能。
// 支持从本地 YAML 文件加载配置，以及通过 RPC 接口远程获取/更新配置。
// 使用 sync.RWMutex 保证并发安全。
package config

import (
	"fmt"
	"os"
	"sync"

	"gopkg.in/yaml.v3"
)

// Backend 定义一个后端 SSH 服务器
type Backend struct {
	Name     string `yaml:"name" json:"name"`           // 后端唯一名称，客户端通过用户名映射
	Host     string `yaml:"host" json:"host"`           // 后端主机地址
	Port     int    `yaml:"port" json:"port"`           // 后端 SSH 端口
	User     string `yaml:"user" json:"user"`           // 登录用户名
	AuthType string `yaml:"auth_type" json:"auth_type"` // 认证方式: password, publickey, rpc
	Password string `yaml:"password,omitempty" json:"-"` // 密码 (auth_type=password，不通过JSON导出)
	KeyPath  string `yaml:"key_path,omitempty" json:"-"` // 私钥路径 (auth_type=publickey)
}

// FilterRule 定义一条命令过滤规则
type FilterRule struct {
	Name        string `yaml:"name" json:"name"`                 // 规则名称
	Pattern     string `yaml:"pattern" json:"pattern"`           // 正则表达式
	Action      string `yaml:"action" json:"action"`             // 动作: deny, warn, allow
	Description string `yaml:"description" json:"description"`   // 规则说明
	Enabled     bool   `yaml:"enabled" json:"enabled"`           // 是否启用
}

// WebUIConfig Web 管理界面配置
type WebUIConfig struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	ListenAddr string `yaml:"listen_addr" json:"listen_addr"` // 默认 :8080
	Username   string `yaml:"username" json:"-"`
	Password   string `yaml:"password" json:"-"`
}

// RPCConfig RPC 服务配置
type RPCConfig struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	ListenAddr string `yaml:"listen_addr" json:"listen_addr"` // 默认 :9090
}

// LogConfig 日志配置
type LogConfig struct {
	Level string `yaml:"level" json:"level"` // debug, info, warn, error
	File  string `yaml:"file" json:"file"`   // 日志文件路径
}

// ProxyAuth 代理自身认证配置（客户端连代理时的认证）
type ProxyAuth struct {
	Password string `yaml:"password" json:"-"`
	KeyPath  string `yaml:"key_path" json:"-"`
}

// Config 全局配置结构
type Config struct {
	ListenAddr  string       `yaml:"listen_addr" json:"listen_addr"`   // 代理监听地址，默认 :2222
	HostKeyFile string       `yaml:"host_key_file" json:"host_key_file"` // SSH 主机私钥文件
	ProxyAuth   ProxyAuth    `yaml:"proxy_auth" json:"-"`              // 代理自身认证
	Backends    []Backend    `yaml:"backends" json:"backends"`
	FilterRules []FilterRule `yaml:"filter_rules" json:"filter_rules"`
	WebUI       WebUIConfig  `yaml:"web_ui" json:"web_ui"`
	RPC         RPCConfig    `yaml:"rpc" json:"rpc"`
	Log         LogConfig    `yaml:"log" json:"log"`
}

// Manager 配置管理器，线程安全
type Manager struct {
	mu     sync.RWMutex
	cfg    *Config
	path   string
}

// NewManager 创建配置管理器并从文件加载
func NewManager(path string) (*Manager, error) {
	m := &Manager{path: path}
	if err := m.Load(); err != nil {
		return nil, err
	}
	return m, nil
}

// Load 从文件加载配置
func (m *Manager) Load() error {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return fmt.Errorf("read config file %s: %w", m.path, err)
	}

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}

	// 校验
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate config: %w", err)
	}

	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	return nil
}

// Get 获取当前配置（只读）
func (m *Manager) Get() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// Update 更新配置（通过 RPC 等途径）
// ponytail: 全量替换，小配置够用；大配置考虑 delta-patch
func (m *Manager) Update(cfg *Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	return nil
}

// FindBackend 根据名称查找后端
func (m *Manager) FindBackend(name string) (*Backend, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := range m.cfg.Backends {
		if m.cfg.Backends[i].Name == name {
			return &m.cfg.Backends[i], true
		}
	}
	return nil, false
}

// GetFilterRules 获取所有启用的过滤规则
func (m *Manager) GetFilterRules() []FilterRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var rules []FilterRule
	for _, r := range m.cfg.FilterRules {
		if r.Enabled {
			rules = append(rules, r)
		}
	}
	return rules
}

// DefaultConfig 返回默认配置
func DefaultConfig() *Config {
	return &Config{
		ListenAddr:  ":2222",
		HostKeyFile: "host_key",
		Backends:    []Backend{},
		FilterRules: []FilterRule{},
		WebUI: WebUIConfig{
			Enabled:    true,
			ListenAddr: ":8080",
			Username:   "admin",
			Password:   "admin",
		},
		RPC: RPCConfig{
			Enabled:    true,
			ListenAddr: ":9090",
		},
		Log: LogConfig{
			Level: "info",
			File:  "",
		},
	}
}

// Validate 校验配置合法性
func (c *Config) Validate() error {
	if c.ListenAddr == "" {
		return fmt.Errorf("listen_addr is required")
	}
	if c.HostKeyFile == "" {
		return fmt.Errorf("host_key_file is required")
	}
	for i, b := range c.Backends {
		if b.Name == "" {
			return fmt.Errorf("backend[%d]: name is required", i)
		}
		if b.Host == "" {
			return fmt.Errorf("backend[%d] (%s): host is required", i, b.Name)
		}
		if b.Port <= 0 || b.Port > 65535 {
			return fmt.Errorf("backend[%d] (%s): invalid port %d", i, b.Name, b.Port)
		}
		if b.User == "" {
			return fmt.Errorf("backend[%d] (%s): user is required", i, b.Name)
		}
		switch b.AuthType {
		case "password", "publickey", "rpc":
			// valid
		case "":
			return fmt.Errorf("backend[%d] (%s): auth_type is required", i, b.Name)
		default:
			return fmt.Errorf("backend[%d] (%s): unknown auth_type %q", i, b.Name, b.AuthType)
		}
	}
	return nil
}
