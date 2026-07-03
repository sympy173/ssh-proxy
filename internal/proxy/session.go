// Package proxy 实现 SSH 代理核心。
// session.go: 会话管理 — 每个 SSH 会话的生命周期管理、状态追踪。
package proxy

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// SessionState 会话状态
type SessionState int

const (
	StateConnecting SessionState = iota
	StateAuthenticated
	StateActive
	StateClosed
)

var stateNames = map[SessionState]string{
	StateConnecting:    "connecting",
	StateAuthenticated: "authenticated",
	StateActive:        "active",
	StateClosed:        "closed",
}

func (s SessionState) String() string {
	if n, ok := stateNames[s]; ok {
		return n
	}
	return "unknown"
}

// Session 代表一个 SSH 代理会话
type Session struct {
	ID         string       `json:"id"`
	ClientAddr string       `json:"client_addr"`
	ClientUser string       `json:"client_user"`
	Backend    string       `json:"backend"`
	BackendHost string      `json:"backend_host"`
	TargetUser string       `json:"target_user"`
	State      SessionState `json:"state"`
	StartTime  time.Time    `json:"start_time"`
	EndTime    time.Time    `json:"end_time,omitempty"`
	BytesIn    int64        `json:"bytes_in"`
	BytesOut   int64        `json:"bytes_out"`
	Commands   int          `json:"commands"` // 已检测的命令数
	Blocked    int          `json:"blocked"`  // 被拦截的命令数

	clientIP net.IP
}

// SessionManager 会话管理器
// 使用 sync.RWMutex 保证并发安全，支持 1000+ 并发会话
type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
	counter  int64
}

// NewSessionManager 创建会话管理器
func NewSessionManager() *SessionManager {
	return &SessionManager{
		sessions: make(map[string]*Session),
	}
}

// Add 注册新会话
func (sm *SessionManager) Add(s *Session) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.sessions[s.ID] = s
}

// Remove 移除会话
func (sm *SessionManager) Remove(id string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	delete(sm.sessions, id)
}

// Get 获取会话
func (sm *SessionManager) Get(id string) (*Session, bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	s, ok := sm.sessions[id]
	return s, ok
}

// UpdateState 更新会话状态
func (sm *SessionManager) UpdateState(id string, state SessionState) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if s, ok := sm.sessions[id]; ok {
		s.State = state
		if state == StateClosed {
			s.EndTime = time.Now()
		}
	}
}

// AddBytes 累计传输字节数
func (sm *SessionManager) AddBytes(id string, in, out int64) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if s, ok := sm.sessions[id]; ok {
		s.BytesIn += in
		s.BytesOut += out
	}
}

// AddCommand 增加命令计数
func (sm *SessionManager) AddCommand(id string, blocked bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if s, ok := sm.sessions[id]; ok {
		s.Commands++
		if blocked {
			s.Blocked++
		}
	}
}

// List 列出所有会话（用于 Web UI）
func (sm *SessionManager) List() []*Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	list := make([]*Session, 0, len(sm.sessions))
	for _, s := range sm.sessions {
		list = append(list, s)
	}
	return list
}

// ActiveCount 活跃会话数
func (sm *SessionManager) ActiveCount() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	count := 0
	for _, s := range sm.sessions {
		if s.State == StateActive {
			count++
		}
	}
	return count
}

// TotalCount 总会话数
func (sm *SessionManager) TotalCount() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.sessions)
}

// Stats 返回统计信息
func (sm *SessionManager) Stats() map[string]interface{} {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	active := 0
	totalBytesIn := int64(0)
	totalBytesOut := int64(0)
	totalCommands := 0
	totalBlocked := 0

	for _, s := range sm.sessions {
		if s.State == StateActive {
			active++
		}
		totalBytesIn += s.BytesIn
		totalBytesOut += s.BytesOut
		totalCommands += s.Commands
		totalBlocked += s.Blocked
	}

	return map[string]interface{}{
		"total_sessions":  len(sm.sessions),
		"active_sessions": active,
		"total_bytes_in":  totalBytesIn,
		"total_bytes_out": totalBytesOut,
		"total_commands":  totalCommands,
		"blocked_commands": totalBlocked,
	}
}

// GenerateID 生成唯一的会话 ID
func (sm *SessionManager) GenerateID() string {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.counter++
	return fmt.Sprintf("sess-%d-%d", time.Now().UnixNano(), sm.counter)
}
