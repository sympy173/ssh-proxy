// Package filter 提供命令解析和过滤功能。
//
// 命令解析：
//   - shell 模式：解析客户端发送的字节流，处理退格、ANSI 转义序列，提取完整命令行
//   - exec 模式：直接从 SSH exec 请求中提取命令
//
// 命令过滤：
//   - 基于正则表达式的规则引擎
//   - 支持 deny（禁止执行）、warn（告警但允许）、allow（放行）
//
// 并发安全：所有公开方法均通过 sync.Mutex 保护共享状态
package filter

import (
	"bytes"
	"fmt"
	"regexp"
	"sync"
	"time"

	"ssh-proxy/internal/config"
)

// Action 过滤动作
type Action string

const (
	Allow Action = "allow"
	Deny  Action = "deny"
	Warn  Action = "warn"
)

// Rule 编译后的过滤规则
type Rule struct {
	Name    string
	Pattern *regexp.Regexp
	Action  Action
	Desc    string
}

// Result 过滤结果
type Result struct {
	Action  Action
	Rule    string // 匹配的规则名，空表示默认放行
	Command string
	Message string
}

// CommandLog 命令审计日志条目
type CommandLog struct {
	Time      time.Time `json:"time"`
	SessionID string    `json:"session_id"`
	Backend   string    `json:"backend"`
	User      string    `json:"user"`
	Command   string    `json:"command"`
	Action    Action    `json:"action"`
	Rule      string    `json:"rule,omitempty"`
}

// Engine 过滤引擎
type Engine struct {
	mu    sync.RWMutex
	rules []Rule

	// 命令审计日志 (ring buffer)
	logMu   sync.Mutex
	logs    []CommandLog
	logIdx  int
	logCap  int
}

// NewEngine 创建过滤引擎
func NewEngine(logCapacity int) *Engine {
	if logCapacity <= 0 {
		logCapacity = 10000
	}
	return &Engine{
		logCap: logCapacity,
		logs:   make([]CommandLog, logCapacity),
	}
}

// LoadRules 从配置加载并编译规则
func (e *Engine) LoadRules(rules []config.FilterRule) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	compiled := make([]Rule, 0, len(rules))
	for _, r := range rules {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return fmt.Errorf("compile rule %q pattern %q: %w", r.Name, r.Pattern, err)
		}
		compiled = append(compiled, Rule{
			Name:    r.Name,
			Pattern: re,
			Action:  Action(r.Action),
			Desc:    r.Description,
		})
	}
	e.rules = compiled
	return nil
}

// Check 检查命令是否匹配过滤规则
// 返回第一个匹配的规则结果，未匹配则默认 Allow
func (e *Engine) Check(command string) Result {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for _, rule := range e.rules {
		if rule.Pattern.MatchString(command) {
			msg := fmt.Sprintf("command %q matched rule %q (%s)", command, rule.Name, rule.Action)
			return Result{
				Action:  rule.Action,
				Rule:    rule.Name,
				Command: command,
				Message: msg,
			}
		}
	}
	return Result{Action: Allow, Command: command}
}

// LogCommand 记录命令到审计日志 (ring buffer)
func (e *Engine) LogCommand(entry CommandLog) {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	e.logs[e.logIdx%e.logCap] = entry
	e.logIdx++
}

// GetLogs 获取最近的 n 条审计日志
func (e *Engine) GetLogs(n int) []CommandLog {
	e.logMu.Lock()
	defer e.logMu.Unlock()

	if n <= 0 || n > e.logCap {
		n = e.logCap
	}

	total := e.logIdx
	if total > e.logCap {
		total = e.logCap
	}
	if n > total {
		n = total
	}

	result := make([]CommandLog, n)
	for i := 0; i < n; i++ {
		idx := (e.logIdx - n + i) % e.logCap
		if idx < 0 {
			idx += e.logCap
		}
		result[i] = e.logs[idx]
	}
	return result
}

// LogCount 返回已记录的命令总数
func (e *Engine) LogCount() int {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	return e.logIdx
}

// ---- 命令解析器 ----

// CommandParser 从 shell 数据流中解析命令
// 处理退格 (0x7f / 0x08) 和 ANSI CSI 转义序列
type CommandParser struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	pos     int    // 当前光标在缓冲区中的位置
	escaped bool   // 是否在转义序列中
	escBuf  bytes.Buffer
}

// NewCommandParser 创建命令解析器
func NewCommandParser() *CommandParser {
	return &CommandParser{}
}

// Feed 输入字节，返回检测到的完整命令（如果有）
// 返回空字符串表示尚未形成完整命令
func (p *CommandParser) Feed(b byte) string {
	p.mu.Lock()
	defer p.mu.Unlock()

	// 处理 ANSI 转义序列
	if p.escaped {
		p.escBuf.WriteByte(b)
		// CSI 序列以 0x40-0x7e 结束
		if b >= 0x40 && b <= 0x7e {
			p.escaped = false
			seq := p.escBuf.String()
			p.escBuf.Reset()
			// 解析常见的控制序列
			p.handleEscape(seq)
		}
		return ""
	}

	if b == 0x1b { // ESC - 转义序列开始
		p.escaped = true
		p.escBuf.Reset()
		p.escBuf.WriteByte(b)
		return ""
	}

	switch b {
	case 0x7f: // DEL / Backspace
		if p.pos > 0 {
			p.pos--
			// 从缓冲区删除前一个字符
			bs := p.buf.Bytes()
			if p.pos < len(bs) {
				p.buf.Reset()
				p.buf.Write(bs[:p.pos])
				if p.pos+1 < len(bs) {
					p.buf.Write(bs[p.pos+1:])
				}
			}
		}
		return ""

	case 0x0d: // CR / Enter - 命令结束
		cmd := p.buf.String()
		p.buf.Reset()
		p.pos = 0
		return cmd

	case 0x0a: // LF - 也视为命令结束 (某些终端)
		cmd := p.buf.String()
		p.buf.Reset()
		p.pos = 0
		if cmd != "" {
			return cmd
		}
		return ""

	case 0x03: // Ctrl+C - 取消当前输入
		p.buf.Reset()
		p.pos = 0
		return ""

	default:
		// 可打印字符或制表符
		if b >= 0x20 || b == 0x09 {
			// 在当前位置插入
			bs := p.buf.Bytes()
			newBuf := make([]byte, 0, len(bs)+1)
			if p.pos <= len(bs) {
				newBuf = append(newBuf, bs[:p.pos]...)
				newBuf = append(newBuf, b)
				newBuf = append(newBuf, bs[p.pos:]...)
			} else {
				newBuf = append(newBuf, bs...)
				newBuf = append(newBuf, b)
			}
			p.buf.Reset()
			p.buf.Write(newBuf)
			p.pos++
		}
		return ""
	}
}

// handleEscape 处理 ANSI 控制序列
func (p *CommandParser) handleEscape(seq string) {
	// ESC [ A - 上箭头 (历史命令, 忽略)
	// ESC [ B - 下箭头
	// ESC [ C - 右箭头
	// ESC [ D - 左箭头
	// ESC [ 3 ~ - Delete
	// ESC [ H - Home
	// ESC [ F - End

	if len(seq) < 2 || seq[0] != 0x1b {
		return
	}

	switch seq[len(seq)-1] {
	case 'D': // 左箭头
		if p.pos > 0 {
			p.pos--
		}
	case 'C': // 右箭头
		if p.pos < p.buf.Len() {
			p.pos++
		}
	case 'H': // Home
		p.pos = 0
	case 'F': // End
		p.pos = p.buf.Len()
	case '~': // Delete 或其它扩展键
		if len(seq) >= 3 && seq[len(seq)-2] == '3' {
			// Delete 键: 删除光标后的字符
			bs := p.buf.Bytes()
			if p.pos < len(bs) {
				p.buf.Reset()
				p.buf.Write(bs[:p.pos])
				p.buf.Write(bs[p.pos+1:])
			}
		}
	}
}

// Reset 重置解析器状态
func (p *CommandParser) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.buf.Reset()
	p.pos = 0
	p.escaped = false
	p.escBuf.Reset()
}

// Current 返回当前缓冲的命令文本（用于调试/状态显示）
func (p *CommandParser) Current() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buf.String()
}
