// Package proxy
// forward.go: 数据转发与命令拦截
//
// 核心数据流:
//   客户端 stdin  →  [命令解析+过滤] →  后端 stdin
//   客户端 stdout ←                      后端 stdout
//   客户端 stderr ←                      后端 stderr
//
// goroutine 模型:
//   每个 SSH 会话使用 3 个 goroutine 分别处理 stdin/stdout/stderr 转发。
//   stdin 转发中嵌入命令解析器，实时提取命令并执行过滤。
package proxy

import (
	"fmt"
	"io"
	"sync"
	"time"

	"ssh-proxy/internal/filter"

	"golang.org/x/crypto/ssh"
)

// forwardSession 转发一个 SSH 会话通道
// 这是 SSH 代理的核心：将客户端通道与后端通道桥接
func (s *Server) forwardSession(
	sess *Session,
	clientCh ssh.Channel,
	clientReqs <-chan *ssh.Request,
	backendCh ssh.Channel,
	backendReqs <-chan *ssh.Request,
) {
	defer clientCh.Close()
	defer backendCh.Close()

	// 创建命令解析器
	parser := filter.NewCommandParser()

	var wg sync.WaitGroup

	// 1. goroutine: 客户端 stdin → 后端 stdin（含命令拦截）
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.forwardStdin(sess, clientCh, backendCh, parser)
	}()

	// 2. goroutine: 后端 stdout → 客户端 stdout
	wg.Add(1)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(clientCh, backendCh)
		s.sessions.AddBytes(sess.ID, 0, n)
	}()

	// 3. goroutine: 后端 stderr → 客户端 stderr
	wg.Add(1)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(clientCh.Stderr(), backendCh.Stderr())
		s.sessions.AddBytes(sess.ID, 0, n)
	}()

	// 4. goroutine: 转发 channel requests (pty-req, shell, exec, window-change 等)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for req := range clientReqs {
			ok, payload := s.handleChannelRequest(sess, req, clientCh, backendCh, parser)
			if req.WantReply {
				if ok {
					req.Reply(true, payload)
				} else {
					req.Reply(false, nil)
				}
			}
		}
	}()

	// 5. goroutine: 转发后端 channel requests 回客户端
	wg.Add(1)
	go func() {
		defer wg.Done()
		for req := range backendReqs {
			ok, err := clientCh.SendRequest(req.Type, req.WantReply, req.Payload)
			if err != nil {
				s.log.Debug("session %s: forward backend request %q failed: %v", sess.ID, req.Type, err)
			}
			if req.WantReply {
				req.Reply(ok, nil)
			}
		}
	}()

	wg.Wait()
	s.log.Debug("session %s: all goroutines finished", sess.ID)
}

// handleChannelRequest 处理客户端发来的 channel 请求
// 关键：拦截 "exec" 请求进行命令过滤
func (s *Server) handleChannelRequest(
	sess *Session,
	req *ssh.Request,
	clientCh ssh.Channel,
	backendCh ssh.Channel,
	parser *filter.CommandParser,
) (bool, []byte) {
	s.log.Debug("session %s: channel request type=%q wantReply=%v", sess.ID, req.Type, req.WantReply)

	switch req.Type {
	case "exec":
		// exec 请求：直接获取命令并过滤
		return s.handleExec(sess, req, clientCh, backendCh, parser)

	case "shell":
		// shell 请求：转发到后端
		ok, err := backendCh.SendRequest(req.Type, req.WantReply, req.Payload)
		if err != nil {
			s.log.Error("session %s: forward shell request failed: %v", sess.ID, err)
			return false, nil
		}
		return ok, nil

	case "pty-req":
		// PTY 请求：转发到后端
		ok, err := backendCh.SendRequest(req.Type, req.WantReply, req.Payload)
		if err != nil {
			s.log.Error("session %s: forward pty-req failed: %v", sess.ID, err)
			return false, nil
		}
		// 重置命令解析器
		parser.Reset()
		return ok, nil

	default:
		// 其他请求直接转发
		ok, err := backendCh.SendRequest(req.Type, req.WantReply, req.Payload)
		if err != nil {
			s.log.Debug("session %s: forward request %q failed: %v", sess.ID, req.Type, err)
			return false, nil
		}
		return ok, nil
	}
}

// handleExec 处理 exec 请求：解析命令、过滤、转发
func (s *Server) handleExec(
	sess *Session,
	req *ssh.Request,
	clientCh ssh.Channel,
	backendCh ssh.Channel,
	parser *filter.CommandParser,
) (bool, []byte) {
	// 解析 exec 请求中的命令
	// SSH exec 请求格式: 4字节长度 + 命令字符串
	var execMsg struct {
		Command string
	}
	if err := ssh.Unmarshal(req.Payload, &execMsg); err != nil {
		s.log.Error("session %s: unmarshal exec payload: %v", sess.ID, err)
		return false, nil
	}

	cmd := execMsg.Command
	s.log.Info("session %s [%s@%s]: exec command: %q", sess.ID, sess.ClientUser, sess.Backend, cmd)

	// 执行命令过滤
	result := s.filterEngine.Check(cmd)
	s.sessions.AddCommand(sess.ID, result.Action == filter.Deny)

	// 记录审计日志
	s.filterEngine.LogCommand(filter.CommandLog{
		Time:      time.Now(),
		SessionID: sess.ID,
		Backend:   sess.Backend,
		User:      sess.ClientUser,
		Command:   cmd,
		Action:    result.Action,
		Rule:      result.Rule,
	})

	switch result.Action {
	case filter.Deny:
		s.log.Warn("session %s: BLOCKED command %q by rule %q", sess.ID, cmd, result.Rule)
		// 拒绝执行：回复客户端请求、写入错误信息到客户端 stderr
		if req.WantReply {
			req.Reply(true, nil)
		}
		msg := fmt.Sprintf("\r\n[SSH-Proxy] Command blocked by rule %q: %s\r\n", result.Rule, cmd)
		clientCh.Stderr().Write([]byte(msg))
		// 发送退出状态码，告知客户端命令执行失败
		clientCh.SendRequest("exit-status", false, ssh.Marshal(&struct{ ExitStatus uint32 }{1}))
		return false, nil

	case filter.Warn:
		s.log.Warn("session %s: WARN command %q matched rule %q", sess.ID, cmd, result.Rule)
		// 告警但允许执行：先写入告警到客户端 stderr，再转发到后端
		msg := fmt.Sprintf("\r\n[SSH-Proxy] WARNING: command %q matched rule %q\r\n", cmd, result.Rule)
		clientCh.Stderr().Write([]byte(msg))
		// 继续转发
		ok, err := backendCh.SendRequest(req.Type, req.WantReply, req.Payload)
		if err != nil {
			s.log.Error("session %s: forward exec after warn: %v", sess.ID, err)
			return false, nil
		}
		return ok, nil

	default: // Allow
		ok, err := backendCh.SendRequest(req.Type, req.WantReply, req.Payload)
		if err != nil {
			s.log.Error("session %s: forward exec: %v", sess.ID, err)
			return false, nil
		}
		return ok, nil
	}
}

// forwardStdin 转发客户端输入到后端，同时解析命令（shell 模式）
func (s *Server) forwardStdin(
	sess *Session,
	clientCh ssh.Channel,
	backendCh ssh.Channel,
	parser *filter.CommandParser,
) {
	buf := make([]byte, 4096)
	for {
		n, err := clientCh.Read(buf)
		if n > 0 {
			data := buf[:n]

			// 逐字节解析命令
			for _, b := range data {
				cmd := parser.Feed(b)
				if cmd != "" {
					// 检测到完整命令
					s.log.Info("session %s [%s@%s]: shell command: %q",
						sess.ID, sess.ClientUser, sess.Backend, cmd)

					result := s.filterEngine.Check(cmd)
					s.sessions.AddCommand(sess.ID, result.Action == filter.Deny)

					s.filterEngine.LogCommand(filter.CommandLog{
						Time:      time.Now(),
						SessionID: sess.ID,
						Backend:   sess.Backend,
						User:      sess.ClientUser,
						Command:   cmd,
						Action:    result.Action,
						Rule:      result.Rule,
					})

					switch result.Action {
					case filter.Deny:
						s.log.Warn("session %s: BLOCKED shell command %q by rule %q",
							sess.ID, cmd, result.Rule)
						// ponytail: 对于 shell 模式，命令已经以字符流发出去了，
						// 我们无法"撤销"已发送的字符。通过发送 Ctrl+C 来中断命令执行，
						// 然后向客户端终端输出告警。
						backendCh.Write([]byte{0x03}) // Ctrl+C 中断后端命令
						warnMsg := fmt.Sprintf("\r\n[SSH-Proxy] Command blocked by rule %q: %s\r\n",
							result.Rule, cmd)
						clientCh.Write([]byte(warnMsg)) // 输出到客户端终端

					case filter.Warn:
						warnMsg := fmt.Sprintf("\r\n[SSH-Proxy] WARNING: command matched rule %q: %s\r\n",
							result.Rule, cmd)
						clientCh.Write([]byte(warnMsg)) // 输出到客户端终端

					// Allow: 数据已通过 Feed 逐字节接收，下面统一转发
					}
				}
			}

			// 转发原始数据到后端（命令已从流中检测，但原始字节仍然需要转发）
			if _, err := backendCh.Write(data); err != nil {
				s.log.Debug("session %s: write to backend: %v", sess.ID, err)
				return
			}
			s.sessions.AddBytes(sess.ID, int64(n), 0)
		}
		if err != nil {
			if err != io.EOF {
				s.log.Debug("session %s: stdin read error: %v", sess.ID, err)
			}
			return
		}
	}
}
