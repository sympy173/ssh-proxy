// SSH Proxy — 操作系统课程设计
//
// 功能概述：
//   1. 多连接支持：基于 goroutine 模型支持 1000+ 并发 SSH 客户端连接
//   2. 代理转发：将客户端 SSH 会话透明转发到不同后端服务器
//   3. 认证代填：保存后端密码/公钥，自动向后端认证；支持 RPC 获取凭据
//   4. 命令解析与记录：实时解析 shell 和 exec 会话中的命令，写入审计日志
//   5. 命令过滤：基于正则表达式的规则引擎，支持 deny（拒绝）、warn（告警）
//   6. 配置管理：支持 YAML 本地配置文件和 RPC 远程更新
//   7. RPC 接口：提供认证查询、配置更新、状态上报等进程间通信接口
//   8. Web 管理界面：仪表盘、会话列表、命令审计、后端配置管理
//   9. 进程管理：SIGTERM 优雅关闭，SIGHUP 配置热加载
//
// OS 知识点覆盖：
//   - 进程管理：信号处理、优雅退出
//   - 多线程编程：goroutine 并发模型、sync.WaitGroup/sync.RWMutex 同步
//   - 进程间通信：net/rpc 和 net/rpc/jsonrpc
//   - 网络编程：TCP/SSH 协议处理
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"ssh-proxy/internal/auth"
	"ssh-proxy/internal/config"
	"ssh-proxy/internal/logger"
	"ssh-proxy/internal/proxy"
	"ssh-proxy/internal/rpc"
	"ssh-proxy/internal/web"
)

func main() {
	// 命令行参数
	configPath := flag.String("config", "config.yaml", "配置文件路径")
	flag.Parse()

	// 加载配置
	cfgMgr, err := config.NewManager(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load config: %v\n", err)
		os.Exit(1)
	}
	cfg := cfgMgr.Get()

	// 初始化日志
	var logWriter = os.Stdout
	if cfg.Log.File != "" {
		f, err := os.OpenFile(cfg.Log.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to open log file: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		logWriter = f
	}

	logLevel := parseLogLevel(cfg.Log.Level)
	log := logger.New(logWriter, logLevel)
	log.Info("SSH Proxy starting...")
	log.Info("config file: %s, log level: %s", *configPath, cfg.Log.Level)

	// 初始化认证管理器
	authMgr := auth.NewManager()

	// 设置代理自身认证
	if cfg.ProxyAuth.Password != "" {
		authMgr.SetProxyPassword(cfg.ProxyAuth.Password)
		log.Info("proxy auth: password mode")
	}
	if cfg.ProxyAuth.KeyPath != "" {
		if err := authMgr.SetProxyKey(cfg.ProxyAuth.KeyPath); err != nil {
			log.Error("load proxy key: %v", err)
			os.Exit(1)
		}
		log.Info("proxy auth: public key loaded from %s", cfg.ProxyAuth.KeyPath)
	}

	// 初始化后端认证凭据提供者
	localProvider := auth.NewLocalProvider()
	rpcProvider := auth.NewRPCProvider()

	for _, backend := range cfg.Backends {
		switch backend.AuthType {
		case "password":
			localProvider.AddPassword(backend.Name, backend.Password)
			log.Info("backend %q: password auth configured", backend.Name)
		case "publickey":
			if err := localProvider.AddKey(backend.Name, backend.KeyPath); err != nil {
				log.Error("backend %q: load key %s: %v", backend.Name, backend.KeyPath, err)
				os.Exit(1)
			}
			log.Info("backend %q: public key auth configured (%s)", backend.Name, backend.KeyPath)
		case "rpc":
			authMgr.RegisterProvider(backend.Name, rpcProvider)
			log.Info("backend %q: RPC auth configured", backend.Name)
		default:
			authMgr.RegisterProvider(backend.Name, localProvider)
		}

		// 为非 RPC 后端注册本地提供者
		if backend.AuthType != "rpc" {
			authMgr.RegisterProvider(backend.Name, localProvider)
		}
	}

	// 创建 SSH 代理服务器
	proxyServer := proxy.NewServer(cfgMgr, authMgr, log)
	if err := proxyServer.Start(); err != nil {
		log.Error("start proxy server: %v", err)
		os.Exit(1)
	}

	// 启动 RPC 服务器
	if cfg.RPC.Enabled {
		rpcServer := rpc.NewServer(log, cfgMgr, proxyServer)
		if err := rpcServer.Start(cfg.RPC.ListenAddr); err != nil {
			log.Error("start RPC server: %v", err)
		}
	}

	// 启动 Web 管理界面
	if cfg.WebUI.Enabled {
		webServer := web.NewServer(log, cfgMgr, proxyServer)
		if err := webServer.Start(cfg.WebUI.ListenAddr); err != nil {
			log.Error("start Web UI: %v", err)
		}
	}

	log.Info("SSH Proxy started successfully")
	log.Info("  Proxy:    %s (connect: ssh -p %s user@host)", cfg.ListenAddr, strings.TrimPrefix(cfg.ListenAddr, ":"))
	log.Info("  Web UI:   http://%s", cfg.WebUI.ListenAddr)
	log.Info("  RPC:      %s", cfg.RPC.ListenAddr)

	// ---- 进程管理：信号处理 ----
	// SIGTERM/SIGINT: 优雅关闭
	// SIGHUP: 配置热加载
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)

	for sig := range sigCh {
		switch sig {
		case syscall.SIGTERM, syscall.SIGINT:
			log.Info("received signal %v, shutting down gracefully...", sig)
			proxyServer.Stop()
			log.Info("SSH Proxy stopped. Bye!")
			return

		case syscall.SIGHUP:
			log.Info("received SIGHUP, reloading configuration...")
			if err := proxyServer.ReloadConfig(); err != nil {
				log.Error("reload config: %v", err)
			}
		}
	}
}

// parseLogLevel 解析日志级别字符串
func parseLogLevel(s string) logger.Level {
	switch strings.ToLower(s) {
	case "debug":
		return logger.DEBUG
	case "info":
		return logger.INFO
	case "warn", "warning":
		return logger.WARN
	case "error":
		return logger.ERROR
	default:
		return logger.INFO
	}
}
