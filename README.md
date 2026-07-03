# SSH Proxy — 操作系统课程设计

一个基于 Go 语言的 SSH 代理程序，支持多连接并发、命令审计与过滤、认证代填和 Web 管理。

## 功能

| 功能 | 说明 | OS 知识点 |
|------|------|-----------|
| **多连接并发** | 基于 goroutine 支持 1000+ 并发 SSH 连接 | 多线程编程、goroutine 调度 |
| **代理转发** | 客户端 SSH → 代理 → 后端服务器，双向数据转发 | 网络编程、SSH 协议 |
| **认证代填** | 保存后端密码/公钥，支持 RPC 获取认证信息 | 进程间通信 (IPC) |
| **命令解析** | 解析 shell/exec 会话中的命令，处理 ANSI 转义序列 | I/O 多路复用 |
| **命令过滤** | 正则规则引擎，支持 deny（拒绝）/ warn（告警） | 同步机制 (RWMutex) |
| **审计日志** | 记录所有命令及其过滤结果，环形缓冲区存储 | 并发安全 |
| **RPC 接口** | net/rpc 提供认证查询、配置更新、状态上报 | 进程间通信 (IPC) |
| **Web 管理** | 仪表盘、会话列表、命令审计、后端管理 | HTTP 服务、模板渲染 |
| **进程管理** | SIGTERM 优雅关闭，SIGHUP 配置热加载 | 进程管理、信号处理 |

## 架构

```
客户端 ──SSH──▶ 代理服务器 (本程序) ──SSH──▶ 后端服务器
                     │
               ┌─────┼─────┐
               ▼     ▼     ▼
           命令解析  命令过滤  Web UI
               │     │     │
               ▼     ▼     ▼
           审计日志  RPC   Dashboard
```

### 目录结构

```
ssh-proxy/
├── cmd/proxy/main.go          # 程序入口、信号处理
├── internal/
│   ├── proxy/
│   │   ├── server.go          # SSH 代理服务器
│   │   ├── session.go         # 会话管理 (1000+ 并发)
│   │   └── forward.go         # 数据转发 + 命令拦截
│   ├── auth/
│   │   └── auth.go            # 认证代填 (密码/公钥/RPC)
│   ├── filter/
│   │   └── filter.go          # 命令解析器 + 过滤引擎
│   ├── config/
│   │   └── config.go          # 配置管理 (YAML + 远程)
│   ├── rpc/
│   │   └── rpc.go             # RPC 服务 (net/rpc)
│   ├── web/
│   │   ├── server.go          # Web 管理界面
│   │   └── templates/         # HTML 模板
│   └── logger/
│       └── logger.go          # 日志模块
├── config.example.yaml        # 配置示例
├── go.mod
└── README.md
```

## 使用

### 1. 构建

```bash
go build -o ssh-proxy ./cmd/proxy/
```

### 2. 配置

复制并编辑配置文件：

```bash
cp config.example.yaml config.yaml
vim config.yaml
```

### 3. 启动

```bash
./ssh-proxy -config config.yaml
```

### 4. 客户端连接

客户端通过代理连接到后端服务器，用户名格式为 `后端名称` 或 `后端名称@目标用户`：

```bash
# 连接到 web-server 后端（使用 root 用户）
ssh -p 2222 web-server@proxy-host

# 指定后端上的目标用户
ssh -p 2222 db-server@admin@proxy-host
```

### 5. 命令过滤示例

配置规则后，代理会自动拦截命令：

```
$ rm -rf /
[SSH-Proxy] Command blocked by rule "block-rm-root": rm -rf /

$ shutdown -h now
[SSH-Proxy] Command blocked by rule "block-shutdown": shutdown -h now

$ iptables -F
[SSH-Proxy] WARNING: command "iptables -F" matched rule "warn-iptables"
```

### 6. Web 管理界面

浏览器访问 `http://localhost:8080`，默认账号 `admin/admin123`。

### 7. RPC 接口

```bash
# 查询会话列表
echo '{"method":"RPCHandler.ListSessions","params":[{}],"id":1}' | nc localhost 9090

# 设置认证凭据（第三方系统调用）
echo '{"method":"RPCHandler.SetCredential","params":[{"backend":"k8s-node","auth_type":"password","password":"secret"}],"id":1}' | nc localhost 9090
```

### 8. 信号控制

| 信号 | 动作 |
|------|------|
| SIGTERM / SIGINT | 优雅关闭（等待连接完成，10s 超时） |
| SIGHUP | 重新加载配置文件和过滤规则 |

## 并发模型

- 每个客户端连接 → 独立 goroutine
- 每个会话通道 5 个 goroutine（stdin/stdout/stderr/request×2）
- 共享状态使用 `sync.RWMutex` 保护
- 1000 连接 × 5 goroutines = ~5000 goroutines（Go runtime 轻松处理）

## 过滤规则

```yaml
filter_rules:
  - name: "block-rm-root"
    pattern: "^\\s*rm\\s+-rf\\s+/"
    action: "deny"          # deny: 禁止执行
    description: "禁止 rm -rf /"
    enabled: true

  - name: "warn-iptables"
    pattern: "iptables\\s+-F"
    action: "warn"          # warn: 告警但允许
    description: "清空防火墙规则时告警"
    enabled: true
```

## 许可

课程设计项目，仅用于学习目的。
