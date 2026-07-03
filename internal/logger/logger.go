// Package logger 提供统一的日志记录功能。
// 支持日志级别过滤、结构化输出和时间戳。
package logger

import (
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"
)

// Level 定义日志级别
type Level int

const (
	DEBUG Level = iota
	INFO
	WARN
	ERROR
)

var levelNames = map[Level]string{
	DEBUG: "DEBUG",
	INFO:  "INFO",
	WARN:  "WARN",
	ERROR: "ERROR",
}

// Logger 线程安全的日志记录器
type Logger struct {
	mu    sync.Mutex
	l     *log.Logger
	level Level
}

// New 创建一个新的 Logger
func New(w io.Writer, level Level) *Logger {
	return &Logger{
		l:     log.New(w, "", 0),
		level: level,
	}
}

// NewFileLogger 创建输出到文件的 Logger
func NewFileLogger(path string, level Level) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	return New(f, level), nil
}

func (l *Logger) log(level Level, format string, args ...interface{}) {
	if level < l.level {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	msg := fmt.Sprintf(format, args...)
	l.l.Printf("[%s] %s %s", time.Now().Format("2006-01-02 15:04:05.000"), levelNames[level], msg)
}

// Debug 调试级别日志
func (l *Logger) Debug(format string, args ...interface{}) { l.log(DEBUG, format, args...) }

// Info 信息级别日志
func (l *Logger) Info(format string, args ...interface{}) { l.log(INFO, format, args...) }

// Warn 警告级别日志
func (l *Logger) Warn(format string, args ...interface{}) { l.log(WARN, format, args...) }

// Error 错误级别日志
func (l *Logger) Error(format string, args ...interface{}) { l.log(ERROR, format, args...) }

// SetLevel 动态设置日志级别
func (l *Logger) SetLevel(level Level) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level = level
}
