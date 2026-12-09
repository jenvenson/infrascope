//go:build !linux

package main

import (
	"context"
	"fmt"
)

func openSwitchSSHSession(ctx context.Context, host string, port int, username, password string) (switchSession, error) {
	return openSwitchSSHSessionWithKey(ctx, host, port, username, password, "")
}

func openSwitchSSHSessionWithKey(ctx context.Context, host string, port int, username, password, keyPath string) (switchSession, error) {
	return nil, fmt.Errorf("仅支持在 Linux 被监控主机上通过 PTY SSH 连接交换机")
}
