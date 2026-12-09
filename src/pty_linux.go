//go:build linux

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	ioctlTIOCGPTN   uintptr = 0x80045430
	ioctlTIOCSPTLCK uintptr = 0x40045431
	ioctlTIOCSWINSZ uintptr = 0x5414
)

type ptyWinsize struct {
	Row, Col, Xpixel, Ypixel uint16
}

func openPTY() (ptmx, pts *os.File, err error) {
	ptmx, err = os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), ioctlTIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		ptmx.Close()
		return nil, nil, errno
	}
	var ptyno uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), ioctlTIOCGPTN, uintptr(unsafe.Pointer(&ptyno))); errno != 0 {
		ptmx.Close()
		return nil, nil, errno
	}
	ws := ptyWinsize{Row: 40, Col: 220}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), ioctlTIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))

	ptsName := "/dev/pts/" + strconv.FormatUint(uint64(ptyno), 10)
	pts, err = os.OpenFile(ptsName, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		ptmx.Close()
		return nil, nil, err
	}
	return ptmx, pts, nil
}

type linuxSwitchPTYSess struct {
	ctx       context.Context
	ptmx      *os.File
	cmd       *exec.Cmd
	mu        sync.Mutex
	buf       bytes.Buffer
	notify    chan struct{}
	doneRead  chan struct{}
	pos       int
	promptStr string
	banner    string
	closeOnce sync.Once
}

func (s *linuxSwitchPTYSess) Banner() string { return s.banner }
func (s *linuxSwitchPTYSess) Prompt() string { return s.promptStr }

func (s *linuxSwitchPTYSess) drainFrom(from int) (string, int) {
	s.mu.Lock()
	all := s.buf.String()
	s.mu.Unlock()
	if from >= len(all) {
		return "", len(all)
	}
	return all[from:], len(all)
}

func (s *linuxSwitchPTYSess) waitPrompt(from int, timeout time.Duration, checkFn func(delta string) (string, bool)) (string, string, int, bool) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		delta, curLen := s.drainFrom(from)
		if tag, ok := checkFn(delta); ok {
			return tag, delta, curLen, true
		}
		select {
		case <-s.ctx.Done():
			delta, curLen := s.drainFrom(from)
			return "ctx_done", delta, curLen, false
		case <-s.doneRead:
			delta, curLen := s.drainFrom(from)
			if tag, ok := checkFn(delta); ok {
				return tag, delta, curLen, true
			}
			return "eof", delta, curLen, false
		case <-deadline.C:
			delta, curLen := s.drainFrom(from)
			return "timeout", delta, curLen, false
		case <-s.notify:
		}
	}
}

func (s *linuxSwitchPTYSess) readUntilPrompt(start int, timeout time.Duration) (string, int, bool) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	lastMoreLen := -1
	for {
		delta, curLen := s.drainFrom(start)
		clean := stripSwitchANSI(delta)
		lines := strings.Split(clean, "\n")
		if len(lines) > 0 {
			lastLine := lines[len(lines)-1]
			if matchesSwitchPromptLine(lastLine, s.promptStr) {
				return clean, curLen, true
			}
		}
		if hasSwitchPagerPrompt(clean) && len(delta) != lastMoreLen {
			lastMoreLen = len(delta)
			_, _ = s.ptmx.Write([]byte(" "))
		}
		select {
		case <-s.ctx.Done():
			return clean, curLen, false
		case <-s.doneRead:
			return clean, curLen, false
		case <-deadline.C:
			return clean, curLen, false
		case <-s.notify:
		}
	}
}

func (s *linuxSwitchPTYSess) Exec(cmdLine string, timeout time.Duration) (string, bool) {
	if s.ctx.Err() != nil {
		return "", false
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	if _, err := s.ptmx.Write([]byte(cmdLine + "\n")); err != nil {
		return "", false
	}
	out, nextP, ok := s.readUntilPrompt(s.pos, timeout)
	s.pos = nextP
	return trimSwitchCommandEcho(out, cmdLine, s.promptStr), ok
}

func (s *linuxSwitchPTYSess) Close(exitCmd string) {
	s.closeOnce.Do(func() {
		ex := strings.TrimSpace(exitCmd)
		if ex == "" {
			ex = "quit"
		}
		_, _ = s.ptmx.Write([]byte(ex + "\n"))
		time.Sleep(120 * time.Millisecond)
		_ = s.ptmx.Close()
		waitDone := make(chan error, 1)
		go func() { waitDone <- s.cmd.Wait() }()
		select {
		case <-waitDone:
		case <-time.After(1500 * time.Millisecond):
			if s.cmd.Process != nil {
				_ = s.cmd.Process.Kill()
			}
			<-waitDone
		}
		<-s.doneRead
	})
}

func openSwitchSSHSession(ctx context.Context, host string, port int, username, password string) (switchSession, error) {
	return openSwitchSSHSessionWithKey(ctx, host, port, username, password, "")
}

func openSwitchSSHSessionWithKey(ctx context.Context, host string, port int, username, password, keyPath string) (switchSession, error) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil || sshBin == "" {
		return nil, fmt.Errorf("未找到 ssh 命令")
	}
	if port <= 0 {
		port = 22
	}
	if strings.TrimSpace(host) == "" || strings.TrimSpace(username) == "" {
		return nil, fmt.Errorf("交换机主机或用户名为空")
	}
	keyPath = strings.TrimSpace(keyPath)
	if keyPath != "" {
		st, err := os.Stat(keyPath)
		if err != nil || st.IsDir() {
			return nil, fmt.Errorf("SSH 私钥路径无效或不可读: %s", keyPath)
		}
	}

	ptmx, pts, err := openPTY()
	if err != nil {
		return nil, fmt.Errorf("分配 PTY 失败: %w", err)
	}

	target := username + "@" + host
	args := []string{
		"-tt",
		"-p", strconv.Itoa(port),
	}
	args = append(args, sshHostKeyArgs()...)
	if keyPath != "" {
		args = append(args,
			"-i", keyPath,
			"-o", "IdentitiesOnly=yes",
			"-o", "PubkeyAuthentication=yes",
			"-o", "PreferredAuthentications=publickey,password,keyboard-interactive",
		)
	} else {
		args = append(args,
			"-o", "PubkeyAuthentication=no",
			"-o", "PreferredAuthentications=password,keyboard-interactive",
		)
	}
	args = append(args,
		"-o", "NumberOfPasswordPrompts=1",
		"-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=5",
		"-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1",
		"-o", "HostKeyAlgorithms=+ssh-rsa",
		target,
	)
	cmd := exec.Command(sshBin, args...)
	cmd.Stdin = pts
	cmd.Stdout = pts
	cmd.Stderr = pts
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}

	if err := cmd.Start(); err != nil {
		pts.Close()
		ptmx.Close()
		return nil, fmt.Errorf("启动 ssh 失败: %w", err)
	}
	pts.Close()

	sess := &linuxSwitchPTYSess{
		ctx:      ctx,
		ptmx:     ptmx,
		cmd:      cmd,
		notify:   make(chan struct{}, 32),
		doneRead: make(chan struct{}),
	}

	go func() {
		defer close(sess.doneRead)
		tmp := make([]byte, 4096)
		for {
			n, rerr := ptmx.Read(tmp)
			if n > 0 {
				sess.mu.Lock()
				sess.buf.Write(tmp[:n])
				sess.mu.Unlock()
				select {
				case sess.notify <- struct{}{}:
				default:
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Stage 1: Wait for password prompt or direct shell prompt.
	tag, delta1, nextPos, ok1 := sess.waitPrompt(0, 7*time.Second, func(d string) (string, bool) {
		low := strings.ToLower(stripSwitchANSI(d))
		switch {
		case isSSHHostKeyFailure(low):
			return "hostkey_fail", true
		case strings.Contains(low, "permission denied") || strings.Contains(low, "authentication failed"):
			return "auth_fail", true
		case strings.Contains(low, "connection refused") || strings.Contains(low, "no route to host") || strings.Contains(low, "timed out"):
			return "conn_fail", true
		case strings.Contains(low, "password:"):
			return "password", true
		case detectSwitchPrompt(d) != "":
			return "prompt", true
		default:
			return "", false
		}
	})
	sess.pos = nextPos
	if tag == "hostkey_fail" {
		sess.Close("quit")
		return nil, fmt.Errorf("交换机 %s", sshHostKeyFailureDetail(host, port))
	}
	if !ok1 || tag == "conn_fail" || tag == "auth_fail" {
		sess.Close("quit")
		errTxt := strings.TrimSpace(stripSwitchANSI(delta1))
		if errTxt == "" {
			errTxt = tag
		}
		return nil, fmt.Errorf("SSH 连接失败 (%s): %s", tag, clipRunes(errTxt, 120))
	}

	sess.banner = stripSwitchANSI(delta1)
	sess.promptStr = detectSwitchPrompt(delta1)
	if tag == "password" {
		if password == "" {
			sess.Close("quit")
			return nil, fmt.Errorf("交换机要求密码验证但未配置密码")
		}
		if _, err := ptmx.Write([]byte(password + "\n")); err != nil {
			sess.Close("quit")
			return nil, fmt.Errorf("写入交换机密码失败: %w", err)
		}
		tag2, delta2, nextPos2, ok2 := sess.waitPrompt(sess.pos, 7*time.Second, func(d string) (string, bool) {
			low := strings.ToLower(stripSwitchANSI(d))
			switch {
			case strings.Contains(low, "permission denied") || strings.Contains(low, "authentication failed") || strings.Contains(low, "incorrect") || strings.Contains(low, "login failed"):
				return "auth_fail", true
			case detectSwitchPrompt(d) != "":
				return "prompt", true
			case strings.Contains(low, "password:"):
				return "auth_fail", true
			default:
				return "", false
			}
		})
		sess.pos = nextPos2
		if !ok2 || tag2 != "prompt" {
			sess.Close("quit")
			return nil, fmt.Errorf("交换机认证失败或未返回交互提示符 (%s)", tag2)
		}
		sess.banner = strings.TrimSpace(sess.banner + "\n" + stripSwitchANSI(delta2))
		sess.promptStr = detectSwitchPrompt(delta2)
	}
	if sess.promptStr == "" {
		sess.promptStr = ">"
	}
	return sess, nil
}
