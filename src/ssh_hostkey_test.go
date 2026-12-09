package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSSHHostKeyArgs(t *testing.T) {
	old := home
	defer func() { home = old }()

	home = "/opt/infrascope"
	got := strings.Join(sshHostKeyArgs(), " ")
	if strings.Contains(got, "StrictHostKeyChecking=no") || strings.Contains(got, "/dev/null") {
		t.Fatalf("host key checking must not be disabled: %s", got)
	}
	want := "-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/opt/infrascope/data/ssh_known_hosts"
	if got != want {
		t.Fatalf("sshHostKeyArgs()=%q, want %q", got, want)
	}

	home = "/opt/infra scope"
	args := sshHostKeyArgs()
	wantKH := `UserKnownHostsFile="` + filepath.Join(home, "data", "ssh_known_hosts") + `"`
	if args[len(args)-1] != wantKH {
		t.Fatalf("path with space must be quoted, got %q", args[len(args)-1])
	}
}

func TestIsSSHHostKeyFailure(t *testing.T) {
	cases := []struct {
		out  string
		want bool
	}{
		{"@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n", true},
		{"Host key for 10.0.0.5 has changed and you have requested strict checking.\nHost key verification failed.\r\n", true},
		{"Host key verification failed.", true},
		{"Permission denied (publickey,password).", false},
		{"ssh: connect to host 10.0.0.5 port 22: Connection refused", false},
		{"Warning: Permanently added '10.0.0.5' (ED25519) to the list of known hosts.", false},
	}
	for _, c := range cases {
		if got := isSSHHostKeyFailure(c.out); got != c.want {
			t.Errorf("isSSHHostKeyFailure(%q)=%v, want %v", c.out, got, c.want)
		}
	}
}

func TestSSHHostKeyFailureDetail(t *testing.T) {
	old := home
	defer func() { home = old }()
	home = "/opt/infrascope"
	if d := sshHostKeyFailureDetail("10.0.0.5", 22); !strings.Contains(d, "ssh-keygen -R '10.0.0.5' -f /opt/infrascope/data/ssh_known_hosts") {
		t.Fatalf("unexpected detail for port 22: %s", d)
	}
	if d := sshHostKeyFailureDetail("10.0.0.5", 2222); !strings.Contains(d, "ssh-keygen -R '[10.0.0.5]:2222'") {
		t.Fatalf("non-default port must use [host]:port form: %s", d)
	}
}

// 用伪造的 ssh 脚本验证远端探测会携带主机密钥参数，并把密钥变更识别为独立错误。
func TestRunRemoteSSHProbeHostKeyHandling(t *testing.T) {
	old := home
	defer func() { home = old }()
	home = t.TempDir()

	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "ssh")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\n" +
		"echo 'Host key for 10.0.0.5 has changed and you have requested strict checking.' >&2\n" +
		"echo 'Host key verification failed.' >&2\nexit 255\n"
	if err := os.WriteFile(fake, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	_, st, detail, ok := runRemoteSSHProbeWithOpts(context.Background(), fake, "10.0.0.5", RemoteSSHOpts{User: "root", Port: 2222}, "true", 5*time.Second)
	if ok || st != "认证受限" || !strings.Contains(detail, "SSH 主机密钥") || !strings.Contains(detail, "[10.0.0.5]:2222") {
		t.Fatalf("unexpected probe result: ok=%v st=%q detail=%q", ok, st, detail)
	}
	argv := read(argsFile)
	if !strings.Contains(argv, "StrictHostKeyChecking=accept-new") || !strings.Contains(argv, "UserKnownHostsFile="+filepath.Join(home, "data", "ssh_known_hosts")) {
		t.Fatalf("ssh args missing host key options:\n%s", argv)
	}
	if strings.Contains(argv, "StrictHostKeyChecking=no") {
		t.Fatalf("ssh args still disable host key checking:\n%s", argv)
	}
}
