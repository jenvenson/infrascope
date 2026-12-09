package main

import (
	"path/filepath"
	"strconv"
	"strings"
)

// sshKnownHostsPath 返回 InfraScope 专用的 known_hosts 文件路径。
// 使用独立文件而非 ~/.ssh/known_hosts，避免污染运维账号的 SSH 信任记录，
// 同时便于随 data/ 目录一起备份与迁移。
func sshKnownHostsPath() string {
	return filepath.Join(home, "data", "ssh_known_hosts")
}

// sshHostKeyArgs 返回 ssh 客户端的主机密钥校验参数：
// 首次连接自动记录主机公钥（TOFU），此后公钥变化即拒绝连接，防止中间人窃取口令。
func sshHostKeyArgs() []string {
	p := sshKnownHostsPath()
	// ssh_config 中路径以空白分隔多个文件，含空白时需加双引号。
	if strings.ContainsAny(p, " \t") {
		p = `"` + p + `"`
	}
	return []string{
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=" + p,
	}
}

// isSSHHostKeyFailure 判断 ssh 输出是否为主机密钥校验失败（公钥变更或校验不通过）。
func isSSHHostKeyFailure(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "host key verification failed") ||
		strings.Contains(low, "remote host identification has changed") ||
		(strings.Contains(low, "host key for") && strings.Contains(low, "has changed"))
}

// sshHostKeyFailureDetail 生成主机密钥校验失败时的可操作提示。
func sshHostKeyFailureDetail(host string, port int) string {
	entry := host
	if port > 0 && port != 22 {
		entry = "[" + host + "]:" + strconv.Itoa(port)
	}
	return "SSH 主机密钥与首次记录不一致（可能遭遇中间人攻击，或设备已重装/更换）。核实无误后执行 ssh-keygen -R '" + entry + "' -f " + sshKnownHostsPath() + " 清除旧记录"
}
