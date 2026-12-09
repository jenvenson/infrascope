package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type RemoteDiskUsage struct {
	MountPoint string  `json:"mount_point"`
	Device     string  `json:"device"`
	FS         string  `json:"fs"`
	TotalGiB   float64 `json:"total_gib"`
	FreeGiB    float64 `json:"free_gib"`
	UsedPct    float64 `json:"used_pct"`
	ReadOnly   bool    `json:"read_only,omitempty"`
}

type RemoteGPUHealth struct {
	Index      string  `json:"index"`
	Name       string  `json:"name"`
	TempC      float64 `json:"temp_c"`
	UtilPct    float64 `json:"util_pct"`
	MemUsedMiB float64 `json:"mem_used_mib"`
	MemTotMiB  float64 `json:"mem_total_mib"`
	PowerW     float64 `json:"power_w"`
	XidCount   int     `json:"xid_count,omitempty"`
	Status     string  `json:"status"`
}

type ComputeNodeHealth struct {
	NodeName     string            `json:"node_name"`
	IP           string            `json:"ip"`
	Reachable    bool              `json:"reachable"`
	Status       string            `json:"status"` // 正常 | 警告 | 异常 | 认证受限 | 不可达
	Error        string            `json:"error,omitempty"`
	CollectedAt  string            `json:"collected_at,omitempty"`
	MaxDiskPct   float64           `json:"max_disk_pct"`
	MaxDiskMount string            `json:"max_disk_mount,omitempty"`
	Disks        []RemoteDiskUsage `json:"disks,omitempty"`
	ROMounts     []string          `json:"ro_mounts,omitempty"`
	GPUs         []RemoteGPUHealth `json:"gpus,omitempty"`
	GPUXidLines  []string          `json:"gpu_xid_lines,omitempty"`
	RAIDAlerts   []string          `json:"raid_alerts,omitempty"`
	KernelErrs   []string          `json:"kernel_errs,omitempty"`
	Alerts       []string          `json:"alerts,omitempty"`
}

const computeHealthScript = `
echo ===DF===
df -PT -B1 2>/dev/null
echo ===MOUNTS===
cat /proc/mounts 2>/dev/null
echo ===GPU===
if command -v nvidia-smi >/dev/null 2>&1; then
  nvidia-smi --query-gpu=index,name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw --format=csv,noheader,nounits 2>/dev/null
fi
echo ===RAID===
cat /proc/mdstat 2>/dev/null
echo ===DMESG===
dmesg -T 2>/dev/null | grep -iE 'NVRM: Xid|fallen off the bus|Out of memory:|Killed process|EXT4-fs error|XFS \(.*\):.*error|I/O error|Hardware Error|Machine Check' | tail -n 30
`

var mdDegradedRe = regexp.MustCompile(`\[\d+/\d+\]\s+\[[U_]*_[U_]*\]`)

func parseComputeNodeHealthSnapshot(raw string, base ComputeNodeHealth, th AlertThresholds) ComputeNodeHealth {
	res := base
	res.Reachable = true
	res.Error = ""
	th = normalizeAlertThresholds(th)

	sections := map[string][]string{}
	curSec := ""
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===") && strings.HasSuffix(trim, "===") && len(trim) > 6 {
			curSec = strings.Trim(trim, "=")
			continue
		}
		if curSec != "" && trim != "" {
			sections[curSec] = append(sections[curSec], line)
		}
	}

	skipFS := map[string]bool{
		"tmpfs": true, "devtmpfs": true, "squashfs": true, "overlay": true,
		"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true,
		"iso9660": true, "autofs": true, "efivarfs": true, "fuse.lxcfs": true,
		"ramfs": true, "nsfs": true, "rpc_pipefs": true, "debugfs": true, "tracefs": true,
	}
	isIgnoredMount := func(mp string) bool {
		if mp == "" || mp == "/boot" || mp == "/boot/efi" {
			return true
		}
		for _, pfx := range []string{"/snap", "/run", "/dev", "/proc", "/sys", "/var/lib/docker/overlay", "/var/lib/containerd/"} {
			if mp == pfx || strings.HasPrefix(mp, pfx+"/") {
				return true
			}
		}
		return false
	}

	// 1. Parse DF (df -PT -B1)
	seenMount := map[string]int{}
	for _, l := range sections["DF"] {
		f := strings.Fields(strings.TrimSpace(l))
		if len(f) < 7 || strings.EqualFold(f[0], "Filesystem") {
			continue
		}
		fsType := strings.ToLower(f[1])
		if skipFS[fsType] {
			continue
		}
		mp := f[6]
		if isIgnoredMount(mp) {
			continue
		}
		totB, e1 := strconv.ParseFloat(f[2], 64)
		usedB, e2 := strconv.ParseFloat(f[3], 64)
		availB, e3 := strconv.ParseFloat(f[4], 64)
		if e1 != nil || e2 != nil || e3 != nil || totB <= 0 {
			continue
		}
		pctStr := strings.TrimSuffix(f[5], "%")
		pct, err := strconv.ParseFloat(pctStr, 64)
		if err != nil {
			denom := usedB + availB
			if denom > 0 {
				pct = usedB * 100 / denom
			}
		}
		pct = round1(pct)
		if _, dup := seenMount[mp]; dup {
			continue
		}
		seenMount[mp] = len(res.Disks)
		res.Disks = append(res.Disks, RemoteDiskUsage{
			MountPoint: mp,
			Device:     f[0],
			FS:         fsType,
			TotalGiB:   round1(totB / (1024 * 1024 * 1024)),
			FreeGiB:    round1(availB / (1024 * 1024 * 1024)),
			UsedPct:    pct,
		})
		if pct > res.MaxDiskPct || res.MaxDiskMount == "" {
			res.MaxDiskPct = pct
			res.MaxDiskMount = mp
		}
	}

	// 2. Parse /proc/mounts for unexpected Read-Only real filesystems
	realRWFS := map[string]bool{
		"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true,
		"zfs": true, "jfs": true, "reiserfs": true, "f2fs": true, "nfs": true, "nfs4": true,
	}
	seenRO := map[string]bool{}
	for _, l := range sections["MOUNTS"] {
		f := strings.Fields(strings.TrimSpace(l))
		if len(f) < 4 {
			continue
		}
		mp := f[1]
		fsType := strings.ToLower(f[2])
		if !realRWFS[fsType] || isIgnoredMount(mp) || strings.HasPrefix(mp, "/media") || strings.HasPrefix(mp, "/mnt/cdrom") {
			continue
		}
		opts := strings.Split(f[3], ",")
		isRO := false
		for _, o := range opts {
			if o == "ro" {
				isRO = true
				break
			}
		}
		if isRO && !seenRO[mp] {
			seenRO[mp] = true
			res.ROMounts = append(res.ROMounts, mp)
			if idx, ok := seenMount[mp]; ok {
				res.Disks[idx].ReadOnly = true
			}
		}
	}

	// 3. Parse NVIDIA GPUs
	for _, l := range sections["GPU"] {
		parts := strings.Split(l, ",")
		if len(parts) < 6 {
			continue
		}
		g := RemoteGPUHealth{
			Index:  strings.TrimSpace(parts[0]),
			Name:   strings.TrimSpace(parts[1]),
			Status: "正常",
		}
		g.TempC, _ = strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
		g.UtilPct, _ = strconv.ParseFloat(strings.TrimSpace(parts[3]), 64)
		g.MemUsedMiB, _ = strconv.ParseFloat(strings.TrimSpace(parts[4]), 64)
		g.MemTotMiB, _ = strconv.ParseFloat(strings.TrimSpace(parts[5]), 64)
		if len(parts) >= 7 {
			g.PowerW, _ = strconv.ParseFloat(strings.TrimSpace(parts[6]), 64)
		}
		if g.TempC >= th.GPUTempWarn+8 {
			g.Status = "异常"
		} else if g.TempC >= th.GPUTempWarn {
			g.Status = "警告"
		}
		res.GPUs = append(res.GPUs, g)
	}

	// 4. Parse /proc/mdstat for degraded software RAID
	var curMD string
	for _, l := range sections["RAID"] {
		trim := strings.TrimSpace(l)
		if strings.HasPrefix(trim, "md") && strings.Contains(trim, ":") {
			curMD = strings.Fields(trim)[0]
		}
		if mdDegradedRe.MatchString(trim) {
			msg := trim
			if curMD != "" && !strings.HasPrefix(trim, curMD) {
				msg = curMD + " " + trim
			}
			res.RAIDAlerts = append(res.RAIDAlerts, msg)
		}
	}

	// 5. Parse kernel dmesg for GPU Xid/fallen-off-bus and OOM/FS/Hardware errors
	for _, l := range sections["DMESG"] {
		trim := strings.TrimSpace(l)
		low := strings.ToLower(trim)
		if strings.Contains(low, "nvrm: xid") || strings.Contains(low, "fallen off the bus") {
			res.GPUXidLines = append(res.GPUXidLines, clipRunes(trim, 160))
			for i := range res.GPUs {
				res.GPUs[i].XidCount++
				res.GPUs[i].Status = "异常"
			}
		} else {
			res.KernelErrs = append(res.KernelErrs, clipRunes(trim, 160))
		}
	}

	// 6. Rollup severity and unified alert list
	hasCrit := false
	hasWarn := false

	if len(res.ROMounts) > 0 {
		hasCrit = true
		res.Alerts = append(res.Alerts, fmt.Sprintf("[高风险] 发现只读挂载文件系统：%s", strings.Join(res.ROMounts, ", ")))
	}
	if res.MaxDiskPct >= 95 {
		hasCrit = true
		res.Alerts = append(res.Alerts, fmt.Sprintf("[高风险] 磁盘空间即将耗尽：%s 已用 %.1f%%", res.MaxDiskMount, res.MaxDiskPct))
	} else if res.MaxDiskPct >= th.DiskUsedWarn {
		hasWarn = true
		res.Alerts = append(res.Alerts, fmt.Sprintf("[警告] 磁盘空间使用率偏高：%s 已用 %.1f%%（阈值 %.0f%%）", res.MaxDiskMount, res.MaxDiskPct, th.DiskUsedWarn))
	}
	if len(res.RAIDAlerts) > 0 {
		hasCrit = true
		res.Alerts = append(res.Alerts, fmt.Sprintf("[高风险] 软 RAID 降级：%s", strings.Join(res.RAIDAlerts, "; ")))
	}
	if len(res.GPUXidLines) > 0 {
		hasCrit = true
		res.Alerts = append(res.Alerts, fmt.Sprintf("[高风险] GPU Xid / 掉卡事件 %d 条：%s", len(res.GPUXidLines), res.GPUXidLines[len(res.GPUXidLines)-1]))
	}
	for _, g := range res.GPUs {
		if g.TempC >= th.GPUTempWarn+8 {
			hasCrit = true
			res.Alerts = append(res.Alerts, fmt.Sprintf("[高风险] GPU #%s (%s) 温度过高 %.0f℃", g.Index, g.Name, g.TempC))
		} else if g.TempC >= th.GPUTempWarn {
			hasWarn = true
			res.Alerts = append(res.Alerts, fmt.Sprintf("[警告] GPU #%s (%s) 温度偏高 %.0f℃（阈值 %.0f℃）", g.Index, g.Name, g.TempC, th.GPUTempWarn))
		}
	}
	if len(res.KernelErrs) > 0 {
		hasWarn = true
		for _, ke := range res.KernelErrs {
			low := strings.ToLower(ke)
			if strings.Contains(low, "i/o error") || strings.Contains(low, "ext4-fs error") || strings.Contains(low, "xfs") || strings.Contains(low, "hardware error") {
				hasCrit = true
				break
			}
		}
		prefix := "[警告]"
		if hasCrit {
			prefix = "[高风险]"
		}
		res.Alerts = append(res.Alerts, fmt.Sprintf("%s 内核关键报错/OOM %d 条：%s", prefix, len(res.KernelErrs), res.KernelErrs[len(res.KernelErrs)-1]))
	}

	switch {
	case hasCrit:
		res.Status = "异常"
	case hasWarn:
		res.Status = "警告"
	default:
		res.Status = "正常"
	}
	return res
}

func collectComputeNodesHealth(ctx context.Context, probeRows []Row) []ComputeNodeHealth {
	hostName, _ := os.Hostname()
	env := loadEnvironmentConfig()
	assets, sshOptsByIP := effectiveClusterNodeAssets(read("/etc/hosts"), hostName, env)
	if len(assets) == 0 {
		return nil
	}
	probeByIP := map[string]Row{}
	for _, r := range probeRows {
		if ip := strings.TrimSpace(r["IP 地址"]); ip != "" {
			probeByIP[ip] = r
		}
	}

	var targets []ClusterNodeAsset
	for _, a := range assets {
		if a.IsLocal || a.IP == "" {
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return nil
	}

	sshBin, err := exec.LookPath("ssh")
	hasSSH := err == nil && sshBin != ""
	th := loadAlertThresholds()

	out := make([]ComputeNodeHealth, len(targets))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, a ClusterNodeAsset) {
			defer wg.Done()
			nowStr := formatRFC3339CST(time.Now())
			base := ComputeNodeHealth{
				NodeName:    a.Name,
				IP:          a.IP,
				CollectedAt: nowStr,
			}
			if row, ok := probeByIP[a.IP]; ok {
				sshSt := row["SSH (22)"]
				if strings.HasPrefix(sshSt, "不可达") || (row["Ping 状态"] == "不可达" && !strings.HasPrefix(sshSt, "端口开放") && !strings.HasPrefix(sshSt, "正常")) {
					base.Status = "不可达"
					base.Error = "节点管理地址 " + a.IP + " " + sshSt
					out[idx] = base
					return
				}
			}
			if !hasSSH {
				base.Status = "认证受限"
				base.Error = "控制节点未安装 ssh 客户端"
				out[idx] = base
				return
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				base.Status = "不可达"
				base.Error = "全局采集超时"
				out[idx] = base
				return
			}
			opts := sshOptsByIP[a.IP]
			txt, errSt, errMsg, ok := runRemoteSSHProbeWithOpts(ctx, sshBin, a.IP, opts, computeHealthScript, 10*time.Second)
			if !ok {
				base.Status = errSt
				base.Error = errMsg
				out[idx] = base
				return
			}
			out[idx] = parseComputeNodeHealthSnapshot(txt, base, th)
		}(i, tgt)
	}
	wg.Wait()

	sort.Slice(out, func(i, j int) bool { return out[i].NodeName < out[j].NodeName })
	return out
}

func summarizeComputeNodeGPUs(nd ComputeNodeHealth) string {
	if len(nd.GPUs) == 0 {
		if len(nd.GPUXidLines) > 0 {
			return fmt.Sprintf("检测到 Xid/掉卡 %d 条（nvidia-smi 无返回）", len(nd.GPUXidLines))
		}
		return "无 GPU / 未安装驱动"
	}
	var maxT, maxU float64
	for _, g := range nd.GPUs {
		if g.TempC > maxT {
			maxT = g.TempC
		}
		if g.UtilPct > maxU {
			maxU = g.UtilPct
		}
	}
	s := fmt.Sprintf("%d 张 (%s) · 最高 %.0f℃ · %.0f%%", len(nd.GPUs), nd.GPUs[0].Name, maxT, maxU)
	if len(nd.GPUXidLines) > 0 {
		s += fmt.Sprintf(" · Xid:%d", len(nd.GPUXidLines))
	}
	return s
}

func buildComputeHealthSection(r *Report, nodes []ComputeNodeHealth) Section {
	s := sec(
		"计算节点硬件与 GPU 健康",
		"已采集",
		"通过控制节点免密 SSH 并发汇总计算节点磁盘分区使用率、只读挂载、NVIDIA GPU 温度/Xid、软 RAID 降级与内核关键报错，统一纳入全局告警。",
		"计算节点", "管理 IP", "综合状态", "最高磁盘 %", "只读挂载", "GPU 状态", "RAID / 内核异常", "告警摘要",
	)
	if len(nodes) == 0 {
		s.State = "不适用"
		s.Note = "未发现远端计算节点（可在 /etc/hosts 或设置中心「自定义集群节点清单」配置）。"
		return s
	}
	anyLimited := false
	anyOK := false
	for _, nd := range nodes {
		if nd.Reachable {
			anyOK = true
		} else {
			anyLimited = true
		}
		diskStr := "—"
		if nd.Reachable && len(nd.Disks) > 0 {
			diskStr = fmt.Sprintf("%.1f%% (%s)", nd.MaxDiskPct, nd.MaxDiskMount)
		}
		roStr := "无"
		if !nd.Reachable {
			roStr = "—"
		} else if len(nd.ROMounts) > 0 {
			roStr = strings.Join(nd.ROMounts, ", ")
		}
		gpuStr := "—"
		if nd.Reachable {
			gpuStr = summarizeComputeNodeGPUs(nd)
		}
		rkStr := "正常"
		if !nd.Reachable {
			rkStr = "—"
		} else if len(nd.RAIDAlerts) > 0 || len(nd.KernelErrs) > 0 {
			var parts []string
			if len(nd.RAIDAlerts) > 0 {
				parts = append(parts, fmt.Sprintf("RAID降级:%d", len(nd.RAIDAlerts)))
			}
			if len(nd.KernelErrs) > 0 {
				parts = append(parts, fmt.Sprintf("内核报错:%d", len(nd.KernelErrs)))
			}
			rkStr = strings.Join(parts, " · ")
		}
		sumStr := nd.Error
		if sumStr == "" {
			if len(nd.Alerts) > 0 {
				sumStr = strings.Join(nd.Alerts, "; ")
			} else if nd.Reachable {
				sumStr = "硬件、磁盘与 GPU 均正常"
			} else {
				sumStr = "—"
			}
		}

		s.Rows = append(s.Rows, Row{
			"计算节点":        nd.NodeName,
			"管理 IP":       nd.IP,
			"综合状态":        nd.Status,
			"最高磁盘 %":      diskStr,
			"只读挂载":        roStr,
			"GPU 状态":      gpuStr,
			"RAID / 内核异常": rkStr,
			"告警摘要":        sumStr,
		})

		if r != nil {
			target := nd.NodeName + " (" + nd.IP + ")"
			if nd.Status == "认证受限" && strings.Contains(nd.Error, "SSH 主机密钥") {
				r.add("高风险", "计算节点", target, nd.Error, "确认该节点近期是否重装系统或更换 SSH 主机密钥；若无变更，请排查管理网络是否存在中间人劫持")
			} else if nd.Status == "认证受限" {
				r.add("采集受限", "计算节点", target, "计算节点免密 SSH 认证受限，无法采集磁盘、RAID 与 GPU 健康", "请配置控制节点到该计算节点的 SSH 免密公钥认证，或在设置中心调整 SSH 用户名/私钥")
			} else if nd.Status == "不可达" {
				r.add("高风险", "计算节点", target, "计算节点不可达："+nd.Error, "检查计算节点电源状态、管理网链路与 SSH 服务")
			} else {
				for _, al := range nd.Alerts {
					lvl := "警告"
					detail := al
					advice := "请登录计算节点排查对应磁盘空间、温度或内核日志"
					if strings.HasPrefix(al, "[高风险]") {
						lvl = "高风险"
						detail = strings.TrimSpace(strings.TrimPrefix(al, "[高风险]"))
						advice = "严重基础设施异常，请立即登录计算节点核查硬件、存储或 GPU 状态"
					} else if strings.HasPrefix(al, "[警告]") {
						detail = strings.TrimSpace(strings.TrimPrefix(al, "[警告]"))
					}
					r.add(lvl, "计算节点", target, detail, advice)
				}
			}
		}
	}
	if anyLimited && !anyOK {
		s.State = "采集受限"
	}
	return s
}

func computeNodesHealthAudit(ctx context.Context, r *Report, probeRows []Row) (Section, []ComputeNodeHealth) {
	nodes := collectComputeNodesHealth(ctx, probeRows)
	return buildComputeHealthSection(r, nodes), nodes
}
