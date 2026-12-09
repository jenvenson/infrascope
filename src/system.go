package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func n(s string) float64 { v, _ := strconv.ParseFloat(s, 64); return v }

func parseOSRelease(content string) map[string]string {
	osr := map[string]string{}
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if ok {
			osr[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return osr
}

func detectOS(readFn func(string) string) (pretty, id, ver string) {
	osr := parseOSRelease(readFn("/etc/os-release"))
	pretty, id, ver = osr["PRETTY_NAME"], osr["ID"], osr["VERSION_ID"]
	if pretty == "" {
		pretty = strings.TrimSpace(osr["NAME"] + " " + ver)
	}
	if pretty != "" && id != "" {
		return pretty, id, ver
	}
	for _, fb := range []struct{ path, id string }{
		{"/etc/kylin-release", "kylin"},
		{"/etc/uos-release", "uos"},
		{"/etc/openEuler-release", "openEuler"},
		{"/etc/loongnix-release", "loongnix"},
		{"/etc/centos-release", "centos"},
		{"/etc/redhat-release", "rhel"},
	} {
		if line := strings.TrimSpace(readFn(fb.path)); line != "" {
			if pretty == "" {
				pretty = line
			}
			if id == "" {
				id = fb.id
			}
			break
		}
	}
	return pretty, id, ver
}

func parseCPUModel(cpuinfo string) string {
	var impl, part, family, sysType string
	for _, l := range strings.Split(cpuinfo, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "model name", "hardware", "processor":
			if v != "" && k != "processor" {
				return v
			}
			if k == "processor" && firstIntToken(v) != v && v != "" {
				return v
			}
		case "cpu implementer":
			if impl == "" {
				impl = strings.ToLower(v)
			}
		case "cpu part":
			if part == "" {
				part = strings.ToLower(v)
			}
		case "cpu family":
			if family == "" && v != "" {
				family = v
			}
		case "system type":
			if sysType == "" && v != "" {
				sysType = v
			}
		}
	}
	if impl == "" && part == "" {
		if family != "" && sysType != "" {
			return sysType + " (" + family + ")"
		}
		if family != "" {
			return family
		}
		return sysType
	}
	implMap := map[string]string{
		"0x48": "HiSilicon 鲲鹏",
		"0x70": "Phytium 飞腾",
		"0x41": "ARM",
		"0x51": "Qualcomm",
		"0x61": "Apple",
	}
	partMap := map[string]string{
		"0x48:0xd01": "HiSilicon Kunpeng-920 (TaiShan v110)",
		"0x48:0xd02": "HiSilicon TaiShan v120",
		"0x70:0x663": "Phytium FTC663 (FT-2000+/S2500)",
		"0x70:0x664": "Phytium FTC664 (S5000C)",
		"0x41:0xd0c": "ARM Neoverse-N1",
		"0x41:0xd49": "ARM Neoverse-N2",
	}
	if full, ok := partMap[impl+":"+part]; ok {
		return full
	}
	if vendor, ok := implMap[impl]; ok {
		if part != "" {
			return vendor + " (" + impl + ":" + part + ")"
		}
		return vendor
	}
	return strings.TrimSpace(impl + ":" + part)
}

func systemInfo() Section {
	s := sec("服务器资产", "已采集", "DMI 信息在 ARM 或虚拟机上可能不可用。", "项目", "值")
	pretty, id, ver := detectOS(read)
	if pretty == "" && id == "" {
		s.State = "采集受限"
	}
	h, _ := os.Hostname()
	kr := kernelRelease()
	cpu := parseCPUModel(read("/proc/cpuinfo"))
	for _, p := range [][2]string{{"主机名", h}, {"操作系统", pretty}, {"发行版 ID", id}, {"版本", ver}, {"架构", arch()}, {"内核", kr}, {"CPU 型号", cpu}, {"可用逻辑 CPU", fmt.Sprint(runtime.NumCPU())}, {"厂商", read("/sys/class/dmi/id/sys_vendor")}, {"型号", read("/sys/class/dmi/id/product_name")}, {"BIOS", read("/sys/class/dmi/id/bios_version")}, {"运行秒数", strings.Split(read("/proc/uptime"), " ")[0]}} {
		v := p[1]
		if v == "" {
			v = "未知"
		}
		s.Rows = append(s.Rows, Row{"项目": p[0], "值": v})
	}
	if nodes := collectComputeNodeAssets(read("/etc/hosts"), h); len(nodes) > 0 {
		var remote []string
		for _, nd := range nodes {
			if nd.IsLocal {
				continue
			}
			remote = append(remote, fmt.Sprintf("%s (%s · %s)", nd.Name, nd.IP, nd.Role))
		}
		if len(remote) > 0 {
			s.Rows = append(s.Rows, Row{"项目": "集群计算节点", "值": fmt.Sprintf("%d 台：%s", len(remote), strings.Join(remote, "；"))})
		}
	}
	return s
}
func arch() string {
	if runtime.GOARCH == "amd64" {
		return "x86_64"
	}
	if runtime.GOARCH == "arm64" {
		return "aarch64"
	}
	if runtime.GOARCH == "loong64" {
		return "loongarch64"
	}
	return runtime.GOARCH
}

type PCI struct{ Addr, Vendor, Device, SubVendor, Class, Driver string }

func pci() []PCI {
	out := []PCI{}
	for _, p := range glob("/sys/bus/pci/devices/*") {
		d, _ := os.Readlink(p + "/driver")
		if d != "" {
			d = filepath.Base(d)
		}
		out = append(out, PCI{filepath.Base(p), read(p + "/vendor"), read(p + "/device"), read(p + "/subsystem_vendor"), read(p + "/class"), d})
	}
	return out
}
func pciInventory() Section {
	s := sec("PCI 设备", "已采集", "PCI ID 保留原始值；不依赖 lspci。", "地址", "厂商 ID", "设备 ID", "子系统厂商", "类别", "驱动")
	for _, p := range pci() {
		if !strings.HasPrefix(p.Class, "0x01") && !strings.HasPrefix(p.Class, "0x02") && !strings.HasPrefix(p.Class, "0x03") && !strings.HasPrefix(p.Class, "0x12") {
			continue
		}
		s.Rows = append(s.Rows, Row{"地址": p.Addr, "厂商 ID": p.Vendor, "设备 ID": p.Device, "子系统厂商": p.SubVendor, "类别": p.Class, "驱动": p.Driver})
	}
	if _, e := os.ReadDir("/sys/bus/pci/devices"); e != nil {
		s.State = "采集受限"
	}
	return s
}

type procSnap struct {
	comm  string
	ticks uint64
}

type counters struct {
	cpu       []float64
	disk, net map[string][]float64
	procs     map[int]procSnap
	ts        time.Time
}

func parseProcStatLine(raw string) (comm string, ticks uint64, ok bool) {
	l := strings.TrimSpace(raw)
	open := strings.IndexByte(l, '(')
	closeIdx := strings.LastIndexByte(l, ')')
	if open < 0 || closeIdx <= open || closeIdx+2 >= len(l) {
		return "", 0, false
	}
	comm = l[open+1 : closeIdx]
	fields := strings.Fields(l[closeIdx+2:])
	// After ") ", field[0] is state (field 3), field[11] is utime (field 14), field[12] is stime (field 15).
	if len(fields) < 13 {
		return "", 0, false
	}
	ut, e1 := strconv.ParseUint(fields[11], 10, 64)
	st, e2 := strconv.ParseUint(fields[12], 10, 64)
	if e1 != nil || e2 != nil {
		return "", 0, false
	}
	return comm, ut + st, true
}

func parseProcStatusRSS(raw string) (uid string, rssKB uint64) {
	for _, l := range strings.Split(raw, "\n") {
		if strings.HasPrefix(l, "Uid:") {
			f := strings.Fields(l)
			if len(f) >= 2 {
				uid = f[1]
			}
		} else if strings.HasPrefix(l, "VmRSS:") {
			f := strings.Fields(l)
			if len(f) >= 2 {
				rssKB, _ = strconv.ParseUint(f[1], 10, 64)
			}
		}
	}
	return uid, rssKB
}

func loadPasswdUIDMap(raw string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(raw, "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		parts := strings.Split(l, ":")
		if len(parts) >= 3 && parts[2] != "" {
			m[parts[2]] = parts[0]
		}
	}
	return m
}

func snapshotProcs(procRoot string) map[int]procSnap {
	out := map[int]procSnap{}
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return out
	}
	for _, ent := range ents {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(procRoot, ent.Name(), "stat"))
		if err != nil {
			continue
		}
		if comm, ticks, ok := parseProcStatLine(string(b)); ok {
			out[pid] = procSnap{comm: comm, ticks: ticks}
		}
	}
	return out
}

func collectTopProcs(procRoot string, a, b map[int]procSnap, totalCPUTicks, memTotalKB float64) (topCPU, topMem []Row) {
	if len(b) == 0 {
		return []Row{}, []Row{}
	}
	uidMap := loadPasswdUIDMap(read("/etc/passwd"))
	type procRec struct {
		pid    int
		comm   string
		user   string
		cpuPct float64
		rssKB  uint64
		memPct float64
		cmd    string
	}
	list := make([]procRec, 0, len(b))
	for pid, cur := range b {
		prev, hasPrev := a[pid]
		var cpuPct float64
		if hasPrev && totalCPUTicks > 0 && cur.ticks >= prev.ticks {
			cpuPct = float64(cur.ticks-prev.ticks) * 100.0 / totalCPUTicks
			if cpuPct > 100.0 {
				cpuPct = 100.0
			}
		}
		uid, rssKB := parseProcStatusRSS(read(filepath.Join(procRoot, strconv.Itoa(pid), "status")))
		if rssKB == 0 && cpuPct < 0.05 {
			continue
		}
		user := uid
		if uname, ok := uidMap[uid]; ok && uname != "" {
			user = uname
		}
		if user == "" {
			user = "—"
		}
		var memPct float64
		if memTotalKB > 0 && rssKB > 0 {
			memPct = float64(rssKB) * 100.0 / memTotalKB
		}
		cmdRaw, _ := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
		cmd := strings.TrimSpace(strings.ReplaceAll(string(cmdRaw), "\x00", " "))
		if cmd == "" {
			cmd = "[" + cur.comm + "]"
		}
		if len(cmd) > 120 {
			cmd = cmd[:119] + "…"
		}
		list = append(list, procRec{
			pid:    pid,
			comm:   cur.comm,
			user:   user,
			cpuPct: cpuPct,
			rssKB:  rssKB,
			memPct: memPct,
			cmd:    cmd,
		})
	}
	toRow := func(p procRec) Row {
		return Row{
			"PID":    strconv.Itoa(p.pid),
			"进程":     p.comm,
			"用户":     p.user,
			"CPU %":  fmt.Sprintf("%.1f", p.cpuPct),
			"内存 MiB": fmt.Sprintf("%.1f", float64(p.rssKB)/1024.0),
			"内存 %":   fmt.Sprintf("%.1f", p.memPct),
			"命令":     p.cmd,
		}
	}

	byCPU := append([]procRec(nil), list...)
	sort.Slice(byCPU, func(i, j int) bool {
		if byCPU[i].cpuPct != byCPU[j].cpuPct {
			return byCPU[i].cpuPct > byCPU[j].cpuPct
		}
		return byCPU[i].rssKB > byCPU[j].rssKB
	})
	topCPU = make([]Row, 0, 10)
	for i := 0; i < len(byCPU) && i < 10; i++ {
		topCPU = append(topCPU, toRow(byCPU[i]))
	}

	byMem := append([]procRec(nil), list...)
	sort.Slice(byMem, func(i, j int) bool {
		if byMem[i].rssKB != byMem[j].rssKB {
			return byMem[i].rssKB > byMem[j].rssKB
		}
		return byMem[i].cpuPct > byMem[j].cpuPct
	})
	topMem = make([]Row, 0, 10)
	for i := 0; i < len(byMem) && i < 10; i++ {
		topMem = append(topMem, toRow(byMem[i]))
	}
	return topCPU, topMem
}

func snapshot() counters {
	c := counters{disk: map[string][]float64{}, net: map[string][]float64{}, procs: snapshotProcs("/proc"), ts: time.Now()}
	for _, l := range strings.Split(read("/proc/stat"), "\n") {
		f := strings.Fields(l)
		if len(f) > 5 && f[0] == "cpu" {
			for _, x := range f[1:] {
				c.cpu = append(c.cpu, n(x))
			}
			break
		}
	}
	for _, l := range strings.Split(read("/proc/diskstats"), "\n") {
		f := strings.Fields(l)
		if len(f) < 14 {
			continue
		}
		if strings.HasPrefix(f[2], "loop") || strings.HasPrefix(f[2], "ram") || strings.HasPrefix(f[2], "sr") {
			continue
		}
		if _, e := os.Stat("/sys/block/" + f[2]); e != nil {
			continue
		}
		c.disk[f[2]] = []float64{n(f[3]), n(f[5]), n(f[7]), n(f[9]), n(f[6]), n(f[10]), n(f[12]), n(f[13])}
	}
	for _, l := range strings.Split(read("/proc/net/dev"), "\n") {
		k, v, ok := strings.Cut(l, ":")
		f := strings.Fields(v)
		if ok && len(f) >= 16 {
			c.net[strings.TrimSpace(k)] = []float64{n(f[0]), n(f[8]), n(f[2]), n(f[3]), n(f[10]), n(f[11])}
		}
	}
	return c
}

type DiskMountMetric struct {
	Path       string  `json:"path"`
	MountPoint string  `json:"mount_point"`
	Device     string  `json:"device"`
	FS         string  `json:"fs"`
	TotalGiB   float64 `json:"total_gib"`
	UsedGiB    float64 `json:"used_gib"`
	FreeGiB    float64 `json:"free_gib"`
	UsedPct    float64 `json:"used_pct"`
	Exists     bool    `json:"exists"`
	SameAsRoot bool    `json:"same_as_root,omitempty"`
}

type Metrics struct {
	CPU        *float64          `json:"cpu"`
	IOWait     *float64          `json:"iowait"`
	Memory     *float64          `json:"memory"`
	MemTotal   float64           `json:"mem_total_gib"`
	Load       string            `json:"load"`
	Swap       string            `json:"swap"`
	Disk       []Row             `json:"disk"`
	DiskMounts []DiskMountMetric `json:"disk_mounts,omitempty"`
	Net        []Row             `json:"net"`
	TopCPU     []Row             `json:"top_cpu,omitempty"`
	TopMem     []Row             `json:"top_mem,omitempty"`
	Time       string            `json:"time"`
}

func collectKeyDiskMounts(paths []string, ms []MI, statFn func(string) bool, usageFn func(string) (float64, float64, uint64, uint64, bool)) []DiskMountMetric {
	if statFn == nil {
		statFn = func(p string) bool { _, e := os.Stat(p); return e == nil }
	}
	if usageFn == nil {
		usageFn = fsUsage
	}
	rootM, hasRoot := best("/", ms)
	out := make([]DiskMountMetric, 0, len(paths))
	for _, p := range paths {
		dm := DiskMountMetric{Path: p}
		if !statFn(p) {
			out = append(out, dm)
			continue
		}
		dm.Exists = true
		if m, ok := best(p, ms); ok {
			dm.MountPoint = m.Point
			dm.Device = m.Source
			dm.FS = m.FS
			if p != "/" && hasRoot && m.Point == rootM.Point {
				dm.SameAsRoot = true
			}
		}
		if totalGiB, usedPct, _, _, ok := usageFn(p); ok && totalGiB > 0 {
			usedGiB := totalGiB * usedPct / 100.0
			freeGiB := totalGiB - usedGiB
			if freeGiB < 0 {
				freeGiB = 0
			}
			dm.TotalGiB = totalGiB
			dm.UsedPct = usedPct
			dm.UsedGiB = usedGiB
			dm.FreeGiB = freeGiB
		}
		out = append(out, dm)
	}
	return out
}

func resolveKeyDiskMountPaths(cfgMounts []string, mounts []MI, statFn func(string) bool, usageFn func(string) (float64, float64, uint64, uint64, bool)) []string {
	if statFn == nil {
		statFn = func(p string) bool { _, e := os.Stat(p); return e == nil }
	}
	if usageFn == nil {
		usageFn = fsUsage
	}
	if len(cfgMounts) > 0 {
		seen := map[string]bool{}
		var out []string
		for _, p := range cfgMounts {
			p = strings.TrimSpace(p)
			if p == "" || !strings.HasPrefix(p, "/") || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
		if len(out) > 0 {
			return out
		}
	}

	out := []string{"/"}

	skipFS := map[string]bool{
		"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "tmpfs": true,
		"cgroup": true, "cgroup2": true, "pstore": true, "securityfs": true,
		"debugfs": true, "tracefs": true, "configfs": true, "fusectl": true,
		"mqueue": true, "hugetlbfs": true, "autofs": true, "overlay": true,
		"squashfs": true, "ramfs": true, "nsfs": true, "efivarfs": true,
		"rpc_pipefs": true, "bpf": true, "binfmt_misc": true, "fuse.lxcfs": true,
		"iso9660": true,
	}
	skipPrefixes := []string{"/dev/", "/proc/", "/sys/", "/run/", "/snap/", "/var/lib/docker/overlay", "/var/lib/containerd/"}

	bestMount := ""
	bestGiB := 0.0
	seenPoint := map[string]bool{"/": true}
	for _, m := range mounts {
		pt := strings.TrimSpace(m.Point)
		if pt == "" || seenPoint[pt] || pt == "/boot" || pt == "/boot/efi" {
			continue
		}
		if skipFS[strings.ToLower(strings.TrimSpace(m.FS))] {
			continue
		}
		skip := false
		for _, pfx := range skipPrefixes {
			if strings.HasPrefix(pt, pfx) {
				skip = true
				break
			}
		}
		if skip || !statFn(pt) {
			continue
		}
		seenPoint[pt] = true
		totalGiB, _, _, _, ok := usageFn(pt)
		if ok && totalGiB > bestGiB {
			bestGiB = totalGiB
			bestMount = pt
		}
	}
	if bestMount != "" {
		out = append(out, bestMount)
	}
	return out
}

func ptr(v float64) *float64 { return &v }
func f(v float64) string     { return fmt.Sprintf("%.2f", v) }
func sampleMetrics(ctx context.Context) Metrics {
	a := snapshot()
	select {
	case <-ctx.Done():
		return Metrics{}
	case <-time.After(750 * time.Millisecond):
	}
	b := snapshot()
	m := Metrics{Disk: []Row{}, Net: []Row{}, TopCPU: []Row{}, TopMem: []Row{}, Time: formatRFC3339CST(b.ts), Load: read("/proc/loadavg")}
	ms := parseMounts(read("/proc/self/mountinfo"))
	envCfg := loadEnvironmentConfig()
	keyPaths := resolveKeyDiskMountPaths(envCfg.KeyDiskMounts, ms, nil, fsUsage)
	m.DiskMounts = collectKeyDiskMounts(keyPaths, ms, nil, fsUsage)
	dt := b.ts.Sub(a.ts).Seconds()
	total := 0.0
	if len(a.cpu) >= 8 && len(b.cpu) >= 8 {
		for i := 0; i < 8; i++ {
			total += b.cpu[i] - a.cpu[i]
		}
		if total > 0 {
			idle := b.cpu[3] - a.cpu[3]
			io := b.cpu[4] - a.cpu[4]
			m.CPU = ptr(100 * (total - idle - io) / total)
			m.IOWait = ptr(100 * io / total)
		}
	}
	mem := map[string]float64{}
	for _, l := range strings.Split(read("/proc/meminfo"), "\n") {
		x := strings.Fields(l)
		if len(x) > 1 {
			mem[strings.TrimSuffix(x[0], ":")] = n(x[1])
		}
	}
	if t := mem["MemTotal"]; t > 0 {
		m.MemTotal = t / 1048576
		if v, ok := mem["MemAvailable"]; ok {
			m.Memory = ptr((t - v) * 100 / t)
		}
	}
	m.TopCPU, m.TopMem = collectTopProcs("/proc", a.procs, b.procs, total, mem["MemTotal"])
	m.Swap = f((mem["SwapTotal"]-mem["SwapFree"])/1048576) + " / " + f(mem["SwapTotal"]/1048576) + " GiB"
	for k, x := range b.disk {
		y, ok := a.disk[k]
		if !ok || dt <= 0 {
			continue
		}
		d := func(i int) float64 {
			v := x[i] - y[i]
			if v < 0 {
				return 0
			}
			return v
		}
		ops := d(0) + d(2)
		await := "—"
		if ops > 0 {
			await = f((d(4) + d(5)) / ops)
		}
		m.Disk = append(m.Disk, Row{"设备": k, "IOPS": f(ops / dt), "读 MiB/s": f(d(1) * 512 / dt / 1048576), "写 MiB/s": f(d(3) * 512 / dt / 1048576), "平均延迟 ms": await, "忙碌 %": f(d(6) / dt / 10), "平均队列": f(d(7) / dt / 1000)})
	}
	for k, x := range b.net {
		y, ok := a.net[k]
		if !ok || dt <= 0 {
			continue
		}
		rx := x[0] - y[0]
		if rx < 0 {
			rx = 0
		}
		tx := x[1] - y[1]
		if tx < 0 {
			tx = 0
		}
		m.Net = append(m.Net, Row{"接口": k, "接收 MiB/s": f(rx / dt / 1048576), "发送 MiB/s": f(tx / dt / 1048576), "接收错误/丢包": fmt.Sprintf("%.0f / %.0f", x[2], x[3]), "发送错误/丢包": fmt.Sprintf("%.0f / %.0f", x[4], x[5])})
	}
	return m
}
func metricsSection(m Metrics) Section {
	s := sec("性能快照", "已采集", "短时差分采样，不代表历史趋势；磁盘和网络明细见相应模块。", "指标", "值")
	pv := func(v *float64) string {
		if v == nil {
			return "未知"
		}
		return f(*v) + "%"
	}
	s.Rows = []Row{{"指标": "CPU 使用率", "值": pv(m.CPU)}, {"指标": "IOWait", "值": pv(m.IOWait)}, {"指标": "内存使用率", "值": pv(m.Memory)}, {"指标": "内存总量 GiB", "值": f(m.MemTotal)}, {"指标": "负载", "值": m.Load}, {"指标": "Swap", "值": m.Swap}}
	for _, x := range m.Disk {
		s.Rows = append(s.Rows, Row{"指标": "磁盘 " + x["设备"], "值": x["IOPS"] + " IOPS；读 " + x["读 MiB/s"] + " MiB/s；写 " + x["写 MiB/s"] + " MiB/s；延迟 " + x["平均延迟 ms"] + " ms"})
	}
	for _, x := range m.Net {
		s.Rows = append(s.Rows, Row{"指标": "网络 " + x["接口"], "值": "RX " + x["接收 MiB/s"] + " MiB/s；TX " + x["发送 MiB/s"] + " MiB/s"})
	}
	return s
}
func networkAudit(r *Report) Section {
	s := sec("网络与集群", "已采集", "本机接口、MTU、链路及 hosts/路由；不主动扫描交换机。", "接口", "IP / 信息", "MTU", "链路", "类型")
	ifs, e := net.Interfaces()
	if e != nil {
		s.State = "采集受限"
	}
	for _, i := range ifs {
		a, _ := i.Addrs()
		arr := []string{}
		for _, x := range a {
			arr = append(arr, x.String())
		}
		p := "/sys/class/net/" + i.Name
		kind := "普通"
		if _, e := os.Stat(p + "/bridge"); e == nil {
			kind = "Bridge"
		}
		if v := read(p + "/device/sriov_totalvfs"); v != "" {
			kind += " / SR-IOV VF=" + read(p+"/device/sriov_numvfs") + "/" + v
		}
		if v := read(p + "/bonding/mode"); v != "" {
			kind += " / Bond " + v
		}
		s.Rows = append(s.Rows, Row{"接口": i.Name, "IP / 信息": strings.Join(arr, ", "), "MTU": fmt.Sprint(i.MTU), "链路": read(p + "/operstate"), "类型": kind})
	}
	for _, l := range strings.Split(read("/etc/hosts"), "\n") {
		l = strings.TrimSpace(strings.SplitN(l, "#", 2)[0])
		if l != "" {
			s.Rows = append(s.Rows, Row{"接口": "hosts", "IP / 信息": l, "类型": "静态记录"})
		}
	}
	for _, l := range strings.Split(read("/proc/net/route"), "\n") {
		if l != "" {
			s.Rows = append(s.Rows, Row{"接口": "IPv4 路由", "IP / 信息": l, "类型": "内核原始记录"})
		}
	}
	return s
}

type HostNode struct {
	IP   string
	Name string
}

func parseHostNodes(content string) []HostNode {
	out := []HostNode{}
	idxByIP := map[string]int{}
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ipStr := fields[0]
		ip := net.ParseIP(ipStr)
		if ip == nil || ipStr == "127.0.0.1" || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		canonical := ip.String()
		names := strings.Join(fields[1:], ", ")
		if i, ok := idxByIP[canonical]; ok {
			existing := strings.Split(out[i].Name, ", ")
			seen := map[string]bool{}
			for _, n := range existing {
				seen[n] = true
			}
			for _, n := range fields[1:] {
				if !seen[n] {
					seen[n] = true
					existing = append(existing, n)
				}
			}
			out[i].Name = strings.Join(existing, ", ")
			continue
		}
		idxByIP[canonical] = len(out)
		out = append(out, HostNode{IP: canonical, Name: names})
	}
	return out
}

var (
	pingLossRe = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)%\s+packet\s+loss`)
	pingAvgRe  = regexp.MustCompile(`(?i)min/avg/max(?:/\w+)?\s*=\s*[\d.]+/([\d.]+)/`)
	pingOneRe  = regexp.MustCompile(`(?i)time=([\d.]+)\s*ms`)
)

func parsePingOutput(out string) (lossPct float64, rttMs string, ok bool) {
	m := pingLossRe.FindStringSubmatch(out)
	if len(m) < 2 {
		return 100, "", false
	}
	loss, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 100, "", false
	}
	if rm := pingAvgRe.FindStringSubmatch(out); len(rm) >= 2 {
		rttMs = rm[1] + " ms"
	} else if rm := pingOneRe.FindStringSubmatch(out); len(rm) >= 2 {
		rttMs = rm[1] + " ms"
	}
	return loss, rttMs, true
}

func probeSSH(ctx context.Context, ip string, port int) (status, detail string, ok bool) {
	start := time.Now()
	d := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	elapsed := fmt.Sprintf("%.1f ms", float64(time.Since(start).Microseconds())/1000)
	if err != nil {
		if ne, isNet := err.(net.Error); (isNet && ne.Timeout()) || ctx.Err() != nil {
			return "不可达（超时）", err.Error(), false
		}
		if strings.Contains(err.Error(), "refused") {
			return "不可达（拒绝连接）", err.Error(), false
		}
		return "不可达", err.Error(), false
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	buf := make([]byte, 128)
	nRead, _ := conn.Read(buf)
	if nRead > 0 {
		banner := strings.TrimSpace(strings.SplitN(string(buf[:nRead]), "\n", 2)[0])
		if strings.HasPrefix(banner, "SSH-") {
			return "正常（" + elapsed + "）", banner, true
		}
	}
	return "端口开放（" + elapsed + "）", "TCP " + strconv.Itoa(port) + " 可连", true
}

func clusterProbeAudit(ctx context.Context, r *Report) Section {
	s := sec("节点网络监控", "已采集", "基于 /etc/hosts 与环境自定义节点列表（已过滤 127.0.0.1 及回环/多播地址）执行只读 Ping 与 SSH 端口探测。", "节点名称", "IP 地址", "Ping 状态", "丢包 / 延迟", "SSH (22)", "综合状态")
	env := loadEnvironmentConfig()
	nodes := effectiveHostNodes(read("/etc/hosts"), env)
	if len(nodes) == 0 {
		s.State = "不适用"
		s.Note = "未在 /etc/hosts 或设置中心自定义节点中发现非回环节点记录。"
		return s
	}
	sshPortByHost := map[string]int{}
	defaultPort := env.ClusterSSHPort
	if defaultPort <= 0 || defaultPort > 65535 {
		defaultPort = 22
	}
	for _, cn := range env.CustomNodes {
		if cn.SSHPort > 0 && cn.SSHPort <= 65535 {
			sshPortByHost[cn.Host] = cn.SSHPort
		}
	}
	if len(nodes) > 128 {
		s.Note += fmt.Sprintf("（共 %d 个节点，仅探测前 128 个）", len(nodes))
		nodes = nodes[:128]
	}
	pingPath, _ := toolPath("ping")
	hasPing := pingPath != ""

	type result struct {
		row     Row
		level   string
		detail  string
		advice  string
		limited bool
	}
	results := make([]result, len(nodes))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup

	for i, node := range nodes {
		wg.Add(1)
		go func(idx int, nd HostNode) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = result{
					row:     Row{"节点名称": nd.Name, "IP 地址": nd.IP, "Ping 状态": "采集受限", "丢包 / 延迟": "—", "SSH (22)": "采集受限", "综合状态": "采集受限"},
					limited: true,
				}
				return
			}

			pingState := "采集受限"
			lossRTT := "缺少 ping 工具"
			pingOK := false
			pingPartial := false
			pingLimited := !hasPing

			if hasPing {
				args := []string{"-n", "-c", "2", "-W", "1", nd.IP}
				if ip := net.ParseIP(nd.IP); ip != nil && ip.To4() == nil {
					args = []string{"-6", "-n", "-c", "2", "-W", "1", nd.IP}
				}
				b, err := runTool(ctx, "ping", args...)
				outStr := string(b)
				if loss, rtt, ok := parsePingOutput(outStr); ok {
					lossStr := fmt.Sprintf("%.0f%%", loss)
					if rtt != "" {
						lossRTT = lossStr + " / " + rtt
					} else {
						lossRTT = lossStr + " / —"
					}
					switch {
					case loss == 0:
						pingState = "正常"
						pingOK = true
					case loss < 100:
						pingState = "部分丢包"
						pingPartial = true
					default:
						pingState = "不通"
					}
				} else if err != nil && strings.Contains(outStr+err.Error(), "Operation not permitted") {
					pingState = "采集受限"
					lossRTT = "ICMP 权限受限"
					pingLimited = true
				} else {
					pingState = "不通"
					lossRTT = "100% / —"
				}
			}

			probePort := defaultPort
			if p, ok := sshPortByHost[nd.IP]; ok && p > 0 {
				probePort = p
			}
			sshState, _, sshOK := probeSSH(ctx, nd.IP, probePort)

			overall := "正常"
			res := result{}
			switch {
			case !pingLimited && !pingOK && !pingPartial:
				overall = "异常"
				res.level = "高风险"
				res.detail = fmt.Sprintf("节点 %s (%s) Ping 不通（%s），SSH：%s", nd.Name, nd.IP, lossRTT, sshState)
				res.advice = "检查节点物理链路、网卡状态、路由表及防火墙 ICMP 策略"
			case pingPartial:
				overall = "警告"
				res.level = "警告"
				res.detail = fmt.Sprintf("节点 %s (%s) Ping 存在丢包（%s），SSH：%s", nd.Name, nd.IP, lossRTT, sshState)
				res.advice = "核查交换机端口误码、链路拥塞或 MTU 不匹配"
			case pingLimited && !sshOK:
				overall = "警告"
				res.level = "警告"
				res.detail = fmt.Sprintf("节点 %s (%s) SSH 22 端口%s（Ping 工具不可用）", nd.Name, nd.IP, sshState)
				res.advice = "确认 sshd 服务状态、监听地址及防火墙规则"
			case pingLimited && sshOK:
				overall = "采集受限"
				res.limited = true
			case !sshOK:
				overall = "警告"
				res.level = "警告"
				res.detail = fmt.Sprintf("节点 %s (%s) Ping 正常但 SSH 22 端口%s", nd.Name, nd.IP, sshState)
				res.advice = "核查目标节点 sshd 服务是否启动、监听地址与安全组/防火墙策略"
			}

			res.row = Row{
				"节点名称":     nd.Name,
				"IP 地址":    nd.IP,
				"Ping 状态":  pingState,
				"丢包 / 延迟":  lossRTT,
				"SSH (22)": sshState,
				"综合状态":     overall,
			}
			results[idx] = res
		}(i, node)
	}
	wg.Wait()

	anyLimited := false
	for i, res := range results {
		s.Rows = append(s.Rows, res.row)
		if res.level != "" {
			r.add(res.level, "网络", nodes[i].Name+" ("+nodes[i].IP+")", res.detail, res.advice)
		}
		if res.limited {
			anyLimited = true
		}
	}
	if anyLimited && !hasPing {
		s.State = "采集受限"
		r.add("采集受限", "网络", "ping", "未发现可用的 ping 工具或权限受限，仅完成 SSH 端口探测", "确认宿主机 /usr/bin/ping 权限")
	}
	return s
}

type ComputeNodeMetrics struct {
	Name        string  `json:"name"`
	IP          string  `json:"ip"`
	Reachable   bool    `json:"reachable"`
	Status      string  `json:"status"`
	Error       string  `json:"error,omitempty"`
	Uptime      string  `json:"uptime,omitempty"`
	Load1       float64 `json:"load1"`
	Load5       float64 `json:"load5"`
	Load15      float64 `json:"load15"`
	CPUCores    int     `json:"cpu_cores"`
	MemTotalGiB float64 `json:"mem_total_gib"`
	MemUsedPct  float64 `json:"mem_used_pct"`
	RootDiskPct float64 `json:"root_disk_pct"`
	SwapUsedPct float64 `json:"swap_used_pct"`
	CollectedAt string  `json:"collected_at"`
}

func formatUptimeSec(sec float64) string {
	if sec <= 0 {
		return ""
	}
	tot := int64(sec)
	days := tot / 86400
	hours := (tot % 86400) / 3600
	mins := (tot % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func parseRemoteNodeSnapshot(raw string, m *ComputeNodeMetrics) {
	secName := ""
	var memTotalKB, memAvailKB, memFreeKB, buffersKB, cachedKB, swapTotalKB, swapFreeKB uint64
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		if strings.HasPrefix(l, "===") && strings.HasSuffix(l, "===") {
			secName = strings.Trim(l, "=")
			continue
		}
		switch secName {
		case "LOAD":
			f := strings.Fields(l)
			if len(f) >= 3 {
				m.Load1, _ = strconv.ParseFloat(f[0], 64)
				m.Load5, _ = strconv.ParseFloat(f[1], 64)
				m.Load15, _ = strconv.ParseFloat(f[2], 64)
			}
		case "NPROC":
			if v, err := strconv.Atoi(l); err == nil && v > 0 {
				m.CPUCores = v
			}
		case "MEM":
			k, v, ok := strings.Cut(l, ":")
			if !ok {
				continue
			}
			vf := strings.Fields(strings.TrimSpace(v))
			if len(vf) == 0 {
				continue
			}
			kb, _ := strconv.ParseUint(vf[0], 10, 64)
			switch strings.TrimSpace(k) {
			case "MemTotal":
				memTotalKB = kb
			case "MemAvailable":
				memAvailKB = kb
			case "MemFree":
				memFreeKB = kb
			case "Buffers":
				buffersKB = kb
			case "Cached":
				cachedKB = kb
			case "SwapTotal":
				swapTotalKB = kb
			case "SwapFree":
				swapFreeKB = kb
			}
		case "DF":
			f := strings.Fields(l)
			if len(f) >= 5 && strings.HasSuffix(f[4], "%") {
				if p, err := strconv.ParseFloat(strings.TrimSuffix(f[4], "%"), 64); err == nil {
					m.RootDiskPct = p
				}
			}
		case "UPTIME":
			f := strings.Fields(l)
			if len(f) >= 1 {
				if s, err := strconv.ParseFloat(f[0], 64); err == nil {
					m.Uptime = formatUptimeSec(s)
				}
			}
		}
	}

	if memTotalKB > 0 {
		m.MemTotalGiB = float64(memTotalKB) / (1024 * 1024)
		avail := memAvailKB
		if avail == 0 {
			avail = memFreeKB + buffersKB + cachedKB
		}
		if avail > memTotalKB {
			avail = memTotalKB
		}
		m.MemUsedPct = float64(memTotalKB-avail) * 100.0 / float64(memTotalKB)
	}
	if swapTotalKB > 0 && swapFreeKB <= swapTotalKB {
		m.SwapUsedPct = float64(swapTotalKB-swapFreeKB) * 100.0 / float64(swapTotalKB)
	}

	th := loadAlertThresholds()
	m.Status = "正常"
	var warns []string
	crit := false
	if m.RootDiskPct >= 95.0 {
		crit = true
		warns = append(warns, fmt.Sprintf("根分区 %.0f%%", m.RootDiskPct))
	} else if m.RootDiskPct >= th.DiskUsedWarn {
		warns = append(warns, fmt.Sprintf("根分区 %.0f%%", m.RootDiskPct))
	}
	if m.MemUsedPct >= 95.0 {
		crit = true
		warns = append(warns, fmt.Sprintf("内存 %.1f%%", m.MemUsedPct))
	} else if m.MemUsedPct >= 88.0 {
		warns = append(warns, fmt.Sprintf("内存 %.1f%%", m.MemUsedPct))
	}
	if m.CPUCores > 0 && m.Load1 >= float64(m.CPUCores)*2.0 {
		crit = true
		warns = append(warns, fmt.Sprintf("Load1 %.2f >= %d核×2", m.Load1, m.CPUCores))
	} else if m.CPUCores > 0 && m.Load1 >= float64(m.CPUCores) {
		warns = append(warns, fmt.Sprintf("Load1 %.2f 偏高", m.Load1))
	}
	if crit {
		m.Status = "异常"
		m.Error = strings.Join(warns, " · ")
	} else if len(warns) > 0 {
		m.Status = "警告"
		m.Error = strings.Join(warns, " · ")
	}
}

type RemoteSSHOpts struct {
	User         string
	Port         int
	IdentityFile string
}

func runRemoteSSHProbeWithOpts(ctx context.Context, sshBin, host string, opts RemoteSSHOpts, remoteScript string, timeout time.Duration) (txt, errStatus, errDetail string, ok bool) {
	host = strings.TrimSpace(host)
	if host == "" || strings.HasPrefix(host, "-") || hasUnsafeShellOrCtrl(host, true) {
		return "", "不可达", "无效的远端主机地址", false
	}
	target := host
	u := strings.TrimSpace(opts.User)
	if u != "" && !strings.Contains(host, "@") {
		if strings.HasPrefix(u, "-") || hasUnsafeShellOrCtrl(u, true) {
			return "", "认证受限", "无效的 SSH 用户名配置", false
		}
		target = u + "@" + host
	}
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=3",
		"-o", "LogLevel=ERROR",
	}
	args = append(args, sshHostKeyArgs()...)
	if opts.Port > 0 && opts.Port != 22 && opts.Port <= 65535 {
		args = append(args, "-p", strconv.Itoa(opts.Port))
	}
	kp := strings.TrimSpace(opts.IdentityFile)
	if kp != "" && !strings.HasPrefix(kp, "-") && !hasUnsafeShellOrCtrl(kp, false) {
		args = append(args, "-i", kp)
	}
	args = append(args, target, remoteScript)

	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(subCtx, sshBin, args...)
	b, runErr := cmd.CombinedOutput()
	txt = string(b)
	if runErr != nil {
		low := strings.ToLower(txt + " " + runErr.Error())
		if isSSHHostKeyFailure(low) {
			hk := host
			if i := strings.LastIndex(hk, "@"); i >= 0 {
				hk = hk[i+1:]
			}
			return "", "认证受限", sshHostKeyFailureDetail(hk, opts.Port), false
		}
		if strings.Contains(low, "permission denied") || strings.Contains(low, "publickey") || strings.Contains(low, "authentication") {
			return "", "认证受限", "未配置免密 SSH 公钥认证", false
		}
		return "", "不可达", clipRunes(strings.TrimSpace(txt+" "+runErr.Error()), 100), false
	}
	return txt, "", "", true
}

func runRemoteSSHProbe(ctx context.Context, sshBin, ip, remoteScript string, timeout time.Duration) (txt, errStatus, errDetail string, ok bool) {
	return runRemoteSSHProbeWithOpts(ctx, sshBin, ip, RemoteSSHOpts{}, remoteScript, timeout)
}

func effectiveHostNodes(hostsRaw string, env EnvironmentConfig) []HostNode {
	var nodes []HostNode
	seenIP := map[string]bool{}
	if env.includeEtcHostsEnabled() {
		for _, hn := range parseHostNodes(hostsRaw) {
			if !seenIP[hn.IP] {
				seenIP[hn.IP] = true
			}
			nodes = append(nodes, hn)
		}
	}
	for _, cn := range env.CustomNodes {
		h := strings.TrimSpace(cn.Host)
		if h == "" || seenIP[h] {
			continue
		}
		seenIP[h] = true
		nm := strings.TrimSpace(cn.Name)
		if nm == "" {
			nm = h
		}
		nodes = append(nodes, HostNode{IP: h, Name: nm})
	}
	return nodes
}

func collectClusterNodesMetrics(ctx context.Context) []ComputeNodeMetrics {
	env := normalizeEnvironmentConfig(loadEnvironmentConfig())
	nodes := effectiveHostNodes(read("/etc/hosts"), env)
	if len(nodes) == 0 {
		return []ComputeNodeMetrics{}
	}
	sshBin, err := exec.LookPath("ssh")
	hasSSH := err == nil && sshBin != ""
	customOpts := map[string]RemoteSSHOpts{}
	baseOpts := RemoteSSHOpts{User: env.ClusterSSHUser, Port: env.ClusterSSHPort, IdentityFile: env.ClusterSSHKeyPath}
	for _, cn := range env.CustomNodes {
		o := baseOpts
		if cn.SSHUser != "" {
			o.User = cn.SSHUser
		}
		if cn.SSHPort > 0 {
			o.Port = cn.SSHPort
		}
		customOpts[cn.Host] = o
	}

	const remoteScript = `echo ===LOAD===; cat /proc/loadavg 2>/dev/null; echo ===NPROC===; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null; echo ===MEM===; cat /proc/meminfo 2>/dev/null; echo ===DF===; df -P / 2>/dev/null; echo ===UPTIME===; cat /proc/uptime 2>/dev/null`
	out := make([]ComputeNodeMetrics, len(nodes))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, nd := range nodes {
		wg.Add(1)
		go func(idx int, node HostNode) {
			defer wg.Done()
			nowStr := formatRFC3339CST(time.Now())
			res := ComputeNodeMetrics{
				Name:        node.Name,
				IP:          node.IP,
				CollectedAt: nowStr,
			}
			if !hasSSH {
				res.Status = "认证受限"
				res.Error = "控制节点未安装 ssh 客户端"
				out[idx] = res
				return
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				res.Status = "不可达"
				res.Error = "全局查询超时"
				out[idx] = res
				return
			}
			opts := baseOpts
			if co, ok := customOpts[node.IP]; ok {
				opts = co
			}
			txt, errSt, errMsg, ok := runRemoteSSHProbeWithOpts(ctx, sshBin, node.IP, opts, remoteScript, 6*time.Second)
			if !ok {
				res.Status = errSt
				res.Error = errMsg
				out[idx] = res
				return
			}
			res.Reachable = true
			parseRemoteNodeSnapshot(txt, &res)
			out[idx] = res
		}(i, nd)
	}
	wg.Wait()
	return out
}

type ClusterNodeAsset struct {
	Name        string   `json:"name"`
	IP          string   `json:"ip"`
	AllIPs      []string `json:"all_ips,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
	Role        string   `json:"role"`
	IsLocal     bool     `json:"is_local,omitempty"`
	Reachable   bool     `json:"reachable"`
	Status      string   `json:"status"`
	Error       string   `json:"error,omitempty"`
	OS          string   `json:"os,omitempty"`
	Kernel      string   `json:"kernel,omitempty"`
	Arch        string   `json:"arch,omitempty"`
	CPUModel    string   `json:"cpu_model,omitempty"`
	CPUCores    int      `json:"cpu_cores,omitempty"`
	MemTotalGiB float64  `json:"mem_total_gib,omitempty"`
	Vendor      string   `json:"vendor,omitempty"`
	Product     string   `json:"product,omitempty"`
	Uptime      string   `json:"uptime,omitempty"`
	CollectedAt string   `json:"collected_at,omitempty"`
}

var clusterPlanePrefixes = []string{"vtep-", "vxlan-", "mgmt-", "stor-", "storage-", "data-", "tunnel-", "tun-", "bond-", "priv-", "pub-"}

func stripClusterPlanePrefix(name string) (base string, hasPrefix bool) {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, p := range clusterPlanePrefixes {
		if strings.HasPrefix(low, p) && len(name) > len(p) {
			return name[len(p):], true
		}
	}
	return name, false
}

func isHostIgnoredForCluster(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "localhost" || strings.HasPrefix(low, "localhost.") ||
		strings.HasPrefix(low, "ip6-") || low == "broadcasthost" {
		return true
	}
	return false
}

func sameNodeHostName(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	aShort, _, _ := strings.Cut(a, ".")
	bShort, _, _ := strings.Cut(b, ".")
	return aShort != "" && aShort == bShort
}

func classifyClusterNodeRole(name string) string {
	low := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.Contains(low, "control") || strings.Contains(low, "ctrl") || strings.Contains(low, "master"):
		return "控制节点"
	case strings.Contains(low, "compute") || strings.Contains(low, "worker") || strings.Contains(low, "comp"):
		return "计算节点"
	case strings.Contains(low, "storage") || strings.Contains(low, "stor") || strings.Contains(low, "ceph") || strings.Contains(low, "osd"):
		return "存储节点"
	default:
		return "集群节点"
	}
}

func populateLocalNodeAsset(a *ClusterNodeAsset) {
	pretty, id, ver := detectOS(read)
	osStr := pretty
	if osStr == "" {
		osStr = strings.TrimSpace(id + " " + ver)
	}
	a.OS = osStr
	a.Kernel = kernelRelease()
	a.Arch = arch()
	a.CPUModel = parseCPUModel(read("/proc/cpuinfo"))
	a.CPUCores = runtime.NumCPU()
	for _, l := range strings.Split(read("/proc/meminfo"), "\n") {
		if strings.HasPrefix(l, "MemTotal:") {
			f := strings.Fields(l)
			if len(f) >= 2 {
				if kb, err := strconv.ParseUint(f[1], 10, 64); err == nil && kb > 0 {
					a.MemTotalGiB = float64(kb) / (1024 * 1024)
				}
			}
			break
		}
	}
	a.Vendor = read("/sys/class/dmi/id/sys_vendor")
	a.Product = read("/sys/class/dmi/id/product_name")
	if uf := strings.Fields(read("/proc/uptime")); len(uf) > 0 {
		if sec, err := strconv.ParseFloat(uf[0], 64); err == nil {
			a.Uptime = formatUptimeSec(sec)
		}
	}
	a.Reachable = true
	a.Status = "本机"
}

func collectComputeNodeAssets(hostsRaw, localHost string) []ClusterNodeAsset {
	rawNodes := parseHostNodes(hostsRaw)
	if len(rawNodes) == 0 {
		return []ClusterNodeAsset{}
	}
	type nodeGroup struct {
		asset        ClusterNodeAsset
		hasPrimaryIP bool
		seenIP       map[string]bool
		seenAlias    map[string]bool
	}
	var order []string
	groups := map[string]*nodeGroup{}
	addUnique := func(dst *[]string, seen map[string]bool, val string) {
		val = strings.TrimSpace(val)
		if val != "" && !seen[val] {
			seen[val] = true
			*dst = append(*dst, val)
		}
	}
	for _, hn := range rawNodes {
		names := strings.Split(hn.Name, ", ")
		for _, nm := range names {
			nm = strings.TrimSpace(nm)
			if isHostIgnoredForCluster(nm) {
				continue
			}
			base, hasPref := stripClusterPlanePrefix(nm)
			if isHostIgnoredForCluster(base) {
				continue
			}
			key := strings.ToLower(base)
			g, ok := groups[key]
			if !ok {
				isLoc := sameNodeHostName(base, localHost)
				g = &nodeGroup{
					asset: ClusterNodeAsset{
						Name:   base,
						IP:     hn.IP,
						Role:   classifyClusterNodeRole(base),
						Status: "待采集（/etc/hosts）",
					},
					hasPrimaryIP: !hasPref,
					seenIP:       map[string]bool{},
					seenAlias:    map[string]bool{},
				}
				if isLoc {
					g.asset.IsLocal = true
					populateLocalNodeAsset(&g.asset)
				}
				groups[key] = g
				order = append(order, key)
			}
			if !hasPref && (!g.hasPrimaryIP || g.asset.IP == "") {
				g.asset.IP = hn.IP
				g.hasPrimaryIP = true
			}
			addUnique(&g.asset.AllIPs, g.seenIP, hn.IP)
			addUnique(&g.asset.Aliases, g.seenAlias, nm)
		}
	}
	out := make([]ClusterNodeAsset, 0, len(order))
	for _, k := range order {
		out = append(out, groups[k].asset)
	}
	sort.SliceStable(out, func(i, j int) bool {
		rank := func(a ClusterNodeAsset) int {
			if a.IsLocal {
				return 0
			}
			switch a.Role {
			case "控制节点":
				return 1
			case "计算节点":
				return 2
			case "存储节点":
				return 3
			default:
				return 4
			}
		}
		ri, rj := rank(out[i]), rank(out[j])
		if ri != rj {
			return ri < rj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func parseRemoteNodeAssetSnapshot(raw string, a *ClusterNodeAsset) {
	secName := ""
	var osBuf, cpuBuf, dmiLines []string
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "===") && strings.HasSuffix(l, "===") {
			secName = strings.Trim(l, "=")
			continue
		}
		switch secName {
		case "OS":
			if l != "" {
				osBuf = append(osBuf, line)
			}
		case "KERNEL":
			if l != "" && a.Kernel == "" {
				a.Kernel = l
			}
		case "ARCH":
			if l != "" && a.Arch == "" {
				a.Arch = l
			}
		case "CPU":
			if l != "" {
				cpuBuf = append(cpuBuf, line)
			}
		case "NPROC":
			if v, err := strconv.Atoi(l); err == nil && v > 0 {
				a.CPUCores = v
			}
		case "MEM":
			if strings.HasPrefix(l, "MemTotal:") {
				f := strings.Fields(l)
				if len(f) >= 2 {
					if kb, err := strconv.ParseUint(f[1], 10, 64); err == nil && kb > 0 {
						a.MemTotalGiB = float64(kb) / (1024 * 1024)
					}
				}
			}
		case "DMI":
			dmiLines = append(dmiLines, l)
		case "UPTIME":
			if uf := strings.Fields(l); len(uf) >= 1 {
				if sec, err := strconv.ParseFloat(uf[0], 64); err == nil {
					a.Uptime = formatUptimeSec(sec)
				}
			}
		}
	}
	if len(osBuf) > 0 {
		osr := parseOSRelease(strings.Join(osBuf, "\n"))
		if p := osr["PRETTY_NAME"]; p != "" {
			a.OS = p
		} else if osr["NAME"] != "" || osr["VERSION_ID"] != "" {
			a.OS = strings.TrimSpace(osr["NAME"] + " " + osr["VERSION_ID"])
		}
	}
	if len(cpuBuf) > 0 {
		a.CPUModel = parseCPUModel(strings.Join(cpuBuf, "\n"))
	}
	if len(dmiLines) > 0 {
		joined := strings.Join(dmiLines, "\n")
		parts := strings.SplitN(joined, "---DMI---", 2)
		a.Vendor = strings.TrimSpace(parts[0])
		if len(parts) > 1 {
			a.Product = strings.TrimSpace(parts[1])
		}
	}
	a.Status = "已采集"
}

func effectiveClusterNodeAssets(hostsRaw, localHost string, env EnvironmentConfig) ([]ClusterNodeAsset, map[string]RemoteSSHOpts) {
	env = normalizeEnvironmentConfig(env)
	var assets []ClusterNodeAsset
	if env.includeEtcHostsEnabled() {
		assets = collectComputeNodeAssets(hostsRaw, localHost)
	}
	baseOpts := RemoteSSHOpts{
		User:         env.ClusterSSHUser,
		Port:         env.ClusterSSHPort,
		IdentityFile: env.ClusterSSHKeyPath,
	}
	sshOptsByIP := map[string]RemoteSSHOpts{}
	byIP := map[string]int{}
	byName := map[string]int{}
	for i := range assets {
		if !assets[i].IsLocal && env.ClusterPreferCIDR != "" {
			for _, ip := range assets[i].AllIPs {
				if matchPreferIP(ip, env.ClusterPreferCIDR) {
					assets[i].IP = ip
					break
				}
			}
		}
		if assets[i].IP != "" {
			sshOptsByIP[assets[i].IP] = baseOpts
			byIP[assets[i].IP] = i
		}
		for _, ip := range assets[i].AllIPs {
			byIP[ip] = i
		}
		if assets[i].Name != "" {
			byName[strings.ToLower(assets[i].Name)] = i
		}
	}

	for _, cn := range env.CustomNodes {
		h := strings.TrimSpace(cn.Host)
		if h == "" {
			continue
		}
		o := baseOpts
		if cn.SSHUser != "" {
			o.User = cn.SSHUser
		}
		if cn.SSHPort > 0 {
			o.Port = cn.SSHPort
		}
		idx, found := byIP[h]
		if !found && cn.Name != "" {
			idx, found = byName[strings.ToLower(cn.Name)]
		}
		if found {
			if cn.Role != "" {
				assets[idx].Role = cn.Role
			}
			sshOptsByIP[assets[idx].IP] = o
			sshOptsByIP[h] = o
			continue
		}
		nm := cn.Name
		if nm == "" {
			nm = h
		}
		role := cn.Role
		if role == "" {
			role = classifyClusterNodeRole(nm)
		}
		isLoc := sameNodeHostName(nm, localHost)
		nd := ClusterNodeAsset{
			Name:    nm,
			IP:      h,
			AllIPs:  []string{h},
			Aliases: []string{nm},
			Role:    role,
			IsLocal: isLoc,
			Status:  "待采集（自定义节点）",
		}
		if isLoc {
			populateLocalNodeAsset(&nd)
		}
		newIdx := len(assets)
		assets = append(assets, nd)
		byIP[h] = newIdx
		byName[strings.ToLower(nm)] = newIdx
		sshOptsByIP[h] = o
	}
	return assets, sshOptsByIP
}

func collectComputeNodeHardwareAssets(ctx context.Context) []ClusterNodeAsset {
	hostName, _ := os.Hostname()
	env := loadEnvironmentConfig()
	assets, sshOptsByIP := effectiveClusterNodeAssets(read("/etc/hosts"), hostName, env)
	if len(assets) == 0 {
		return assets
	}
	sshBin, err := exec.LookPath("ssh")
	hasSSH := err == nil && sshBin != ""
	const remoteAssetScript = `echo ===OS===; cat /etc/os-release 2>/dev/null; echo ===KERNEL===; uname -r 2>/dev/null; echo ===ARCH===; uname -m 2>/dev/null; echo ===CPU===; head -n 40 /proc/cpuinfo 2>/dev/null; echo ===NPROC===; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null; echo ===MEM===; grep -m1 ^MemTotal: /proc/meminfo 2>/dev/null; echo ===DMI===; cat /sys/class/dmi/id/sys_vendor 2>/dev/null; echo "---DMI---"; cat /sys/class/dmi/id/product_name 2>/dev/null; echo ===UPTIME===; cat /proc/uptime 2>/dev/null`

	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i := range assets {
		if assets[i].IsLocal {
			assets[i].CollectedAt = formatRFC3339CST(time.Now())
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			nowStr := formatRFC3339CST(time.Now())
			assets[idx].CollectedAt = nowStr
			if !hasSSH {
				assets[idx].Status = "认证受限"
				assets[idx].Error = "控制节点未安装 ssh 客户端"
				return
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				assets[idx].Status = "不可达"
				assets[idx].Error = "全局采集超时"
				return
			}
			opts := sshOptsByIP[assets[idx].IP]
			txt, errSt, errMsg, ok := runRemoteSSHProbeWithOpts(ctx, sshBin, assets[idx].IP, opts, remoteAssetScript, 8*time.Second)
			if !ok {
				assets[idx].Status = errSt
				assets[idx].Error = errMsg
				return
			}
			assets[idx].Reachable = true
			parseRemoteNodeAssetSnapshot(txt, &assets[idx])
		}(i)
	}
	wg.Wait()
	return assets
}
