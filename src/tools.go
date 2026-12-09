package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

var tools = map[string][]string{
	"storcli":      {"storcli64", "storcli"},
	"storcli2":     {"storcli2", "storcli2_64"},
	"perccli":      {"perccli64", "perccli"},
	"sas2ircu":     {"sas2ircu"},
	"sas3ircu":     {"sas3ircu"},
	"ssacli":       {"ssacli"},
	"arcconf":      {"arcconf"},
	"megacli":      {"MegaCli64", "MegaCli"},
	"smartctl":     {"smartctl"},
	"nvme":         {"nvme"},
	"nvidia-smi":   {"nvidia-smi"},
	"amd-smi":      {"amd-smi"},
	"rocm-smi":     {"rocm-smi"},
	"hy-smi":       {"hy-smi"},
	"npu-smi":      {"npu-smi"},
	"cnmon":        {"cnmon"},
	"mthreads-gmi": {"mthreads-gmi"},
	"ixsmi":        {"ixsmi"},
	"virsh":        {"virsh"},
	"systemctl":    {"systemctl"},
	"ovs-vsctl":    {"ovs-vsctl"},
	"multipath":    {"multipath"},
	"ping":         {"ping"},
	"crictl":       {"crictl"},
	"nerdctl":      {"nerdctl"},
	"ctr":          {"ctr"},
}

func isDriverTool(name string) bool {
	switch name {
	case "nvidia-smi", "amd-smi", "rocm-smi", "npu-smi", "hy-smi", "cnmon", "mthreads-gmi", "ixsmi":
		return true
	}
	return false
}

type ToolManifest struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
	Entrypoint   string `json:"entrypoint"`
	Source       string `json:"source"`
	Bundled      bool   `json:"bundled,omitempty"`
	Disabled     bool   `json:"disabled,omitempty"`
}

type PortableToolItem struct {
	Name         string `json:"name"`
	Version      string `json:"version,omitempty"`
	Architecture string `json:"architecture"`
	Source       string `json:"source,omitempty"`
	Entrypoint   string `json:"entrypoint,omitempty"`
	Bundled      bool   `json:"bundled,omitempty"`
	Disabled     bool   `json:"disabled,omitempty"`
	Valid        bool   `json:"valid"`
	RejectReason string `json:"reject_reason,omitempty"`
	ActiveSource string `json:"active_source,omitempty"`
}

func diagnoseMachine(p, a string) string {
	f, e := elf.Open(p)
	if e != nil {
		if fp, oe := os.Open(p); oe == nil {
			var hdr [2]byte
			n, _ := fp.Read(hdr[:])
			fp.Close()
			if n == 2 && hdr[0] == '#' && hdr[1] == '!' {
				return "入口为脚本文件（暂不支持脚本包装器，需指向原生 64 位 ELF）"
			}
		}
		return "非有效 ELF 可执行文件"
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 {
		return "非 64 位 ELF 可执行文件"
	}
	ok := (a == "x86_64" && f.Machine == elf.EM_X86_64) ||
		(a == "aarch64" && f.Machine == elf.EM_AARCH64) ||
		(a == "loongarch64" && f.Machine == elf.EM_LOONGARCH)
	if !ok {
		return fmt.Sprintf("ELF 架构不匹配（文件为 %s，当前主机需要 %s）", f.Machine.String(), a)
	}
	return ""
}

func machineOK(p, a string) bool {
	return diagnoseMachine(p, a) == ""
}

func diagnoseTrust(p string) string {
	p, e := filepath.EvalSymlinks(p)
	if e != nil {
		return "符号链接失效或无法解析"
	}
	for {
		st, e := os.Stat(p)
		if e != nil {
			return fmt.Sprintf("无法访问路径 %s：%v", p, e)
		}
		if st.Mode().Perm()&0022 != 0 {
			return fmt.Sprintf("路径 %s 权限过宽（%04o，允许组或其他用户写入），建议执行 chmod go-w %s", p, st.Mode().Perm(), p)
		}
		u, ok := st.Sys().(*syscall.Stat_t)
		if !ok || (u.Uid != 0 && u.Uid != uint32(os.Geteuid())) {
			uid := uint32(0)
			if ok {
				uid = u.Uid
			}
			return fmt.Sprintf("路径 %s 属主 UID=%d 非 root 或当前用户（EUID=%d），被信任链策略拒绝", p, uid, os.Geteuid())
		}
		next := filepath.Dir(p)
		if next == p {
			break
		}
		p = next
	}
	return ""
}

func trustedPath(p string) bool {
	return diagnoseTrust(p) == ""
}
func manifest(p string) (ToolManifest, error) {
	var m ToolManifest
	b, e := os.ReadFile(p)
	if e != nil {
		return m, e
	}
	e = json.Unmarshal(b, &m)
	if e != nil {
		return m, e
	}
	if _, ok := tools[m.Name]; !ok {
		return m, fmt.Errorf("不支持的工具名称")
	}
	if m.Architecture != "x86_64" && m.Architecture != "aarch64" && m.Architecture != "loongarch64" {
		return m, fmt.Errorf("架构不支持")
	}
	if !strings.HasPrefix(m.Entrypoint, "bin/") || filepath.Clean(m.Entrypoint) != m.Entrypoint || m.Version == "" || m.Source == "" {
		return m, fmt.Errorf("manifest 信息不完整或入口非法")
	}
	return m, nil
}

var hostToolDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin", "/opt/MegaRAID/storcli", "/opt/MegaRAID/storcli2", "/opt/MegaRAID/perccli", "/opt/lsi/perccli", "/opt/raid", "/opt/smartstorageadmin/ssacli/bin", "/opt/Adaptec_Event_Monitor", "/usr/local/Ascend/driver/tools", "/usr/local/neuware/bin", "/opt/dtk/bin", "/opt/rocm/bin"}

type ToolDiag struct {
	Name, Path, Source, Version, RejectedPath, RejectReason string
	Found                                                   bool
	PortableDisabled                                        bool
	PortableSource                                          string
}

func inspectTool(name string) ToolDiag {
	var rejPath, rejReason string
	var portableDisabled bool
	var portableSource string
	record := func(p, reason string) {
		if rejReason == "" && reason != "" {
			rejPath, rejReason = p, reason
		}
	}
	checkFile := func(p, src, ver string) (ToolDiag, bool) {
		st, e := os.Stat(p)
		if e != nil {
			return ToolDiag{}, false
		}
		if !st.Mode().IsRegular() {
			record(p, "入口不是普通文件")
			return ToolDiag{}, false
		}
		if st.Mode().Perm()&0111 == 0 {
			record(p, fmt.Sprintf("缺少可执行权限（%04o），建议执行 chmod +x %s", st.Mode().Perm(), p))
			return ToolDiag{}, false
		}
		if r := diagnoseTrust(p); r != "" {
			record(p, r)
			return ToolDiag{}, false
		}
		if r := diagnoseMachine(p, arch()); r != "" {
			record(p, r)
			return ToolDiag{}, false
		}
		return ToolDiag{Name: name, Path: p, Source: src, Version: ver, Found: true}, true
	}
	checkSystem := func() (ToolDiag, bool) {
		for _, d := range hostToolDirs {
			for _, n := range tools[name] {
				if td, ok := checkFile(filepath.Join(d, n), "宿主机", ""); ok {
					return td, true
				}
			}
		}
		return ToolDiag{}, false
	}
	checkPortable := func() (ToolDiag, bool) {
		base := filepath.Join(home, "tools", arch(), name)
		mf := filepath.Join(base, "manifest.json")
		if _, e := os.Stat(mf); e != nil {
			return ToolDiag{}, false
		}
		m, e := manifest(mf)
		if e != nil {
			record(mf, "便携工具 manifest.json 无效："+e.Error())
			return ToolDiag{}, false
		}
		if m.Name != name || m.Architecture != arch() {
			record(mf, fmt.Sprintf("便携工具名称或架构不匹配（声明 %s/%s）", m.Name, m.Architecture))
			return ToolDiag{}, false
		}
		srcLabel := "便携工具"
		if m.Bundled {
			srcLabel = "预置工具"
		}
		if m.Disabled {
			portableDisabled = true
			portableSource = srcLabel + "（已禁用）"
			return ToolDiag{}, false
		}
		ep := filepath.Join(base, m.Entrypoint)
		if _, e := os.Stat(ep); e != nil {
			record(ep, "便携工具入口文件不存在")
			return ToolDiag{}, false
		}
		return checkFile(ep, srcLabel, m.Version)
	}

	if isDriverTool(name) {
		if td, ok := checkSystem(); ok {
			return td
		}
		if td, ok := checkPortable(); ok {
			return td
		}
	} else {
		if td, ok := checkPortable(); ok {
			return td
		}
		if td, ok := checkSystem(); ok {
			return td
		}
	}
	return ToolDiag{
		Name:             name,
		RejectedPath:     rejPath,
		RejectReason:     rejReason,
		PortableDisabled: portableDisabled,
		PortableSource:   portableSource,
	}
}

func toolPath(name string) (string, string) { // Driver tools prefer installed host version.
	td := inspectTool(name)
	if td.Found {
		return td.Path, td.Source
	}
	return "", ""
}

type ToolNeed struct {
	Reason  string
	Reasons []string
	Groups  []string
}

func toolPolicy(name string) string {
	if isDriverTool(name) {
		return "宿主机驱动自带"
	}
	switch name {
	case "ping", "systemctl", "virsh", "ovs-vsctl", "multipath", "ctr":
		return "宿主机系统自带"
	}
	return "宿主机优先，缺失可导入便携包"
}

func computeNeededTools(pcis []PCI, blocks []string, hasSystemd, hasKVM, hasOVS, hasMultipath, hasContainerd, hasClusterNodes bool) map[string]ToolNeed {
	needs := map[string]ToolNeed{}
	add := func(tool, group, reason string) {
		n := needs[tool]
		if reason != "" {
			seen := false
			for _, r := range n.Reasons {
				if r == reason {
					seen = true
					break
				}
			}
			if !seen {
				n.Reasons = append(n.Reasons, reason)
			}
		}
		if group != "" {
			seenG := false
			for _, g := range n.Groups {
				if g == group {
					seenG = true
					break
				}
			}
			if !seenG {
				n.Groups = append(n.Groups, group)
			}
		}
		n.Reason = strings.Join(n.Reasons, "；")
		needs[tool] = n
	}

	for _, p := range pcis {
		if c := raidCandidates(p); len(c) > 0 {
			grp := "raid:" + p.Addr
			why := fmt.Sprintf("检测到 RAID/HBA 控制器 %s (%s)", p.Addr, p.Driver)
			for _, t := range c {
				add(t, grp, why)
			}
		}
		if (strings.HasPrefix(p.Class, "0x03") || strings.HasPrefix(p.Class, "0x12")) && !isBMCDisplay(p) {
			v := strings.ToLower(p.Vendor)
			why := fmt.Sprintf("检测到算力设备 %s (%s)", p.Addr, gpuVendorName(v))
			switch v {
			case "0x10de":
				add("nvidia-smi", "gpu:"+p.Addr, why)
			case "0x19e5":
				add("npu-smi", "gpu:"+p.Addr, why)
			case "0x1d94":
				add("hy-smi", "gpu:"+p.Addr, why)
				add("rocm-smi", "gpu:"+p.Addr, why)
			case "0x1002":
				add("amd-smi", "gpu:"+p.Addr, why)
				add("rocm-smi", "gpu:"+p.Addr, why)
			case "0xcabc":
				add("cnmon", "gpu:"+p.Addr, why)
			case "0x1ed5":
				add("mthreads-gmi", "gpu:"+p.Addr, why)
			case "0x1e3e":
				add("ixsmi", "gpu:"+p.Addr, why)
			}
		}
	}

	hasNVMe, hasSD := false, false
	for _, b := range blocks {
		if strings.HasPrefix(b, "nvme") {
			hasNVMe = true
		} else if strings.HasPrefix(b, "sd") {
			hasSD = true
		}
	}
	if hasNVMe {
		add("nvme", "disk:nvme", "检测到直连 NVMe 块设备")
		add("smartctl", "disk:nvme", "检测到直连 NVMe 块设备")
	}
	if hasSD {
		add("smartctl", "disk:sd", "检测到 sd* 块设备")
	}
	if hasContainerd {
		for _, t := range []string{"crictl", "nerdctl", "ctr"} {
			add(t, "runtime:containerd", "检测到 containerd Socket")
		}
	}
	if hasSystemd {
		add("systemctl", "sys:systemd", "检测到 systemd 运行环境")
	}
	if hasKVM {
		add("virsh", "virt:kvm", "检测到 KVM 虚拟化环境")
	}
	if hasOVS {
		add("ovs-vsctl", "net:ovs", "检测到 Open vSwitch Socket")
	}
	if hasMultipath {
		add("multipath", "san:mpath", "检测到多路径设备映射")
	}
	if hasClusterNodes {
		add("ping", "net:cluster", "/etc/hosts 中存在非回环计算节点")
	}
	return needs
}

func detectNeededTools() map[string]ToolNeed {
	blocks := []string{}
	for _, p := range glob("/sys/block/*") {
		blocks = append(blocks, filepath.Base(p))
	}
	_, sysErr := os.Stat("/run/systemd/system")
	_, kvmErr := os.Stat("/dev/kvm")
	hasKVM := kvmErr == nil || read("/sys/hypervisor/type") != ""
	_, ovsErr := os.Stat("/run/openvswitch/db.sock")
	hasMultipath := false
	for _, p := range glob("/sys/block/dm-*/dm/uuid") {
		if strings.HasPrefix(read(p), "mpath-") {
			hasMultipath = true
			break
		}
	}
	_, cErr := containerdSocket()
	hasClusterNodes := len(effectiveHostNodes(read("/etc/hosts"), loadEnvironmentConfig())) > 0
	return computeNeededTools(pci(), blocks, sysErr == nil, hasKVM, ovsErr == nil, hasMultipath, cErr == nil, hasClusterNodes)
}

func toolStatus() Section {
	s := sec("工具中心", "已采集", "结合本机 PCI、块设备与运行时自动判断工具需求及拒因；工具存在不代表驱动或权限兼容。", "工具", "本机需求", "获取策略", "架构", "来源", "路径", "状态", "诊断与指引")
	order := []string{"smartctl", "nvme", "storcli", "storcli2", "perccli", "sas2ircu", "sas3ircu", "ssacli", "arcconf", "megacli", "nvidia-smi", "amd-smi", "rocm-smi", "hy-smi", "npu-smi", "cnmon", "mthreads-gmi", "ixsmi", "multipath", "virsh", "systemctl", "ovs-vsctl", "ping", "crictl", "nerdctl", "ctr"}

	diags := make(map[string]ToolDiag, len(order))
	for _, name := range order {
		diags[name] = inspectTool(name)
	}
	needs := detectNeededTools()
	coveredGroup := map[string]string{}
	for _, name := range order {
		if !diags[name].Found {
			continue
		}
		if nd, ok := needs[name]; ok {
			for _, g := range nd.Groups {
				if coveredGroup[g] == "" {
					coveredGroup[g] = name
				}
			}
		}
	}

	type item struct {
		prio int
		row  Row
	}
	items := make([]item, 0, len(order))
	for _, name := range order {
		td := diags[name]
		nd, isNeeded := needs[name]
		policy := toolPolicy(name)
		reqLabel := "按需"
		state := "未安装（无需）"
		diag := "当前未检测到对应硬件或运行环境"
		prio := 4

		allCoveredBy := []string{}
		if isNeeded && len(nd.Groups) > 0 {
			allCov := true
			for _, g := range nd.Groups {
				if by := coveredGroup[g]; by != "" {
					allCoveredBy = append(allCoveredBy, by)
				} else {
					allCov = false
				}
			}
			if !allCov {
				allCoveredBy = nil
			}
		}

		srcVal := td.Source
		if td.Found {
			if isNeeded {
				reqLabel = "本机需要"
				diag = nd.Reason
			} else {
				diag = "可用于按需巡检"
			}
			if td.Version != "" {
				diag += "（便携版本 " + td.Version + "）"
			}
			state = "已就绪"
			prio = 2
		} else if td.PortableDisabled {
			srcVal = td.PortableSource
			if isNeeded {
				reqLabel = "本机需要"
			}
			state = "已禁用（便携）"
			diag = "便携包已由管理员在工具中心手动禁用，点击「启用」即可恢复使用"
			prio = 3
		} else if td.RejectReason != "" {
			if isNeeded {
				reqLabel = "本机需要"
			}
			state = "已被拒绝"
			diag = td.RejectedPath + "：" + td.RejectReason
			prio = 0
		} else if isNeeded && len(allCoveredBy) > 0 {
			reqLabel = "同类已覆盖"
			state = "未安装（已覆盖）"
			diag = nd.Reason + "；已由 " + strings.Join(allCoveredBy, "、") + " 覆盖"
			prio = 3
		} else if isNeeded {
			reqLabel = "本机需要"
			state = "缺失（需配置）"
			switch policy {
			case "宿主机驱动自带":
				diag = nd.Reason + "；请确认已安装原厂驱动并检查配套 CLI 路径"
			case "宿主机系统自带":
				diag = nd.Reason + "；请确认系统已安装或位于标准 PATH"
			default:
				diag = nd.Reason + "；宿主机未安装，可按规范导入 " + arch() + " 便携包"
			}
			prio = 1
		}

		items = append(items, item{
			prio: prio,
			row: Row{
				"工具":    name,
				"本机需求":  reqLabel,
				"获取策略":  policy,
				"架构":    arch(),
				"来源":    srcVal,
				"路径":    td.Path,
				"状态":    state,
				"诊断与指引": diag,
			},
		})
	}

	// Preserve order within each priority tier.
	for tier := 0; tier <= 4; tier++ {
		for _, it := range items {
			if it.prio == tier {
				s.Rows = append(s.Rows, it.row)
			}
		}
	}
	return s
}
func runTool(ctx context.Context, name string, args ...string) ([]byte, error) {
	p, src := toolPath(name)
	if p == "" {
		return nil, fmt.Errorf("%s 未发现兼容工具", name)
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, p, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=" + home}
	if src == "便携工具" || src == "预置工具" {
		lib := filepath.Join(home, "tools", arch(), name, "lib")
		if _, e := os.Stat(lib); e == nil && trustedPath(lib) {
			c.Env = append(c.Env, "LD_LIBRARY_PATH="+lib)
		}
	}
	c.Dir = home
	return c.CombinedOutput()
}
func importTool(file, digest string) error {
	if len(digest) != 64 {
		return fmt.Errorf("必须提供可信来源的 --sha256")
	}
	f, e := os.Open(file)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || st.Size() > 256<<20 {
		return fmt.Errorf("压缩包超过256MiB")
	}
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return e
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), digest) {
		return fmt.Errorf("SHA256 不一致")
	}
	if _, e = f.Seek(0, 0); e != nil {
		return e
	}
	base := filepath.Join(home, "tools")
	if e = os.MkdirAll(base, 0700); e != nil {
		return e
	}
	tmp, e := os.MkdirTemp(base, ".import-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	var total int64
	count := 0
	extract := func(name string, size int64, reader io.Reader, dir bool) error {
		count++
		if count > 4096 || size < 0 || size > 256<<20 || total+size > 512<<20 {
			return fmt.Errorf("工具包超出解压限制")
		}
		total += size
		name = strings.TrimPrefix(name, "./")
		name = strings.TrimSuffix(name, "/")
		if name == "" && dir {
			return nil
		}
		if name == "" || filepath.IsAbs(name) || filepath.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") || strings.Contains(name, "\\") {
			return fmt.Errorf("非法归档路径")
		}
		p := filepath.Join(tmp, name)
		if dir {
			return os.MkdirAll(p, 0700)
		}
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			return e
		}
		mode := os.FileMode(0600)
		if strings.HasPrefix(name, "bin/") {
			mode = 0700
		}
		o, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if e != nil {
			return e
		}
		defer o.Close()
		written, e := io.Copy(o, io.LimitReader(reader, size+1))
		if e != nil || written != size {
			return fmt.Errorf("文件大小不匹配：%s", name)
		}
		return nil
	}
	if strings.HasSuffix(file, ".zip") {
		z, e := zip.NewReader(f, st.Size())
		if e != nil {
			return e
		}
		for _, x := range z.File {
			if !x.Mode().IsRegular() && !x.FileInfo().IsDir() {
				return fmt.Errorf("禁止链接或特殊文件")
			}
			rr, e := x.Open()
			if e != nil {
				return e
			}
			e = extract(x.Name, int64(x.UncompressedSize64), rr, x.FileInfo().IsDir())
			rr.Close()
			if e != nil {
				return e
			}
		}
	} else if strings.HasSuffix(file, ".tar.gz") || strings.HasSuffix(file, ".tgz") {
		gz, e := gzip.NewReader(f)
		if e != nil {
			return e
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			v, e := tr.Next()
			if e == io.EOF {
				break
			}
			if e != nil {
				return e
			}
			if v.Typeflag != tar.TypeReg && v.Typeflag != tar.TypeDir {
				return fmt.Errorf("禁止链接或特殊文件")
			}
			if e = extract(v.Name, v.Size, tr, v.Typeflag == tar.TypeDir); e != nil {
				return e
			}
		}
	} else {
		return fmt.Errorf("仅支持 .tar.gz/.tgz/.zip")
	}
	m, e := manifest(filepath.Join(tmp, "manifest.json"))
	if e != nil {
		return e
	}
	if !machineOK(filepath.Join(tmp, m.Entrypoint), m.Architecture) {
		return fmt.Errorf("入口不是声明架构的64位ELF")
	}
	if e = os.WriteFile(filepath.Join(tmp, "archive.sha256"), []byte(digest+"\n"), 0600); e != nil {
		return e
	}
	dest := filepath.Join(base, m.Architecture, m.Name)
	if e = os.MkdirAll(filepath.Dir(dest), 0700); e != nil {
		return e
	}
	if _, e = os.Lstat(dest); !os.IsNotExist(e) {
		return fmt.Errorf("同名工具已存在，先由管理员备份并移出旧目录")
	}
	return os.Rename(tmp, dest)
}

func listPortableTools() []PortableToolItem {
	if strings.TrimSpace(home) == "" {
		return []PortableToolItem{}
	}
	curArch := arch()
	archDir := filepath.Join(home, "tools", curArch)
	entries, err := os.ReadDir(archDir)
	if err != nil {
		return []PortableToolItem{}
	}
	var names []string
	for _, ent := range entries {
		n := ent.Name()
		if !ent.IsDir() || strings.HasPrefix(n, ".") {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]PortableToolItem, 0, len(names))
	for _, name := range names {
		base := filepath.Join(archDir, name)
		mf := filepath.Join(base, "manifest.json")
		if _, err := os.Stat(mf); err != nil {
			continue
		}
		item := PortableToolItem{
			Name:         name,
			Architecture: curArch,
		}
		m, err := manifest(mf)
		if err != nil {
			item.RejectReason = err.Error()
			out = append(out, item)
			continue
		}
		item.Version = m.Version
		item.Source = m.Source
		item.Entrypoint = m.Entrypoint
		item.Bundled = m.Bundled
		item.Disabled = m.Disabled
		if m.Architecture != curArch || m.Name != name {
			item.RejectReason = fmt.Sprintf("声明与目录不一致（%s/%s）", m.Name, m.Architecture)
			out = append(out, item)
			continue
		}
		ep := filepath.Join(base, m.Entrypoint)
		if st, se := os.Stat(ep); se != nil {
			item.RejectReason = "入口文件缺失"
		} else if !st.Mode().IsRegular() {
			item.RejectReason = "入口不是普通文件"
		} else if st.Mode().Perm()&0111 == 0 {
			item.RejectReason = fmt.Sprintf("缺少可执行权限 (%04o)", st.Mode().Perm())
		} else if r := diagnoseTrust(ep); r != "" {
			item.RejectReason = r
		} else if r := diagnoseMachine(ep, curArch); r != "" {
			item.RejectReason = r
		} else {
			item.Valid = true
		}
		td := inspectTool(name)
		if td.Found {
			item.ActiveSource = td.Source
		} else if m.Disabled {
			item.ActiveSource = "已禁用"
		} else {
			item.ActiveSource = "未就绪"
		}
		out = append(out, item)
	}
	return out
}

func managePortableTool(name, action string) error {
	if strings.TrimSpace(home) == "" {
		return fmt.Errorf("未初始化数据目录")
	}
	name = strings.TrimSpace(name)
	action = strings.ToLower(strings.TrimSpace(action))
	if _, ok := tools[name]; !ok || name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return fmt.Errorf("不支持的工具名称：%s", name)
	}
	if action != "disable" && action != "enable" && action != "delete" {
		return fmt.Errorf("不支持的操作：%s", action)
	}
	archDir := filepath.Clean(filepath.Join(home, "tools", arch()))
	targetDir := filepath.Clean(filepath.Join(archDir, name))
	if !strings.HasPrefix(targetDir, archDir+string(filepath.Separator)) {
		return fmt.Errorf("非法工具路径")
	}
	if _, err := os.Stat(targetDir); err != nil {
		return fmt.Errorf("当前架构目录下未找到便携工具 %s", name)
	}
	if action == "delete" {
		return os.RemoveAll(targetDir)
	}
	mf := filepath.Join(targetDir, "manifest.json")
	m, err := manifest(mf)
	if err != nil {
		return fmt.Errorf("读取 manifest.json 失败：%v", err)
	}
	m.Disabled = action == "disable"
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile0600(mf, b)
}
