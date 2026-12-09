package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type HostHardwareItem struct {
	Category string `json:"category"`
	Model    string `json:"model"`
	PCIAddr  string `json:"pci_addr,omitempty"`
	Driver   string `json:"driver,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

type HostProfile struct {
	Hostname   string             `json:"hostname"`
	OSPretty   string             `json:"os_pretty"`
	OSID       string             `json:"os_id"`
	OSVersion  string             `json:"os_version"`
	PkgManager string             `json:"pkg_manager"`
	Kernel     string             `json:"kernel"`
	Arch       string             `json:"arch"`
	Vendor     string             `json:"vendor"`
	Product    string             `json:"product"`
	Board      string             `json:"board"`
	CPU        string             `json:"cpu"`
	Hardware   []HostHardwareItem `json:"hardware"`
}

type ToolRecommendation struct {
	Tool            string `json:"tool"`
	Status          string `json:"status"`
	Source          string `json:"source,omitempty"`
	Path            string `json:"path,omitempty"`
	Priority        string `json:"priority"` // 必需 | 推荐 | 可选
	MatchedHardware string `json:"matched_hardware,omitempty"`
	Policy          string `json:"policy"`
	BundleReady     bool   `json:"bundle_ready"`
	OSInstallCmd    string `json:"os_install_cmd,omitempty"`
	DownloadSource  string `json:"download_source"`
	DownloadGuide   string `json:"download_guide"`
	BundleCmd       string `json:"bundle_cmd,omitempty"`
	ImportCmd       string `json:"import_cmd,omitempty"`
	ManifestJSON    string `json:"manifest_json,omitempty"`
	RejectReason    string `json:"reject_reason,omitempty"`
}

type ToolRecommendResponse struct {
	Profile         HostProfile          `json:"profile"`
	BundledSummary  []string             `json:"bundled_summary"`
	CommonTools     []string             `json:"common_tools"`
	Recommendations []ToolRecommendation `json:"recommendations"`
}

var commonPresetTools = []string{"smartctl", "nvme", "sas3ircu", "sas2ircu", "storcli", "perccli"}

func detectPkgManager(osID, osVer string) string {
	id := strings.ToLower(strings.TrimSpace(osID))
	switch id {
	case "ubuntu", "debian", "uos":
		return "apt"
	case "centos", "rhel":
		majorStr := strings.SplitN(strings.TrimSpace(osVer), ".", 2)[0]
		if major, err := strconv.Atoi(majorStr); err == nil && major >= 8 {
			return "dnf"
		}
		return "yum"
	case "kylin", "openeuler", "loongnix", "rocky", "almalinux", "anolis", "fedora":
		return "dnf"
	case "sles", "opensuse", "opensuse-leap", "opensuse-tumbleweed":
		return "zypper"
	default:
		return "unknown"
	}
}

func pciOEMName(subVendor string) string {
	switch strings.ToLower(strings.TrimSpace(subVendor)) {
	case "0x1028":
		return "Dell"
	case "0x103c", "0x1590":
		return "HPE"
	case "0x19e5":
		return "华为"
	case "0x1bd4":
		return "浪潮"
	case "0x17aa":
		return "联想"
	case "0x1cf2":
		return "中兴"
	case "0x15d9":
		return "Supermicro"
	default:
		return ""
	}
}

func decodePCIModel(p PCI) (category, model string) {
	v := strings.ToLower(strings.TrimSpace(p.Vendor))
	d := strings.ToLower(strings.TrimSpace(p.Device))
	oem := pciOEMName(p.SubVendor)

	if len(raidCandidates(p)) > 0 || strings.HasPrefix(strings.ToLower(p.Class), "0x0104") {
		if p.Driver == "hpsa" || (p.Driver == "smartpqi" && strings.ToLower(p.SubVendor) == "0x103c") {
			return "RAID / 存储控制器", "HPE Smart Array (" + p.Driver + ")"
		}
		if p.Driver == "aacraid" || p.Driver == "smartpqi" {
			prefix := "Adaptec / Microchip RAID"
			if oem != "" {
				prefix = oem + " " + prefix
			}
			return "RAID / 存储控制器", prefix + " (" + v + ":" + d + ")"
		}
		lsiModels := map[string]string{
			"0x005d": "Broadcom MegaRAID SAS-3 3108",
			"0x0014": "Broadcom MegaRAID SAS3516 (Tri-Mode)",
			"0x0016": "Broadcom MegaRAID SAS3508",
			"0x00e6": "Broadcom MegaRAID 9560 / SAS3916",
			"0x005b": "Broadcom MegaRAID SAS 2208",
			"0x0079": "Broadcom MegaRAID SAS 2108",
			"0x0097": "Broadcom/LSI SAS3008 12Gb/s HBA",
			"0x00ac": "Broadcom SAS3408 IT/IR HBA",
			"0x00af": "Broadcom SAS3416 IT/IR HBA",
			"0x0087": "Broadcom/LSI SAS2308 6Gb/s HBA",
			"0x0072": "Broadcom/LSI SAS2008 6Gb/s HBA",
			"0x00e2": "Broadcom SAS3808 Tri-Mode HBA",
			"0x00e5": "Broadcom SAS3908 Tri-Mode",
		}
		if m, ok := lsiModels[d]; ok {
			if oem != "" {
				m = oem + " OEM " + m
			}
			if p.Driver == "mpt2sas" || p.Driver == "mpt3sas" {
				return "SAS HBA / IT 控制器", m
			}
			return "RAID / 存储控制器", m
		}
		if oem != "" {
			return "RAID / 存储控制器", fmt.Sprintf("%s 存储控制器 (%s, %s:%s)", oem, p.Driver, v, d)
		}
		if p.Driver != "" {
			return "RAID / 存储控制器", fmt.Sprintf("存储控制器 (%s, %s:%s)", p.Driver, v, d)
		}
		return "RAID / 存储控制器", fmt.Sprintf("存储控制器 (%s:%s)", v, d)
	}

	if (strings.HasPrefix(strings.ToLower(p.Class), "0x03") || strings.HasPrefix(strings.ToLower(p.Class), "0x12")) && !isBMCDisplay(p) {
		switch v {
		case "0x10de":
			return "GPU 算力卡", "NVIDIA GPU (" + v + ":" + d + ")"
		case "0x19e5":
			ascendModels := map[string]string{
				"0xd801": "华为昇腾 Ascend 910 NPU",
				"0xd802": "华为昇腾 Ascend 910B NPU",
				"0xd100": "华为昇腾 Ascend 310 NPU",
				"0xd500": "华为昇腾 Ascend 310P NPU",
			}
			if m, ok := ascendModels[d]; ok {
				return "NPU 算力卡", m
			}
			return "NPU 算力卡", "华为昇腾 Ascend (" + v + ":" + d + ")"
		case "0x1d94":
			return "DCU 算力卡", "海光 Hygon DCU (" + v + ":" + d + ")"
		case "0x1002":
			return "GPU 算力卡", "AMD Radeon / Instinct (" + v + ":" + d + ")"
		case "0xcabc":
			return "MLU 算力卡", "寒武纪 Cambricon MLU (" + v + ":" + d + ")"
		case "0x1ed5":
			return "GPU 算力卡", "摩尔线程 Moore Threads GPU (" + v + ":" + d + ")"
		case "0x1e3e":
			return "GPU 算力卡", "天数智芯 Iluvatar CoreX (" + v + ":" + d + ")"
		}
	}
	return "", ""
}

func collectHostProfile(pcis []PCI, blocks []string) HostProfile {
	pretty, id, ver := detectOS(read)
	h, _ := os.Hostname()
	prof := HostProfile{
		Hostname:   h,
		OSPretty:   pretty,
		OSID:       id,
		OSVersion:  ver,
		PkgManager: detectPkgManager(id, ver),
		Kernel:     kernelRelease(),
		Arch:       arch(),
		Vendor:     read("/sys/class/dmi/id/sys_vendor"),
		Product:    read("/sys/class/dmi/id/product_name"),
		Board:      read("/sys/class/dmi/id/board_name"),
		CPU:        parseCPUModel(read("/proc/cpuinfo")),
		Hardware:   []HostHardwareItem{},
	}
	for _, p := range pcis {
		cat, model := decodePCIModel(p)
		if cat == "" {
			continue
		}
		detail := strings.TrimSpace(p.Vendor + ":" + p.Device)
		if p.SubVendor != "" && p.SubVendor != "0x0000" {
			detail += " (SubVendor " + p.SubVendor + ")"
		}
		prof.Hardware = append(prof.Hardware, HostHardwareItem{
			Category: cat,
			Model:    model,
			PCIAddr:  p.Addr,
			Driver:   p.Driver,
			Detail:   detail,
		})
	}
	nvmeCount, sdCount := 0, 0
	for _, b := range blocks {
		if strings.HasPrefix(b, "nvme") {
			nvmeCount++
		} else if strings.HasPrefix(b, "sd") {
			sdCount++
		}
	}
	if nvmeCount > 0 {
		prof.Hardware = append(prof.Hardware, HostHardwareItem{
			Category: "直连 NVMe 存储",
			Model:    fmt.Sprintf("NVMe 盘 (%d 块)", nvmeCount),
			Driver:   "nvme",
		})
	}
	if sdCount > 0 {
		prof.Hardware = append(prof.Hardware, HostHardwareItem{
			Category: "直连/映射块设备",
			Model:    fmt.Sprintf("sd* 磁盘 (%d 块)", sdCount),
			Driver:   "sd",
		})
	}
	return prof
}

type catalogSpec struct {
	BundleReady    bool
	PkgName        string
	Entrypoint     string
	DownloadSource string
	DownloadGuide  string
}

func formatOSInstall(pkgMgr, pkgName string) string {
	if pkgName == "" {
		return ""
	}
	switch pkgMgr {
	case "apt":
		return "apt-get update && apt-get install -y " + pkgName
	case "dnf":
		return "dnf install -y " + pkgName
	case "yum":
		return "yum install -y " + pkgName
	case "zypper":
		return "zypper install -y " + pkgName
	default:
		return "使用系统包管理器安装 " + pkgName
	}
}

func toolCatalogInfo(tool, pkgMgr, archName string) (bundleReady bool, osInstallCmd, downloadSource, downloadGuide, bundleCmd, importCmd, manifestJSON string) {
	specs := map[string]catalogSpec{
		"smartctl": {
			BundleReady:    true,
			PkgName:        "smartmontools",
			Entrypoint:     "bin/smartctl",
			DownloadSource: "系统仓库 (smartmontools) / smartmontools.org",
			DownloadGuide:  "优先安装系统包 smartmontools；若需跨多发行版提前预置到离线包，建议使用 musl/静态编译的 64 位 ELF，避免不同系统 glibc 版本不兼容。",
		},
		"nvme": {
			BundleReady:    true,
			PkgName:        "nvme-cli",
			Entrypoint:     "bin/nvme",
			DownloadSource: "系统仓库 (nvme-cli) / github.com/linux-nvme/nvme-cli",
			DownloadGuide:  "优先安装系统包 nvme-cli；若做离线预置打包，建议提供静态编译或连带 libnvme/libjson-c 一并放入 lib/ 目录。",
		},
		"sas3ircu": {
			BundleReady:    true,
			Entrypoint:     "bin/sas3ircu",
			DownloadSource: "Broadcom 官方下载中心（Search: SAS3IRCU_P16+）或 OEM 固件工具包",
			DownloadGuide:  "适用于 LSI/Broadcom SAS3008/SAS3408/SAS3416 (mpt3sas) 等 12Gb/s HBA 卡。提取 SAS3IRCU_*/Linux_x64/sas3ircu（或对应架构）后可用 bundle-tools.sh 提前预置或离线导入。",
		},
		"sas2ircu": {
			BundleReady:    true,
			Entrypoint:     "bin/sas2ircu",
			DownloadSource: "Broadcom 官方下载中心（Search: SAS2IRCU_P20）或服务器厂商工具包",
			DownloadGuide:  "适用于 LSI SAS2008/SAS2308 (mpt2sas) 等 6Gb/s HBA 卡。下载官方压缩包提取 64 位 ELF 后可通过 bundle-tools.sh 预置集成。",
		},
		"storcli": {
			BundleReady:    true,
			Entrypoint:     "bin/storcli64",
			DownloadSource: "Broadcom 官方下载中心（MegaRAID StorCLI，>= 007.x）",
			DownloadGuide:  "适用于 Broadcom/LSI MegaRAID 2108/2208/3108/3508/3516/3916 等阵列卡。可从官方 .rpm/.deb 中提取 /opt/MegaRAID/storcli/storcli64 封装预置。",
		},
		"storcli2": {
			BundleReady:    true,
			Entrypoint:     "bin/storcli2",
			DownloadSource: "Broadcom 官方下载中心（StorCLI2，适用于 Aero/SAS38xx/SAS39xx/mpi3mr）",
			DownloadGuide:  "适用于新一代 Broadcom Tri-Mode / mpi3mr 控制器。从官方安装包提取 64 位 storcli2 二进制进行预置封装。",
		},
		"perccli": {
			BundleReady:    true,
			Entrypoint:     "bin/perccli64",
			DownloadSource: "Dell 技术支持站点（PowerEdge RAID Controller CLI / PERCCLI）",
			DownloadGuide:  "适用于 Dell PowerEdge OEM PERC H710/H730P/H740P/H755 等控制器（SubVendor 0x1028）。从 Dell 官方 Linux 包提取 /opt/MegaRAID/perccli/perccli64 封装预置。",
		},
		"ssacli": {
			BundleReady:    true,
			Entrypoint:     "bin/ssacli",
			DownloadSource: "HPE Support / SDR（Smart Storage Administrator CLI）",
			DownloadGuide:  "适用于 HPE Smart Array (hpsa / smartpqi) 控制器。提取 ssacli 及其依赖共享库放入 lib/ 后可用 bundle-tools.sh 预置。",
		},
		"arcconf": {
			BundleReady:    true,
			Entrypoint:     "bin/arcconf",
			DownloadSource: "Microchip Adaptec 官方支持站点（MaxView / ARCCONF）",
			DownloadGuide:  "适用于 Adaptec / Microchip RAID 控制器 (aacraid / smartpqi)。提取 Linux_x64/cmdline/arcconf（或 ARM64 版本）封装预置。",
		},
		"megacli": {
			BundleReady:    true,
			Entrypoint:     "bin/MegaCli64",
			DownloadSource: "Broadcom 归档工具（已逐步被 storcli 替代）",
			DownloadGuide:  "仅老旧 MegaRAID 1078/2108 平台兜底使用；若已安装 storcli 或 perccli 则无需额外配置。",
		},
		"nvidia-smi": {
			BundleReady:    false,
			DownloadSource: "宿主机 NVIDIA 官方驱动包（nvidia-driver / cuda-drivers）",
			DownloadGuide:  "强绑定内核 nvidia.ko 驱动版本，需在目标宿主机安装对应版本 NVIDIA 驱动，不建议跨机打便携包。",
		},
		"npu-smi": {
			BundleReady:    false,
			DownloadSource: "华为昇腾社区 Ascend-hdk-npu-driver 安装包",
			DownloadGuide:  "随昇腾 NPU 宿主机驱动一同安装（默认位于 /usr/local/Ascend/driver/tools/npu-smi），需与内核驱动版本严格匹配。",
		},
		"hy-smi": {
			BundleReady:    false,
			DownloadSource: "海光光合组织 DTK / ROCm 驱动包",
			DownloadGuide:  "随海光 DCU 宿主机 DTK 驱动安装（默认 /opt/dtk/bin/hy-smi），需与内核驱动匹配。",
		},
		"amd-smi": {
			BundleReady:    false,
			DownloadSource: "AMD ROCm 官方驱动栈（amd-smi-lib）",
			DownloadGuide:  "随宿主机 ROCm 内核驱动配套安装（/opt/rocm/bin/amd-smi）。",
		},
		"rocm-smi": {
			BundleReady:    false,
			DownloadSource: "AMD ROCm / 海光 DTK 驱动栈",
			DownloadGuide:  "随宿主机驱动配套安装（/opt/rocm/bin/rocm-smi 或 /opt/dtk/bin/rocm-smi）。",
		},
		"cnmon": {
			BundleReady:    false,
			DownloadSource: "寒武纪 Neuware Driver 安装包",
			DownloadGuide:  "随寒武纪宿主机驱动安装（/usr/local/neuware/bin/cnmon），与内核驱动强绑定。",
		},
		"mthreads-gmi": {
			BundleReady:    false,
			DownloadSource: "摩尔线程 MUSA 驱动安装包",
			DownloadGuide:  "随摩尔线程宿主机驱动一起安装。",
		},
		"ixsmi": {
			BundleReady:    false,
			DownloadSource: "天数智芯 CoreX 驱动安装包",
			DownloadGuide:  "随天数智芯宿主机驱动一起安装。",
		},
		"ping": {
			BundleReady:    false,
			PkgName:        map[string]string{"apt": "iputils-ping", "dnf": "iputils", "yum": "iputils", "zypper": "iputils"}[pkgMgr],
			DownloadSource: "系统基础网络组件",
			DownloadGuide:  "用于集群节点 ICMP 连通性与延迟探测，建议直接通过系统包管理器安装。",
		},
		"ovs-vsctl": {
			BundleReady:    false,
			PkgName:        map[string]string{"apt": "openvswitch-switch", "dnf": "openvswitch", "yum": "openvswitch", "zypper": "openvswitch"}[pkgMgr],
			DownloadSource: "Open vSwitch 系统软件包",
			DownloadGuide:  "需与本机运行中的 ovsdb-server / ovs-vswitchd 协议版本匹配，建议直接在宿主机安装配套包。",
		},
		"multipath": {
			BundleReady:    false,
			PkgName:        map[string]string{"apt": "multipath-tools", "dnf": "device-mapper-multipath", "yum": "device-mapper-multipath", "zypper": "multipath-tools"}[pkgMgr],
			DownloadSource: "Linux Device-Mapper Multipath 系统包",
			DownloadGuide:  "需与宿主机 multipathd 守护进程及 /etc/multipath.conf 配置一致，建议由系统包管理器安装。",
		},
		"virsh": {
			BundleReady:    false,
			PkgName:        map[string]string{"apt": "libvirt-clients", "dnf": "libvirt-client", "yum": "libvirt-client", "zypper": "libvirt-client"}[pkgMgr],
			DownloadSource: "libvirt 客户端系统包",
			DownloadGuide:  "需与宿主机 libvirtd 版本匹配，建议通过系统包管理器安装。",
		},
		"systemctl": {
			BundleReady:    false,
			DownloadSource: "systemd 系统核心组件",
			DownloadGuide:  "由操作系统 systemd 原生提供，检查 /bin/systemctl 或 /usr/bin/systemctl。",
		},
		"crictl": {
			BundleReady:    true,
			Entrypoint:     "bin/crictl",
			DownloadSource: "kubernetes-sigs/cri-tools 官方 Release",
			DownloadGuide:  "单一静态 Go 二进制，可直接下载对应架构（amd64/arm64/loong64）Release 包用 bundle-tools.sh 预置集成。",
		},
		"nerdctl": {
			BundleReady:    true,
			Entrypoint:     "bin/nerdctl",
			DownloadSource: "containerd/nerdctl 官方 Release",
			DownloadGuide:  "单一静态 Go 二进制，可根据对应架构直接预置集成。",
		},
		"ctr": {
			BundleReady:    false,
			DownloadSource: "containerd 运行时安装包",
			DownloadGuide:  "通常随宿主机 containerd 一起安装在 /usr/bin/ctr 或 /usr/local/bin/ctr。",
		},
	}

	sp, ok := specs[tool]
	if !ok {
		return false, "", "宿主机系统包", "请确认宿主机已安装该工具并位于标准 PATH。", "", "", ""
	}
	pkgName := sp.PkgName
	if pkgName == "" && sp.PkgName != "" {
		pkgName = sp.PkgName
	}
	osInstallCmd = formatOSInstall(pkgMgr, pkgName)
	downloadSource = sp.DownloadSource
	downloadGuide = sp.DownloadGuide
	bundleReady = sp.BundleReady

	if bundleReady {
		ep := sp.Entrypoint
		if ep == "" {
			ep = "bin/" + tool
		}
		entryBase := filepath.Base(ep)
		mf := ToolManifest{
			Name:         tool,
			Version:      "实际版本",
			Architecture: archName,
			Entrypoint:   ep,
			Source:       downloadSource,
		}
		if b, err := json.Marshal(mf); err == nil {
			manifestJSON = string(b)
		}
		bundleCmd = fmt.Sprintf("./scripts/bundle-tools.sh install --tool %s --arch %s --bin /path/to/%s --version <实际版本>", tool, archName, entryBase)
		importCmd = fmt.Sprintf("./run.sh --import-tool %s-<实际版本>-linux-%s-portable.tar.gz --sha256 <可信64位SHA256>", tool, archName)
	}
	return
}

func buildToolRecommendations(prof HostProfile, needs map[string]ToolNeed, diags map[string]ToolDiag) ToolRecommendResponse {
	resp := ToolRecommendResponse{
		Profile:         prof,
		BundledSummary:  []string{},
		CommonTools:     append([]string{}, commonPresetTools...),
		Recommendations: []ToolRecommendation{},
	}

	coveredGroup := map[string]string{}
	for name, td := range diags {
		if !td.Found {
			continue
		}
		if td.Source == "预置工具" || td.Source == "便携工具" {
			resp.BundledSummary = append(resp.BundledSummary, name)
		}
		if nd, ok := needs[name]; ok {
			for _, g := range nd.Groups {
				if coveredGroup[g] == "" {
					coveredGroup[g] = name
				}
			}
		}
	}
	sort.Strings(resp.BundledSummary)

	commonSet := map[string]bool{}
	for _, c := range commonPresetTools {
		commonSet[c] = true
	}

	seen := map[string]bool{}
	var candidates []string
	// Prioritize needed tools first, then common preset tools.
	neededNames := make([]string, 0, len(needs))
	for name := range needs {
		neededNames = append(neededNames, name)
	}
	sort.Strings(neededNames)
	for _, name := range neededNames {
		if !seen[name] {
			seen[name] = true
			candidates = append(candidates, name)
		}
	}
	for _, name := range commonPresetTools {
		if !seen[name] {
			seen[name] = true
			candidates = append(candidates, name)
		}
	}

	type scored struct {
		score int
		rec   ToolRecommendation
	}
	var items []scored

	for _, name := range candidates {
		td := diags[name]
		nd, isNeeded := needs[name]
		policy := toolPolicy(name)
		bundleReady, osCmd, dlSrc, dlGuide, bCmd, iCmd, mf := toolCatalogInfo(name, prof.PkgManager, prof.Arch)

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

		status := "建议预置"
		priority := "可选"
		matched := nd.Reason
		score := 4

		switch {
		case td.RejectReason != "":
			status = "已被拒绝"
			priority = "必需"
			score = 0
		case isNeeded && !td.Found && len(allCoveredBy) > 0:
			status = "未安装（已覆盖）"
			priority = "可选"
			matched = nd.Reason + "（已由 " + strings.Join(allCoveredBy, "、") + " 覆盖）"
			score = 3
		case isNeeded && !td.Found:
			status = "缺失（需配置）"
			priority = "必需"
			score = 1
		case td.Found:
			if td.Source == "预置工具" {
				status = "已预置"
			} else if td.Source == "便携工具" {
				status = "便携工具已就绪"
			} else {
				status = "宿主机已就绪"
			}
			if isNeeded {
				priority = "必需"
				score = 2
			} else {
				priority = "常用预置"
				score = 4
			}
		default:
			// Not detected on current hardware, but listed in commonPresetTools.
			if commonSet[name] {
				status = "建议预置"
				priority = "推荐"
				if matched == "" {
					matched = "常用磁盘 / RAID 巡检工具，建议提前封装预置以便开箱即用"
				}
				score = 5
			}
		}

		items = append(items, scored{
			score: score,
			rec: ToolRecommendation{
				Tool:            name,
				Status:          status,
				Source:          td.Source,
				Path:            td.Path,
				Priority:        priority,
				MatchedHardware: matched,
				Policy:          policy,
				BundleReady:     bundleReady,
				OSInstallCmd:    osCmd,
				DownloadSource:  dlSrc,
				DownloadGuide:   dlGuide,
				BundleCmd:       bCmd,
				ImportCmd:       iCmd,
				ManifestJSON:    mf,
				RejectReason:    td.RejectReason,
			},
		})
	}

	sort.SliceStable(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score < items[j].score
		}
		return items[i].rec.Tool < items[j].rec.Tool
	})

	for _, it := range items {
		resp.Recommendations = append(resp.Recommendations, it.rec)
	}
	return resp
}

func toolRecommendReport() ToolRecommendResponse {
	pcis := pci()
	blocks := []string{}
	for _, p := range glob("/sys/block/*") {
		blocks = append(blocks, filepath.Base(p))
	}
	prof := collectHostProfile(pcis, blocks)
	needs := detectNeededTools()
	diags := map[string]ToolDiag{}
	for name := range tools {
		diags[name] = inspectTool(name)
	}
	return buildToolRecommendations(prof, needs, diags)
}
