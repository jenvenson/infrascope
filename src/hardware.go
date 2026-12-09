package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func raidCandidates(p PCI) []string {
	switch {
	case p.Driver == "megaraid_sas" || p.Vendor == "0x1000" && strings.HasPrefix(p.Class, "0x0104"):
		if p.SubVendor == "0x1028" {
			return []string{"perccli", "storcli", "storcli2"}
		}
		return []string{"storcli", "storcli2", "megacli"}
	case p.Driver == "mpi3mr":
		return []string{"storcli2"}
	case p.Driver == "hpsa" || p.Driver == "smartpqi" && p.SubVendor == "0x103c":
		return []string{"ssacli"}
	case p.Driver == "aacraid" || p.Driver == "smartpqi":
		return []string{"arcconf"}
	case p.Driver == "mpt2sas":
		return []string{"sas2ircu"}
	case p.Driver == "mpt3sas":
		return []string{"sas3ircu"}
	}
	return nil
}
func normalizeRaidLevel(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "—"
	}
	low := strings.ToLower(s)
	low = strings.TrimPrefix(low, "raid ")
	low = strings.TrimPrefix(low, "raid-")
	low = strings.TrimPrefix(low, "raid_")
	low = strings.TrimSpace(low)
	switch low {
	case "0", "raid0", "r0", "is", "stripe":
		return "RAID0"
	case "1", "raid1", "r1", "im", "mirror":
		return "RAID1"
	case "1e", "raid1e", "r1e", "ime":
		return "RAID1E"
	case "5", "raid5", "r5":
		return "RAID5"
	case "6", "raid6", "r6":
		return "RAID6"
	case "10", "1+0", "raid10", "r10":
		return "RAID10"
	case "50", "5+0", "raid50", "r50":
		return "RAID50"
	case "60", "6+0", "raid60", "r60":
		return "RAID60"
	case "00", "raid00", "r00":
		return "RAID00"
	case "linear", "concat":
		return "Linear"
	case "直通", "it", "raw":
		return "直通"
	case "simple_volume", "simple volume", "jbod", "passthrough", "pass-through":
		return "直通 (JBOD)"
	}
	if m := regexp.MustCompile(`(?i)\braid[\s_-]*(\d+e?)\b`).FindStringSubmatch(s); len(m) > 1 {
		return "RAID" + strings.ToUpper(m[1])
	}
	if strings.Contains(low, "simple") || strings.Contains(low, "jbod") || strings.Contains(low, "pass") {
		return "直通 (JBOD)"
	}
	return s
}

func parseMegaCLIRaidLevel(raw string) string {
	low := strings.ToLower(raw)
	m := regexp.MustCompile(`primary-(\d+)`).FindStringSubmatch(low)
	if len(m) < 2 {
		return normalizeRaidLevel(raw)
	}
	secM := regexp.MustCompile(`secondary-(\d+)`).FindStringSubmatch(low)
	secNum := ""
	if len(secM) > 1 {
		secNum = secM[1]
	}
	switch m[1] {
	case "0":
		return "RAID0"
	case "1":
		if secNum == "3" {
			return "RAID10"
		}
		return "RAID1"
	case "5":
		if secNum == "3" {
			return "RAID50"
		}
		return "RAID5"
	case "6":
		if secNum == "3" {
			return "RAID60"
		}
		return "RAID6"
	}
	return "RAID" + m[1]
}

var pciAddrPathRe = regexp.MustCompile(`^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$`)
var nvmeBaseDevRe = regexp.MustCompile(`^nvme\d+n\d+$`)

func formatBytesSize(sectors uint64) string {
	if sectors == 0 {
		return ""
	}
	bytes := float64(sectors) * 512.0
	const gib = 1024.0 * 1024.0 * 1024.0
	const tib = gib * 1024.0
	if bytes >= tib {
		return fmt.Sprintf("%.2f TiB", bytes/tib)
	}
	return fmt.Sprintf("%.1f GiB", bytes/gib)
}

type scsiHostInfo struct {
	Host     string
	ProcName string
	Board    string
	Product  string
	FW       string
	PCIAddr  string
}

func readSCSIHosts(sysScsiHostRoot string) (byHost map[string]scsiHostInfo, byPCI map[string]scsiHostInfo) {
	byHost = map[string]scsiHostInfo{}
	byPCI = map[string]scsiHostInfo{}
	for _, hp := range glob(filepath.Join(sysScsiHostRoot, "host*")) {
		hn := filepath.Base(hp)
		info := scsiHostInfo{
			Host:     hn,
			ProcName: read(filepath.Join(hp, "proc_name")),
			Board:    read(filepath.Join(hp, "board_name")),
			Product:  read(filepath.Join(hp, "version_product")),
			FW:       read(filepath.Join(hp, "version_fw")),
		}
		realP, err := filepath.EvalSymlinks(hp)
		if err != nil {
			realP, _ = os.Readlink(hp)
		}
		for _, seg := range strings.Split(filepath.ToSlash(realP), "/") {
			if pciAddrPathRe.MatchString(seg) {
				info.PCIAddr = strings.ToLower(seg)
			}
		}
		byHost[hn] = info
		if info.PCIAddr != "" {
			if _, exists := byPCI[info.PCIAddr]; !exists {
				byPCI[info.PCIAddr] = info
			}
		}
	}
	return byHost, byPCI
}

func isRaidOrHBADriver(drv string) bool {
	switch strings.ToLower(strings.TrimSpace(drv)) {
	case "megaraid_sas", "mpt3sas", "mpt2sas", "mpi3mr", "hpsa", "smartpqi", "aacraid", "3w-9xxx", "3w-sas", "arcmsr":
		return true
	}
	return false
}

func degradedLabel(storageMode, status string) string {
	if strings.Contains(storageMode, "直通") {
		return "不适用"
	}
	if strings.Contains(status, "降级") {
		return "已降级"
	}
	if strings.HasPrefix(status, "重建中") {
		return "重建中"
	}
	if status == "正常" {
		return "未降级"
	}
	if strings.HasPrefix(status, "异常") {
		return "异常"
	}
	return "—"
}

func collectSysfsRaidAndPassthrough(sysBlockRoot, sysScsiHostRoot string, pciByAddr map[string]PCI, cliCoveredPCI map[string]bool, r *Report) ([]Row, map[string]bool, map[string]bool) {
	out := []Row{}
	sysfsRaidPCI := map[string]bool{}
	sysfsPassPCI := map[string]bool{}
	mdSlaves := map[string]string{}
	for _, sp := range glob(filepath.Join(sysBlockRoot, "md*", "slaves", "*")) {
		mdName := filepath.Base(filepath.Dir(filepath.Dir(sp)))
		slName := filepath.Base(sp)
		mdSlaves[slName] = mdName
	}

	hostsByName, _ := readSCSIHosts(sysScsiHostRoot)

	// 1. Enumerate sd* devices
	for _, bp := range glob(filepath.Join(sysBlockRoot, "sd*")) {
		devName := filepath.Base(bp)
		devDir := filepath.Join(bp, "device")
		if _, err := os.Stat(devDir); err != nil {
			continue
		}
		realDev, err := filepath.EvalSymlinks(devDir)
		if err != nil {
			realDev, _ = os.Readlink(devDir)
		}
		if realDev == "" {
			if rb, err := filepath.EvalSymlinks(bp); err == nil {
				realDev = rb
			}
		}
		pciAddr, hostName := "", ""
		for _, seg := range strings.Split(filepath.ToSlash(realDev), "/") {
			if pciAddrPathRe.MatchString(seg) {
				pciAddr = strings.ToLower(seg)
			}
			if strings.HasPrefix(seg, "host") && len(seg) > 4 {
				if _, err := strconv.Atoi(seg[4:]); err == nil {
					hostName = seg
				}
			}
		}
		hi := hostsByName[hostName]
		if pciAddr == "" {
			pciAddr = hi.PCIAddr
		}
		pciDrv := pciByAddr[pciAddr].Driver
		if pciDrv == "" {
			pciDrv = hi.ProcName
		}

		vendor := strings.TrimSpace(read(filepath.Join(devDir, "vendor")))
		model := strings.TrimSpace(read(filepath.Join(devDir, "model")))
		sectors, _ := strconv.ParseUint(read(filepath.Join(bp, "size")), 10, 64)
		sizeStr := formatBytesSize(sectors)
		ctrlDescParts := []string{}
		if hi.Product != "" {
			ctrlDescParts = append(ctrlDescParts, hi.Product)
		} else if pciDrv != "" {
			ctrlDescParts = append(ctrlDescParts, pciDrv)
		}
		if hi.Board != "" {
			ctrlDescParts = append(ctrlDescParts, hi.Board)
		}
		if hi.FW != "" {
			ctrlDescParts = append(ctrlDescParts, "FW "+hi.FW)
		}
		ctrlDesc := strings.Join(ctrlDescParts, " · ")

		raidDevs := glob(filepath.Join(devDir, "raid_devices", "*"))
		if len(raidDevs) > 0 {
			if pciAddr != "" {
				sysfsRaidPCI[pciAddr] = true
			}
			if pciAddr != "" && cliCoveredPCI[pciAddr] {
				continue
			}
			for _, rd := range raidDevs {
				rawLvl := read(filepath.Join(rd, "level"))
				rawSt := read(filepath.Join(rd, "state"))
				resync := read(filepath.Join(rd, "resync"))
				lvl := normalizeRaidLevel(rawLvl)
				lowSt := strings.ToLower(rawSt)
				st := rawSt
				switch {
				case strings.Contains(lowSt, "degrad") || strings.Contains(lowSt, "missing"):
					st = "异常（降级）"
					if resync != "" && resync != "0" {
						st = fmt.Sprintf("异常（降级 · 同步 %s%%）", resync)
					}
					if r != nil {
						r.add("高风险", "RAID", "/dev/"+devName, fmt.Sprintf("硬件 RAID 逻辑卷 (%s) 已降级：state=%s resync=%s", lvl, rawSt, resync), "请检查物理磁盘健康/掉线情况、更换故障盘并观察重建进度")
					}
				case (resync != "" && resync != "0") || strings.Contains(lowSt, "resync") || strings.Contains(lowSt, "rebuild") || strings.Contains(lowSt, "recover"):
					st = fmt.Sprintf("重建中 (%s%%)", resync)
					if r != nil {
						r.add("警告", "RAID", "/dev/"+devName, fmt.Sprintf("硬件 RAID 逻辑卷 (%s) 正在同步/重建：resync=%s%%", lvl, resync), "关注阵列同步完成度，期间避免大负载断电或再次拔盘")
					}
				case lowSt == "active" || lowSt == "optimal" || lowSt == "ok":
					st = "正常"
				case lowSt == "dead" || lowSt == "offline" || lowSt == "failed":
					st = "异常（失效）"
					if r != nil {
						r.add("高风险", "RAID", "/dev/"+devName, fmt.Sprintf("硬件 RAID 逻辑卷 (%s) 状态异常：%s", lvl, rawSt), "立即核查阵列与数据备份状态")
					}
				}
				evParts := []string{}
				if sizeStr != "" {
					evParts = append(evParts, sizeStr)
				}
				if vendor != "" || model != "" {
					evParts = append(evParts, strings.TrimSpace(vendor+" "+model))
				}
				if ctrlDesc != "" {
					evParts = append(evParts, ctrlDesc)
				}
				evParts = append(evParts, fmt.Sprintf("sysfs=%s state=%s resync=%s", filepath.Base(rd), rawSt, resync))
				out = append(out, Row{
					"对象":      "/dev/" + devName,
					"存储模式":    "硬件 RAID 逻辑卷",
					"RAID 级别": lvl,
					"是否降级":    degradedLabel("硬件 RAID 逻辑卷", st),
					"状态":      st,
					"详情":      strings.Join(evParts, " / "),
				})
			}
			continue
		}

		if pciAddr != "" && cliCoveredPCI[pciAddr] {
			continue
		}
		if mdName, inMD := mdSlaves[devName]; inMD {
			_ = mdName
			continue
		}

		combined := strings.ToLower(vendor + " " + model)
		isVirtual := strings.Contains(combined, "logical volume") || strings.Contains(combined, "virtual disk") ||
			strings.Contains(combined, "perc ") || strings.HasPrefix(strings.ToLower(model), "mr9") ||
			strings.Contains(combined, "serveraid") || strings.Contains(combined, "powervault")
		evParts := []string{}
		if sizeStr != "" {
			evParts = append(evParts, sizeStr)
		}
		if vendor != "" || model != "" {
			evParts = append(evParts, strings.TrimSpace(vendor+" "+model))
		}
		if ctrlDesc != "" {
			evParts = append(evParts, ctrlDesc)
		}
		if isVirtual {
			if pciAddr != "" {
				sysfsRaidPCI[pciAddr] = true
			}
			out = append(out, Row{
				"对象":      "/dev/" + devName,
				"存储模式":    "硬件 RAID 虚拟盘",
				"RAID 级别": "未知（需控制器工具）",
				"是否降级":    "—",
				"状态":      "采集受限",
				"详情":      strings.Join(evParts, " / "),
			})
		} else if isRaidOrHBADriver(pciDrv) {
			if pciAddr != "" {
				sysfsPassPCI[pciAddr] = true
			}
			out = append(out, Row{
				"对象":      "/dev/" + devName,
				"存储模式":    "直通 (HBA / JBOD)",
				"RAID 级别": "直通",
				"是否降级":    "不适用",
				"状态":      "正常",
				"详情":      strings.Join(evParts, " / "),
			})
		} else {
			if pciAddr != "" {
				sysfsPassPCI[pciAddr] = true
			}
			out = append(out, Row{
				"对象":      "/dev/" + devName,
				"存储模式":    "直通 (SATA / SAS 直连)",
				"RAID 级别": "直通",
				"是否降级":    "不适用",
				"状态":      "正常",
				"详情":      strings.Join(evParts, " / "),
			})
		}
	}

	// 2. Enumerate NVMe direct-attached passthrough disks
	for _, bp := range glob(filepath.Join(sysBlockRoot, "nvme*n*")) {
		devName := filepath.Base(bp)
		if !nvmeBaseDevRe.MatchString(devName) {
			continue
		}
		if _, inMD := mdSlaves[devName]; inMD {
			continue
		}
		model := strings.TrimSpace(read(filepath.Join(bp, "device", "model")))
		sectors, _ := strconv.ParseUint(read(filepath.Join(bp, "size")), 10, 64)
		sizeStr := formatBytesSize(sectors)
		ev := sizeStr
		if model != "" {
			if ev != "" {
				ev += " / " + model
			} else {
				ev = model
			}
		}
		out = append(out, Row{
			"对象":      "/dev/" + devName,
			"存储模式":    "直通 (NVMe 直连)",
			"RAID 级别": "直通",
			"是否降级":    "不适用",
			"状态":      "正常",
			"详情":      ev,
		})
	}
	return out, sysfsRaidPCI, sysfsPassPCI
}

func raidAudit(ctx context.Context, r *Report) Section {
	s := sec("RAID 阵列", "不适用", "有 RAID 时聚焦展示各阵列级别、健康状态与降级告警；存在直通盘时展示直通设备；健康成员盘自动归并，故障成员盘单独高亮。", "对象", "存储模式", "RAID 级别", "是否降级", "状态", "详情")
	for _, p := range glob("/sys/block/md*/md") {
		name := filepath.Base(filepath.Dir(p))
		d := read(p + "/degraded")
		act := read(p + "/sync_action")
		lvl := normalizeRaidLevel(read(p + "/level"))
		state := "未知"
		if d == "0" {
			state = "正常"
			if act != "" && act != "idle" {
				state = "重建中 (" + act + ")"
			}
		} else if n(d) > 0 {
			state = "异常（降级）"
			if act != "" && act != "idle" {
				state = "异常（降级 · " + act + "）"
			}
			r.add("高风险", "RAID", "/dev/"+name, fmt.Sprintf("软件 RAID (%s) 阵列已降级，缺失成员数：%s", lvl, d), "核对 /proc/mdstat、故障成员磁盘并安排更换恢复冗余")
		} else if act != "" && act != "idle" {
			state = act
		}
		s.Rows = append(s.Rows, Row{
			"对象":      "/dev/" + name,
			"存储模式":    "软件 RAID (mdadm)",
			"RAID 级别": lvl,
			"是否降级":    degradedLabel("软件 RAID (mdadm)", state),
			"状态":      state,
			"详情":      "degraded=" + d + " sync=" + act + " " + read(p+"/sync_completed"),
		})
	}
	allPCI := pci()
	pciByAddr := map[string]PCI{}
	for _, item := range allPCI {
		pciByAddr[strings.ToLower(item.Addr)] = item
	}
	_, hostByPCI := readSCSIHosts("/sys/class/scsi_host")

	used := map[string]bool{}
	toolOK := map[string]bool{}
	cliCoveredPCI := map[string]bool{}
	type ctrlFallback struct {
		addr string
		row  Row
	}
	var ctrlFallbacks []ctrlFallback
	type pendingMissingCLI struct {
		addr   string
		cands  []string
		driver string
	}
	var missingCLIs []pendingMissingCLI

	if _, e := os.ReadDir("/sys/bus/pci/devices"); e != nil && len(s.Rows) == 0 {
		s.State = "采集受限"
	}
	for _, p := range allPCI {
		c := raidCandidates(p)
		if len(c) == 0 && !strings.HasPrefix(p.Class, "0x0104") {
			continue
		}
		pAddr := strings.ToLower(p.Addr)
		hi := hostByPCI[pAddr]
		ctrlEv := "驱动 " + p.Driver + " · 候选 " + strings.Join(c, ", ")
		ctrlShort := ""
		if hi.Product != "" || hi.Board != "" || hi.FW != "" {
			extra := []string{}
			if hi.Product != "" {
				extra = append(extra, hi.Product)
			}
			if hi.Board != "" {
				extra = append(extra, hi.Board)
			}
			if hi.FW != "" {
				extra = append(extra, "FW "+hi.FW)
			}
			ctrlShort = strings.Join(extra, " / ")
			ctrlEv = ctrlShort + " · " + ctrlEv
		}
		ctrlModel := p.Vendor + ":" + p.Device
		if hi.Board != "" {
			ctrlModel = hi.Board + " (" + ctrlModel + ")"
		}
		ctrlFallbacks = append(ctrlFallbacks, ctrlFallback{
			addr: pAddr,
			row:  Row{"对象": p.Addr, "存储模式": "RAID / HBA 控制器", "RAID 级别": ctrlModel, "是否降级": "—", "状态": "已发现", "详情": ctrlEv},
		})

		appendWithCtrl := func(rows []Row) {
			for i := range rows {
				if ctrlShort != "" && !strings.Contains(rows[i]["详情"], ctrlShort) {
					if rows[i]["详情"] != "" {
						rows[i]["详情"] = ctrlShort + " · " + rows[i]["详情"]
					} else {
						rows[i]["详情"] = ctrlShort
					}
				}
			}
			s.Rows = append(s.Rows, rows...)
		}

		found := false
		for _, t := range c {
			if q, _ := toolPath(t); q == "" {
				continue
			}
			found = true
			if used[t] {
				if toolOK[t] {
					cliCoveredPCI[pAddr] = true
				}
				continue
			}
			used[t] = true
			if t == "storcli" || t == "storcli2" || t == "perccli" { // query virtual and physical drives directly; command-level failures stay unknown
				anyOK := false
				for _, q := range [][]string{{"/call/vall", "show", "J"}, {"/call/eall/sall", "show", "J"}} {
					x, err := runTool(ctx, t, q...)
					if err == nil {
						anyOK = true
						rows, ok := parseRaidJSON(x, t, r)
						appendWithCtrl(rows)
						if ok {
							toolOK[t] = true
							cliCoveredPCI[pAddr] = true
						} else {
							r.add("采集受限", "RAID", t, "返回未包含可识别的磁盘状态", "核对控制器及厂商输出格式")
						}
					} else {
						r.add("采集受限", "RAID", t, err.Error(), "确认工具与控制器、运行库及权限兼容")
					}
				}
				if !anyOK {
					continue
				}
				break
			}
			if t == "sas2ircu" || t == "sas3ircu" {
				b, e := runTool(ctx, t, "LIST")
				if e != nil {
					r.add("采集受限", "RAID", p.Addr, t+" 执行失败："+e.Error(), "确认工具与控制器、运行库及权限兼容")
					continue
				}
				ids := ircuIDs(string(b))
				if len(ids) == 0 {
					r.add("采集受限", "RAID", t, "LIST 未发现可识别控制器", "检查 HBA/IR 模式及工具版本")
				}
				for _, id := range ids {
					v, e := runTool(ctx, t, id, "DISPLAY")
					if e != nil {
						r.add("采集受限", "RAID", t+" "+id, e.Error(), "核对控制器及权限")
						continue
					}
					rows := parseIRCU(string(v), t+" C"+id, r)
					appendWithCtrl(rows)
					if len(rows) > 0 {
						toolOK[t] = true
						cliCoveredPCI[pAddr] = true
					} else {
						r.add("采集受限", "RAID", t+" C"+id, "DISPLAY 无可识别卷状态", "人工核对输出")
						s.Rows = append(s.Rows, Row{"对象": t + " C" + id, "存储模式": "原始证据", "RAID 级别": "—", "是否降级": "—", "状态": "待核验", "详情": clip(string(v), 8000)})
					}
				}
				break
			}
			if t == "ssacli" {
				b, e := runTool(ctx, t, "ctrl", "all", "show", "config", "detail")
				if e != nil {
					r.add("采集受限", "RAID", p.Addr, t+" 执行失败："+e.Error(), "确认工具与控制器、运行库及权限兼容")
					continue
				}
				rows := parseSSACLI(string(b), r)
				appendWithCtrl(rows)
				if len(rows) > 0 {
					toolOK[t] = true
					cliCoveredPCI[pAddr] = true
				} else {
					s.Rows = append(s.Rows, Row{"对象": t, "存储模式": "厂商原始输出", "RAID 级别": "—", "是否降级": "—", "状态": "待核验", "详情": clip(string(b), 6000)})
					r.add("采集受限", "RAID", t, "输出未包含可识别的逻辑盘或物理盘状态", "人工核对虚拟盘与物理盘状态")
				}
				break
			}
			if t == "arcconf" {
				b, e := runTool(ctx, t, "LIST")
				if e != nil {
					r.add("采集受限", "RAID", p.Addr, t+" 执行失败："+e.Error(), "确认工具与控制器、运行库及权限兼容")
					continue
				}
				ids := arcconfIDs(string(b))
				if len(ids) == 0 {
					ids = []string{"1"}
				}
				for _, id := range ids {
					v, err := runTool(ctx, t, "GETCONFIG", id, "AL")
					if err != nil {
						r.add("采集受限", "RAID", t+" C"+id, err.Error(), "核对控制器及权限")
						continue
					}
					rows := parseArcconf(string(v), t+" C"+id, r)
					appendWithCtrl(rows)
					if len(rows) > 0 {
						toolOK[t] = true
						cliCoveredPCI[pAddr] = true
					} else {
						s.Rows = append(s.Rows, Row{"对象": t + " C" + id, "存储模式": "厂商原始输出", "RAID 级别": "—", "是否降级": "—", "状态": "待核验", "详情": clip(string(v), 6000)})
						r.add("采集受限", "RAID", t+" C"+id, "GETCONFIG 无可识别设备状态", "人工核对虚拟盘与物理盘状态")
					}
				}
				break
			}
			if t == "megacli" {
				ld, e := runTool(ctx, t, "-LDInfo", "-Lall", "-aALL")
				if e != nil {
					r.add("采集受限", "RAID", p.Addr, t+" 执行失败："+e.Error(), "确认工具与控制器、运行库及权限兼容")
					continue
				}
				pd, pdErr := runTool(ctx, t, "-PDList", "-aALL")
				if pdErr != nil {
					r.add("采集受限", "RAID", t, "物理盘查询失败："+pdErr.Error(), "人工核对物理盘状态")
				}
				rows := parseMegaCLI(string(ld), string(pd), r)
				appendWithCtrl(rows)
				if len(rows) > 0 {
					toolOK[t] = true
					cliCoveredPCI[pAddr] = true
				} else {
					s.Rows = append(s.Rows, Row{"对象": t, "存储模式": "厂商原始输出", "RAID 级别": "—", "是否降级": "—", "状态": "待核验", "详情": clip(string(ld), 6000)})
					r.add("采集受限", "RAID", t, "输出未包含可识别的虚拟盘或物理盘状态", "人工核对虚拟盘与物理盘状态")
				}
				break
			}
		}
		if !found {
			missingCLIs = append(missingCLIs, pendingMissingCLI{addr: pAddr, cands: c, driver: p.Driver})
		}
	}

	sysfsRows, sysfsRaidPCI, sysfsPassPCI := collectSysfsRaidAndPassthrough("/sys/block", "/sys/class/scsi_host", pciByAddr, cliCoveredPCI, r)
	s.Rows = append(s.Rows, sysfsRows...)

	for _, cf := range ctrlFallbacks {
		if !cliCoveredPCI[cf.addr] && !sysfsRaidPCI[cf.addr] && !sysfsPassPCI[cf.addr] {
			s.Rows = append(s.Rows, cf.row)
		}
	}

	for _, mc := range missingCLIs {
		if sysfsRaidPCI[mc.addr] {
			r.add("采集受限", "RAID", mc.addr, fmt.Sprintf("已通过内核 sysfs 识别 RAID 级别与降级状态；缺少控制器 CLI (%s) 仅影响底层物理成员盘槽位采集", strings.Join(mc.cands, "/")), "如需排查硬件 RAID 物理槽位与 SMART 故障盘，可按需在「工具中心」安装 "+strings.Join(mc.cands, " 或 "))
		} else {
			r.add("采集受限", "RAID", mc.addr, "未找到适用的控制器工具", "导入厂商兼容便携 CLI（"+strings.Join(mc.cands, "/")+"）以核查底层物理成员盘")
		}
	}

	if len(s.Rows) > 0 {
		s.State = "已采集"
	}
	return s
}
func clip(s string, l int) string {
	a := []rune(s)
	if len(a) > l {
		return string(a[:l]) + "…"
	}
	return s
}
func parseRaidJSON(b []byte, tool string, r *Report) ([]Row, bool) {
	var v map[string]any
	if json.Unmarshal(b, &v) != nil {
		return nil, false
	}
	cs, ok := v["Controllers"].([]any)
	if !ok {
		return nil, false
	}
	rows := []Row{}
	for _, a := range cs {
		c, ok := a.(map[string]any)
		if !ok {
			continue
		}
		cmd, _ := c["Command Status"].(map[string]any)
		if !strings.EqualFold(fmt.Sprint(cmd["Status"]), "Success") {
			continue
		}
		rd, _ := c["Response Data"].(map[string]any)
		keys := make([]string, 0, len(rd))
		for k := range rd {
			keys = append(keys, k)
		}
		isVDKey := func(s string) bool {
			low := strings.ToLower(s)
			return strings.Contains(low, "virtual") || strings.Contains(low, "vd list")
		}
		sort.Slice(keys, func(i, j int) bool {
			vi, vj := isVDKey(keys[i]), isVDKey(keys[j])
			if vi != vj {
				return vi
			}
			return keys[i] < keys[j]
		})
		for _, k := range keys {
			raw := rd[k]
			arr, ok := raw.([]any)
			if !ok {
				continue
			}
			for _, item := range arr {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				state, ok := m["State"].(string)
				if !ok {
					continue
				}
				id := ""
				kind := ""
				level := "—"
				isVD := false
				isPassthrough := false
				if x, ok := m["DG/VD"]; ok {
					id = fmt.Sprint(x)
					isVD = true
					kind = "硬件 RAID 虚拟盘"
					if tStr := strings.TrimSpace(fmt.Sprint(m["TYPE"])); tStr != "" && tStr != "<nil>" {
						level = normalizeRaidLevel(tStr)
					}
				} else if x, ok := m["EID:Slt"]; ok {
					id = fmt.Sprint(x)
					lowSt := strings.ToLower(state)
					switch {
					case lowSt == "jbod":
						kind = "直通 (JBOD)"
						level = "直通"
						isPassthrough = true
					case lowSt == "ghs" || lowSt == "dhs" || strings.Contains(lowSt, "spare"):
						kind = "热备盘"
						level = "热备"
					case lowSt == "ugood" || lowSt == "unconfigured(good)":
						kind = "未配置物理盘"
						level = "空闲物理盘"
					default:
						kind = "RAID 成员盘"
						if dg := strings.TrimSpace(fmt.Sprint(m["DG"])); dg != "" && dg != "<nil>" && dg != "-" {
							level = "DG " + dg
						}
					}
				}
				if id == "" {
					continue
				}
				stNorm, sev := classifyRaidStatus(state)
				if !isVD && !isPassthrough && sev == "" && stNorm == "正常" {
					continue
				}
				evParts := []string{k, state}
				if sz := strings.TrimSpace(fmt.Sprint(m["Size"])); sz != "" && sz != "<nil>" {
					evParts = append(evParts, sz)
				}
				if mod := strings.TrimSpace(fmt.Sprint(m["Model"])); mod != "" && mod != "<nil>" {
					evParts = append(evParts, mod)
				}
				obj := tool + " C" + fmt.Sprint(cmd["Controller"]) + " " + id
				appendRaidRow(&rows, obj, kind, level, state, strings.Join(evParts, " / "), r)
			}
		}
	}
	return rows, len(rows) > 0
}
func diskAudit(ctx context.Context, r *Report) Section {
	s := sec("磁盘健康", "已采集", "结合 SMART/NVMe 细粒度错误计数、后台滑动窗口 P95/P99 延迟毛刺、同组盘离群比对与内核 I/O 错包识别慢盘/亚健康盘。", "设备", "型号", "容量 GiB", "类型", "健康", "慢盘 / 性能画像", "证据")
	smartIssuesByDev := map[string][]string{}
	for _, p := range glob("/sys/block/*") {
		name := filepath.Base(p)
		if isIgnoredPerfBlock(name) {
			continue
		}
		size := n(read(p+"/size")) * 512 / 1073741824
		typ := "块设备"
		if read(p+"/queue/rotational") == "1" {
			typ = "旋转介质"
		}
		if strings.HasPrefix(name, "nvme") {
			typ = "NVMe"
		}
		state := "未知"
		evidence := "未完成物理介质健康检查"
		if strings.HasPrefix(name, "sd") || strings.HasPrefix(name, "nvme") {
			dev := "/dev/" + name
			if st, e := os.Stat(dev); e == nil && st.Mode()&os.ModeDevice != 0 {
				if strings.HasPrefix(name, "nvme") {
					state, evidence = checkNVMeHealth(ctx, name, dev, r)
					if state == "NVMe 异常" || state == "NVMe 警告" {
						smartIssuesByDev[name] = []string{state + "：" + evidence}
						recordSmartDetail(name, DiskSmartDetail{HasStatus: true, Passed: state != "NVMe 异常", Issues: smartIssuesByDev[name], Summary: evidence})
					} else if state == "NVMe 正常" {
						recordSmartDetail(name, DiskSmartDetail{HasStatus: true, Passed: true, Summary: evidence})
					}
				} else if q, _ := toolPath("smartctl"); q != "" {
					b, _ := runTool(ctx, "smartctl", "-n", "standby", "-H", "-A", "-j", dev)
					if sd, ok := parseSATASmartJSON(b); ok {
						if len(sd.Issues) > 0 {
							smartIssuesByDev[name] = sd.Issues
						}
						recordSmartDetail(name, sd)
						if sd.HasStatus && !sd.Passed {
							state = "SMART 失败"
							r.add("高风险", "磁盘", name, "SMART 健康检查失败", "检查磁盘及数据备份")
						} else if hasSevereSmartIssue(sd.Issues) {
							state = "SMART 异常"
							r.add("高风险", "磁盘", name, "SMART 存在严重介质/待重映射错误："+strings.Join(sd.Issues, "; "), "安排业务迁移并尽快更换磁盘")
						} else if len(sd.Issues) > 0 {
							state = "SMART 警告"
							r.add("警告", "磁盘", name, "SMART 存在亚健康前兆错误："+strings.Join(sd.Issues, "; "), "核查 SATA/SAS 线缆背板与介质坏块增长趋势")
						} else if sd.HasStatus && sd.Passed {
							state = "SMART 通过"
						}
						if sd.Summary != "" {
							evidence = "smartctl -A · " + sd.Summary
						} else {
							evidence = "smartctl -H/-A"
						}
					}
				}
			}
		}
		s.Rows = append(s.Rows, Row{"设备": name, "型号": read(p + "/device/model"), "容量 GiB": f(size), "类型": typ, "健康": state, "慢盘 / 性能画像": "分析中", "证据": evidence})
	}

	profiles := getDiskPerfProfilesForAudit(ctx, smartIssuesByDev)
	for i := range s.Rows {
		name := s.Rows[i]["设备"]
		if prof, ok := profiles[name]; ok {
			var parts []string
			if prof.ActiveSamples > 0 {
				parts = append(parts, fmt.Sprintf("%s · P95 %.1fms / 峰值 %.1fms", prof.Status, prof.P95AwaitMs, prof.MaxAwaitMs))
			} else {
				parts = append(parts, prof.Status)
			}
			if prof.SpikeCount > 0 {
				parts = append(parts, fmt.Sprintf("毛刺 %d (低载 %d)", prof.SpikeCount, prof.LowLoadSpikeCount))
			}
			if prof.IsOutlier {
				parts = append(parts, "同组离群")
			}
			if prof.IOErrDelta > 0 {
				parts = append(parts, fmt.Sprintf("ΔIO错=%d", prof.IOErrDelta))
			}
			if len(prof.DmesgErrors) > 0 {
				parts = append(parts, fmt.Sprintf("内核错=%d", len(prof.DmesgErrors)))
			}
			s.Rows[i]["慢盘 / 性能画像"] = strings.Join(parts, " · ")
			if prof.Severity != "" && r != nil {
				r.add(prof.Severity, "磁盘", name, "磁盘慢盘/亚健康检测命中："+prof.Diagnosis, "关注性能监控中的延迟毛刺，排查背板线缆/SMART错误并准备更换慢盘")
			}
		} else {
			s.Rows[i]["慢盘 / 性能画像"] = "未纳入采集"
		}
	}

	if len(s.Rows) == 0 {
		s.State = "未知"
	}
	return s
}

type NVMeHealth struct {
	CriticalWarning int
	TempC           int
	AvailSpare      int
	SpareThresh     int
	PercentUsed     int
	MediaErrors     int64
	ErrLogEntries   int64
	HasTemp         bool
	HasSpare        bool
	HasThresh       bool
	HasUsed         bool
}

func parseNVMeSmart(b []byte) (NVMeHealth, bool) {
	var h NVMeHealth
	type nvmeJSON struct {
		CriticalWarning *int   `json:"critical_warning"`
		Temperature     *int   `json:"temperature"`
		AvailSpare      *int   `json:"avail_spare"`
		AvailableSpare  *int   `json:"available_spare"`
		SpareThresh     *int   `json:"spare_thresh"`
		SpareThreshold  *int   `json:"available_spare_threshold"`
		PercentUsed     *int   `json:"percent_used"`
		PercentageUsed  *int   `json:"percentage_used"`
		MediaErrors     *int64 `json:"media_errors"`
		NumErrLogs      *int64 `json:"num_err_log_entries"`
	}
	var smartctlWrap struct {
		NVMeLog *nvmeJSON `json:"nvme_smart_health_information_log"`
	}
	var direct nvmeJSON
	if json.Unmarshal(b, &smartctlWrap) == nil && smartctlWrap.NVMeLog != nil {
		direct = *smartctlWrap.NVMeLog
	} else if json.Unmarshal(b, &direct) != nil {
		direct = nvmeJSON{}
	}
	if direct.CriticalWarning != nil || direct.Temperature != nil || direct.AvailSpare != nil || direct.AvailableSpare != nil || direct.PercentUsed != nil || direct.PercentageUsed != nil || direct.MediaErrors != nil {
		if direct.CriticalWarning != nil {
			h.CriticalWarning = *direct.CriticalWarning
		}
		if direct.Temperature != nil {
			h.TempC = normNVMeTemp(*direct.Temperature)
			h.HasTemp = true
		}
		if direct.AvailSpare != nil {
			h.AvailSpare = *direct.AvailSpare
			h.HasSpare = true
		} else if direct.AvailableSpare != nil {
			h.AvailSpare = *direct.AvailableSpare
			h.HasSpare = true
		}
		if direct.SpareThresh != nil {
			h.SpareThresh = *direct.SpareThresh
			h.HasThresh = true
		} else if direct.SpareThreshold != nil {
			h.SpareThresh = *direct.SpareThreshold
			h.HasThresh = true
		}
		if direct.PercentUsed != nil {
			h.PercentUsed = *direct.PercentUsed
			h.HasUsed = true
		} else if direct.PercentageUsed != nil {
			h.PercentUsed = *direct.PercentageUsed
			h.HasUsed = true
		}
		if direct.MediaErrors != nil {
			h.MediaErrors = *direct.MediaErrors
		}
		if direct.NumErrLogs != nil {
			h.ErrLogEntries = *direct.NumErrLogs
		}
		return h, true
	}
	parsed := false
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		numStr := firstIntToken(v)
		if numStr == "" {
			continue
		}
		val, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			continue
		}
		switch k {
		case "critical_warning":
			h.CriticalWarning = int(val)
			parsed = true
		case "temperature":
			h.TempC = normNVMeTemp(int(val))
			h.HasTemp = true
			parsed = true
		case "available_spare":
			h.AvailSpare = int(val)
			h.HasSpare = true
			parsed = true
		case "available_spare_threshold":
			h.SpareThresh = int(val)
			h.HasThresh = true
			parsed = true
		case "percentage_used":
			h.PercentUsed = int(val)
			h.HasUsed = true
			parsed = true
		case "media_errors":
			h.MediaErrors = val
			parsed = true
		case "num_err_log_entries":
			h.ErrLogEntries = val
			parsed = true
		}
	}
	return h, parsed
}

func normNVMeTemp(t int) int {
	if t > 200 {
		return t - 273
	}
	return t
}

func firstIntToken(s string) string {
	re := regexp.MustCompile(`-?\d+`)
	return re.FindString(s)
}

func evalNVMeHealth(name string, h NVMeHealth, smartPassed *bool, r *Report) (string, string) {
	spareStr := "未知"
	if h.HasSpare {
		spareStr = fmt.Sprintf("%d%%", h.AvailSpare)
		if h.HasThresh {
			spareStr += fmt.Sprintf("（阈值 %d%%）", h.SpareThresh)
		}
	}
	tempStr := "未知"
	if h.HasTemp {
		tempStr = fmt.Sprintf("%d°C", h.TempC)
	}
	usedStr := "未知"
	if h.HasUsed {
		usedStr = fmt.Sprintf("%d%%", h.PercentUsed)
	}
	ev := fmt.Sprintf("温度 %s；可用备用块 %s；已用寿命 %s；介质错误 %d；错误日志 %d", tempStr, spareStr, usedStr, h.MediaErrors, h.ErrLogEntries)
	highRisk := []string{}
	warns := []string{}
	if smartPassed != nil && !*smartPassed {
		highRisk = append(highRisk, "SMART 健康检查未通过")
	}
	if h.CriticalWarning != 0 {
		highRisk = append(highRisk, fmt.Sprintf("critical_warning=0x%x", h.CriticalWarning))
	}
	if h.MediaErrors > 0 {
		highRisk = append(highRisk, fmt.Sprintf("介质错误 %d", h.MediaErrors))
	}
	if h.HasSpare && h.HasThresh && h.SpareThresh > 0 && h.AvailSpare < h.SpareThresh {
		highRisk = append(highRisk, fmt.Sprintf("可用备用块 %d%% 低于阈值 %d%%", h.AvailSpare, h.SpareThresh))
	}
	if h.HasUsed && h.PercentUsed >= 100 {
		highRisk = append(highRisk, fmt.Sprintf("已用寿命 %d%%", h.PercentUsed))
	} else if h.HasUsed && h.PercentUsed >= 90 {
		warns = append(warns, fmt.Sprintf("已用寿命 %d%%", h.PercentUsed))
	}
	if h.HasTemp && h.TempC >= 80 {
		highRisk = append(highRisk, fmt.Sprintf("温度过高 %d°C", h.TempC))
	} else if h.HasTemp && h.TempC >= 70 {
		warns = append(warns, fmt.Sprintf("温度偏高 %d°C", h.TempC))
	}
	if len(highRisk) > 0 {
		r.add("高风险", "磁盘", name, "NVMe 异常："+strings.Join(highRisk, "，"), "检查 NVMe 健康日志、散热并安排备份更换")
		return "NVMe 异常", ev
	}
	if len(warns) > 0 {
		r.add("警告", "磁盘", name, "NVMe 预警："+strings.Join(warns, "，"), "关注 NVMe 磨损与机箱散热")
		return "NVMe 警告", ev
	}
	return "NVMe 正常", ev
}

func checkNVMeHealth(ctx context.Context, name, dev string, r *Report) (string, string) {
	if q, _ := toolPath("nvme"); q != "" {
		if b, e := runTool(ctx, "nvme", "smart-log", "-o", "json", dev); e == nil {
			if h, ok := parseNVMeSmart(b); ok {
				return evalNVMeHealth(name, h, nil, r)
			}
		}
		if b, e := runTool(ctx, "nvme", "smart-log", dev); e == nil {
			if h, ok := parseNVMeSmart(b); ok {
				return evalNVMeHealth(name, h, nil, r)
			}
		}
	}
	if q, _ := toolPath("smartctl"); q != "" {
		b, _ := runTool(ctx, "smartctl", "-n", "standby", "-H", "-A", "-j", dev)
		var m struct {
			SmartStatus *struct {
				Passed bool `json:"passed"`
			} `json:"smart_status"`
		}
		var passed *bool
		if json.Unmarshal(b, &m) == nil && m.SmartStatus != nil {
			passed = &m.SmartStatus.Passed
		}
		if h, ok := parseNVMeSmart(b); ok {
			return evalNVMeHealth(name, h, passed, r)
		}
		if passed != nil {
			if *passed {
				return "SMART 通过", "smartctl -H"
			}
			r.add("高风险", "磁盘", name, "SMART 健康检查失败", "检查磁盘及数据备份")
			return "SMART 失败", "smartctl -H"
		}
	}
	return "未知", "未完成物理介质健康检查"
}

func gpuVendorName(vendor string) string {
	switch strings.ToLower(vendor) {
	case "0x10de":
		return "NVIDIA"
	case "0x1002":
		return "AMD"
	case "0x19e5":
		return "华为昇腾"
	case "0x1d94":
		return "海光 DCU"
	case "0xcabc":
		return "寒武纪 MLU"
	case "0x1ed5":
		return "摩尔线程"
	case "0x1e3e":
		return "天数智芯"
	case "0x1e52":
		return "昆仑芯"
	case "0x8086":
		return "Intel"
	}
	return vendor
}

func isBMCDisplay(p PCI) bool {
	v := strings.ToLower(p.Vendor)
	d := strings.ToLower(p.Device)
	if v == "0x1a03" || v == "0x102b" {
		return true
	}
	return v == "0x19e5" && (d == "0x1711" || d == "0x1710")
}

func normPCI(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	parts := strings.Split(s, ":")
	if len(parts) == 3 {
		dom := strings.TrimLeft(parts[0], "0")
		if dom == "" {
			dom = "0"
		}
		return dom + ":" + parts[1] + ":" + parts[2]
	}
	return s
}

func matchPCIAddr(reported, sysfs string) bool {
	a := normPCI(reported)
	b := normPCI(sysfs)
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	return !strings.Contains(a, ":") && strings.HasSuffix(b, ":"+a) || (strings.Count(a, ":") == 1 && strings.HasSuffix(b, ":"+a))
}

func gpuAudit(ctx context.Context, r *Report) Section {
	s := sec("GPU 与算力", "不适用", "BMC 显示芯片不视为算力卡（已排除 ASPEED、Matrox 及华为 Hi171x）；NVIDIA 卡额外采集风扇、频率、PCIe 链路、降频原因与内核 Xid 掉卡日志。", "设备", "厂商 / 型号", "驱动", "利用率 %", "显存 MiB", "温度 °C", "功耗 W", "风扇 / 频率", "PCIe 链路", "健康 / 降频", "状态")
	vendors := map[string]bool{}
	if _, e := os.ReadDir("/sys/bus/pci/devices"); e != nil {
		s.State = "采集受限"
	}
	for _, p := range pci() {
		if !strings.HasPrefix(p.Class, "0x03") && !strings.HasPrefix(p.Class, "0x12") {
			continue
		}
		if isBMCDisplay(p) {
			continue
		}
		s.State = "已发现"
		v := strings.ToLower(p.Vendor)
		vendors[v] = true
		state := "指标采集受限"
		if p.Driver == "" {
			state = "未发现绑定驱动"
		}
		s.Rows = append(s.Rows, Row{"设备": p.Addr, "厂商 / 型号": gpuVendorName(v) + " (" + p.Vendor + ":" + p.Device + ")", "驱动": p.Driver, "状态": state})
	}
	if vendors["0x10de"] {
		th := loadAlertThresholds()
		xmlMatched := false
		if xb, xe := runTool(ctx, "nvidia-smi", "-q", "-x"); xe == nil {
			if _, _, gpus, pe := parseNvidiaSMIQueryXML(xb); pe == nil && len(gpus) > 0 {
				for i := range gpus {
					g := &gpus[i]
					evaluateGPUDeviceHealth(g, th)
					memStr := ""
					if g.MemTotalMiB > 0 {
						memStr = fmt.Sprintf("%.0f / %.0f", g.MemUsedMiB, g.MemTotalMiB)
					}
					pwrStr := fmt.Sprintf("%.1f", g.PowerDrawW)
					if g.PowerLimitW > 0 {
						pwrStr = fmt.Sprintf("%.1f / %.0f", g.PowerDrawW, g.PowerLimitW)
					}
					fanClkParts := []string{}
					if g.HasFan {
						fanClkParts = append(fanClkParts, fmt.Sprintf("风扇 %.0f%%", g.FanSpeedPct))
					}
					if g.ClockGraphicsMHz > 0 {
						fanClkParts = append(fanClkParts, fmt.Sprintf("核心 %.0fMHz", g.ClockGraphicsMHz))
					}
					if g.ClockMemMHz > 0 {
						fanClkParts = append(fanClkParts, fmt.Sprintf("显存 %.0fMHz", g.ClockMemMHz))
					}
					pcieStr := ""
					if g.PCIeGenCur > 0 || g.PCIeWidthCur > 0 {
						pcieStr = fmt.Sprintf("Gen%d x%d", g.PCIeGenCur, g.PCIeWidthCur)
						if g.PCIeGenMax > 0 && g.PCIeWidthMax > 0 {
							pcieStr += fmt.Sprintf(" (上限 Gen%d x%d)", g.PCIeGenMax, g.PCIeWidthMax)
						}
					}
					healthStr := g.Status
					if len(g.ThrottleReasons) > 0 {
						healthStr += " · " + strings.Join(g.ThrottleReasons, "、")
					}
					for _, row := range s.Rows {
						if matchPCIAddr(g.BusID, row["设备"]) {
							xmlMatched = true
							row["状态"] = "已采集"
							if g.Name != "" {
								row["厂商 / 型号"] = g.Name
							}
							if g.DriverVersion != "" {
								row["驱动"] = g.DriverVersion
							}
							row["利用率 %"] = fmt.Sprintf("%.0f", g.UtilGPUPct)
							if memStr != "" {
								row["显存 MiB"] = memStr
							}
							row["温度 °C"] = fmt.Sprintf("%.0f", g.TempC)
							row["功耗 W"] = pwrStr
							if len(fanClkParts) > 0 {
								row["风扇 / 频率"] = strings.Join(fanClkParts, " · ")
							}
							if pcieStr != "" {
								row["PCIe 链路"] = pcieStr
							}
							row["健康 / 降频"] = healthStr
							break
						}
					}
					for _, iss := range g.Issues {
						lvl := "警告"
						if g.Status == "异常" && (strings.Contains(iss, "严重") || strings.Contains(iss, "停转") || strings.Contains(iss, "刹车") || strings.Contains(iss, "ECC")) {
							lvl = "高风险"
						}
						r.add(lvl, "GPU", g.BusID, iss, "核查算力卡供电、散热风道、PCIe 槽位与驱动运行状态")
					}
				}
				dmesgOut, derr := runTool(ctx, "dmesg", "-T")
				if derr != nil {
					dmesgOut, _ = runTool(ctx, "dmesg")
				}
				for _, ev := range parseNvidiaXidDmesg(string(dmesgOut)) {
					r.add(ev.Severity, "GPU", firstNonEmptyStr(ev.BusID, "NVIDIA"), fmt.Sprintf("内核 Xid %d：%s", ev.Code, ev.Meaning), ev.Advice)
				}
			}
		}
		if !xmlMatched {
			b, e := runTool(ctx, "nvidia-smi", "--query-gpu=pci.bus_id,name,driver_version,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw", "--format=csv,noheader,nounits")
			if e == nil {
				parseNvidiaCSV(b, s.Rows, r)
			} else {
				r.add("采集受限", "GPU", "NVIDIA", e.Error(), "确认已有驱动和匹配的 NVIDIA-SMI；不自动安装驱动")
			}
		}
	}
	if vendors["0x19e5"] {
		b, e := runTool(ctx, "npu-smi", "info")
		if e == nil {
			if parseNPUSMI(string(b), s.Rows, r) == 0 {
				r.add("采集受限", "GPU", "华为昇腾", "npu-smi info 未解析出有效设备指标", "人工核对 npu-smi info 输出")
			}
		} else {
			r.add("采集受限", "GPU", "华为昇腾", e.Error(), "确认已有驱动和匹配的 npu-smi；不自动安装驱动")
		}
	}
	if vendors["0x1d94"] {
		b, e := runTool(ctx, "hy-smi", "--showbus", "--showproductname", "--showuse", "--showmeminfo", "vram", "--showtemp", "--showpower", "--json")
		toolName := "hy-smi"
		if e != nil {
			b, e = runTool(ctx, "rocm-smi", "--showbus", "--showproductname", "--showuse", "--showmeminfo", "vram", "--showtemp", "--showpower", "--json")
			toolName = "rocm-smi"
		}
		if e == nil {
			if parseROCmJSON(b, toolName, s.Rows, r) == 0 {
				r.add("采集受限", "GPU", "海光 DCU", toolName+" JSON 未解析出有效设备指标", "核对驱动与管理工具版本")
			}
		} else {
			r.add("采集受限", "GPU", "海光 DCU", e.Error(), "确认已有 DTK 驱动与 hy-smi/rocm-smi")
		}
	}
	if vendors["0x1002"] {
		b, e := runTool(ctx, "amd-smi", "metric", "--json")
		if e == nil && parseAMDSMIJSON(b, s.Rows, r) > 0 {
		} else {
			rb, re := runTool(ctx, "rocm-smi", "--showbus", "--showproductname", "--showuse", "--showmeminfo", "vram", "--showtemp", "--showpower", "--json")
			if re == nil {
				if parseROCmJSON(rb, "rocm-smi", s.Rows, r) == 0 {
					r.add("采集受限", "GPU", "AMD", "rocm-smi JSON 未解析出有效设备指标", "核对驱动与工具版本")
				}
			} else if e != nil {
				r.add("采集受限", "GPU", "AMD", e.Error(), "确认已有 amd-smi 或 rocm-smi；不自动安装驱动")
			} else {
				r.add("采集受限", "GPU", "AMD", "amd-smi 未解析出有效指标且 rocm-smi 不可用", "核对驱动与工具输出")
			}
		}
	}
	if vendors["0xcabc"] {
		b, e := runTool(ctx, "cnmon", "info", "-j")
		if e != nil {
			b, e = runTool(ctx, "cnmon")
		}
		if e == nil {
			if parseCNMon(b, s.Rows, r) == 0 {
				r.add("采集受限", "GPU", "寒武纪 MLU", "cnmon 未解析出有效设备指标", "人工核对 cnmon 输出")
			}
		} else {
			r.add("采集受限", "GPU", "寒武纪 MLU", e.Error(), "确认已有寒武纪驱动与 cnmon")
		}
	}
	for _, spec := range []struct{ vendor, tool, label string }{
		{"0x1ed5", "mthreads-gmi", "摩尔线程"},
		{"0x1e3e", "ixsmi", "天数智芯"},
	} {
		if vendors[spec.vendor] {
			b, e := runTool(ctx, spec.tool, "--query-gpu=pci.bus_id,name,driver_version,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw", "--format=csv,noheader,nounits")
			if e == nil {
				if parseNvidiaCSV(b, s.Rows, r) == 0 {
					r.add("采集受限", "GPU", spec.label, spec.tool+" 未解析出有效指标", "核对管理工具版本与输出格式")
				}
			} else {
				r.add("采集受限", "GPU", spec.label, e.Error(), "确认已有驱动与 "+spec.tool)
			}
		}
	}
	if s.State == "已发现" {
		for _, row := range s.Rows {
			if row["状态"] != "已采集" {
				r.add("采集受限", "GPU", row["设备"], row["状态"], "核对驱动及厂商工具支持情况")
			}
		}
	}
	return s
}

func checkGPUTemp(target, tempStr string, r *Report) {
	th := loadAlertThresholds()
	if t, err := strconv.ParseFloat(strings.TrimSpace(tempStr), 64); err == nil && t >= th.GPUTempWarn {
		r.add("警告", "GPU", target, fmt.Sprintf("算力卡温度偏高 %.0f°C（阈值 %.0f°C）", t, th.GPUTempWarn), "检查算力卡散热风道、风扇及负载")
	}
}

func applyGPUMetrics(rows []Row, busID, name, driver, util, mem, temp, power string, r *Report) bool {
	for _, row := range rows {
		if matchPCIAddr(busID, row["设备"]) {
			row["状态"] = "已采集"
			if name != "" {
				row["厂商 / 型号"] = name
			}
			if driver != "" {
				row["驱动"] = driver
			}
			if util != "" {
				row["利用率 %"] = util
			}
			if mem != "" {
				row["显存 MiB"] = mem
			}
			if temp != "" {
				row["温度 °C"] = temp
				checkGPUTemp(row["设备"], temp, r)
			}
			if power != "" {
				row["功耗 W"] = power
			}
			return true
		}
	}
	return false
}

func parseNvidiaCSV(b []byte, rows []Row, r *Report) int {
	cr := csv.NewReader(strings.NewReader(string(b)))
	cr.TrimLeadingSpace = true
	data, e := cr.ReadAll()
	if e != nil {
		return 0
	}
	matched := 0
	for _, v := range data {
		if len(v) != 8 {
			continue
		}
		if applyGPUMetrics(rows, v[0], v[1], v[2], v[3], v[4]+" / "+v[5], v[6], v[7], r) {
			matched++
		}
	}
	return matched
}

func ircuIDs(s string) []string {
	out := []string{}
	re := regexp.MustCompile(`^\s*(\d+)\s+SAS\S+\s+`)
	for _, l := range strings.Split(s, "\n") {
		m := re.FindStringSubmatch(l)
		if len(m) > 0 {
			if i, e := strconv.Atoi(m[1]); e == nil && i < 64 {
				out = append(out, m[1])
			}
		}
	}
	return out
}
func parseIRCU(s, controller string, r *Report) []Row {
	out := []Row{}
	section := ""
	volID, volStatus, volLevel, volSize := "", "", "", ""
	var volMembers []string
	flushVol := func() {
		if volID == "" || volStatus == "" {
			volID, volStatus, volLevel, volSize = "", "", "", ""
			volMembers = nil
			return
		}
		lvl := normalizeRaidLevel(volLevel)
		var evParts []string
		if volSize != "" {
			if mb, err := strconv.ParseFloat(strings.TrimSpace(volSize), 64); err == nil && mb > 0 {
				if mb >= 1024*1024 {
					evParts = append(evParts, fmt.Sprintf("容量 %.2f TiB", mb/(1024*1024)))
				} else {
					evParts = append(evParts, fmt.Sprintf("容量 %.1f GiB", mb/1024))
				}
			} else {
				evParts = append(evParts, volSize)
			}
		}
		if len(volMembers) > 0 {
			evParts = append(evParts, fmt.Sprintf("成员盘 %d 块 (%s)", len(volMembers), strings.Join(volMembers, ", ")))
		}
		evParts = append(evParts, volStatus)
		appendRaidRow(&out, controller+" VD "+volID, "硬件 RAID 虚拟盘 (IR)", lvl, volStatus, strings.Join(evParts, " · "), r)
		volID, volStatus, volLevel, volSize = "", "", "", ""
		volMembers = nil
	}

	pdActive := false
	pdEnc, pdSlot, pdState, pdModel, pdProto, pdSize := "", "", "", "", "", ""
	flushPD := func() {
		if !pdActive || (pdSlot == "" && pdModel == "") {
			pdActive = false
			pdEnc, pdSlot, pdState, pdModel, pdProto, pdSize = "", "", "", "", "", ""
			return
		}
		loc := pdSlot
		if pdEnc != "" {
			loc = pdEnc + ":" + pdSlot
		}
		if loc == "" {
			loc = pdModel
		}
		lowSt := strings.ToLower(pdState)
		storageType := "物理盘"
		lvl := "—"
		isPassthrough := false
		switch {
		case strings.Contains(lowSt, "ready") || strings.Contains(lowSt, "rdy") || strings.Contains(lowSt, "available") || strings.Contains(lowSt, "avl") || strings.Contains(lowSt, "jbod") || strings.Contains(lowSt, "non-raid"):
			storageType = "直通 (HBA / IT)"
			lvl = "直通"
			isPassthrough = true
		case strings.Contains(lowSt, "hot spare") || strings.Contains(lowSt, "hsp"):
			storageType = "热备盘"
			lvl = "热备"
		case strings.Contains(lowSt, "online") || strings.Contains(lowSt, "onl") || strings.Contains(lowSt, "optimal") || strings.Contains(lowSt, "degrad") || strings.Contains(lowSt, "missing") || strings.Contains(lowSt, "failed"):
			storageType = "RAID 成员盘"
			lvl = "IR 成员"
		}
		stRaw := pdState
		if stRaw == "" {
			stRaw = "Ready"
		}
		stNorm, sev := classifyRaidStatus(stRaw)
		if isPassthrough || sev != "" || stNorm != "正常" {
			evParts := []string{}
			if pdState != "" {
				evParts = append(evParts, pdState)
			}
			if pdProto != "" {
				evParts = append(evParts, pdProto)
			}
			if pdSize != "" {
				evParts = append(evParts, pdSize)
			}
			if pdModel != "" {
				evParts = append(evParts, pdModel)
			}
			appendRaidRow(&out, controller+" PD "+loc, storageType, lvl, stRaw, strings.Join(evParts, " / "), r)
		}
		pdActive = false
		pdEnc, pdSlot, pdState, pdModel, pdProto, pdSize = "", "", "", "", "", ""
	}

	for _, raw := range strings.Split(s, "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if strings.Contains(l, "IR Volume information") {
			flushPD()
			section = "ir"
			continue
		}
		if strings.Contains(l, "Physical device information") {
			flushVol()
			section = "pd"
			continue
		}
		if strings.Contains(l, "Enclosure information") {
			flushVol()
			flushPD()
			section = ""
			continue
		}
		if section == "pd" && strings.HasPrefix(l, "Device is a") {
			flushPD()
			if strings.Contains(strings.ToLower(l), "hard disk") {
				pdActive = true
			}
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch section {
		case "ir":
			kLow := strings.ToLower(k)
			switch {
			case kLow == "volume id":
				flushVol()
				volID = v
			case kLow == "status of volume" || kLow == "volume status":
				volStatus = v
			case kLow == "raid level":
				volLevel = v
			case kLow == "size (in mb)" || kLow == "size":
				volSize = v
			case strings.HasPrefix(kLow, "phy[") && strings.Contains(kLow, "enclosure#/slot#"):
				if v != "" {
					volMembers = append(volMembers, v)
				}
			}
		case "pd":
			if !pdActive {
				continue
			}
			switch strings.ToLower(k) {
			case "enclosure #":
				pdEnc = v
			case "slot #":
				pdSlot = v
			case "state":
				pdState = v
			case "model number", "model":
				pdModel = v
			case "protocol":
				pdProto = v
			case "size (in mb)/(in sectors)", "size (in mb)":
				pdSize = strings.SplitN(v, "/", 2)[0]
			}
		}
	}
	flushVol()
	flushPD()
	return out
}

func classifyRaidStatus(raw string) (string, string) {
	trimmed := strings.TrimSpace(raw)
	low := strings.ToLower(trimmed)
	isDegraded := strings.Contains(low, "degrad") || strings.Contains(low, "dgrd") || strings.Contains(low, "pdgd") || strings.Contains(low, "interim recovery")
	isRebuild := strings.Contains(low, "rebuild") || strings.Contains(low, "rbld") || strings.Contains(low, "recovering") || strings.Contains(low, "transforming") || strings.Contains(low, "verifying") || strings.Contains(low, "resync")
	if isDegraded {
		if isRebuild {
			return "异常（降级 · 重建中）", "高风险"
		}
		return "异常（降级）", "高风险"
	}
	if isRebuild {
		return "重建中", "警告"
	}
	switch {
	case low == "ok" || low == "okay" || strings.HasPrefix(low, "okay ") || strings.HasPrefix(low, "okay(") ||
		low == "optimal" || strings.HasPrefix(low, "optimal ") || strings.HasPrefix(low, "optimal(") ||
		low == "optl" || low == "online" || strings.HasPrefix(low, "online ") || strings.HasPrefix(low, "online(") ||
		strings.HasPrefix(low, "online,") || low == "onln" || low == "ready" || strings.HasPrefix(low, "ready ") || strings.HasPrefix(low, "ready(") ||
		low == "active" || strings.HasPrefix(low, "active ") ||
		low == "jbod" || low == "ugood" || low == "ghs" || low == "dhs" || strings.Contains(low, "ready (rdy)") ||
		strings.Contains(low, "non-raid") || strings.HasPrefix(low, "unconfigured(good)") ||
		strings.HasPrefix(low, "hotspare") || strings.HasPrefix(low, "hot spare"):
		return "正常", ""
	case strings.Contains(low, "fail") || strings.Contains(low, "offline") || strings.Contains(low, "offln") ||
		strings.Contains(low, "dead") || strings.Contains(low, "predictive") || strings.Contains(low, "disabled") ||
		strings.Contains(low, "impending") || strings.Contains(low, "missing") || strings.Contains(low, "msng") ||
		strings.Contains(low, "unconfigured(bad)") || strings.Contains(low, "ubad"):
		return "异常：" + trimmed, "高风险"
	default:
		return trimmed, ""
	}
}

func appendRaidRow(out *[]Row, obj, storageMode, level, rawStatus, evidence string, r *Report) {
	status, sev := classifyRaidStatus(rawStatus)
	normLvl := normalizeRaidLevel(level)
	if r != nil {
		if sev == "高风险" {
			if strings.Contains(status, "降级") {
				r.add("高风险", "RAID", obj, fmt.Sprintf("%s (%s) 阵列已降级：%s", storageMode, normLvl, rawStatus), "请检查物理成员盘、备盘及阵列同步状态，及时更换故障盘恢复冗余")
			} else {
				r.add("高风险", "RAID", obj, fmt.Sprintf("%s (%s) 状态：%s", storageMode, normLvl, rawStatus), "核对槽位与序列号，确认备份及冗余状态")
			}
		} else if sev == "警告" {
			r.add("警告", "RAID", obj, fmt.Sprintf("%s (%s) 状态：%s", storageMode, normLvl, rawStatus), "观察重建进度与剩余冗余")
		}
	}
	*out = append(*out, Row{
		"对象":      obj,
		"存储模式":    storageMode,
		"RAID 级别": normLvl,
		"是否降级":    degradedLabel(storageMode, status),
		"状态":      status,
		"详情":      evidence,
	})
}

func parseSSACLI(s string, r *Report) []Row {
	out := []Row{}
	slotRe := regexp.MustCompile(`in Slot (\d+)`)
	ldRe := regexp.MustCompile(`^logicaldrive\s+(\S+)(?:\s+\(([^)]+)\))?`)
	pdRe := regexp.MustCompile(`^physicaldrive\s+(\S+)`)
	ctrl := "S?"
	ctrlMode := ""
	kind, id, level, status, model, usage, fallbackStatus := "", "", "", "", "", "", ""
	flush := func() {
		if kind == "" || id == "" {
			return
		}
		st := status
		if st == "" {
			st = fallbackStatus
		}
		if st != "" {
			ev := st
			if model != "" {
				ev += " / " + model
			}
			storageMode := kind
			lvl := level
			lowUsage := strings.ToLower(usage)
			isPassthrough := false
			if kind == "物理盘" {
				switch {
				case strings.Contains(lowUsage, "spare"):
					storageMode = "热备盘"
					lvl = "热备"
				case strings.Contains(lowUsage, "data"):
					storageMode = "RAID 成员盘"
					if lvl == "" {
						lvl = "阵列成员"
					}
				case strings.Contains(lowUsage, "unassigned") || strings.Contains(lowUsage, "hba"):
					if strings.Contains(strings.ToLower(ctrlMode), "mixed") || strings.Contains(strings.ToLower(ctrlMode), "hba") {
						storageMode = "直通 (HBA)"
						lvl = "直通"
						isPassthrough = true
					} else {
						storageMode = "未配置物理盘"
						lvl = "空闲物理盘"
					}
				}
				stNorm, sev := classifyRaidStatus(st)
				if !isPassthrough && sev == "" && stNorm == "正常" {
					kind, id, level, status, model, usage, fallbackStatus = "", "", "", "", "", "", ""
					return
				}
			} else if kind == "逻辑盘" {
				storageMode = "硬件 RAID 逻辑盘"
			}
			appendRaidRow(&out, "ssacli "+ctrl+" "+id, storageMode, lvl, st, ev, r)
		}
		kind, id, level, status, model, usage, fallbackStatus = "", "", "", "", "", "", ""
	}
	for _, raw := range strings.Split(s, "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if m := slotRe.FindStringSubmatch(l); len(m) > 1 {
			flush()
			ctrl = "S" + m[1]
			ctrlMode = ""
			continue
		}
		if m := ldRe.FindStringSubmatch(l); len(m) > 1 {
			flush()
			kind, id = "逻辑盘", "LD"+m[1]
			if len(m) > 2 {
				parts := strings.Split(m[2], ",")
				for _, pt := range parts {
					pt = strings.TrimSpace(pt)
					if strings.Contains(strings.ToUpper(pt), "RAID") {
						level = pt
					}
				}
				if len(parts) > 0 {
					fallbackStatus = strings.TrimSpace(parts[len(parts)-1])
				}
			}
			continue
		}
		if m := pdRe.FindStringSubmatch(l); len(m) > 1 {
			flush()
			kind, id = "物理盘", "PD "+m[1]
			if strings.Contains(l, "unassigned") {
				usage = "unassigned"
			} else if strings.Contains(l, "spare") {
				usage = "spare"
			} else if strings.Contains(l, "data") {
				usage = "data"
			}
			continue
		}
		if k, v, ok := strings.Cut(l, ":"); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if kind == "" {
				if strings.EqualFold(k, "Controller Mode") {
					ctrlMode = v
				}
				continue
			}
			switch k {
			case "Status":
				status = v
			case "Model":
				model = v
			case "Fault Tolerance":
				if level == "" {
					level = v
				}
			case "Drive Type":
				if usage == "" {
					usage = v
				}
			}
		}
	}
	flush()
	return out
}

func arcconfIDs(s string) []string {
	out := []string{}
	seen := map[string]bool{}
	re1 := regexp.MustCompile(`(?i)^\s*Controller\s+(\d+)\b`)
	re2 := regexp.MustCompile(`^\s*(\d+)\s*:\s*\S+`)
	for _, l := range strings.Split(s, "\n") {
		var id string
		if m := re1.FindStringSubmatch(l); len(m) > 1 {
			id = m[1]
		} else if m := re2.FindStringSubmatch(l); len(m) > 1 {
			id = m[1]
		}
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func parseArcconf(s, ctrl string, r *Report) []Row {
	out := []Row{}
	ldRe := regexp.MustCompile(`(?i)^Logical Device number\s+(\d+)`)
	pdRe := regexp.MustCompile(`(?i)^Device\s+#(\d+)`)
	kind, id, level, status, model := "", "", "", "", ""
	smartWarn := 0
	flush := func() {
		if kind == "" || id == "" {
			return
		}
		obj := ctrl + " " + id
		if status != "" {
			ev := status
			if model != "" {
				ev += " / " + model
			}
			if smartWarn > 0 {
				ev += fmt.Sprintf(" / SMART警告=%d", smartWarn)
			}
			storageMode := kind
			lvl := level
			lowSt := strings.ToLower(status)
			norm := normalizeRaidLevel(lvl)
			isPassthrough := false
			if kind == "逻辑盘" {
				if norm == "直通 (JBOD)" || norm == "直通" {
					storageMode = "直通 (JBOD)"
					lvl = "直通"
					isPassthrough = true
				} else {
					storageMode = "硬件 RAID 逻辑盘"
				}
			} else if kind == "物理盘" {
				switch {
				case strings.Contains(lowSt, "jbod") || strings.Contains(lowSt, "ready"):
					storageMode = "直通 (JBOD / HBA)"
					lvl = "直通"
					isPassthrough = true
				case strings.Contains(lowSt, "spare"):
					storageMode = "热备盘"
					lvl = "热备"
				case strings.Contains(lowSt, "online"):
					storageMode = "RAID 成员盘"
					if lvl == "" {
						lvl = "阵列成员"
					}
				}
				stNorm, sev := classifyRaidStatus(status)
				if !isPassthrough && sev == "" && stNorm == "正常" && smartWarn == 0 {
					kind, id, level, status, model, smartWarn = "", "", "", "", "", 0
					return
				}
			}
			appendRaidRow(&out, obj, storageMode, lvl, status, ev, r)
		}
		if smartWarn > 0 && r != nil {
			r.add("高风险", "RAID", obj, fmt.Sprintf("物理盘存在 S.M.A.R.T. 警告次数：%d", smartWarn), "核对槽位与磁盘健康，准备备盘更换")
		}
		kind, id, level, status, model, smartWarn = "", "", "", "", "", 0
	}
	for _, raw := range strings.Split(s, "\n") {
		l := strings.TrimSpace(raw)
		if m := ldRe.FindStringSubmatch(l); len(m) > 1 {
			flush()
			kind, id = "逻辑盘", "LD"+m[1]
			continue
		}
		if m := pdRe.FindStringSubmatch(l); len(m) > 1 {
			flush()
			kind, id = "物理盘", "PD"+m[1]
			continue
		}
		if k, v, ok := strings.Cut(l, ":"); ok && kind != "" {
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.TrimSpace(v)
			switch k {
			case "status of logical device", "state":
				status = v
			case "raid level":
				level = v
			case "model":
				model = v
			case "s.m.a.r.t. warnings":
				if nVal, err := strconv.Atoi(firstIntToken(v)); err == nil {
					smartWarn = nVal
				}
			}
		}
	}
	flush()
	return out
}

func parseMegaCLI(ldOut, pdOut string, r *Report) []Row {
	out := []Row{}
	adpRe := regexp.MustCompile(`^Adapter\s+#?(\d+)`)
	vdRe := regexp.MustCompile(`^Virtual Drive:\s*(\d+)`)
	adp := "A0"
	vd, vdLevel, vdState, vdSize := "", "", "", ""
	flushLD := func() {
		if vd == "" || vdState == "" {
			vd, vdLevel, vdState, vdSize = "", "", "", ""
			return
		}
		lvl := parseMegaCLIRaidLevel(vdLevel)
		ev := vdState
		if vdSize != "" {
			ev += " / " + vdSize
		}
		appendRaidRow(&out, "megacli "+adp+" "+vd, "硬件 RAID 虚拟盘", lvl, vdState, ev, r)
		vd, vdLevel, vdState, vdSize = "", "", "", ""
	}
	for _, raw := range strings.Split(ldOut, "\n") {
		l := strings.TrimSpace(raw)
		if m := adpRe.FindStringSubmatch(l); len(m) > 1 {
			flushLD()
			adp = "A" + m[1]
			continue
		}
		if m := vdRe.FindStringSubmatch(l); len(m) > 1 {
			flushLD()
			vd = "VD" + m[1]
			continue
		}
		if k, v, ok := strings.Cut(l, ":"); ok && vd != "" {
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.TrimSpace(v)
			switch k {
			case "state":
				vdState = v
			case "raid level":
				vdLevel = v
			case "size":
				vdSize = v
			}
		}
	}
	flushLD()

	adp = "A0"
	enc, slot, fwState, inq := "", "", "", ""
	mediaErr, predFail := 0, 0
	flushPD := func() {
		if slot == "" || fwState == "" {
			return
		}
		loc := slot
		if enc != "" {
			loc = enc + ":" + slot
		}
		obj := "megacli " + adp + " PD " + loc
		ev := fwState
		if mediaErr > 0 || predFail > 0 {
			ev += fmt.Sprintf(" / MediaErr=%d PredFail=%d", mediaErr, predFail)
		}
		if inq != "" {
			ev += " / " + inq
		}
		lowSt := strings.ToLower(fwState)
		storageMode := "RAID 成员盘"
		lvl := "阵列成员"
		isPassthrough := false
		switch {
		case strings.Contains(lowSt, "jbod"):
			storageMode = "直通 (JBOD)"
			lvl = "直通"
			isPassthrough = true
		case strings.Contains(lowSt, "hotspare") || strings.Contains(lowSt, "hot spare"):
			storageMode = "热备盘"
			lvl = "热备"
		case strings.Contains(lowSt, "unconfigured(good)"):
			storageMode = "未配置物理盘"
			lvl = "空闲物理盘"
		}
		stNorm, sev := classifyRaidStatus(fwState)
		if isPassthrough || sev != "" || stNorm != "正常" || mediaErr > 0 || predFail > 0 {
			appendRaidRow(&out, obj, storageMode, lvl, fwState, ev, r)
		}
		if predFail > 0 && r != nil {
			r.add("高风险", "RAID", obj, fmt.Sprintf("物理盘预测性故障计数：%d", predFail), "核对槽位与备盘状态，安排更换")
		}
		enc, slot, fwState, inq = "", "", "", ""
		mediaErr, predFail = 0, 0
	}
	for _, raw := range strings.Split(pdOut, "\n") {
		l := strings.TrimSpace(raw)
		if m := adpRe.FindStringSubmatch(l); len(m) > 1 {
			flushPD()
			adp = "A" + m[1]
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Enclosure Device ID":
			flushPD()
			enc = v
		case "Slot Number":
			slot = v
		case "Firmware state":
			fwState = v
		case "Inquiry Data":
			inq = strings.Join(strings.Fields(v), " ")
		case "Media Error Count":
			if val, err := strconv.Atoi(firstIntToken(v)); err == nil {
				mediaErr = val
			}
		case "Predictive Failure Count":
			if val, err := strconv.Atoi(firstIntToken(v)); err == nil {
				predFail = val
			}
		}
	}
	flushPD()
	return out
}

func parseNPUSMI(s string, rows []Row, r *Report) int {
	lines := strings.Split(s, "\n")
	busRe := regexp.MustCompile(`(?i)(?:[0-9a-f]{4}:)?[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]`)
	memRe := regexp.MustCompile(`(\d+)\s*/\s*(\d+)`)
	matched := 0
	type npuTop struct {
		name, health, power, temp string
	}
	var top *npuTop
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		if !strings.HasPrefix(l, "|") {
			continue
		}
		cols := strings.Split(strings.Trim(l, "|"), "|")
		if len(cols) < 3 {
			continue
		}
		c0, c1, c2 := strings.TrimSpace(cols[0]), strings.TrimSpace(cols[1]), strings.TrimSpace(cols[2])
		if strings.HasPrefix(c0, "NPU") || strings.HasPrefix(c0, "Chip") || strings.HasPrefix(c0, "npu-smi") || strings.HasPrefix(c0, "Process") || strings.Contains(c1, "Bus-Id") {
			continue
		}
		if bus := busRe.FindString(c1); bus != "" && top != nil {
			f2 := strings.Fields(c2)
			util := ""
			if len(f2) > 0 {
				util = f2[0]
			}
			mem := ""
			if mm := memRe.FindStringSubmatch(c2); len(mm) == 3 {
				mem = mm[1] + " / " + mm[2]
			}
			if applyGPUMetrics(rows, bus, "华为昇腾 "+top.name, "", util, mem, top.temp, top.power, r) {
				matched++
			}
			if top.health != "" && !strings.EqualFold(top.health, "OK") {
				lvl := "高风险"
				if strings.EqualFold(top.health, "Warning") {
					lvl = "警告"
				}
				r.add(lvl, "GPU", bus, "昇腾 NPU 健康状态："+top.health, "检查 npu-smi 详细告警与硬件温度/供电")
			}
			top = nil
			continue
		}
		f0 := strings.Fields(c0)
		f2 := strings.Fields(c2)
		if len(f0) >= 2 && firstIntToken(f0[0]) == f0[0] && len(f2) >= 2 {
			top = &npuTop{
				name:   strings.Join(f0[1:], " "),
				health: c1,
				power:  f2[0],
				temp:   f2[1],
			}
		}
	}
	return matched
}

func mapFirstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" && !strings.EqualFold(s, "N/A") {
				return s
			}
		}
	}
	return ""
}

func parseROCmJSON(b []byte, tool string, rows []Row, r *Report) int {
	var m map[string]map[string]any
	if json.Unmarshal(b, &m) != nil {
		return 0
	}
	matched := 0
	for _, card := range m {
		bus := mapFirstStr(card, "PCI Bus", "pci_bus", "BDF")
		if bus == "" {
			continue
		}
		name := mapFirstStr(card, "Card series", "Card model", "Product Name")
		util := strings.TrimSuffix(mapFirstStr(card, "GPU use (%)", "GFX Activity"), "%")
		temp := mapFirstStr(card, "Temperature (Sensor edge) (C)", "Temperature (Sensor junction) (C)", "Temperature (Sensor memory) (C)")
		power := mapFirstStr(card, "Average Graphics Package Power (W)", "Current Socket Graphics Package Power (W)", "Power (W)")
		mem := ""
		usedStr := mapFirstStr(card, "VRAM Total Used Memory (B)")
		totStr := mapFirstStr(card, "VRAM Total Memory (B)")
		if usedStr != "" && totStr != "" {
			if u, e1 := strconv.ParseFloat(usedStr, 64); e1 == nil {
				if t, e2 := strconv.ParseFloat(totStr, 64); e2 == nil {
					mem = fmt.Sprintf("%.0f / %.0f", u/1048576, t/1048576)
				}
			}
		}
		if applyGPUMetrics(rows, bus, name, "", util, mem, temp, power, r) {
			matched++
		}
	}
	return matched
}

func nestedVal(m map[string]any, path ...string) string {
	cur := any(m)
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[p]
	}
	if cur == nil {
		return ""
	}
	if mm, ok := cur.(map[string]any); ok {
		if v, ok := mm["value"]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprint(v))
		}
	}
	s := strings.TrimSpace(fmt.Sprint(cur))
	if s == "<nil>" || strings.EqualFold(s, "N/A") {
		return ""
	}
	return s
}

func parseAMDSMIJSON(b []byte, rows []Row, r *Report) int {
	var arr []map[string]any
	if json.Unmarshal(b, &arr) != nil {
		var wrap struct {
			GPUData []map[string]any `json:"gpu_data"`
		}
		if json.Unmarshal(b, &wrap) != nil || len(wrap.GPUData) == 0 {
			return 0
		}
		arr = wrap.GPUData
	}
	matched := 0
	for _, g := range arr {
		bus := nestedVal(g, "bdf")
		if bus == "" {
			bus = nestedVal(g, "pci", "bdf")
		}
		if bus == "" {
			continue
		}
		name := nestedVal(g, "asic", "market_name")
		if name == "" {
			name = nestedVal(g, "product_name")
		}
		util := nestedVal(g, "usage", "gfx_activity")
		temp := nestedVal(g, "temperature", "edge")
		if temp == "" {
			temp = nestedVal(g, "temperature", "hotspot")
		}
		power := nestedVal(g, "power", "socket_power")
		if power == "" {
			power = nestedVal(g, "power", "average_socket_power")
		}
		mem := ""
		u := nestedVal(g, "mem_usage", "used_visible_vram")
		t := nestedVal(g, "mem_usage", "total_visible_vram")
		if u != "" && t != "" {
			mem = u + " / " + t
		}
		if applyGPUMetrics(rows, bus, name, "", util, mem, temp, power, r) {
			matched++
		}
	}
	return matched
}

func parseCNMon(b []byte, rows []Row, r *Report) int {
	var arr []map[string]any
	if json.Unmarshal(b, &arr) != nil {
		var wrap map[string]any
		if json.Unmarshal(b, &wrap) == nil {
			for _, k := range []string{"cards", "mlu_info", "devices"} {
				if raw, ok := wrap[k].([]any); ok {
					for _, x := range raw {
						if m, ok := x.(map[string]any); ok {
							arr = append(arr, m)
						}
					}
					break
				}
			}
		}
	}
	matched := 0
	if len(arr) > 0 {
		for _, c := range arr {
			bus := mapFirstStr(c, "bus_id", "pci_bus_id", "bdf")
			if bus == "" {
				continue
			}
			name := mapFirstStr(c, "product_name", "model", "card_name")
			driver := mapFirstStr(c, "driver_version")
			util := firstIntToken(mapFirstStr(c, "mlu_usage", "utilization", "mlu_util"))
			temp := firstIntToken(mapFirstStr(c, "temperature", "temp"))
			power := strings.TrimSpace(strings.TrimSuffix(mapFirstStr(c, "power_usage", "power"), "W"))
			mem := ""
			u := firstIntToken(mapFirstStr(c, "memory_used", "mem_used"))
			t := firstIntToken(mapFirstStr(c, "memory_total", "mem_total"))
			if u != "" && t != "" {
				mem = u + " / " + t
			}
			if applyGPUMetrics(rows, bus, name, driver, util, mem, temp, power, r) {
				matched++
			}
		}
		return matched
	}
	bus, name, driver, util, mem, temp, power := "", "", "", "", "", "", ""
	flush := func() {
		if bus != "" && applyGPUMetrics(rows, bus, name, driver, util, mem, temp, power, r) {
			matched++
		}
		bus, name, driver, util, mem, temp, power = "", "", "", "", "", "", ""
	}
	memRe := regexp.MustCompile(`(\d+)\s*(?:MiB|MB)?\s*/\s*(\d+)`)
	for _, raw := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(raw), ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "bus id", "pci bus id", "bus-id":
			if bus != "" {
				flush()
			}
			bus = v
		case "product name", "model":
			name = v
		case "driver version":
			driver = v
		case "temperature":
			temp = firstIntToken(v)
		case "power usage", "power":
			power = strings.TrimSpace(strings.TrimSuffix(v, "W"))
		case "mlu utilization", "mlu usage":
			util = firstIntToken(v)
		case "memory usage":
			if mm := memRe.FindStringSubmatch(v); len(mm) == 3 {
				mem = mm[1] + " / " + mm[2]
			}
		}
	}
	flush()
	return matched
}
