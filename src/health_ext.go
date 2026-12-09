package main

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func runCmdTimeout(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	bin, err := exec.LookPath(name)
	if err != nil || bin == "" {
		return "", fmt.Errorf("missing %s", name)
	}
	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(subCtx, bin, args...).CombinedOutput()
	return string(out), err
}

func hardwareHealthAudit(ctx context.Context, r *Report) Section {
	s := sec("硬件健康", "已采集", "采集内存 ECC (EDAC)、主板/CPU 温度风扇 (hwmon)、关键板卡 PCIe 协商链路、物理网卡光模块 DOM 与 IPMI/BMC 带外传感器状态。", "类别", "对象", "状态", "指标详情", "说明")
	s.Rows = append(s.Rows, collectEDACRows("/sys/devices/system/edac/mc", r)...)
	s.Rows = append(s.Rows, collectHwmonRows("/sys/class/hwmon", r)...)
	s.Rows = append(s.Rows, checkPCIeLinkHealth("/sys/bus/pci/devices", r)...)
	s.Rows = append(s.Rows, collectSFPRows(ctx, r)...)
	s.Rows = append(s.Rows, collectIPMIRows(ctx, r)...)
	return s
}

func collectEDACRows(edacRoot string, r *Report) []Row {
	mcs := glob(filepath.Join(edacRoot, "mc*"))
	sort.Strings(mcs)
	var rows []Row
	for _, mc := range mcs {
		base := filepath.Base(mc)
		if len(base) <= 2 {
			continue
		}
		if _, err := strconv.Atoi(base[2:]); err != nil {
			continue
		}
		info, err := os.Stat(mc)
		if err != nil || !info.IsDir() {
			continue
		}
		name := read(filepath.Join(mc, "mc_name"))
		ceStr := read(filepath.Join(mc, "ce_count"))
		ueStr := read(filepath.Join(mc, "ue_count"))
		if ceStr == "" && ueStr == "" {
			continue
		}
		ce, _ := strconv.ParseInt(ceStr, 10, 64)
		ue, _ := strconv.ParseInt(ueStr, 10, 64)

		obj := base
		if name != "" {
			obj = fmt.Sprintf("%s (%s)", base, name)
		}
		detail := fmt.Sprintf("CE=%d, UE=%d", ce, ue)
		st := "正常"
		note := "内存纠错计数正常"
		switch {
		case ue > 0:
			st = "异常"
			note = "检测到不可纠正内存错误 (UE)，存在宕机或数据损坏风险"
			if r != nil {
				r.add("高风险", "硬件", obj, fmt.Sprintf("内存控制器出现 %d 次不可纠正 ECC 错误 (UE)", ue), "建议立即定位故障 DIMM 插槽并安排备件更换内存条")
			}
		case ce > 0:
			st = "警告"
			note = "存在可纠正内存错误 (CE)，建议持续关注增量变化"
			if r != nil {
				r.add("警告", "硬件", obj, fmt.Sprintf("内存控制器累计 %d 次可纠正 ECC 错误 (CE)", ce), "建议通过 IPMI SEL 日志确认具体 DIMM 槽位并评估预防性更换")
			}
		}
		rows = append(rows, Row{
			"类别":   "内存 ECC",
			"对象":   obj,
			"状态":   st,
			"指标详情": detail,
			"说明":   note,
		})
	}
	if len(rows) == 0 {
		rows = append(rows, Row{
			"类别":   "内存 ECC",
			"对象":   "EDAC 控制器",
			"状态":   "不适用",
			"指标详情": "未检测到 EDAC 节点",
			"说明":   "当前虚拟机或主板内核未暴露 /sys/devices/system/edac/mc",
		})
	}
	return rows
}

func collectHwmonRows(hwmonRoot string, r *Report) []Row {
	dirs := glob(filepath.Join(hwmonRoot, "hwmon*"))
	sort.Strings(dirs)
	var rows []Row
	for _, d := range dirs {
		chip := read(filepath.Join(d, "name"))
		base := filepath.Base(d)
		if chip == "" {
			chip = base
		} else {
			chip = fmt.Sprintf("%s (%s)", chip, base)
		}

		temps := glob(filepath.Join(d, "temp*_input"))
		sort.Strings(temps)
		if len(temps) > 0 {
			maxC := -1000.0
			maxLbl := ""
			worstSt := "正常"
			worstNote := "传感器温度处于安全区间"
			critLimit := 0.0
			highLimit := 0.0
			validCount := 0
			for _, tp := range temps {
				raw := read(tp)
				milli, err := strconv.ParseFloat(raw, 64)
				if err != nil {
					continue
				}
				c := milli / 1000.0
				validCount++
				prefix := strings.TrimSuffix(tp, "_input")
				lbl := read(prefix + "_label")
				if lbl == "" {
					lbl = filepath.Base(prefix)
				}
				critC := 90.0
				if cs := read(prefix + "_crit"); cs != "" {
					if cv, ce := strconv.ParseFloat(cs, 64); ce == nil && cv > 0 {
						critC = cv / 1000.0
					}
				}
				maxThreshold := critC - 10.0
				if ms := read(prefix + "_max"); ms != "" {
					if mv, me := strconv.ParseFloat(ms, 64); me == nil && mv > 0 {
						maxThreshold = mv / 1000.0
					}
				}
				if c > maxC {
					maxC = c
					maxLbl = lbl
					critLimit = critC
					highLimit = maxThreshold
				}
				if c >= critC {
					worstSt = "异常"
					worstNote = fmt.Sprintf("%s 温度 %.1f°C 已达严重阈值 (%.1f°C)", lbl, c, critC)
				} else if c >= maxThreshold && worstSt != "异常" {
					worstSt = "警告"
					worstNote = fmt.Sprintf("%s 温度 %.1f°C 接近上限 (%.1f°C)", lbl, c, maxThreshold)
				}
			}
			if validCount > 0 {
				detail := fmt.Sprintf("峰值 %.1f°C (%s · %d 测点)", maxC, maxLbl, validCount)
				if worstSt == "正常" && critLimit > 0 {
					worstNote = fmt.Sprintf("告警 %.0f°C / 严重 %.0f°C", highLimit, critLimit)
				}
				if worstSt == "异常" && r != nil {
					r.add("高风险", "硬件", chip, worstNote, "请立即检查机房空调进风温度及服务器风扇转速")
				} else if worstSt == "警告" && r != nil {
					r.add("警告", "硬件", chip, worstNote, "请检查散热风道与风扇运转情况")
				}
				rows = append(rows, Row{
					"类别":   "温度传感器",
					"对象":   chip,
					"状态":   worstSt,
					"指标详情": detail,
					"说明":   worstNote,
				})
			}
		}

		fans := glob(filepath.Join(d, "fan*_input"))
		sort.Strings(fans)
		if len(fans) > 0 {
			minRPM, maxRPM := math.MaxInt64, -1
			zeroFans := []string{}
			fanCount := 0
			for _, fp := range fans {
				rpm, err := strconv.Atoi(read(fp))
				if err != nil {
					continue
				}
				fanCount++
				if rpm < minRPM {
					minRPM = rpm
				}
				if rpm > maxRPM {
					maxRPM = rpm
				}
				if rpm == 0 {
					prefix := strings.TrimSuffix(fp, "_input")
					lbl := read(prefix + "_label")
					if lbl == "" {
						lbl = filepath.Base(prefix)
					}
					zeroFans = append(zeroFans, lbl)
				}
			}
			if fanCount > 0 {
				st := "正常"
				note := "风扇转速正常"
				if len(zeroFans) > 0 {
					st = "警告"
					note = "以下风扇读数为 0 RPM: " + strings.Join(zeroFans, ", ")
					if r != nil {
						r.add("警告", "硬件", chip, note, "请检查对应风扇模块供电及 BMC 风扇状态")
					}
				}
				rows = append(rows, Row{
					"类别":   "风扇转速",
					"对象":   chip,
					"状态":   st,
					"指标详情": fmt.Sprintf("%d 路 (%d..%d RPM)", fanCount, minRPM, maxRPM),
					"说明":   note,
				})
			}
		}
	}
	if len(rows) == 0 {
		rows = append(rows, Row{
			"类别":   "温度与风扇",
			"对象":   "hwmon 传感器",
			"状态":   "不适用",
			"指标详情": "未发现可读传感器读数",
			"说明":   "当前虚拟机或系统未暴露 /sys/class/hwmon 温度/风扇传感器",
		})
	}
	return rows
}

func parsePCIeGTs(s string) float64 {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return v
}

func checkPCIeLinkHealth(pciRoot string, r *Report) []Row {
	devs := glob(filepath.Join(pciRoot, "*"))
	sort.Strings(devs)
	var downgraded []Row
	checked := 0
	for _, dev := range devs {
		cls := strings.ToLower(read(filepath.Join(dev, "class")))
		if !strings.HasPrefix(cls, "0x01") && !strings.HasPrefix(cls, "0x02") && !strings.HasPrefix(cls, "0x03") && !strings.HasPrefix(cls, "0x12") {
			continue
		}
		curSpd := read(filepath.Join(dev, "current_link_speed"))
		maxSpd := read(filepath.Join(dev, "max_link_speed"))
		curWStr := read(filepath.Join(dev, "current_link_width"))
		maxWStr := read(filepath.Join(dev, "max_link_width"))
		curW, _ := strconv.Atoi(curWStr)
		maxW, _ := strconv.Atoi(maxWStr)
		if curSpd == "" || strings.EqualFold(curSpd, "Unknown") || curW <= 0 || maxW <= 0 {
			continue
		}
		checked++
		curGT := parsePCIeGTs(curSpd)
		maxGT := parsePCIeGTs(maxSpd)
		spdDown := curGT > 0 && maxGT > 0 && curGT+0.01 < maxGT
		wDown := curW < maxW
		if spdDown || wDown {
			drv := ""
			if dl, err := os.Readlink(filepath.Join(dev, "driver")); err == nil {
				drv = filepath.Base(dl)
			}
			addr := filepath.Base(dev)
			obj := addr
			if drv != "" {
				obj += " (" + drv + ")"
			}
			detail := fmt.Sprintf("当前 %s / x%d，最大支持 %s / x%d", curSpd, curW, maxSpd, maxW)
			if r != nil {
				r.add("警告", "硬件", obj, "PCIe 链路未协商至最大规格："+detail, "请排查插槽供电、金手指接触或服务器 ASPM 节能降速策略")
			}
			downgraded = append(downgraded, Row{
				"类别":   "PCIe 链路",
				"对象":   obj,
				"状态":   "警告",
				"指标详情": detail,
				"说明":   "实际带宽低于设备硬件能力，可能影响高负载吞吐",
			})
		}
	}
	if len(downgraded) > 0 {
		return downgraded
	}
	if checked == 0 {
		return []Row{{
			"类别":   "PCIe 链路",
			"对象":   "关键扩展板卡",
			"状态":   "不适用",
			"指标详情": "未采集到端点 PCIe 链路速率",
			"说明":   "当前虚拟机或设备未提供 current_link_speed",
		}}
	}
	return []Row{{
		"类别":   "PCIe 链路",
		"对象":   "关键扩展板卡",
		"状态":   "正常",
		"指标详情": fmt.Sprintf("共核验 %d 台（存储/网卡/GPU），均运行在满速满宽", checked),
		"说明":   "未发现降速或降通道现象",
	}}
}

var domDBMRe = regexp.MustCompile(`(-?\d+(?:\.\d+)?)\s*dBm`)

func parseEthtoolModule(iface, out string) (Row, string, string) {
	var vendor, pn, xcvr, temp, volt, txPwr, rxPwr string
	alarms := []string{}
	warnings := []string{}
	rxDBM := 0.0
	hasRxDBM := false

	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(raw, ":")
		if !ok {
			continue
		}
		kTrim := strings.TrimSpace(k)
		kLow := strings.ToLower(kTrim)
		vTrim := strings.TrimSpace(v)
		vLow := strings.ToLower(vTrim)

		switch {
		case kLow == "vendor name":
			vendor = vTrim
		case kLow == "vendor pn":
			pn = vTrim
		case kLow == "transceiver type":
			xcvr = vTrim
		case strings.Contains(kLow, "module temperature") && !strings.Contains(kLow, "threshold") && !strings.Contains(kLow, "alarm") && !strings.Contains(kLow, "warning"):
			temp = vTrim
		case strings.Contains(kLow, "module voltage") && !strings.Contains(kLow, "threshold") && !strings.Contains(kLow, "alarm") && !strings.Contains(kLow, "warning"):
			volt = vTrim
		case strings.Contains(kLow, "laser output power") && !strings.Contains(kLow, "alarm") && !strings.Contains(kLow, "warning"):
			txPwr = vTrim
		case strings.Contains(kLow, "receiver signal average optical power") && !strings.Contains(kLow, "alarm") && !strings.Contains(kLow, "warning"):
			rxPwr = vTrim
			if m := domDBMRe.FindStringSubmatch(vTrim); len(m) >= 2 {
				if fv, err := strconv.ParseFloat(m[1], 64); err == nil {
					rxDBM = fv
					hasRxDBM = true
				}
			}
		case strings.Contains(kLow, "alarm"):
			if vLow == "on" || vLow == "yes" || vLow == "true" {
				alarms = append(alarms, kTrim)
			}
		case strings.Contains(kLow, "warning"):
			if vLow == "on" || vLow == "yes" || vLow == "true" {
				warnings = append(warnings, kTrim)
			}
		}
	}

	var details []string
	if xcvr != "" {
		details = append(details, xcvr)
	}
	if vendor != "" || pn != "" {
		details = append(details, strings.TrimSpace(vendor+" "+pn))
	}
	if temp != "" {
		details = append(details, "温度 "+temp)
	}
	if txPwr != "" {
		details = append(details, "Tx "+txPwr)
	}
	if rxPwr != "" {
		details = append(details, "Rx "+rxPwr)
	}
	if volt != "" && temp == "" {
		details = append(details, "电压 "+volt)
	}

	st := "正常"
	note := "光模块信息与 DOM 指标正常"
	level := ""
	if len(alarms) > 0 || (hasRxDBM && rxDBM < -18.0) {
		st = "异常"
		level = "高风险"
		if len(alarms) > 0 {
			note = "触发硬件光模块告警: " + strings.Join(alarms, ", ")
		} else {
			note = fmt.Sprintf("接收光功率过低 (%.2f dBm < -18 dBm)", rxDBM)
		}
	} else if len(warnings) > 0 || (hasRxDBM && rxDBM < -14.0) {
		st = "警告"
		level = "警告"
		if len(warnings) > 0 {
			note = "触发光模块预警: " + strings.Join(warnings, ", ")
		} else {
			note = fmt.Sprintf("接收光功率偏低 (%.2f dBm < -14 dBm)", rxDBM)
		}
	}

	return Row{
		"类别":   "光模块 SFP",
		"对象":   iface,
		"状态":   st,
		"指标详情": strings.Join(details, " · "),
		"说明":   note,
	}, level, note
}

var (
	sfpUnsupportedMu sync.RWMutex
	sfpUnsupported   = map[string]bool{}
)

func ethtoolSupportsOpticalModule(infoOut string) bool {
	var portVal, transVal, suppPorts string
	for _, raw := range strings.Split(strings.ReplaceAll(infoOut, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(raw, ":")
		if !ok {
			continue
		}
		kLow := strings.ToLower(strings.TrimSpace(k))
		vLow := strings.ToLower(strings.TrimSpace(v))
		switch kLow {
		case "port":
			portVal = vLow
		case "transceiver":
			transVal = vLow
		case "supported ports":
			suppPorts = vLow
		}
	}
	if portVal == "twisted pair" || portVal == "mii" || portVal == "bnc" || portVal == "aui" || portVal == "none" {
		return false
	}
	if strings.Contains(portVal, "fibre") || strings.Contains(portVal, "fiber") ||
		strings.Contains(portVal, "direct attach") || strings.Contains(portVal, "sfp") ||
		strings.Contains(portVal, "qsfp") || strings.Contains(portVal, "backplane") ||
		portVal == "da" {
		return true
	}
	if strings.Contains(transVal, "external") || strings.Contains(transVal, "module") {
		return true
	}
	if strings.Contains(suppPorts, "fibre") || strings.Contains(suppPorts, "fiber") {
		return portVal != "twisted pair"
	}
	return false
}

func collectSFPRows(ctx context.Context, r *Report) []Row {
	if _, err := exec.LookPath("ethtool"); err != nil {
		return []Row{{
			"类别":   "光模块 SFP",
			"对象":   "物理光口",
			"状态":   "不适用",
			"指标详情": "未安装 ethtool",
			"说明":   "宿主机缺少 ethtool 工具",
		}}
	}
	netDirs := glob("/sys/class/net/*")
	sort.Strings(netDirs)
	var rows []Row
	probed := 0
	for _, nd := range netDirs {
		if probed >= 8 {
			break
		}
		name := filepath.Base(nd)
		if name == "lo" {
			continue
		}
		if _, err := os.Stat(filepath.Join(nd, "device")); err != nil {
			continue
		}
		if vfs := glob(filepath.Join(nd, "device/physfn")); len(vfs) > 0 {
			continue
		}
		probed++
		sfpUnsupportedMu.RLock()
		skip := sfpUnsupported[name]
		sfpUnsupportedMu.RUnlock()
		if skip {
			continue
		}
		if infoOut, infoErr := runCmdTimeout(ctx, 2*time.Second, "ethtool", name); infoErr == nil && strings.TrimSpace(infoOut) != "" {
			if !ethtoolSupportsOpticalModule(infoOut) {
				continue
			}
		}
		out, err := runCmdTimeout(ctx, 2*time.Second, "ethtool", "-m", name)
		if err != nil || strings.TrimSpace(out) == "" {
			low := strings.ToLower(out)
			if err != nil {
				low += " " + strings.ToLower(err.Error())
			}
			if strings.Contains(low, "not supported") || strings.Contains(low, "operation not permitted") ||
				strings.Contains(low, "cannot get module") || strings.Contains(low, "no such device") ||
				strings.Contains(low, "invalid argument") {
				sfpUnsupportedMu.Lock()
				sfpUnsupported[name] = true
				sfpUnsupportedMu.Unlock()
			}
			continue
		}
		if !strings.Contains(out, "Vendor") && !strings.Contains(out, "Transceiver") && !strings.Contains(out, "Identifier") {
			continue
		}
		row, level, note := parseEthtoolModule(name, out)
		if level != "" && r != nil {
			r.add(level, "硬件", name+" 光模块", note, "请检查光纤跳线清洁度、弯曲半径及光模块对端发光功率")
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		rows = append(rows, Row{
			"类别":   "光模块 SFP",
			"对象":   "物理网卡光口",
			"状态":   "不适用",
			"指标详情": "未检测到支持 DOM 的在位光模块",
			"说明":   "可能为铜缆电口、未插光模块或驱动不支持 ethtool -m",
		})
	}
	return rows
}

func osKernelAudit(ctx context.Context, r *Report) Section {
	s := sec("系统内核", "已采集", "监控时钟同步 (Chrony/NTP)、内核错误摘要 (dmesg)、Inode 水位、文件句柄、nf_conntrack、Socket 与软中断状态。", "类别", "检查项", "状态", "当前指标", "阈值 / 说明")

	// 1. 时间同步
	var timeRow Row
	if out, err := runCmdTimeout(ctx, 2*time.Second, "chronyc", "tracking"); err == nil && strings.Contains(out, "System time") {
		row, lvl, adv := parseChronyTracking(out)
		if lvl != "" && r != nil {
			r.add(lvl, "系统", "时钟同步 (Chrony)", row["当前指标"]+" · "+row["阈值 / 说明"], adv)
		}
		timeRow = row
	} else if out, err := runCmdTimeout(ctx, 2*time.Second, "timedatectl", "status"); err == nil && strings.Contains(out, "synchronized") {
		row, lvl, adv := parseTimedatectl(out)
		if lvl != "" && r != nil {
			r.add(lvl, "系统", "时钟同步 (timedatectl)", row["当前指标"], adv)
		}
		timeRow = row
	} else {
		timeRow = Row{"类别": "时间同步", "检查项": "Chrony / NTP", "状态": "不适用", "当前指标": "未检测到 chronyc / timedatectl", "阈值 / 说明": "无法核验节点时钟偏差"}
	}
	s.Rows = append(s.Rows, timeRow)

	// 2. 文件句柄 (file-nr)
	fnrRow, lvl, adv := parseFileNR(read("/proc/sys/fs/file-nr"))
	if lvl != "" && r != nil {
		r.add(lvl, "系统", "文件句柄 (file-nr)", fnrRow["当前指标"], adv)
	}
	s.Rows = append(s.Rows, fnrRow)

	// 3. nf_conntrack 连接跟踪
	ctRow, ctLvl, ctAdv := parseConntrack(read("/proc/sys/net/netfilter/nf_conntrack_count"), read("/proc/sys/net/netfilter/nf_conntrack_max"))
	if ctLvl != "" && r != nil {
		r.add(ctLvl, "系统", "连接跟踪 (nf_conntrack)", ctRow["当前指标"], ctAdv)
	}
	s.Rows = append(s.Rows, ctRow)

	// 4. 文件系统 Inode 水位
	if dfOut, err := runCmdTimeout(ctx, 2*time.Second, "df", "-iP", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay"); err == nil {
		inRow, inLvl, inAdv := parseDFInodes(dfOut)
		if inLvl != "" && r != nil {
			r.add(inLvl, "系统", "文件系统 Inode", inRow["当前指标"], inAdv)
		}
		s.Rows = append(s.Rows, inRow)
	} else {
		s.Rows = append(s.Rows, Row{"类别": "文件句柄与容量", "检查项": "文件系统 Inode", "状态": "采集受限", "当前指标": "df -iP 执行失败", "阈值 / 说明": "无法读取各挂载点 Inode 使用率"})
	}

	// 5. TCP Socket 状态
	tcpCounts, _ := parseProcNetTCP(read("/proc/net/tcp"), read("/proc/net/tcp6"))
	tcpRow, tcpLvl, tcpAdv := buildTCPSocketRow(tcpCounts)
	if tcpLvl != "" && r != nil {
		r.add(tcpLvl, "系统", "TCP Socket 状态", tcpRow["当前指标"], tcpAdv)
	}
	s.Rows = append(s.Rows, tcpRow)

	// 6. 软中断与僵尸进程
	dropped, timeSqueeze := parseSoftnetStat(read("/proc/net/softnet_stat"))
	snSt := "正常"
	snNote := "无软中断丢包（time_squeeze 仅表示轮询预算切分）"
	if dropped > 0 {
		snSt = "警告"
		snNote = fmt.Sprintf("检测到 %d 次网卡软中断队列丢包 (dropped > 0)", dropped)
		if r != nil {
			r.add("警告", "系统", "网卡软中断队列", fmt.Sprintf("dropped=%d, time_squeeze=%d", dropped, timeSqueeze), "高流量场景下建议适当调大 net.core.netdev_max_backlog / netdev_budget")
		}
	}
	s.Rows = append(s.Rows, Row{
		"类别":      "内核网络调度",
		"检查项":     "SoftIRQ 软中断统计",
		"状态":      snSt,
		"当前指标":    fmt.Sprintf("dropped=%d · time_squeeze=%d", dropped, timeSqueeze),
		"阈值 / 说明": snNote,
	})

	zCount := countZombieProcs("/proc")
	zSt := "正常"
	zNote := "阈值 < 20"
	if zCount >= 20 {
		zSt = "警告"
		zNote = fmt.Sprintf("当前存在 %d 个僵尸进程 (>= 20)", zCount)
		if r != nil {
			r.add("警告", "系统", "进程健康", zNote, "请排查未回收子进程的父服务进程")
		}
	}
	s.Rows = append(s.Rows, Row{
		"类别":      "进程健康",
		"检查项":     "僵尸进程数 (Z)",
		"状态":      zSt,
		"当前指标":    fmt.Sprintf("%d 个", zCount),
		"阈值 / 说明": zNote,
	})

	// 7. 内核错误日志 dmesg
	dmOut, dmErr := runCmdTimeout(ctx, 2*time.Second, "dmesg", "-T", "--level=err,crit,alert,emerg")
	if dmErr != nil && dmOut == "" {
		dmOut, dmErr = runCmdTimeout(ctx, 2*time.Second, "dmesg", "--level=err,crit,alert,emerg")
	}
	if dmErr != nil && dmOut == "" {
		s.State = "采集受限"
		s.Rows = append(s.Rows, Row{
			"类别":      "内核日志",
			"检查项":     "dmesg 错误摘要",
			"状态":      "采集受限",
			"当前指标":    "读取 dmesg 受限",
			"阈值 / 说明": "可能受 kernel.dmesg_restrict 权限限制",
		})
	} else {
		dmRow, dmLvl, dmAdv := parseDmesgErrors(dmOut)
		if dmLvl != "" && r != nil {
			r.add(dmLvl, "系统", "内核日志 (dmesg)", dmRow["当前指标"]+" · "+dmRow["阈值 / 说明"], dmAdv)
		}
		s.Rows = append(s.Rows, dmRow)
	}

	return s
}

func parseChronyTracking(out string) (Row, string, string) {
	var ref, stratum, sysTime, leap string
	offsetMs := 0.0
	hasOffset := false
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(raw, ":")
		if !ok {
			continue
		}
		kLow := strings.ToLower(strings.TrimSpace(k))
		vTrim := strings.TrimSpace(v)
		switch kLow {
		case "reference id":
			ref = vTrim
		case "stratum":
			stratum = vTrim
		case "system time":
			sysTime = vTrim
			fields := strings.Fields(vTrim)
			if len(fields) > 0 {
				if secVal, err := strconv.ParseFloat(fields[0], 64); err == nil {
					offsetMs = math.Abs(secVal) * 1000.0
					hasOffset = true
				}
			}
		case "leap status":
			leap = vTrim
		}
	}
	st := "正常"
	lvl := ""
	adv := ""
	note := "阈值 < 100 ms"
	if strings.Contains(strings.ToLower(leap), "not synchron") || (hasOffset && offsetMs >= 500.0) {
		st = "异常"
		lvl = "高风险"
		adv = "请检查 chronyd 服务与上游 NTP 时间源连通性"
		note = "时钟未同步或偏差 >= 500 ms"
	} else if hasOffset && offsetMs >= 100.0 {
		st = "警告"
		lvl = "警告"
		adv = "建议检查上游时间源延迟或时钟频率漂移"
		note = "时钟偏差 >= 100 ms"
	}
	detail := fmt.Sprintf("偏差 %.2f ms", offsetMs)
	if !hasOffset && sysTime != "" {
		detail = sysTime
	}
	if stratum != "" {
		detail += " · Stratum " + stratum
	}
	if ref != "" {
		detail += " (" + ref + ")"
	}
	return Row{
		"类别":      "时间同步",
		"检查项":     "Chrony 时钟同步",
		"状态":      st,
		"当前指标":    detail,
		"阈值 / 说明": note,
	}, lvl, adv
}

func parseTimedatectl(out string) (Row, string, string) {
	synced := ""
	ntpActive := ""
	tz := ""
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(raw, ":")
		if !ok {
			continue
		}
		kLow := strings.ToLower(strings.TrimSpace(k))
		vTrim := strings.TrimSpace(v)
		switch {
		case strings.Contains(kLow, "system clock synchronized"):
			synced = vTrim
		case strings.Contains(kLow, "ntp service"):
			ntpActive = vTrim
		case strings.Contains(kLow, "time zone"):
			tz = vTrim
		}
	}
	st := "正常"
	lvl := ""
	adv := ""
	note := "系统时钟已同步"
	if !strings.EqualFold(synced, "yes") {
		st = "异常"
		lvl = "高风险"
		note = "System clock synchronized != yes"
		adv = "请启用 chronyd / systemd-timesyncd 确保集群节点时钟一致"
	}
	return Row{
		"类别":      "时间同步",
		"检查项":     "系统时钟 (timedatectl)",
		"状态":      st,
		"当前指标":    fmt.Sprintf("同步=%s · NTP=%s · 时区=%s", synced, ntpActive, tz),
		"阈值 / 说明": note,
	}, lvl, adv
}

func parseFileNR(raw string) (Row, string, string) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) < 3 {
		return Row{"类别": "文件句柄与容量", "检查项": "系统文件句柄 (file-nr)", "状态": "采集受限", "当前指标": "无法读取 /proc/sys/fs/file-nr", "阈值 / 说明": "—"}, "", ""
	}
	alloc, _ := strconv.ParseUint(fields[0], 10, 64)
	maxFD, _ := strconv.ParseUint(fields[2], 10, 64)
	if maxFD == 0 || maxFD >= 1_000_000_000_000 {
		return Row{
			"类别":      "文件句柄与容量",
			"检查项":     "系统文件句柄 (file-nr)",
			"状态":      "正常",
			"当前指标":    fmt.Sprintf("已分配 %d（动态超大上限）", alloc),
			"阈值 / 说明": "现代内核支持超大上限，句柄充足",
		}, "", ""
	}
	th := loadAlertThresholds()
	pct := float64(alloc) * 100.0 / float64(maxFD)
	st := "正常"
	lvl := ""
	adv := ""
	if pct >= th.FileNRCrit {
		st = "异常"
		lvl = "高风险"
		adv = "请排查句柄泄露进程并调大 fs.file-max"
	} else if pct >= th.FileNRWarn {
		st = "警告"
		lvl = "警告"
		adv = "文件句柄使用接近上限，建议提前排查"
	}
	return Row{
		"类别":      "文件句柄与容量",
		"检查项":     "系统文件句柄 (file-nr)",
		"状态":      st,
		"当前指标":    fmt.Sprintf("%d / %d (%.1f%%)", alloc, maxFD, pct),
		"阈值 / 说明": fmt.Sprintf("警告 >= %.0f%% / 异常 >= %.0f%%", th.FileNRWarn, th.FileNRCrit),
	}, lvl, adv
}

func parseConntrack(cntRaw, maxRaw string) (Row, string, string) {
	if strings.TrimSpace(cntRaw) == "" || strings.TrimSpace(maxRaw) == "" {
		return Row{
			"类别":      "内核网络调度",
			"检查项":     "nf_conntrack 连接跟踪",
			"状态":      "不适用",
			"当前指标":    "内核未启用 nf_conntrack",
			"阈值 / 说明": "未加载连接跟踪模块或非网关节点",
		}, "", ""
	}
	cnt, e1 := strconv.ParseUint(strings.TrimSpace(cntRaw), 10, 64)
	mx, e2 := strconv.ParseUint(strings.TrimSpace(maxRaw), 10, 64)
	if e1 != nil || e2 != nil || mx == 0 {
		return Row{"类别": "内核网络调度", "检查项": "nf_conntrack 连接跟踪", "状态": "采集受限", "当前指标": cntRaw + "/" + maxRaw, "阈值 / 说明": "解析异常"}, "", ""
	}
	th := loadAlertThresholds()
	pct := float64(cnt) * 100.0 / float64(mx)
	st := "正常"
	lvl := ""
	adv := ""
	if pct >= th.ConntrackCrit {
		st = "异常"
		lvl = "高风险"
		adv = "conntrack 表即将打满导致新连接丢包，请立即调大 net.netfilter.nf_conntrack_max"
	} else if pct >= th.ConntrackWarn {
		st = "警告"
		lvl = "警告"
		adv = fmt.Sprintf("conntrack 使用率 >= %.0f%%，建议调高 nf_conntrack_max", th.ConntrackWarn)
	}
	return Row{
		"类别":      "内核网络调度",
		"检查项":     "nf_conntrack 连接跟踪",
		"状态":      st,
		"当前指标":    fmt.Sprintf("%d / %d (%.1f%%)", cnt, mx, pct),
		"阈值 / 说明": fmt.Sprintf("警告 >= %.0f%% / 异常 >= %.0f%%", th.ConntrackWarn, th.ConntrackCrit),
	}, lvl, adv
}

func parseDFInodes(out string) (Row, string, string) {
	maxPct := -1
	maxMount := ""
	var samples []string
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 6 || fields[0] == "Filesystem" {
			continue
		}
		dev := fields[0]
		pctStr := fields[4]
		mnt := fields[5]
		if pctStr == "-" || strings.HasPrefix(dev, "/dev/loop") || strings.HasPrefix(dev, "/dev/sr") ||
			mnt == "/snap" || strings.HasPrefix(mnt, "/snap/") || strings.HasPrefix(mnt, "/var/lib/snapd/") {
			continue
		}
		pctVal, err := strconv.Atoi(strings.TrimSuffix(pctStr, "%"))
		if err != nil {
			continue
		}
		samples = append(samples, fmt.Sprintf("%s=%d%%", mnt, pctVal))
		if pctVal > maxPct {
			maxPct = pctVal
			maxMount = mnt
		}
	}
	if maxPct < 0 {
		return Row{"类别": "文件句柄与容量", "检查项": "文件系统 Inode", "状态": "不适用", "当前指标": "无常规块设备挂载", "阈值 / 说明": "—"}, "", ""
	}
	th := loadAlertThresholds()
	st := "正常"
	lvl := ""
	adv := ""
	if maxPct >= th.InodeCrit {
		st = "异常"
		lvl = "高风险"
		adv = fmt.Sprintf("挂载点 %s Inode 使用率达 %d%%，需立即清理大量碎小文件", maxMount, maxPct)
	} else if maxPct >= th.InodeWarn {
		st = "警告"
		lvl = "警告"
		adv = fmt.Sprintf("挂载点 %s Inode 使用率达 %d%%，建议提前清理", maxMount, maxPct)
	}
	if len(samples) > 5 {
		samples = samples[:5]
	}
	return Row{
		"类别":      "文件句柄与容量",
		"检查项":     "文件系统 Inode",
		"状态":      st,
		"当前指标":    fmt.Sprintf("最高 %s (%d%%) · %s", maxMount, maxPct, strings.Join(samples, ", ")),
		"阈值 / 说明": fmt.Sprintf("警告 >= %d%% / 异常 >= %d%%", th.InodeWarn, th.InodeCrit),
	}, lvl, adv
}

func parseHexListenPort(localAddr string) (int, bool) {
	_, portHex, ok := strings.Cut(strings.TrimSpace(localAddr), ":")
	if !ok {
		return 0, false
	}
	p, err := strconv.ParseInt(portHex, 16, 32)
	if err != nil || p <= 0 {
		return 0, false
	}
	return int(p), true
}

func parseProcNetTCP(tcp4, tcp6 string) (map[string]int, map[int]bool) {
	counts := map[string]int{}
	listenPorts := map[int]bool{}
	stateNames := map[string]string{
		"01": "ESTABLISHED",
		"02": "SYN_SENT",
		"03": "SYN_RECV",
		"04": "FIN_WAIT1",
		"05": "FIN_WAIT2",
		"06": "TIME_WAIT",
		"07": "CLOSE",
		"08": "CLOSE_WAIT",
		"09": "LAST_ACK",
		"0A": "LISTEN",
		"0B": "CLOSING",
	}
	for _, body := range []string{tcp4, tcp6} {
		for _, raw := range strings.Split(body, "\n") {
			fields := strings.Fields(raw)
			if len(fields) < 4 || fields[0] == "sl" {
				continue
			}
			stHex := strings.ToUpper(fields[3])
			stName := stateNames[stHex]
			if stName == "" {
				continue
			}
			counts[stName]++
			if stName == "LISTEN" {
				if p, ok := parseHexListenPort(fields[1]); ok {
					listenPorts[p] = true
				}
			}
		}
	}
	return counts, listenPorts
}

func parseProcNetUDP(udp4, udp6 string) map[int]bool {
	listenPorts := map[int]bool{}
	for _, body := range []string{udp4, udp6} {
		for _, raw := range strings.Split(body, "\n") {
			fields := strings.Fields(raw)
			if len(fields) < 4 || fields[0] == "sl" {
				continue
			}
			// UDP sockets bound/listening use state 07 (UDP_CLOSE / unconnected bind) or 01 (established).
			stHex := strings.ToUpper(fields[3])
			if stHex == "07" || stHex == "01" {
				if p, ok := parseHexListenPort(fields[1]); ok {
					listenPorts[p] = true
				}
			}
		}
	}
	return listenPorts
}

func buildTCPSocketRow(counts map[string]int) (Row, string, string) {
	est := counts["ESTABLISHED"]
	lis := counts["LISTEN"]
	tw := counts["TIME_WAIT"]
	cw := counts["CLOSE_WAIT"]
	syn := counts["SYN_RECV"]

	st := "正常"
	lvl := ""
	adv := ""
	note := "阈值 CLOSE_WAIT < 200 / TIME_WAIT < 20000"
	if cw >= 200 {
		st = "警告"
		lvl = "警告"
		note = fmt.Sprintf("CLOSE_WAIT 堆积 (%d >= 200)，应用可能未及时关闭 Socket", cw)
		adv = "请排查连接泄漏的服务进程（ss -tanp | grep CLOSE-WAIT）"
	} else if tw >= 20000 {
		st = "警告"
		lvl = "警告"
		note = fmt.Sprintf("TIME_WAIT 过高 (%d >= 20000)", tw)
		adv = "短连接频繁场景可评估开启连接池或调整 tcp_tw_reuse"
	}
	return Row{
		"类别":      "内核网络调度",
		"检查项":     "TCP Socket 状态",
		"状态":      st,
		"当前指标":    fmt.Sprintf("LISTEN=%d · EST=%d · TIME_WAIT=%d · CLOSE_WAIT=%d · SYN_RECV=%d", lis, est, tw, cw, syn),
		"阈值 / 说明": note,
	}, lvl, adv
}

func parseSoftnetStat(raw string) (dropped, timeSqueeze uint64) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if v, err := strconv.ParseUint(fields[1], 16, 64); err == nil {
			dropped += v
		}
		if v, err := strconv.ParseUint(fields[2], 16, 64); err == nil {
			timeSqueeze += v
		}
	}
	return dropped, timeSqueeze
}

func countZombieProcs(procRoot string) int {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return 0
	}
	z := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		stat := read(filepath.Join(procRoot, e.Name(), "stat"))
		if idx := strings.LastIndexByte(stat, ')'); idx >= 0 && idx+2 < len(stat) {
			rest := strings.TrimSpace(stat[idx+1:])
			if len(rest) > 0 && rest[0] == 'Z' {
				z++
			}
		}
	}
	return z
}

func parseDmesgErrors(out string) (Row, string, string) {
	var lines []string
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if strings.Contains(strings.ToLower(l), "module eeprom memory read not supported") {
			continue
		}
		lines = append(lines, l)
	}
	if len(lines) == 0 {
		return Row{
			"类别":      "内核日志",
			"检查项":     "dmesg 错误摘要",
			"状态":      "正常",
			"当前指标":    "0 条 (err 以上级别)",
			"阈值 / 说明": "未发现 OOM / I/O / 硬件 MCE 等内核报错",
		}, "", ""
	}

	oomCnt, ioCnt, fsCnt, mceCnt, hungCnt, linkCnt := 0, 0, 0, 0, 0, 0
	for _, l := range lines {
		low := strings.ToLower(l)
		switch {
		case strings.Contains(low, "out of memory") || strings.Contains(low, "oom-killer") || strings.Contains(low, "killed process"):
			oomCnt++
		case strings.Contains(low, "i/o error") || strings.Contains(low, "blk_update_request") || strings.Contains(low, "nvme") && strings.Contains(low, "timeout"):
			ioCnt++
		case strings.Contains(low, "ext4-fs error") || strings.Contains(low, "xfs") && strings.Contains(low, "error") || strings.Contains(low, "remount-ro"):
			fsCnt++
		case strings.Contains(low, "machine check") || strings.Contains(low, "hardware error") || strings.Contains(low, "mce"):
			mceCnt++
		case strings.Contains(low, "hung_task"):
			hungCnt++
		case strings.Contains(low, "link is down"):
			linkCnt++
		}
	}

	var tags []string
	if oomCnt > 0 {
		tags = append(tags, fmt.Sprintf("OOM(%d)", oomCnt))
	}
	if ioCnt > 0 {
		tags = append(tags, fmt.Sprintf("磁盘I/O(%d)", ioCnt))
	}
	if fsCnt > 0 {
		tags = append(tags, fmt.Sprintf("文件系统(%d)", fsCnt))
	}
	if mceCnt > 0 {
		tags = append(tags, fmt.Sprintf("硬件MCE(%d)", mceCnt))
	}
	if hungCnt > 0 {
		tags = append(tags, fmt.Sprintf("HungTask(%d)", hungCnt))
	}
	if linkCnt > 0 {
		tags = append(tags, fmt.Sprintf("网卡Down(%d)", linkCnt))
	}

	st := "警告"
	lvl := "警告"
	adv := "建议运行 dmesg -T --level=err,crit,alert,emerg 核查近期错误上下文"
	if oomCnt > 0 || ioCnt > 0 || fsCnt > 0 || mceCnt > 0 {
		st = "异常"
		lvl = "高风险"
		adv = "存在高危内核故障日志，请立即排查内存/磁盘/硬件健康及近期 dmesg 完整输出"
	}
	latest := clipRunes(lines[len(lines)-1], 90)
	summary := fmt.Sprintf("共 %d 条报错", len(lines))
	if len(tags) > 0 {
		summary += " · 命中: " + strings.Join(tags, ", ")
	}
	return Row{
		"类别":      "内核日志",
		"检查项":     "dmesg 错误摘要",
		"状态":      st,
		"当前指标":    summary,
		"阈值 / 说明": "最新: " + latest,
	}, lvl, adv
}

func parseIPMISDR(out string) ([]Row, []Finding) {
	var rows []Row
	var findings []Finding
	okCnt, badCnt := 0, 0
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		parts := strings.Split(l, "|")
		if len(parts) < 3 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		status := strings.ToLower(strings.TrimSpace(parts[2]))
		reading := ""
		if len(parts) >= 5 {
			reading = strings.TrimSpace(parts[4])
		} else if len(parts) >= 4 {
			reading = strings.TrimSpace(parts[3])
		}
		if name == "" || status == "ns" || status == "no reading" {
			continue
		}
		if status == "ok" {
			okCnt++
			continue
		}
		isCrit := status == "cr" || status == "nr" || status == "lcr" || status == "ucr" || status == "lnr" || status == "unr" ||
			strings.Contains(status, "fail") || strings.Contains(status, "crit") || strings.Contains(status, "fault")
		isWarn := status == "nc" || status == "lnc" || status == "unc" || strings.Contains(status, "degrad") || strings.Contains(status, "warn")
		if !isCrit && !isWarn {
			// Skip informational discrete state strings unless clearly faulted.
			lowRead := strings.ToLower(reading)
			if strings.Contains(lowRead, "fail") || strings.Contains(lowRead, "fault") || strings.Contains(lowRead, "intrusion") || strings.Contains(lowRead, "redundancy lost") {
				isCrit = true
			} else {
				okCnt++
				continue
			}
		}
		badCnt++
		rowSt := "警告"
		lvl := "警告"
		if isCrit {
			rowSt = "异常"
			lvl = "高风险"
		}
		detail := fmt.Sprintf("传感器状态 %s", strings.TrimSpace(parts[2]))
		if reading != "" {
			detail += " · 读数/事件: " + reading
		}
		rows = append(rows, Row{
			"类别":   "IPMI / BMC",
			"对象":   name,
			"状态":   rowSt,
			"指标详情": detail,
			"说明":   "带外硬件传感器越限或故障告警",
		})
		findings = append(findings, Finding{
			Level:  lvl,
			Module: "硬件",
			Target: "BMC/" + name,
			Detail: "IPMI 传感器异常：" + detail,
			Advice: "登录服务器 BMC/iDRAC/iLO 核查对应电源、风扇、温度或内存硬件状态",
		})
	}
	if badCnt == 0 && okCnt > 0 {
		rows = append(rows, Row{
			"类别":   "IPMI / BMC",
			"对象":   "带外传感器汇总",
			"状态":   "正常",
			"指标详情": fmt.Sprintf("共 %d 个 IPMI 传感器状态正常 (ok)", okCnt),
			"说明":   "来源：ipmitool sdr elist",
		})
	}
	return rows, findings
}

func parseIPMISEL(out string) ([]Row, []Finding) {
	var rows []Row
	var findings []Finding
	var hits []string
	total := 0
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(strings.ToLower(l), "sel has no entries") {
			continue
		}
		total++
		low := strings.ToLower(l)
		if strings.Contains(low, "deasserted") {
			continue
		}
		if strings.Contains(low, "critical") || strings.Contains(low, "non-recoverable") ||
			strings.Contains(low, "failure") || strings.Contains(low, "uncorrectable") ||
			strings.Contains(low, "predictive") || strings.Contains(low, "intrusion") {
			hits = append(hits, clipRunes(l, 120))
		}
	}
	if len(hits) > 0 {
		preview := hits[len(hits)-1]
		rows = append(rows, Row{
			"类别":   "IPMI SEL 事件",
			"对象":   "BMC 系统事件日志",
			"状态":   "警告",
			"指标详情": fmt.Sprintf("最近 20 条 SEL 中命中 %d 条关键硬件事件", len(hits)),
			"说明":   "最新：" + preview,
		})
		findings = append(findings, Finding{
			Level:  "警告",
			Module: "硬件",
			Target: "BMC SEL",
			Detail: fmt.Sprintf("IPMI SEL 日志存在 %d 条硬件告警/故障记录（最新：%s）", len(hits), preview),
			Advice: "通过 ipmitool sel list 或 BMC Web 查看完整事件上下文并核对硬件备件状态",
		})
	} else if total > 0 {
		rows = append(rows, Row{
			"类别":   "IPMI SEL 事件",
			"对象":   "BMC 系统事件日志",
			"状态":   "正常",
			"指标详情": fmt.Sprintf("已检查最近 %d 条事件，未见关键硬件故障 Asserted 记录", total),
			"说明":   "来源：ipmitool sel elist last 20",
		})
	}
	return rows, findings
}

func collectIPMIRows(ctx context.Context, r *Report) []Row {
	hasDev := false
	for _, dev := range []string{"/dev/ipmi0", "/dev/ipmi/0", "/dev/ipmidev/0"} {
		if _, err := os.Stat(dev); err == nil {
			hasDev = true
			break
		}
	}
	if !hasDev {
		return []Row{{
			"类别":   "IPMI / BMC",
			"对象":   "带外管理接口",
			"状态":   "不适用",
			"指标详情": "未发现 /dev/ipmi0 内核设备",
			"说明":   "常见于虚拟机、云主机或未加载 ipmi_si/ipmi_devintf 模块",
		}}
	}
	if p, _ := toolPath("ipmitool"); p == "" {
		return []Row{{
			"类别":   "IPMI / BMC",
			"对象":   "ipmitool",
			"状态":   "采集受限",
			"指标详情": "已检测到 /dev/ipmi* 设备但缺少 ipmitool 工具",
			"说明":   "安装 ipmitool 后即可自动审计 BMC 传感器与 SEL 硬件事件",
		}}
	}

	var rows []Row
	subCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	if outB, err := runTool(subCtx, "ipmitool", "sdr", "elist"); err == nil {
		sdrRows, sdrFinds := parseIPMISDR(string(outB))
		rows = append(rows, sdrRows...)
		if r != nil {
			for _, f := range sdrFinds {
				r.add(f.Level, f.Module, f.Target, f.Detail, f.Advice)
			}
		}
	} else {
		rows = append(rows, Row{
			"类别":   "IPMI / BMC",
			"对象":   "ipmitool sdr",
			"状态":   "采集受限",
			"指标详情": clipRunes(strings.TrimSpace(string(outB)+" "+err.Error()), 120),
			"说明":   "需 root 权限及正常工作的 BMC KCS 接口",
		})
	}

	if selB, err := runTool(subCtx, "ipmitool", "sel", "elist", "last", "20"); err == nil {
		selRows, selFinds := parseIPMISEL(string(selB))
		rows = append(rows, selRows...)
		if r != nil {
			for _, f := range selFinds {
				r.add(f.Level, f.Module, f.Target, f.Detail, f.Advice)
			}
		}
	}
	if len(rows) == 0 {
		rows = append(rows, Row{
			"类别":   "IPMI / BMC",
			"对象":   "带外管理接口",
			"状态":   "正常",
			"指标详情": "IPMI 接口已就绪，未返回异常记录",
			"说明":   "来源：ipmitool",
		})
	}
	return rows
}
