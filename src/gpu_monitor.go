package main

import (
	"context"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type GPUProcessInfo struct {
	PID         string  `json:"pid"`
	GPUIndex    int     `json:"gpu_index"`
	GPUBusID    string  `json:"gpu_bus_id"`
	GPUName     string  `json:"gpu_name,omitempty"`
	Type        string  `json:"type,omitempty"`
	ProcessName string  `json:"process_name"`
	UsedMemMiB  float64 `json:"used_mem_mib"`
}

type GPUXidEvent struct {
	Timestamp string `json:"timestamp,omitempty"`
	BusID     string `json:"bus_id,omitempty"`
	Code      int    `json:"code"`
	Severity  string `json:"severity"`
	Meaning   string `json:"meaning"`
	Advice    string `json:"advice"`
	RawLine   string `json:"raw_line"`
}

type GPUDeviceMetric struct {
	Index               int              `json:"index"`
	BusID               string           `json:"bus_id"`
	Name                string           `json:"name"`
	UUID                string           `json:"uuid,omitempty"`
	DriverVersion       string           `json:"driver_version,omitempty"`
	CUDAVersion         string           `json:"cuda_version,omitempty"`
	VBIOSVersion        string           `json:"vbios_version,omitempty"`
	PState              string           `json:"pstate,omitempty"`
	UtilGPUPct          float64          `json:"util_gpu_pct"`
	UtilMemPct          float64          `json:"util_mem_pct"`
	UtilEncPct          float64          `json:"util_enc_pct"`
	UtilDecPct          float64          `json:"util_dec_pct"`
	MemUsedMiB          float64          `json:"mem_used_mib"`
	MemTotalMiB         float64          `json:"mem_total_mib"`
	MemFreeMiB          float64          `json:"mem_free_mib"`
	MemUsedPct          float64          `json:"mem_used_pct"`
	TempC               float64          `json:"temp_c"`
	TempSlowC           float64          `json:"temp_slow_c,omitempty"`
	TempMaxC            float64          `json:"temp_max_c,omitempty"`
	MemTempC            float64          `json:"mem_temp_c,omitempty"`
	FanSpeedPct         float64          `json:"fan_speed_pct"`
	HasFan              bool             `json:"has_fan,omitempty"`
	PowerDrawW          float64          `json:"power_draw_w"`
	PowerLimitW         float64          `json:"power_limit_w"`
	PowerDefaultW       float64          `json:"power_default_w,omitempty"`
	PowerPct            float64          `json:"power_pct"`
	ClockGraphicsMHz    float64          `json:"clock_graphics_mhz"`
	ClockMaxGraphicsMHz float64          `json:"clock_max_graphics_mhz"`
	ClockMemMHz         float64          `json:"clock_mem_mhz"`
	ClockMaxMemMHz      float64          `json:"clock_max_mem_mhz"`
	PCIeGenCur          int              `json:"pcie_gen_cur"`
	PCIeGenMax          int              `json:"pcie_gen_max"`
	PCIeWidthCur        int              `json:"pcie_width_cur"`
	PCIeWidthMax        int              `json:"pcie_width_max"`
	PCIeTxKBps          float64          `json:"pcie_tx_kbps,omitempty"`
	PCIeRxKBps          float64          `json:"pcie_rx_kbps,omitempty"`
	PCIeDegraded        bool             `json:"pcie_degraded,omitempty"`
	PCIeDegradeMsg      string           `json:"pcie_degrade_msg,omitempty"`
	ThrottleReasons     []string         `json:"throttle_reasons,omitempty"`
	HWThermalThrottle   bool             `json:"hw_thermal_throttle,omitempty"`
	SWThermalThrottle   bool             `json:"sw_thermal_throttle,omitempty"`
	HWPowerBrake        bool             `json:"hw_power_brake,omitempty"`
	SWPowerCap          bool             `json:"sw_power_cap,omitempty"`
	ECCSingleBit        uint64           `json:"ecc_single_bit,omitempty"`
	ECCDoubleBit        uint64           `json:"ecc_double_bit,omitempty"`
	HasECC              bool             `json:"has_ecc,omitempty"`
	Status              string           `json:"status"`
	Issues              []string         `json:"issues,omitempty"`
	Processes           []GPUProcessInfo `json:"processes,omitempty"`
	UtilSeries          []float64        `json:"util_series,omitempty"`
	TempSeries          []float64        `json:"temp_series,omitempty"`
	PowerSeries         []float64        `json:"power_series,omitempty"`
	MemPctSeries        []float64        `json:"mem_pct_series,omitempty"`
}

type GPUMetricsReport struct {
	CollectedAt      string            `json:"collected_at"`
	Available        bool              `json:"available"`
	DriverVersion    string            `json:"driver_version,omitempty"`
	CUDAVersion      string            `json:"cuda_version,omitempty"`
	Note             string            `json:"note,omitempty"`
	TotalGPUs        int               `json:"total_gpus"`
	HealthyCount     int               `json:"healthy_count"`
	WarnCount        int               `json:"warn_count"`
	CritCount        int               `json:"crit_count"`
	TotalPowerW      float64           `json:"total_power_w"`
	TotalMemUsedMiB  float64           `json:"total_mem_used_mib"`
	TotalMemTotalMiB float64           `json:"total_mem_total_mib"`
	GPUs             []GPUDeviceMetric `json:"gpus"`
	Processes        []GPUProcessInfo  `json:"processes,omitempty"`
	XidEvents        []GPUXidEvent     `json:"xid_events,omitempty"`
}

const gpuHistoryMaxPoints = 60

type gpuHistoryEntry struct {
	Util   []float64
	Temp   []float64
	Power  []float64
	MemPct []float64
}

var gpuHistoryState struct {
	mu      sync.Mutex
	byBusID map[string]*gpuHistoryEntry
}

var (
	firstNumRe = regexp.MustCompile(`-?\d+(?:\.\d+)?`)
	xidCodeRe  = regexp.MustCompile(`(?i)NVRM:\s*Xid\s*\((?:PCI:)?([0-9a-f:\.]+)\):\s*(\d+)`)
	busFallRe  = regexp.MustCompile(`(?i)NVRM:\s*GPU\s+(?:at\s+)?(?:PCI:)?([0-9a-f:\.]+).*?has fallen off the bus`)
	dmesgTSRe  = regexp.MustCompile(`^\[([^\]]+)\]\s*(.*)$`)
)

func parseFirstNumber(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	low := strings.ToLower(s)
	if s == "" || low == "n/a" || strings.Contains(low, "n/a") || strings.Contains(low, "not supported") {
		return 0, false
	}
	m := firstNumRe.FindString(s)
	if m == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(m, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func isXMLActive(s string) bool {
	return strings.EqualFold(strings.TrimSpace(s), "Active")
}

type xmlNvidiaLog struct {
	DriverVersion string      `xml:"driver_version"`
	CUDAVersion   string      `xml:"cuda_version"`
	GPUs          []xmlNvidia `xml:"gpu"`
}

type xmlNvidiaPowerReadings struct {
	PowerDraw         string `xml:"power_draw"`
	PowerLimit        string `xml:"power_limit"`
	CurrentPowerLimit string `xml:"current_power_limit"`
	DefaultPowerLimit string `xml:"default_power_limit"`
}

type xmlNvidiaClocksReasons struct {
	SWPowerCap        string `xml:"clocks_throttle_reason_sw_power_cap"`
	EventSWPowerCap   string `xml:"clocks_event_reason_sw_power_cap"`
	HWThermal         string `xml:"clocks_throttle_reason_hw_thermal_slowdown"`
	EventHWThermal    string `xml:"clocks_event_reason_hw_thermal_slowdown"`
	SWThermal         string `xml:"clocks_throttle_reason_sw_thermal_slowdown"`
	EventSWThermal    string `xml:"clocks_event_reason_sw_thermal_slowdown"`
	HWPowerBrake      string `xml:"clocks_throttle_reason_hw_power_brake_slowdown"`
	EventHWPowerBrake string `xml:"clocks_event_reason_hw_power_brake_slowdown"`
}

type xmlNvidiaECCBucket struct {
	SingleBit struct {
		Total string `xml:"total"`
	} `xml:"single_bit"`
	DoubleBit struct {
		Total string `xml:"total"`
	} `xml:"double_bit"`
}

type xmlNvidia struct {
	ID               string `xml:"id,attr"`
	ProductName      string `xml:"product_name"`
	UUID             string `xml:"uuid"`
	VBIOSVersion     string `xml:"vbios_version"`
	PerformanceState string `xml:"performance_state"`
	FanSpeed         string `xml:"fan_speed"`
	PCI              struct {
		BusID    string `xml:"pci_bus_id"`
		LinkInfo struct {
			PCIeGen struct {
				MaxGen string `xml:"max_link_gen"`
				CurGen string `xml:"current_link_gen"`
			} `xml:"pcie_gen"`
			LinkWidths struct {
				MaxWidth string `xml:"max_link_width"`
				CurWidth string `xml:"current_link_width"`
			} `xml:"link_widths"`
		} `xml:"pci_gpu_link_info"`
		TxUtil string `xml:"tx_util"`
		RxUtil string `xml:"rx_util"`
	} `xml:"pci"`
	FBMemoryUsage struct {
		Total string `xml:"total"`
		Used  string `xml:"used"`
		Free  string `xml:"free"`
	} `xml:"fb_memory_usage"`
	Utilization struct {
		GPUUtil string `xml:"gpu_util"`
		MemUtil string `xml:"memory_util"`
		EncUtil string `xml:"encoder_util"`
		DecUtil string `xml:"decoder_util"`
	} `xml:"utilization"`
	Temperature struct {
		GPUTemp    string `xml:"gpu_temp"`
		SlowThresh string `xml:"gpu_temp_slow_threshold"`
		MaxThresh  string `xml:"gpu_temp_max_threshold"`
		MemTemp    string `xml:"memory_temp"`
	} `xml:"temperature"`
	PowerReadings        xmlNvidiaPowerReadings `xml:"power_readings"`
	GPUPowerReadings     xmlNvidiaPowerReadings `xml:"gpu_power_readings"`
	ClocksEventReasons   xmlNvidiaClocksReasons `xml:"clocks_event_reasons"`
	ClocksThrottleReason xmlNvidiaClocksReasons `xml:"clocks_throttle_reasons"`
	Clocks               struct {
		Graphics string `xml:"graphics_clock"`
		Mem      string `xml:"mem_clock"`
	} `xml:"clocks"`
	MaxClocks struct {
		Graphics string `xml:"graphics_clock"`
		Mem      string `xml:"mem_clock"`
	} `xml:"max_clocks"`
	ECCErrors struct {
		Aggregate xmlNvidiaECCBucket `xml:"aggregate"`
		Volatile  xmlNvidiaECCBucket `xml:"volatile"`
	} `xml:"ecc_errors"`
	Processes struct {
		Items []struct {
			PID        string `xml:"pid"`
			Type       string `xml:"type"`
			Name       string `xml:"process_name"`
			UsedMemory string `xml:"used_memory"`
		} `xml:"process_info"`
	} `xml:"processes"`
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		t := strings.TrimSpace(v)
		if t != "" {
			return t
		}
	}
	return ""
}

func parseNvidiaSMIQueryXML(xmlBytes []byte) (driverVer, cudaVer string, gpus []GPUDeviceMetric, err error) {
	var doc xmlNvidiaLog
	if err = xml.Unmarshal(xmlBytes, &doc); err != nil {
		return "", "", nil, err
	}
	driverVer = strings.TrimSpace(doc.DriverVersion)
	cudaVer = strings.TrimSpace(doc.CUDAVersion)
	gpus = make([]GPUDeviceMetric, 0, len(doc.GPUs))
	for i, gx := range doc.GPUs {
		busID := firstNonEmptyStr(gx.PCI.BusID, gx.ID)
		g := GPUDeviceMetric{
			Index:         i,
			BusID:         busID,
			Name:          strings.TrimSpace(gx.ProductName),
			UUID:          strings.TrimSpace(gx.UUID),
			DriverVersion: driverVer,
			CUDAVersion:   cudaVer,
			VBIOSVersion:  strings.TrimSpace(gx.VBIOSVersion),
			PState:        strings.TrimSpace(gx.PerformanceState),
			Status:        "正常",
		}
		if v, ok := parseFirstNumber(gx.Utilization.GPUUtil); ok {
			g.UtilGPUPct = v
		}
		if v, ok := parseFirstNumber(gx.Utilization.MemUtil); ok {
			g.UtilMemPct = v
		}
		if v, ok := parseFirstNumber(gx.Utilization.EncUtil); ok {
			g.UtilEncPct = v
		}
		if v, ok := parseFirstNumber(gx.Utilization.DecUtil); ok {
			g.UtilDecPct = v
		}
		if v, ok := parseFirstNumber(gx.FBMemoryUsage.Total); ok {
			g.MemTotalMiB = v
		}
		if v, ok := parseFirstNumber(gx.FBMemoryUsage.Used); ok {
			g.MemUsedMiB = v
		}
		if v, ok := parseFirstNumber(gx.FBMemoryUsage.Free); ok {
			g.MemFreeMiB = v
		}
		if g.MemTotalMiB > 0 {
			g.MemUsedPct = g.MemUsedMiB * 100.0 / g.MemTotalMiB
			if g.MemFreeMiB == 0 && g.MemTotalMiB >= g.MemUsedMiB {
				g.MemFreeMiB = g.MemTotalMiB - g.MemUsedMiB
			}
		}
		if v, ok := parseFirstNumber(gx.Temperature.GPUTemp); ok {
			g.TempC = v
		}
		if v, ok := parseFirstNumber(gx.Temperature.SlowThresh); ok {
			g.TempSlowC = v
		}
		if v, ok := parseFirstNumber(gx.Temperature.MaxThresh); ok {
			g.TempMaxC = v
		}
		if v, ok := parseFirstNumber(gx.Temperature.MemTemp); ok {
			g.MemTempC = v
		}
		if v, ok := parseFirstNumber(gx.FanSpeed); ok {
			g.FanSpeedPct = v
			g.HasFan = true
		}

		// Power readings (driver 535+ uses gpu_power_readings + current_power_limit)
		if v, ok := parseFirstNumber(firstNonEmptyStr(gx.GPUPowerReadings.PowerDraw, gx.PowerReadings.PowerDraw)); ok {
			g.PowerDrawW = v
		}
		if v, ok := parseFirstNumber(firstNonEmptyStr(
			gx.GPUPowerReadings.CurrentPowerLimit,
			gx.GPUPowerReadings.PowerLimit,
			gx.PowerReadings.CurrentPowerLimit,
			gx.PowerReadings.PowerLimit,
		)); ok {
			g.PowerLimitW = v
		}
		if v, ok := parseFirstNumber(firstNonEmptyStr(gx.GPUPowerReadings.DefaultPowerLimit, gx.PowerReadings.DefaultPowerLimit)); ok {
			g.PowerDefaultW = v
		}
		if g.PowerLimitW > 0 {
			g.PowerPct = g.PowerDrawW * 100.0 / g.PowerLimitW
		}

		// Clocks
		if v, ok := parseFirstNumber(gx.Clocks.Graphics); ok {
			g.ClockGraphicsMHz = v
		}
		if v, ok := parseFirstNumber(gx.MaxClocks.Graphics); ok {
			g.ClockMaxGraphicsMHz = v
		}
		if v, ok := parseFirstNumber(gx.Clocks.Mem); ok {
			g.ClockMemMHz = v
		}
		if v, ok := parseFirstNumber(gx.MaxClocks.Mem); ok {
			g.ClockMaxMemMHz = v
		}

		// PCIe link & throughput
		if v, ok := parseFirstNumber(gx.PCI.LinkInfo.PCIeGen.CurGen); ok {
			g.PCIeGenCur = int(v)
		}
		if v, ok := parseFirstNumber(gx.PCI.LinkInfo.PCIeGen.MaxGen); ok {
			g.PCIeGenMax = int(v)
		}
		if v, ok := parseFirstNumber(gx.PCI.LinkInfo.LinkWidths.CurWidth); ok {
			g.PCIeWidthCur = int(v)
		}
		if v, ok := parseFirstNumber(gx.PCI.LinkInfo.LinkWidths.MaxWidth); ok {
			g.PCIeWidthMax = int(v)
		}
		if v, ok := parseFirstNumber(gx.PCI.TxUtil); ok {
			g.PCIeTxKBps = v
		}
		if v, ok := parseFirstNumber(gx.PCI.RxUtil); ok {
			g.PCIeRxKBps = v
		}

		// Throttle / clocks event reasons
		g.HWThermalThrottle = isXMLActive(gx.ClocksEventReasons.EventHWThermal) || isXMLActive(gx.ClocksThrottleReason.HWThermal)
		g.SWThermalThrottle = isXMLActive(gx.ClocksEventReasons.EventSWThermal) || isXMLActive(gx.ClocksThrottleReason.SWThermal)
		g.HWPowerBrake = isXMLActive(gx.ClocksEventReasons.EventHWPowerBrake) || isXMLActive(gx.ClocksThrottleReason.HWPowerBrake)
		g.SWPowerCap = isXMLActive(gx.ClocksEventReasons.EventSWPowerCap) || isXMLActive(gx.ClocksThrottleReason.SWPowerCap)

		// ECC counters (optional on consumer GeForce cards)
		sbStr := firstNonEmptyStr(gx.ECCErrors.Aggregate.SingleBit.Total, gx.ECCErrors.Volatile.SingleBit.Total)
		dbStr := firstNonEmptyStr(gx.ECCErrors.Aggregate.DoubleBit.Total, gx.ECCErrors.Volatile.DoubleBit.Total)
		if v, ok := parseFirstNumber(sbStr); ok {
			g.ECCSingleBit = uint64(v)
			g.HasECC = true
		}
		if v, ok := parseFirstNumber(dbStr); ok {
			g.ECCDoubleBit = uint64(v)
			g.HasECC = true
		}

		// Processes
		for _, pr := range gx.Processes.Items {
			pid := strings.TrimSpace(pr.PID)
			if pid == "" {
				continue
			}
			usedMiB, _ := parseFirstNumber(pr.UsedMemory)
			g.Processes = append(g.Processes, GPUProcessInfo{
				PID:         pid,
				GPUIndex:    i,
				GPUBusID:    busID,
				GPUName:     g.Name,
				Type:        strings.TrimSpace(pr.Type),
				ProcessName: strings.TrimSpace(pr.Name),
				UsedMemMiB:  usedMiB,
			})
		}

		gpus = append(gpus, g)
	}
	return driverVer, cudaVer, gpus, nil
}

func xidDescription(code int) (severity, meaning, advice string) {
	switch code {
	case 79:
		return "高风险", "GPU 已从 PCIe 总线脱落（fallen off the bus）", "重点排查 12VHPWR 16-pin 供电线缆接触/弯折、电源瞬间供电余量、PCIe 槽位金手指及过热关断"
	case 48:
		return "高风险", "显存发生不可纠正双比特 ECC 错误（DBE）", "该卡存在硬件显存损坏风险，建议隔离节点并联系厂商硬件返修"
	case 61, 62, 63, 64:
		return "高风险", "GPU 微码或不可恢复显存页隔离异常", "检查固件/VBIOS 与驱动版本兼容性，排查连续重映射页是否耗尽"
	case 74:
		return "高风险", "NVLink 链路通信异常", "检查 NVLink 桥接器或主板插槽信号完整性"
	case 94, 95:
		return "高风险", "不可包含/包含式显存 ECC 故障", "需复位 GPU 或排障更换故障卡"
	case 38:
		return "高风险", "驱动与 GSP 固件通信异常", "核查内核日志、驱动版本与 PCIe 供电稳定性"
	case 31:
		return "警告", "GPU 显存页访问异常（MMU Fault）", "排查 CUDA 作业非法指针访问、模型显存越界 OOM 或高频超频稳定性"
	case 43:
		return "警告", "GPU 异常停止运行并重置上下文", "核查同期算力作业崩溃堆栈、驱动日志与供电温度波动"
	case 45:
		return "警告", "内核抢占清理活跃 GPU 进程", "多为前序任务异常退出引发的驱动清理，持续出现需排查业务进程稳定性"
	case 13, 69:
		return "警告", "图形 / 计算引擎指令异常", "核对 CUDA/PyTorch 版本兼容性与驱动稳定性"
	case 8:
		return "警告", "GPU 计算通道执行超时（Watchdog）", "检查是否有死循环核函数、驱动卡死或散热降频导致超时"
	default:
		return "警告", fmt.Sprintf("NVIDIA 驱动内核异常事件（Xid %d）", code), "对照 NVIDIA Xid 官方文档与 dmesg 上下文定位硬件或作业异常"
	}
}

func parseNvidiaXidDmesg(dmesgOut string) []GPUXidEvent {
	if strings.TrimSpace(dmesgOut) == "" {
		return nil
	}
	var out []GPUXidEvent
	seen := map[string]bool{}
	for _, raw := range strings.Split(strings.ReplaceAll(dmesgOut, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || !strings.Contains(strings.ToUpper(l), "NVRM") {
			continue
		}
		ts := ""
		if tm := dmesgTSRe.FindStringSubmatch(l); len(tm) == 3 {
			ts = strings.TrimSpace(tm[1])
		}
		if xm := xidCodeRe.FindStringSubmatch(l); len(xm) == 3 {
			bus := strings.TrimSpace(xm[1])
			code, err := strconv.Atoi(xm[2])
			if err != nil {
				continue
			}
			key := ts + "|" + bus + "|" + strconv.Itoa(code)
			if seen[key] {
				continue
			}
			seen[key] = true
			sev, mean, adv := xidDescription(code)
			out = append(out, GPUXidEvent{
				Timestamp: ts,
				BusID:     bus,
				Code:      code,
				Severity:  sev,
				Meaning:   mean,
				Advice:    adv,
				RawLine:   clipRunes(l, 200),
			})
			continue
		}
		if bm := busFallRe.FindStringSubmatch(l); len(bm) >= 2 {
			bus := strings.TrimSpace(bm[1])
			key := ts + "|" + bus + "|79"
			if seen[key] {
				continue
			}
			seen[key] = true
			sev, mean, adv := xidDescription(79)
			out = append(out, GPUXidEvent{
				Timestamp: ts,
				BusID:     bus,
				Code:      79,
				Severity:  sev,
				Meaning:   mean,
				Advice:    adv,
				RawLine:   clipRunes(l, 200),
			})
		}
	}
	if len(out) > 30 {
		out = out[len(out)-30:]
	}
	return out
}

func evaluateGPUDeviceHealth(g *GPUDeviceMetric, th AlertThresholds) {
	if g == nil {
		return
	}
	g.Issues = nil
	g.ThrottleReasons = nil
	g.PCIeDegraded = false
	g.PCIeDegradeMsg = ""
	crit := false
	warn := false

	// 1. 温度与风扇异常（包含 RTX 4090 主动风扇高温停转保护判断）
	if (g.TempMaxC > 0 && g.TempC >= g.TempMaxC-3) || g.TempC >= 92 {
		crit = true
		g.Issues = append(g.Issues, fmt.Sprintf("核心温度严重过高 %.0f°C（接近关断阈值）", g.TempC))
	} else if g.TempC >= th.GPUTempWarn {
		warn = true
		g.Issues = append(g.Issues, fmt.Sprintf("核心温度偏高 %.0f°C（阈值 %.0f°C）", g.TempC, th.GPUTempWarn))
	}
	if g.HasFan && g.FanSpeedPct == 0 && g.TempC >= 75 {
		crit = true
		g.Issues = append(g.Issues, fmt.Sprintf("高温下风扇停转（温度 %.0f°C / 风扇 0%%），存在过热降频或硬件损伤风险", g.TempC))
	}

	// 2. 降频 / 功耗刹车检测
	if g.HWThermalThrottle {
		warn = true
		g.ThrottleReasons = append(g.ThrottleReasons, "硬件温控降频")
		g.Issues = append(g.Issues, "触发硬件温控降频（HW Thermal Slowdown），请排查散热风道与积灰")
	}
	if g.SWThermalThrottle {
		warn = true
		g.ThrottleReasons = append(g.ThrottleReasons, "软件温控降频")
		g.Issues = append(g.Issues, "触发软件温控降频（SW Thermal Slowdown）")
	}
	if g.HWPowerBrake {
		crit = true
		g.ThrottleReasons = append(g.ThrottleReasons, "硬件供电保护降频")
		g.Issues = append(g.Issues, "触发硬件供电刹车降频（HW Power Brake），请立即排查 12VHPWR 线缆与电源供电")
	}
	if g.SWPowerCap && g.PowerPct >= 98 {
		g.ThrottleReasons = append(g.ThrottleReasons, "触及功耗墙")
	}

	// 3. PCIe 链路降级检测
	if g.PCIeWidthMax > 0 && g.PCIeWidthCur > 0 && g.PCIeWidthCur < g.PCIeWidthMax {
		warn = true
		g.PCIeDegraded = true
		g.PCIeDegradeMsg = fmt.Sprintf("PCIe 通道宽度降级（当前 Gen%d x%d < 硬件上限 Gen%d x%d）", g.PCIeGenCur, g.PCIeWidthCur, g.PCIeGenMax, g.PCIeWidthMax)
		g.Issues = append(g.Issues, g.PCIeDegradeMsg)
	} else if g.PCIeGenMax > 0 && g.PCIeGenCur > 0 && g.PCIeGenCur < g.PCIeGenMax && g.UtilGPUPct >= 30 {
		warn = true
		g.PCIeDegraded = true
		g.PCIeDegradeMsg = fmt.Sprintf("高负载下 PCIe 速率降级（当前 Gen%d x%d < 硬件上限 Gen%d x%d）", g.PCIeGenCur, g.PCIeWidthCur, g.PCIeGenMax, g.PCIeWidthMax)
		g.Issues = append(g.Issues, g.PCIeDegradeMsg)
	}

	// 4. 显存耗尽与 ECC 错
	if g.HasECC && g.ECCDoubleBit > 0 {
		crit = true
		g.Issues = append(g.Issues, fmt.Sprintf("存在 %d 次不可纠正双比特 ECC 错误", g.ECCDoubleBit))
	}
	if g.MemUsedPct >= 95 {
		warn = true
		g.Issues = append(g.Issues, fmt.Sprintf("显存占用极高 %.1f%%（%.0f / %.0f MiB），存在 OOM 风险", g.MemUsedPct, g.MemUsedMiB, g.MemTotalMiB))
	}

	switch {
	case crit:
		g.Status = "异常"
	case warn:
		g.Status = "警告"
	default:
		g.Status = "正常"
	}
}

func appendGPUHistoryPoint(g *GPUDeviceMetric) {
	if g == nil || g.BusID == "" {
		return
	}
	gpuHistoryState.mu.Lock()
	defer gpuHistoryState.mu.Unlock()
	if gpuHistoryState.byBusID == nil {
		gpuHistoryState.byBusID = map[string]*gpuHistoryEntry{}
	}
	ent, ok := gpuHistoryState.byBusID[g.BusID]
	if !ok {
		ent = &gpuHistoryEntry{}
		gpuHistoryState.byBusID[g.BusID] = ent
	}
	pushVal := func(s []float64, v float64) []float64 {
		s = append(s, v)
		if len(s) > gpuHistoryMaxPoints {
			s = append([]float64(nil), s[len(s)-gpuHistoryMaxPoints:]...)
		}
		return s
	}
	ent.Util = pushVal(ent.Util, g.UtilGPUPct)
	ent.Temp = pushVal(ent.Temp, g.TempC)
	ent.Power = pushVal(ent.Power, g.PowerDrawW)
	ent.MemPct = pushVal(ent.MemPct, g.MemUsedPct)

	g.UtilSeries = append([]float64(nil), ent.Util...)
	g.TempSeries = append([]float64(nil), ent.Temp...)
	g.PowerSeries = append([]float64(nil), ent.Power...)
	g.MemPctSeries = append([]float64(nil), ent.MemPct...)
}

func collectGPUMetricsReport(ctx context.Context) GPUMetricsReport {
	rep := GPUMetricsReport{
		CollectedAt: formatRFC3339CST(time.Now()),
		GPUs:        []GPUDeviceMetric{},
	}

	hasNvidiaPCI := false
	for _, p := range pci() {
		if strings.EqualFold(p.Vendor, "0x10de") && (strings.HasPrefix(p.Class, "0x03") || strings.HasPrefix(p.Class, "0x12")) {
			hasNvidiaPCI = true
			break
		}
	}

	th := loadAlertThresholds()
	xmlOut, xmlErr := runTool(ctx, "nvidia-smi", "-q", "-x")
	if xmlErr == nil {
		drv, cuda, gpus, parseErr := parseNvidiaSMIQueryXML(xmlOut)
		if parseErr == nil && len(gpus) > 0 {
			rep.Available = true
			rep.DriverVersion = drv
			rep.CUDAVersion = cuda
			rep.GPUs = gpus
		}
	}

	// Fallback to CSV if XML unavailable or failed while nvidia-smi exists
	if !rep.Available {
		csvOut, csvErr := runTool(ctx, "nvidia-smi", "--query-gpu=pci.bus_id,name,driver_version,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw", "--format=csv,noheader,nounits")
		if csvErr == nil {
			cr := csv.NewReader(strings.NewReader(string(csvOut)))
			cr.TrimLeadingSpace = true
			if rows, e := cr.ReadAll(); e == nil {
				for i, v := range rows {
					if len(v) != 8 {
						continue
					}
					g := GPUDeviceMetric{
						Index:         i,
						BusID:         strings.TrimSpace(v[0]),
						Name:          strings.TrimSpace(v[1]),
						DriverVersion: strings.TrimSpace(v[2]),
						Status:        "正常",
					}
					g.UtilGPUPct, _ = parseFirstNumber(v[3])
					g.MemUsedMiB, _ = parseFirstNumber(v[4])
					g.MemTotalMiB, _ = parseFirstNumber(v[5])
					if g.MemTotalMiB > 0 {
						g.MemFreeMiB = g.MemTotalMiB - g.MemUsedMiB
						if g.MemFreeMiB < 0 {
							g.MemFreeMiB = 0
						}
						g.MemUsedPct = g.MemUsedMiB * 100.0 / g.MemTotalMiB
					}
					g.TempC, _ = parseFirstNumber(v[6])
					g.PowerDrawW, _ = parseFirstNumber(v[7])
					rep.GPUs = append(rep.GPUs, g)
				}
				if len(rep.GPUs) > 0 {
					rep.Available = true
					rep.DriverVersion = rep.GPUs[0].DriverVersion
					rep.Note = "已回退基础 CSV 采集模式；建议使用支持 -q -x 的 nvidia-smi 查看完整散热/PCIe/降频细节。"
				}
			}
		} else if hasNvidiaPCI {
			rep.Note = "检测到 NVIDIA 算力设备，但未能调用 nvidia-smi：" + csvErr.Error()
		} else if _, err := os.Stat("/sys/bus/pci/devices"); err != nil {
			rep.Note = "当前运行环境无法访问 PCI 设备目录。"
		} else {
			rep.Note = "当前主机未检测到 NVIDIA GPU 或尚未安装 NVIDIA 驱动与 nvidia-smi。"
		}
	}

	if rep.Available {
		dmesgOut, derr := runTool(ctx, "dmesg", "-T")
		if derr != nil {
			dmesgOut, _ = runTool(ctx, "dmesg")
		}
		rep.XidEvents = parseNvidiaXidDmesg(string(dmesgOut))
	}

	for i := range rep.GPUs {
		g := &rep.GPUs[i]
		// Match any Xid events to this GPU bus_id
		for _, ev := range rep.XidEvents {
			if matchPCIAddr(ev.BusID, g.BusID) {
				g.Issues = append(g.Issues, fmt.Sprintf("内核曾出现 Xid %d（%s）", ev.Code, ev.Meaning))
			}
		}
		preIssues := append([]string(nil), g.Issues...)
		evaluateGPUDeviceHealth(g, th)
		if len(preIssues) > 0 {
			g.Issues = append(g.Issues, preIssues...)
			for _, ev := range rep.XidEvents {
				if matchPCIAddr(ev.BusID, g.BusID) && ev.Severity == "高风险" {
					g.Status = "异常"
					break
				} else if matchPCIAddr(ev.BusID, g.BusID) && g.Status == "正常" {
					g.Status = "警告"
				}
			}
		}
		appendGPUHistoryPoint(g)
		rep.TotalGPUs++
		rep.TotalPowerW += g.PowerDrawW
		rep.TotalMemUsedMiB += g.MemUsedMiB
		rep.TotalMemTotalMiB += g.MemTotalMiB
		switch g.Status {
		case "异常":
			rep.CritCount++
		case "警告":
			rep.WarnCount++
		default:
			rep.HealthyCount++
		}
		rep.Processes = append(rep.Processes, g.Processes...)
	}

	return rep
}
