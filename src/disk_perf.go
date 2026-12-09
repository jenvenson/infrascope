package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	diskPerfInterval       = 2 * time.Second
	diskPerfMaxSamples     = 450 // ~15 minutes at 2s cadence
	diskPerfSeriesMaxItems = 60
)

type diskWindowSample struct {
	TS           time.Time
	IOPS         float64
	ReadMBs      float64
	WriteMBs     float64
	ReadOps      float64
	WriteOps     float64
	ReadAwaitMs  float64
	WriteAwaitMs float64
	AwaitMs      float64
	UtilPct      float64
	AvgQueue     float64
	IOErrDelta   uint64
}

type DiskSmartDetail struct {
	Passed         bool     `json:"passed"`
	HasStatus      bool     `json:"has_status"`
	Reallocated    int64    `json:"reallocated"`
	Pending        int64    `json:"pending"`
	Uncorrectable  int64    `json:"uncorrectable"`
	CommandTimeout int64    `json:"command_timeout"`
	UDMACRC        int64    `json:"udma_crc"`
	MediaErrors    int64    `json:"media_errors"`
	TempC          int      `json:"temp_c,omitempty"`
	HasTemp        bool     `json:"has_temp,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	Issues         []string `json:"issues,omitempty"`
}

type DiskPerfProfile struct {
	Device            string    `json:"device"`
	Model             string    `json:"model,omitempty"`
	MediaType         string    `json:"media_type"`
	SizeGiB           float64   `json:"size_gib"`
	TotalSamples      int       `json:"total_samples"`
	ActiveSamples     int       `json:"active_samples"`
	WindowSec         int       `json:"window_sec"`
	AvgAwaitMs        float64   `json:"avg_await_ms"`
	P95AwaitMs        float64   `json:"p95_await_ms"`
	P99AwaitMs        float64   `json:"p99_await_ms"`
	MaxAwaitMs        float64   `json:"max_await_ms"`
	ReadP95Ms         float64   `json:"read_p95_ms"`
	WriteP95Ms        float64   `json:"write_p95_ms"`
	JitterStdMs       float64   `json:"jitter_std_ms"`
	JitterRatio       float64   `json:"jitter_ratio"`
	AvgIOPS           float64   `json:"avg_iops"`
	AvgReadMBs        float64   `json:"avg_read_mbs"`
	AvgWriteMBs       float64   `json:"avg_write_mbs"`
	MaxUtilPct        float64   `json:"max_util_pct"`
	AvgQueue          float64   `json:"avg_queue"`
	SpikeCount        int       `json:"spike_count"`
	LowLoadSpikeCount int       `json:"low_load_spike_count"`
	LastSpikeAt       string    `json:"last_spike_at,omitempty"`
	LatencySeries     []float64 `json:"latency_series,omitempty"`
	PeerGroup         string    `json:"peer_group,omitempty"`
	PeerCount         int       `json:"peer_count"`
	PeerMedianP95Ms   float64   `json:"peer_median_p95_ms,omitempty"`
	OutlierRatio      float64   `json:"outlier_ratio,omitempty"`
	IsOutlier         bool      `json:"is_outlier"`
	OutlierReason     string    `json:"outlier_reason,omitempty"`
	IOErrTotal        uint64    `json:"io_err_total"`
	IOErrDelta        uint64    `json:"io_err_delta"`
	DmesgErrors       []string  `json:"dmesg_errors,omitempty"`
	SmartIssues       []string  `json:"smart_issues,omitempty"`
	Status            string    `json:"status"`
	Severity          string    `json:"severity,omitempty"`
	Diagnosis         string    `json:"diagnosis"`
}

type DiskPerfReport struct {
	CollectedAt       string            `json:"collected_at"`
	SampleIntervalSec int               `json:"sample_interval_sec"`
	WindowMaxSamples  int               `json:"window_max_samples"`
	TotalDisks        int               `json:"total_disks"`
	OKCount           int               `json:"ok_count"`
	SuspectCount      int               `json:"suspect_count"`
	AbnormalCount     int               `json:"abnormal_count"`
	SamplingCount     int               `json:"sampling_count"`
	DmesgAlertCount   int               `json:"dmesg_alert_count"`
	Profiles          []DiskPerfProfile `json:"profiles"`
}

var diskPerfState = struct {
	mu          sync.RWMutex
	started     bool
	prevDisk    map[string][]float64
	prevIOErr   map[string]uint64
	prevIOErrOK map[string]bool
	prevTS      time.Time
	windows     map[string][]diskWindowSample
	lastSmart   map[string]DiskSmartDetail
}{
	prevDisk:    map[string][]float64{},
	prevIOErr:   map[string]uint64{},
	prevIOErrOK: map[string]bool{},
	windows:     map[string][]diskWindowSample{},
	lastSmart:   map[string]DiskSmartDetail{},
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }

func isIgnoredPerfBlock(dev string) bool {
	return strings.HasPrefix(dev, "loop") ||
		strings.HasPrefix(dev, "ram") ||
		strings.HasPrefix(dev, "zram") ||
		strings.HasPrefix(dev, "sr")
}

func readSysBlockDiskstats(procRoot, sysBlockRoot string) (map[string][]float64, map[string]uint64) {
	stats := map[string][]float64{}
	ioErrs := map[string]uint64{}
	raw := read(filepath.Join(procRoot, "diskstats"))
	for _, l := range strings.Split(raw, "\n") {
		f := strings.Fields(l)
		if len(f) < 14 {
			continue
		}
		dev := f[2]
		if isIgnoredPerfBlock(dev) {
			continue
		}
		if _, err := os.Stat(filepath.Join(sysBlockRoot, dev)); err != nil {
			continue
		}
		stats[dev] = []float64{n(f[3]), n(f[5]), n(f[7]), n(f[9]), n(f[6]), n(f[10]), n(f[12]), n(f[13])}
		if errRaw := strings.TrimSpace(read(filepath.Join(sysBlockRoot, dev, "device", "ioerr_cnt"))); errRaw != "" {
			if cnt, err := strconv.ParseUint(errRaw, 0, 64); err == nil {
				ioErrs[dev] = cnt
			}
		}
	}
	return stats, ioErrs
}

func sampleDiskWindowOnce() {
	now := time.Now()
	curStats, curIOErr := readSysBlockDiskstats("/proc", "/sys/block")

	diskPerfState.mu.Lock()
	defer diskPerfState.mu.Unlock()

	dt := now.Sub(diskPerfState.prevTS).Seconds()
	if !diskPerfState.prevTS.IsZero() && dt > 0.2 {
		for dev, cur := range curStats {
			prev, ok := diskPerfState.prevDisk[dev]
			if !ok {
				continue
			}
			d := func(i int) float64 {
				v := cur[i] - prev[i]
				if v < 0 {
					return 0
				}
				return v
			}
			rOps := d(0)
			wOps := d(2)
			ops := rOps + wOps
			rWaitMs := d(4)
			wWaitMs := d(5)
			var rAwait, wAwait, await float64
			if rOps > 0 {
				rAwait = rWaitMs / rOps
			}
			if wOps > 0 {
				wAwait = wWaitMs / wOps
			}
			if ops > 0 {
				await = (rWaitMs + wWaitMs) / ops
			}
			utilPct := math.Min(100.0, d(6)/dt/10.0)
			avgQ := d(7) / dt / 1000.0

			var ioErrDelta uint64
			if ce, okC := curIOErr[dev]; okC {
				if pe, okP := diskPerfState.prevIOErr[dev]; okP && diskPerfState.prevIOErrOK[dev] && ce >= pe {
					ioErrDelta = ce - pe
				}
			}

			smp := diskWindowSample{
				TS:           now,
				IOPS:         ops / dt,
				ReadMBs:      d(1) * 512 / dt / 1048576,
				WriteMBs:     d(3) * 512 / dt / 1048576,
				ReadOps:      rOps,
				WriteOps:     wOps,
				ReadAwaitMs:  rAwait,
				WriteAwaitMs: wAwait,
				AwaitMs:      await,
				UtilPct:      utilPct,
				AvgQueue:     avgQ,
				IOErrDelta:   ioErrDelta,
			}
			win := append(diskPerfState.windows[dev], smp)
			if len(win) > diskPerfMaxSamples {
				win = append([]diskWindowSample(nil), win[len(win)-diskPerfMaxSamples:]...)
			}
			diskPerfState.windows[dev] = win
		}
		for dev := range diskPerfState.windows {
			if _, exists := curStats[dev]; !exists {
				delete(diskPerfState.windows, dev)
			}
		}
	}

	diskPerfState.prevDisk = curStats
	for dev, cnt := range curIOErr {
		diskPerfState.prevIOErr[dev] = cnt
		diskPerfState.prevIOErrOK[dev] = true
	}
	diskPerfState.prevTS = now
}

func startDiskPerfMonitor() {
	diskPerfState.mu.Lock()
	if diskPerfState.started {
		diskPerfState.mu.Unlock()
		return
	}
	diskPerfState.started = true
	diskPerfState.mu.Unlock()

	sampleDiskWindowOnce()
	go func() {
		ticker := time.NewTicker(diskPerfInterval)
		defer ticker.Stop()
		for range ticker.C {
			sampleDiskWindowOnce()
		}
	}()
}

func recordSmartDetail(dev string, det DiskSmartDetail) {
	diskPerfState.mu.Lock()
	diskPerfState.lastSmart[dev] = det
	diskPerfState.mu.Unlock()
}

func computePercentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 || p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	idx := (p / 100.0) * float64(len(sorted)-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return sorted[lo]
	}
	frac := idx - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}

func computeStdDev(vals []float64, mean float64) float64 {
	if len(vals) < 2 {
		return 0
	}
	var sumSq float64
	for _, v := range vals {
		d := v - mean
		sumSq += d * d
	}
	return math.Sqrt(sumSq / float64(len(vals)))
}

func mediaSpikeThreshold(mediaType string, hddSpikeMs float64) float64 {
	if hddSpikeMs <= 0 {
		hddSpikeMs = 50
	}
	switch mediaType {
	case "NVMe", "SSD":
		return math.Max(hddSpikeMs*0.4, 20.0)
	default:
		return hddSpikeMs
	}
}

func evaluateDiskPerfSamples(dev, model, mediaType string, sizeGiB float64, samples []diskWindowSample, ioErrTotal uint64, dmesgErrs []string, smartIssues []string, spikeThreshMs float64) DiskPerfProfile {
	prof := DiskPerfProfile{
		Device:       dev,
		Model:        model,
		MediaType:    mediaType,
		SizeGiB:      round2(sizeGiB),
		TotalSamples: len(samples),
		IOErrTotal:   ioErrTotal,
		DmesgErrors:  dmesgErrs,
		SmartIssues:  smartIssues,
		Status:       "正常",
	}
	if len(samples) > 1 {
		secSpan := int(math.Round(samples[len(samples)-1].TS.Sub(samples[0].TS).Seconds()))
		if secSpan < 0 {
			secSpan = 0
		}
		prof.WindowSec = secSpan
	}

	effThresh := mediaSpikeThreshold(mediaType, spikeThreshMs)
	var activeAwait, readAwait, writeAwait []float64
	var sumAwait, sumIOPS, sumReadMBs, sumWriteMBs, sumQ float64
	var ioErrDeltaSum uint64
	var series []float64

	for _, s := range samples {
		ioErrDeltaSum += s.IOErrDelta
		sumIOPS += s.IOPS
		sumReadMBs += s.ReadMBs
		sumWriteMBs += s.WriteMBs
		sumQ += s.AvgQueue
		if s.UtilPct > prof.MaxUtilPct {
			prof.MaxUtilPct = round1(s.UtilPct)
		}
		series = append(series, round2(s.AwaitMs))

		if s.ReadOps+s.WriteOps > 0 {
			prof.ActiveSamples++
			activeAwait = append(activeAwait, s.AwaitMs)
			sumAwait += s.AwaitMs
			if s.ReadOps > 0 {
				readAwait = append(readAwait, s.ReadAwaitMs)
			}
			if s.WriteOps > 0 {
				writeAwait = append(writeAwait, s.WriteAwaitMs)
			}
			if s.AwaitMs > prof.MaxAwaitMs {
				prof.MaxAwaitMs = round2(s.AwaitMs)
			}
			if s.AwaitMs >= effThresh {
				prof.SpikeCount++
				prof.LastSpikeAt = formatCST(s.TS, "15:04:05")
				if s.UtilPct < 60.0 {
					prof.LowLoadSpikeCount++
				}
			}
		}
	}

	if len(series) > diskPerfSeriesMaxItems {
		series = series[len(series)-diskPerfSeriesMaxItems:]
	}
	prof.LatencySeries = series
	prof.IOErrDelta = ioErrDeltaSum
	if len(samples) > 0 {
		cnt := float64(len(samples))
		prof.AvgIOPS = round1(sumIOPS / cnt)
		prof.AvgReadMBs = round2(sumReadMBs / cnt)
		prof.AvgWriteMBs = round2(sumWriteMBs / cnt)
		prof.AvgQueue = round2(sumQ / cnt)
	}

	if len(activeAwait) > 0 {
		mean := sumAwait / float64(len(activeAwait))
		prof.AvgAwaitMs = round2(mean)
		prof.JitterStdMs = round2(computeStdDev(activeAwait, mean))

		sorted := append([]float64(nil), activeAwait...)
		sort.Float64s(sorted)
		med := computePercentile(sorted, 50)
		prof.P95AwaitMs = round2(computePercentile(sorted, 95))
		prof.P99AwaitMs = round2(computePercentile(sorted, 99))
		prof.MaxAwaitMs = round2(sorted[len(sorted)-1])
		prof.JitterRatio = round2(prof.P95AwaitMs / math.Max(med, 0.5))
	}
	if len(readAwait) > 0 {
		sort.Float64s(readAwait)
		prof.ReadP95Ms = round2(computePercentile(readAwait, 95))
	}
	if len(writeAwait) > 0 {
		sort.Float64s(writeAwait)
		prof.WriteP95Ms = round2(computePercentile(writeAwait, 95))
	}

	// Layer 1 + Layer 3 risk scoring (Layer 2 peer outlier runs across group afterwards)
	recomputeDiskPerfVerdict(&prof, effThresh)
	return prof
}

func hasSevereSmartIssue(issues []string) bool {
	for _, it := range issues {
		if strings.Contains(it, "严重") || strings.Contains(it, "待重映射") || strings.Contains(it, "Offline_Uncorrectable") || strings.Contains(it, "Media_Errors") {
			return true
		}
	}
	return false
}

func recomputeDiskPerfVerdict(prof *DiskPerfProfile, effThresh float64) {
	severeSmart := hasSevereSmartIssue(prof.SmartIssues)
	hasSmart := len(prof.SmartIssues) > 0
	hasDmesg := len(prof.DmesgErrors) > 0
	hasIOErrDelta := prof.IOErrDelta > 0

	var reasons []string
	switch {
	case severeSmart:
		prof.Status = "异常"
		prof.Severity = "高风险"
	case (hasDmesg || hasIOErrDelta) && prof.SpikeCount > 0:
		prof.Status = "异常"
		prof.Severity = "高风险"
	case prof.P99AwaitMs >= 200.0 && prof.SpikeCount >= 5:
		prof.Status = "异常"
		prof.Severity = "高风险"
	case prof.IsOutlier || prof.LowLoadSpikeCount >= 3 || (prof.SpikeCount >= 3 && prof.JitterRatio >= 4.0) || hasSmart || hasIOErrDelta || hasDmesg:
		prof.Status = "疑似慢盘"
		prof.Severity = "警告"
	case prof.TotalSamples < 3:
		prof.Status = "采样中"
		prof.Severity = ""
	default:
		prof.Status = "正常"
		prof.Severity = ""
	}

	if prof.LowLoadSpikeCount >= 3 {
		reasons = append(reasons, fmt.Sprintf("低负载延迟毛刺 %d 次 (阈值 %.0fms, 峰值 %.1fms, 抖动比 %.1fx)", prof.LowLoadSpikeCount, effThresh, prof.MaxAwaitMs, prof.JitterRatio))
	} else if prof.SpikeCount >= 3 {
		reasons = append(reasons, fmt.Sprintf("高延迟毛刺 %d 次 (P95 %.1fms, P99 %.1fms, 抖动比 %.1fx)", prof.SpikeCount, prof.P95AwaitMs, prof.P99AwaitMs, prof.JitterRatio))
	}
	if prof.IsOutlier && prof.OutlierReason != "" {
		reasons = append(reasons, prof.OutlierReason)
	}
	if hasIOErrDelta {
		reasons = append(reasons, fmt.Sprintf("监测窗口内核 I/O 报错增量 Δ=%d", prof.IOErrDelta))
	}
	if hasDmesg {
		reasons = append(reasons, fmt.Sprintf("dmesg 命中 %d 条磁盘故障/链路重置记录", len(prof.DmesgErrors)))
	}
	if hasSmart {
		reasons = append(reasons, strings.Join(prof.SmartIssues, "; "))
	}

	if len(reasons) > 0 {
		prof.Diagnosis = strings.Join(reasons, "；")
	} else if prof.Status == "采样中" {
		prof.Diagnosis = fmt.Sprintf("正在积累连续滑动窗口样本（当前 %d 帧，2 秒/帧）", prof.TotalSamples)
	} else if prof.ActiveSamples == 0 {
		prof.Diagnosis = fmt.Sprintf("窗口 %d 帧内处于空闲态，无显著 I/O 队列或底层错包", prof.TotalSamples)
	} else {
		prof.Diagnosis = fmt.Sprintf("P95 %.1fms / P99 %.1fms · 读写延迟稳定（无毛刺与底层错误增长）", prof.P95AwaitMs, prof.P99AwaitMs)
	}
}

func applyDiskPeerOutliers(profiles []DiskPerfProfile, outlierRatio float64) {
	if outlierRatio <= 1.0 {
		outlierRatio = 3.0
	}
	groups := map[string][]int{}
	for i := range profiles {
		mt := profiles[i].MediaType
		if mt != "NVMe" && mt != "SSD" && mt != "HDD" {
			continue
		}
		if profiles[i].ActiveSamples < 5 {
			continue
		}
		groups[mt] = append(groups[mt], i)
	}

	th := loadAlertThresholds()
	for grp, idxs := range groups {
		if len(idxs) < 2 {
			continue
		}
		vals := make([]float64, 0, len(idxs))
		for _, idx := range idxs {
			vals = append(vals, profiles[idx].P95AwaitMs)
		}
		sort.Float64s(vals)
		med := computePercentile(vals, 50)
		minFloor := 30.0
		if grp == "NVMe" || grp == "SSD" {
			minFloor = 15.0
		}
		limit := math.Max(med*outlierRatio, minFloor)

		for _, idx := range idxs {
			profiles[idx].PeerGroup = grp
			profiles[idx].PeerCount = len(idxs)
			profiles[idx].PeerMedianP95Ms = round2(med)
			if med > 0 {
				profiles[idx].OutlierRatio = round2(profiles[idx].P95AwaitMs / med)
			}
			if profiles[idx].P95AwaitMs >= limit {
				profiles[idx].IsOutlier = true
				ratioTxt := ""
				if med > 0.05 {
					ratioTxt = fmt.Sprintf("为同组 %s 中位数 %.1fms 的 %.1f×", grp, med, profiles[idx].P95AwaitMs/med)
				} else {
					ratioTxt = fmt.Sprintf("同组 %s 中位数 %.1fms", grp, med)
				}
				profiles[idx].OutlierReason = fmt.Sprintf("同组离群：P95 %.1fms (%s)", profiles[idx].P95AwaitMs, ratioTxt)
				recomputeDiskPerfVerdict(&profiles[idx], mediaSpikeThreshold(profiles[idx].MediaType, th.DiskLatencySpikeMs))
			}
		}
	}
}

func parseSATASmartJSON(b []byte) (DiskSmartDetail, bool) {
	var doc struct {
		SmartStatus *struct {
			Passed bool `json:"passed"`
		} `json:"smart_status"`
		Temperature *struct {
			Current int `json:"current"`
		} `json:"temperature"`
		ATASmartAttributes *struct {
			Table []struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
				Raw  struct {
					Value  int64  `json:"value"`
					String string `json:"string"`
				} `json:"raw"`
			} `json:"table"`
		} `json:"ata_smart_attributes"`
		SCSIGrownDefectList *int64 `json:"scsi_grown_defect_list"`
		SCSIErrorCounterLog *struct {
			Read *struct {
				TotalUncorrectedErrors int64 `json:"total_uncorrected_errors"`
			} `json:"read"`
			Write *struct {
				TotalUncorrectedErrors int64 `json:"total_uncorrected_errors"`
			} `json:"write"`
		} `json:"scsi_error_counter_log"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return DiskSmartDetail{}, false
	}
	if doc.SmartStatus == nil && doc.ATASmartAttributes == nil && doc.SCSIErrorCounterLog == nil {
		return DiskSmartDetail{}, false
	}

	var out DiskSmartDetail
	if doc.SmartStatus != nil {
		out.HasStatus = true
		out.Passed = doc.SmartStatus.Passed
	}
	if doc.Temperature != nil && doc.Temperature.Current > 0 {
		out.HasTemp = true
		out.TempC = doc.Temperature.Current
	}
	parseRawCount := func(val int64, str string) int64 {
		// Some drives pack multiple bytes into ATA raw values; prefer clean integer prefix of raw.string when valid.
		if s := strings.TrimSpace(str); s != "" {
			tok := firstIntToken(s)
			if tok != "" {
				if parsed, err := strconv.ParseInt(tok, 10, 64); err == nil && parsed >= 0 {
					return parsed
				}
			}
		}
		if val >= 0 {
			return val
		}
		return 0
	}

	if doc.ATASmartAttributes != nil {
		for _, attr := range doc.ATASmartAttributes.Table {
			cnt := parseRawCount(attr.Raw.Value, attr.Raw.String)
			switch attr.ID {
			case 5:
				out.Reallocated = cnt
			case 187:
				out.MediaErrors += cnt
			case 188:
				out.CommandTimeout = cnt
			case 194:
				if !out.HasTemp && cnt > 0 && cnt < 150 {
					out.HasTemp = true
					out.TempC = int(cnt)
				}
			case 197:
				out.Pending = cnt
			case 198:
				out.Uncorrectable = cnt
			case 199:
				out.UDMACRC = cnt
			}
		}
	}
	if doc.SCSIGrownDefectList != nil && *doc.SCSIGrownDefectList > 0 {
		out.Reallocated += *doc.SCSIGrownDefectList
	}
	if doc.SCSIErrorCounterLog != nil {
		if doc.SCSIErrorCounterLog.Read != nil {
			out.Uncorrectable += doc.SCSIErrorCounterLog.Read.TotalUncorrectedErrors
		}
		if doc.SCSIErrorCounterLog.Write != nil {
			out.Uncorrectable += doc.SCSIErrorCounterLog.Write.TotalUncorrectedErrors
		}
	}

	var sum []string
	if out.Pending > 0 {
		issue := fmt.Sprintf("严重：Current_Pending_Sector=%d (存在不稳定待重映射扇区)", out.Pending)
		out.Issues = append(out.Issues, issue)
		sum = append(sum, fmt.Sprintf("Pending=%d", out.Pending))
	}
	if out.Uncorrectable > 0 {
		issue := fmt.Sprintf("严重：Offline_Uncorrectable=%d (不可纠正介质读/写错误)", out.Uncorrectable)
		out.Issues = append(out.Issues, issue)
		sum = append(sum, fmt.Sprintf("Uncorrectable=%d", out.Uncorrectable))
	}
	if out.Reallocated > 0 {
		sevPrefix := ""
		if out.Reallocated >= 10 {
			sevPrefix = "严重："
		}
		issue := fmt.Sprintf("%sReallocated_Sector_Ct=%d (已发生坏块重映射，易致读写抖动)", sevPrefix, out.Reallocated)
		out.Issues = append(out.Issues, issue)
		sum = append(sum, fmt.Sprintf("Reallocated=%d", out.Reallocated))
	}
	if out.UDMACRC > 0 {
		issue := fmt.Sprintf("UDMA_CRC_Error_Count=%d (SATA/背板线缆通信 CRC 重传，典型诱发间歇性掉速)", out.UDMACRC)
		out.Issues = append(out.Issues, issue)
		sum = append(sum, fmt.Sprintf("CRC=%d", out.UDMACRC))
	}
	if out.CommandTimeout > 0 {
		issue := fmt.Sprintf("Command_Timeout=%d (磁盘曾出现命令响应超时)", out.CommandTimeout)
		out.Issues = append(out.Issues, issue)
		sum = append(sum, fmt.Sprintf("CmdTimeout=%d", out.CommandTimeout))
	}
	if out.MediaErrors > 0 {
		issue := fmt.Sprintf("严重：Media_Errors=%d (Reported_Uncorrect 错误计数)", out.MediaErrors)
		out.Issues = append(out.Issues, issue)
		sum = append(sum, fmt.Sprintf("MediaErr=%d", out.MediaErrors))
	}
	if out.HasTemp {
		sum = append(sum, fmt.Sprintf("%d°C", out.TempC))
	}
	out.Summary = strings.Join(sum, " · ")
	return out, true
}

var (
	dmesgDevTokenRe = regexp.MustCompile(`\b(sd[a-z]+|nvme\d+n\d+|dm-\d+)\b`)
	dmesgDiskErrRe  = regexp.MustCompile(`(?i)(i/o error|blk_update_request|medium error|unrecovered read|sense key|hard resetting link|softreset failed|timed out|aborting command|ncq|tag#\d+ failed|unc error)`)
)

func parseDmesgDiskErrors(out string) map[string][]string {
	hits := map[string][]string{}
	seenLine := map[string]bool{}
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || !dmesgDiskErrRe.MatchString(l) {
			continue
		}
		m := dmesgDevTokenRe.FindString(l)
		if m == "" {
			continue
		}
		key := m + "|" + l
		if seenLine[key] {
			continue
		}
		seenLine[key] = true
		if len(hits[m]) < 5 {
			hits[m] = append(hits[m], clipRunes(l, 120))
		}
	}
	return hits
}

func collectDmesgDiskErrors(ctx context.Context) map[string][]string {
	out, err := runCmdTimeout(ctx, 2*time.Second, "dmesg", "-T", "--level=err,crit,alert,emerg,warn")
	if err != nil && strings.TrimSpace(out) == "" {
		out, _ = runCmdTimeout(ctx, 2*time.Second, "dmesg")
	}
	if strings.TrimSpace(out) == "" {
		return map[string][]string{}
	}
	return parseDmesgDiskErrors(out)
}

func classifyBlockMedia(dev string) (mediaType, model string, sizeGiB float64) {
	bp := filepath.Join("/sys/block", dev)
	sizeGiB = n(read(bp+"/size")) * 512 / 1073741824
	model = strings.TrimSpace(read(bp + "/device/model"))
	switch {
	case strings.HasPrefix(dev, "nvme"):
		mediaType = "NVMe"
	case strings.HasPrefix(dev, "dm-") || strings.HasPrefix(dev, "md"):
		mediaType = "虚拟卷"
		if name := strings.TrimSpace(read(bp + "/dm/name")); name != "" && model == "" {
			model = name
		}
	case read(bp+"/queue/rotational") == "0":
		mediaType = "SSD"
	case read(bp+"/queue/rotational") == "1":
		mediaType = "HDD"
	default:
		mediaType = "块设备"
	}
	return mediaType, model, sizeGiB
}

func buildDiskPerfProfiles(ctx context.Context, extraSmartIssues map[string][]string) DiskPerfReport {
	diskPerfState.mu.RLock()
	devSet := map[string]bool{}
	winCopy := make(map[string][]diskWindowSample, len(diskPerfState.windows))
	for dev, w := range diskPerfState.windows {
		devSet[dev] = true
		winCopy[dev] = append([]diskWindowSample(nil), w...)
	}
	for dev := range diskPerfState.prevDisk {
		devSet[dev] = true
	}
	ioErrSnap := make(map[string]uint64, len(diskPerfState.prevIOErr))
	for dev, v := range diskPerfState.prevIOErr {
		ioErrSnap[dev] = v
	}
	smartCache := make(map[string]DiskSmartDetail, len(diskPerfState.lastSmart))
	for dev, det := range diskPerfState.lastSmart {
		smartCache[dev] = det
	}
	diskPerfState.mu.RUnlock()

	for _, bp := range glob("/sys/block/*") {
		dev := filepath.Base(bp)
		if !isIgnoredPerfBlock(dev) {
			devSet[dev] = true
		}
	}

	devs := make([]string, 0, len(devSet))
	for dev := range devSet {
		devs = append(devs, dev)
	}
	sort.Strings(devs)

	dmesgMap := collectDmesgDiskErrors(ctx)
	dmesgTotal := 0
	for _, list := range dmesgMap {
		dmesgTotal += len(list)
	}
	th := loadAlertThresholds()

	profiles := make([]DiskPerfProfile, 0, len(devs))
	for _, dev := range devs {
		mediaType, model, sizeGiB := classifyBlockMedia(dev)
		var smartIssues []string
		if extraSmartIssues != nil && len(extraSmartIssues[dev]) > 0 {
			smartIssues = extraSmartIssues[dev]
		} else if cached, ok := smartCache[dev]; ok && len(cached.Issues) > 0 {
			smartIssues = cached.Issues
		}
		ioErrTotal := ioErrSnap[dev]
		if errRaw := strings.TrimSpace(read(filepath.Join("/sys/block", dev, "device", "ioerr_cnt"))); errRaw != "" {
			if cnt, err := strconv.ParseUint(errRaw, 0, 64); err == nil {
				ioErrTotal = cnt
			}
		}
		prof := evaluateDiskPerfSamples(dev, model, mediaType, sizeGiB, winCopy[dev], ioErrTotal, dmesgMap[dev], smartIssues, th.DiskLatencySpikeMs)
		profiles = append(profiles, prof)
	}

	applyDiskPeerOutliers(profiles, th.DiskOutlierRatio)

	rep := DiskPerfReport{
		CollectedAt:       formatRFC3339CST(time.Now()),
		SampleIntervalSec: int(diskPerfInterval.Seconds()),
		WindowMaxSamples:  diskPerfMaxSamples,
		TotalDisks:        len(profiles),
		DmesgAlertCount:   dmesgTotal,
		Profiles:          profiles,
	}
	for _, p := range profiles {
		switch p.Status {
		case "正常":
			rep.OKCount++
		case "疑似慢盘":
			rep.SuspectCount++
		case "异常":
			rep.AbnormalCount++
		default:
			rep.SamplingCount++
		}
	}
	return rep
}

func collectDiskPerfSnapshot(ctx context.Context) DiskPerfReport {
	diskPerfState.mu.RLock()
	needSample := len(diskPerfState.windows) == 0
	diskPerfState.mu.RUnlock()
	if needSample {
		sampleDiskWindowOnce()
	}
	return buildDiskPerfProfiles(ctx, nil)
}

func getDiskPerfProfilesForAudit(ctx context.Context, smartIssuesByDev map[string][]string) map[string]DiskPerfProfile {
	rep := buildDiskPerfProfiles(ctx, smartIssuesByDev)
	out := make(map[string]DiskPerfProfile, len(rep.Profiles))
	for _, p := range rep.Profiles {
		out[p.Device] = p
	}
	return out
}
