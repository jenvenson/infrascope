package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	metricsHistoryRetention  = 7 * 24 * time.Hour
	metricsHistoryInterval   = 60 * time.Second
	metricsHistoryMaxBytes   = 2 * 1024 * 1024
	metricsHistoryCompactCap = 60
)

type MetricHistoryPoint struct {
	TS           int64   `json:"ts"`
	Time         string  `json:"time"`
	CPU          float64 `json:"cpu"`
	Memory       float64 `json:"memory"`
	IOWait       float64 `json:"iowait"`
	Load1        float64 `json:"load1"`
	DiskMaxBusy  float64 `json:"disk_max_busy,omitempty"`
	DiskMaxAwait float64 `json:"disk_max_await,omitempty"`
	GPUMaxTemp   float64 `json:"gpu_max_temp,omitempty"`
	GPUMaxUtil   float64 `json:"gpu_max_util,omitempty"`
	GPUPowerW    float64 `json:"gpu_power_w,omitempty"`
	HasGPU       bool    `json:"has_gpu,omitempty"`
}

type MetricHistorySummary struct {
	Count           int     `json:"count"`
	CPUAvg          float64 `json:"cpu_avg"`
	CPUPeak         float64 `json:"cpu_peak"`
	CPUPeakTime     string  `json:"cpu_peak_time,omitempty"`
	MemAvg          float64 `json:"mem_avg"`
	MemPeak         float64 `json:"mem_peak"`
	MemPeakTime     string  `json:"mem_peak_time,omitempty"`
	IOWaitPeak      float64 `json:"iowait_peak"`
	Load1Peak       float64 `json:"load1_peak"`
	DiskAwaitPeak   float64 `json:"disk_await_peak"`
	DiskAwaitPeakAt string  `json:"disk_await_peak_time,omitempty"`
	GPUMaxTempPeak  float64 `json:"gpu_max_temp_peak,omitempty"`
	GPUMaxTempAt    string  `json:"gpu_max_temp_time,omitempty"`
	HasGPU          bool    `json:"has_gpu,omitempty"`
}

type MetricHistoryResponse struct {
	Window    string               `json:"window"`
	Retention string               `json:"retention"`
	SampleSec int                  `json:"sample_sec"`
	RawCount  int                  `json:"raw_count"`
	Points    []MetricHistoryPoint `json:"points"`
	Summary   MetricHistorySummary `json:"summary"`
}

var (
	metricsHistMu         sync.RWMutex
	metricsHistLoaded     bool
	metricsHistLoadedHome string
	metricsHistBuf        []MetricHistoryPoint
	metricsHistAppends    int
)

func metricsHistoryPath() string {
	base := strings.TrimSpace(home)
	if base == "" {
		return ""
	}
	return filepath.Join(base, "data", "metrics_history.jsonl")
}

func invalidateMetricsHistoryCache() {
	metricsHistMu.Lock()
	metricsHistLoaded = false
	metricsHistLoadedHome = ""
	metricsHistBuf = nil
	metricsHistAppends = 0
	metricsHistMu.Unlock()
}

func loadMetricsHistoryLocked() {
	curHome := strings.TrimSpace(home)
	if metricsHistLoaded && metricsHistLoadedHome == curHome {
		return
	}
	metricsHistBuf = nil
	metricsHistLoaded = true
	metricsHistLoadedHome = curHome
	metricsHistAppends = 0

	p := metricsHistoryPath()
	if p == "" {
		return
	}
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()

	cutoff := time.Now().Add(-metricsHistoryRetention).Unix()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var pt MetricHistoryPoint
		if json.Unmarshal([]byte(line), &pt) != nil || pt.TS <= 0 {
			continue
		}
		if pt.TS < cutoff {
			continue
		}
		if pt.Time == "" {
			pt.Time = time.Unix(pt.TS, 0).In(cstLoc).Format(time.RFC3339)
		}
		metricsHistBuf = append(metricsHistBuf, pt)
	}
}

func compactMetricsHistoryLocked() {
	p := metricsHistoryPath()
	if p == "" {
		return
	}
	var b strings.Builder
	for _, pt := range metricsHistBuf {
		raw, err := json.Marshal(pt)
		if err != nil {
			continue
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	_ = atomicWriteFile0600(p, []byte(b.String()))
	metricsHistAppends = 0
}

func pruneMetricsHistoryLocked(nowTS int64) {
	cutoff := nowTS - int64(metricsHistoryRetention.Seconds())
	idx := 0
	for idx < len(metricsHistBuf) && metricsHistBuf[idx].TS < cutoff {
		idx++
	}
	if idx > 0 {
		metricsHistBuf = append([]MetricHistoryPoint(nil), metricsHistBuf[idx:]...)
	}
}

func appendMetricsHistoryPointRaw(pt MetricHistoryPoint, minGapSec int64) {
	if pt.TS <= 0 {
		now := time.Now()
		pt.TS = now.Unix()
		pt.Time = formatRFC3339CST(now)
	} else if pt.Time == "" {
		pt.Time = time.Unix(pt.TS, 0).In(cstLoc).Format(time.RFC3339)
	}

	metricsHistMu.Lock()
	defer metricsHistMu.Unlock()
	loadMetricsHistoryLocked()

	if minGapSec > 0 && len(metricsHistBuf) > 0 {
		last := metricsHistBuf[len(metricsHistBuf)-1]
		if pt.TS-last.TS < minGapSec {
			return
		}
	}

	metricsHistBuf = append(metricsHistBuf, pt)
	pruneMetricsHistoryLocked(pt.TS)

	p := metricsHistoryPath()
	if p == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}

	metricsHistAppends++
	needCompact := metricsHistAppends >= metricsHistoryCompactCap
	if !needCompact {
		if st, err := os.Stat(p); err == nil && st.Size() >= metricsHistoryMaxBytes {
			needCompact = true
		}
	}
	if needCompact {
		compactMetricsHistoryLocked()
		return
	}

	raw, err := json.Marshal(pt)
	if err != nil {
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(raw, '\n'))
	_ = f.Close()
}

func appendMetricsHistoryPoint(pt MetricHistoryPoint) {
	appendMetricsHistoryPointRaw(pt, 10)
}

func sampleGPUQuickMetrics(ctx context.Context) (maxTemp, maxUtil, sumPower float64, ok bool) {
	smiBin, _ := toolPath("nvidia-smi")
	if smiBin == "" {
		var err error
		smiBin, err = exec.LookPath("nvidia-smi")
		if err != nil || smiBin == "" {
			return 0, 0, 0, false
		}
	}
	subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(subCtx, smiBin, "--query-gpu=temperature.gpu,utilization.gpu,power.draw", "--format=csv,noheader,nounits").Output()
	if err != nil {
		return 0, 0, 0, false
	}
	found := false
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		found = true
		if t, e := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64); e == nil && t > maxTemp {
			maxTemp = t
		}
		if u, e := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64); e == nil && u > maxUtil {
			maxUtil = u
		}
		if len(parts) >= 3 {
			if p, e := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64); e == nil && p > 0 {
				sumPower += p
			}
		}
	}
	return round1(maxTemp), round1(maxUtil), round1(sumPower), found
}

func metricsToHistoryPoint(m Metrics, ts time.Time, gpuTemp, gpuUtil, gpuPower float64, hasGPU bool) MetricHistoryPoint {
	pt := MetricHistoryPoint{
		TS:         ts.Unix(),
		Time:       formatRFC3339CST(ts),
		GPUMaxTemp: gpuTemp,
		GPUMaxUtil: gpuUtil,
		GPUPowerW:  gpuPower,
		HasGPU:     hasGPU,
	}
	if m.CPU != nil {
		pt.CPU = round1(*m.CPU)
	}
	if m.Memory != nil {
		pt.Memory = round1(*m.Memory)
	}
	if m.IOWait != nil {
		pt.IOWait = round1(*m.IOWait)
	}
	if fields := strings.Fields(m.Load); len(fields) > 0 {
		if l1, err := strconv.ParseFloat(fields[0], 64); err == nil {
			pt.Load1 = round2(l1)
		}
	}
	for _, d := range m.Disk {
		if b, err := strconv.ParseFloat(strings.TrimSpace(d["忙碌 %"]), 64); err == nil && b > pt.DiskMaxBusy {
			pt.DiskMaxBusy = round1(b)
		}
		if aw, err := strconv.ParseFloat(strings.TrimSpace(d["平均延迟 ms"]), 64); err == nil && aw > pt.DiskMaxAwait {
			pt.DiskMaxAwait = round1(aw)
		}
	}
	return pt
}

func recordMetricsHistoryFromSample(ctx context.Context, m Metrics) {
	now := time.Now()
	metricsHistMu.RLock()
	var lastTS int64
	if metricsHistLoaded && len(metricsHistBuf) > 0 {
		lastTS = metricsHistBuf[len(metricsHistBuf)-1].TS
	}
	metricsHistMu.RUnlock()
	if lastTS > 0 && now.Unix()-lastTS < 55 {
		return
	}
	gTemp, gUtil, gPwr, hasGPU := sampleGPUQuickMetrics(ctx)
	pt := metricsToHistoryPoint(m, now, gTemp, gUtil, gPwr, hasGPU)
	appendMetricsHistoryPointRaw(pt, 55)
}

func startMetricsHistorySampler() {
	go func() {
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		<-timer.C

		sampleOnce := func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			m := sampleMetrics(ctx)
			if m.CPU == nil && m.Memory == nil {
				return
			}
			gTemp, gUtil, gPwr, hasGPU := sampleGPUQuickMetrics(ctx)
			appendMetricsHistoryPoint(metricsToHistoryPoint(m, time.Now(), gTemp, gUtil, gPwr, hasGPU))
		}
		sampleOnce()

		ticker := time.NewTicker(metricsHistoryInterval)
		defer ticker.Stop()
		for range ticker.C {
			sampleOnce()
		}
	}()
}

func parseHistoryWindow(window string) (string, time.Duration) {
	switch strings.ToLower(strings.TrimSpace(window)) {
	case "1h":
		return "1h", time.Hour
	case "6h":
		return "6h", 6 * time.Hour
	case "7d":
		return "7d", 7 * 24 * time.Hour
	default:
		return "24h", 24 * time.Hour
	}
}

func downsampleHistoryPoints(raw []MetricHistoryPoint, maxPoints int) []MetricHistoryPoint {
	if maxPoints <= 0 || len(raw) <= maxPoints {
		out := make([]MetricHistoryPoint, len(raw))
		copy(out, raw)
		return out
	}
	out := make([]MetricHistoryPoint, 0, maxPoints)
	n := len(raw)
	for b := 0; b < maxPoints; b++ {
		start := b * n / maxPoints
		end := (b + 1) * n / maxPoints
		if end <= start {
			end = start + 1
		}
		if end > n {
			end = n
		}
		var sumCPU, sumMem, sumLoad, sumPwr float64
		var pwrCount int
		var maxIO, maxBusy, maxAwait, maxGTemp, maxGUtil float64
		hasGPU := false
		for i := start; i < end; i++ {
			pt := raw[i]
			sumCPU += pt.CPU
			sumMem += pt.Memory
			sumLoad += pt.Load1
			if pt.IOWait > maxIO {
				maxIO = pt.IOWait
			}
			if pt.DiskMaxBusy > maxBusy {
				maxBusy = pt.DiskMaxBusy
			}
			if pt.DiskMaxAwait > maxAwait {
				maxAwait = pt.DiskMaxAwait
			}
			if pt.HasGPU {
				hasGPU = true
				if pt.GPUMaxTemp > maxGTemp {
					maxGTemp = pt.GPUMaxTemp
				}
				if pt.GPUMaxUtil > maxGUtil {
					maxGUtil = pt.GPUMaxUtil
				}
				sumPwr += pt.GPUPowerW
				pwrCount++
			}
		}
		cnt := float64(end - start)
		last := raw[end-1]
		avgPwr := 0.0
		if pwrCount > 0 {
			avgPwr = round1(sumPwr / float64(pwrCount))
		}
		out = append(out, MetricHistoryPoint{
			TS:           last.TS,
			Time:         last.Time,
			CPU:          round1(sumCPU / cnt),
			Memory:       round1(sumMem / cnt),
			IOWait:       round1(maxIO),
			Load1:        round2(sumLoad / cnt),
			DiskMaxBusy:  round1(maxBusy),
			DiskMaxAwait: round1(maxAwait),
			GPUMaxTemp:   round1(maxGTemp),
			GPUMaxUtil:   round1(maxGUtil),
			GPUPowerW:    avgPwr,
			HasGPU:       hasGPU,
		})
	}
	return out
}

func queryMetricsHistory(window string, maxPoints int, now time.Time) MetricHistoryResponse {
	winName, dur := parseHistoryWindow(window)
	if maxPoints <= 0 {
		maxPoints = 180
	}
	cutoff := now.Add(-dur).Unix()

	metricsHistMu.RLock()
	if !metricsHistLoaded || metricsHistLoadedHome != strings.TrimSpace(home) {
		metricsHistMu.RUnlock()
		metricsHistMu.Lock()
		loadMetricsHistoryLocked()
		metricsHistMu.Unlock()
		metricsHistMu.RLock()
	}
	var raw []MetricHistoryPoint
	for _, pt := range metricsHistBuf {
		if pt.TS >= cutoff {
			raw = append(raw, pt)
		}
	}
	metricsHistMu.RUnlock()

	sum := MetricHistorySummary{Count: len(raw)}
	var sumCPU, sumMem float64
	for i, pt := range raw {
		sumCPU += pt.CPU
		sumMem += pt.Memory
		if i == 0 || pt.CPU > sum.CPUPeak {
			sum.CPUPeak = pt.CPU
			sum.CPUPeakTime = pt.Time
		}
		if i == 0 || pt.Memory > sum.MemPeak {
			sum.MemPeak = pt.Memory
			sum.MemPeakTime = pt.Time
		}
		if pt.IOWait > sum.IOWaitPeak {
			sum.IOWaitPeak = pt.IOWait
		}
		if pt.Load1 > sum.Load1Peak {
			sum.Load1Peak = pt.Load1
		}
		if pt.DiskMaxAwait > sum.DiskAwaitPeak {
			sum.DiskAwaitPeak = pt.DiskMaxAwait
			sum.DiskAwaitPeakAt = pt.Time
		}
		if pt.HasGPU {
			sum.HasGPU = true
			if pt.GPUMaxTemp > sum.GPUMaxTempPeak {
				sum.GPUMaxTempPeak = pt.GPUMaxTemp
				sum.GPUMaxTempAt = pt.Time
			}
		}
	}
	if len(raw) > 0 {
		sum.CPUAvg = round1(sumCPU / float64(len(raw)))
		sum.MemAvg = round1(sumMem / float64(len(raw)))
	}

	return MetricHistoryResponse{
		Window:    winName,
		Retention: "7d",
		SampleSec: int(metricsHistoryInterval.Seconds()),
		RawCount:  len(raw),
		Points:    downsampleHistoryPoints(raw, maxPoints),
		Summary:   sum,
	}
}
