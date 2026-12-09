package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed index.html services.default.json
var assets embed.FS

// version 由构建脚本通过 -ldflags "-X main.version=$(cat VERSION)" 注入，
// 唯一来源为仓库根目录 VERSION 文件；未注入时（如本地直接 go build/go test）显示 dev。
var version = "dev"

type Row map[string]string
type Section struct {
	Name    string   `json:"name"`
	State   string   `json:"state"`
	Columns []string `json:"columns"`
	Rows    []Row    `json:"rows"`
	Note    string   `json:"note,omitempty"`
}
type Finding struct {
	Level  string `json:"level"`
	Module string `json:"module"`
	Target string `json:"target"`
	Detail string `json:"detail"`
	Advice string `json:"advice"`
}
type Report struct {
	ID       string       `json:"id"`
	Host     string       `json:"host"`
	Time     string       `json:"time"`
	Duration string       `json:"duration"`
	Sections []Section    `json:"sections"`
	Findings []Finding    `json:"findings"`
	Topology *NetTopology `json:"topology,omitempty"`
}

var home string
var hubOnly bool
var gate sync.Mutex
var cstLoc = time.FixedZone("CST", 8*3600)

func formatRFC3339CST(t time.Time) string {
	return t.In(cstLoc).Format(time.RFC3339)
}

func formatCST(t time.Time, layout string) string {
	return t.In(cstLoc).Format(layout)
}

func formatTimeStrCST(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.In(cstLoc).Format("2006-01-02 15:04:05 CST")
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.In(cstLoc).Format("2006-01-02 15:04:05 CST")
	}
	return raw
}

func read(p string) string {
	b, e := os.ReadFile(p)
	if e != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func glob(p string) []string                        { a, _ := filepath.Glob(p); return a }
func sec(n, s, note string, cols ...string) Section { return Section{n, s, cols, []Row{}, note} }
func (r *Report) add(level, module, target, detail, advice string) {
	r.Findings = append(r.Findings, Finding{level, module, target, detail, advice})
}
func (r *Report) put(s Section) { r.Sections = append(r.Sections, s) }
func audit(ctx context.Context) Report {
	start := time.Now()
	h, _ := os.Hostname()
	r := Report{ID: start.UTC().Format("20060102T150405.000000000Z"), Host: h, Time: formatRFC3339CST(start), Sections: []Section{}, Findings: []Finding{}}
	r.put(systemInfo())
	r.put(hardwareHealthAudit(ctx, &r))
	r.put(pciInventory())
	r.put(metricsSection(sampleMetrics(ctx)))
	r.put(osKernelAudit(ctx, &r))
	r.put(raidAudit(ctx, &r))
	r.put(diskAudit(ctx, &r))
	r.put(gpuAudit(ctx, &r))
	cs, ds := containerAudit(ctx, &r)
	r.put(ds)
	r.put(storageAudit(&r, cs))
	r.put(networkAudit(&r))
	cp := clusterProbeAudit(ctx, &r)
	r.put(cp)
	var chNodes []ComputeNodeHealth
	var topo NetTopology
	var remoteWG sync.WaitGroup
	remoteWG.Add(2)
	go func() {
		defer remoteWG.Done()
		chNodes = collectComputeNodesHealth(ctx, cp.Rows)
	}()
	go func() {
		defer remoteWG.Done()
		topo = networkTopologyAudit(ctx, cp.Rows)
	}()
	remoteWG.Wait()
	r.put(buildComputeHealthSection(&r, chNodes))
	r.Topology = &topo
	appendTopologyFindings(&r, &topo)
	r.put(switchAudit(ctx, &r, topo.Switches))
	r.put(serviceAudit(&r, cs, ds.State))
	r.put(runtimeAudit(ctx))
	r.put(toolStatus())
	r.Duration = time.Since(start).Round(time.Millisecond).String()
	return r
}

const defaultMaxReports = 100

func maxReportsLimit() int {
	if raw := strings.TrimSpace(os.Getenv("INFRASCOPE_MAX_REPORTS")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 5 {
			return v
		}
	}
	return defaultMaxReports
}

func pruneOldReports(limit int) int {
	if limit <= 0 {
		return 0
	}
	files := reportFiles()
	if len(files) <= limit {
		return 0
	}
	removed := 0
	for _, p := range files[limit:] {
		if os.Remove(p) == nil {
			removed++
		}
	}
	return removed
}

func saveReport(r Report) error {
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	p := filepath.Join(home, "reports", r.ID+".json")
	f, e := os.CreateTemp(filepath.Dir(p), ".tmp-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), p); e != nil {
		return e
	}
	pruneOldReports(maxReportsLimit())
	return nil
}

type ReportMeta struct {
	ID       string `json:"id"`
	Host     string `json:"host"`
	Time     string `json:"time"`
	Duration string `json:"duration"`
	Findings int    `json:"findings"`
}

type RowChange struct {
	Key    string `json:"key"`
	Change string `json:"change"` // "added", "removed", "changed"
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

type SectionDiff struct {
	Name        string      `json:"name"`
	BaseState   string      `json:"base_state"`
	CurrState   string      `json:"curr_state"`
	BaseRows    int         `json:"base_rows"`
	CurrRows    int         `json:"curr_rows"`
	StateChange bool        `json:"state_changed"`
	RowChanges  []RowChange `json:"row_changes,omitempty"`
}

type ReportDiff struct {
	Base             ReportMeta     `json:"base"`
	Curr             ReportMeta     `json:"curr"`
	AddedFindings    []Finding      `json:"added_findings"`
	ResolvedFindings []Finding      `json:"resolved_findings"`
	SectionChanges   []SectionDiff  `json:"section_changes"`
	Summary          map[string]int `json:"summary"`
}

func findingKey(f Finding) string {
	return f.Level + "|" + f.Module + "|" + f.Target + "|" + f.Detail
}

func rowSummaryText(cols []string, r Row) string {
	statusKeys := []string{"状态", "健康", "综合状态", "就绪状态", "链路状态", "采集状态", "当前指标", "值"}
	var parts []string
	seen := map[string]bool{}
	for _, k := range statusKeys {
		if v := strings.TrimSpace(r[k]); v != "" && !seen[k] {
			parts = append(parts, k+"="+v)
			seen[k] = true
			if len(parts) >= 2 {
				break
			}
		}
	}
	if len(parts) == 0 {
		for _, k := range cols {
			if v := strings.TrimSpace(r[k]); v != "" {
				parts = append(parts, k+"="+v)
				if len(parts) >= 2 {
					break
				}
			}
		}
	}
	return strings.Join(parts, " · ")
}

func rowObjectKey(cols []string, r Row, idx int) string {
	if len(cols) == 0 {
		return strconv.Itoa(idx)
	}
	k1 := strings.TrimSpace(r[cols[0]])
	if len(cols) > 1 && (cols[1] == "指标类别" || cols[1] == "设备" || cols[1] == "容器") {
		if k2 := strings.TrimSpace(r[cols[1]]); k2 != "" {
			return k1 + " / " + k2
		}
	}
	if k1 != "" {
		return k1
	}
	return strconv.Itoa(idx)
}

func diffReports(base, curr Report) ReportDiff {
	out := ReportDiff{
		Base:             ReportMeta{ID: base.ID, Host: base.Host, Time: base.Time, Duration: base.Duration, Findings: len(base.Findings)},
		Curr:             ReportMeta{ID: curr.ID, Host: curr.Host, Time: curr.Time, Duration: curr.Duration, Findings: len(curr.Findings)},
		AddedFindings:    []Finding{},
		ResolvedFindings: []Finding{},
		SectionChanges:   []SectionDiff{},
		Summary:          map[string]int{},
	}
	baseF := map[string]Finding{}
	for _, f := range base.Findings {
		baseF[findingKey(f)] = f
	}
	currF := map[string]Finding{}
	for _, f := range curr.Findings {
		k := findingKey(f)
		currF[k] = f
		if _, ok := baseF[k]; !ok {
			out.AddedFindings = append(out.AddedFindings, f)
		}
	}
	for _, f := range base.Findings {
		if _, ok := currF[findingKey(f)]; !ok {
			out.ResolvedFindings = append(out.ResolvedFindings, f)
		}
	}

	baseSec := map[string]Section{}
	secNames := []string{}
	seenSec := map[string]bool{}
	for _, s := range base.Sections {
		baseSec[s.Name] = s
		if !seenSec[s.Name] {
			seenSec[s.Name] = true
			secNames = append(secNames, s.Name)
		}
	}
	currSec := map[string]Section{}
	for _, s := range curr.Sections {
		currSec[s.Name] = s
		if !seenSec[s.Name] {
			seenSec[s.Name] = true
			secNames = append(secNames, s.Name)
		}
	}

	totalRowChanges := 0
	for _, name := range secNames {
		if name == "性能快照" {
			continue
		}
		bs, okB := baseSec[name]
		cs, okC := currSec[name]
		sd := SectionDiff{
			Name:        name,
			BaseState:   bs.State,
			CurrState:   cs.State,
			BaseRows:    len(bs.Rows),
			CurrRows:    len(cs.Rows),
			StateChange: bs.State != cs.State,
		}
		if !okB {
			sd.BaseState = "无"
		}
		if !okC {
			sd.CurrState = "无"
		}
		bMap := map[string]string{}
		for i, r := range bs.Rows {
			k := rowObjectKey(bs.Columns, r, i)
			bMap[k] = rowSummaryText(bs.Columns, r)
		}
		cMap := map[string]string{}
		for i, r := range cs.Rows {
			k := rowObjectKey(cs.Columns, r, i)
			cMap[k] = rowSummaryText(cs.Columns, r)
		}
		allKeys := make([]string, 0, len(bMap)+len(cMap))
		seenK := map[string]bool{}
		for k := range cMap {
			seenK[k] = true
			allKeys = append(allKeys, k)
		}
		for k := range bMap {
			if !seenK[k] {
				allKeys = append(allKeys, k)
			}
		}
		sort.Strings(allKeys)
		for _, k := range allKeys {
			bv, inB := bMap[k]
			cv, inC := cMap[k]
			switch {
			case !inB && inC:
				sd.RowChanges = append(sd.RowChanges, RowChange{Key: k, Change: "added", After: cv})
			case inB && !inC:
				sd.RowChanges = append(sd.RowChanges, RowChange{Key: k, Change: "removed", Before: bv})
			case bv != cv:
				sd.RowChanges = append(sd.RowChanges, RowChange{Key: k, Change: "changed", Before: bv, After: cv})
			}
		}
		if sd.StateChange || len(sd.RowChanges) > 0 {
			totalRowChanges += len(sd.RowChanges)
			out.SectionChanges = append(out.SectionChanges, sd)
		}
	}
	out.Summary["added_findings"] = len(out.AddedFindings)
	out.Summary["resolved_findings"] = len(out.ResolvedFindings)
	out.Summary["changed_sections"] = len(out.SectionChanges)
	out.Summary["changed_rows"] = totalRowChanges
	return out
}
func reportFiles() []string {
	a := glob(filepath.Join(home, "reports", "*.json"))
	sort.Sort(sort.Reverse(sort.StringSlice(a)))
	return a
}
func getReport(id string) (Report, error) {
	var r Report
	if id == "latest" {
		a := reportFiles()
		if len(a) == 0 {
			return r, fmt.Errorf("暂无报告")
		}
		id = strings.TrimSuffix(filepath.Base(a[0]), ".json")
	}
	if _, e := time.Parse("20060102T150405.000000000Z", id); e != nil {
		return r, fmt.Errorf("报告编号无效")
	}
	b, e := os.ReadFile(filepath.Join(home, "reports", id+".json"))
	if e != nil {
		return r, e
	}
	e = json.Unmarshal(b, &r)
	return r, e
}
func jsonOut(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, n int, s string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(n)
	jsonOut(w, map[string]string{"error": s})
}
func method(w http.ResponseWriter, r *http.Request, m string) bool {
	if r.Method != m {
		fail(w, 405, "请求方法不支持")
		return false
	}
	return true
}
func main() {
	flagHome := flag.String("home", "", "平台目录")
	host := flag.String("host", "127.0.0.1", "监听地址")
	port := flag.Int("port", 8765, "监听端口")
	importFile := flag.String("import-tool", "", "本地便携工具包路径")
	digest := flag.String("sha256", "", "从可信来源独立获得的 SHA256")
	flagHubOnly := flag.Bool("hub-only", false, "纯多集群总控模式（不监控本机，仅聚合与代理各集群）")
	showVersion := flag.Bool("version", false, "显示版本号并退出")
	flag.Parse()
	if *showVersion {
		fmt.Printf("InfraScope %s\n", version)
		return
	}
	envHubOnly := strings.ToLower(strings.TrimSpace(os.Getenv("INFRASCOPE_HUB_ONLY")))
	hubOnly = *flagHubOnly || envHubOnly == "1" || envHubOnly == "true" || envHubOnly == "yes"
	home = *flagHome
	if home == "" {
		exe, e := os.Executable()
		if e != nil {
			log.Fatal(e)
		}
		home = filepath.Dir(filepath.Dir(exe))
	}
	var e error
	home, e = filepath.Abs(home)
	if e != nil {
		log.Fatal(e)
	}
	syscall.Umask(0077)
	if *importFile != "" {
		if e := importTool(*importFile, *digest); e != nil {
			log.Fatal(e)
		}
		fmt.Println("工具已导入；未执行任何程序。请在巡检时检查实际兼容性。")
		return
	}
	for _, d := range []string{"reports", "data", "tools", "config", "profiles"} {
		if e := os.MkdirAll(filepath.Join(home, d), 0700); e != nil {
			log.Fatal(e)
		}
	}
	token := os.Getenv("INFRASCOPE_TOKEN")
	if token == "" {
		b := make([]byte, 24)
		if _, e := rand.Read(b); e != nil {
			log.Fatal(e)
		}
		token = hex.EncodeToString(b)
		fmt.Println("本次运行访问令牌：", token)
	}
	if len(token) < 24 {
		log.Fatal("访问令牌至少24字符")
	}
	var nets []*net.IPNet
	for _, v := range strings.Split(os.Getenv("INFRASCOPE_ALLOWED_CIDRS"), ",") {
		if strings.TrimSpace(v) == "" {
			continue
		}
		_, n, e := net.ParseCIDR(strings.TrimSpace(v))
		if e != nil {
			log.Fatal(e)
		}
		nets = append(nets, n)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if !method(w, r, "GET") {
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		b, _ := assets.ReadFile("index.html")
		w.Write(b)
	})
	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		hostName, _ := os.Hostname()
		clusters := toClusterConfigPublic(loadClusterConfigs())
		if hubOnly {
			sys := Section{
				Name:    "服务器资产",
				State:   "总控模式",
				Columns: []string{"项目", "值"},
				Rows: []Row{
					{"项目": "主机名", "值": hostName},
					{"项目": "操作系统", "值": "纯多集群总控节点 (--hub-only)"},
				},
			}
			jsonOut(w, map[string]any{
				"version":        version,
				"hub_only":       true,
				"clusters":       clusters,
				"system":         sys,
				"alert_silences": []AlertSilence{},
			})
			return
		}
		jsonOut(w, map[string]any{
			"version":        version,
			"hub_only":       false,
			"clusters":       clusters,
			"system":         systemInfo(),
			"compute_nodes":  collectComputeNodeAssets(read("/etc/hosts"), hostName),
			"pci":            pciInventory(),
			"tools":          toolStatus(),
			"tool_recommend": toolRecommendReport(),
			"dependencies":   serviceAudit(&Report{}, nil, "未巡检"),
			"alert_silences": activeAlertSilences(time.Now()),
		})
	})
	mux.HandleFunc("/api/clusters", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			jsonOut(w, map[string]any{
				"hub_only": hubOnly,
				"clusters": toClusterConfigPublic(loadClusterConfigs()),
			})
		case "POST":
			var cfg ClusterConfig
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&cfg); err != nil {
				fail(w, 400, "请求体 JSON 无效")
				return
			}
			saved, err := upsertClusterConfig(cfg)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			jsonOut(w, map[string]any{
				"ok":       true,
				"hub_only": hubOnly,
				"config":   toClusterConfigPublic([]ClusterConfig{saved})[0],
				"clusters": toClusterConfigPublic(loadClusterConfigs()),
			})
		case "DELETE":
			if err := deleteClusterConfig(r.URL.Query().Get("id")); err != nil {
				fail(w, 400, err.Error())
				return
			}
			jsonOut(w, map[string]any{
				"ok":       true,
				"hub_only": hubOnly,
				"clusters": toClusterConfigPublic(loadClusterConfigs()),
			})
		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			fail(w, 405, "仅支持 GET / POST / DELETE")
		}
	})
	mux.HandleFunc("/api/clusters/test", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var cfg ClusterConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&cfg); err != nil {
			fail(w, 400, "请求体 JSON 无效")
			return
		}
		jsonOut(w, testClusterConnection(r.Context(), cfg))
	})
	mux.HandleFunc("/api/clusters/summary", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		jsonOut(w, map[string]any{
			"hub_only":     hubOnly,
			"collected_at": formatRFC3339CST(time.Now()),
			"clusters":     collectClusterSummaries(ctx, hubOnly),
		})
	})
	mux.HandleFunc("/api/cluster-proxy/", func(w http.ResponseWriter, r *http.Request) {
		cid, subPath, ok := parseClusterProxyPath(r.URL.Path)
		if !ok {
			fail(w, 400, "集群代理路径无效")
			return
		}
		serveClusterProxy(w, r, cid, subPath)
	})
	mux.HandleFunc("/api/tool-recommend", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		jsonOut(w, toolRecommendReport())
	})
	mux.HandleFunc("/api/metrics", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		m := sampleMetrics(r.Context())
		go recordMetricsHistoryFromSample(context.Background(), m)
		jsonOut(w, m)
	})
	mux.HandleFunc("/api/metrics-history", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		win := r.URL.Query().Get("window")
		jsonOut(w, queryMetricsHistory(win, 180, time.Now()))
	})
	mux.HandleFunc("/api/cluster-probe", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		jsonOut(w, clusterProbeAudit(ctx, &Report{}))
	})
	mux.HandleFunc("/api/network-topology", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		cp := clusterProbeAudit(ctx, &Report{})
		jsonOut(w, networkTopologyAudit(ctx, cp.Rows))
	})
	mux.HandleFunc("/api/switches", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			refresh := r.URL.Query().Get("refresh") == "1"
			ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
			defer cancel()
			switches := collectSwitches(ctx, refresh)
			if len(switches) > 0 {
				localIn := collectNetTopoLocalInput(ctx, nil)
				for i := range switches {
					correlateSwitchPorts(&switches[i], localIn)
				}
			}
			jsonOut(w, map[string]any{
				"configs":  toSwitchConfigPublic(loadSwitchConfigs()),
				"switches": switches,
			})
		case "POST":
			var cfg SwitchConfig
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&cfg); err != nil {
				fail(w, 400, "请求体 JSON 无效")
				return
			}
			saved, err := upsertSwitchConfig(cfg)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			jsonOut(w, map[string]any{
				"ok":     true,
				"config": toSwitchConfigPublic([]SwitchConfig{saved})[0],
			})
		case "DELETE":
			if err := deleteSwitchConfig(r.URL.Query().Get("id")); err != nil {
				fail(w, 400, err.Error())
				return
			}
			jsonOut(w, map[string]any{"ok": true})
		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			fail(w, 405, "仅支持 GET / POST / DELETE")
		}
	})
	mux.HandleFunc("/api/switches/test", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var cfg SwitchConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&cfg); err != nil {
			fail(w, 400, "请求体 JSON 无效")
			return
		}
		if cfg.ID != "" {
			for _, ex := range loadSwitchConfigs() {
				if ex.ID == cfg.ID {
					if cfg.Protocol == "" {
						cfg.Protocol = ex.Protocol
					}
					if cfg.Password == "" {
						cfg.Password = ex.Password
					}
					if cfg.KeyPath == "" {
						cfg.KeyPath = ex.KeyPath
					}
					if cfg.SNMPCommunity == "" {
						cfg.SNMPCommunity = ex.SNMPCommunity
					}
					if cfg.SNMPVersion == "" {
						cfg.SNMPVersion = ex.SNMPVersion
					}
					if cfg.Host == "" {
						cfg.Host = ex.Host
					}
					if cfg.Port <= 0 {
						cfg.Port = ex.Port
					}
					if cfg.Username == "" {
						cfg.Username = ex.Username
					}
					break
				}
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
		defer cancel()
		sw := probeSwitch(ctx, cfg)
		localIn := collectNetTopoLocalInput(ctx, nil)
		correlateSwitchPorts(&sw, localIn)
		jsonOut(w, sw)
	})
	mux.HandleFunc("/api/audit", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		if hubOnly {
			fail(w, 400, "当前处于纯多集群总控模式（--hub-only），请先切换进入具体集群后再执行巡检")
			return
		}
		if !gate.TryLock() {
			fail(w, 409, "已有巡检运行中")
			return
		}
		defer gate.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
		defer cancel()
		v := audit(ctx)
		if e := saveReport(v); e != nil {
			fail(w, 500, "报告保存失败："+e.Error())
			return
		}
		jsonOut(w, v)
	})
	mux.HandleFunc("/api/reports", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		rows := []Row{}
		for _, p := range reportFiles() {
			id := strings.TrimSuffix(filepath.Base(p), ".json")
			v, e := getReport(id)
			if e == nil {
				rows = append(rows, Row{"id": id, "host": v.Host, "time": v.Time, "duration": v.Duration, "findings": fmt.Sprint(len(v.Findings))})
			}
		}
		jsonOut(w, rows)
	})
	mux.HandleFunc("/api/report-diff", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		baseID := strings.TrimSpace(r.URL.Query().Get("base"))
		currID := strings.TrimSpace(r.URL.Query().Get("curr"))
		if baseID == "" || currID == "" {
			fail(w, 400, "需要提供 base 与 curr 报告编号")
			return
		}
		baseRep, e1 := getReport(baseID)
		if e1 != nil {
			fail(w, 404, "基准报告不存在："+e1.Error())
			return
		}
		currRep, e2 := getReport(currID)
		if e2 != nil {
			fail(w, 404, "对比报告不存在："+e2.Error())
			return
		}
		jsonOut(w, diffReports(baseRep, currRep))
	})
	mux.HandleFunc("/api/cluster-metrics", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		nodes := collectClusterNodesMetrics(ctx)
		okCnt, warnCnt, limitedCnt, downCnt := 0, 0, 0, 0
		for _, nd := range nodes {
			switch nd.Status {
			case "正常":
				okCnt++
			case "警告", "异常":
				warnCnt++
			case "认证受限":
				limitedCnt++
			default:
				downCnt++
			}
		}
		jsonOut(w, map[string]any{
			"collected_at": formatRFC3339CST(time.Now()),
			"total":        len(nodes),
			"ok":           okCnt,
			"warn":         warnCnt,
			"limited":      limitedCnt,
			"unreachable":  downCnt,
			"nodes":        nodes,
		})
	})
	mux.HandleFunc("/api/cluster-assets", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		nodes := collectComputeNodeHardwareAssets(ctx)
		localCnt, remoteCnt, collectedCnt, limitedCnt := 0, 0, 0, 0
		for _, nd := range nodes {
			if nd.IsLocal {
				localCnt++
			} else {
				remoteCnt++
				switch nd.Status {
				case "已采集":
					collectedCnt++
				case "认证受限", "不可达":
					limitedCnt++
				}
			}
		}
		jsonOut(w, map[string]any{
			"collected_at": formatRFC3339CST(time.Now()),
			"total":        len(nodes),
			"local":        localCnt,
			"remote":       remoteCnt,
			"collected":    collectedCnt,
			"limited":      limitedCnt,
			"nodes":        nodes,
		})
	})
	mux.HandleFunc("/api/cluster-health", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		nodes := collectComputeNodesHealth(ctx, nil)
		okCnt, warnCnt, badCnt, limitedCnt := 0, 0, 0, 0
		for _, nd := range nodes {
			switch nd.Status {
			case "正常":
				okCnt++
			case "警告":
				warnCnt++
			case "异常":
				badCnt++
			default:
				limitedCnt++
			}
		}
		jsonOut(w, map[string]any{
			"collected_at": formatRFC3339CST(time.Now()),
			"total":        len(nodes),
			"ok":           okCnt,
			"warn":         warnCnt,
			"bad":          badCnt,
			"limited":      limitedCnt,
			"nodes":        nodes,
		})
	})
	mux.HandleFunc("/api/disk-perf", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		jsonOut(w, collectDiskPerfSnapshot(ctx))
	})
	mux.HandleFunc("/api/gpu-metrics", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		jsonOut(w, collectGPUMetricsReport(ctx))
	})
	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			jsonOut(w, map[string]any{
				"thresholds":  loadAlertThresholds(),
				"monitor":     toMonitorConfigPublic(loadMonitorConfig()),
				"environment": loadEnvironmentConfig(),
			})
		case "POST":
			var req struct {
				Thresholds  *AlertThresholds   `json:"thresholds"`
				Monitor     *MonitorConfig     `json:"monitor"`
				Environment *EnvironmentConfig `json:"environment"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
				fail(w, 400, "请求体 JSON 无效")
				return
			}
			th := loadAlertThresholds()
			if req.Thresholds != nil {
				savedTh, err := saveAlertThresholds(*req.Thresholds)
				if err != nil {
					fail(w, 400, "保存告警阈值失败："+err.Error())
					return
				}
				th = savedTh
			}
			mon := loadMonitorConfig()
			if req.Monitor != nil {
				savedMon, err := saveMonitorConfig(*req.Monitor)
				if err != nil {
					fail(w, 400, "保存巡检通知设置失败："+err.Error())
					return
				}
				mon = savedMon
			}
			envCfg := loadEnvironmentConfig()
			if req.Environment != nil {
				savedEnv, err := saveEnvironmentConfig(*req.Environment)
				if err != nil {
					fail(w, 400, "保存通用环境配置失败："+err.Error())
					return
				}
				envCfg = savedEnv
			}
			jsonOut(w, map[string]any{
				"ok":          true,
				"thresholds":  th,
				"monitor":     toMonitorConfigPublic(mon),
				"environment": envCfg,
			})
		default:
			w.Header().Set("Allow", "GET, POST")
			fail(w, 405, "仅支持 GET / POST")
		}
	})
	mux.HandleFunc("/api/service-profile", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			raw, source, isCustom, err := readActiveServiceProfileRaw()
			if err != nil {
				fail(w, 500, "读取服务依赖模板失败："+err.Error())
				return
			}
			jsonOut(w, map[string]any{
				"source":          source,
				"raw":             raw,
				"is_custom":       isCustom,
				"generic_example": defaultGenericServiceProfileJSON,
			})
		case "POST":
			var req struct {
				Raw string `json:"raw"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
				fail(w, 400, "请求体 JSON 无效")
				return
			}
			p, err := saveCustomServiceProfile([]byte(req.Raw))
			if err != nil {
				fail(w, 400, "服务依赖模板校验失败："+err.Error())
				return
			}
			jsonOut(w, map[string]any{
				"ok":            true,
				"source":        "profiles/services.json",
				"service_count": len(p.Services),
			})
		case "DELETE":
			if err := resetCustomServiceProfile(); err != nil {
				fail(w, 500, "恢复默认模板失败："+err.Error())
				return
			}
			jsonOut(w, map[string]any{"ok": true})
		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			fail(w, 405, "仅支持 GET / POST / DELETE")
		}
	})
	mux.HandleFunc("/api/settings/test-webhook", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var req struct {
			ChannelID          string `json:"channel_id"`
			ChannelName        string `json:"channel_name"`
			WebhookType        string `json:"webhook_type"`
			WebhookURL         string `json:"webhook_url"`
			WebhookSecret      string `json:"webhook_secret"`
			ClearWebhookSecret bool   `json:"clear_webhook_secret"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req)
		saved := loadMonitorConfig()
		chName := strings.TrimSpace(req.ChannelName)
		if chName == "" {
			chName = "默认主通道"
		}
		savedType := saved.WebhookType
		savedURL := saved.WebhookURL
		savedSecret := saved.WebhookSecret
		if cid := strings.TrimSpace(req.ChannelID); cid != "" {
			for _, ech := range saved.ExtraChannels {
				if ech.ID == cid {
					if req.ChannelName == "" && ech.Name != "" {
						chName = ech.Name
					}
					savedType = ech.WebhookType
					savedURL = ech.WebhookURL
					savedSecret = ech.WebhookSecret
					break
				}
			}
		}
		wType := strings.TrimSpace(req.WebhookType)
		if wType == "" {
			wType = savedType
		}
		wURL := strings.TrimSpace(req.WebhookURL)
		if wURL == "" {
			wURL = savedURL
		}
		if wURL == "" {
			fail(w, 400, "未配置 Webhook URL")
			return
		}
		wSecret := strings.TrimSpace(req.WebhookSecret)
		if req.ClearWebhookSecret {
			wSecret = ""
		} else if wSecret == "" {
			wSecret = savedSecret
		}
		host, _ := os.Hostname()
		title := "InfraScope Webhook 连通性测试 [" + host + "]"
		body := fmt.Sprintf("- 主机：`%s`（通道：%s）\n- 时间：%s\n- 状态：测试通知发送成功，后台周期巡检状态变化时将通过此通道推送。", host, chName, formatCST(time.Now(), "2006-01-02 15:04:05 CST"))
		err := sendWebhookSigned(r.Context(), wType, wURL, wSecret, title, body, map[string]any{"event": "test", "channel": chName, "host": host})
		rec := WebhookHistoryRecord{
			Event:        "test",
			ChannelName:  chName,
			WebhookType:  normalizeWebhookType(wType),
			TargetMasked: maskWebhookURL(wURL),
			Title:        title,
			Summary:      body,
		}
		if err != nil {
			rec.Status = "失败"
			rec.Error = err.Error()
			appendWebhookHistory(rec)
			fail(w, 400, "测试通知发送失败："+err.Error())
			return
		}
		rec.Status = "成功"
		appendWebhookHistory(rec)
		jsonOut(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/alert-silences", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			jsonOut(w, map[string]any{"silences": loadAlertSilences()})
		case "POST":
			var req struct {
				Module        string `json:"module"`
				Target        string `json:"target"`
				Detail        string `json:"detail"`
				Reason        string `json:"reason"`
				DurationHours int    `json:"duration_hours"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
				fail(w, 400, "请求体 JSON 无效")
				return
			}
			list, created, err := addAlertSilence(req.Module, req.Target, req.Detail, req.Reason, req.DurationHours)
			if err != nil {
				fail(w, 400, "保存静音规则失败："+err.Error())
				return
			}
			jsonOut(w, map[string]any{"ok": true, "silence": created, "silences": list})
		case "DELETE":
			id := r.URL.Query().Get("id")
			list, err := deleteAlertSilence(id)
			if err != nil {
				fail(w, 400, "取消静音失败："+err.Error())
				return
			}
			jsonOut(w, map[string]any{"ok": true, "silences": list})
		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			fail(w, 405, "仅支持 GET / POST / DELETE")
		}
	})
	mux.HandleFunc("/api/webhook-history", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		jsonOut(w, map[string]any{"records": loadWebhookHistory(limit)})
	})
	mux.HandleFunc("/api/storage-baseline", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			cfg, exists := loadStorageBaseline()
			cands := captureCurrentStorageBaseline()
			jsonOut(w, map[string]any{
				"exists":     exists,
				"baseline":   cfg,
				"candidates": cands.Mounts,
			})
		case "POST":
			var req struct {
				CaptureCurrent bool                   `json:"capture_current"`
				Mounts         []StorageBaselineMount `json:"mounts"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
				fail(w, 400, "请求体 JSON 无效")
				return
			}
			var next StorageBaselineConfig
			if req.CaptureCurrent {
				next = captureCurrentStorageBaseline()
			} else {
				next = StorageBaselineConfig{Mounts: req.Mounts}
			}
			saved, err := saveStorageBaseline(next)
			if err != nil {
				fail(w, 400, "保存存储基线失败："+err.Error())
				return
			}
			jsonOut(w, map[string]any{"ok": true, "exists": true, "baseline": saved})
		case "DELETE":
			if err := deleteStorageBaseline(); err != nil {
				fail(w, 500, "清除存储基线失败："+err.Error())
				return
			}
			jsonOut(w, map[string]any{"ok": true, "exists": false, "baseline": StorageBaselineConfig{Mounts: []StorageBaselineMount{}}})
		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			fail(w, 405, "仅支持 GET / POST / DELETE")
		}
	})
	mux.HandleFunc("/api/tools/portable", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		jsonOut(w, map[string]any{"arch": arch(), "items": listPortableTools()})
	})
	mux.HandleFunc("/api/tools/manage", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		var req struct {
			Name   string `json:"name"`
			Action string `json:"action"` // disable | enable | delete
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			fail(w, 400, "请求体 JSON 无效")
			return
		}
		if err := managePortableTool(req.Name, req.Action); err != nil {
			fail(w, 400, "工具操作失败："+err.Error())
			return
		}
		jsonOut(w, map[string]any{
			"ok":             true,
			"arch":           arch(),
			"items":          listPortableTools(),
			"tools":          toolStatus(),
			"tool_recommend": toolRecommendReport(),
		})
	})
	mux.HandleFunc("/api/report", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		v, e := getReport(r.URL.Query().Get("id"))
		if e != nil {
			fail(w, 404, "报告不存在")
			return
		}
		format := r.URL.Query().Get("format")
		switch format {
		case "html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="InfraScope-`+v.ID+`.html"`)
			writeHTML(w, v)
		case "csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="InfraScope-`+v.ID+`.csv"`)
			writeCSV(w, v)
		case "docx":
			b, e := docx(v)
			if e != nil {
				fail(w, 500, e.Error())
				return
			}
			w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
			w.Header().Set("Content-Disposition", `attachment; filename="InfraScope-`+v.ID+`.docx"`)
			w.Write(b)
		default:
			jsonOut(w, v)
		}
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' blob: data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		peer, _, _ := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(peer)
		allowed := len(nets) == 0 || ip.IsLoopback()
		for _, n := range nets {
			if n.Contains(ip) {
				allowed = true
			}
		}
		if !allowed {
			fail(w, 403, "来源地址不在允许范围")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				fail(w, 401, "需要有效访问令牌")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
	addr := net.JoinHostPort(*host, fmt.Sprint(*port))
	modeNote := "只读巡检；远程 HTTP 请仅通过受控 VPN 使用。"
	if hubOnly {
		modeNote = "纯多集群总控模式 (--hub-only)：不采集本机指标，仅聚合展示并代理各纳管集群。"
	} else {
		startBackgroundMonitor()
		startDiskPerfMonitor()
		startMetricsHistorySampler()
	}
	fmt.Printf("InfraScope %s | http://%s\n数据目录：%s\n%s\n", version, addr, home, modeNote)
	s := http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 240 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	log.Fatal(s.ListenAndServe())
}

var reportTpl = template.Must(template.New("r").Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>InfraScope 服务器巡检报告</title><style>body{font:14px/1.55 sans-serif;max-width:1180px;margin:28px auto;padding:0 16px;color:#172535;background:#fff}h1{margin:0 0 10px;font-size:24px}h2{margin:24px 0 10px;padding-bottom:6px;border-bottom:1px solid #cbd5e1;font-size:17px}.meta-card{padding:12px 16px;border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;margin-bottom:18px;font-size:13px;color:#334155}table{border-collapse:collapse;width:100%;font-size:12px;margin-bottom:20px}td,th{border:1px solid #cbd5e1;padding:7px 9px;text-align:left;overflow-wrap:anywhere}th{background:#e8eef4;font-weight:600}tbody tr:nth-child(even) td{background:#f8fafc}.topo-fold{margin:10px 0 16px;border:1px solid #cbd5e1;border-radius:8px;padding:10px 14px;background:#f8fafc}.topo-fold summary{cursor:pointer;font-weight:600;color:#1e293b;font-size:13px}@media print{body{margin:0;padding:0}tr{break-inside:avoid}.topo-fold{break-inside:avoid}}</style><h1>InfraScope 服务器基础设施巡检报告</h1><div class="meta-card">主机：<b>{{.Host}}</b> &nbsp;|&nbsp; 巡检时间：{{.Time}} &nbsp;|&nbsp; 耗时：{{.Duration}}</div><h2>风险与整改建议</h2>{{range .Findings}}<p><b>{{.Level}} · {{.Module}} · {{.Target}}</b> {{.Detail}}<br>建议：{{.Advice}}</p>{{else}}<p>未发现已确认异常（不代表全部检查通过，详见采集状态）。</p>{{end}}{{if .TopoSVG}}<h2>网络结构拓扑视图</h2><p>{{if .Topology}}{{.Topology.Note}}{{end}}</p>{{.TopoSVG}}{{if .TopoOVSSVG}}<details class="topo-fold"><summary>展开查看：OVS 与虚拟交换拓扑视图</summary>{{.TopoOVSSVG}}</details>{{end}}{{if .TopoClusterSVG}}<details class="topo-fold"><summary>展开查看：集群多平面拓扑视图</summary>{{.TopoClusterSVG}}</details>{{end}}{{end}}{{range .ExportSections}}<h2>{{.Name}} · {{.State}}</h2><p>{{.Note}}</p><table><thead><tr>{{range .Columns}}<th>{{.}}</th>{{end}}</tr></thead><tbody>{{$cols := .Columns}}{{range .Rows}}{{$row := .}}<tr>{{range $cols}}<td>{{index $row .}}</td>{{end}}</tr>{{end}}</tbody></table>{{end}}</html>`))

func reportExportSections(r Report) []Section {
	secs := make([]Section, 0, len(r.Sections)+2)
	secs = append(secs, r.Sections...)
	secs = append(secs, topologyExportSections(r.Topology)...)
	return secs
}

func writeHTML(w io.Writer, r Report) {
	r.Time = formatTimeStrCST(r.Time)
	view := struct {
		Report
		ExportSections []Section
		TopoSVG        template.HTML
		TopoOVSSVG     template.HTML
		TopoClusterSVG template.HTML
	}{
		Report:         r,
		ExportSections: reportExportSections(r),
		TopoSVG:        template.HTML(renderTopologyExportSVGMode(r.Topology, "full")),
		TopoOVSSVG:     template.HTML(renderTopologyExportSVGMode(r.Topology, "ovs")),
		TopoClusterSVG: template.HTML(renderTopologyExportSVGMode(r.Topology, "cluster")),
	}
	reportTpl.Execute(w, view)
}
func safeCSV(s string) string {
	t := strings.TrimLeft(s, " \t\r\n")
	if t != "" && strings.ContainsRune("=+-@", rune(t[0])) {
		return "'" + s
	}
	return s
}
func writeCSV(w io.Writer, r Report) {
	io.WriteString(w, "\ufeff")
	c := csv.NewWriter(w)
	c.Write([]string{"模块", "状态", "对象", "字段", "值"})
	for _, s := range reportExportSections(r) {
		for i, row := range s.Rows {
			for _, k := range s.Columns {
				c.Write([]string{s.Name, s.State, fmt.Sprint(i + 1), k, safeCSV(row[k])})
			}
		}
	}
	for _, f := range r.Findings {
		c.Write([]string{"风险", f.Level, safeCSV(f.Target), safeCSV(f.Module), safeCSV(f.Detail + "；建议：" + f.Advice)})
	}
	c.Flush()
}
