package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type ClusterConfig struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	EnvTag        string `json:"env_tag,omitempty"`
	Endpoint      string `json:"endpoint"`
	Token         string `json:"token,omitempty"`
	ClearToken    bool   `json:"clear_token,omitempty"`
	SkipTLSVerify bool   `json:"skip_tls_verify,omitempty"`
	Enabled       bool   `json:"enabled"`
	Note          string `json:"note,omitempty"`
}

type ClusterConfigPublic struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	EnvTag        string `json:"env_tag,omitempty"`
	Endpoint      string `json:"endpoint"`
	HasToken      bool   `json:"has_token"`
	TokenMasked   string `json:"token_masked,omitempty"`
	SkipTLSVerify bool   `json:"skip_tls_verify,omitempty"`
	Enabled       bool   `json:"enabled"`
	Note          string `json:"note,omitempty"`
}

type ClusterTestResult struct {
	OK        bool   `json:"ok"`
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	Endpoint  string `json:"endpoint"`
	LatencyMS int64  `json:"latency_ms"`
	Version   string `json:"version,omitempty"`
	Host      string `json:"host,omitempty"`
	OS        string `json:"os,omitempty"`
	HubOnly   bool   `json:"hub_only,omitempty"`
	Error     string `json:"error,omitempty"`
}

type ClusterSummaryItem struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	EnvTag        string `json:"env_tag,omitempty"`
	Endpoint      string `json:"endpoint,omitempty"`
	IsLocal       bool   `json:"is_local,omitempty"`
	Enabled       bool   `json:"enabled"`
	Online        bool   `json:"online"`
	LatencyMS     int64  `json:"latency_ms,omitempty"`
	Version       string `json:"version,omitempty"`
	Host          string `json:"host,omitempty"`
	OS            string `json:"os,omitempty"`
	ReportID      string `json:"report_id,omitempty"`
	ReportTime    string `json:"report_time,omitempty"`
	Duration      string `json:"duration,omitempty"`
	HighCount     int    `json:"high_count"`
	WarnCount     int    `json:"warn_count"`
	TotalFindings int    `json:"total_findings"`
	Error         string `json:"error,omitempty"`
}

var clustersMu sync.Mutex

func clustersConfigPath() string {
	if strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, "data", "clusters.json")
}

func maskClusterToken(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return ""
	}
	if len(tok) <= 8 {
		return "****"
	}
	return tok[:4] + "****" + tok[len(tok)-4:]
}

func toClusterConfigPublic(list []ClusterConfig) []ClusterConfigPublic {
	out := make([]ClusterConfigPublic, 0, len(list))
	for _, c := range list {
		out = append(out, ClusterConfigPublic{
			ID:            c.ID,
			Name:          c.Name,
			EnvTag:        c.EnvTag,
			Endpoint:      c.Endpoint,
			HasToken:      strings.TrimSpace(c.Token) != "",
			TokenMasked:   maskClusterToken(c.Token),
			SkipTLSVerify: c.SkipTLSVerify,
			Enabled:       c.Enabled,
			Note:          c.Note,
		})
	}
	return out
}

func normalizeAndValidateClusterEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("请填写集群访问地址（Endpoint）")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("集群地址格式无效：%v", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("仅支持 http:// 或 https:// 协议")
	}
	if u.User != nil {
		return "", fmt.Errorf("集群地址不允许包含用户名或密码")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", fmt.Errorf("集群地址缺少主机名或 IP")
	}
	blockedHosts := map[string]bool{
		"169.254.169.254":          true,
		"metadata.google.internal": true,
		"metadata":                 true,
		"fd00:ec2::254":            true,
		"100.100.100.200":          true,
	}
	if blockedHosts[host] {
		return "", fmt.Errorf("禁止配置云主机元数据地址")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("集群基础地址请勿携带查询参数或锚点（允许保留子路径，如 https://host/infrascope）")
	}
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func loadClusterConfigsLocked() []ClusterConfig {
	p := clustersConfigPath()
	if p == "" {
		return []ClusterConfig{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return []ClusterConfig{}
	}
	var list []ClusterConfig
	if json.Unmarshal(b, &list) != nil {
		return []ClusterConfig{}
	}
	return list
}

func saveClusterConfigsLocked(list []ClusterConfig) error {
	p := clustersConfigPath()
	if p == "" {
		return fmt.Errorf("未初始化数据目录")
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile0600(p, b)
}

func loadClusterConfigs() []ClusterConfig {
	clustersMu.Lock()
	defer clustersMu.Unlock()
	return loadClusterConfigsLocked()
}

func findClusterConfig(id string) (ClusterConfig, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return ClusterConfig{}, false
	}
	clustersMu.Lock()
	defer clustersMu.Unlock()
	for _, c := range loadClusterConfigsLocked() {
		if c.ID == id {
			return c, true
		}
	}
	return ClusterConfig{}, false
}

func upsertClusterConfig(in ClusterConfig) (ClusterConfig, error) {
	normEp, err := normalizeAndValidateClusterEndpoint(in.Endpoint)
	if err != nil {
		return ClusterConfig{}, err
	}
	in.Endpoint = normEp
	in.ID = strings.TrimSpace(in.ID)
	in.Name = strings.TrimSpace(in.Name)
	in.EnvTag = strings.TrimSpace(in.EnvTag)
	in.Token = strings.TrimSpace(in.Token)
	in.Note = strings.TrimSpace(in.Note)
	if in.Name == "" {
		if u, e := url.Parse(normEp); e == nil && u.Host != "" {
			in.Name = u.Host
		} else {
			in.Name = normEp
		}
	}

	clustersMu.Lock()
	defer clustersMu.Unlock()
	list := loadClusterConfigsLocked()
	var saved ClusterConfig
	updated := false
	if in.ID != "" {
		for i := range list {
			if list[i].ID == in.ID {
				next := in
				if next.ClearToken {
					next.Token = ""
				} else if next.Token == "" {
					next.Token = list[i].Token
				}
				next.ClearToken = false
				list[i] = next
				saved = next
				updated = true
				break
			}
		}
	}
	if !updated {
		if in.ID == "" {
			in.ID = genGovID("cls")
		}
		if in.ClearToken {
			in.Token = ""
		}
		in.ClearToken = false
		list = append(list, in)
		saved = in
	}
	if err := saveClusterConfigsLocked(list); err != nil {
		return ClusterConfig{}, err
	}
	return saved, nil
}

func deleteClusterConfig(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("缺少集群 ID")
	}
	clustersMu.Lock()
	defer clustersMu.Unlock()
	list := loadClusterConfigsLocked()
	next := make([]ClusterConfig, 0, len(list))
	found := false
	for _, c := range list {
		if c.ID == id {
			found = true
			continue
		}
		next = append(next, c)
	}
	if !found {
		return fmt.Errorf("未找到指定的集群配置")
	}
	return saveClusterConfigsLocked(next)
}

func newClusterHTTPClient(skipTLS bool, timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if skipTLS {
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		} else {
			tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		}
		tr.TLSClientConfig.InsecureSkipVerify = true
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}

func fetchRemoteClusterJSON(ctx context.Context, client *http.Client, cfg ClusterConfig, apiPath string, out any) (int, error) {
	target := strings.TrimRight(cfg.Endpoint, "/") + apiPath
	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		return 0, err
	}
	if tok := strings.TrimSpace(cfg.Token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &errObj)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			msg := strings.TrimSpace(errObj.Error)
			if msg == "" {
				msg = "访问令牌无效或被拒绝"
			}
			return resp.StatusCode, fmt.Errorf("远端认证失败（HTTP %d）：%s", resp.StatusCode, msg)
		}
		if errObj.Error != "" {
			return resp.StatusCode, fmt.Errorf("HTTP %d：%s", resp.StatusCode, errObj.Error)
		}
		return resp.StatusCode, fmt.Errorf("HTTP %d %s", resp.StatusCode, resp.Status)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return resp.StatusCode, fmt.Errorf("解析远端响应失败：%v", err)
		}
	}
	return resp.StatusCode, nil
}

type remoteInfoPayload struct {
	Version string  `json:"version"`
	HubOnly bool    `json:"hub_only"`
	System  Section `json:"system"`
}

func extractHostOSFromSystem(sys Section) (string, string) {
	var host, osName string
	for _, r := range sys.Rows {
		switch r["项目"] {
		case "主机名":
			if host == "" {
				host = r["值"]
			}
		case "操作系统":
			if osName == "" {
				osName = r["值"]
			}
		}
	}
	return host, osName
}

func countReportSeverities(rep Report) (high int, warn int, total int) {
	total = len(rep.Findings)
	for _, f := range rep.Findings {
		switch strings.TrimSpace(f.Level) {
		case "高风险", "严重":
			high++
		case "警告":
			warn++
		}
	}
	return high, warn, total
}

func testClusterConnection(ctx context.Context, in ClusterConfig) ClusterTestResult {
	cfg := in
	if cfg.ID != "" {
		if saved, ok := findClusterConfig(cfg.ID); ok {
			if strings.TrimSpace(cfg.Endpoint) == "" {
				cfg.Endpoint = saved.Endpoint
			}
			if strings.TrimSpace(cfg.Name) == "" {
				cfg.Name = saved.Name
			}
			if !cfg.ClearToken && strings.TrimSpace(cfg.Token) == "" {
				cfg.Token = saved.Token
			}
		}
	}
	res := ClusterTestResult{
		ID:       cfg.ID,
		Name:     cfg.Name,
		Endpoint: strings.TrimSpace(cfg.Endpoint),
	}
	normEp, err := normalizeAndValidateClusterEndpoint(cfg.Endpoint)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	cfg.Endpoint = normEp
	res.Endpoint = normEp

	tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	client := newClusterHTTPClient(cfg.SkipTLSVerify, 8*time.Second)
	start := time.Now()
	var infoPay remoteInfoPayload
	_, err = fetchRemoteClusterJSON(tCtx, client, cfg, "/api/info", &infoPay)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	host, osName := extractHostOSFromSystem(infoPay.System)
	res.OK = true
	res.Version = infoPay.Version
	res.HubOnly = infoPay.HubOnly
	res.Host = host
	res.OS = osName
	return res
}

func collectClusterSummaries(ctx context.Context, isHubOnly bool) []ClusterSummaryItem {
	cfgs := loadClusterConfigs()
	out := make([]ClusterSummaryItem, 0, len(cfgs)+1)

	if !isHubOnly {
		sys := systemInfo()
		host, osName := extractHostOSFromSystem(sys)
		localItem := ClusterSummaryItem{
			ID:      "",
			Name:    "本机集群",
			EnvTag:  "本机",
			IsLocal: true,
			Enabled: true,
			Online:  true,
			Version: version,
			Host:    host,
			OS:      osName,
		}
		if rep, err := getReport("latest"); err == nil {
			high, warn, total := countReportSeverities(rep)
			localItem.ReportID = rep.ID
			localItem.ReportTime = rep.Time
			localItem.Duration = rep.Duration
			localItem.HighCount = high
			localItem.WarnCount = warn
			localItem.TotalFindings = total
		}
		out = append(out, localItem)
	}

	remoteResults := make([]ClusterSummaryItem, len(cfgs))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, cfg := range cfgs {
		remoteResults[i] = ClusterSummaryItem{
			ID:       cfg.ID,
			Name:     cfg.Name,
			EnvTag:   cfg.EnvTag,
			Endpoint: cfg.Endpoint,
			Enabled:  cfg.Enabled,
		}
		if !cfg.Enabled {
			remoteResults[i].Error = "已禁用采集与代理"
			continue
		}
		wg.Add(1)
		go func(idx int, c ClusterConfig) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			rCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			client := newClusterHTTPClient(c.SkipTLSVerify, 8*time.Second)
			start := time.Now()
			var infoPay remoteInfoPayload
			_, err := fetchRemoteClusterJSON(rCtx, client, c, "/api/info", &infoPay)
			remoteResults[idx].LatencyMS = time.Since(start).Milliseconds()
			if err != nil {
				remoteResults[idx].Error = err.Error()
				return
			}
			host, osName := extractHostOSFromSystem(infoPay.System)
			remoteResults[idx].Online = true
			remoteResults[idx].Version = infoPay.Version
			remoteResults[idx].Host = host
			remoteResults[idx].OS = osName

			var rep Report
			code, err := fetchRemoteClusterJSON(rCtx, client, c, "/api/report?id=latest", &rep)
			if err == nil {
				high, warn, total := countReportSeverities(rep)
				remoteResults[idx].ReportID = rep.ID
				remoteResults[idx].ReportTime = rep.Time
				remoteResults[idx].Duration = rep.Duration
				remoteResults[idx].HighCount = high
				remoteResults[idx].WarnCount = warn
				remoteResults[idx].TotalFindings = total
			} else if code != http.StatusNotFound {
				remoteResults[idx].Error = err.Error()
			}
		}(i, cfg)
	}
	wg.Wait()
	out = append(out, remoteResults...)
	return out
}

func parseClusterProxyPath(urlPath string) (clusterID string, subPath string, ok bool) {
	const prefix = "/api/cluster-proxy/"
	if !strings.HasPrefix(urlPath, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(urlPath, prefix)
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return "", "", false
	}
	idRaw := rest[:slash]
	subPath = rest[slash:]
	decoded, err := url.PathUnescape(idRaw)
	if err != nil || strings.TrimSpace(decoded) == "" {
		return "", "", false
	}
	if !strings.HasPrefix(subPath, "/api/") || strings.Contains(subPath, "..") {
		return "", "", false
	}
	if subPath == "/api/clusters" || strings.HasPrefix(subPath, "/api/clusters/") || strings.HasPrefix(subPath, "/api/cluster-proxy") {
		return "", "", false
	}
	return decoded, subPath, true
}

func serveClusterProxy(w http.ResponseWriter, r *http.Request, clusterID, subPath string) {
	if r.Method != "GET" && r.Method != "POST" && r.Method != "DELETE" {
		w.Header().Set("Allow", "GET, POST, DELETE")
		fail(w, 405, "集群代理仅支持 GET / POST / DELETE")
		return
	}
	cfg, ok := findClusterConfig(clusterID)
	if !ok {
		fail(w, 404, "目标集群不存在或已被删除")
		return
	}
	if !cfg.Enabled {
		fail(w, 403, "该集群已禁用代理访问")
		return
	}
	normEp, err := normalizeAndValidateClusterEndpoint(cfg.Endpoint)
	if err != nil {
		fail(w, 400, "集群地址配置无效："+err.Error())
		return
	}
	target := strings.TrimRight(normEp, "/") + subPath
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	var bodyReader io.Reader
	if r.Body != nil && (r.Method == "POST" || r.Method == "PUT") {
		bodyReader = http.MaxBytesReader(w, r.Body, 4<<20)
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, bodyReader)
	if err != nil {
		fail(w, 502, "构造上游代理请求失败："+err.Error())
		return
	}
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	}
	if tok := strings.TrimSpace(cfg.Token); tok != "" {
		upReq.Header.Set("Authorization", "Bearer "+tok)
	}

	client := newClusterHTTPClient(cfg.SkipTLSVerify, 200*time.Second)
	resp, err := client.Do(upReq)
	if err != nil {
		fail(w, 502, "请求目标集群失败："+err.Error())
		return
	}
	defer resp.Body.Close()

	// Do not propagate upstream 401/403 directly so browser does not treat it as Hub token expiration.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		fail(w, 502, fmt.Sprintf("目标集群「%s」认证失败（HTTP %d），请在「多集群总览」检查该集群的访问令牌", cfg.Name, resp.StatusCode))
		return
	}

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); cd != "" {
		w.Header().Set("Content-Disposition", cd)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
