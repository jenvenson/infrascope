package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type AlertThresholds struct {
	DiskUsedWarn       float64 `json:"disk_used_warn"`
	InodeWarn          int     `json:"inode_warn"`
	InodeCrit          int     `json:"inode_crit"`
	ConntrackWarn      float64 `json:"conntrack_warn"`
	ConntrackCrit      float64 `json:"conntrack_crit"`
	FileNRWarn         float64 `json:"filenr_warn"`
	FileNRCrit         float64 `json:"filenr_crit"`
	GPUTempWarn        float64 `json:"gpu_temp_warn"`
	SwitchCPUWarn      int     `json:"switch_cpu_warn"`
	SwitchMemFreeWarn  float64 `json:"switch_mem_free_warn"`
	OpticsRxWarn       float64 `json:"optics_rx_warn"`
	OpticsRxCrit       float64 `json:"optics_rx_crit"`
	OpticsTempWarn     float64 `json:"optics_temp_warn"`
	OpticsTempCrit     float64 `json:"optics_temp_crit"`
	DiskLatencySpikeMs float64 `json:"disk_latency_spike_ms"`
	DiskOutlierRatio   float64 `json:"disk_outlier_ratio"`
}

func defaultAlertThresholds() AlertThresholds {
	return AlertThresholds{
		DiskUsedWarn:       90,
		InodeWarn:          85,
		InodeCrit:          95,
		ConntrackWarn:      80,
		ConntrackCrit:      90,
		FileNRWarn:         80,
		FileNRCrit:         90,
		GPUTempWarn:        85,
		SwitchCPUWarn:      80,
		SwitchMemFreeWarn:  15,
		OpticsRxWarn:       -15,
		OpticsRxCrit:       -18,
		OpticsTempWarn:     65,
		OpticsTempCrit:     75,
		DiskLatencySpikeMs: 50,
		DiskOutlierRatio:   3.0,
	}
}

func normalizeAlertThresholds(t AlertThresholds) AlertThresholds {
	d := defaultAlertThresholds()
	if t.DiskUsedWarn <= 0 || t.DiskUsedWarn > 100 {
		t.DiskUsedWarn = d.DiskUsedWarn
	}
	if t.InodeWarn <= 0 || t.InodeWarn > 100 {
		t.InodeWarn = d.InodeWarn
	}
	if t.InodeCrit <= 0 || t.InodeCrit > 100 {
		t.InodeCrit = d.InodeCrit
	}
	if t.InodeCrit < t.InodeWarn {
		t.InodeCrit = t.InodeWarn
	}
	if t.ConntrackWarn <= 0 || t.ConntrackWarn > 100 {
		t.ConntrackWarn = d.ConntrackWarn
	}
	if t.ConntrackCrit <= 0 || t.ConntrackCrit > 100 {
		t.ConntrackCrit = d.ConntrackCrit
	}
	if t.ConntrackCrit < t.ConntrackWarn {
		t.ConntrackCrit = t.ConntrackWarn
	}
	if t.FileNRWarn <= 0 || t.FileNRWarn > 100 {
		t.FileNRWarn = d.FileNRWarn
	}
	if t.FileNRCrit <= 0 || t.FileNRCrit > 100 {
		t.FileNRCrit = d.FileNRCrit
	}
	if t.FileNRCrit < t.FileNRWarn {
		t.FileNRCrit = t.FileNRWarn
	}
	if t.GPUTempWarn <= 0 || t.GPUTempWarn > 130 {
		t.GPUTempWarn = d.GPUTempWarn
	}
	if t.SwitchCPUWarn <= 0 || t.SwitchCPUWarn > 100 {
		t.SwitchCPUWarn = d.SwitchCPUWarn
	}
	if t.SwitchMemFreeWarn <= 0 || t.SwitchMemFreeWarn >= 100 {
		t.SwitchMemFreeWarn = d.SwitchMemFreeWarn
	}
	if t.OpticsRxWarn == 0 || t.OpticsRxWarn > 10 {
		t.OpticsRxWarn = d.OpticsRxWarn
	}
	if t.OpticsRxCrit == 0 || t.OpticsRxCrit > 10 {
		t.OpticsRxCrit = d.OpticsRxCrit
	}
	if t.OpticsRxCrit > t.OpticsRxWarn {
		t.OpticsRxCrit = t.OpticsRxWarn
	}
	if t.OpticsTempWarn <= 0 || t.OpticsTempWarn > 120 {
		t.OpticsTempWarn = d.OpticsTempWarn
	}
	if t.OpticsTempCrit <= 0 || t.OpticsTempCrit > 120 {
		t.OpticsTempCrit = d.OpticsTempCrit
	}
	if t.OpticsTempCrit < t.OpticsTempWarn {
		t.OpticsTempCrit = t.OpticsTempWarn
	}
	if t.DiskLatencySpikeMs <= 0 || t.DiskLatencySpikeMs > 5000 {
		t.DiskLatencySpikeMs = d.DiskLatencySpikeMs
	}
	if t.DiskOutlierRatio <= 1.0 || t.DiskOutlierRatio > 50 {
		t.DiskOutlierRatio = d.DiskOutlierRatio
	}
	return t
}

var (
	threshMu         sync.RWMutex
	threshCacheHome  string
	threshCacheValid bool
	threshCacheVal   AlertThresholds
)

func thresholdsPath() string {
	return filepath.Join(home, "config", "thresholds.json")
}

func invalidateThresholdsCache() {
	threshMu.Lock()
	threshCacheValid = false
	threshCacheHome = ""
	threshMu.Unlock()
}

func loadAlertThresholds() AlertThresholds {
	if strings.TrimSpace(home) == "" {
		return defaultAlertThresholds()
	}
	threshMu.RLock()
	if threshCacheValid && threshCacheHome == home {
		v := threshCacheVal
		threshMu.RUnlock()
		return v
	}
	threshMu.RUnlock()

	threshMu.Lock()
	defer threshMu.Unlock()
	if threshCacheValid && threshCacheHome == home {
		return threshCacheVal
	}
	v := defaultAlertThresholds()
	if b, err := os.ReadFile(thresholdsPath()); err == nil {
		_ = json.Unmarshal(b, &v)
	}
	v = normalizeAlertThresholds(v)
	threshCacheVal = v
	threshCacheHome = home
	threshCacheValid = true
	return v
}

func atomicWriteFile0600(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cfg-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

func saveAlertThresholds(t AlertThresholds) (AlertThresholds, error) {
	if strings.TrimSpace(home) == "" {
		return AlertThresholds{}, fmt.Errorf("未初始化数据目录")
	}
	t = normalizeAlertThresholds(t)
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return AlertThresholds{}, err
	}
	threshMu.Lock()
	defer threshMu.Unlock()
	if err := atomicWriteFile0600(thresholdsPath(), b); err != nil {
		return AlertThresholds{}, err
	}
	threshCacheVal = t
	threshCacheHome = home
	threshCacheValid = true
	return t, nil
}

type ClusterCustomNode struct {
	Name    string `json:"name"`
	Host    string `json:"host"`
	Role    string `json:"role,omitempty"`
	SSHUser string `json:"ssh_user,omitempty"`
	SSHPort int    `json:"ssh_port,omitempty"`
}

type EnvironmentConfig struct {
	KeyDiskMounts     []string            `json:"key_disk_mounts,omitempty"`
	ClusterSSHUser    string              `json:"cluster_ssh_user,omitempty"`
	ClusterSSHPort    int                 `json:"cluster_ssh_port,omitempty"`
	ClusterSSHKeyPath string              `json:"cluster_ssh_key_path,omitempty"`
	ClusterPreferCIDR string              `json:"cluster_prefer_cidr,omitempty"`
	IncludeEtcHosts   *bool               `json:"include_etc_hosts,omitempty"`
	CustomNodes       []ClusterCustomNode `json:"custom_nodes,omitempty"`
	GatewayControlIPs []string            `json:"gateway_control_ips,omitempty"`
	GatewaySSHPort    int                 `json:"gateway_ssh_port,omitempty"`
}

var (
	envCfgMu         sync.RWMutex
	envCfgCacheHome  string
	envCfgCacheValid bool
	envCfgCacheVal   EnvironmentConfig
)

func boolPtr(v bool) *bool { return &v }

func (e EnvironmentConfig) includeEtcHostsEnabled() bool {
	return e.IncludeEtcHosts == nil || *e.IncludeEtcHosts
}

func defaultEnvironmentConfig() EnvironmentConfig {
	return EnvironmentConfig{
		ClusterSSHUser:  "root",
		ClusterSSHPort:  22,
		IncludeEtcHosts: boolPtr(true),
		GatewaySSHPort:  2222,
	}
}

func hasUnsafeShellOrCtrl(s string, disallowSpace bool) bool {
	if strings.ContainsAny(s, "\r\n\x00") {
		return true
	}
	if disallowSpace && strings.ContainsAny(s, " \t") {
		return true
	}
	return false
}

func matchPreferIP(ip, prefer string) bool {
	ip = strings.TrimSpace(ip)
	prefer = strings.TrimSpace(prefer)
	if ip == "" || prefer == "" {
		return false
	}
	if strings.Contains(prefer, "/") {
		parsed := net.ParseIP(ip)
		_, ipNet, err := net.ParseCIDR(prefer)
		return err == nil && parsed != nil && ipNet.Contains(parsed)
	}
	return strings.HasPrefix(ip, prefer)
}

func normalizeEnvironmentConfig(c EnvironmentConfig) EnvironmentConfig {
	d := defaultEnvironmentConfig()
	if c.IncludeEtcHosts == nil {
		c.IncludeEtcHosts = boolPtr(true)
	} else {
		c.IncludeEtcHosts = boolPtr(*c.IncludeEtcHosts)
	}

	c.ClusterSSHUser = strings.TrimSpace(c.ClusterSSHUser)
	if c.ClusterSSHUser == "" || hasUnsafeShellOrCtrl(c.ClusterSSHUser, true) || strings.HasPrefix(c.ClusterSSHUser, "-") {
		c.ClusterSSHUser = d.ClusterSSHUser
	}
	if c.ClusterSSHPort <= 0 || c.ClusterSSHPort > 65535 {
		c.ClusterSSHPort = d.ClusterSSHPort
	}
	c.ClusterSSHKeyPath = strings.TrimSpace(c.ClusterSSHKeyPath)
	if hasUnsafeShellOrCtrl(c.ClusterSSHKeyPath, false) || strings.HasPrefix(c.ClusterSSHKeyPath, "-") {
		c.ClusterSSHKeyPath = ""
	}
	c.ClusterPreferCIDR = strings.TrimSpace(c.ClusterPreferCIDR)
	if hasUnsafeShellOrCtrl(c.ClusterPreferCIDR, true) {
		c.ClusterPreferCIDR = ""
	} else if strings.Contains(c.ClusterPreferCIDR, "/") {
		if _, _, err := net.ParseCIDR(c.ClusterPreferCIDR); err != nil {
			c.ClusterPreferCIDR = ""
		}
	}

	seenMounts := map[string]bool{}
	var cleanMounts []string
	for _, mp := range c.KeyDiskMounts {
		mp = strings.TrimSpace(mp)
		if mp == "" || hasUnsafeShellOrCtrl(mp, false) || !strings.HasPrefix(mp, "/") {
			continue
		}
		mp = path.Clean(mp)
		if !seenMounts[mp] {
			seenMounts[mp] = true
			cleanMounts = append(cleanMounts, mp)
			if len(cleanMounts) >= 6 {
				break
			}
		}
	}
	c.KeyDiskMounts = cleanMounts

	seenHosts := map[string]bool{}
	var cleanNodes []ClusterCustomNode
	for _, nd := range c.CustomNodes {
		nd.Host = strings.TrimSpace(nd.Host)
		nd.Name = strings.TrimSpace(nd.Name)
		nd.Role = strings.TrimSpace(nd.Role)
		nd.SSHUser = strings.TrimSpace(nd.SSHUser)
		if nd.Host == "" || hasUnsafeShellOrCtrl(nd.Host, true) || strings.HasPrefix(nd.Host, "-") {
			continue
		}
		if seenHosts[nd.Host] {
			continue
		}
		seenHosts[nd.Host] = true
		if nd.Name == "" || hasUnsafeShellOrCtrl(nd.Name, false) {
			nd.Name = nd.Host
		}
		if nd.Role == "" {
			nd.Role = classifyClusterNodeRole(nd.Name)
		}
		if hasUnsafeShellOrCtrl(nd.SSHUser, true) || strings.HasPrefix(nd.SSHUser, "-") {
			nd.SSHUser = ""
		}
		if nd.SSHPort < 0 || nd.SSHPort > 65535 {
			nd.SSHPort = 0
		}
		cleanNodes = append(cleanNodes, nd)
	}
	c.CustomNodes = cleanNodes

	seenGW := map[string]bool{}
	var cleanGW []string
	for _, ip := range c.GatewayControlIPs {
		ip = strings.TrimSpace(ip)
		if net.ParseIP(ip) == nil || seenGW[ip] {
			continue
		}
		seenGW[ip] = true
		cleanGW = append(cleanGW, ip)
	}
	c.GatewayControlIPs = cleanGW
	if c.GatewaySSHPort <= 0 || c.GatewaySSHPort > 65535 {
		c.GatewaySSHPort = d.GatewaySSHPort
	}
	return c
}

func validateEnvironmentConfigInput(c EnvironmentConfig) error {
	u := strings.TrimSpace(c.ClusterSSHUser)
	if u != "" && (hasUnsafeShellOrCtrl(u, true) || strings.HasPrefix(u, "-")) {
		return fmt.Errorf("无效的集群 SSH 用户名 %q", u)
	}
	if kp := strings.TrimSpace(c.ClusterSSHKeyPath); kp != "" && (hasUnsafeShellOrCtrl(kp, false) || strings.HasPrefix(kp, "-")) {
		return fmt.Errorf("无效的 SSH 私钥路径 %q", kp)
	}
	if pref := strings.TrimSpace(c.ClusterPreferCIDR); pref != "" {
		if hasUnsafeShellOrCtrl(pref, true) {
			return fmt.Errorf("无效的管理网段或前缀 %q", pref)
		}
		if strings.Contains(pref, "/") {
			if _, _, err := net.ParseCIDR(pref); err != nil {
				return fmt.Errorf("无效的 CIDR 网段 %q", pref)
			}
		}
	}
	for _, nd := range c.CustomNodes {
		h := strings.TrimSpace(nd.Host)
		if h == "" {
			continue
		}
		if hasUnsafeShellOrCtrl(h, true) || strings.HasPrefix(h, "-") {
			return fmt.Errorf("无效的自定义节点地址 %q", h)
		}
		su := strings.TrimSpace(nd.SSHUser)
		if su != "" && (hasUnsafeShellOrCtrl(su, true) || strings.HasPrefix(su, "-")) {
			return fmt.Errorf("无效的节点 SSH 用户名 %q", su)
		}
	}
	for _, ip := range c.GatewayControlIPs {
		ip = strings.TrimSpace(ip)
		if ip != "" && net.ParseIP(ip) == nil {
			return fmt.Errorf("无效的虚拟网关控制 IP %q", ip)
		}
	}
	return nil
}

func environmentConfigPath() string {
	return filepath.Join(home, "config", "environment.json")
}

func invalidateEnvironmentCache() {
	envCfgMu.Lock()
	envCfgCacheValid = false
	envCfgCacheHome = ""
	envCfgMu.Unlock()
}

func loadEnvironmentConfig() EnvironmentConfig {
	if strings.TrimSpace(home) == "" {
		return defaultEnvironmentConfig()
	}
	envCfgMu.RLock()
	if envCfgCacheValid && envCfgCacheHome == home {
		v := envCfgCacheVal
		envCfgMu.RUnlock()
		return v
	}
	envCfgMu.RUnlock()

	envCfgMu.Lock()
	defer envCfgMu.Unlock()
	if envCfgCacheValid && envCfgCacheHome == home {
		return envCfgCacheVal
	}
	v := defaultEnvironmentConfig()
	if b, err := os.ReadFile(environmentConfigPath()); err == nil {
		_ = json.Unmarshal(b, &v)
	}
	v = normalizeEnvironmentConfig(v)
	envCfgCacheVal = v
	envCfgCacheHome = home
	envCfgCacheValid = true
	return v
}

func saveEnvironmentConfig(in EnvironmentConfig) (EnvironmentConfig, error) {
	if strings.TrimSpace(home) == "" {
		return EnvironmentConfig{}, fmt.Errorf("未初始化数据目录")
	}
	if err := validateEnvironmentConfigInput(in); err != nil {
		return EnvironmentConfig{}, err
	}
	in = normalizeEnvironmentConfig(in)
	b, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		return EnvironmentConfig{}, err
	}
	envCfgMu.Lock()
	defer envCfgMu.Unlock()
	if err := atomicWriteFile0600(environmentConfigPath(), b); err != nil {
		return EnvironmentConfig{}, err
	}
	envCfgCacheVal = in
	envCfgCacheHome = home
	envCfgCacheValid = true
	return in, nil
}

type WebhookChannelConfig struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Enabled            bool   `json:"enabled"`
	WebhookType        string `json:"webhook_type"`
	WebhookURL         string `json:"webhook_url,omitempty"`
	ClearWebhook       bool   `json:"clear_webhook,omitempty"`
	WebhookSecret      string `json:"webhook_secret,omitempty"`
	ClearWebhookSecret bool   `json:"clear_webhook_secret,omitempty"`
	MinLevel           string `json:"min_level"`
}

type WebhookChannelPublic struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Enabled             bool   `json:"enabled"`
	WebhookType         string `json:"webhook_type"`
	HasWebhook          bool   `json:"has_webhook"`
	WebhookMasked       string `json:"webhook_masked,omitempty"`
	HasWebhookSecret    bool   `json:"has_webhook_secret"`
	WebhookSecretMasked string `json:"webhook_secret_masked,omitempty"`
	MinLevel            string `json:"min_level"`
}

type MonitorConfig struct {
	Enabled            bool                   `json:"enabled"`
	IntervalMin        int                    `json:"interval_min"`
	WebhookType        string                 `json:"webhook_type"`
	WebhookURL         string                 `json:"webhook_url,omitempty"`
	ClearWebhook       bool                   `json:"clear_webhook,omitempty"`
	WebhookSecret      string                 `json:"webhook_secret,omitempty"`
	ClearWebhookSecret bool                   `json:"clear_webhook_secret,omitempty"`
	NotifyOnChangeOnly bool                   `json:"notify_on_change_only"`
	MinLevel           string                 `json:"min_level"`
	ExtraChannels      []WebhookChannelConfig `json:"extra_channels,omitempty"`
	LastRunAt          string                 `json:"last_run_at,omitempty"`
	LastStatus         string                 `json:"last_status,omitempty"`
	LastAlertAt        string                 `json:"last_alert_at,omitempty"`
	LastError          string                 `json:"last_error,omitempty"`
}

type MonitorConfigPublic struct {
	Enabled             bool                   `json:"enabled"`
	IntervalMin         int                    `json:"interval_min"`
	WebhookType         string                 `json:"webhook_type"`
	HasWebhook          bool                   `json:"has_webhook"`
	WebhookMasked       string                 `json:"webhook_masked,omitempty"`
	HasWebhookSecret    bool                   `json:"has_webhook_secret"`
	WebhookSecretMasked string                 `json:"webhook_secret_masked,omitempty"`
	NotifyOnChangeOnly  bool                   `json:"notify_on_change_only"`
	MinLevel            string                 `json:"min_level"`
	ExtraChannels       []WebhookChannelPublic `json:"extra_channels,omitempty"`
	LastRunAt           string                 `json:"last_run_at,omitempty"`
	LastStatus          string                 `json:"last_status,omitempty"`
	LastAlertAt         string                 `json:"last_alert_at,omitempty"`
	LastError           string                 `json:"last_error,omitempty"`
}

var monitorMu sync.Mutex

func defaultMonitorConfig() MonitorConfig {
	return MonitorConfig{
		Enabled:            false,
		IntervalMin:        60,
		WebhookType:        "generic",
		NotifyOnChangeOnly: true,
		MinLevel:           "警告",
	}
}

func normalizeWebhookType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "dingtalk", "wecom", "feishu", "generic":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "generic"
	}
}

func normalizeMonitorConfig(m MonitorConfig) MonitorConfig {
	if m.IntervalMin < 5 {
		if m.IntervalMin == 0 {
			m.IntervalMin = 60
		} else {
			m.IntervalMin = 5
		}
	}
	if m.IntervalMin > 1440 {
		m.IntervalMin = 1440
	}
	m.WebhookType = normalizeWebhookType(m.WebhookType)
	if m.MinLevel != "高风险" {
		m.MinLevel = "警告"
	}
	m.WebhookURL = strings.TrimSpace(m.WebhookURL)
	m.ClearWebhook = false
	m.WebhookSecret = strings.TrimSpace(m.WebhookSecret)
	m.ClearWebhookSecret = false
	if len(m.ExtraChannels) > 0 {
		norm := make([]WebhookChannelConfig, 0, len(m.ExtraChannels))
		seenID := map[string]bool{}
		for i, ch := range m.ExtraChannels {
			ch.ID = strings.TrimSpace(ch.ID)
			if ch.ID == "" {
				ch.ID = fmt.Sprintf("ch-%d", i+1)
			}
			for seenID[ch.ID] {
				ch.ID = fmt.Sprintf("%s-%d", ch.ID, i+1)
			}
			seenID[ch.ID] = true
			ch.Name = strings.TrimSpace(ch.Name)
			if ch.Name == "" {
				ch.Name = fmt.Sprintf("分流通道 %d", len(norm)+1)
			}
			ch.WebhookType = normalizeWebhookType(ch.WebhookType)
			if ch.MinLevel != "高风险" {
				ch.MinLevel = "警告"
			}
			ch.WebhookURL = strings.TrimSpace(ch.WebhookURL)
			ch.WebhookSecret = strings.TrimSpace(ch.WebhookSecret)
			ch.ClearWebhook = false
			ch.ClearWebhookSecret = false
			norm = append(norm, ch)
		}
		m.ExtraChannels = norm
	}
	return m
}

func monitorConfigPath() string {
	return filepath.Join(home, "data", "monitor.json")
}

func maskWebhookURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		if len(raw) <= 8 {
			return "****"
		}
		return raw[:4] + "****" + raw[len(raw)-4:]
	}
	p := u.Path
	if len(p) > 16 {
		p = p[:8] + "****" + p[len(p)-4:]
	}
	res := u.Scheme + "://" + u.Host + p
	if u.RawQuery != "" {
		res += "?***"
	}
	return res
}

func maskWebhookSecret(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if len(raw) <= 8 {
		return "****"
	}
	return raw[:4] + "****" + raw[len(raw)-4:]
}

func toMonitorConfigPublic(m MonitorConfig) MonitorConfigPublic {
	m = normalizeMonitorConfig(m)
	extras := make([]WebhookChannelPublic, 0, len(m.ExtraChannels))
	for _, ch := range m.ExtraChannels {
		extras = append(extras, WebhookChannelPublic{
			ID:                  ch.ID,
			Name:                ch.Name,
			Enabled:             ch.Enabled,
			WebhookType:         ch.WebhookType,
			HasWebhook:          ch.WebhookURL != "",
			WebhookMasked:       maskWebhookURL(ch.WebhookURL),
			HasWebhookSecret:    ch.WebhookSecret != "",
			WebhookSecretMasked: maskWebhookSecret(ch.WebhookSecret),
			MinLevel:            ch.MinLevel,
		})
	}
	return MonitorConfigPublic{
		Enabled:             m.Enabled,
		IntervalMin:         m.IntervalMin,
		WebhookType:         m.WebhookType,
		HasWebhook:          m.WebhookURL != "",
		WebhookMasked:       maskWebhookURL(m.WebhookURL),
		HasWebhookSecret:    m.WebhookSecret != "",
		WebhookSecretMasked: maskWebhookSecret(m.WebhookSecret),
		NotifyOnChangeOnly:  m.NotifyOnChangeOnly,
		MinLevel:            m.MinLevel,
		ExtraChannels:       extras,
		LastRunAt:           m.LastRunAt,
		LastStatus:          m.LastStatus,
		LastAlertAt:         m.LastAlertAt,
		LastError:           m.LastError,
	}
}

func loadMonitorConfigLocked() MonitorConfig {
	m := defaultMonitorConfig()
	if strings.TrimSpace(home) == "" {
		return m
	}
	if b, err := os.ReadFile(monitorConfigPath()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return normalizeMonitorConfig(m)
}

func loadMonitorConfig() MonitorConfig {
	monitorMu.Lock()
	defer monitorMu.Unlock()
	return loadMonitorConfigLocked()
}

func saveMonitorConfig(in MonitorConfig) (MonitorConfig, error) {
	if strings.TrimSpace(home) == "" {
		return MonitorConfig{}, fmt.Errorf("未初始化数据目录")
	}
	monitorMu.Lock()
	defer monitorMu.Unlock()
	prev := loadMonitorConfigLocked()
	next := in
	if in.ClearWebhook {
		next.WebhookURL = ""
	} else if strings.TrimSpace(in.WebhookURL) == "" {
		next.WebhookURL = prev.WebhookURL
	}
	if in.ClearWebhookSecret || in.ClearWebhook {
		next.WebhookSecret = ""
	} else if strings.TrimSpace(in.WebhookSecret) == "" {
		next.WebhookSecret = prev.WebhookSecret
	}
	if strings.TrimSpace(next.WebhookURL) != "" {
		u, err := url.Parse(strings.TrimSpace(next.WebhookURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return MonitorConfig{}, fmt.Errorf("Webhook URL 须为合法的 http/https 地址")
		}
	}
	prevExtraByID := map[string]WebhookChannelConfig{}
	for _, pch := range prev.ExtraChannels {
		prevExtraByID[pch.ID] = pch
	}
	if len(in.ExtraChannels) > 0 {
		merged := make([]WebhookChannelConfig, 0, len(in.ExtraChannels))
		for i, ch := range in.ExtraChannels {
			oldCh, hasOld := prevExtraByID[ch.ID]
			if ch.ClearWebhook {
				ch.WebhookURL = ""
			} else if strings.TrimSpace(ch.WebhookURL) == "" && hasOld {
				ch.WebhookURL = oldCh.WebhookURL
			}
			if ch.ClearWebhookSecret || ch.ClearWebhook {
				ch.WebhookSecret = ""
			} else if strings.TrimSpace(ch.WebhookSecret) == "" && hasOld {
				ch.WebhookSecret = oldCh.WebhookSecret
			}
			if strings.TrimSpace(ch.WebhookURL) != "" {
				u, err := url.Parse(strings.TrimSpace(ch.WebhookURL))
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					label := ch.Name
					if label == "" {
						label = fmt.Sprintf("#%d", i+1)
					}
					return MonitorConfig{}, fmt.Errorf("分流通道 %s Webhook URL 须为合法的 http/https 地址", label)
				}
			}
			merged = append(merged, ch)
		}
		next.ExtraChannels = merged
	}
	// Preserve runtime status timestamps unless explicitly updated internally.
	next.LastRunAt = prev.LastRunAt
	next.LastStatus = prev.LastStatus
	next.LastAlertAt = prev.LastAlertAt
	next.LastError = prev.LastError
	next = normalizeMonitorConfig(next)

	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return MonitorConfig{}, err
	}
	if err := atomicWriteFile0600(monitorConfigPath(), b); err != nil {
		return MonitorConfig{}, err
	}
	return next, nil
}

func updateMonitorRuntimeState(lastRunAt, lastStatus, lastAlertAt, lastError string) {
	if strings.TrimSpace(home) == "" {
		return
	}
	monitorMu.Lock()
	defer monitorMu.Unlock()
	cur := loadMonitorConfigLocked()
	if lastRunAt != "" {
		cur.LastRunAt = lastRunAt
	}
	cur.LastStatus = lastStatus
	if lastAlertAt != "" {
		cur.LastAlertAt = lastAlertAt
	}
	cur.LastError = lastError
	if b, err := json.MarshalIndent(cur, "", "  "); err == nil {
		_ = atomicWriteFile0600(monitorConfigPath(), b)
	}
}

func buildWebhookPayload(webhookType, title, markdownBody string, meta map[string]any) []byte {
	wt := strings.ToLower(strings.TrimSpace(webhookType))
	var payload any
	switch wt {
	case "dingtalk":
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"title": title,
				"text":  "### " + title + "\n\n" + markdownBody,
			},
		}
	case "wecom":
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"content": "### " + title + "\n" + markdownBody,
			},
		}
	case "feishu":
		payload = map[string]any{
			"msgtype": "text",
			"content": map[string]string{
				"text": title + "\n\n" + markdownBody,
			},
		}
	default:
		out := map[string]any{
			"source":  "InfraScope",
			"title":   title,
			"message": markdownBody,
			"time":    formatRFC3339CST(time.Now()),
		}
		for k, v := range meta {
			out[k] = v
		}
		payload = out
	}
	b, _ := json.Marshal(payload)
	return b
}

func signDingTalkWebhookURL(u *url.URL, secret string, tsMilli int64) string {
	clone := *u
	strToSign := fmt.Sprintf("%d\n%s", tsMilli, secret)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strToSign))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	q := clone.Query()
	q.Set("timestamp", strconv.FormatInt(tsMilli, 10))
	q.Set("sign", sign)
	clone.RawQuery = q.Encode()
	return clone.String()
}

func computeFeishuSign(secret string, tsSec int64) string {
	strToSign := fmt.Sprintf("%d\n%s", tsSec, secret)
	mac := hmac.New(sha256.New, []byte(strToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func buildWebhookPayloadSigned(webhookType, webhookSecret, title, markdownBody string, meta map[string]any, now time.Time) []byte {
	wt := strings.ToLower(strings.TrimSpace(webhookType))
	if wt == "feishu" {
		out := map[string]any{
			"msg_type": "text",
			"msgtype":  "text",
			"content": map[string]string{
				"text": title + "\n\n" + markdownBody,
			},
		}
		if sec := strings.TrimSpace(webhookSecret); sec != "" {
			tsSec := now.Unix()
			out["timestamp"] = strconv.FormatInt(tsSec, 10)
			out["sign"] = computeFeishuSign(sec, tsSec)
		}
		b, _ := json.Marshal(out)
		return b
	}
	return buildWebhookPayload(webhookType, title, markdownBody, meta)
}

func sendWebhook(ctx context.Context, webhookType, webhookURL, title, markdownBody string, meta map[string]any) error {
	return sendWebhookSigned(ctx, webhookType, webhookURL, "", title, markdownBody, meta)
}

func sendWebhookSigned(ctx context.Context, webhookType, webhookURL, webhookSecret, title, markdownBody string, meta map[string]any) error {
	u, err := url.Parse(strings.TrimSpace(webhookURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("Webhook URL 无效")
	}
	now := time.Now()
	wt := strings.ToLower(strings.TrimSpace(webhookType))
	sec := strings.TrimSpace(webhookSecret)
	targetURL := u.String()
	if wt == "dingtalk" && sec != "" {
		targetURL = signDingTalkWebhookURL(u, sec, now.UnixMilli())
	}
	body := buildWebhookPayloadSigned(webhookType, sec, title, markdownBody, meta, now)
	subCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(subCtx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Webhook 返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if len(bytes.TrimSpace(respBytes)) > 0 {
		var apiResp struct {
			ErrCode       int    `json:"errcode"`
			ErrMsg        string `json:"errmsg"`
			Code          int    `json:"code"`
			Msg           string `json:"msg"`
			StatusCode    int    `json:"StatusCode"`
			StatusMessage string `json:"StatusMessage"`
		}
		if json.Unmarshal(respBytes, &apiResp) == nil {
			if apiResp.ErrCode != 0 {
				return fmt.Errorf("Webhook 接口返回错误 (%d): %s", apiResp.ErrCode, strings.TrimSpace(apiResp.ErrMsg))
			}
			if apiResp.Code != 0 {
				return fmt.Errorf("Webhook 接口返回错误 (%d): %s", apiResp.Code, strings.TrimSpace(apiResp.Msg))
			}
			if apiResp.StatusCode != 0 {
				return fmt.Errorf("Webhook 接口返回错误 (%d): %s", apiResp.StatusCode, strings.TrimSpace(apiResp.StatusMessage))
			}
		}
	}
	return nil
}

func findingMatchesMinLevel(level, minLevel string) bool {
	if minLevel == "高风险" {
		return level == "高风险" || level == "严重"
	}
	return level == "高风险" || level == "严重" || level == "警告" || level == "异常"
}

func filterFindingsByLevel(list []Finding, minLevel string) []Finding {
	var out []Finding
	for _, f := range list {
		if findingMatchesMinLevel(f.Level, minLevel) {
			out = append(out, f)
		}
	}
	return out
}

type webhookDispatchTarget struct {
	Name   string
	Type   string
	URL    string
	Secret string
	MinLvl string
}

func runScheduledAuditOnce(ctx context.Context) {
	cfg := loadMonitorConfig()
	if !cfg.Enabled {
		return
	}
	if !gate.TryLock() {
		return
	}
	defer gate.Unlock()

	prev, prevErr := getReport("latest")
	auditCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	rep := audit(auditCtx)
	if err := saveReport(rep); err != nil {
		updateMonitorRuntimeState(formatRFC3339CST(time.Now()), "保存失败", "", err.Error())
		return
	}

	now := time.Now()
	nowStr := formatRFC3339CST(now)
	silences := activeAlertSilences(now)
	activeAll, silencedAll := splitFindingsBySilences(rep.Findings, silences, now)
	statusText := fmt.Sprintf("完成 (%d 项提示)", len(activeAll))
	if len(silencedAll) > 0 {
		statusText = fmt.Sprintf("完成 (%d 项提示 · %d 项已静音)", len(activeAll), len(silencedAll))
	}

	var targets []webhookDispatchTarget
	if cfg.WebhookURL != "" {
		targets = append(targets, webhookDispatchTarget{
			Name:   "默认主通道",
			Type:   cfg.WebhookType,
			URL:    cfg.WebhookURL,
			Secret: cfg.WebhookSecret,
			MinLvl: cfg.MinLevel,
		})
	}
	for _, ch := range cfg.ExtraChannels {
		if ch.Enabled && ch.WebhookURL != "" {
			targets = append(targets, webhookDispatchTarget{
				Name:   ch.Name,
				Type:   ch.WebhookType,
				URL:    ch.WebhookURL,
				Secret: ch.WebhookSecret,
				MinLvl: ch.MinLevel,
			})
		}
	}
	if len(targets) == 0 {
		updateMonitorRuntimeState(nowStr, statusText, "", "")
		return
	}

	var rawAdded, rawResolved []Finding
	if prevErr == nil {
		prevActive, _ := splitFindingsBySilences(prev.Findings, silences, now)
		prevFiltered := prev
		prevFiltered.Findings = prevActive
		currFiltered := rep
		currFiltered.Findings = activeAll
		df := diffReports(prevFiltered, currFiltered)
		rawAdded = df.AddedFindings
		rawResolved = df.ResolvedFindings
	} else {
		rawAdded = activeAll
	}

	sentAny := false
	sentOK := 0
	var lastErr string
	for _, tgt := range targets {
		added := filterFindingsByLevel(rawAdded, tgt.MinLvl)
		resolved := filterFindingsByLevel(rawResolved, tgt.MinLvl)
		activeAlerts := filterFindingsByLevel(activeAll, tgt.MinLvl)
		shouldSend := false
		if cfg.NotifyOnChangeOnly {
			shouldSend = len(added) > 0 || len(resolved) > 0
		} else {
			shouldSend = len(activeAlerts) > 0
		}
		if !shouldSend {
			continue
		}
		sentAny = true

		var lines []string
		lines = append(lines, fmt.Sprintf("- 主机：`%s`（通道：%s）", rep.Host, tgt.Name))
		lines = append(lines, fmt.Sprintf("- 巡检时间：%s（耗时 %s）", formatTimeStrCST(rep.Time), rep.Duration))
		if len(added) > 0 {
			lines = append(lines, fmt.Sprintf("- **新增告警 (%d)**：", len(added)))
			for i, f := range added {
				if i >= 6 {
					lines = append(lines, fmt.Sprintf("  - … 其余 %d 条", len(added)-i))
					break
				}
				lines = append(lines, fmt.Sprintf("  - [%s] %s (%s): %s", f.Level, f.Module, f.Target, f.Detail))
			}
		} else if !cfg.NotifyOnChangeOnly && len(activeAlerts) > 0 {
			lines = append(lines, fmt.Sprintf("- **当前活动告警 (%d)**：", len(activeAlerts)))
			for i, f := range activeAlerts {
				if i >= 6 {
					lines = append(lines, fmt.Sprintf("  - … 其余 %d 条", len(activeAlerts)-i))
					break
				}
				lines = append(lines, fmt.Sprintf("  - [%s] %s (%s): %s", f.Level, f.Module, f.Target, f.Detail))
			}
		}
		if len(resolved) > 0 {
			lines = append(lines, fmt.Sprintf("- **已消除告警 (%d)**：", len(resolved)))
			for i, f := range resolved {
				if i >= 4 {
					lines = append(lines, fmt.Sprintf("  - … 其余 %d 条", len(resolved)-i))
					break
				}
				lines = append(lines, fmt.Sprintf("  - [恢复] %s (%s): %s", f.Module, f.Target, f.Detail))
			}
		}

		title := fmt.Sprintf("InfraScope 巡检状态变更 [%s]", rep.Host)
		if len(added) == 0 && len(resolved) > 0 {
			title = fmt.Sprintf("InfraScope 告警恢复通知 [%s]", rep.Host)
		} else if !cfg.NotifyOnChangeOnly && len(added) == 0 {
			title = fmt.Sprintf("InfraScope 周期巡检告警 [%s]", rep.Host)
		}
		summaryStr := strings.Join(lines, " | ")
		meta := map[string]any{
			"event":             "scheduled_audit",
			"channel":           tgt.Name,
			"host":              rep.Host,
			"report_id":         rep.ID,
			"added_findings":    added,
			"resolved_findings": resolved,
			"total_findings":    len(activeAll),
			"silenced_findings": len(silencedAll),
		}
		err := sendWebhookSigned(ctx, tgt.Type, tgt.URL, tgt.Secret, title, strings.Join(lines, "\n"), meta)
		rec := WebhookHistoryRecord{
			Event:         "scheduled_audit",
			ChannelName:   tgt.Name,
			WebhookType:   tgt.Type,
			TargetMasked:  maskWebhookURL(tgt.URL),
			Title:         title,
			Summary:       summaryStr,
			AddedCount:    len(added),
			ResolvedCount: len(resolved),
		}
		if err != nil {
			rec.Status = "失败"
			rec.Error = err.Error()
			lastErr = err.Error()
		} else {
			rec.Status = "成功"
			sentOK++
		}
		appendWebhookHistory(rec)
	}

	if !sentAny {
		updateMonitorRuntimeState(nowStr, statusText+" · 无变更推送", "", "")
		return
	}
	if sentOK == 0 {
		updateMonitorRuntimeState(nowStr, statusText+" · Webhook 失败", "", lastErr)
		return
	}
	if lastErr != "" {
		updateMonitorRuntimeState(nowStr, fmt.Sprintf("%s · 部分推送 (%d/%d)", statusText, sentOK, len(targets)), nowStr, lastErr)
		return
	}
	updateMonitorRuntimeState(nowStr, statusText+" · 已推送", nowStr, "")
}

func startBackgroundMonitor() {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			cfg := loadMonitorConfig()
			if !cfg.Enabled {
				continue
			}
			interval := time.Duration(cfg.IntervalMin) * time.Minute
			due := true
			if cfg.LastRunAt != "" {
				if t, err := time.Parse(time.RFC3339, cfg.LastRunAt); err == nil {
					if time.Since(t) < interval {
						due = false
					}
				}
			}
			if due {
				runScheduledAuditOnce(context.Background())
			}
		}
	}()
}
