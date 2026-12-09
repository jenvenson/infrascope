package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type SwitchConfig struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Protocol      string `json:"protocol,omitempty"` // ssh | snmp
	Username      string `json:"username"`
	Password      string `json:"password,omitempty"`
	KeyPath       string `json:"key_path,omitempty"`
	SNMPVersion   string `json:"snmp_version,omitempty"` // v2c
	SNMPCommunity string `json:"snmp_community,omitempty"`
	Vendor        string `json:"vendor,omitempty"`
	Enabled       bool   `json:"enabled"`
}

type SwitchConfigPublic struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Host             string `json:"host"`
	Port             int    `json:"port"`
	Protocol         string `json:"protocol"`
	Username         string `json:"username"`
	HasPassword      bool   `json:"has_password"`
	KeyPath          string `json:"key_path,omitempty"`
	HasKey           bool   `json:"has_key"`
	SNMPVersion      string `json:"snmp_version,omitempty"`
	HasSNMPCommunity bool   `json:"has_snmp_community,omitempty"`
	Vendor           string `json:"vendor"`
	Enabled          bool   `json:"enabled"`
}

type SwitchSVI struct {
	Name          string   `json:"name"`
	VLAN          string   `json:"vlan,omitempty"`
	Description   string   `json:"description,omitempty"`
	IP            string   `json:"ip,omitempty"`
	LinkState     string   `json:"link_state,omitempty"`
	Ports         []string `json:"ports,omitempty"`
	TaggedPorts   []string `json:"tagged_ports,omitempty"`
	UntaggedPorts []string `json:"untagged_ports,omitempty"`
}

type SwitchVLAN struct {
	ID            string   `json:"id"`
	Name          string   `json:"name,omitempty"`
	Status        string   `json:"status,omitempty"`
	SVIIP         string   `json:"svi_ip,omitempty"`
	SVIState      string   `json:"svi_state,omitempty"`
	Ports         []string `json:"ports,omitempty"`
	TaggedPorts   []string `json:"tagged_ports,omitempty"`
	UntaggedPorts []string `json:"untagged_ports,omitempty"`
}

type SwitchPort struct {
	Name          string   `json:"name"`
	LinkState     string   `json:"link_state"`
	Speed         string   `json:"speed,omitempty"`
	Duplex        string   `json:"duplex,omitempty"`
	Type          string   `json:"type,omitempty"`
	PVID          string   `json:"pvid,omitempty"`
	Description   string   `json:"description,omitempty"`
	InPkts        uint64   `json:"in_pkts"`
	InErr         uint64   `json:"in_err"`
	InErrDelta    uint64   `json:"in_err_delta,omitempty"`
	InRate        string   `json:"in_rate,omitempty"`
	OutPkts       uint64   `json:"out_pkts"`
	OutErr        uint64   `json:"out_err"`
	OutErrDelta   uint64   `json:"out_err_delta,omitempty"`
	ErrDeltaValid bool     `json:"err_delta_valid,omitempty"`
	OutRate       string   `json:"out_rate,omitempty"`
	MirrorRole    string   `json:"mirror_role,omitempty"`
	Peer          string   `json:"peer,omitempty"`
	MACs          []string `json:"macs,omitempty"`
}

type SwitchMirrorSession struct {
	GroupID        string   `json:"group_id"`
	Type           string   `json:"type,omitempty"`
	Status         string   `json:"status,omitempty"`
	MonitorPort    string   `json:"monitor_port,omitempty"`
	MonitorState   string   `json:"monitor_state,omitempty"`
	MonitorRate    string   `json:"monitor_rate,omitempty"`
	MonitorDesc    string   `json:"monitor_desc,omitempty"`
	SourceBoth     []string `json:"source_both,omitempty"`
	SourceInbound  []string `json:"source_inbound,omitempty"`
	SourceOutbound []string `json:"source_outbound,omitempty"`
	SourceVLANs    []string `json:"source_vlans,omitempty"`
	Description    string   `json:"description,omitempty"`
}

type SwitchMAC struct {
	MAC   string `json:"mac"`
	VLAN  string `json:"vlan,omitempty"`
	State string `json:"state,omitempty"`
	Port  string `json:"port"`
}

type SwitchARP struct {
	IP    string `json:"ip"`
	MAC   string `json:"mac"`
	VLAN  string `json:"vlan,omitempty"`
	Iface string `json:"iface,omitempty"`
}

type SwitchLLDPNeighbor struct {
	LocalPort string `json:"local_port"`
	ChassisID string `json:"chassis_id,omitempty"`
	PeerPort  string `json:"peer_port,omitempty"`
	SysName   string `json:"sys_name,omitempty"`
}

type SwitchHostLink struct {
	SwitchID        string   `json:"switch_id"`
	SwitchName      string   `json:"switch_name"`
	SwitchPort      string   `json:"switch_port"`
	Speed           string   `json:"speed,omitempty"`
	Mode            string   `json:"mode,omitempty"`
	VLANs           string   `json:"vlans,omitempty"`
	TargetType      string   `json:"target_type,omitempty"` // "local" or "peer"
	HostTargetID    string   `json:"host_target_id"`
	HostTargetLabel string   `json:"host_target_label"`
	PeerTargetIDs   []string `json:"peer_target_ids,omitempty"`
	HostIfaces      []string `json:"host_ifaces,omitempty"`
	Method          string   `json:"method"`
	MatchedMACs     []string `json:"matched_macs,omitempty"`
	State           string   `json:"state"`
}

type SwitchStatus struct {
	ID             string                `json:"id"`
	Name           string                `json:"name"`
	Host           string                `json:"host"`
	Port           int                   `json:"port"`
	Vendor         string                `json:"vendor"`
	Driver         string                `json:"driver,omitempty"`
	DetectedNOS    string                `json:"detected_nos,omitempty"`
	Reachable      bool                  `json:"reachable"`
	Error          string                `json:"error,omitempty"`
	CollectedAt    string                `json:"collected_at,omitempty"`
	ErrBaselineAt  string                `json:"err_baseline_at,omitempty"`
	ErrDeltaPorts  int                   `json:"err_delta_ports,omitempty"`
	Model          string                `json:"model,omitempty"`
	Version        string                `json:"version,omitempty"`
	Uptime         string                `json:"uptime,omitempty"`
	CPU5s          int                   `json:"cpu_5s"`
	CPU1m          int                   `json:"cpu_1m"`
	CPU5m          int                   `json:"cpu_5m"`
	HasCPU         bool                  `json:"has_cpu,omitempty"`
	MemTotalKB     uint64                `json:"mem_total_kb,omitempty"`
	MemFreePct     float64               `json:"mem_free_pct,omitempty"`
	HasMem         bool                  `json:"has_mem,omitempty"`
	PowerSummary   string                `json:"power_summary,omitempty"`
	PowerAlert     string                `json:"power_alert,omitempty"`
	FanSummary     string                `json:"fan_summary,omitempty"`
	FanAlert       string                `json:"fan_alert,omitempty"`
	TempSummary    string                `json:"temp_summary,omitempty"`
	TempAlert      string                `json:"temp_alert,omitempty"`
	SVIs           []SwitchSVI           `json:"svis,omitempty"`
	VLANs          []SwitchVLAN          `json:"vlans,omitempty"`
	MirrorSessions []SwitchMirrorSession `json:"mirror_sessions,omitempty"`
	Ports          []SwitchPort          `json:"ports,omitempty"`
	LLDPNeighbors  []SwitchLLDPNeighbor  `json:"lldp_neighbors,omitempty"`
	MACTables      []SwitchMAC           `json:"mac_tables,omitempty"`
	ARPTables      []SwitchARP           `json:"arp_tables,omitempty"`
	HostLinks      []SwitchHostLink      `json:"host_links,omitempty"`
	Transceivers   []SwitchTransceiver   `json:"transceivers,omitempty"`
}

type SwitchTransceiver struct {
	Port         string `json:"port"`
	Type         string `json:"type,omitempty"`
	Vendor       string `json:"vendor,omitempty"`
	PartNumber   string `json:"part_number,omitempty"`
	Serial       string `json:"serial,omitempty"`
	Wavelength   string `json:"wavelength,omitempty"`
	TempC        string `json:"temp_c,omitempty"`
	VoltageV     string `json:"voltage_v,omitempty"`
	BiasMA       string `json:"bias_ma,omitempty"`
	TxPowerDBm   string `json:"tx_power_dbm,omitempty"`
	RxPowerDBm   string `json:"rx_power_dbm,omitempty"`
	DDMSupported bool   `json:"ddm_supported"`
	Status       string `json:"status"`
	Alert        string `json:"alert,omitempty"`
}

var (
	switchCfgMu     sync.Mutex
	switchCollectMu sync.Mutex
	switchErrBaseMu sync.Mutex
	switchCacheMu   sync.Mutex
	switchCacheAt   time.Time
	switchCacheVal  []SwitchStatus
)

type switchPortErrSnap struct {
	InErr  uint64 `json:"in_err"`
	OutErr uint64 `json:"out_err"`
}

type switchErrBaseline struct {
	UpdatedAt string                       `json:"updated_at"`
	Ports     map[string]switchPortErrSnap `json:"ports"`
}

func switchErrBaselinePath() string {
	base := strings.TrimSpace(home)
	if base == "" {
		return ""
	}
	return filepath.Join(base, "data", "switch_err_baseline.json")
}

func applySwitchErrorDeltas(sw *SwitchStatus) {
	if sw == nil || !sw.Reachable || len(sw.Ports) == 0 {
		return
	}
	p := switchErrBaselinePath()
	key := sw.ID
	if key == "" {
		key = sw.Host
	}
	if key == "" {
		return
	}

	switchErrBaseMu.Lock()
	defer switchErrBaseMu.Unlock()

	all := map[string]switchErrBaseline{}
	if p != "" {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
			_ = json.Unmarshal(b, &all)
		}
	}

	sw.ErrDeltaPorts = 0
	if prev, ok := all[key]; ok {
		sw.ErrBaselineAt = prev.UpdatedAt
		for i := range sw.Ports {
			pt := &sw.Ports[i]
			pt.InErrDelta = 0
			pt.OutErrDelta = 0
			if pp, okP := prev.Ports[pt.Name]; okP {
				pt.ErrDeltaValid = true
				if pt.InErr >= pp.InErr {
					pt.InErrDelta = pt.InErr - pp.InErr
				}
				if pt.OutErr >= pp.OutErr {
					pt.OutErrDelta = pt.OutErr - pp.OutErr
				}
				if pt.InErrDelta > 0 || pt.OutErrDelta > 0 {
					sw.ErrDeltaPorts++
				}
			}
		}
	}

	curPorts := make(map[string]switchPortErrSnap, len(sw.Ports))
	for _, pt := range sw.Ports {
		curPorts[pt.Name] = switchPortErrSnap{InErr: pt.InErr, OutErr: pt.OutErr}
	}
	updatedAt := sw.CollectedAt
	if updatedAt == "" {
		updatedAt = formatRFC3339CST(time.Now())
	}
	all[key] = switchErrBaseline{
		UpdatedAt: updatedAt,
		Ports:     curPorts,
	}
	if p != "" {
		if raw, err := json.MarshalIndent(all, "", "  "); err == nil {
			_ = atomicWriteFile0600(p, raw)
		}
	}
}

func switchConfigPath() string {
	base := home
	if base == "" {
		base = "."
	}
	return filepath.Join(base, "data", "switches.json")
}

func invalidateSwitchCache() {
	switchCacheMu.Lock()
	switchCacheAt = time.Time{}
	switchCacheVal = nil
	switchCacheMu.Unlock()
}

func loadSwitchConfigs() []SwitchConfig {
	switchCfgMu.Lock()
	defer switchCfgMu.Unlock()
	b, err := os.ReadFile(switchConfigPath())
	if err != nil {
		return nil
	}
	var list []SwitchConfig
	if err := json.Unmarshal(b, &list); err != nil {
		return nil
	}
	for i := range list {
		list[i].Protocol = strings.ToLower(strings.TrimSpace(list[i].Protocol))
		if list[i].Protocol != "snmp" {
			list[i].Protocol = "ssh"
		}
		if list[i].Port <= 0 {
			if list[i].Protocol == "snmp" {
				list[i].Port = 161
			} else {
				list[i].Port = 22
			}
		}
		if list[i].Protocol == "snmp" && list[i].SNMPVersion == "" {
			list[i].SNMPVersion = "v2c"
		}
		if list[i].Vendor == "" {
			if list[i].Protocol == "snmp" {
				list[i].Vendor = "snmp"
			} else {
				list[i].Vendor = "auto"
			}
		}
		if list[i].ID == "" {
			list[i].ID = sanitizeSwitchID(list[i].Host)
		}
	}
	return list
}

func saveSwitchConfigs(list []SwitchConfig) error {
	switchCfgMu.Lock()
	defer switchCfgMu.Unlock()
	p := switchConfigPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".sw-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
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
	if err := os.Rename(tmp.Name(), p); err != nil {
		return err
	}
	_ = os.Chmod(p, 0o600)
	invalidateSwitchCache()
	return nil
}

func sanitizeSwitchID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		out = fmt.Sprintf("sw_%d", time.Now().Unix())
	}
	return out
}

func toSwitchConfigPublic(list []SwitchConfig) []SwitchConfigPublic {
	out := make([]SwitchConfigPublic, 0, len(list))
	for _, c := range list {
		proto := strings.ToLower(strings.TrimSpace(c.Protocol))
		if proto != "snmp" {
			proto = "ssh"
		}
		out = append(out, SwitchConfigPublic{
			ID:               c.ID,
			Name:             c.Name,
			Host:             c.Host,
			Port:             c.Port,
			Protocol:         proto,
			Username:         c.Username,
			HasPassword:      c.Password != "",
			KeyPath:          c.KeyPath,
			HasKey:           strings.TrimSpace(c.KeyPath) != "",
			SNMPVersion:      c.SNMPVersion,
			HasSNMPCommunity: strings.TrimSpace(c.SNMPCommunity) != "",
			Vendor:           c.Vendor,
			Enabled:          c.Enabled,
		})
	}
	return out
}

func upsertSwitchConfig(in SwitchConfig) (SwitchConfig, error) {
	in.Host = strings.TrimSpace(in.Host)
	in.Username = strings.TrimSpace(in.Username)
	in.Name = strings.TrimSpace(in.Name)
	in.KeyPath = strings.TrimSpace(in.KeyPath)
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	if in.Protocol != "snmp" {
		in.Protocol = "ssh"
	}
	in.SNMPVersion = strings.ToLower(strings.TrimSpace(in.SNMPVersion))
	in.SNMPCommunity = strings.TrimSpace(in.SNMPCommunity)
	in.Vendor = strings.ToLower(strings.TrimSpace(in.Vendor))
	if in.Host == "" {
		return SwitchConfig{}, fmt.Errorf("交换机管理 IP / 主机名不能为空")
	}
	if in.Protocol == "snmp" {
		if in.Port <= 0 || in.Port > 65535 {
			in.Port = 161
		}
		if in.SNMPVersion == "" {
			in.SNMPVersion = "v2c"
		}
		if in.Vendor == "" || in.Vendor == "auto" {
			in.Vendor = "snmp"
		}
	} else {
		if in.Username == "" {
			return SwitchConfig{}, fmt.Errorf("SSH 用户名不能为空")
		}
		if in.KeyPath != "" {
			st, err := os.Stat(in.KeyPath)
			if err != nil {
				return SwitchConfig{}, fmt.Errorf("SSH 私钥路径不可读: %w", err)
			}
			if st.IsDir() {
				return SwitchConfig{}, fmt.Errorf("SSH 私钥路径不能是目录")
			}
		}
		if in.Port <= 0 || in.Port > 65535 {
			in.Port = 22
		}
		if in.Vendor == "" {
			in.Vendor = "auto"
		}
	}
	if in.Name == "" {
		in.Name = in.Host
	}

	list := loadSwitchConfigs()
	idx := -1
	for i, c := range list {
		if (in.ID != "" && c.ID == in.ID) || (in.ID == "" && c.Host == in.Host && c.Port == in.Port) {
			idx = i
			break
		}
	}
	if idx >= 0 {
		in.ID = list[idx].ID
		if in.Password == "" {
			in.Password = list[idx].Password
		}
		if in.SNMPCommunity == "" {
			in.SNMPCommunity = list[idx].SNMPCommunity
		}
		if in.Protocol == "snmp" {
			if in.SNMPCommunity == "" {
				return SwitchConfig{}, fmt.Errorf("SNMP 模式必须提供只读团体字 (Community)")
			}
		} else if in.Password == "" && in.KeyPath == "" {
			return SwitchConfig{}, fmt.Errorf("交换机至少需配置 SSH 密码或私钥路径之一")
		}
		list[idx] = in
	} else {
		if in.Protocol == "snmp" {
			if in.SNMPCommunity == "" {
				return SwitchConfig{}, fmt.Errorf("新增 SNMP 交换机需要提供只读团体字 (Community)")
			}
		} else if in.Password == "" && in.KeyPath == "" {
			return SwitchConfig{}, fmt.Errorf("新增交换机需要提供 SSH 密码或私钥路径")
		}
		if in.ID == "" {
			in.ID = sanitizeSwitchID(in.Host)
			for i := 2; ; i++ {
				dup := false
				for _, c := range list {
					if c.ID == in.ID {
						dup = true
						break
					}
				}
				if !dup {
					break
				}
				in.ID = fmt.Sprintf("%s_%d", sanitizeSwitchID(in.Host), i)
			}
		}
		list = append(list, in)
	}
	if err := saveSwitchConfigs(list); err != nil {
		return SwitchConfig{}, err
	}
	return in, nil
}

func deleteSwitchConfig(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("缺少交换机 id")
	}
	list := loadSwitchConfigs()
	next := make([]SwitchConfig, 0, len(list))
	found := false
	for _, c := range list {
		if c.ID == id {
			found = true
			continue
		}
		next = append(next, c)
	}
	if !found {
		return fmt.Errorf("未找到交换机配置: %s", id)
	}
	return saveSwitchConfigs(next)
}

type switchSession interface {
	Banner() string
	Prompt() string
	Exec(cmd string, timeout time.Duration) (string, bool)
	Close(exitCmd string)
}

var openSwitchSessionFn = openSwitchSSHSession
var openSwitchSessionKeyFn = openSwitchSSHSessionWithKey

var (
	ansiCSIRegex   = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	ansiEscRegex   = regexp.MustCompile(`\x1b(?:\([A-Za-z0-9]|[=>])`)
	switchPromptRe = regexp.MustCompile(`(?m)^(<[^\r\n<>]{1,40}>|\[[^\r\n\[\]]{1,40}\]|[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+:[^\r\n]*[$#]|[A-Za-z0-9_.-]+[>#])\s*$`)
)

func stripSwitchANSI(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, "\x07", "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = ansiCSIRegex.ReplaceAllString(s, "")
	return ansiEscRegex.ReplaceAllString(s, "")
}

func detectSwitchPrompt(s string) string {
	clean := stripSwitchANSI(s)
	matches := switchPromptRe.FindAllStringSubmatch(clean, -1)
	if len(matches) == 0 {
		return ""
	}
	return strings.TrimSpace(matches[len(matches)-1][1])
}

func matchesSwitchPromptLine(line, prompt string) bool {
	tr := strings.TrimSpace(line)
	if tr == "" {
		return false
	}
	if prompt != "" {
		if tr == prompt || (strings.HasPrefix(prompt, "<") && strings.HasSuffix(tr, prompt)) {
			return true
		}
		if strings.HasSuffix(prompt, "$") || strings.HasSuffix(prompt, "#") || strings.HasSuffix(prompt, ">") {
			if strings.HasSuffix(tr, " "+prompt) || detectSwitchPrompt(tr) == prompt {
				return true
			}
			// Allow Linux/SONiC directory changes in prompt while keeping user@host: prefix.
			if idx := strings.Index(prompt, ":"); idx > 0 && strings.HasPrefix(tr, prompt[:idx+1]) && detectSwitchPrompt(tr) != "" {
				return true
			}
		}
	}
	return false
}

func hasSwitchPagerPrompt(clean string) bool {
	return strings.Contains(clean, "---- More ----") ||
		strings.Contains(clean, "--More--") ||
		strings.Contains(clean, "-- More --") ||
		strings.Contains(clean, "More:")
}

func trimSwitchCommandEcho(raw, cmdLine, prompt string) string {
	lines := strings.Split(raw, "\n")
	cmdTrim := strings.TrimSpace(cmdLine)
	start := 0
	for i, l := range lines {
		tr := strings.TrimSpace(l)
		if tr == cmdTrim || (prompt != "" && strings.HasSuffix(tr, prompt+cmdTrim)) || (cmdTrim != "" && strings.HasSuffix(tr, "$ "+cmdTrim)) || (cmdTrim != "" && strings.HasSuffix(tr, "# "+cmdTrim)) {
			start = i + 1
			break
		}
	}
	end := len(lines)
	for end > start {
		tr := strings.TrimSpace(lines[end-1])
		if tr == "" || matchesSwitchPromptLine(tr, prompt) {
			end--
			continue
		}
		break
	}
	if start >= end {
		return ""
	}
	return strings.TrimSpace(strings.Join(lines[start:end], "\n"))
}

func normalizeSwitchMAC(raw string) string {
	hexOnly := make([]byte, 0, 12)
	s := strings.ToLower(strings.TrimSpace(raw))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			hexOnly = append(hexOnly, c)
		}
	}
	if len(hexOnly) != 12 {
		return ""
	}
	return fmt.Sprintf("%s:%s:%s:%s:%s:%s", hexOnly[0:2], hexOnly[2:4], hexOnly[4:6], hexOnly[6:8], hexOnly[8:10], hexOnly[10:12])
}

func canonicalSwitchPort(name string) string {
	p := strings.TrimSpace(name)
	repls := []struct {
		long, short string
	}{
		{"HundredGigabitEthernet", "100GE"},
		{"HundredGigE", "100GE"},
		{"FortyGigabitEthernet", "40GE"},
		{"FortyGigE", "40GE"},
		{"Twenty-FiveGigE", "25GE"},
		{"TwentyFiveGigE", "25GE"},
		{"Ten-GigabitEthernet", "XGE"},
		{"TenGigabitEthernet", "XGE"},
		{"XGigabitEthernet", "XGE"},
		{"GigabitEthernet", "GE"},
		{"FastEthernet", "Fa"},
		{"Bridge-Aggregation", "BAGG"},
		{"Route-Aggregation", "RAGG"},
		{"Port-channel", "Po"},
		{"Ethernet", "Eth"},
	}
	for _, r := range repls {
		if strings.HasPrefix(p, r.long) {
			return r.short + strings.TrimSpace(strings.TrimPrefix(p, r.long))
		}
	}
	shortRepls := []struct {
		prefix, canon string
	}{
		{"Hu", "100GE"},
		{"Fo", "40GE"},
		{"Te", "XGE"},
		{"Gi", "GE"},
	}
	for _, r := range shortRepls {
		if strings.HasPrefix(p, r.prefix) {
			rest := strings.TrimPrefix(p, r.prefix)
			if len(rest) > 0 && rest[0] >= '0' && rest[0] <= '9' {
				return r.canon + rest
			}
		}
	}
	if strings.HasPrefix(p, "10GE") && len(p) > 4 && p[4] >= '0' && p[4] <= '9' {
		return "XGE" + p[4:]
	}
	if strings.HasPrefix(p, "HGE") && len(p) > 3 && p[3] >= '0' && p[3] <= '9' {
		return "100GE" + p[3:]
	}
	if strings.HasPrefix(p, "FGE") && len(p) > 3 && p[3] >= '0' && p[3] <= '9' {
		return "40GE" + p[3:]
	}
	if strings.HasPrefix(p, "WGE") && len(p) > 3 && p[3] >= '0' && p[3] <= '9' {
		return "25GE" + p[3:]
	}
	return p
}

func canonicalH3CPort(name string) string {
	return canonicalSwitchPort(name)
}

var h3cUptimeRe = regexp.MustCompile(`^(.+?)\s+uptime is\s+(.+)$`)

func parseH3CVersion(out string, sw *SwitchStatus) {
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if strings.Contains(l, "Comware Software") {
			sw.Version = l
			continue
		}
		if m := h3cUptimeRe.FindStringSubmatch(l); len(m) >= 3 && sw.Uptime == "" {
			if sw.Model == "" {
				sw.Model = strings.TrimSpace(m[1])
			}
			sw.Uptime = strings.TrimSpace(m[2])
			continue
		}
		if strings.HasPrefix(l, "BOARD TYPE:") {
			bt := strings.TrimSpace(strings.TrimPrefix(l, "BOARD TYPE:"))
			if bt != "" && (sw.Model == "" || strings.HasPrefix(sw.Model, "H3C")) {
				if strings.HasPrefix(sw.Model, "H3C ") {
					sw.Model = "H3C " + bt
				} else if sw.Model == "" {
					sw.Model = "H3C " + bt
				}
			}
		}
	}
}

func parseH3CCPU(out string, sw *SwitchStatus) {
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 5 {
			continue
		}
		if _, err := strconv.Atoi(fields[0]); err != nil {
			continue
		}
		if _, err := strconv.Atoi(fields[1]); err != nil {
			continue
		}
		p5s, e1 := strconv.Atoi(strings.TrimSuffix(fields[2], "%"))
		p1m, e2 := strconv.Atoi(strings.TrimSuffix(fields[3], "%"))
		p5m, e3 := strconv.Atoi(strings.TrimSuffix(fields[4], "%"))
		if e1 == nil && e2 == nil && e3 == nil {
			if !sw.HasCPU || p1m > sw.CPU1m {
				sw.CPU5s, sw.CPU1m, sw.CPU5m = p5s, p1m, p5m
				sw.HasCPU = true
			}
		}
	}
}

func parseH3CMemory(out string, sw *SwitchStatus) {
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if !strings.HasPrefix(l, "Mem:") {
			continue
		}
		fields := strings.Fields(l)
		if len(fields) < 8 {
			continue
		}
		tot, e1 := strconv.ParseUint(fields[1], 10, 64)
		pctStr := strings.TrimSuffix(fields[len(fields)-1], "%")
		fp, e2 := strconv.ParseFloat(pctStr, 64)
		if e1 == nil && e2 == nil {
			sw.MemTotalKB = tot
			sw.MemFreePct = fp
			sw.HasMem = true
			return
		}
	}
}

func parseH3CPower(out string, sw *SwitchStatus) {
	var okCnt, total int
	var bad []string
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 3 {
			continue
		}
		if _, err := strconv.Atoi(fields[0]); err != nil {
			continue
		}
		total++
		st := fields[1]
		if strings.EqualFold(st, "Normal") {
			okCnt++
		} else {
			bad = append(bad, fmt.Sprintf("电源%s:%s", fields[0], st))
		}
	}
	if total == 0 {
		return
	}
	if len(bad) > 0 {
		sw.PowerSummary = fmt.Sprintf("%d/%d 正常", okCnt, total)
		sw.PowerAlert = strings.Join(bad, ", ")
	} else {
		sw.PowerSummary = fmt.Sprintf("%d/%d 正常 (Normal)", okCnt, total)
	}
}

func parseH3CFan(out string, sw *SwitchStatus) {
	var okCnt, total int
	var bad []string
	curFan := ""
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if strings.HasPrefix(l, "Fan ") && strings.HasSuffix(l, ":") {
			curFan = strings.TrimSuffix(l, ":")
			continue
		}
		if strings.HasPrefix(l, "State") {
			_, val, ok := strings.Cut(l, ":")
			if ok {
				st := strings.TrimSpace(val)
				total++
				if strings.EqualFold(st, "Normal") {
					okCnt++
				} else {
					lbl := curFan
					if lbl == "" {
						lbl = fmt.Sprintf("Fan %d", total)
					}
					bad = append(bad, fmt.Sprintf("%s:%s", lbl, st))
				}
			}
		}
	}
	if total == 0 {
		return
	}
	if len(bad) > 0 {
		sw.FanSummary = fmt.Sprintf("%d/%d 正常", okCnt, total)
		sw.FanAlert = strings.Join(bad, ", ")
	} else {
		sw.FanSummary = fmt.Sprintf("%d/%d 正常 (Normal)", okCnt, total)
	}
}

func parseH3CEnvironment(out string, sw *SwitchStatus) {
	maxT := -999.0
	warnLimit := 0.0
	alarmLimit := 0.0
	var parts []string
	var alerts []string

	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 6 {
			continue
		}
		if _, err := strconv.Atoi(fields[0]); err != nil {
			continue
		}
		// Slot SensorName... Temp Lower Warning Alarm Shutdown
		n := len(fields)
		tempVal, eT := strconv.ParseFloat(fields[n-5], 64)
		warnVal, eW := strconv.ParseFloat(fields[n-3], 64)
		alarmVal, eA := strconv.ParseFloat(fields[n-2], 64)
		if eT != nil {
			continue
		}
		sensor := strings.Join(fields[1:n-5], " ")
		if sensor == "" {
			sensor = "Slot" + fields[0]
		}
		parts = append(parts, fmt.Sprintf("%s=%.0f°C", sensor, tempVal))
		if tempVal > maxT {
			maxT = tempVal
			if eW == nil {
				warnLimit = warnVal
			}
			if eA == nil {
				alarmLimit = alarmVal
			}
		}
		if eA == nil && alarmVal > 0 && tempVal >= alarmVal {
			alerts = append(alerts, fmt.Sprintf("%s 达严重温度 %.0f°C (>= %.0f°C)", sensor, tempVal, alarmVal))
		} else if eW == nil && warnVal > 0 && tempVal >= warnVal {
			alerts = append(alerts, fmt.Sprintf("%s 达告警温度 %.0f°C (>= %.0f°C)", sensor, tempVal, warnVal))
		}
	}
	if len(parts) > 0 {
		sw.TempSummary = strings.Join(parts, ", ")
		if warnLimit > 0 {
			sw.TempSummary += fmt.Sprintf(" (告警 %.0f°C / 严重 %.0f°C)", warnLimit, alarmLimit)
		}
	}
	if len(alerts) > 0 {
		sw.TempAlert = strings.Join(alerts, "; ")
	}
}

func parseH3CInterfaceBrief(out string, sw *SwitchStatus) {
	mode := ""
	portIdx := map[string]int{}
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if strings.Contains(l, "interfaces in route mode") {
			mode = "route"
			continue
		}
		if strings.Contains(l, "interfaces in bridge mode") {
			mode = "bridge"
			continue
		}
		fields := strings.Fields(l)
		if len(fields) < 2 {
			continue
		}
		ifName := canonicalH3CPort(fields[0])
		lowIf := strings.ToLower(ifName)
		if strings.HasPrefix(lowIf, "interface") || strings.HasPrefix(lowIf, "link:") || strings.HasPrefix(lowIf, "protocol:") || strings.HasPrefix(lowIf, "speed") || strings.HasPrefix(lowIf, "type:") || strings.HasPrefix(lowIf, "brief") {
			continue
		}
		linkU := strings.ToUpper(fields[1])
		isValidLink := linkU == "UP" || linkU == "DOWN" || strings.HasPrefix(linkU, "ADM") || linkU == "STBY"
		if !isValidLink {
			continue
		}

		if strings.HasPrefix(ifName, "Vlan") && len(fields) >= 4 {
			ip := fields[3]
			if ip == "--" {
				ip = ""
			}
			sw.SVIs = append(sw.SVIs, SwitchSVI{
				Name:      ifName,
				VLAN:      strings.TrimPrefix(ifName, "Vlan"),
				IP:        ip,
				LinkState: fields[1],
			})
			continue
		}

		isBridgePort := mode == "bridge" || strings.HasPrefix(ifName, "GE") || strings.HasPrefix(ifName, "XGE") || strings.HasPrefix(ifName, "FGE") || strings.HasPrefix(ifName, "HGE") || strings.HasPrefix(ifName, "WGE") || strings.HasPrefix(ifName, "BAGG")
		if isBridgePort && len(fields) >= 6 {
			p := SwitchPort{
				Name:      ifName,
				LinkState: fields[1],
				Speed:     fields[2],
				Duplex:    fields[3],
				Type:      fields[4],
				PVID:      fields[5],
			}
			if len(fields) > 6 {
				p.Description = strings.Join(fields[6:], " ")
			}
			if idx, ok := portIdx[p.Name]; ok {
				sw.Ports[idx] = p
			} else {
				portIdx[p.Name] = len(sw.Ports)
				sw.Ports = append(sw.Ports, p)
			}
		}
	}
}

func parseH3CCounters(out string, inbound bool, sw *SwitchStatus) {
	portIdx := map[string]int{}
	for i := range sw.Ports {
		portIdx[sw.Ports[i].Name] = i
	}
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 5 {
			continue
		}
		pName := canonicalH3CPort(fields[0])
		idx, ok := portIdx[pName]
		if !ok {
			continue
		}
		tot, e1 := strconv.ParseUint(fields[1], 10, 64)
		errCnt, e2 := strconv.ParseUint(fields[4], 10, 64)
		if e1 != nil || e2 != nil {
			continue
		}
		if inbound {
			sw.Ports[idx].InPkts = tot
			sw.Ports[idx].InErr = errCnt
		} else {
			sw.Ports[idx].OutPkts = tot
			sw.Ports[idx].OutErr = errCnt
		}
	}
}

func formatBpsRate(bps float64) string {
	switch {
	case bps >= 1_000_000_000:
		return fmt.Sprintf("%.1fGbps", bps/1_000_000_000)
	case bps >= 1_000_000:
		return fmt.Sprintf("%.1fMbps", bps/1_000_000)
	case bps >= 1_000:
		return fmt.Sprintf("%.1fKbps", bps/1_000)
	default:
		return fmt.Sprintf("%.0fbps", bps)
	}
}

func parseH3CCountersRate(out string, inbound bool, sw *SwitchStatus) {
	if strings.TrimSpace(out) == "" {
		return
	}
	portIdx := map[string]int{}
	for i := range sw.Ports {
		portIdx[sw.Ports[i].Name] = i
	}
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 2 {
			continue
		}
		pName := canonicalH3CPort(fields[0])
		idx, ok := portIdx[pName]
		if !ok {
			continue
		}
		usage := ""
		var nums []uint64
		for _, tok := range fields[1:] {
			if strings.HasSuffix(tok, "%") {
				if _, err := strconv.ParseFloat(strings.TrimSuffix(tok, "%"), 64); err == nil {
					usage = tok
				}
				continue
			}
			cleanTok := strings.TrimSuffix(tok, "%")
			if v, err := strconv.ParseUint(strings.ReplaceAll(cleanTok, ",", ""), 10, 64); err == nil {
				nums = append(nums, v)
			}
		}
		if usage == "" && len(nums) > 0 && nums[0] <= 100 {
			usage = fmt.Sprintf("%d%%", nums[0])
		}
		rate := usage
		// H3C rate table last numeric column is Bytes(Bps) when >= 3 numeric columns follow Usage(%) (or >= 4 total)
		if (len(nums) >= 3 && usage != "" || len(nums) >= 4) && nums[len(nums)-1] > 0 {
			bps := float64(nums[len(nums)-1]) * 8.0
			if bps >= 1000 {
				if rate != "" {
					rate = rate + " · " + formatBpsRate(bps)
				} else {
					rate = formatBpsRate(bps)
				}
			}
		}
		if rate == "" || rate == "-" || rate == "--" {
			continue
		}
		if inbound {
			sw.Ports[idx].InRate = rate
		} else {
			sw.Ports[idx].OutRate = rate
		}
	}
}

func parseH3CMACTable(out string, sw *SwitchStatus) {
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 4 {
			continue
		}
		mac := normalizeSwitchMAC(fields[0])
		if mac == "" {
			continue
		}
		sw.MACTables = append(sw.MACTables, SwitchMAC{
			MAC:   mac,
			VLAN:  fields[1],
			State: fields[2],
			Port:  canonicalH3CPort(fields[3]),
		})
	}
}

func parseH3CARPTable(out string, sw *SwitchStatus) {
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 4 {
			continue
		}
		mac := normalizeSwitchMAC(fields[1])
		if mac == "" {
			continue
		}
		sw.ARPTables = append(sw.ARPTables, SwitchARP{
			IP:    fields[0],
			MAC:   mac,
			VLAN:  fields[2],
			Iface: canonicalH3CPort(fields[3]),
		})
	}
}

func parseH3CLLDP(out string, sw *SwitchStatus) {
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "There is no") || strings.HasPrefix(l, "Local Interface") {
			continue
		}
		fields := strings.Fields(l)
		if len(fields) < 4 {
			continue
		}
		loc := canonicalH3CPort(fields[0])
		if !strings.HasPrefix(loc, "GE") && !strings.HasPrefix(loc, "XGE") && !strings.HasPrefix(loc, "FGE") && !strings.HasPrefix(loc, "HGE") && !strings.HasPrefix(loc, "Eth") {
			continue
		}
		sw.LLDPNeighbors = append(sw.LLDPNeighbors, SwitchLLDPNeighbor{
			LocalPort: loc,
			ChassisID: fields[1],
			PeerPort:  fields[2],
			SysName:   strings.Join(fields[3:], " "),
		})
	}
}

func parseH3CSwitchOutputs(cfg SwitchConfig, outputs map[string]string) SwitchStatus {
	sw := SwitchStatus{
		ID:          cfg.ID,
		Name:        cfg.Name,
		Host:        cfg.Host,
		Port:        cfg.Port,
		Vendor:      cfg.Vendor,
		Reachable:   true,
		CollectedAt: formatRFC3339CST(time.Now()),
	}
	parseH3CVersion(outputs["display version"], &sw)
	parseH3CCPU(outputs["display cpu-usage summary"], &sw)
	parseH3CMemory(outputs["display memory"], &sw)
	parseH3CPower(outputs["display power"], &sw)
	parseH3CFan(outputs["display fan"], &sw)
	parseH3CEnvironment(outputs["display environment"], &sw)
	parseH3CLLDP(outputs["display lldp neighbor-information list"], &sw)
	parseH3CInterfaceBrief(outputs["display interface brief"], &sw)
	parseH3CCounters(outputs["display counters inbound interface"], true, &sw)
	parseH3CCounters(outputs["display counters outbound interface"], false, &sw)
	parseH3CCountersRate(outputs["display counters rate inbound interface"], true, &sw)
	parseH3CCountersRate(outputs["display counters rate outbound interface"], false, &sw)
	parseH3CMACTable(outputs["display mac-address"], &sw)
	parseH3CARPTable(outputs["display arp"], &sw)
	vlanOut := outputs["display vlan all"]
	if strings.TrimSpace(vlanOut) == "" {
		vlanOut = outputs["display vlan"]
	}
	sw.VLANs = parseSwitchVLANOutput(vlanOut)
	enrichSwitchVLANsAndSVIs(&sw)
	sw.MirrorSessions = parseSwitchMirrorOutput(outputs["display mirroring-group all"])
	enrichSwitchMirrorAndTraffic(&sw)
	return sw
}

func probeSwitch(ctx context.Context, cfg SwitchConfig) SwitchStatus {
	subCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if strings.EqualFold(strings.TrimSpace(cfg.Protocol), "snmp") {
		return collectSwitchSNMP(subCtx, cfg)
	}
	var sess switchSession
	var err error
	if strings.TrimSpace(cfg.KeyPath) != "" {
		sess, err = openSwitchSessionKeyFn(subCtx, cfg.Host, cfg.Port, cfg.Username, cfg.Password, cfg.KeyPath)
	} else {
		sess, err = openSwitchSessionFn(subCtx, cfg.Host, cfg.Port, cfg.Username, cfg.Password)
	}
	if err != nil {
		return SwitchStatus{
			ID:          cfg.ID,
			Name:        cfg.Name,
			Host:        cfg.Host,
			Port:        cfg.Port,
			Vendor:      cfg.Vendor,
			Reachable:   false,
			Error:       err.Error(),
			CollectedAt: formatRFC3339CST(time.Now()),
		}
	}
	drv, preOutputs := detectSwitchDriver(sess, cfg.Vendor)
	defer sess.Close(drv.ExitCmd())
	return collectWithDriver(subCtx, sess, cfg, drv, preOutputs)
}

func collectSwitches(ctx context.Context, forceRefresh bool) []SwitchStatus {
	cfgs := loadSwitchConfigs()
	var enabled []SwitchConfig
	for _, c := range cfgs {
		if c.Enabled {
			enabled = append(enabled, c)
		}
	}
	if len(enabled) == 0 {
		return nil
	}

	if !forceRefresh {
		switchCacheMu.Lock()
		if len(switchCacheVal) > 0 && time.Since(switchCacheAt) < 30*time.Second {
			cp := make([]SwitchStatus, len(switchCacheVal))
			copy(cp, switchCacheVal)
			switchCacheMu.Unlock()
			return cp
		}
		switchCacheMu.Unlock()
	}

	switchCollectMu.Lock()
	defer switchCollectMu.Unlock()

	if !forceRefresh {
		switchCacheMu.Lock()
		if len(switchCacheVal) > 0 && time.Since(switchCacheAt) < 30*time.Second {
			cp := make([]SwitchStatus, len(switchCacheVal))
			copy(cp, switchCacheVal)
			switchCacheMu.Unlock()
			return cp
		}
		switchCacheMu.Unlock()
	}

	out := make([]SwitchStatus, len(enabled))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, cfg := range enabled {
		wg.Add(1)
		go func(idx int, c SwitchConfig) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[idx] = probeSwitch(ctx, c)
		}(i, cfg)
	}
	wg.Wait()

	for i := range out {
		applySwitchErrorDeltas(&out[i])
	}

	switchCacheMu.Lock()
	switchCacheAt = time.Now()
	switchCacheVal = make([]SwitchStatus, len(out))
	copy(switchCacheVal, out)
	switchCacheMu.Unlock()

	return out
}

type localMACOwner struct {
	TargetType     string
	TargetID       string
	TargetLabel    string
	IfaceLabel     string
	ViaPF          bool
	ViaPassthrough bool
}

var clusterHostPlanePrefixes = []string{
	"vtep-", "vxlan-", "mgmt-", "storage-", "tenant-", "pub-",
}

func hasClusterPlanePrefix(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, p := range clusterHostPlanePrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func canonicalClusterHostBase(name string) string {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, p := range clusterHostPlanePrefixes {
		if strings.HasPrefix(low, p) {
			return strings.TrimSpace(strings.TrimPrefix(low, p))
		}
	}
	return low
}

func extractLocalIPSet(in NetTopoInput) map[string]bool {
	ips := map[string]bool{
		"127.0.0.1": true,
		"::1":       true,
	}
	for _, nic := range in.Interfaces {
		for _, cidr := range nic.Addrs {
			ipStr, _, _ := strings.Cut(cidr, "/")
			ipStr = strings.TrimSpace(ipStr)
			if ipStr != "" {
				ips[ipStr] = true
			}
			if ip, _, err := net.ParseCIDR(cidr); err == nil && ip != nil {
				ips[ip.String()] = true
			}
		}
	}
	return ips
}

func matchHostNameOrBase(candidate string, hosts []HostNode) (HostNode, bool) {
	cand := strings.ToLower(strings.TrimSpace(candidate))
	if cand == "" {
		return HostNode{}, false
	}
	candShort, _, _ := strings.Cut(cand, ".")
	for _, h := range hosts {
		hLow := strings.ToLower(strings.TrimSpace(h.Name))
		if hLow != "" && (hLow == cand || hLow == candShort) {
			return h, true
		}
	}
	candBase := canonicalClusterHostBase(candShort)
	if candBase != "" {
		for _, h := range hosts {
			if canonicalClusterHostBase(h.Name) == candBase {
				return h, true
			}
		}
	}
	return HostNode{}, false
}

func matchDescriptionHost(desc string, hosts []HostNode) (HostNode, bool) {
	dLow := strings.ToLower(strings.TrimSpace(desc))
	if dLow == "" || len(hosts) == 0 {
		return HostNode{}, false
	}
	tokens := strings.FieldsFunc(dLow, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.')
	})
	tokSet := map[string]bool{}
	for _, tok := range tokens {
		if len(tok) >= 4 {
			tokSet[tok] = true
		}
	}
	var fallback *HostNode
	for i := range hosts {
		h := hosts[i]
		hLow := strings.ToLower(strings.TrimSpace(h.Name))
		if len(hLow) < 4 {
			continue
		}
		matched := tokSet[hLow]
		if !matched {
			for _, tok := range tokens {
				if tok == hLow || strings.HasSuffix(tok, "-"+hLow) || strings.HasSuffix(tok, "_"+hLow) {
					matched = true
					break
				}
			}
		}
		if matched {
			if !hasClusterPlanePrefix(hLow) {
				return h, true
			}
			if fallback == nil {
				cp := h
				fallback = &cp
			}
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return HostNode{}, false
}

func buildLocalMACOwnerMap(in NetTopoInput) (map[string]localMACOwner, map[string]string) {
	byMAC := map[string]localMACOwner{}
	ifaceNameByMAC := map[string]string{}

	for _, nic := range in.Interfaces {
		if isIgnoredNetIface(nic.Name) || nic.IsBridge {
			continue
		}
		mac := normalizeSwitchMAC(nic.MAC)
		if mac == "" {
			continue
		}
		ifaceNameByMAC[mac] = nic.Name
		if nic.PhysFN != "" {
			byMAC[mac] = localMACOwner{
				TargetType:  "local",
				TargetID:    "nic:" + nic.PhysFN,
				TargetLabel: nic.PhysFN,
				IfaceLabel:  nic.Name,
				ViaPF:       true,
			}
		} else {
			byMAC[mac] = localMACOwner{
				TargetType:  "local",
				TargetID:    "nic:" + nic.Name,
				TargetLabel: nic.Name,
				IfaceLabel:  nic.Name,
			}
		}
	}

	for _, vm := range in.VMs {
		if vm.Gateway != nil && vm.Gateway.Collected {
			for _, gif := range vm.Gateway.Ifaces {
				mac := normalizeSwitchMAC(gif.MAC)
				if mac == "" || gif.HostPCI == "" {
					continue
				}
				lbl := gif.HostPCI
				if gif.Name != "" {
					lbl += " (" + gif.Name + ")"
				}
				byMAC[mac] = localMACOwner{
					TargetType:     "local",
					TargetID:       "vfio:" + gif.HostPCI,
					TargetLabel:    lbl,
					IfaceLabel:     vm.Name + "/" + gif.Name,
					ViaPassthrough: true,
				}
			}
		}
	}
	return byMAC, ifaceNameByMAC
}

func correlateSwitchPorts(sw *SwitchStatus, in NetTopoInput) {
	if sw == nil || !sw.Reachable {
		return
	}
	byMAC, _ := buildLocalMACOwnerMap(in)
	hostName, _ := os.Hostname()
	portByName := map[string]*SwitchPort{}
	for i := range sw.Ports {
		portByName[sw.Ports[i].Name] = &sw.Ports[i]
		sw.Ports[i].MACs = nil
		sw.Ports[i].Peer = ""
	}

	type linkAcc struct {
		swPort      string
		targetType  string
		targetID    string
		targetLabel string
		peerIDs     map[string]bool
		ifaces      map[string]bool
		vlans       map[string]bool
		macs        map[string]bool
		method      string
	}
	grouped := map[string]*linkAcc{}
	order := []string{}
	portHasAnyHit := map[string]bool{}

	addHit := func(swPort, targetType, keySuffix string, owner localMACOwner, peerID, vlan, mac, method string) {
		key := swPort + "|" + keySuffix
		acc, ok := grouped[key]
		if !ok {
			acc = &linkAcc{
				swPort:      swPort,
				targetType:  targetType,
				targetID:    owner.TargetID,
				targetLabel: owner.TargetLabel,
				peerIDs:     map[string]bool{},
				ifaces:      map[string]bool{},
				vlans:       map[string]bool{},
				macs:        map[string]bool{},
				method:      method,
			}
			grouped[key] = acc
			order = append(order, key)
		}
		portHasAnyHit[swPort] = true
		if peerID != "" {
			acc.peerIDs[peerID] = true
		}
		if owner.IfaceLabel != "" {
			acc.ifaces[owner.IfaceLabel] = true
		}
		if vlan != "" {
			acc.vlans[vlan] = true
		}
		if mac != "" {
			acc.macs[mac] = true
		}
	}

	// Build remote compute hosts & cluster logical groups (deduplicating multi-plane hostnames).
	localIPs := extractLocalIPSet(in)
	remoteHosts := make([]HostNode, 0, len(in.Hosts))
	remoteByIP := map[string]HostNode{}
	type peerGroup struct {
		base    string
		primary HostNode
	}
	remoteByBase := map[string]*peerGroup{}
	for _, h := range in.Hosts {
		ip := net.ParseIP(strings.TrimSpace(h.IP))
		if ip == nil || localIPs[ip.String()] {
			continue
		}
		hc := HostNode{IP: ip.String(), Name: strings.TrimSpace(h.Name)}
		if hc.Name == "" {
			hc.Name = hc.IP
		}
		remoteHosts = append(remoteHosts, hc)
		remoteByIP[hc.IP] = hc
		base := canonicalClusterHostBase(hc.Name)
		if base == "" {
			base = hc.IP
		}
		pg, ok := remoteByBase[base]
		if !ok {
			remoteByBase[base] = &peerGroup{base: base, primary: hc}
		} else {
			curPlane := hasClusterPlanePrefix(pg.primary.Name)
			newPlane := hasClusterPlanePrefix(hc.Name)
			if (curPlane && !newPlane) || (curPlane == newPlane && hc.Name < pg.primary.Name) {
				pg.primary = hc
			}
		}
	}

	makePeerOwner := func(h HostNode, ifaceDesc string) (string, localMACOwner) {
		base := canonicalClusterHostBase(h.Name)
		if base == "" {
			base = h.IP
		}
		primary := h
		if pg, ok := remoteByBase[base]; ok {
			primary = pg.primary
		}
		return base, localMACOwner{
			TargetType:  "peer",
			TargetID:    "peer:" + primary.IP,
			TargetLabel: primary.Name,
			IfaceLabel:  ifaceDesc,
		}
	}

	// 1. Check LLDP neighbors if enabled on switch (both local host & compute nodes).
	lldpLocalPorts := map[string]bool{}
	lldpPeerHits := map[string]bool{}
	for _, nb := range sw.LLDPNeighbors {
		if nb.LocalPort == "" {
			continue
		}
		sysMatch := hostName != "" && (strings.EqualFold(nb.SysName, hostName) || strings.HasPrefix(strings.ToLower(nb.SysName), strings.ToLower(hostName)+"."))
		if sysMatch && nb.PeerPort != "" {
			owner := localMACOwner{
				TargetType:  "local",
				TargetID:    "nic:" + nb.PeerPort,
				TargetLabel: nb.PeerPort,
				IfaceLabel:  nb.PeerPort,
			}
			for _, nic := range in.Interfaces {
				if strings.EqualFold(nic.Name, nb.PeerPort) {
					if nic.PhysFN != "" {
						owner.TargetID = "nic:" + nic.PhysFN
						owner.TargetLabel = nic.PhysFN
					}
					break
				}
			}
			addHit(nb.LocalPort, "local", owner.TargetID, owner, "", "", nb.ChassisID, "LLDP")
			lldpLocalPorts[nb.LocalPort] = true
			continue
		}
		if rh, ok := matchHostNameOrBase(nb.SysName, remoteHosts); ok {
			ifaceLbl := nb.PeerPort
			if ifaceLbl == "" {
				ifaceLbl = rh.Name + " (" + rh.IP + ")"
			}
			base, owner := makePeerOwner(rh, ifaceLbl)
			addHit(nb.LocalPort, "peer", "peer:"+base, owner, "peer:"+rh.IP, "", normalizeSwitchMAC(nb.ChassisID), "LLDP (计算节点)")
			lldpPeerHits[nb.LocalPort+"|"+base] = true
		}
	}

	// 2. Match local interfaces/passthrough via switch MAC forwarding table (+ SR-IOV PF rollup).
	for _, me := range sw.MACTables {
		if sp, ok := portByName[me.Port]; ok {
			sp.MACs = append(sp.MACs, me.MAC)
		}
		if lldpLocalPorts[me.Port] {
			continue
		}
		owner, ok := byMAC[me.MAC]
		if !ok {
			continue
		}
		method := "MAC 表匹配"
		if owner.ViaPF {
			method = "MAC 表归并 (SR-IOV PF)"
		} else if owner.ViaPassthrough {
			method = "MAC 表匹配 (直通网卡)"
		}
		addHit(me.Port, "local", owner.TargetID, owner, "", me.VLAN, me.MAC, method)
	}

	// 3. Match compute nodes via switch ARP+MAC and fallback host ARP+switch MAC.
	type remoteARPBinding struct {
		hosts  []HostNode
		source string // "switch_arp" or "host_arp"
	}
	swARPMACs := map[string]*remoteARPBinding{}
	for _, arp := range sw.ARPTables {
		normMAC := normalizeSwitchMAC(arp.MAC)
		if normMAC == "" {
			continue
		}
		if _, isLocal := byMAC[normMAC]; isLocal {
			continue
		}
		rh, ok := remoteByIP[strings.TrimSpace(arp.IP)]
		if !ok {
			continue
		}
		// If switch ARP already points directly to a physical switch port, record it immediately.
		if arp.Iface != "" && looksLikeSwitchPort(arp.Iface) {
			canonPort := canonicalSwitchPort(arp.Iface)
			if _, okPort := portByName[canonPort]; okPort {
				base, owner := makePeerOwner(rh, rh.Name+" ("+rh.IP+")")
				if !lldpPeerHits[canonPort+"|"+base] {
					addHit(canonPort, "peer", "peer:"+base, owner, "peer:"+rh.IP, arp.VLAN, normMAC, "交换机 ARP/MAC (计算节点)")
				}
			}
		}
		b, okB := swARPMACs[normMAC]
		if !okB {
			b = &remoteARPBinding{source: "switch_arp"}
			swARPMACs[normMAC] = b
		}
		b.hosts = append(b.hosts, rh)
	}

	hostARPMACs := map[string]*remoteARPBinding{}
	for _, arp := range in.ARPs {
		normMAC := normalizeSwitchMAC(arp.MAC)
		if normMAC == "" {
			continue
		}
		if _, isLocal := byMAC[normMAC]; isLocal {
			continue
		}
		rh, ok := remoteByIP[strings.TrimSpace(arp.IP)]
		if !ok {
			continue
		}
		b, okB := hostARPMACs[normMAC]
		if !okB {
			b = &remoteARPBinding{source: "host_arp"}
			hostARPMACs[normMAC] = b
		}
		b.hosts = append(b.hosts, rh)
	}

	for _, me := range sw.MACTables {
		if _, isLocal := byMAC[me.MAC]; isLocal {
			continue
		}
		if b, ok := swARPMACs[me.MAC]; ok {
			for _, rh := range b.hosts {
				base, owner := makePeerOwner(rh, rh.Name+" ("+rh.IP+")")
				if !lldpPeerHits[me.Port+"|"+base] {
					addHit(me.Port, "peer", "peer:"+base, owner, "peer:"+rh.IP, me.VLAN, me.MAC, "交换机 ARP/MAC (计算节点)")
				}
			}
		}
		if b, ok := hostARPMACs[me.MAC]; ok {
			for _, rh := range b.hosts {
				base, owner := makePeerOwner(rh, rh.Name+" ("+rh.IP+")")
				if !lldpPeerHits[me.Port+"|"+base] {
					addHit(me.Port, "peer", "peer:"+base, owner, "peer:"+rh.IP, me.VLAN, me.MAC, "控制节点 ARP + 交换机 MAC (计算节点)")
				}
			}
		}
	}

	// 4. Fallback: match switch port description against compute node names for ports without MAC/LLDP hits.
	for i := range sw.Ports {
		sp := sw.Ports[i]
		if portHasAnyHit[sp.Name] || strings.TrimSpace(sp.Description) == "" {
			continue
		}
		if rh, ok := matchDescriptionHost(sp.Description, remoteHosts); ok {
			base, owner := makePeerOwner(rh, "端口描述: "+strings.TrimSpace(sp.Description))
			addHit(sp.Name, "peer", "peer:"+base, owner, "peer:"+rh.IP, sp.PVID, "", "端口描述匹配 (计算节点)")
		}
	}

	sw.HostLinks = make([]SwitchHostLink, 0, len(order))
	for _, key := range order {
		acc := grouped[key]
		ifaces := make([]string, 0, len(acc.ifaces))
		for k := range acc.ifaces {
			ifaces = append(ifaces, k)
		}
		sort.Strings(ifaces)
		peerIDs := make([]string, 0, len(acc.peerIDs))
		for k := range acc.peerIDs {
			peerIDs = append(peerIDs, k)
		}
		sort.Strings(peerIDs)
		vlans := make([]string, 0, len(acc.vlans))
		for k := range acc.vlans {
			vlans = append(vlans, k)
		}
		sort.Slice(vlans, func(i, j int) bool {
			vi, e1 := strconv.Atoi(vlans[i])
			vj, e2 := strconv.Atoi(vlans[j])
			if e1 == nil && e2 == nil {
				return vi < vj
			}
			return vlans[i] < vlans[j]
		})
		macs := make([]string, 0, len(acc.macs))
		for k := range acc.macs {
			macs = append(macs, k)
		}
		sort.Strings(macs)

		speed, mode, st := "", "", "up"
		if sp, ok := portByName[acc.swPort]; ok {
			speed = strings.TrimSuffix(sp.Speed, "(a)")
			switch sp.Type {
			case "T":
				mode = "Trunk"
			case "A":
				mode = "Access"
			case "H":
				mode = "Hybrid"
			default:
				mode = sp.Type
			}
			if !strings.EqualFold(sp.LinkState, "UP") {
				st = "down"
			}
			peerText := acc.targetLabel
			if len(ifaces) > 1 {
				peerText += fmt.Sprintf(" (%s)", strings.Join(ifaces, ", "))
			} else if len(ifaces) == 1 && ifaces[0] != acc.targetLabel {
				peerText += " (" + ifaces[0] + ")"
			}
			if sp.Peer != "" {
				sp.Peer += "; " + peerText
			} else {
				sp.Peer = peerText
			}
		}

		tType := acc.targetType
		if tType == "" {
			tType = "local"
		}
		sw.HostLinks = append(sw.HostLinks, SwitchHostLink{
			SwitchID:        sw.ID,
			SwitchName:      sw.Name,
			SwitchPort:      acc.swPort,
			Speed:           speed,
			Mode:            mode,
			VLANs:           strings.Join(vlans, ", "),
			TargetType:      tType,
			HostTargetID:    acc.targetID,
			HostTargetLabel: acc.targetLabel,
			PeerTargetIDs:   peerIDs,
			HostIfaces:      ifaces,
			Method:          acc.method,
			MatchedMACs:     macs,
			State:           st,
		})
	}
	sort.Slice(sw.HostLinks, func(i, j int) bool {
		li, lj := sw.HostLinks[i], sw.HostLinks[j]
		if li.TargetType != lj.TargetType {
			return li.TargetType == "local"
		}
		if li.SwitchPort != lj.SwitchPort {
			return li.SwitchPort < lj.SwitchPort
		}
		return li.HostTargetID < lj.HostTargetID
	})
	enrichSwitchMirrorAndTraffic(sw)
}

func switchAudit(ctx context.Context, r *Report, switches []SwitchStatus) Section {
	if len(switches) == 0 {
		cfgs := loadSwitchConfigs()
		if len(cfgs) == 0 {
			return sec("交换机监控", "不适用", "尚未配置接入交换机；可在「交换机监控」页面添加管理 IP 与只读账号。", "对象", "指标类别", "状态", "当前指标", "说明")
		}
		return sec("交换机监控", "不适用", "所有已配置交换机均处于未启用状态。", "对象", "指标类别", "状态", "当前指标", "说明")
	}

	s := sec("交换机监控", "已采集", "在本机通过 PTY SSH 只读采集上游接入交换机运行状态、硬件环境、端口错包与宿主机网口物理接线关联。", "对象", "指标类别", "状态", "当前指标", "说明")
	for _, sw := range switches {
		if !sw.Reachable {
			s.State = "采集受限"
			s.Rows = append(s.Rows, Row{
				"对象":   fmt.Sprintf("%s (%s)", sw.Name, sw.Host),
				"指标类别": "SSH 连接",
				"状态":   "异常",
				"当前指标": "采集失败",
				"说明":   sw.Error,
			})
			if r != nil {
				r.add("高风险", "交换机", fmt.Sprintf("%s (%s)", sw.Name, sw.Host), "无法通过 SSH 采集交换机状态："+sw.Error, "请检查控制节点到交换机管理口的网络连通性、VTY 余量及认证配置")
			}
			continue
		}

		modelLine := sw.Model
		if modelLine == "" {
			modelLine = "未知型号"
		}
		if sw.Uptime != "" {
			modelLine += " · 运行 " + sw.Uptime
		}
		verNote := sw.Version
		if sw.DetectedNOS != "" {
			if verNote != "" {
				verNote = sw.DetectedNOS + " · " + verNote
			} else {
				verNote = sw.DetectedNOS
			}
		}
		s.Rows = append(s.Rows, Row{
			"对象":   sw.Name,
			"指标类别": "整机信息",
			"状态":   "正常",
			"当前指标": modelLine,
			"说明":   verNote,
		})

		if sw.HasCPU || sw.HasMem {
			th := loadAlertThresholds()
			resSt := "正常"
			note := fmt.Sprintf("阈值 CPU < %d%% / 内存空闲 > %.0f%%", th.SwitchCPUWarn, th.SwitchMemFreeWarn)
			detail := fmt.Sprintf("CPU 5s=%d%% 1m=%d%% 5m=%d%% · 内存空闲 %.1f%% (%d MiB)", sw.CPU5s, sw.CPU1m, sw.CPU5m, sw.MemFreePct, sw.MemTotalKB/1024)
			if sw.CPU1m >= th.SwitchCPUWarn || (sw.HasMem && sw.MemFreePct <= th.SwitchMemFreeWarn) {
				resSt = "警告"
				note = "交换机控制面资源负载偏高"
				if r != nil {
					r.add("警告", "交换机", sw.Name, "交换机资源告警："+detail, "请登录交换机检查控制面协议风暴、广播风暴或路由振荡")
				}
			}
			s.Rows = append(s.Rows, Row{
				"对象":   sw.Name,
				"指标类别": "CPU 与内存",
				"状态":   resSt,
				"当前指标": detail,
				"说明":   note,
			})
		}

		if sw.PowerSummary != "" {
			st := "正常"
			note := "供电冗余正常"
			if sw.PowerAlert != "" {
				st = "异常"
				note = sw.PowerAlert
				if r != nil {
					r.add("高风险", "交换机", sw.Name, "交换机电源异常："+sw.PowerAlert, "请立即检查机柜 PDU 供电线缆与交换机电源模块状态")
				}
			}
			s.Rows = append(s.Rows, Row{"对象": sw.Name, "指标类别": "电源", "状态": st, "当前指标": sw.PowerSummary, "说明": note})
		}

		if sw.FanSummary != "" {
			st := "正常"
			note := "散热风扇运转正常"
			if sw.FanAlert != "" {
				st = "异常"
				note = sw.FanAlert
				if r != nil {
					r.add("高风险", "交换机", sw.Name, "交换机风扇异常："+sw.FanAlert, "请检查交换机风扇框在位及运转情况")
				}
			}
			s.Rows = append(s.Rows, Row{"对象": sw.Name, "指标类别": "风扇", "状态": st, "当前指标": sw.FanSummary, "说明": note})
		}

		if sw.TempSummary != "" {
			st := "正常"
			note := "温度处于安全区间"
			if sw.TempAlert != "" {
				if strings.Contains(sw.TempAlert, "严重") {
					st = "异常"
					if r != nil {
						r.add("高风险", "交换机", sw.Name, "交换机温度严重告警："+sw.TempAlert, "请立即检查机房散热风道及环境温度")
					}
				} else {
					st = "警告"
					if r != nil {
						r.add("警告", "交换机", sw.Name, "交换机温度告警："+sw.TempAlert, "请检查机柜散热风道")
					}
				}
				note = sw.TempAlert
			}
			s.Rows = append(s.Rows, Row{"对象": sw.Name, "指标类别": "温度传感器", "状态": st, "当前指标": sw.TempSummary, "说明": note})
		}

		upCnt, errCnt, deltaCnt := 0, 0, 0
		var errPorts, deltaPorts []string
		for _, p := range sw.Ports {
			if strings.EqualFold(p.LinkState, "UP") {
				upCnt++
			}
			if p.InErr > 0 || p.OutErr > 0 {
				errCnt++
				errPorts = append(errPorts, fmt.Sprintf("%s(In:%d/Out:%d)", p.Name, p.InErr, p.OutErr))
			}
			if p.ErrDeltaValid && (p.InErrDelta > 0 || p.OutErrDelta > 0) {
				deltaCnt++
				deltaPorts = append(deltaPorts, fmt.Sprintf("%s(+%d/+%d)", p.Name, p.InErrDelta, p.OutErrDelta))
			}
		}
		pSt := "正常"
		pNote := fmt.Sprintf("物理端口总数 %d，无错包计数", len(sw.Ports))
		if deltaCnt > 0 {
			pSt = "异常"
			pNote = "实时新增错包端口: " + strings.Join(deltaPorts, ", ")
			if errCnt > deltaCnt {
				pNote += " | 累计错包: " + strings.Join(errPorts, ", ")
			}
			if r != nil {
				r.add("高风险", "交换机", sw.Name, "交换机端口错包正在持续增长（实时链路异常）："+strings.Join(deltaPorts, ", "), "链路正在产生实时误码/丢包，请立即排查对应端口光模块光衰、光纤跳线、网线及双工协商")
			}
		} else if errCnt > 0 {
			pSt = "警告"
			if sw.ErrBaselineAt != "" {
				pNote = "存在历史错包端口（本次增量 +0）: " + strings.Join(errPorts, ", ")
				if r != nil {
					r.add("警告", "交换机", sw.Name, "交换机端口存在历史错包计数（本次增量 +0）："+strings.Join(errPorts, ", "), "若为历史光纤插拔残留可继续观察；若后续增量上升需排查光模块光衰与跳线")
				}
			} else {
				pNote = "存在错包端口: " + strings.Join(errPorts, ", ")
				if r != nil {
					r.add("警告", "交换机", sw.Name, "交换机端口存在错误帧计数："+strings.Join(errPorts, ", "), "请排查对应端口光模块光衰、光纤跳线及双工协商模式")
				}
			}
		}
		s.Rows = append(s.Rows, Row{
			"对象":   sw.Name,
			"指标类别": "物理端口汇总",
			"状态":   pSt,
			"当前指标": fmt.Sprintf("UP %d / 总数 %d · 实时新增错包 %d · 累计错包 %d", upCnt, len(sw.Ports), deltaCnt, errCnt),
			"说明":   pNote,
		})

		var localParts, peerParts []string
		for _, l := range sw.HostLinks {
			seg := fmt.Sprintf("%s(%s) ↔ %s", l.SwitchPort, l.Speed, l.HostTargetLabel)
			if l.TargetType == "peer" || strings.HasPrefix(l.HostTargetID, "peer:") {
				peerParts = append(peerParts, seg)
			} else {
				localParts = append(localParts, seg)
			}
		}
		linkText := "暂未匹配到本机活跃 MAC（可能链路闲置或尚未产生流量）"
		if len(localParts) > 0 {
			linkText = strings.Join(localParts, "; ")
		}
		s.Rows = append(s.Rows, Row{
			"对象":   sw.Name,
			"指标类别": "本机网口接线",
			"状态":   "正常",
			"当前指标": fmt.Sprintf("已关联 %d 条本机接线", len(localParts)),
			"说明":   linkText,
		})
		if len(peerParts) > 0 {
			s.Rows = append(s.Rows, Row{
				"对象":   sw.Name,
				"指标类别": "计算节点接线",
				"状态":   "正常",
				"当前指标": fmt.Sprintf("已关联 %d 条节点接线", len(peerParts)),
				"说明":   strings.Join(peerParts, "; "),
			})
		}

		if len(sw.Transceivers) > 0 {
			txSt := "正常"
			warnCnt, badCnt := 0, 0
			var txAlerts, txPreview []string
			for _, tr := range sw.Transceivers {
				tag := tr.Port
				if tr.PartNumber != "" {
					tag += "(" + tr.PartNumber + ")"
				} else if tr.Type != "" {
					tag += "(" + tr.Type + ")"
				}
				if tr.RxPowerDBm != "" || tr.TxPowerDBm != "" {
					tag += fmt.Sprintf(" Tx:%s Rx:%s dBm", tr.TxPowerDBm, tr.RxPowerDBm)
				}
				txPreview = append(txPreview, tag)
				if tr.Status == "异常" {
					badCnt++
					txAlerts = append(txAlerts, tr.Port+": "+tr.Alert)
				} else if tr.Status == "警告" {
					warnCnt++
					txAlerts = append(txAlerts, tr.Port+": "+tr.Alert)
				}
			}
			if badCnt > 0 {
				txSt = "异常"
				if r != nil {
					r.add("高风险", "交换机", sw.Name, "交换机光模块光衰或状态异常："+strings.Join(txAlerts, "; "), "请检查对应端口光纤跳线端面清洁度、弯曲半径及光模块寿命")
				}
			} else if warnCnt > 0 {
				txSt = "警告"
				if r != nil {
					r.add("警告", "交换机", sw.Name, "交换机光模块光衰告警："+strings.Join(txAlerts, "; "), "请关注交换机与服务器对端光衰变化趋势")
				}
			}
			txDesc := strings.Join(txPreview, "; ")
			if len(txAlerts) > 0 {
				txDesc = strings.Join(txAlerts, "; ") + " | " + txDesc
			}
			s.Rows = append(s.Rows, Row{
				"对象":   sw.Name,
				"指标类别": "光模块与光衰",
				"状态":   txSt,
				"当前指标": fmt.Sprintf("光模块 %d 个 · 异常 %d / 警告 %d", len(sw.Transceivers), badCnt, warnCnt),
				"说明":   clipRunes(txDesc, 400),
			})
		}

		if len(sw.VLANs) > 0 {
			withPorts := 0
			var vParts []string
			for _, vl := range sw.VLANs {
				if len(vl.Ports) > 0 {
					withPorts++
				}
				label := "VLAN " + vl.ID
				if vl.SVIIP != "" {
					label += "(" + vl.SVIIP + ")"
				}
				if len(vl.Ports) > 0 {
					preview := strings.Join(vl.Ports, ",")
					if len(vl.Ports) > 4 {
						preview = strings.Join(vl.Ports[:4], ",") + "等" + fmt.Sprint(len(vl.Ports)) + "口"
					}
					vParts = append(vParts, label+":["+preview+"]")
				} else {
					vParts = append(vParts, label+":无活跃成员口")
				}
			}
			s.Rows = append(s.Rows, Row{
				"对象":   sw.Name,
				"指标类别": "VLAN 与端口映射",
				"状态":   "正常",
				"当前指标": fmt.Sprintf("VLAN %d 个（%d 个已关联端口）", len(sw.VLANs), withPorts),
				"说明":   clipRunes(strings.Join(vParts, "; "), 400),
			})
		}

		if len(sw.MirrorSessions) > 0 {
			var mParts []string
			for _, ms := range sw.MirrorSessions {
				srcCnt := len(ms.SourceBoth) + len(ms.SourceInbound) + len(ms.SourceOutbound)
				dst := ms.MonitorPort
				if dst == "" {
					dst = "未指定目的口"
				}
				seg := fmt.Sprintf("组%s:%s<-%d源口", ms.GroupID, dst, srcCnt)
				if ms.Description != "" {
					seg += "(" + ms.Description + ")"
				}
				mParts = append(mParts, seg)
			}
			s.Rows = append(s.Rows, Row{
				"对象":   sw.Name,
				"指标类别": "流量镜像与采集口",
				"状态":   "正常",
				"当前指标": fmt.Sprintf("镜像会话 %d 个", len(sw.MirrorSessions)),
				"说明":   clipRunes(strings.Join(mParts, "; "), 400),
			})
		}
	}
	return s
}
