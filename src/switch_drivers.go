package main

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type SwitchCommandSlot struct {
	Key        string
	Candidates []string
}

type SwitchDriver interface {
	ID() string
	DisplayName() string
	DisablePagerCmds() []string
	ExitCmd() string
	CommandPlan() []SwitchCommandSlot
	Parse(cfg SwitchConfig, outputs map[string]string) SwitchStatus
}

func isSwitchCLIError(out string) bool {
	low := strings.ToLower(strings.TrimSpace(out))
	if low == "" {
		return false
	}
	errPhrases := []string{
		"unrecognized command",
		"invalid input",
		"wrong parameter",
		"ambiguous command",
		"incomplete command",
		"unknown command",
		"command not found",
		"% error",
		"% invalid",
		"% unrecognized",
		"% ambiguous",
		"% incomplete",
		"error: unrecognized",
		"error: wrong",
		"error: too many",
		"error: incomplete",
	}
	for _, p := range errPhrases {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

func resolveSwitchDriverByName(name string) SwitchDriver {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "h3c_comware7", "comware7", "h3c":
		return h3cComware7Driver{}
	case "h3c_comware5", "comware5":
		return h3cComware5Driver{}
	case "huawei_vrp", "huawei", "vrp", "huawei_ce":
		return huaweiVRPDriver{}
	case "ruijie_rgos", "ruijie", "rgos":
		return ruijieRGOSDriver{}
	case "cisco_ios", "cisco", "ios", "ios-xe":
		return ciscoIOSDriver{}
	case "cisco_nxos", "nxos", "nx-os":
		return ciscoNXOSDriver{}
	case "sonic":
		return sonicDriver{}
	default:
		return nil
	}
}

func looksLikeHuaweiPort(p string) bool {
	return strings.HasPrefix(p, "GE") || strings.HasPrefix(p, "XGE") ||
		strings.HasPrefix(p, "10GE") || strings.HasPrefix(p, "25GE") ||
		strings.HasPrefix(p, "40GE") || strings.HasPrefix(p, "100GE") ||
		strings.HasPrefix(p, "Eth-Trunk") || strings.HasPrefix(p, "MEth") ||
		strings.HasPrefix(p, "Eth")
}

func looksLikeSwitchPort(token string) bool {
	t := canonicalSwitchPort(token)
	if t == "" || strings.EqualFold(t, "CPU") || strings.EqualFold(t, "Drop") {
		return false
	}
	prefixes := []string{"GE", "XGE", "25GE", "40GE", "100GE", "Fa", "Eth", "BAGG", "RAGG", "Po", "Eth-Trunk"}
	for _, pf := range prefixes {
		if strings.HasPrefix(t, pf) && len(t) > len(pf) {
			return true
		}
	}
	return false
}

func matchDriverFromFingerprint(banner, prompt, dispVer, showVer string) SwitchDriver {
	allDisp := strings.ToLower(banner + "\n" + dispVer)
	if dispVer != "" && !isSwitchCLIError(dispVer) {
		switch {
		case strings.Contains(allDisp, "comware software, version 5") || strings.Contains(allDisp, "comware software") && strings.Contains(allDisp, "version 5."):
			return h3cComware5Driver{}
		case strings.Contains(allDisp, "comware") || strings.Contains(allDisp, "h3c"):
			return h3cComware7Driver{}
		case strings.Contains(allDisp, "huawei") || strings.Contains(allDisp, "versatile routing platform") || strings.Contains(allDisp, "vrp (r)") || strings.Contains(allDisp, "cloudengine"):
			return huaweiVRPDriver{}
		}
	}

	allShow := strings.ToLower(banner + "\n" + showVer)
	if showVer != "" && !isSwitchCLIError(showVer) {
		switch {
		case strings.Contains(allShow, "sonic software version") || strings.Contains(allShow, "hwsku:"):
			return sonicDriver{}
		case strings.Contains(allShow, "nx-os") || strings.Contains(allShow, "cisco nexus"):
			return ciscoNXOSDriver{}
		case strings.Contains(allShow, "ruijie") || strings.Contains(allShow, "rgos"):
			return ruijieRGOSDriver{}
		case strings.Contains(allShow, "cisco ios") || strings.Contains(allShow, "internetwork operating system"):
			return ciscoIOSDriver{}
		}
	}

	// Fallback hints from banner/prompt alone when version commands were sparse.
	lowBP := strings.ToLower(banner + "\n" + prompt)
	switch {
	case strings.Contains(lowBP, "sonic") || (strings.Contains(prompt, "@") && strings.HasSuffix(prompt, "$")):
		return sonicDriver{}
	case strings.Contains(lowBP, "nexus") || strings.Contains(lowBP, "nx-os"):
		return ciscoNXOSDriver{}
	case strings.Contains(lowBP, "cisco"):
		return ciscoIOSDriver{}
	case strings.Contains(lowBP, "ruijie") || strings.Contains(lowBP, "rgos"):
		return ruijieRGOSDriver{}
	case strings.Contains(lowBP, "huawei") || strings.Contains(lowBP, "vrp"):
		return huaweiVRPDriver{}
	default:
		return h3cComware7Driver{}
	}
}

func detectSwitchDriver(sess switchSession, preferredVendor string) (SwitchDriver, map[string]string) {
	pre := map[string]string{}
	pref := strings.ToLower(strings.TrimSpace(preferredVendor))
	banner := sess.Banner()
	prompt := sess.Prompt()

	if pref != "" && pref != "auto" {
		if pref == "h3c" {
			// Auto-distinguish Comware 7 vs Comware 5 when legacy "h3c" is stored.
			lowB := strings.ToLower(banner)
			if strings.Contains(lowB, "version 5") {
				return h3cComware5Driver{}, pre
			}
			_, _ = sess.Exec("screen-length disable", 3*time.Second)
			out, _ := sess.Exec("display version", 6*time.Second)
			if out != "" && !isSwitchCLIError(out) {
				pre["version"] = out
				if strings.Contains(strings.ToLower(out), "version 5") {
					return h3cComware5Driver{}, pre
				}
			}
			return h3cComware7Driver{}, pre
		}
		if drv := resolveSwitchDriverByName(pref); drv != nil {
			return drv, pre
		}
	}

	lowBP := strings.ToLower(banner + "\n" + prompt)
	showFirst := (strings.Contains(prompt, "@") && (strings.HasSuffix(prompt, "$") || strings.HasSuffix(prompt, "#"))) ||
		strings.Contains(lowBP, "sonic") ||
		strings.Contains(lowBP, "ruijie") ||
		strings.Contains(lowBP, "rgos") ||
		strings.Contains(lowBP, "cisco") ||
		strings.Contains(lowBP, "nexus") ||
		(!strings.HasPrefix(prompt, "<") && strings.HasSuffix(prompt, "#") && !strings.Contains(lowBP, "h3c") && !strings.Contains(lowBP, "huawei"))

	var dispVer, showVer string
	if showFirst {
		showVer, _ = sess.Exec("show version", 6*time.Second)
		if showVer == "" || isSwitchCLIError(showVer) {
			dispVer, _ = sess.Exec("display version", 6*time.Second)
		}
	} else {
		dispVer, _ = sess.Exec("display version", 6*time.Second)
		if dispVer == "" || isSwitchCLIError(dispVer) {
			showVer, _ = sess.Exec("show version", 6*time.Second)
		}
	}

	drv := matchDriverFromFingerprint(banner, prompt, dispVer, showVer)
	switch drv.(type) {
	case h3cComware7Driver, h3cComware5Driver, huaweiVRPDriver:
		if dispVer != "" && !isSwitchCLIError(dispVer) {
			pre["version"] = dispVer
		}
	default:
		if showVer != "" && !isSwitchCLIError(showVer) {
			pre["version"] = showVer
		}
	}
	return drv, pre
}

func collectWithDriver(ctx context.Context, sess switchSession, cfg SwitchConfig, drv SwitchDriver, preOutputs map[string]string) SwitchStatus {
	for _, pagerCmd := range drv.DisablePagerCmds() {
		if ctx.Err() != nil {
			break
		}
		_, _ = sess.Exec(pagerCmd, 3*time.Second)
	}

	outputs := make(map[string]string)
	for k, v := range preOutputs {
		outputs[k] = v
	}

	for _, slot := range drv.CommandPlan() {
		if ctx.Err() != nil {
			break
		}
		if existing := outputs[slot.Key]; existing != "" && !isSwitchCLIError(existing) {
			continue
		}
		for _, cmd := range slot.Candidates {
			if ctx.Err() != nil {
				break
			}
			out, _ := sess.Exec(cmd, 6*time.Second)
			if strings.TrimSpace(out) != "" && !isSwitchCLIError(out) {
				outputs[slot.Key] = out
				break
			}
			if _, has := outputs[slot.Key]; !has {
				outputs[slot.Key] = out
			}
		}
	}

	sw := drv.Parse(cfg, outputs)
	sw.Driver = drv.ID()
	sw.DetectedNOS = drv.DisplayName()
	enrichSwitchVLANsAndSVIs(&sw)
	enrichSwitchMirrorAndTraffic(&sw)
	if sw.CollectedAt == "" {
		sw.CollectedAt = formatRFC3339CST(time.Now())
	}
	return sw
}

func newBaseSwitchStatus(cfg SwitchConfig, drv SwitchDriver) SwitchStatus {
	return SwitchStatus{
		ID:          cfg.ID,
		Name:        cfg.Name,
		Host:        cfg.Host,
		Port:        cfg.Port,
		Vendor:      cfg.Vendor,
		Driver:      drv.ID(),
		DetectedNOS: drv.DisplayName(),
		Reachable:   true,
		CollectedAt: formatRFC3339CST(time.Now()),
	}
}

func slotsOutput(outputs map[string]string, key string, legacyCmds ...string) string {
	if v := outputs[key]; v != "" {
		return v
	}
	for _, c := range legacyCmds {
		if v := outputs[c]; v != "" {
			return v
		}
	}
	return ""
}

// ---------- Shared Table Parsers Across Vendors ----------

func normalizeCLIStatusToUpDown(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case low == "up" || low == "connected" || low == "connect":
		return "UP"
	case strings.Contains(low, "adm") || strings.Contains(low, "disabled") || strings.Contains(low, "err-disable"):
		return "ADM"
	default:
		return "DOWN"
	}
}

func normalizeSpacedPortFields(fields []string) []string {
	if len(fields) < 2 {
		return fields
	}
	portTokenRe := regexp.MustCompile(`^\d+(?:/\d+)+$`)
	out := make([]string, 0, len(fields))
	for i := 0; i < len(fields); i++ {
		if i+1 < len(fields) && portTokenRe.MatchString(fields[i+1]) && looksLikeSwitchPort(fields[i]+fields[i+1]) {
			out = append(out, fields[i]+fields[i+1])
			i++
			continue
		}
		out = append(out, fields[i])
	}
	return out
}

func parseGenericMACAndARP(macOut, arpOut string, sw *SwitchStatus) {
	seenMAC := map[string]bool{}
	for _, raw := range strings.Split(strings.ReplaceAll(macOut, "\r\n", "\n"), "\n") {
		fields := normalizeSpacedPortFields(strings.Fields(raw))
		if len(fields) < 3 {
			continue
		}
		mac, vlan, port := "", "", ""
		for _, f := range fields {
			if mac == "" {
				if m := normalizeSwitchMAC(f); m != "" {
					mac = m
					continue
				}
			}
			if vlan == "" {
				if v, err := strconv.Atoi(f); err == nil && v >= 1 && v <= 4094 {
					vlan = f
					continue
				}
			}
			if looksLikeSwitchPort(f) {
				port = canonicalSwitchPort(f)
			}
		}
		if mac == "" || port == "" {
			continue
		}
		key := mac + "|" + vlan + "|" + port
		if seenMAC[key] {
			continue
		}
		seenMAC[key] = true
		sw.MACTables = append(sw.MACTables, SwitchMAC{
			MAC:  mac,
			VLAN: vlan,
			Port: port,
		})
	}

	ipv4Re := regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)
	for _, raw := range strings.Split(strings.ReplaceAll(arpOut, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 3 {
			continue
		}
		ip, mac, iface := "", "", ""
		for _, f := range fields {
			if ip == "" && ipv4Re.MatchString(f) {
				ip = f
				continue
			}
			if mac == "" {
				if m := normalizeSwitchMAC(f); m != "" {
					mac = m
					continue
				}
			}
			if strings.HasPrefix(strings.ToLower(f), "vlan") || looksLikeSwitchPort(f) {
				iface = canonicalSwitchPort(f)
			}
		}
		if ip != "" && mac != "" {
			sw.ARPTables = append(sw.ARPTables, SwitchARP{
				IP:    ip,
				MAC:   mac,
				Iface: iface,
			})
		}
	}
}

func parseGenericLLDPTable(out string, sw *SwitchStatus) {
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "-") || strings.HasPrefix(l, "Capability") || strings.HasPrefix(l, "Total ") {
			continue
		}
		fields := strings.Fields(l)
		if len(fields) < 3 {
			continue
		}
		low0 := strings.ToLower(fields[0])
		if low0 == "device" || low0 == "local" || low0 == "interface" || low0 == "there" {
			continue
		}
		var locPort, peerPort, sysName string
		if looksLikeSwitchPort(fields[0]) {
			locPort = canonicalSwitchPort(fields[0])
			sysName = fields[1]
			peerPort = fields[len(fields)-1]
		} else if len(fields) >= 4 && looksLikeSwitchPort(fields[1]) {
			sysName = fields[0]
			locPort = canonicalSwitchPort(fields[1])
			peerPort = fields[len(fields)-1]
		}
		if locPort == "" {
			continue
		}
		sw.LLDPNeighbors = append(sw.LLDPNeighbors, SwitchLLDPNeighbor{
			LocalPort: locPort,
			PeerPort:  peerPort,
			SysName:   sysName,
		})
	}
}

func parseStatusRowsAndErrors(statusOut, errOut string, sw *SwitchStatus) {
	portIdx := map[string]int{}
	for _, raw := range strings.Split(strings.ReplaceAll(statusOut, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "-") {
			continue
		}
		fields := normalizeSpacedPortFields(strings.Fields(l))
		if len(fields) < 4 || !looksLikeSwitchPort(fields[0]) {
			continue
		}
		pName := canonicalSwitchPort(fields[0])
		// Locate status token (connected/notconnect/disabled/err-disable/up/down)
		stIdx := -1
		for i := 1; i < len(fields); i++ {
			low := strings.ToLower(fields[i])
			if low == "connected" || low == "notconnect" || low == "disabled" || low == "err-disable" || low == "sfpabsent" || low == "up" || low == "down" {
				stIdx = i
				break
			}
		}
		if stIdx < 0 {
			continue
		}
		linkSt := normalizeCLIStatusToUpDown(fields[stIdx])
		pvid, duplex, speed := "", "", ""
		desc := ""
		if stIdx > 1 {
			desc = strings.Join(fields[1:stIdx], " ")
		}
		if stIdx+1 < len(fields) {
			pvid = fields[stIdx+1]
		}
		if stIdx+2 < len(fields) {
			duplex = fields[stIdx+2]
		}
		if stIdx+3 < len(fields) {
			speed = fields[stIdx+3]
		}
		pType := "Access"
		if strings.EqualFold(pvid, "trunk") || strings.EqualFold(pvid, "routed") {
			pType = strings.Title(strings.ToLower(pvid))
		}
		p := SwitchPort{
			Name:        pName,
			LinkState:   linkSt,
			Speed:       speed,
			Duplex:      duplex,
			Type:        pType,
			PVID:        pvid,
			Description: desc,
		}
		if idx, ok := portIdx[p.Name]; ok {
			sw.Ports[idx] = p
		} else {
			portIdx[p.Name] = len(sw.Ports)
			sw.Ports = append(sw.Ports, p)
		}
	}

	for _, raw := range strings.Split(strings.ReplaceAll(errOut, "\r\n", "\n"), "\n") {
		fields := normalizeSpacedPortFields(strings.Fields(raw))
		if len(fields) < 2 || !looksLikeSwitchPort(fields[0]) {
			continue
		}
		pName := canonicalSwitchPort(fields[0])
		idx, ok := portIdx[pName]
		if !ok {
			continue
		}
		var nums []uint64
		for _, f := range fields[1:] {
			v, err := strconv.ParseUint(f, 10, 64)
			if err == nil {
				nums = append(nums, v)
			}
		}
		if len(nums) >= 6 {
			// Standard 6-column summary: Align-Err, FCS-Err, Xmit-Err, Rcv-Err, UnderSize, OutDiscards
			sw.Ports[idx].InErr = nums[0] + nums[1] + nums[3] + nums[4]
			sw.Ports[idx].OutErr = nums[2] + nums[5]
		} else if len(nums) >= 2 {
			var sumIn, sumOut uint64
			mid := len(nums) / 2
			for i, v := range nums {
				if i < mid {
					sumIn += v
				} else {
					sumOut += v
				}
			}
			sw.Ports[idx].InErr = sumIn
			sw.Ports[idx].OutErr = sumOut
		}
	}
}

func parseSimpleIPIntBrief(out string, sw *SwitchStatus) {
	ipv4Re := regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+`)
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 3 {
			continue
		}
		name := fields[0]
		low := strings.ToLower(name)
		if !strings.HasPrefix(low, "vlan") {
			continue
		}
		ip := ""
		linkSt := "UP"
		for _, f := range fields[1:] {
			if ip == "" && ipv4Re.MatchString(f) {
				ip, _, _ = strings.Cut(f, "/")
				continue
			}
			fl := strings.ToLower(f)
			if fl == "up" || fl == "down" || fl == "administratively" {
				if fl == "up" {
					linkSt = "UP"
				} else {
					linkSt = "DOWN"
				}
			}
		}
		if ip == "" && len(sw.SVIs) > 0 {
			continue
		}
		vlanID := extractSVIVlanID("", name)
		sw.SVIs = append(sw.SVIs, SwitchSVI{
			Name:      name,
			VLAN:      vlanID,
			IP:        ip,
			LinkState: linkSt,
		})
	}
}

var (
	vlanPortSuffixRe = regexp.MustCompile(`\([A-Za-z0-9/+-]+\)$`)
	portTrailingRe   = regexp.MustCompile(`^(.+?)(\d+)$`)
	trailingDigitsRe = regexp.MustCompile(`(\d+)$`)
)

func parseValidVLANID(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 4094 {
		return "", false
	}
	return strconv.Itoa(n), true
}

func extractSVIVlanID(rawVLAN, name string) string {
	if id, ok := parseValidVLANID(rawVLAN); ok {
		return id
	}
	low := strings.ToLower(strings.TrimSpace(name))
	for _, p := range []string{"vlan-interface", "vlanif", "vlan"} {
		if strings.HasPrefix(low, p) {
			low = strings.TrimLeft(strings.TrimPrefix(low, p), " -_:")
			break
		}
	}
	if id, ok := parseValidVLANID(low); ok {
		return id
	}
	if m := trailingDigitsRe.FindStringSubmatch(low); len(m) >= 2 {
		if id, ok := parseValidVLANID(m[1]); ok {
			return id
		}
	}
	return strings.TrimSpace(rawVLAN)
}

func cleanVLANPortToken(tok string) string {
	s := strings.TrimSpace(tok)
	s = strings.Trim(s, ",;")
	s = vlanPortSuffixRe.ReplaceAllString(s, "")
	s = strings.Trim(s, ",;")
	low := strings.ToLower(s)
	if low == "" || low == "none" || low == "-" || low == "--" || low == "null" {
		return ""
	}
	p := canonicalSwitchPort(s)
	if !looksLikeSwitchPort(p) {
		return ""
	}
	return p
}

func expandSwitchPortRange(p1, p2 string) []string {
	m1 := portTrailingRe.FindStringSubmatch(p1)
	m2 := portTrailingRe.FindStringSubmatch(p2)
	if len(m1) == 3 && len(m2) == 3 && m1[1] == m2[1] {
		n1, e1 := strconv.Atoi(m1[2])
		n2, e2 := strconv.Atoi(m2[2])
		if e1 == nil && e2 == nil && n2 >= n1 && n2-n1 <= 128 {
			out := make([]string, 0, n2-n1+1)
			for i := n1; i <= n2; i++ {
				out = append(out, m1[1]+strconv.Itoa(i))
			}
			return out
		}
	}
	if p1 == p2 {
		return []string{p1}
	}
	return []string{p1, p2}
}

func parseVLANPortTokens(raw string) []string {
	cleaned := strings.NewReplacer(",", " ", ";", " ").Replace(raw)
	toks := strings.Fields(cleaned)
	var out []string
	for i := 0; i < len(toks); i++ {
		if i+2 < len(toks) && strings.EqualFold(toks[i+1], "to") {
			p1 := cleanVLANPortToken(toks[i])
			p2 := cleanVLANPortToken(toks[i+2])
			if p1 != "" && p2 != "" {
				out = append(out, expandSwitchPortRange(p1, p2)...)
				i += 2
				continue
			}
		}
		if p := cleanVLANPortToken(toks[i]); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func naturalPortLess(a, b string) bool {
	ia, ib := 0, 0
	for ia < len(a) && ib < len(b) {
		da := a[ia] >= '0' && a[ia] <= '9'
		db := b[ib] >= '0' && b[ib] <= '9'
		if da && db {
			ja, jb := ia, ib
			for ja < len(a) && a[ja] >= '0' && a[ja] <= '9' {
				ja++
			}
			for jb < len(b) && b[jb] >= '0' && b[jb] <= '9' {
				jb++
			}
			na, _ := strconv.Atoi(a[ia:ja])
			nb, _ := strconv.Atoi(b[ib:jb])
			if na != nb {
				return na < nb
			}
			if ja-ia != jb-ib {
				return (ja - ia) < (jb - ib)
			}
			ia, ib = ja, jb
			continue
		}
		if da != db {
			return !da
		}
		ja, jb := ia, ib
		for ja < len(a) && (a[ja] < '0' || a[ja] > '9') {
			ja++
		}
		for jb < len(b) && (b[jb] < '0' || b[jb] > '9') {
			jb++
		}
		sa, sb := strings.ToLower(a[ia:ja]), strings.ToLower(b[ib:jb])
		if sa != sb {
			return sa < sb
		}
		ia, ib = ja, jb
	}
	return len(a) < len(b)
}

func uniqueSortedSwitchPorts(groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		for _, p := range g {
			p = strings.TrimSpace(p)
			if p != "" && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return naturalPortLess(out[i], out[j])
	})
	return out
}

type vlanBuilder struct {
	vlans map[string]*SwitchVLAN
}

func newVLANBuilder() *vlanBuilder {
	return &vlanBuilder{vlans: map[string]*SwitchVLAN{}}
}

func (b *vlanBuilder) ensure(vid string) *SwitchVLAN {
	id, ok := parseValidVLANID(vid)
	if !ok {
		return nil
	}
	if v, exists := b.vlans[id]; exists {
		return v
	}
	v := &SwitchVLAN{ID: id}
	b.vlans[id] = v
	return v
}

func (b *vlanBuilder) list() []SwitchVLAN {
	out := make([]SwitchVLAN, 0, len(b.vlans))
	for _, v := range b.vlans {
		v.UntaggedPorts = uniqueSortedSwitchPorts(v.UntaggedPorts)
		v.TaggedPorts = uniqueSortedSwitchPorts(v.TaggedPorts)
		v.Ports = uniqueSortedSwitchPorts(v.Ports, v.UntaggedPorts, v.TaggedPorts)
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		ni, _ := strconv.Atoi(out[i].ID)
		nj, _ := strconv.Atoi(out[j].ID)
		return ni < nj
	})
	return out
}

func parseH3CVLANAll(lines []string) []SwitchVLAN {
	b := newVLANBuilder()
	var cur *SwitchVLAN
	portMode := ""
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if m := regexp.MustCompile(`(?i)^VLAN\s+ID\s*:\s*(\d+)`).FindStringSubmatch(l); len(m) >= 2 {
			cur = b.ensure(m[1])
			portMode = ""
			continue
		}
		if cur == nil {
			continue
		}
		if strings.Contains(l, ":") {
			k, v, hasColon := strings.Cut(l, ":")
			kl := strings.ToLower(strings.TrimSpace(k))
			val := strings.TrimSpace(v)
			if hasColon && !looksLikeSwitchPort(strings.TrimSpace(k)) {
				switch {
				case kl == "name":
					portMode = ""
					if val != "" && !strings.EqualFold(val, "none") && (cur.Name == "" || !strings.HasPrefix(strings.ToUpper(val), "VLAN ")) {
						cur.Name = val
					}
					continue
				case kl == "description":
					portMode = ""
					if val != "" && !strings.EqualFold(val, "none") && (cur.Name == "" || strings.HasPrefix(strings.ToUpper(cur.Name), "VLAN ")) {
						cur.Name = val
					}
					continue
				case kl == "vlan status" || kl == "status":
					portMode = ""
					cur.Status = val
					continue
				case kl == "tagged ports":
					portMode = "tagged"
					cur.TaggedPorts = append(cur.TaggedPorts, parseVLANPortTokens(val)...)
					continue
				case kl == "untagged ports":
					portMode = "untagged"
					cur.UntaggedPorts = append(cur.UntaggedPorts, parseVLANPortTokens(val)...)
					continue
				case kl == "ports":
					portMode = "untagged"
					cur.UntaggedPorts = append(cur.UntaggedPorts, parseVLANPortTokens(val)...)
					continue
				default:
					portMode = ""
					continue
				}
			}
		}
		if portMode == "tagged" {
			cur.TaggedPorts = append(cur.TaggedPorts, parseVLANPortTokens(l)...)
		} else if portMode == "untagged" {
			cur.UntaggedPorts = append(cur.UntaggedPorts, parseVLANPortTokens(l)...)
		}
	}
	return b.list()
}

func parseHuaweiVLANTable(lines []string) []SwitchVLAN {
	b := newVLANBuilder()
	var cur *SwitchVLAN
	curTag := "untagged"
	appendMarked := func(rest string) {
		cleaned := strings.NewReplacer(",", " ", ";", " ").Replace(rest)
		toks := strings.Fields(cleaned)
		for i := 0; i < len(toks); i++ {
			t := toks[i]
			up := strings.ToUpper(t)
			if strings.HasPrefix(up, "UT:") {
				curTag = "untagged"
				t = t[3:]
			} else if strings.HasPrefix(up, "TG:") {
				curTag = "tagged"
				t = t[3:]
			}
			if t == "" {
				continue
			}
			if i+2 < len(toks) && strings.EqualFold(toks[i+1], "to") {
				p1 := cleanVLANPortToken(t)
				p2 := cleanVLANPortToken(toks[i+2])
				if p1 != "" && p2 != "" {
					expanded := expandSwitchPortRange(p1, p2)
					if curTag == "tagged" {
						cur.TaggedPorts = append(cur.TaggedPorts, expanded...)
					} else {
						cur.UntaggedPorts = append(cur.UntaggedPorts, expanded...)
					}
					i += 2
					continue
				}
			}
			if p := cleanVLANPortToken(t); p != "" {
				if curTag == "tagged" {
					cur.TaggedPorts = append(cur.TaggedPorts, p)
				} else {
					cur.UntaggedPorts = append(cur.UntaggedPorts, p)
				}
			}
		}
	}
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "---") || strings.HasPrefix(l, "VID ") ||
			strings.HasPrefix(l, "U: Up") || strings.HasPrefix(l, "MP:") || strings.HasPrefix(l, "#:") ||
			strings.HasPrefix(strings.ToLower(l), "the total number") {
			continue
		}
		fields := strings.Fields(l)
		if len(fields) >= 2 {
			if vid, ok := parseValidVLANID(fields[0]); ok {
				cur = b.ensure(vid)
				curTag = "untagged"
				startIdx := 1
				tp := strings.ToLower(fields[1])
				if tp == "common" || tp == "super" || tp == "mux" || tp == "sub" || tp == "principal" || tp == "isolate" || tp == "community" {
					startIdx = 2
				}
				if len(fields) > startIdx {
					appendMarked(strings.Join(fields[startIdx:], " "))
				}
				continue
			}
		}
		if cur != nil {
			appendMarked(l)
		}
	}
	return b.list()
}

func parseHuaweiPortVLAN(lines []string) []SwitchVLAN {
	b := newVLANBuilder()
	addRangeList := func(port, rawList, linkType string) {
		cleaned := strings.NewReplacer(",", " ", ";", " ").Replace(rawList)
		for _, tok := range strings.Fields(cleaned) {
			if tok == "-" || tok == "--" {
				continue
			}
			if lhs, rhs, ok := strings.Cut(tok, "-"); ok {
				sID, ok1 := parseValidVLANID(lhs)
				eID, ok2 := parseValidVLANID(rhs)
				if ok1 && ok2 {
					n1, _ := strconv.Atoi(sID)
					n2, _ := strconv.Atoi(eID)
					// 跳过全放行范围（如 1-4094 / 2-4094），避免展开成数千条无效 VLAN
					if n2 >= n1 && n2-n1 <= 32 {
						for id := n1; id <= n2; id++ {
							v := b.ensure(strconv.Itoa(id))
							if linkType == "access" {
								v.UntaggedPorts = append(v.UntaggedPorts, port)
							} else {
								v.TaggedPorts = append(v.TaggedPorts, port)
							}
						}
					}
				}
				continue
			}
			if vid, ok := parseValidVLANID(tok); ok {
				v := b.ensure(vid)
				if linkType == "access" {
					v.UntaggedPorts = append(v.UntaggedPorts, port)
				} else {
					v.TaggedPorts = append(v.TaggedPorts, port)
				}
			}
		}
	}
	for _, raw := range lines {
		fields := strings.Fields(raw)
		if len(fields) < 3 {
			continue
		}
		p := cleanVLANPortToken(fields[0])
		if p == "" {
			continue
		}
		linkType := strings.ToLower(fields[1])
		if pvid, ok := parseValidVLANID(fields[2]); ok {
			v := b.ensure(pvid)
			v.UntaggedPorts = append(v.UntaggedPorts, p)
		}
		if len(fields) >= 4 {
			addRangeList(p, strings.Join(fields[3:], " "), linkType)
		}
	}
	return b.list()
}

func parseSONiCVLANBrief(lines []string) []SwitchVLAN {
	b := newVLANBuilder()
	curVID := ""
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		if !strings.HasPrefix(l, "|") {
			continue
		}
		parts := strings.Split(l, "|")
		if len(parts) < 5 {
			continue
		}
		vidCell := strings.TrimSpace(parts[1])
		if strings.EqualFold(vidCell, "VLAN ID") {
			continue
		}
		if vidCell != "" {
			vid, ok := parseValidVLANID(vidCell)
			if !ok {
				continue
			}
			curVID = vid
		}
		if curVID == "" {
			continue
		}
		v := b.ensure(curVID)
		if v == nil {
			continue
		}
		ipCell := strings.TrimSpace(parts[2])
		if ipCell != "" && v.SVIIP == "" {
			ipOnly, _, _ := strings.Cut(ipCell, "/")
			v.SVIIP = ipOnly
		}
		portCell := strings.TrimSpace(parts[3])
		tagCell := strings.ToLower(strings.TrimSpace(parts[4]))
		for _, p := range parseVLANPortTokens(portCell) {
			if strings.Contains(tagCell, "tagged") && !strings.Contains(tagCell, "untagged") {
				v.TaggedPorts = append(v.TaggedPorts, p)
			} else {
				v.UntaggedPorts = append(v.UntaggedPorts, p)
			}
		}
	}
	return b.list()
}

func parseCiscoRuijieVLANBrief(lines []string) []SwitchVLAN {
	b := newVLANBuilder()
	var cur *SwitchVLAN
	appendBriefPorts := func(rawPorts string) {
		cleaned := strings.NewReplacer(",", " ", ";", " ").Replace(rawPorts)
		for _, tok := range strings.Fields(cleaned) {
			up := strings.ToUpper(tok)
			tagged := strings.HasSuffix(up, "(T)") || strings.HasSuffix(up, "(TG)")
			p := cleanVLANPortToken(tok)
			if p == "" {
				continue
			}
			if tagged {
				cur.TaggedPorts = append(cur.TaggedPorts, p)
			} else {
				cur.UntaggedPorts = append(cur.UntaggedPorts, p)
			}
		}
	}
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "---") {
			continue
		}
		low := strings.ToLower(l)
		if (strings.Contains(low, "vlan") && strings.Contains(low, "said") && strings.Contains(low, "mtu")) ||
			strings.HasPrefix(low, "remote span vlans") ||
			strings.HasPrefix(low, "primary secondary type") {
			break
		}
		if strings.HasPrefix(low, "vlan id") || strings.HasPrefix(low, "vlan name") ||
			strings.HasPrefix(low, "brief information") || strings.HasPrefix(low, "supported ") ||
			strings.HasPrefix(low, "default vlan id") {
			continue
		}
		fields := strings.Fields(l)
		if len(fields) >= 2 {
			if vid, ok := parseValidVLANID(fields[0]); ok {
				numID, _ := strconv.Atoi(vid)
				// 跳过 Cisco 默认保留且无端口的 FDDI/TR VLAN (1002-1005)
				if numID >= 1002 && numID <= 1005 && len(fields) <= 3 {
					cur = nil
					continue
				}
				cur = b.ensure(vid)
				statusIdx := -1
				for i := 1; i < len(fields); i++ {
					fl := strings.ToLower(fields[i])
					if fl == "active" || fl == "suspend" || strings.HasPrefix(fl, "act/") || strings.HasPrefix(fl, "shut") {
						statusIdx = i
						break
					}
				}
				if statusIdx >= 1 {
					if statusIdx > 1 {
						cur.Name = strings.Join(fields[1:statusIdx], " ")
					}
					cur.Status = fields[statusIdx]
					if len(fields) > statusIdx+1 {
						appendBriefPorts(strings.Join(fields[statusIdx+1:], " "))
					}
				} else {
					// H3C display vlan brief 格式: VID  Name  Port1(U) Port2(T)...
					firstPortIdx := -1
					for i := 1; i < len(fields); i++ {
						if cleanVLANPortToken(fields[i]) != "" {
							firstPortIdx = i
							break
						}
					}
					if firstPortIdx > 1 {
						cur.Name = strings.Join(fields[1:firstPortIdx], " ")
						appendBriefPorts(strings.Join(fields[firstPortIdx:], " "))
					} else if firstPortIdx == 1 {
						appendBriefPorts(strings.Join(fields[1:], " "))
					} else {
						cur.Name = strings.Join(fields[1:], " ")
					}
				}
				continue
			}
		}
		if cur != nil && len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
			appendBriefPorts(l)
		}
	}
	return b.list()
}

func parseSwitchVLANOutput(out string) []SwitchVLAN {
	if strings.TrimSpace(out) == "" {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "| vlan id") || (strings.Contains(low, "port tagging") && strings.Contains(out, "|")):
		return parseSONiCVLANBrief(lines)
	case regexp.MustCompile(`(?im)^\s*VLAN\s+ID\s*:\s*\d+`).MatchString(out):
		return parseH3CVLANAll(lines)
	case strings.Contains(low, "link type") && strings.Contains(low, "pvid"):
		return parseHuaweiPortVLAN(lines)
	case strings.Contains(low, "ut:") || strings.Contains(low, "tg:") || regexp.MustCompile(`(?im)^\s*\d+\s+(?:common|super|mux)\b`).MatchString(out):
		return parseHuaweiVLANTable(lines)
	default:
		return parseCiscoRuijieVLANBrief(lines)
	}
}

func enrichSwitchVLANsAndSVIs(sw *SwitchStatus) {
	if sw == nil {
		return
	}
	b := newVLANBuilder()
	for _, vl := range sw.VLANs {
		dst := b.ensure(vl.ID)
		if dst == nil {
			continue
		}
		if vl.Name != "" && dst.Name == "" {
			dst.Name = vl.Name
		}
		if vl.Status != "" && dst.Status == "" {
			dst.Status = vl.Status
		}
		if vl.SVIIP != "" && dst.SVIIP == "" {
			dst.SVIIP = vl.SVIIP
		}
		if vl.SVIState != "" && dst.SVIState == "" {
			dst.SVIState = vl.SVIState
		}
		dst.UntaggedPorts = append(dst.UntaggedPorts, vl.UntaggedPorts...)
		dst.TaggedPorts = append(dst.TaggedPorts, vl.TaggedPorts...)
		dst.Ports = append(dst.Ports, vl.Ports...)
	}

	containsPort := func(list []string, target string) bool {
		for _, p := range list {
			if p == target {
				return true
			}
		}
		return false
	}

	portByName := map[string]SwitchPort{}
	for _, p := range sw.Ports {
		portByName[p.Name] = p
		if pvid, ok := parseValidVLANID(p.PVID); ok {
			dst := b.ensure(pvid)
			if !containsPort(dst.TaggedPorts, p.Name) && !containsPort(dst.UntaggedPorts, p.Name) {
				dst.UntaggedPorts = append(dst.UntaggedPorts, p.Name)
			}
		}
	}

	for _, mac := range sw.MACTables {
		vid, ok := parseValidVLANID(mac.VLAN)
		if !ok {
			continue
		}
		p := cleanVLANPortToken(mac.Port)
		if p == "" {
			continue
		}
		dst := b.ensure(vid)
		if containsPort(dst.TaggedPorts, p) || containsPort(dst.UntaggedPorts, p) || containsPort(dst.Ports, p) {
			continue
		}
		sp, hasPort := portByName[p]
		spType := strings.ToLower(sp.Type)
		spPVID, hasPVID := parseValidVLANID(sp.PVID)
		isTrunkOrHybrid := hasPort && (spType == "t" || spType == "trunk" || spType == "h" || spType == "hybrid" || (hasPVID && spPVID != vid))
		if isTrunkOrHybrid {
			dst.TaggedPorts = append(dst.TaggedPorts, p)
		} else {
			dst.UntaggedPorts = append(dst.UntaggedPorts, p)
		}
	}

	for i := range sw.SVIs {
		vid := extractSVIVlanID(sw.SVIs[i].VLAN, sw.SVIs[i].Name)
		if normID, ok := parseValidVLANID(vid); ok {
			sw.SVIs[i].VLAN = normID
			dst := b.ensure(normID)
			if sw.SVIs[i].IP != "" {
				dst.SVIIP = sw.SVIs[i].IP
			} else if dst.SVIIP != "" {
				sw.SVIs[i].IP = dst.SVIIP
			}
			if sw.SVIs[i].LinkState != "" {
				dst.SVIState = sw.SVIs[i].LinkState
			}
			if dst.Status == "" && sw.SVIs[i].LinkState != "" {
				dst.Status = "SVI " + sw.SVIs[i].LinkState
			}
			dst.UntaggedPorts = uniqueSortedSwitchPorts(dst.UntaggedPorts)
			dst.TaggedPorts = uniqueSortedSwitchPorts(dst.TaggedPorts)
			dst.Ports = uniqueSortedSwitchPorts(dst.Ports, dst.UntaggedPorts, dst.TaggedPorts)
			sw.SVIs[i].UntaggedPorts = append([]string(nil), dst.UntaggedPorts...)
			sw.SVIs[i].TaggedPorts = append([]string(nil), dst.TaggedPorts...)
			sw.SVIs[i].Ports = append([]string(nil), dst.Ports...)
			if sw.SVIs[i].Description == "" && dst.Name != "" {
				sw.SVIs[i].Description = dst.Name
			}
		}
	}

	sw.VLANs = b.list()
}

var (
	portDashRangeRe      = regexp.MustCompile(`^(.+?)(\d+)-(\d+)$`)
	trafficDescKeywordRe = regexp.MustCompile(`(?i)(?:^|[^a-z])(mirror|span|tap|capture|probe|sensor|sniffer)(?:$|[^a-z])|流量|采集|镜像|探针|分光|旁路`)
)

func parsePortTokenListWithDash(raw string) []string {
	cleaned := strings.NewReplacer(",", " ", ";", " ").Replace(raw)
	toks := strings.Fields(cleaned)
	var out []string
	for i := 0; i < len(toks); i++ {
		if i+2 < len(toks) && strings.EqualFold(toks[i+1], "to") {
			p1 := cleanVLANPortToken(toks[i])
			p2 := cleanVLANPortToken(toks[i+2])
			if p1 != "" && p2 != "" {
				out = append(out, expandSwitchPortRange(p1, p2)...)
				i += 2
				continue
			}
		}
		if dm := portDashRangeRe.FindStringSubmatch(toks[i]); len(dm) == 4 {
			p1 := cleanVLANPortToken(dm[1] + dm[2])
			if p1 != "" {
				if pm := portTrailingRe.FindStringSubmatch(p1); len(pm) == 3 {
					n1, e1 := strconv.Atoi(pm[2])
					n2, e2 := strconv.Atoi(dm[3])
					if e1 == nil && e2 == nil && n2 >= n1 && n2-n1 <= 128 {
						for n := n1; n <= n2; n++ {
							out = append(out, pm[1]+strconv.Itoa(n))
						}
						continue
					}
				}
			}
		}
		if p := cleanVLANPortToken(toks[i]); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseCiscoCountersPackets(out string, sw *SwitchStatus) {
	if strings.TrimSpace(out) == "" {
		return
	}
	portIdx := map[string]int{}
	for i := range sw.Ports {
		portIdx[sw.Ports[i].Name] = i
	}
	var inCols, outCols []int
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "---") {
			continue
		}
		fields := normalizeSpacedPortFields(strings.Fields(l))
		if len(fields) < 2 {
			continue
		}
		low0 := strings.ToLower(fields[0])
		if low0 == "port" || low0 == "interface" {
			inCols = nil
			outCols = nil
			for idx, col := range fields[1:] {
				cl := strings.ToLower(col)
				colIdx := idx + 1
				switch {
				case cl == "inucastpkts" || cl == "inmcastpkts" || cl == "inbcastpkts" || cl == "inpkts":
					inCols = append(inCols, colIdx)
				case cl == "outucastpkts" || cl == "outmcastpkts" || cl == "outbcastpkts" || cl == "outpkts":
					outCols = append(outCols, colIdx)
				}
			}
			continue
		}
		if len(inCols) == 0 && len(outCols) == 0 {
			continue
		}
		pName := canonicalSwitchPort(fields[0])
		pIdx, ok := portIdx[pName]
		if !ok {
			continue
		}
		if len(inCols) > 0 {
			var sum uint64
			for _, ci := range inCols {
				if ci < len(fields) {
					v, err := strconv.ParseUint(strings.ReplaceAll(fields[ci], ",", ""), 10, 64)
					if err == nil {
						sum += v
					}
				}
			}
			sw.Ports[pIdx].InPkts += sum
		}
		if len(outCols) > 0 {
			var sum uint64
			for _, ci := range outCols {
				if ci < len(fields) {
					v, err := strconv.ParseUint(strings.ReplaceAll(fields[ci], ",", ""), 10, 64)
					if err == nil {
						sum += v
					}
				}
			}
			sw.Ports[pIdx].OutPkts += sum
		}
	}
}

func parseH3CMirrorAll(lines []string) []SwitchMirrorSession {
	var sessions []SwitchMirrorSession
	var cur *SwitchMirrorSession
	sec := ""
	addSourceLine := func(txt, forcedDir string) {
		if cur == nil {
			return
		}
		toks := strings.Fields(txt)
		dir := forcedDir
		if dir == "" && len(toks) > 0 {
			last := strings.ToLower(strings.Trim(toks[len(toks)-1], ",;"))
			switch last {
			case "both", "all":
				dir = "both"
				toks = toks[:len(toks)-1]
			case "inbound", "ingress", "rx":
				dir = "in"
				toks = toks[:len(toks)-1]
			case "outbound", "egress", "tx":
				dir = "out"
				toks = toks[:len(toks)-1]
			}
		}
		if dir == "" {
			dir = "both"
		}
		ports := parsePortTokenListWithDash(strings.Join(toks, " "))
		switch dir {
		case "in":
			cur.SourceInbound = append(cur.SourceInbound, ports...)
		case "out":
			cur.SourceOutbound = append(cur.SourceOutbound, ports...)
		default:
			cur.SourceBoth = append(cur.SourceBoth, ports...)
		}
	}
	grpRe := regexp.MustCompile(`(?i)^Mirroring\s+group\s+(\S+)\s*:?$`)
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "---") {
			continue
		}
		if m := grpRe.FindStringSubmatch(l); len(m) >= 2 {
			sessions = append(sessions, SwitchMirrorSession{GroupID: strings.TrimSuffix(m[1], ":")})
			cur = &sessions[len(sessions)-1]
			sec = ""
			continue
		}
		if cur == nil {
			continue
		}
		if strings.Contains(l, ":") {
			k, v, ok := strings.Cut(l, ":")
			kl := strings.ToLower(strings.TrimSpace(k))
			val := strings.TrimSpace(v)
			if ok && !looksLikeSwitchPort(strings.TrimSpace(k)) {
				switch {
				case kl == "type":
					sec = ""
					cur.Type = val
					continue
				case kl == "status":
					sec = ""
					cur.Status = val
					continue
				case kl == "mirroring port" || kl == "mirroring ports":
					sec = "src_both"
					if val != "" && !strings.EqualFold(val, "none") {
						addSourceLine(val, "")
					}
					continue
				case kl == "mirroring ingress port" || kl == "mirroring inbound port":
					sec = "src_in"
					if val != "" && !strings.EqualFold(val, "none") {
						addSourceLine(val, "in")
					}
					continue
				case kl == "mirroring egress port" || kl == "mirroring outbound port":
					sec = "src_out"
					if val != "" && !strings.EqualFold(val, "none") {
						addSourceLine(val, "out")
					}
					continue
				case kl == "mirroring vlan":
					sec = ""
					for _, tok := range strings.Fields(strings.NewReplacer(",", " ", ";", " ").Replace(val)) {
						if vid, ok := parseValidVLANID(tok); ok {
							cur.SourceVLANs = append(cur.SourceVLANs, vid)
						}
					}
					continue
				case kl == "monitor port" || kl == "monitor egress port":
					sec = ""
					if ports := parsePortTokenListWithDash(val); len(ports) > 0 && cur.MonitorPort == "" {
						cur.MonitorPort = ports[0]
					}
					continue
				default:
					sec = ""
					continue
				}
			}
		}
		switch sec {
		case "src_both":
			addSourceLine(l, "")
		case "src_in":
			addSourceLine(l, "in")
		case "src_out":
			addSourceLine(l, "out")
		}
	}
	return sessions
}

func parseHuaweiMirrorOutput(lines []string) []SwitchMirrorSession {
	obsPortByID := map[string]string{}
	var order []string
	sessByID := map[string]*SwitchMirrorSession{}
	ensureObs := func(id string) *SwitchMirrorSession {
		if s, ok := sessByID[id]; ok {
			return s
		}
		s := &SwitchMirrorSession{
			GroupID:     id,
			Type:        "Local",
			Status:      "Active",
			MonitorPort: obsPortByID[id],
		}
		sessByID[id] = s
		order = append(order, id)
		return s
	}
	obsRe := regexp.MustCompile(`(?i)^Observe-port\s+(\d+)\s*(?::|interface)?\s*(.+)$`)
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "---") {
			continue
		}
		if m := obsRe.FindStringSubmatch(l); len(m) >= 3 {
			if ports := parsePortTokenListWithDash(m[2]); len(ports) > 0 {
				obsPortByID[m[1]] = ports[0]
				if s, ok := sessByID[m[1]]; ok {
					s.MonitorPort = ports[0]
				}
			}
			continue
		}
		fields := strings.Fields(l)
		if len(fields) >= 2 {
			// Format: Index Port (e.g., "1   GigabitEthernet0/0/24") without direction keyword
			if id, ok := parseValidVLANID(fields[0]); ok {
				if p := cleanVLANPortToken(fields[1]); p != "" {
					obsPortByID[id] = p
					continue
				}
			}
		}
		// Port-mirroring rows containing direction (both/inbound/outbound) + obs index + source port
		dir := ""
		obsID := ""
		var srcPorts []string
		for _, f := range fields {
			fl := strings.ToLower(strings.Trim(f, ","))
			switch {
			case fl == "both" || fl == "all":
				dir = "both"
			case fl == "inbound" || fl == "ingress":
				dir = "in"
			case fl == "outbound" || fl == "egress":
				dir = "out"
			case fl == "observe-port":
				continue
			case cleanVLANPortToken(f) != "":
				srcPorts = append(srcPorts, cleanVLANPortToken(f))
			default:
				if _, err := strconv.Atoi(fl); err == nil && obsID == "" {
					obsID = fl
				}
			}
		}
		if dir != "" && len(srcPorts) > 0 {
			if obsID == "" {
				obsID = "1"
			}
			s := ensureObs(obsID)
			switch dir {
			case "in":
				s.SourceInbound = append(s.SourceInbound, srcPorts...)
			case "out":
				s.SourceOutbound = append(s.SourceOutbound, srcPorts...)
			default:
				s.SourceBoth = append(s.SourceBoth, srcPorts...)
			}
		}
	}
	// If observe ports exist even with 0 mapped source rows, preserve them so monitor port shows up
	for id, port := range obsPortByID {
		if _, ok := sessByID[id]; !ok {
			s := ensureObs(id)
			s.MonitorPort = port
		}
	}
	out := make([]SwitchMirrorSession, 0, len(order))
	for _, id := range order {
		out = append(out, *sessByID[id])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GroupID < out[j].GroupID })
	return out
}

func parseCiscoMonitorOutput(lines []string) []SwitchMirrorSession {
	var sessions []SwitchMirrorSession
	var cur *SwitchMirrorSession
	inSrcVLANs := false
	sessRe := regexp.MustCompile(`(?i)^Session(?:\s+ID)?\s*:?\s*(\d+)\b`)
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "---") {
			continue
		}
		if m := sessRe.FindStringSubmatch(l); len(m) >= 2 {
			sessions = append(sessions, SwitchMirrorSession{GroupID: m[1]})
			cur = &sessions[len(sessions)-1]
			inSrcVLANs = false
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		kl := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch {
		case kl == "type":
			inSrcVLANs = false
			cur.Type = val
		case kl == "status" || kl == "state":
			inSrcVLANs = false
			cur.Status = val
		case kl == "source ports":
			inSrcVLANs = false
			if val != "" && !strings.EqualFold(val, "none") {
				cur.SourceBoth = append(cur.SourceBoth, parsePortTokenListWithDash(val)...)
			}
		case kl == "source vlans":
			inSrcVLANs = true
			for _, tok := range strings.Fields(strings.NewReplacer(",", " ", ";", " ").Replace(val)) {
				if vid, ok := parseValidVLANID(tok); ok {
					cur.SourceVLANs = append(cur.SourceVLANs, vid)
				}
			}
		case kl == "both":
			if inSrcVLANs {
				for _, tok := range strings.Fields(strings.NewReplacer(",", " ", ";", " ").Replace(val)) {
					if vid, ok := parseValidVLANID(tok); ok {
						cur.SourceVLANs = append(cur.SourceVLANs, vid)
					}
				}
			} else {
				cur.SourceBoth = append(cur.SourceBoth, parsePortTokenListWithDash(val)...)
			}
		case kl == "rx only" || kl == "ingress" || kl == "inbound":
			if !inSrcVLANs {
				cur.SourceInbound = append(cur.SourceInbound, parsePortTokenListWithDash(val)...)
			}
		case kl == "tx only" || kl == "egress" || kl == "outbound":
			if !inSrcVLANs {
				cur.SourceOutbound = append(cur.SourceOutbound, parsePortTokenListWithDash(val)...)
			}
		case strings.HasPrefix(kl, "destination port"):
			inSrcVLANs = false
			if ports := parsePortTokenListWithDash(val); len(ports) > 0 && cur.MonitorPort == "" {
				cur.MonitorPort = ports[0]
			}
		}
	}
	return sessions
}

func parseSONiCMirrorOutput(lines []string) []SwitchMirrorSession {
	var sessions []SwitchMirrorSession
	for _, raw := range lines {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "---") || strings.HasPrefix(l, "==") {
			continue
		}
		low := strings.ToLower(l)
		if strings.Contains(low, "sessions") || strings.HasPrefix(low, "name ") {
			continue
		}
		fields := strings.Fields(l)
		if len(fields) < 4 {
			continue
		}
		dst := cleanVLANPortToken(fields[2])
		if dst == "" {
			continue
		}
		s := SwitchMirrorSession{
			GroupID:     fields[0],
			Type:        "SPAN",
			Status:      fields[1],
			MonitorPort: dst,
		}
		srcPorts := parsePortTokenListWithDash(fields[3])
		dir := "both"
		if len(fields) >= 5 {
			dl := strings.ToLower(fields[4])
			if dl == "rx" || dl == "ingress" {
				dir = "in"
			} else if dl == "tx" || dl == "egress" {
				dir = "out"
			}
		}
		switch dir {
		case "in":
			s.SourceInbound = srcPorts
		case "out":
			s.SourceOutbound = srcPorts
		default:
			s.SourceBoth = srcPorts
		}
		sessions = append(sessions, s)
	}
	return sessions
}

func parseSwitchMirrorOutput(out string) []SwitchMirrorSession {
	if strings.TrimSpace(out) == "" {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "mirroring group"):
		return parseH3CMirrorAll(lines)
	case strings.Contains(low, "observe-port") || strings.Contains(low, "port-mirror-direction"):
		return parseHuaweiMirrorOutput(lines)
	case strings.Contains(low, "span sessions") || strings.Contains(low, "dst port"):
		return parseSONiCMirrorOutput(lines)
	case regexp.MustCompile(`(?im)^\s*Session(?:\s+ID)?\s*:?\s*\d+\b`).MatchString(out):
		return parseCiscoMonitorOutput(lines)
	default:
		return nil
	}
}

func formatPortRatePair(p SwitchPort) string {
	switch {
	case p.InRate != "" && p.OutRate != "":
		return "入 " + p.InRate + " / 出 " + p.OutRate
	case p.InRate != "":
		return "入 " + p.InRate
	case p.OutRate != "":
		return "出 " + p.OutRate
	default:
		return ""
	}
}

func enrichSwitchMirrorAndTraffic(sw *SwitchStatus) {
	if sw == nil {
		return
	}
	portIdx := map[string]int{}
	for i := range sw.Ports {
		sw.Ports[i].MirrorRole = ""
		portIdx[sw.Ports[i].Name] = i
	}

	setRole := func(port, role string, preferMonitor bool) {
		idx, ok := portIdx[port]
		if !ok {
			return
		}
		cur := sw.Ports[idx].MirrorRole
		if cur == "" || preferMonitor {
			sw.Ports[idx].MirrorRole = role
		}
	}

	for i := range sw.MirrorSessions {
		ms := &sw.MirrorSessions[i]
		ms.SourceBoth = uniqueSortedSwitchPorts(ms.SourceBoth)
		ms.SourceInbound = uniqueSortedSwitchPorts(ms.SourceInbound)
		ms.SourceOutbound = uniqueSortedSwitchPorts(ms.SourceOutbound)
		if len(ms.SourceVLANs) > 0 {
			seenV := map[string]bool{}
			var uniqV []string
			for _, v := range ms.SourceVLANs {
				if id, ok := parseValidVLANID(v); ok && !seenV[id] {
					seenV[id] = true
					uniqV = append(uniqV, id)
				}
			}
			sort.Slice(uniqV, func(a, b int) bool {
				na, _ := strconv.Atoi(uniqV[a])
				nb, _ := strconv.Atoi(uniqV[b])
				return na < nb
			})
			ms.SourceVLANs = uniqV
		}
		if ms.MonitorPort != "" {
			ms.MonitorPort = canonicalSwitchPort(ms.MonitorPort)
			if idx, ok := portIdx[ms.MonitorPort]; ok {
				sp := sw.Ports[idx]
				setRole(ms.MonitorPort, fmt.Sprintf("流量采集口(组%s)", ms.GroupID), true)
				ms.MonitorState = sp.LinkState
				ms.MonitorDesc = sp.Description
				var rateParts []string
				if sp.Speed != "" && sp.Speed != "--" {
					rateParts = append(rateParts, strings.TrimSuffix(sp.Speed, "(a)"))
				}
				if rp := formatPortRatePair(sp); rp != "" {
					rateParts = append(rateParts, rp)
				} else if sp.InPkts > 0 || sp.OutPkts > 0 {
					rateParts = append(rateParts, fmt.Sprintf("入包 %d / 出包 %d", sp.InPkts, sp.OutPkts))
				}
				ms.MonitorRate = strings.Join(rateParts, " · ")

				var descParts []string
				if sp.Description != "" {
					descParts = append(descParts, "端口描述: "+sp.Description)
				}
				if sp.Peer != "" {
					descParts = append(descParts, "对端接入: "+sp.Peer)
				}
				srcTotal := len(ms.SourceBoth) + len(ms.SourceInbound) + len(ms.SourceOutbound)
				if srcTotal > 0 {
					descParts = append(descParts, fmt.Sprintf("汇聚 %d 个镜像源口", srcTotal))
				} else if len(ms.SourceVLANs) > 0 {
					descParts = append(descParts, "镜像源 VLAN: "+strings.Join(ms.SourceVLANs, ", "))
				}
				ms.Description = strings.Join(descParts, " · ")
			} else {
				ms.Description = "配置了流量采集口 " + ms.MonitorPort
			}
		}

		for _, p := range ms.SourceBoth {
			setRole(p, fmt.Sprintf("镜像源口(组%s·双向)", ms.GroupID), false)
		}
		for _, p := range ms.SourceInbound {
			setRole(p, fmt.Sprintf("镜像源口(组%s·入向)", ms.GroupID), false)
		}
		for _, p := range ms.SourceOutbound {
			setRole(p, fmt.Sprintf("镜像源口(组%s·出向)", ms.GroupID), false)
		}
	}

	for i := range sw.Ports {
		if sw.Ports[i].MirrorRole == "" && trafficDescKeywordRe.MatchString(sw.Ports[i].Description+" "+sw.Ports[i].Peer) {
			sw.Ports[i].MirrorRole = "疑似采集口(描述匹配)"
		}
	}
}

func summarizeEnvLines(out string, sw *SwitchStatus) {
	var pwrOK, pwrTot, fanOK, fanTot int
	var pwrBad, fanBad, tempParts, tempAlerts []string
	tempLineRe := regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)\s*(?:C|degC|°C)\b`)

	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		low := strings.ToLower(l)
		if l == "" || strings.HasPrefix(low, "---") {
			continue
		}
		isBad := strings.Contains(low, "fail") || strings.Contains(low, "fault") || strings.Contains(low, "absent") || strings.Contains(low, "critical") || strings.Contains(low, "alarm")
		isOK := strings.Contains(low, "ok") || strings.Contains(low, "normal") || strings.Contains(low, "good")
		switch {
		case strings.Contains(low, "psu") || strings.Contains(low, "power"):
			if isOK || isBad {
				pwrTot++
				if isBad {
					pwrBad = append(pwrBad, l)
				} else {
					pwrOK++
				}
			}
		case strings.Contains(low, "fan"):
			if isOK || isBad {
				fanTot++
				if isBad {
					fanBad = append(fanBad, l)
				} else {
					fanOK++
				}
			}
		default:
			if m := tempLineRe.FindStringSubmatch(l); len(m) >= 2 {
				val, err := strconv.ParseFloat(m[1], 64)
				if err == nil && val > 0 && val < 150 {
					fields := strings.Fields(l)
					label := fields[0]
					if len(fields) > 1 && !strings.ContainsAny(fields[1], "0123456789") {
						label = fields[0] + " " + fields[1]
					}
					tempParts = append(tempParts, fmt.Sprintf("%s=%.0f°C", label, val))
					if val >= 75 {
						tempAlerts = append(tempAlerts, fmt.Sprintf("%s 温度 %.0f°C", label, val))
					}
				}
			}
		}
	}
	if pwrTot > 0 && sw.PowerSummary == "" {
		if len(pwrBad) > 0 {
			sw.PowerSummary = fmt.Sprintf("%d/%d 正常", pwrOK, pwrTot)
			sw.PowerAlert = strings.Join(pwrBad, "; ")
		} else {
			sw.PowerSummary = fmt.Sprintf("%d/%d 正常 (OK)", pwrOK, pwrTot)
		}
	}
	if fanTot > 0 && sw.FanSummary == "" {
		if len(fanBad) > 0 {
			sw.FanSummary = fmt.Sprintf("%d/%d 正常", fanOK, fanTot)
			sw.FanAlert = strings.Join(fanBad, "; ")
		} else {
			sw.FanSummary = fmt.Sprintf("%d/%d 正常 (OK)", fanOK, fanTot)
		}
	}
	if len(tempParts) > 0 && sw.TempSummary == "" {
		if len(tempParts) > 4 {
			tempParts = tempParts[:4]
		}
		sw.TempSummary = strings.Join(tempParts, ", ")
	}
	if len(tempAlerts) > 0 && sw.TempAlert == "" {
		sw.TempAlert = strings.Join(tempAlerts, "; ")
	}
}

func parseTransceiverFirstFloat(s string) (float64, bool) {
	m := regexp.MustCompile(`-?\d+(?:\.\d+)?`).FindString(s)
	if m == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(m, 64)
	return v, err == nil
}

func evalTransceiverHealth(tr *SwitchTransceiver, hasAlertWord bool) {
	th := loadAlertThresholds()
	var alerts []string
	sev := ""
	if tr.RxPowerDBm != "" {
		if rx, ok := parseTransceiverFirstFloat(tr.RxPowerDBm); ok {
			if rx < th.OpticsRxCrit || rx > 2.0 {
				sev = "异常"
				alerts = append(alerts, fmt.Sprintf("RX 光功率异常 (%s dBm)", tr.RxPowerDBm))
			} else if rx < th.OpticsRxWarn || rx > 1.0 {
				if sev != "异常" {
					sev = "警告"
				}
				alerts = append(alerts, fmt.Sprintf("RX 光衰偏大/偏强 (%s dBm)", tr.RxPowerDBm))
			}
		}
	}
	if tr.TempC != "" {
		if t, ok := parseTransceiverFirstFloat(tr.TempC); ok {
			if t >= th.OpticsTempCrit {
				sev = "异常"
				alerts = append(alerts, fmt.Sprintf("光模块高温 (%s°C)", tr.TempC))
			} else if t >= th.OpticsTempWarn {
				if sev != "异常" {
					sev = "警告"
				}
				alerts = append(alerts, fmt.Sprintf("光模块温度偏高 (%s°C)", tr.TempC))
			}
		}
	}
	if hasAlertWord && sev == "" {
		sev = "警告"
		alerts = append(alerts, "DOM 触发硬件告警标志")
	}
	if sev != "" {
		tr.Status = sev
		tr.Alert = strings.Join(alerts, "; ")
		return
	}
	if tr.TxPowerDBm != "" || tr.RxPowerDBm != "" || tr.TempC != "" {
		tr.Status = "正常"
	} else {
		tr.Status = "DDM 受限"
	}
}

func parseSwitchTransceivers(infoOut, domOut string, sw *SwitchStatus) {
	if strings.TrimSpace(infoOut) == "" && strings.TrimSpace(domOut) == "" {
		return
	}
	byPort := map[string]*SwitchTransceiver{}
	var order []string
	ensure := func(rawPort string) *SwitchTransceiver {
		p := canonicalSwitchPort(rawPort)
		if !looksLikeSwitchPort(p) {
			return nil
		}
		if tr, ok := byPort[p]; ok {
			return tr
		}
		tr := &SwitchTransceiver{Port: p, Status: "DDM 受限"}
		byPort[p] = tr
		order = append(order, p)
		return tr
	}

	alertByPort := map[string]bool{}
	parseBlockOutput := func(out string, isDOM bool) {
		var cur *SwitchTransceiver
		var curPort string
		for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
			l := strings.TrimSpace(raw)
			if l == "" {
				continue
			}
			low := strings.ToLower(l)
			// Header line e.g. "Ten-GigabitEthernet1/0/49 transceiver information:"
			if strings.Contains(low, "transceiver") && strings.HasSuffix(l, ":") {
				f := strings.Fields(l)
				if len(f) >= 2 && looksLikeSwitchPort(f[0]) {
					cur = ensure(f[0])
					curPort = cur.Port
					continue
				}
			}
			// Key : Value lines inside block
			if lhs, rhs, ok := strings.Cut(l, ":"); ok && cur != nil {
				k := strings.ToLower(strings.TrimSpace(lhs))
				v := strings.TrimSpace(rhs)
				switch {
				case strings.Contains(k, "transceiver type") || k == "type":
					cur.Type = v
				case strings.Contains(k, "vendor name") || k == "vendor":
					cur.Vendor = v
				case strings.Contains(k, "part number") || k == "pn":
					cur.PartNumber = v
				case strings.Contains(k, "serial number") || k == "sn":
					cur.Serial = v
				case strings.Contains(k, "wavelength"):
					if v != "" && !strings.Contains(strings.ToLower(v), "nm") {
						v += " nm"
					}
					cur.Wavelength = v
				case strings.Contains(k, "digital diagnostic monitoring"):
					cur.DDMSupported = strings.EqualFold(v, "yes") || strings.EqualFold(v, "supported")
				case strings.Contains(k, "temperature"):
					if fv, fok := parseTransceiverFirstFloat(v); fok {
						cur.TempC = fmt.Sprintf("%.1f", fv)
						cur.DDMSupported = true
					}
				case strings.Contains(k, "voltage"):
					if fv, fok := parseTransceiverFirstFloat(v); fok {
						cur.VoltageV = fmt.Sprintf("%.2f", fv)
					}
				case strings.Contains(k, "bias") || strings.Contains(k, "current"):
					if fv, fok := parseTransceiverFirstFloat(v); fok {
						cur.BiasMA = fmt.Sprintf("%.2f", fv)
					}
				case strings.Contains(k, "tx power") || strings.Contains(k, "transmit power"):
					if fv, fok := parseTransceiverFirstFloat(v); fok {
						cur.TxPowerDBm = fmt.Sprintf("%.2f", fv)
						cur.DDMSupported = true
					}
				case strings.Contains(k, "rx power") || strings.Contains(k, "receive power"):
					if fv, fok := parseTransceiverFirstFloat(v); fok {
						cur.RxPowerDBm = fmt.Sprintf("%.2f", fv)
						cur.DDMSupported = true
					}
				}
				if isDOM && (strings.Contains(low, "alarm") || strings.Contains(low, "fault")) && !strings.Contains(low, "threshold") && !strings.Contains(low, "no alarm") && !strings.Contains(low, "normal") {
					alertByPort[curPort] = true
				}
				continue
			}

			// Tabular DOM line e.g. "Te1/0/1   36.2   3.31   6.5   -2.40   -3.10"
			if isDOM {
				fields := normalizeSpacedPortFields(strings.Fields(l))
				if len(fields) >= 6 && looksLikeSwitchPort(fields[0]) {
					tr := ensure(fields[0])
					if tr == nil {
						continue
					}
					var nums []string
					for _, fld := range fields[1:] {
						clean := strings.TrimRight(fld, "+-*")
						if _, err := strconv.ParseFloat(clean, 64); err == nil {
							nums = append(nums, clean)
						}
					}
					if len(nums) >= 5 {
						tr.TempC = nums[0]
						tr.VoltageV = nums[1]
						tr.BiasMA = nums[2]
						tr.TxPowerDBm = nums[3]
						tr.RxPowerDBm = nums[4]
						tr.DDMSupported = true
						if strings.Contains(l, "++") || strings.Contains(l, "--") || strings.Contains(low, "alarm") {
							alertByPort[tr.Port] = true
						}
					}
				}
			}
		}
	}

	parseBlockOutput(infoOut, false)
	parseBlockOutput(domOut, true)

	sw.Transceivers = make([]SwitchTransceiver, 0, len(order))
	for _, p := range order {
		tr := byPort[p]
		evalTransceiverHealth(tr, alertByPort[p])
		sw.Transceivers = append(sw.Transceivers, *tr)
	}
}

// ---------- 1. H3C Comware 7 ----------

type h3cComware7Driver struct{}

func (h3cComware7Driver) ID() string                 { return "h3c_comware7" }
func (h3cComware7Driver) DisplayName() string        { return "H3C Comware 7" }
func (h3cComware7Driver) DisablePagerCmds() []string { return []string{"screen-length disable"} }
func (h3cComware7Driver) ExitCmd() string            { return "quit" }
func (h3cComware7Driver) CommandPlan() []SwitchCommandSlot {
	return []SwitchCommandSlot{
		{Key: "version", Candidates: []string{"display version"}},
		{Key: "cpu", Candidates: []string{"display cpu-usage summary", "display cpu-usage"}},
		{Key: "memory", Candidates: []string{"display memory"}},
		{Key: "power", Candidates: []string{"display power"}},
		{Key: "fan", Candidates: []string{"display fan"}},
		{Key: "environment", Candidates: []string{"display environment"}},
		{Key: "lldp", Candidates: []string{"display lldp neighbor-information list"}},
		{Key: "iface_brief", Candidates: []string{"display interface brief"}},
		{Key: "counters_in", Candidates: []string{"display counters inbound interface"}},
		{Key: "counters_out", Candidates: []string{"display counters outbound interface"}},
		{Key: "mac", Candidates: []string{"display mac-address"}},
		{Key: "arp", Candidates: []string{"display arp"}},
		{Key: "vlan", Candidates: []string{"display vlan all", "display vlan brief", "display vlan"}},
		{Key: "rate_in", Candidates: []string{"display counters rate inbound interface"}},
		{Key: "rate_out", Candidates: []string{"display counters rate outbound interface"}},
		{Key: "mirror", Candidates: []string{"display mirroring-group all"}},
		{Key: "transceiver_info", Candidates: []string{"display transceiver interface"}},
		{Key: "transceiver_dom", Candidates: []string{"display transceiver diagnosis interface"}},
	}
}

func (h3cComware7Driver) Parse(cfg SwitchConfig, outputs map[string]string) SwitchStatus {
	normalized := map[string]string{
		"display version":                          slotsOutput(outputs, "version", "display version"),
		"display cpu-usage summary":                slotsOutput(outputs, "cpu", "display cpu-usage summary", "display cpu-usage"),
		"display memory":                           slotsOutput(outputs, "memory", "display memory"),
		"display power":                            slotsOutput(outputs, "power", "display power"),
		"display fan":                              slotsOutput(outputs, "fan", "display fan"),
		"display environment":                      slotsOutput(outputs, "environment", "display environment"),
		"display lldp neighbor-information list":   slotsOutput(outputs, "lldp", "display lldp neighbor-information list"),
		"display interface brief":                  slotsOutput(outputs, "iface_brief", "display interface brief"),
		"display counters inbound interface":       slotsOutput(outputs, "counters_in", "display counters inbound interface"),
		"display counters outbound interface":      slotsOutput(outputs, "counters_out", "display counters outbound interface"),
		"display counters rate inbound interface":  slotsOutput(outputs, "rate_in", "display counters rate inbound interface"),
		"display counters rate outbound interface": slotsOutput(outputs, "rate_out", "display counters rate outbound interface"),
		"display mac-address":                      slotsOutput(outputs, "mac", "display mac-address"),
		"display arp":                              slotsOutput(outputs, "arp", "display arp"),
		"display vlan all":                         slotsOutput(outputs, "vlan", "display vlan all", "display vlan brief", "display vlan"),
		"display mirroring-group all":              slotsOutput(outputs, "mirror", "display mirroring-group all"),
	}
	sw := parseH3CSwitchOutputs(cfg, normalized)
	if !sw.HasCPU {
		parseMultiWindowCPU(normalized["display cpu-usage summary"], &sw)
	}
	if !sw.HasMem {
		parsePercentMemory(normalized["display memory"], &sw)
	}
	parseSwitchTransceivers(slotsOutput(outputs, "transceiver_info", "display transceiver interface"), slotsOutput(outputs, "transceiver_dom", "display transceiver diagnosis interface"), &sw)
	return sw
}

// ---------- 2. H3C Comware 5 ----------

type h3cComware5Driver struct{}

func (h3cComware5Driver) ID() string                 { return "h3c_comware5" }
func (h3cComware5Driver) DisplayName() string        { return "H3C Comware 5" }
func (h3cComware5Driver) DisablePagerCmds() []string { return []string{"screen-length disable"} }
func (h3cComware5Driver) ExitCmd() string            { return "quit" }
func (h3cComware5Driver) CommandPlan() []SwitchCommandSlot {
	return []SwitchCommandSlot{
		{Key: "version", Candidates: []string{"display version"}},
		{Key: "cpu", Candidates: []string{"display cpu-usage", "display cpu-usage summary"}},
		{Key: "memory", Candidates: []string{"display memory"}},
		{Key: "power", Candidates: []string{"display power"}},
		{Key: "fan", Candidates: []string{"display fan"}},
		{Key: "environment", Candidates: []string{"display environment"}},
		{Key: "lldp", Candidates: []string{"display lldp neighbor-information list"}},
		{Key: "iface_brief", Candidates: []string{"display interface brief"}},
		{Key: "counters_in", Candidates: []string{"display counters inbound interface"}},
		{Key: "counters_out", Candidates: []string{"display counters outbound interface"}},
		{Key: "mac", Candidates: []string{"display mac-address"}},
		{Key: "arp", Candidates: []string{"display arp"}},
		{Key: "vlan", Candidates: []string{"display vlan all", "display vlan brief", "display vlan"}},
		{Key: "rate_in", Candidates: []string{"display counters rate inbound interface"}},
		{Key: "rate_out", Candidates: []string{"display counters rate outbound interface"}},
		{Key: "mirror", Candidates: []string{"display mirroring-group all"}},
		{Key: "transceiver_info", Candidates: []string{"display transceiver interface"}},
		{Key: "transceiver_dom", Candidates: []string{"display transceiver diagnosis interface"}},
	}
}

var (
	cpu5sRe = regexp.MustCompile(`(?i)(\d+)%\s+in\s+last\s+5\s+seconds`)
	cpu1mRe = regexp.MustCompile(`(?i)(\d+)%\s+in\s+last\s+1\s+minute`)
	cpu5mRe = regexp.MustCompile(`(?i)(\d+)%\s+in\s+last\s+5\s+minutes`)
)

func parseMultiWindowCPU(out string, sw *SwitchStatus) {
	if out == "" {
		return
	}
	m5s := cpu5sRe.FindStringSubmatch(out)
	m1m := cpu1mRe.FindStringSubmatch(out)
	m5m := cpu5mRe.FindStringSubmatch(out)
	if len(m5s) >= 2 && len(m1m) >= 2 && len(m5m) >= 2 {
		v5s, _ := strconv.Atoi(m5s[1])
		v1m, _ := strconv.Atoi(m1m[1])
		v5m, _ := strconv.Atoi(m5m[1])
		sw.CPU5s, sw.CPU1m, sw.CPU5m = v5s, v1m, v5m
		sw.HasCPU = true
		return
	}
	// Fallback: "Five seconds: 5%: One minute: 6%: Five minutes: 5%"
	fiveSec := regexp.MustCompile(`(?i)(?:five\s+seconds?|5\s*sec(?:onds?)?)\s*[:=]\s*(\d+(?:\.\d+)?)%`).FindStringSubmatch(out)
	oneMin := regexp.MustCompile(`(?i)(?:one\s+minute|1\s*min(?:ute)?)\s*[:=]\s*(\d+(?:\.\d+)?)%`).FindStringSubmatch(out)
	fiveMin := regexp.MustCompile(`(?i)(?:five\s+minutes?|5\s*min(?:utes?)?)\s*[:=]\s*(\d+(?:\.\d+)?)%`).FindStringSubmatch(out)
	if len(fiveSec) >= 2 {
		v5s, _ := strconv.ParseFloat(fiveSec[1], 64)
		v1m := v5s
		v5m := v5s
		if len(oneMin) >= 2 {
			v1m, _ = strconv.ParseFloat(oneMin[1], 64)
		}
		if len(fiveMin) >= 2 {
			v5m, _ = strconv.ParseFloat(fiveMin[1], 64)
		}
		sw.CPU5s, sw.CPU1m, sw.CPU5m = int(v5s+0.5), int(v1m+0.5), int(v5m+0.5)
		sw.HasCPU = true
		return
	}
	if m := regexp.MustCompile(`(?i)cpu\s+usage\s*[:=]\s*(\d+)%`).FindStringSubmatch(out); len(m) >= 2 {
		v, _ := strconv.Atoi(m[1])
		sw.CPU5s, sw.CPU1m, sw.CPU5m = v, v, v
		sw.HasCPU = true
	}
}

func parsePercentMemory(out string, sw *SwitchStatus) {
	if out == "" {
		return
	}
	// Comware 5 / VRP: "Memory Using Percentage Is: 28%"
	if m := regexp.MustCompile(`(?i)Memory\s+Using\s+Percentage\s+Is\s*:\s*(\d+(?:\.\d+)?)%`).FindStringSubmatch(out); len(m) >= 2 {
		usedPct, err := strconv.ParseFloat(m[1], 64)
		if err == nil {
			sw.MemFreePct = 100.0 - usedPct
			if mTot := regexp.MustCompile(`(?i)Total\s+Memory\s*(?:Is)?\s*[:=]\s*(\d+)\s*(bytes|kb|k|mb|m)?`).FindStringSubmatch(out); len(mTot) >= 2 {
				tot, _ := strconv.ParseUint(mTot[1], 10, 64)
				unit := strings.ToLower(mTot[2])
				if unit == "bytes" || unit == "" && tot > 100*1024*1024 {
					tot /= 1024
				} else if unit == "mb" || unit == "m" {
					tot *= 1024
				}
				sw.MemTotalKB = tot
			}
			sw.HasMem = true
			return
		}
	}
	// Total / Used / Free lines
	mTot := regexp.MustCompile(`(?i)(?:System\s+Total|Total(?:\s+Memory)?|Processor\s+Pool\s+Total)\s*[:=]\s*(\d+)\s*(bytes|kb|k|mb|m)?`).FindStringSubmatch(out)
	mFree := regexp.MustCompile(`(?i)(?:Total\s+)?Free(?:\s+Memory)?\s*[:=]\s*(\d+)\s*(bytes|kb|k|mb|m)?`).FindStringSubmatch(out)
	if len(mTot) >= 2 && len(mFree) >= 2 {
		tot, _ := strconv.ParseFloat(mTot[1], 64)
		free, _ := strconv.ParseFloat(mFree[1], 64)
		scaleToKB := func(v float64, unit string) float64 {
			switch strings.ToLower(unit) {
			case "bytes":
				return v / 1024
			case "mb", "m":
				return v * 1024
			default:
				if v > 100*1024*1024 {
					return v / 1024
				}
				return v
			}
		}
		totKB := scaleToKB(tot, mTot[2])
		freeKB := scaleToKB(free, mFree[2])
		if totKB > 0 {
			sw.MemTotalKB = uint64(totKB)
			sw.MemFreePct = (freeKB / totKB) * 100.0
			sw.HasMem = true
		}
	}
}

func (h3cComware5Driver) Parse(cfg SwitchConfig, outputs map[string]string) SwitchStatus {
	sw := h3cComware7Driver{}.Parse(cfg, outputs)
	sw.Driver = h3cComware5Driver{}.ID()
	sw.DetectedNOS = h3cComware5Driver{}.DisplayName()
	if !sw.HasCPU {
		parseMultiWindowCPU(slotsOutput(outputs, "cpu", "display cpu-usage"), &sw)
	}
	if !sw.HasMem {
		parsePercentMemory(slotsOutput(outputs, "memory", "display memory"), &sw)
	}
	return sw
}

// ---------- 3. Huawei VRP / CloudEngine ----------

type huaweiVRPDriver struct{}

func (huaweiVRPDriver) ID() string                 { return "huawei_vrp" }
func (huaweiVRPDriver) DisplayName() string        { return "华为 VRP / CloudEngine" }
func (huaweiVRPDriver) DisablePagerCmds() []string { return []string{"screen-length 0 temporary"} }
func (huaweiVRPDriver) ExitCmd() string            { return "quit" }
func (huaweiVRPDriver) CommandPlan() []SwitchCommandSlot {
	return []SwitchCommandSlot{
		{Key: "version", Candidates: []string{"display version"}},
		{Key: "cpu", Candidates: []string{"display cpu-usage", "display health"}},
		{Key: "memory", Candidates: []string{"display memory-usage", "display memory"}},
		{Key: "power", Candidates: []string{"display power"}},
		{Key: "fan", Candidates: []string{"display fan"}},
		{Key: "environment", Candidates: []string{"display temperature all", "display environment"}},
		{Key: "iface_brief", Candidates: []string{"display interface brief"}},
		{Key: "ip_brief", Candidates: []string{"display ip interface brief"}},
		{Key: "lldp", Candidates: []string{"display lldp neighbor brief"}},
		{Key: "mac", Candidates: []string{"display mac-address"}},
		{Key: "arp", Candidates: []string{"display arp brief", "display arp"}},
		{Key: "vlan", Candidates: []string{"display vlan", "display port vlan"}},
		{Key: "observe_port", Candidates: []string{"display observe-port"}},
		{Key: "mirror", Candidates: []string{"display port-mirroring"}},
		{Key: "transceiver_dom", Candidates: []string{"display transceiver verbose", "display transceiver diagnosis interface"}},
	}
}

func (drv huaweiVRPDriver) Parse(cfg SwitchConfig, outputs map[string]string) SwitchStatus {
	sw := newBaseSwitchStatus(cfg, drv)

	verOut := slotsOutput(outputs, "version")
	for _, raw := range strings.Split(strings.ReplaceAll(verOut, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if strings.Contains(l, "VRP (R) software") || strings.Contains(l, "Version ") && sw.Version == "" {
			sw.Version = l
		}
		if m := regexp.MustCompile(`^(?:HUAWEI\s+)?([A-Za-z0-9_-]+)\s+uptime\s+is\s+(.+)$`).FindStringSubmatch(l); len(m) >= 3 {
			if sw.Model == "" {
				sw.Model = "Huawei " + strings.TrimSpace(m[1])
			}
			sw.Uptime = strings.TrimSpace(m[2])
		}
		if strings.Contains(strings.ToUpper(l), "CLOUDENGINE") && sw.Model == "" {
			sw.Model = l
		}
	}

	parseMultiWindowCPU(slotsOutput(outputs, "cpu"), &sw)
	if !sw.HasCPU {
		parseH3CCPU(slotsOutput(outputs, "cpu"), &sw)
	}
	parsePercentMemory(slotsOutput(outputs, "memory"), &sw)
	if !sw.HasMem {
		parseH3CMemory(slotsOutput(outputs, "memory"), &sw)
	}
	parseH3CPower(slotsOutput(outputs, "power"), &sw)
	parseH3CFan(slotsOutput(outputs, "fan"), &sw)
	parseH3CEnvironment(slotsOutput(outputs, "environment"), &sw)
	if sw.PowerSummary == "" && sw.FanSummary == "" && sw.TempSummary == "" {
		summarizeEnvLines(slotsOutput(outputs, "environment")+"\n"+slotsOutput(outputs, "power")+"\n"+slotsOutput(outputs, "fan"), &sw)
	}

	// Huawei display interface brief:
	// Interface PHY Protocol InUti OutUti inErrors outErrors
	for _, raw := range strings.Split(strings.ReplaceAll(slotsOutput(outputs, "iface_brief"), "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 5 {
			continue
		}
		low0 := strings.ToLower(fields[0])
		if strings.HasPrefix(low0, "interface") || strings.HasPrefix(low0, "phy:") || strings.HasPrefix(low0, "*") {
			continue
		}
		if strings.HasPrefix(low0, "vlanif") {
			sw.SVIs = append(sw.SVIs, SwitchSVI{
				Name:      fields[0],
				VLAN:      strings.TrimPrefix(low0, "vlanif"),
				LinkState: normalizeCLIStatusToUpDown(fields[1]),
			})
			continue
		}
		ifName := canonicalSwitchPort(fields[0])
		if !looksLikeSwitchPort(ifName) {
			continue
		}
		p := SwitchPort{
			Name:      ifName,
			LinkState: normalizeCLIStatusToUpDown(fields[1]),
		}
		if fields[3] != "" && fields[3] != "--" {
			p.InRate = fields[3]
		}
		if fields[4] != "" && fields[4] != "--" {
			p.OutRate = fields[4]
		}
		if len(fields) >= 7 {
			p.InErr, _ = strconv.ParseUint(fields[5], 10, 64)
			p.OutErr, _ = strconv.ParseUint(fields[6], 10, 64)
		}
		sw.Ports = append(sw.Ports, p)
	}

	// Fill SVI IPs from display ip interface brief
	sviIPByName := map[string]string{}
	ipv4Re := regexp.MustCompile(`^(\d+\.\d+\.\d+\.\d+)`)
	for _, raw := range strings.Split(strings.ReplaceAll(slotsOutput(outputs, "ip_brief"), "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) >= 3 && strings.HasPrefix(strings.ToLower(fields[0]), "vlanif") {
			if m := ipv4Re.FindStringSubmatch(fields[1]); len(m) >= 2 {
				sviIPByName[strings.ToLower(fields[0])] = m[1]
			}
		}
	}
	for i := range sw.SVIs {
		if ip, ok := sviIPByName[strings.ToLower(sw.SVIs[i].Name)]; ok {
			sw.SVIs[i].IP = ip
		}
	}
	if len(sw.SVIs) == 0 {
		parseSimpleIPIntBrief(slotsOutput(outputs, "ip_brief"), &sw)
	}

	parseGenericLLDPTable(slotsOutput(outputs, "lldp"), &sw)
	parseGenericMACAndARP(slotsOutput(outputs, "mac"), slotsOutput(outputs, "arp"), &sw)
	sw.VLANs = parseSwitchVLANOutput(slotsOutput(outputs, "vlan", "display vlan", "display port vlan"))
	enrichSwitchVLANsAndSVIs(&sw)
	sw.MirrorSessions = parseSwitchMirrorOutput(slotsOutput(outputs, "observe_port", "display observe-port") + "\n" + slotsOutput(outputs, "mirror", "display port-mirroring"))
	enrichSwitchMirrorAndTraffic(&sw)
	parseSwitchTransceivers("", slotsOutput(outputs, "transceiver_dom"), &sw)
	return sw
}

// ---------- 4. Ruijie RGOS ----------

type ruijieRGOSDriver struct{}

func (ruijieRGOSDriver) ID() string                 { return "ruijie_rgos" }
func (ruijieRGOSDriver) DisplayName() string        { return "锐捷 RGOS" }
func (ruijieRGOSDriver) DisablePagerCmds() []string { return []string{"terminal length 0"} }
func (ruijieRGOSDriver) ExitCmd() string            { return "exit" }
func (ruijieRGOSDriver) CommandPlan() []SwitchCommandSlot {
	return []SwitchCommandSlot{
		{Key: "version", Candidates: []string{"show version"}},
		{Key: "cpu", Candidates: []string{"show cpu", "show processes cpu"}},
		{Key: "memory", Candidates: []string{"show memory"}},
		{Key: "power", Candidates: []string{"show power"}},
		{Key: "fan", Candidates: []string{"show fan"}},
		{Key: "environment", Candidates: []string{"show temperature"}},
		{Key: "iface_status", Candidates: []string{"show interfaces status"}},
		{Key: "counters_err", Candidates: []string{"show interfaces counters errors"}},
		{Key: "counters_pkts", Candidates: []string{"show interfaces counters", "show interface counters"}},
		{Key: "ip_brief", Candidates: []string{"show ip interface brief"}},
		{Key: "lldp", Candidates: []string{"show lldp neighbors"}},
		{Key: "mac", Candidates: []string{"show mac-address-table"}},
		{Key: "arp", Candidates: []string{"show arp", "show ip arp"}},
		{Key: "vlan", Candidates: []string{"show vlan brief", "show vlan"}},
		{Key: "mirror", Candidates: []string{"show monitor", "show monitor session all"}},
		{Key: "transceiver_dom", Candidates: []string{"show interfaces transceiver details", "show interfaces transceiver"}},
	}
}

func (drv ruijieRGOSDriver) Parse(cfg SwitchConfig, outputs map[string]string) SwitchStatus {
	sw := newBaseSwitchStatus(cfg, drv)
	for _, raw := range strings.Split(strings.ReplaceAll(slotsOutput(outputs, "version"), "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if (strings.Contains(l, "System description") || strings.Contains(l, "Product")) && sw.Model == "" {
			if _, rhs, ok := strings.Cut(l, ":"); ok {
				sw.Model = strings.TrimSpace(rhs)
			}
		} else if strings.HasPrefix(l, "Ruijie ") && sw.Model == "" && !strings.Contains(l, "RGOS") {
			sw.Model = l
		}
		if strings.Contains(l, "Software version") || strings.Contains(l, "RGOS") {
			if _, rhs, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(rhs) != "" {
				sw.Version = strings.TrimSpace(rhs)
			} else if sw.Version == "" {
				sw.Version = l
			}
		}
		if strings.Contains(strings.ToLower(l), "uptime") && sw.Uptime == "" {
			if _, rhs, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(rhs) != "" {
				sw.Uptime = strings.TrimSpace(rhs)
			}
		}
	}
	parseMultiWindowCPU(slotsOutput(outputs, "cpu"), &sw)
	parsePercentMemory(slotsOutput(outputs, "memory"), &sw)
	summarizeEnvLines(slotsOutput(outputs, "power")+"\n"+slotsOutput(outputs, "fan")+"\n"+slotsOutput(outputs, "environment"), &sw)
	parseStatusRowsAndErrors(slotsOutput(outputs, "iface_status"), slotsOutput(outputs, "counters_err"), &sw)
	parseCiscoCountersPackets(slotsOutput(outputs, "counters_pkts", "show interfaces counters", "show interface counters"), &sw)
	parseSimpleIPIntBrief(slotsOutput(outputs, "ip_brief"), &sw)
	parseGenericLLDPTable(slotsOutput(outputs, "lldp"), &sw)
	parseGenericMACAndARP(slotsOutput(outputs, "mac"), slotsOutput(outputs, "arp"), &sw)
	sw.VLANs = parseSwitchVLANOutput(slotsOutput(outputs, "vlan", "show vlan brief", "show vlan"))
	enrichSwitchVLANsAndSVIs(&sw)
	sw.MirrorSessions = parseSwitchMirrorOutput(slotsOutput(outputs, "mirror", "show monitor", "show monitor session all"))
	enrichSwitchMirrorAndTraffic(&sw)
	parseSwitchTransceivers("", slotsOutput(outputs, "transceiver_dom"), &sw)
	return sw
}

// ---------- 5. Cisco IOS / IOS-XE ----------

type ciscoIOSDriver struct{}

func (ciscoIOSDriver) ID() string                 { return "cisco_ios" }
func (ciscoIOSDriver) DisplayName() string        { return "Cisco IOS / IOS-XE" }
func (ciscoIOSDriver) DisablePagerCmds() []string { return []string{"terminal length 0"} }
func (ciscoIOSDriver) ExitCmd() string            { return "exit" }
func (ciscoIOSDriver) CommandPlan() []SwitchCommandSlot {
	return []SwitchCommandSlot{
		{Key: "version", Candidates: []string{"show version"}},
		{Key: "cpu", Candidates: []string{"show processes cpu"}},
		{Key: "memory", Candidates: []string{"show processes memory summary", "show memory statistics"}},
		{Key: "environment", Candidates: []string{"show env all", "show environment all"}},
		{Key: "iface_status", Candidates: []string{"show interfaces status"}},
		{Key: "counters_err", Candidates: []string{"show interfaces counters errors"}},
		{Key: "counters_pkts", Candidates: []string{"show interfaces counters", "show interface counters"}},
		{Key: "ip_brief", Candidates: []string{"show ip interface brief"}},
		{Key: "lldp", Candidates: []string{"show lldp neighbors"}},
		{Key: "mac", Candidates: []string{"show mac address-table", "show mac-address-table"}},
		{Key: "arp", Candidates: []string{"show ip arp"}},
		{Key: "vlan", Candidates: []string{"show vlan brief", "show vlan"}},
		{Key: "mirror", Candidates: []string{"show monitor", "show monitor session all"}},
		{Key: "transceiver_dom", Candidates: []string{"show interfaces transceiver details", "show interfaces transceiver"}},
	}
}

func (drv ciscoIOSDriver) Parse(cfg SwitchConfig, outputs map[string]string) SwitchStatus {
	sw := newBaseSwitchStatus(cfg, drv)
	for _, raw := range strings.Split(strings.ReplaceAll(slotsOutput(outputs, "version"), "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if (strings.Contains(l, "Cisco IOS Software") || strings.Contains(l, "IOS-XE")) && sw.Version == "" {
			sw.Version = l
		}
		if m := regexp.MustCompile(`^cisco\s+([A-Za-z0-9-]+)\s+`).FindStringSubmatch(l); len(m) >= 2 && sw.Model == "" {
			sw.Model = "Cisco " + m[1]
		}
		if _, rhs, ok := strings.Cut(l, "uptime is "); ok && sw.Uptime == "" {
			sw.Uptime = strings.TrimSpace(rhs)
		}
	}
	parseMultiWindowCPU(slotsOutput(outputs, "cpu"), &sw)
	parsePercentMemory(slotsOutput(outputs, "memory"), &sw)
	summarizeEnvLines(slotsOutput(outputs, "environment"), &sw)
	parseStatusRowsAndErrors(slotsOutput(outputs, "iface_status"), slotsOutput(outputs, "counters_err"), &sw)
	parseCiscoCountersPackets(slotsOutput(outputs, "counters_pkts", "show interfaces counters", "show interface counters"), &sw)
	parseSimpleIPIntBrief(slotsOutput(outputs, "ip_brief"), &sw)
	parseGenericLLDPTable(slotsOutput(outputs, "lldp"), &sw)
	parseGenericMACAndARP(slotsOutput(outputs, "mac"), slotsOutput(outputs, "arp"), &sw)
	sw.VLANs = parseSwitchVLANOutput(slotsOutput(outputs, "vlan", "show vlan brief", "show vlan"))
	enrichSwitchVLANsAndSVIs(&sw)
	sw.MirrorSessions = parseSwitchMirrorOutput(slotsOutput(outputs, "mirror", "show monitor", "show monitor session all"))
	enrichSwitchMirrorAndTraffic(&sw)
	parseSwitchTransceivers("", slotsOutput(outputs, "transceiver_dom"), &sw)
	return sw
}

// ---------- 6. Cisco NX-OS ----------

type ciscoNXOSDriver struct{}

func (ciscoNXOSDriver) ID() string                 { return "cisco_nxos" }
func (ciscoNXOSDriver) DisplayName() string        { return "Cisco NX-OS" }
func (ciscoNXOSDriver) DisablePagerCmds() []string { return []string{"terminal length 0"} }
func (ciscoNXOSDriver) ExitCmd() string            { return "exit" }
func (ciscoNXOSDriver) CommandPlan() []SwitchCommandSlot {
	return []SwitchCommandSlot{
		{Key: "version", Candidates: []string{"show version"}},
		{Key: "sysres", Candidates: []string{"show system resources"}},
		{Key: "power", Candidates: []string{"show environment power"}},
		{Key: "fan", Candidates: []string{"show environment fan"}},
		{Key: "environment", Candidates: []string{"show environment temperature"}},
		{Key: "iface_status", Candidates: []string{"show interface status", "show interfaces status"}},
		{Key: "counters_err", Candidates: []string{"show interface counters errors", "show interfaces counters errors"}},
		{Key: "counters_pkts", Candidates: []string{"show interface counters", "show interfaces counters"}},
		{Key: "ip_brief", Candidates: []string{"show ip interface brief"}},
		{Key: "lldp", Candidates: []string{"show lldp neighbors"}},
		{Key: "mac", Candidates: []string{"show mac address-table"}},
		{Key: "arp", Candidates: []string{"show ip arp"}},
		{Key: "vlan", Candidates: []string{"show vlan brief", "show vlan"}},
		{Key: "mirror", Candidates: []string{"show monitor", "show monitor session all"}},
		{Key: "transceiver_dom", Candidates: []string{"show interface transceiver details", "show interfaces transceiver details"}},
	}
}

func (drv ciscoNXOSDriver) Parse(cfg SwitchConfig, outputs map[string]string) SwitchStatus {
	sw := newBaseSwitchStatus(cfg, drv)
	for _, raw := range strings.Split(strings.ReplaceAll(slotsOutput(outputs, "version"), "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		if (strings.Contains(l, "NXOS:") || strings.Contains(l, "system:    version")) && sw.Version == "" {
			sw.Version = l
		}
		if m := regexp.MustCompile(`(?i)cisco\s+(Nexus\d+[^\r\n(]+)`).FindStringSubmatch(l); len(m) >= 2 && sw.Model == "" {
			sw.Model = "Cisco " + strings.TrimSpace(m[1])
		}
		if _, rhs, ok := strings.Cut(l, "Kernel uptime is "); ok && sw.Uptime == "" {
			sw.Uptime = strings.TrimSpace(rhs)
		}
	}

	sysres := slotsOutput(outputs, "sysres")
	if m := regexp.MustCompile(`(?i)CPU\s+states\s*:\s*([\d.]+)%\s*user,\s*([\d.]+)%\s*kernel,\s*([\d.]+)%\s*idle`).FindStringSubmatch(sysres); len(m) >= 4 {
		idle, _ := strconv.ParseFloat(m[3], 64)
		used := int(100.0 - idle + 0.5)
		sw.CPU5s, sw.CPU1m, sw.CPU5m = used, used, used
		sw.HasCPU = true
	}
	if m := regexp.MustCompile(`(?i)Memory\s+usage:\s*(\d+)K\s+total,\s*(\d+)K\s+used,\s*(\d+)K\s+free`).FindStringSubmatch(sysres); len(m) >= 4 {
		tot, _ := strconv.ParseUint(m[1], 10, 64)
		free, _ := strconv.ParseUint(m[3], 10, 64)
		if tot > 0 {
			sw.MemTotalKB = tot
			sw.MemFreePct = float64(free) / float64(tot) * 100.0
			sw.HasMem = true
		}
	}

	summarizeEnvLines(slotsOutput(outputs, "power")+"\n"+slotsOutput(outputs, "fan")+"\n"+slotsOutput(outputs, "environment"), &sw)
	parseStatusRowsAndErrors(slotsOutput(outputs, "iface_status"), slotsOutput(outputs, "counters_err"), &sw)
	parseCiscoCountersPackets(slotsOutput(outputs, "counters_pkts", "show interface counters", "show interfaces counters"), &sw)
	parseSimpleIPIntBrief(slotsOutput(outputs, "ip_brief"), &sw)
	parseGenericLLDPTable(slotsOutput(outputs, "lldp"), &sw)
	parseGenericMACAndARP(slotsOutput(outputs, "mac"), slotsOutput(outputs, "arp"), &sw)
	sw.VLANs = parseSwitchVLANOutput(slotsOutput(outputs, "vlan", "show vlan brief", "show vlan"))
	enrichSwitchVLANsAndSVIs(&sw)
	sw.MirrorSessions = parseSwitchMirrorOutput(slotsOutput(outputs, "mirror", "show monitor", "show monitor session all"))
	enrichSwitchMirrorAndTraffic(&sw)
	parseSwitchTransceivers("", slotsOutput(outputs, "transceiver_dom"), &sw)
	return sw
}

// ---------- 7. SONiC Linux ----------

type sonicDriver struct{}

func (sonicDriver) ID() string                 { return "sonic" }
func (sonicDriver) DisplayName() string        { return "SONiC Linux" }
func (sonicDriver) DisablePagerCmds() []string { return nil }
func (sonicDriver) ExitCmd() string            { return "exit" }
func (sonicDriver) CommandPlan() []SwitchCommandSlot {
	return []SwitchCommandSlot{
		{Key: "version", Candidates: []string{"show version"}},
		{Key: "uptime", Candidates: []string{"uptime"}},
		{Key: "cpu", Candidates: []string{"top -bn1 | head -n 5"}},
		{Key: "memory", Candidates: []string{"show system-memory", "free -k"}},
		{Key: "power", Candidates: []string{"show platform psustatus"}},
		{Key: "fan", Candidates: []string{"show platform fan"}},
		{Key: "environment", Candidates: []string{"show environment", "show platform temperature"}},
		{Key: "iface_status", Candidates: []string{"show interfaces status"}},
		{Key: "counters", Candidates: []string{"show interfaces counters"}},
		{Key: "ip_brief", Candidates: []string{"show ip interfaces"}},
		{Key: "lldp", Candidates: []string{"show lldp table"}},
		{Key: "mac", Candidates: []string{"show mac"}},
		{Key: "arp", Candidates: []string{"show arp"}},
		{Key: "vlan", Candidates: []string{"show vlan brief"}},
		{Key: "mirror", Candidates: []string{"show mirror_session"}},
		{Key: "transceiver_dom", Candidates: []string{"show interfaces transceiver dom", "show interfaces transceiver eeprom"}},
	}
}

func (drv sonicDriver) Parse(cfg SwitchConfig, outputs map[string]string) SwitchStatus {
	sw := newBaseSwitchStatus(cfg, drv)
	for _, raw := range strings.Split(strings.ReplaceAll(slotsOutput(outputs, "version"), "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if strings.HasPrefix(l, "SONiC Software Version:") {
			sw.Version = strings.TrimSpace(strings.TrimPrefix(l, "SONiC Software Version:"))
		} else if strings.HasPrefix(l, "HwSKU:") {
			sw.Model = strings.TrimSpace(strings.TrimPrefix(l, "HwSKU:"))
		} else if strings.HasPrefix(l, "Platform:") && sw.Model == "" {
			sw.Model = strings.TrimSpace(strings.TrimPrefix(l, "Platform:"))
		}
	}
	if up := strings.TrimSpace(slotsOutput(outputs, "uptime")); up != "" {
		if m := regexp.MustCompile(`\bup\s+([^,]+(?:,\s*\d+:\d+)?)`).FindStringSubmatch(up); len(m) >= 2 {
			sw.Uptime = strings.TrimSpace(m[1])
		}
	}
	cpuOut := slotsOutput(outputs, "cpu")
	if m := regexp.MustCompile(`(\d+(?:\.\d+)?)\s*id`).FindStringSubmatch(cpuOut); len(m) >= 2 {
		idle, _ := strconv.ParseFloat(m[1], 64)
		used := int(100.0 - idle + 0.5)
		sw.CPU5s, sw.CPU1m, sw.CPU5m = used, used, used
		sw.HasCPU = true
	}
	for _, raw := range strings.Split(strings.ReplaceAll(slotsOutput(outputs, "memory"), "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if strings.HasPrefix(l, "Mem:") {
			fields := strings.Fields(l)
			if len(fields) >= 4 {
				tot, e1 := strconv.ParseUint(fields[1], 10, 64)
				avail, e2 := strconv.ParseUint(fields[len(fields)-1], 10, 64)
				if e1 == nil && e2 == nil && tot > 0 {
					sw.MemTotalKB = tot
					sw.MemFreePct = float64(avail) / float64(tot) * 100.0
					sw.HasMem = true
				}
			}
		}
	}
	summarizeEnvLines(slotsOutput(outputs, "power")+"\n"+slotsOutput(outputs, "fan")+"\n"+slotsOutput(outputs, "environment"), &sw)

	// Parse SONiC show interfaces status: Interface Lanes Speed MTU Alias Vlan Oper Admin Type ...
	portIdx := map[string]int{}
	for _, raw := range strings.Split(strings.ReplaceAll(slotsOutput(outputs, "iface_status"), "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 7 || !looksLikeSwitchPort(fields[0]) {
			continue
		}
		pName := canonicalSwitchPort(fields[0])
		linkSt := "DOWN"
		if strings.EqualFold(fields[6], "up") {
			linkSt = "UP"
		}
		sw.Ports = append(sw.Ports, SwitchPort{
			Name:      pName,
			LinkState: linkSt,
			Speed:     fields[2],
			Type:      fields[5],
		})
		portIdx[pName] = len(sw.Ports) - 1
	}
	// Parse SONiC show interfaces counters: IFACE STATE RX_OK RX_BPS RX_UTIL RX_ERR RX_DRP RX_OVR TX_OK TX_BPS TX_UTIL TX_ERR ...
	for _, raw := range strings.Split(strings.ReplaceAll(slotsOutput(outputs, "counters"), "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 12 || !looksLikeSwitchPort(fields[0]) {
			continue
		}
		pName := canonicalSwitchPort(fields[0])
		idx, ok := portIdx[pName]
		if !ok {
			continue
		}
		sw.Ports[idx].InPkts, _ = strconv.ParseUint(strings.ReplaceAll(fields[2], ",", ""), 10, 64)
		if bps, err := strconv.ParseFloat(strings.ReplaceAll(fields[3], ",", ""), 64); err == nil && bps >= 1000 {
			sw.Ports[idx].InRate = fields[4] + " · " + formatBpsRate(bps*8.0)
		} else if fields[4] != "" && fields[4] != "--" {
			sw.Ports[idx].InRate = fields[4]
		}
		sw.Ports[idx].InErr, _ = strconv.ParseUint(strings.ReplaceAll(fields[5], ",", ""), 10, 64)
		sw.Ports[idx].OutPkts, _ = strconv.ParseUint(strings.ReplaceAll(fields[8], ",", ""), 10, 64)
		if bps, err := strconv.ParseFloat(strings.ReplaceAll(fields[9], ",", ""), 64); err == nil && bps >= 1000 {
			sw.Ports[idx].OutRate = fields[10] + " · " + formatBpsRate(bps*8.0)
		} else if fields[10] != "" && fields[10] != "--" {
			sw.Ports[idx].OutRate = fields[10]
		}
		sw.Ports[idx].OutErr, _ = strconv.ParseUint(strings.ReplaceAll(fields[11], ",", ""), 10, 64)
	}
	parseSimpleIPIntBrief(slotsOutput(outputs, "ip_brief"), &sw)
	parseGenericLLDPTable(slotsOutput(outputs, "lldp"), &sw)
	parseGenericMACAndARP(slotsOutput(outputs, "mac"), slotsOutput(outputs, "arp"), &sw)
	sw.VLANs = parseSwitchVLANOutput(slotsOutput(outputs, "vlan", "show vlan brief"))
	enrichSwitchVLANsAndSVIs(&sw)
	sw.MirrorSessions = parseSwitchMirrorOutput(slotsOutput(outputs, "mirror", "show mirror_session"))
	enrichSwitchMirrorAndTraffic(&sw)
	parseSwitchTransceivers("", slotsOutput(outputs, "transceiver_dom"), &sw)
	return sw
}
