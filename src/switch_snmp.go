package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	berInt        byte = 0x02
	berOctetStr   byte = 0x04
	berNull       byte = 0x05
	berOID        byte = 0x06
	berSeq        byte = 0x30
	berIPAddr     byte = 0x40
	berCounter32  byte = 0x41
	berGauge32    byte = 0x42
	berTimeTicks  byte = 0x43
	berCounter64  byte = 0x46
	berNoSuchObj  byte = 0x80
	berNoSuchInst byte = 0x81
	berEndOfMib   byte = 0x82
	pduGet        byte = 0xA0
	pduGetNext    byte = 0xA1
	pduGetResp    byte = 0xA2
)

type snmpVarBind struct {
	OID     string
	Tag     byte
	Raw     []byte
	IntVal  int64
	UintVal uint64
	StrVal  string
}

var snmpReqSeq uint32 = 100

func nextSNMPReqID() int32 {
	v := atomic.AddUint32(&snmpReqSeq, 1)
	return int32(v & 0x7fffffff)
}

func encodeBERLength(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	var tmp [4]byte
	i := 3
	for v := n; v > 0 && i >= 0; v >>= 8 {
		tmp[i] = byte(v & 0xff)
		i--
	}
	cnt := 3 - i
	out := make([]byte, 0, 1+cnt)
	out = append(out, byte(0x80|cnt))
	out = append(out, tmp[i+1:]...)
	return out
}

func decodeBERLength(b []byte) (valLen int, hdrLen int, err error) {
	if len(b) == 0 {
		return 0, 0, errors.New("ber: empty length")
	}
	if b[0] < 0x80 {
		return int(b[0]), 1, nil
	}
	cnt := int(b[0] & 0x7f)
	if cnt == 0 || cnt > 4 || len(b) < 1+cnt {
		return 0, 0, errors.New("ber: invalid long length")
	}
	n := 0
	for i := 0; i < cnt; i++ {
		n = (n << 8) | int(b[1+i])
	}
	return n, 1 + cnt, nil
}

func wrapBERTLV(tag byte, payload []byte) []byte {
	lb := encodeBERLength(len(payload))
	out := make([]byte, 0, 1+len(lb)+len(payload))
	out = append(out, tag)
	out = append(out, lb...)
	out = append(out, payload...)
	return out
}

func encodeBERInt(v int64) []byte {
	if v == 0 {
		return wrapBERTLV(berInt, []byte{0})
	}
	var buf [8]byte
	i := 7
	if v > 0 {
		u := uint64(v)
		for u > 0 {
			buf[i] = byte(u & 0xff)
			u >>= 8
			i--
		}
		if buf[i+1]&0x80 != 0 {
			buf[i] = 0
			i--
		}
	} else {
		for {
			buf[i] = byte(v & 0xff)
			i--
			v >>= 8
			if v == -1 && buf[i+1]&0x80 != 0 {
				break
			}
			if v == 0 {
				break
			}
		}
	}
	return wrapBERTLV(berInt, buf[i+1:])
}

func parseOIDNums(oid string) ([]uint32, error) {
	oid = strings.TrimPrefix(strings.TrimSpace(oid), ".")
	if oid == "" {
		return nil, errors.New("empty oid")
	}
	parts := strings.Split(oid, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("oid too short: %s", oid)
	}
	nums := make([]uint32, len(parts))
	for i, p := range parts {
		u, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid oid arc %q: %w", p, err)
		}
		nums[i] = uint32(u)
	}
	return nums, nil
}

func encodeOID(oid string) ([]byte, error) {
	nums, err := parseOIDNums(oid)
	if err != nil {
		return nil, err
	}
	var out []byte
	out = append(out, byte(nums[0]*40+nums[1]))
	for _, v := range nums[2:] {
		if v < 128 {
			out = append(out, byte(v))
			continue
		}
		var stack [5]byte
		k := 0
		for v > 0 {
			stack[k] = byte(v & 0x7f)
			v >>= 7
			k++
		}
		for j := k - 1; j >= 0; j-- {
			b := stack[j]
			if j > 0 {
				b |= 0x80
			}
			out = append(out, b)
		}
	}
	return wrapBERTLV(berOID, out), nil
}

func decodeOID(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("empty oid bytes")
	}
	first := raw[0] / 40
	second := raw[0] % 40
	if raw[0] >= 80 {
		first = 2
		second = raw[0] - 80
	}
	var sb strings.Builder
	sb.WriteString(strconv.Itoa(int(first)))
	sb.WriteByte('.')
	sb.WriteString(strconv.Itoa(int(second)))

	var val uint64
	inSub := false
	for _, b := range raw[1:] {
		val = (val << 7) | uint64(b&0x7f)
		inSub = true
		if b&0x80 == 0 {
			sb.WriteByte('.')
			sb.WriteString(strconv.FormatUint(val, 10))
			val = 0
			inSub = false
		}
	}
	if inSub {
		return "", errors.New("truncated oid sub-identifier")
	}
	return sb.String(), nil
}

func readBERTLV(b []byte) (tag byte, val []byte, next []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errors.New("ber: truncated tlv")
	}
	tag = b[0]
	vLen, hLen, err := decodeBERLength(b[1:])
	if err != nil {
		return 0, nil, nil, err
	}
	start := 1 + hLen
	end := start + vLen
	if end > len(b) {
		return 0, nil, nil, errors.New("ber: value exceeds packet length")
	}
	return tag, b[start:end], b[end:], nil
}

func decodeBERInt(raw []byte) int64 {
	if len(raw) == 0 {
		return 0
	}
	var v int64
	if raw[0]&0x80 != 0 {
		v = -1
	}
	for _, b := range raw {
		v = (v << 8) | int64(b)
	}
	return v
}

func decodeBERUint(raw []byte) uint64 {
	var v uint64
	for _, b := range raw {
		v = (v << 8) | uint64(b)
	}
	return v
}

func encodeSNMPRequest(version int, community string, pduType byte, reqID int32, oids []string) ([]byte, error) {
	var vbList []byte
	for _, oid := range oids {
		eb, err := encodeOID(oid)
		if err != nil {
			return nil, err
		}
		pair := make([]byte, 0, len(eb)+2)
		pair = append(pair, eb...)
		pair = append(pair, berNull, 0x00)
		vbList = append(vbList, wrapBERTLV(berSeq, pair)...)
	}
	vbSeq := wrapBERTLV(berSeq, vbList)

	var pduPayload []byte
	pduPayload = append(pduPayload, encodeBERInt(int64(reqID))...)
	pduPayload = append(pduPayload, encodeBERInt(0)...)
	pduPayload = append(pduPayload, encodeBERInt(0)...)
	pduPayload = append(pduPayload, vbSeq...)
	pdu := wrapBERTLV(pduType, pduPayload)

	var msgPayload []byte
	msgPayload = append(msgPayload, encodeBERInt(int64(version))...)
	msgPayload = append(msgPayload, wrapBERTLV(berOctetStr, []byte(community))...)
	msgPayload = append(msgPayload, pdu...)
	return wrapBERTLV(berSeq, msgPayload), nil
}

func decodeSNMPResponse(pkt []byte) (reqID int32, errStatus int, vbs []snmpVarBind, err error) {
	tag, msgBody, _, err := readBERTLV(pkt)
	if err != nil || tag != berSeq {
		return 0, 0, nil, errors.New("snmp: invalid outer sequence")
	}
	// version
	vTag, _, rest, err := readBERTLV(msgBody)
	if err != nil || vTag != berInt {
		return 0, 0, nil, errors.New("snmp: invalid version")
	}
	// community
	cTag, _, rest, err := readBERTLV(rest)
	if err != nil || cTag != berOctetStr {
		return 0, 0, nil, errors.New("snmp: invalid community")
	}
	// PDU
	pTag, pduBody, _, err := readBERTLV(rest)
	if err != nil || pTag != pduGetResp {
		return 0, 0, nil, errors.New("snmp: expected GetResponse PDU")
	}
	rTag, rRaw, pduRest, err := readBERTLV(pduBody)
	if err != nil || rTag != berInt {
		return 0, 0, nil, errors.New("snmp: invalid request-id")
	}
	reqID = int32(decodeBERInt(rRaw))
	esTag, esRaw, pduRest, err := readBERTLV(pduRest)
	if err != nil || esTag != berInt {
		return 0, 0, nil, errors.New("snmp: invalid error-status")
	}
	errStatus = int(decodeBERInt(esRaw))
	// error-index
	if _, _, pduRest, err = readBERTLV(pduRest); err != nil {
		return 0, 0, nil, errors.New("snmp: invalid error-index")
	}
	vbTag, vbBody, _, err := readBERTLV(pduRest)
	if err != nil || vbTag != berSeq {
		return 0, 0, nil, errors.New("snmp: invalid varbind list")
	}
	for len(vbBody) > 0 {
		itemTag, itemBody, nextItem, err := readBERTLV(vbBody)
		if err != nil || itemTag != berSeq {
			return 0, 0, nil, errors.New("snmp: invalid varbind entry")
		}
		vbBody = nextItem
		oTag, oRaw, valBytes, err := readBERTLV(itemBody)
		if err != nil || oTag != berOID {
			return 0, 0, nil, errors.New("snmp: invalid varbind oid")
		}
		oidStr, err := decodeOID(oRaw)
		if err != nil {
			return 0, 0, nil, err
		}
		valTag, valRaw, _, err := readBERTLV(valBytes)
		if err != nil {
			return 0, 0, nil, errors.New("snmp: invalid varbind value")
		}
		vb := snmpVarBind{
			OID: oidStr,
			Tag: valTag,
			Raw: append([]byte(nil), valRaw...),
		}
		switch valTag {
		case berInt:
			vb.IntVal = decodeBERInt(valRaw)
			if vb.IntVal >= 0 {
				vb.UintVal = uint64(vb.IntVal)
			}
			vb.StrVal = strconv.FormatInt(vb.IntVal, 10)
		case berCounter32, berGauge32, berTimeTicks, berCounter64:
			vb.UintVal = decodeBERUint(valRaw)
			vb.IntVal = int64(vb.UintVal)
			vb.StrVal = strconv.FormatUint(vb.UintVal, 10)
		case berIPAddr:
			if len(valRaw) == 4 {
				vb.StrVal = net.IP(valRaw).String()
			}
		case berOID:
			if dec, e := decodeOID(valRaw); e == nil {
				vb.StrVal = dec
			}
		case berOctetStr:
			vb.StrVal = cleanPrintableSNMPStr(valRaw)
		}
		vbs = append(vbs, vb)
	}
	return reqID, errStatus, vbs, nil
}

func cleanPrintableSNMPStr(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	printable := true
	for _, b := range raw {
		if b == 0 {
			printable = false
			break
		}
		if b < 0x20 && b != '\t' && b != '\r' && b != '\n' {
			printable = false
			break
		}
		if b == 0x7f {
			printable = false
			break
		}
	}
	if printable {
		return strings.TrimSpace(string(raw))
	}
	return ""
}

func formatSNMPMAC(raw []byte) string {
	if len(raw) == 6 {
		return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5])
	}
	return ""
}

func oidCompare(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "."), ".")
	pb := strings.Split(strings.TrimPrefix(b, "."), ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		ua, _ := strconv.ParseUint(pa[i], 10, 64)
		ub, _ := strconv.ParseUint(pb[i], 10, 64)
		if ua < ub {
			return -1
		}
		if ua > ub {
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func oidHasPrefix(oid, root string) bool {
	oid = strings.TrimPrefix(oid, ".")
	root = strings.TrimPrefix(root, ".")
	return oid == root || strings.HasPrefix(oid, root+".")
}

func oidSuffix(oid, root string) string {
	oid = strings.TrimPrefix(oid, ".")
	root = strings.TrimPrefix(root, ".")
	if oid == root {
		return ""
	}
	return strings.TrimPrefix(oid, root+".")
}

type snmpClient struct {
	addr      string
	community string
	timeout   time.Duration
}

func (c *snmpClient) exchange(ctx context.Context, pduType byte, oids []string) ([]snmpVarBind, error) {
	conn, err := (&net.Dialer{Timeout: c.timeout}).DialContext(ctx, "udp", c.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	buf := make([]byte, 65535)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		reqID := nextSNMPReqID()
		pkt, err := encodeSNMPRequest(1, c.community, pduType, reqID, oids) // version 1 = SNMPv2c
		if err != nil {
			return nil, err
		}
		dl := time.Now().Add(c.timeout)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
		_ = conn.SetDeadline(dl)
		if _, err := conn.Write(pkt); err != nil {
			lastErr = err
			continue
		}
		n, err := conn.Read(buf)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		rID, errSt, vbs, err := decodeSNMPResponse(buf[:n])
		if err != nil {
			lastErr = err
			continue
		}
		if rID != reqID {
			lastErr = errors.New("snmp: request-id mismatch")
			continue
		}
		if errSt != 0 {
			return vbs, fmt.Errorf("snmp error-status=%d", errSt)
		}
		return vbs, nil
	}
	if lastErr == nil {
		lastErr = errors.New("snmp: no response")
	}
	return nil, lastErr
}

func (c *snmpClient) Get(ctx context.Context, oids ...string) ([]snmpVarBind, error) {
	return c.exchange(ctx, pduGet, oids)
}

func (c *snmpClient) Walk(ctx context.Context, rootOID string, maxItems int) ([]snmpVarBind, error) {
	if maxItems <= 0 {
		maxItems = 2048
	}
	var out []snmpVarBind
	curOID := rootOID
	for len(out) < maxItems {
		if ctx.Err() != nil {
			break
		}
		vbs, err := c.exchange(ctx, pduGetNext, []string{curOID})
		if err != nil {
			if len(out) > 0 {
				break
			}
			return nil, err
		}
		if len(vbs) == 0 {
			break
		}
		vb := vbs[0]
		if vb.Tag == berEndOfMib || vb.Tag == berNoSuchObj || vb.Tag == berNoSuchInst {
			break
		}
		if !oidHasPrefix(vb.OID, rootOID) {
			break
		}
		if oidCompare(vb.OID, curOID) <= 0 {
			break
		}
		out = append(out, vb)
		curOID = vb.OID
	}
	return out, nil
}

func formatSNMPUptime(ticks uint64) string {
	sec := ticks / 100
	days := sec / 86400
	hrs := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%d 天 %d 小时 %d 分钟", days, hrs, mins)
	}
	if hrs > 0 {
		return fmt.Sprintf("%d 小时 %d 分钟", hrs, mins)
	}
	return fmt.Sprintf("%d 分钟 %d 秒", mins, sec%60)
}

func detectSNMPVendor(sysDescr, sysObjectID string) (driverName, model string) {
	low := strings.ToLower(sysDescr)
	switch {
	case strings.Contains(sysObjectID, ".25506.") || strings.Contains(low, "h3c") || strings.Contains(low, "comware"):
		driverName = "H3C Comware (SNMP)"
	case strings.Contains(sysObjectID, ".2011.") || strings.Contains(low, "huawei") || strings.Contains(low, "versatile routing"):
		driverName = "Huawei VRP (SNMP)"
	case strings.Contains(sysObjectID, ".4881.") || strings.Contains(low, "ruijie"):
		driverName = "Ruijie RGOS (SNMP)"
	case strings.Contains(sysObjectID, ".9.") || strings.Contains(low, "cisco"):
		if strings.Contains(low, "nx-os") {
			driverName = "Cisco NX-OS (SNMP)"
		} else {
			driverName = "Cisco IOS (SNMP)"
		}
	case strings.Contains(sysObjectID, ".30065.") || strings.Contains(low, "arista"):
		driverName = "Arista EOS (SNMP)"
	case strings.Contains(sysObjectID, ".2636.") || strings.Contains(low, "juniper"):
		driverName = "Juniper Junos (SNMP)"
	case strings.Contains(low, "sonic"):
		driverName = "SONiC Linux (SNMP)"
	default:
		driverName = "标准 MIB-II (SNMP v2c)"
	}

	firstLine := strings.TrimSpace(strings.Split(strings.ReplaceAll(sysDescr, "\r\n", "\n"), "\n")[0])
	if len(firstLine) > 72 {
		firstLine = firstLine[:72] + "…"
	}
	return driverName, firstLine
}

func formatSNMPPortSpeed(highMbps uint64, speedBps uint64) string {
	if highMbps > 0 {
		if highMbps >= 1000 && highMbps%1000 == 0 {
			return fmt.Sprintf("%dGb/s", highMbps/1000)
		}
		return fmt.Sprintf("%dMb/s", highMbps)
	}
	if speedBps > 0 {
		if speedBps >= 1_000_000_000 && speedBps%1_000_000_000 == 0 {
			return fmt.Sprintf("%dGb/s", speedBps/1_000_000_000)
		}
		if speedBps >= 1_000_000 {
			return fmt.Sprintf("%dMb/s", speedBps/1_000_000)
		}
	}
	return ""
}

func isSwitchLogicalIface(name string, ifType int64) bool {
	if ifType == 24 || ifType == 53 || ifType == 135 || ifType == 136 || ifType == 1 || ifType == 131 {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(name))
	for _, pfx := range []string{"vlan", "lo", "null", "inloop", "meth", "mgmt", "aux", "console", "cpu", "bvi", "loopback"} {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

func isSwitchSVIIface(name string, ifType int64) bool {
	if ifType == 53 || ifType == 136 {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(low, "vlan")
}

func extractVLANNumFromName(name string) string {
	digits := ""
	for _, r := range name {
		if r >= '0' && r <= '9' {
			digits += string(r)
		} else if digits != "" {
			break
		}
	}
	return strings.TrimLeft(digits, "0")
}

func collectSwitchSNMP(ctx context.Context, cfg SwitchConfig) SwitchStatus {
	port := cfg.Port
	if port <= 0 || port > 65535 {
		port = 161
	}
	sw := SwitchStatus{
		ID:          cfg.ID,
		Name:        cfg.Name,
		Host:        cfg.Host,
		Port:        port,
		Vendor:      "snmp",
		Driver:      "snmp_v2c",
		CollectedAt: formatRFC3339CST(time.Now()),
	}
	comm := strings.TrimSpace(cfg.SNMPCommunity)
	if comm == "" {
		sw.Error = "未配置 SNMP 只读团体字 (Community)"
		return sw
	}

	client := &snmpClient{
		addr:      net.JoinHostPort(cfg.Host, strconv.Itoa(port)),
		community: comm,
		timeout:   2 * time.Second,
	}

	// 1. Base system info (MIB-II system)
	sysVBs, err := client.Get(ctx, "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0")
	if err != nil {
		sw.Error = "SNMP 连接失败（检查 UDP " + strconv.Itoa(port) + " 可达性及 Community）：" + err.Error()
		return sw
	}
	var sysDescr, sysObjID, sysName string
	var sysUpTime uint64
	validSys := false
	for _, vb := range sysVBs {
		switch vb.OID {
		case "1.3.6.1.2.1.1.1.0":
			if vb.Tag != berNoSuchObj && vb.Tag != berNoSuchInst {
				sysDescr = vb.StrVal
				validSys = true
			}
		case "1.3.6.1.2.1.1.2.0":
			sysObjID = vb.StrVal
		case "1.3.6.1.2.1.1.3.0":
			sysUpTime = vb.UintVal
		case "1.3.6.1.2.1.1.5.0":
			if vb.Tag != berNoSuchObj && vb.Tag != berNoSuchInst {
				sysName = vb.StrVal
				validSys = true
			}
		}
	}
	if !validSys {
		sw.Error = "SNMP 未返回有效的设备系统信息"
		return sw
	}
	sw.Reachable = true
	sw.DetectedNOS, sw.Model = detectSNMPVendor(sysDescr, sysObjID)
	sw.Version = sysDescr
	if sysUpTime > 0 {
		sw.Uptime = formatSNMPUptime(sysUpTime)
	}
	if sw.Name == "" || sw.Name == sw.Host {
		if sysName != "" {
			sw.Name = sysName
		}
	}

	// 2. IF-MIB interfaces, counters, and operational state
	type ifRec struct {
		idx       int
		name      string
		ifType    int64
		speedBps  uint64
		highMbps  uint64
		operState string
		alias     string
		inPkts    uint64
		inErr     uint64
		outPkts   uint64
		outErr    uint64
		pvid      string
	}
	ifMap := map[int]*ifRec{}
	ensureIF := func(idx int) *ifRec {
		if idx <= 0 {
			return nil
		}
		if r, ok := ifMap[idx]; ok {
			return r
		}
		r := &ifRec{idx: idx, operState: "DOWN"}
		ifMap[idx] = r
		return r
	}
	walkIdxInt := func(root string, fn func(idx int, vb snmpVarBind)) {
		vbs, e := client.Walk(ctx, root, 2048)
		if e != nil {
			return
		}
		for _, vb := range vbs {
			suf := oidSuffix(vb.OID, root)
			idx, err := strconv.Atoi(suf)
			if err == nil && idx > 0 {
				fn(idx, vb)
			}
		}
	}

	walkIdxInt("1.3.6.1.2.1.31.1.1.1.1", func(idx int, vb snmpVarBind) {
		if vb.StrVal != "" {
			ensureIF(idx).name = vb.StrVal
		}
	})
	walkIdxInt("1.3.6.1.2.1.2.2.1.2", func(idx int, vb snmpVarBind) {
		r := ensureIF(idx)
		if r.name == "" && vb.StrVal != "" {
			r.name = vb.StrVal
		}
	})
	walkIdxInt("1.3.6.1.2.1.2.2.1.3", func(idx int, vb snmpVarBind) {
		ensureIF(idx).ifType = vb.IntVal
	})
	walkIdxInt("1.3.6.1.2.1.2.2.1.5", func(idx int, vb snmpVarBind) {
		ensureIF(idx).speedBps = vb.UintVal
	})
	walkIdxInt("1.3.6.1.2.1.31.1.1.1.15", func(idx int, vb snmpVarBind) {
		ensureIF(idx).highMbps = vb.UintVal
	})
	walkIdxInt("1.3.6.1.2.1.2.2.1.8", func(idx int, vb snmpVarBind) {
		if vb.IntVal == 1 {
			ensureIF(idx).operState = "UP"
		} else {
			ensureIF(idx).operState = "DOWN"
		}
	})
	walkIdxInt("1.3.6.1.2.1.31.1.1.1.18", func(idx int, vb snmpVarBind) {
		ensureIF(idx).alias = vb.StrVal
	})
	walkIdxInt("1.3.6.1.2.1.2.2.1.11", func(idx int, vb snmpVarBind) {
		ensureIF(idx).inPkts += vb.UintVal
	})
	walkIdxInt("1.3.6.1.2.1.2.2.1.14", func(idx int, vb snmpVarBind) {
		ensureIF(idx).inErr = vb.UintVal
	})
	walkIdxInt("1.3.6.1.2.1.2.2.1.17", func(idx int, vb snmpVarBind) {
		ensureIF(idx).outPkts += vb.UintVal
	})
	walkIdxInt("1.3.6.1.2.1.2.2.1.20", func(idx int, vb snmpVarBind) {
		ensureIF(idx).outErr = vb.UintVal
	})

	// Bridge port -> ifIndex & PVID
	bPortToIf := map[int]int{}
	walkIdxInt("1.3.6.1.2.1.17.1.4.1.2", func(bp int, vb snmpVarBind) {
		if vb.IntVal > 0 {
			bPortToIf[bp] = int(vb.IntVal)
		}
	})
	walkIdxInt("1.3.6.1.2.1.17.7.1.4.5.1.1", func(bp int, vb snmpVarBind) {
		if vb.IntVal > 0 {
			if ifIdx, ok := bPortToIf[bp]; ok {
				if r := ifMap[ifIdx]; r != nil {
					r.pvid = strconv.FormatInt(vb.IntVal, 10)
				}
			} else if r := ifMap[bp]; r != nil {
				r.pvid = strconv.FormatInt(vb.IntVal, 10)
			}
		}
	})

	// IP-MIB -> SVI IPs
	sviIPs := map[int][]string{}
	if ipVBs, e := client.Walk(ctx, "1.3.6.1.2.1.4.20.1.2", 512); e == nil {
		for _, vb := range ipVBs {
			ip := oidSuffix(vb.OID, "1.3.6.1.2.1.4.20.1.2")
			if net.ParseIP(ip) != nil && vb.IntVal > 0 {
				sviIPs[int(vb.IntVal)] = append(sviIPs[int(vb.IntVal)], ip)
			}
		}
	}

	var idxs []int
	for idx := range ifMap {
		idxs = append(idxs, idx)
	}
	sort.Ints(idxs)

	ifNameByIdx := map[int]string{}
	for _, idx := range idxs {
		r := ifMap[idx]
		if r.name == "" {
			r.name = fmt.Sprintf("if%d", idx)
		}
		ifNameByIdx[idx] = r.name
		if isSwitchSVIIface(r.name, r.ifType) {
			ip := strings.Join(sviIPs[idx], ", ")
			sw.SVIs = append(sw.SVIs, SwitchSVI{
				Name:        r.name,
				VLAN:        extractVLANNumFromName(r.name),
				Description: r.alias,
				IP:          ip,
				LinkState:   r.operState,
			})
			continue
		}
		if isSwitchLogicalIface(r.name, r.ifType) {
			continue
		}
		sw.Ports = append(sw.Ports, SwitchPort{
			Name:        r.name,
			LinkState:   r.operState,
			Speed:       formatSNMPPortSpeed(r.highMbps, r.speedBps),
			PVID:        r.pvid,
			Description: r.alias,
			InPkts:      r.inPkts,
			InErr:       r.inErr,
			OutPkts:     r.outPkts,
			OutErr:      r.outErr,
		})
	}

	// 3. VLAN names (Q-BRIDGE-MIB)
	if vlVBs, e := client.Walk(ctx, "1.3.6.1.2.1.17.7.1.4.3.1.1", 512); e == nil {
		for _, vb := range vlVBs {
			vid := oidSuffix(vb.OID, "1.3.6.1.2.1.17.7.1.4.3.1.1")
			if vid != "" {
				sw.VLANs = append(sw.VLANs, SwitchVLAN{
					ID:     vid,
					Name:   vb.StrVal,
					Status: "active",
				})
			}
		}
	}
	enrichSwitchVLANsAndSVIs(&sw)

	// 4. ARP table (ipNetToMediaPhysAddress: .1.3.6.1.2.1.4.22.1.2.<ifIndex>.<a.b.c.d>)
	if arpVBs, e := client.Walk(ctx, "1.3.6.1.2.1.4.22.1.2", 2048); e == nil {
		for _, vb := range arpVBs {
			mac := formatSNMPMAC(vb.Raw)
			if mac == "" {
				continue
			}
			suf := oidSuffix(vb.OID, "1.3.6.1.2.1.4.22.1.2")
			parts := strings.Split(suf, ".")
			if len(parts) != 5 {
				continue
			}
			ifIdx, _ := strconv.Atoi(parts[0])
			ip := strings.Join(parts[1:], ".")
			if net.ParseIP(ip) == nil {
				continue
			}
			sw.ARPTables = append(sw.ARPTables, SwitchARP{
				IP:    ip,
				MAC:   mac,
				Iface: ifNameByIdx[ifIdx],
			})
		}
	}

	// 5. FDB MAC table (prefer Q-BRIDGE dot1qTpFdbPort, fallback to BRIDGE dot1dTpFdbPort)
	resolveBridgePortName := func(bp int) string {
		if bp <= 0 {
			return ""
		}
		if ifIdx, ok := bPortToIf[bp]; ok {
			return ifNameByIdx[ifIdx]
		}
		return ifNameByIdx[bp]
	}
	if fdbQ, e := client.Walk(ctx, "1.3.6.1.2.1.17.7.1.2.2.1.2", 2048); e == nil && len(fdbQ) > 0 {
		for _, vb := range fdbQ {
			suf := oidSuffix(vb.OID, "1.3.6.1.2.1.17.7.1.2.2.1.2")
			parts := strings.Split(suf, ".")
			if len(parts) != 7 {
				continue
			}
			vlanID := parts[0]
			var rawMAC [6]byte
			okMAC := true
			for k := 0; k < 6; k++ {
				bVal, err := strconv.Atoi(parts[1+k])
				if err != nil || bVal < 0 || bVal > 255 {
					okMAC = false
					break
				}
				rawMAC[k] = byte(bVal)
			}
			if !okMAC {
				continue
			}
			pName := resolveBridgePortName(int(vb.IntVal))
			if pName == "" {
				continue
			}
			sw.MACTables = append(sw.MACTables, SwitchMAC{
				MAC:   formatSNMPMAC(rawMAC[:]),
				VLAN:  vlanID,
				State: "Learned",
				Port:  pName,
			})
		}
	} else if fdbD, e := client.Walk(ctx, "1.3.6.1.2.1.17.4.3.1.2", 2048); e == nil {
		for _, vb := range fdbD {
			suf := oidSuffix(vb.OID, "1.3.6.1.2.1.17.4.3.1.2")
			parts := strings.Split(suf, ".")
			if len(parts) != 6 {
				continue
			}
			var rawMAC [6]byte
			okMAC := true
			for k := 0; k < 6; k++ {
				bVal, err := strconv.Atoi(parts[k])
				if err != nil || bVal < 0 || bVal > 255 {
					okMAC = false
					break
				}
				rawMAC[k] = byte(bVal)
			}
			if !okMAC {
				continue
			}
			pName := resolveBridgePortName(int(vb.IntVal))
			if pName == "" {
				continue
			}
			sw.MACTables = append(sw.MACTables, SwitchMAC{
				MAC:   formatSNMPMAC(rawMAC[:]),
				State: "Learned",
				Port:  pName,
			})
		}
	}

	// 6. LLDP neighbors (LLDP-MIB)
	lldpLocPort := map[string]string{}
	if locVBs, e := client.Walk(ctx, "1.0.8802.1.1.2.1.3.7.1.3", 512); e == nil {
		for _, vb := range locVBs {
			portNum := oidSuffix(vb.OID, "1.0.8802.1.1.2.1.3.7.1.3")
			if portNum != "" && vb.StrVal != "" {
				lldpLocPort[portNum] = vb.StrVal
			}
		}
	}
	lldpMap := map[string]*SwitchLLDPNeighbor{}
	extractLLDPKey := func(oid, root string) (mapKey string, locNum string) {
		suf := oidSuffix(oid, root)
		parts := strings.Split(suf, ".")
		if len(parts) < 3 {
			return "", ""
		}
		return suf, parts[1]
	}
	if remChassis, e := client.Walk(ctx, "1.0.8802.1.1.2.1.4.1.1.5", 512); e == nil {
		for _, vb := range remChassis {
			mk, lp := extractLLDPKey(vb.OID, "1.0.8802.1.1.2.1.4.1.1.5")
			if mk == "" {
				continue
			}
			nb := lldpMap[mk]
			if nb == nil {
				localName := lldpLocPort[lp]
				if localName == "" {
					if lpIdx, err := strconv.Atoi(lp); err == nil {
						localName = ifNameByIdx[lpIdx]
					}
				}
				nb = &SwitchLLDPNeighbor{LocalPort: localName}
				lldpMap[mk] = nb
			}
			if mac := formatSNMPMAC(vb.Raw); mac != "" {
				nb.ChassisID = mac
			} else if vb.StrVal != "" {
				nb.ChassisID = vb.StrVal
			}
		}
	}
	if remPort, e := client.Walk(ctx, "1.0.8802.1.1.2.1.4.1.1.7", 512); e == nil {
		for _, vb := range remPort {
			mk, lp := extractLLDPKey(vb.OID, "1.0.8802.1.1.2.1.4.1.1.7")
			if mk == "" {
				continue
			}
			nb := lldpMap[mk]
			if nb == nil {
				localName := lldpLocPort[lp]
				if localName == "" {
					if lpIdx, err := strconv.Atoi(lp); err == nil {
						localName = ifNameByIdx[lpIdx]
					}
				}
				nb = &SwitchLLDPNeighbor{LocalPort: localName}
				lldpMap[mk] = nb
			}
			if mac := formatSNMPMAC(vb.Raw); mac != "" {
				nb.PeerPort = mac
			} else {
				nb.PeerPort = vb.StrVal
			}
		}
	}
	if remSys, e := client.Walk(ctx, "1.0.8802.1.1.2.1.4.1.1.9", 512); e == nil {
		for _, vb := range remSys {
			mk, lp := extractLLDPKey(vb.OID, "1.0.8802.1.1.2.1.4.1.1.9")
			if mk == "" {
				continue
			}
			nb := lldpMap[mk]
			if nb == nil {
				localName := lldpLocPort[lp]
				if localName == "" {
					if lpIdx, err := strconv.Atoi(lp); err == nil {
						localName = ifNameByIdx[lpIdx]
					}
				}
				nb = &SwitchLLDPNeighbor{LocalPort: localName}
				lldpMap[mk] = nb
			}
			nb.SysName = vb.StrVal
		}
	}
	for _, nb := range lldpMap {
		if nb.LocalPort != "" && (nb.SysName != "" || nb.PeerPort != "" || nb.ChassisID != "") {
			sw.LLDPNeighbors = append(sw.LLDPNeighbors, *nb)
		}
	}
	sort.Slice(sw.LLDPNeighbors, func(i, j int) bool {
		return sw.LLDPNeighbors[i].LocalPort < sw.LLDPNeighbors[j].LocalPort
	})

	// 7. Best-effort CPU & Memory utilization across common vendor MIBs / HOST-RESOURCES-MIB
	tryCPUMem := func(cpuOID, memUsedPctOID string) bool {
		cVBs, e := client.Walk(ctx, cpuOID, 32)
		if e != nil || len(cVBs) == 0 {
			return false
		}
		var sumCPU int64
		var cntCPU int64
		for _, vb := range cVBs {
			if vb.IntVal >= 0 && vb.IntVal <= 100 {
				sumCPU += vb.IntVal
				cntCPU++
			}
		}
		if cntCPU > 0 {
			avg := int(sumCPU / cntCPU)
			sw.CPU5s = avg
			sw.CPU1m = avg
			sw.CPU5m = avg
			sw.HasCPU = true
		}
		if memUsedPctOID != "" {
			if mVBs, me := client.Walk(ctx, memUsedPctOID, 32); me == nil && len(mVBs) > 0 {
				for _, vb := range mVBs {
					if vb.IntVal >= 0 && vb.IntVal <= 100 {
						sw.MemFreePct = float64(100 - vb.IntVal)
						sw.HasMem = true
						break
					}
				}
			}
		}
		return sw.HasCPU || sw.HasMem
	}

	if !tryCPUMem("1.3.6.1.4.1.25506.2.6.1.1.1.1.6", "1.3.6.1.4.1.25506.2.6.1.1.1.1.8") { // H3C Comware
		if !tryCPUMem("1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5", "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.7") { // Huawei VRP
			if !tryCPUMem("1.3.6.1.4.1.9.9.109.1.1.1.1.7", "") { // Cisco IOS CPU
				_ = tryCPUMem("1.3.6.1.2.1.25.3.3.1.2", "") // HOST-RESOURCES-MIB hrProcessorLoad
			}
		}
	}

	// 8. Hardware Environment (PSU / Fan / Temperature) & Optical Transceivers (DDM)
	collectSwitchSNMPEnvAndOptical(ctx, client, &sw, ifNameByIdx)

	return sw
}

func collectSwitchSNMPEnvAndOptical(ctx context.Context, client *snmpClient, sw *SwitchStatus, ifNameByIdx map[int]string) {
	if client == nil || sw == nil {
		return
	}
	walkIntMap := func(root string, maxItems int) map[int]snmpVarBind {
		out := map[int]snmpVarBind{}
		vbs, err := client.Walk(ctx, root, maxItems)
		if err != nil {
			return out
		}
		for _, vb := range vbs {
			suf := oidSuffix(vb.OID, root)
			// Some ENTITY tables append .0 (like entAliasMappingIdentifier.<entIdx>.0)
			firstPart := suf
			if dot := strings.IndexByte(suf, '.'); dot >= 0 {
				firstPart = suf[:dot]
			}
			idx, e := strconv.Atoi(firstPart)
			if e == nil && idx > 0 {
				out[idx] = vb
			}
		}
		return out
	}

	entName := map[int]string{}
	for idx, vb := range walkIntMap("1.3.6.1.2.1.47.1.1.1.1.7", 1024) { // entPhysicalName
		if vb.StrVal != "" {
			entName[idx] = vb.StrVal
		}
	}
	entDescr := map[int]string{}
	for idx, vb := range walkIntMap("1.3.6.1.2.1.47.1.1.1.1.2", 1024) { // entPhysicalDescr
		if vb.StrVal != "" {
			entDescr[idx] = vb.StrVal
		}
	}
	entClass := map[int]int64{}
	for idx, vb := range walkIntMap("1.3.6.1.2.1.47.1.1.1.1.5", 1024) { // entPhysicalClass: 6=PSU, 7=Fan, 8=Sensor
		entClass[idx] = vb.IntVal
	}
	entIfMap := map[int]int{}
	for idx, vb := range walkIntMap("1.3.6.1.2.1.47.1.3.2.1.2", 1024) { // entAliasMappingIdentifier -> ...2.2.1.1.<ifIndex>
		oid := strings.TrimPrefix(vb.StrVal, ".")
		const ifIndexPrefix = "1.3.6.1.2.1.2.2.1.1."
		if strings.HasPrefix(oid, ifIndexPrefix) {
			if ifIdx, e := strconv.Atoi(strings.TrimPrefix(oid, ifIndexPrefix)); e == nil && ifIdx > 0 {
				entIfMap[idx] = ifIdx
			}
		}
	}

	entLabel := func(idx int) string {
		if n := strings.TrimSpace(entName[idx]); n != "" {
			return n
		}
		if d := strings.TrimSpace(entDescr[idx]); d != "" {
			return d
		}
		return fmt.Sprintf("Entity#%d", idx)
	}
	classifyEnt := func(idx int) string {
		switch entClass[idx] {
		case 6:
			return "psu"
		case 7:
			return "fan"
		case 8:
			return "sensor"
		}
		low := strings.ToLower(entName[idx] + " " + entDescr[idx])
		switch {
		case strings.Contains(low, "psu") || strings.Contains(low, "power") || strings.Contains(low, "pwr"):
			return "psu"
		case strings.Contains(low, "fan"):
			return "fan"
		case strings.Contains(low, "temp") || strings.Contains(low, "sensor"):
			return "sensor"
		}
		return ""
	}
	resolvePortName := func(idx int) string {
		if ifIdx := entIfMap[idx]; ifIdx > 0 {
			if n := ifNameByIdx[ifIdx]; n != "" {
				return canonicalSwitchPort(n)
			}
		}
		if n := ifNameByIdx[idx]; n != "" {
			return canonicalSwitchPort(n)
		}
		if n := entName[idx]; n != "" {
			cleaned := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(n, " Transceiver"), " transceiver"))
			if p := canonicalSwitchPort(cleaned); p != "" {
				return p
			}
			return cleaned
		}
		return fmt.Sprintf("Port-%d", idx)
	}

	var psuOK, psuBad, fanOK, fanBad int
	var psuBadNames, fanBadNames, tempAlerts []string
	var maxTemp int64
	tempCount := 0

	// H3C Comware Entity Ext Error Status & Temperature
	h3cErrs := walkIntMap("1.3.6.1.4.1.25506.2.6.1.1.1.1.19", 512)
	h3cTemps := walkIntMap("1.3.6.1.4.1.25506.2.6.1.1.1.1.12", 512)
	h3cTempThresh := walkIntMap("1.3.6.1.4.1.25506.2.6.1.1.1.1.13", 512)

	if len(h3cErrs) > 0 || len(h3cTemps) > 0 {
		for idx, vb := range h3cErrs {
			st := vb.IntVal
			if st == 1 || st == 4 { // notSupported | entityAbsent
				continue
			}
			kind := classifyEnt(idx)
			lbl := entLabel(idx)
			isNormal := st == 2
			if st == 51 || st == 61 || kind == "psu" {
				if isNormal {
					psuOK++
				} else {
					psuBad++
					psuBadNames = append(psuBadNames, fmt.Sprintf("%s(code=%d)", lbl, st))
				}
			} else if st == 41 || kind == "fan" {
				if isNormal {
					fanOK++
				} else {
					fanBad++
					fanBadNames = append(fanBadNames, fmt.Sprintf("%s(code=%d)", lbl, st))
				}
			} else if st == 81 || kind == "sensor" {
				if !isNormal {
					tempAlerts = append(tempAlerts, fmt.Sprintf("%s(传感器异常 code=%d)", lbl, st))
				}
			}
		}
		for idx, vb := range h3cTemps {
			t := vb.IntVal
			if t <= -100 || t >= 200 || t == 65535 {
				continue
			}
			tempCount++
			if t > maxTemp {
				maxTemp = t
			}
			limit := int64(75)
			if tvb, ok := h3cTempThresh[idx]; ok && tvb.IntVal > 0 && tvb.IntVal < 200 {
				limit = tvb.IntVal
			}
			if t >= limit {
				tempAlerts = append(tempAlerts, fmt.Sprintf("%s 温度 %d°C (阈值 %d°C)", entLabel(idx), t, limit))
			}
		}
	} else {
		// Huawei VRP fallback: hwEntityTemperature & hwEntityFanState
		hwTemps := walkIntMap("1.3.6.1.4.1.2011.5.25.31.1.1.1.1.11", 512)
		hwFans := walkIntMap("1.3.6.1.4.1.2011.5.25.31.1.1.10.1.7", 256)
		hwFanPresent := walkIntMap("1.3.6.1.4.1.2011.5.25.31.1.1.10.1.5", 256)
		if len(hwTemps) > 0 || len(hwFans) > 0 {
			for idx, vb := range hwTemps {
				t := vb.IntVal
				if t <= -100 || t >= 200 || t == 65535 {
					continue
				}
				tempCount++
				if t > maxTemp {
					maxTemp = t
				}
				if t >= 75 {
					tempAlerts = append(tempAlerts, fmt.Sprintf("%s 温度 %d°C", entLabel(idx), t))
				}
			}
			for idx, vb := range hwFans {
				if pvb, ok := hwFanPresent[idx]; ok && pvb.IntVal == 2 { // absent
					continue
				}
				if vb.IntVal == 1 {
					fanOK++
				} else {
					fanBad++
					fanBadNames = append(fanBadNames, fmt.Sprintf("Fan#%d(state=%d)", idx, vb.IntVal))
				}
			}
		} else {
			// Cisco CISCO-ENVMON-MIB fallback
			cTempVal := walkIntMap("1.3.6.1.4.1.9.9.13.1.3.1.3", 128)
			cTempSt := walkIntMap("1.3.6.1.4.1.9.9.13.1.3.1.6", 128)
			cFanSt := walkIntMap("1.3.6.1.4.1.9.9.13.1.4.1.3", 128)
			cPsuSt := walkIntMap("1.3.6.1.4.1.9.9.13.1.5.1.3", 128)
			for idx, vb := range cTempVal {
				if vb.IntVal > -100 && vb.IntVal < 200 {
					tempCount++
					if vb.IntVal > maxTemp {
						maxTemp = vb.IntVal
					}
				}
				if svb, ok := cTempSt[idx]; ok && svb.IntVal > 1 && svb.IntVal != 5 { // 1=normal, 5=notPresent
					tempAlerts = append(tempAlerts, fmt.Sprintf("Temp#%d 温度告警 (%d°C)", idx, vb.IntVal))
				}
			}
			for idx, vb := range cFanSt {
				if vb.IntVal == 5 {
					continue
				}
				if vb.IntVal == 1 {
					fanOK++
				} else {
					fanBad++
					fanBadNames = append(fanBadNames, fmt.Sprintf("Fan#%d", idx))
				}
			}
			for idx, vb := range cPsuSt {
				if vb.IntVal == 5 {
					continue
				}
				if vb.IntVal == 1 {
					psuOK++
				} else {
					psuBad++
					psuBadNames = append(psuBadNames, fmt.Sprintf("PSU#%d", idx))
				}
			}
		}
	}

	sort.Strings(psuBadNames)
	sort.Strings(fanBadNames)
	sort.Strings(tempAlerts)
	if psuOK+psuBad > 0 {
		sw.PowerSummary = fmt.Sprintf("PSU 正常 %d / 异常 %d", psuOK, psuBad)
		if psuBad > 0 {
			sw.PowerAlert = "电源异常：" + strings.Join(psuBadNames, ", ")
		}
	}
	if fanOK+fanBad > 0 {
		sw.FanSummary = fmt.Sprintf("风扇 正常 %d / 异常 %d", fanOK, fanBad)
		if fanBad > 0 {
			sw.FanAlert = "风扇异常：" + strings.Join(fanBadNames, ", ")
		}
	}
	if tempCount > 0 || len(tempAlerts) > 0 {
		if tempCount > 0 {
			sw.TempSummary = fmt.Sprintf("温度传感器 %d 路 · 最高 %d°C", tempCount, maxTemp)
		} else {
			sw.TempSummary = fmt.Sprintf("温度异常 %d 路", len(tempAlerts))
		}
		if len(tempAlerts) > 0 {
			sw.TempAlert = strings.Join(tempAlerts, "; ")
		}
	}

	// Optical Transceivers (DDM): H3C hh3cTransceiverInfoTable -> Huawei hwEntityOpticalTable
	transMap := map[string]*SwitchTransceiver{}
	var transOrder []string
	ensureTr := func(idx int) *SwitchTransceiver {
		portName := resolvePortName(idx)
		if tr, ok := transMap[portName]; ok {
			return tr
		}
		tr := &SwitchTransceiver{Port: portName, Status: "DDM 受限"}
		transMap[portName] = tr
		transOrder = append(transOrder, portName)
		return tr
	}

	h3cTrType := walkIntMap("1.3.6.1.4.1.25506.2.70.1.1.1.2", 512)
	h3cTrTemp := walkIntMap("1.3.6.1.4.1.25506.2.70.1.1.1.6", 512)
	h3cTrVolt := walkIntMap("1.3.6.1.4.1.25506.2.70.1.1.1.7", 512)
	h3cTrBias := walkIntMap("1.3.6.1.4.1.25506.2.70.1.1.1.8", 512)
	h3cTrRx := walkIntMap("1.3.6.1.4.1.25506.2.70.1.1.1.9", 512)
	h3cTrTx := walkIntMap("1.3.6.1.4.1.25506.2.70.1.1.1.10", 512)
	h3cTrVendor := walkIntMap("1.3.6.1.4.1.25506.2.70.1.1.1.11", 512)
	h3cTrSerial := walkIntMap("1.3.6.1.4.1.25506.2.70.1.1.1.13", 512)

	if len(h3cTrType) > 0 || len(h3cTrRx) > 0 || len(h3cTrTemp) > 0 {
		idxSet := map[int]bool{}
		for idx := range h3cTrType {
			idxSet[idx] = true
		}
		for idx := range h3cTrRx {
			idxSet[idx] = true
		}
		for idx := range h3cTrTx {
			idxSet[idx] = true
		}
		for idx := range h3cTrTemp {
			idxSet[idx] = true
		}
		var indices []int
		for idx := range idxSet {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		for _, idx := range indices {
			tr := ensureTr(idx)
			if vb, ok := h3cTrType[idx]; ok && vb.StrVal != "" {
				tr.Type = vb.StrVal
			}
			if vb, ok := h3cTrVendor[idx]; ok && vb.StrVal != "" {
				tr.Vendor = vb.StrVal
			}
			if vb, ok := h3cTrSerial[idx]; ok && vb.StrVal != "" {
				tr.Serial = vb.StrVal
			}
			if vb, ok := h3cTrTemp[idx]; ok && vb.IntVal > -100 && vb.IntVal < 200 {
				tr.TempC = fmt.Sprintf("%.1f", float64(vb.IntVal))
				tr.DDMSupported = true
			}
			if vb, ok := h3cTrVolt[idx]; ok && vb.IntVal > 0 && vb.IntVal < 100000 {
				fv := float64(vb.IntVal)
				if fv > 100 {
					fv /= 1000.0
				} else if fv > 20 {
					fv /= 100.0
				}
				tr.VoltageV = fmt.Sprintf("%.2f", fv)
			}
			if vb, ok := h3cTrBias[idx]; ok && vb.IntVal >= 0 && vb.IntVal < 100000 {
				fv := float64(vb.IntVal)
				if fv > 200 {
					fv /= 100.0
				}
				tr.BiasMA = fmt.Sprintf("%.2f", fv)
			}
			if vb, ok := h3cTrRx[idx]; ok && vb.IntVal > -5000 && vb.IntVal < 5000 && vb.IntVal != 2147483647 {
				tr.RxPowerDBm = fmt.Sprintf("%.2f", float64(vb.IntVal)/100.0)
				tr.DDMSupported = true
			}
			if vb, ok := h3cTrTx[idx]; ok && vb.IntVal > -5000 && vb.IntVal < 5000 && vb.IntVal != 2147483647 {
				tr.TxPowerDBm = fmt.Sprintf("%.2f", float64(vb.IntVal)/100.0)
				tr.DDMSupported = true
			}
		}
	} else {
		// Huawei hwEntityOpticalTable fallback
		hwOptTemp := walkIntMap("1.3.6.1.4.1.2011.5.25.31.1.1.3.1.5", 512)
		hwOptRx := walkIntMap("1.3.6.1.4.1.2011.5.25.31.1.1.3.1.8", 512)
		hwOptTx := walkIntMap("1.3.6.1.4.1.2011.5.25.31.1.1.3.1.9", 512)
		idxSet := map[int]bool{}
		for idx := range hwOptTemp {
			idxSet[idx] = true
		}
		for idx := range hwOptRx {
			idxSet[idx] = true
		}
		for idx := range hwOptTx {
			idxSet[idx] = true
		}
		var indices []int
		for idx := range idxSet {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		for _, idx := range indices {
			tr := ensureTr(idx)
			if vb, ok := hwOptTemp[idx]; ok && vb.IntVal > -100 && vb.IntVal < 200 {
				tr.TempC = fmt.Sprintf("%.1f", float64(vb.IntVal))
				tr.DDMSupported = true
			}
			if vb, ok := hwOptRx[idx]; ok && vb.IntVal > -5000 && vb.IntVal < 5000 && vb.IntVal != 2147483647 {
				tr.RxPowerDBm = fmt.Sprintf("%.2f", float64(vb.IntVal)/100.0)
				tr.DDMSupported = true
			}
			if vb, ok := hwOptTx[idx]; ok && vb.IntVal > -5000 && vb.IntVal < 5000 && vb.IntVal != 2147483647 {
				tr.TxPowerDBm = fmt.Sprintf("%.2f", float64(vb.IntVal)/100.0)
				tr.DDMSupported = true
			}
		}
	}

	if len(transOrder) > 0 {
		sw.Transceivers = make([]SwitchTransceiver, 0, len(transOrder))
		for _, portName := range transOrder {
			tr := transMap[portName]
			evalTransceiverHealth(tr, false)
			sw.Transceivers = append(sw.Transceivers, *tr)
		}
		sort.Slice(sw.Transceivers, func(i, j int) bool {
			return sw.Transceivers[i].Port < sw.Transceivers[j].Port
		})
	}
}
