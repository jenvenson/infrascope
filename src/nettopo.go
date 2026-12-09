package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"net"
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

type TopoNode struct {
	ID    string            `json:"id"`
	Label string            `json:"label"`
	Sub   string            `json:"sub,omitempty"`
	Kind  string            `json:"kind"`  // ingress | physical | vgateway | vf | bond | vlan | ovs_bridge | linux_bridge | vxlan | workload | subnet | peer | controller
	Layer int               `json:"layer"` // -1..4
	State string            `json:"state"` // up | down | ok | warn | bad | unknown
	IP    string            `json:"ip,omitempty"`
	MAC   string            `json:"mac,omitempty"`
	MTU   string            `json:"mtu,omitempty"`
	Meta  map[string]string `json:"meta,omitempty"`
	Views []string          `json:"views"`
}

type TopoEdge struct {
	From  string   `json:"from"`
	To    string   `json:"to"`
	Kind  string   `json:"kind"` // ingress | sriov | bond | vlan | ovs_port | patch | vxlan | bridge | controller | cluster
	Label string   `json:"label,omitempty"`
	State string   `json:"state,omitempty"`
	Views []string `json:"views"`
}

type LocalVMStatus struct {
	Name             string   `json:"name"`
	State            string   `json:"state"`
	Role             string   `json:"role"`
	IsIngressGateway bool     `json:"is_ingress_gateway,omitempty"`
	VCPUs            int      `json:"vcpus,omitempty"`
	MemMiB           uint64   `json:"mem_mib,omitempty"`
	Disks            []string `json:"disks,omitempty"`
	Bridges          []string `json:"bridges,omitempty"`
	TargetDevs       []string `json:"target_devs,omitempty"`
	IPs              []string `json:"ips,omitempty"`
	MACs             []string `json:"macs,omitempty"`
	PCIHostdevs      []string `json:"pci_hostdevs,omitempty"`
	TopoNodeID       string   `json:"topo_node_id,omitempty"`
	HasLiveStats     bool     `json:"has_live_stats,omitempty"`
	MemRSSMiB        int      `json:"mem_rss_mib,omitempty"`
	MemUsedPct       float64  `json:"mem_used_pct,omitempty"`
	CPUTimeSec       float64  `json:"cpu_time_sec,omitempty"`
	CPUUtilPct       float64  `json:"cpu_util_pct,omitempty"`
	HasCPUUtil       bool     `json:"has_cpu_util,omitempty"`
	NetRxBytes       uint64   `json:"net_rx_bytes,omitempty"`
	NetTxBytes       uint64   `json:"net_tx_bytes,omitempty"`
	NetDropPkts      uint64   `json:"net_drop_pkts,omitempty"`
}

type VMLiveStats struct {
	HasLiveStats bool    `json:"has_live_stats,omitempty"`
	MemRSSMiB    int     `json:"mem_rss_mib,omitempty"`
	MemUsedPct   float64 `json:"mem_used_pct,omitempty"`
	CPUTimeSec   float64 `json:"cpu_time_sec,omitempty"`
	CPUUtilPct   float64 `json:"cpu_util_pct,omitempty"`
	HasCPUUtil   bool    `json:"has_cpu_util,omitempty"`
	NetRxBytes   uint64  `json:"net_rx_bytes,omitempty"`
	NetTxBytes   uint64  `json:"net_tx_bytes,omitempty"`
	NetDropPkts  uint64  `json:"net_drop_pkts,omitempty"`
}

type NetTopology struct {
	State       string               `json:"state"`
	Note        string               `json:"note,omitempty"`
	OVSVersion  string               `json:"ovs_version,omitempty"`
	Nodes       []TopoNode           `json:"nodes"`
	Edges       []TopoEdge           `json:"edges"`
	Summary     map[string]int       `json:"summary"`
	GatewayNAT  []GatewayNATRule     `json:"gateway_nat,omitempty"`
	Switches    []SwitchStatus       `json:"switches,omitempty"`
	ComputeNets []ComputeNodeNetwork `json:"compute_nets,omitempty"`
	LocalVMs    []LocalVMStatus      `json:"local_vms,omitempty"`
}

type OVSController struct {
	Target    string
	Connected *bool
}

type OVSPort struct {
	Name      string
	IfaceName string
	Type      string
	Options   map[string]string
}

type OVSBridge struct {
	Name        string
	FailMode    string
	Controllers []OVSController
	Ports       []OVSPort
}

type OVSInfo struct {
	Version string
	Bridges []OVSBridge
}

type NetIfaceInfo struct {
	Name        string
	MAC         string
	MTU         string
	State       string
	Addrs       []string
	IsPhysical  bool
	PhysFN      string
	BondSlaves  []string
	IsBridge    bool
	BridgePorts []string
	VLANParent  string
	VLANID      string
	Driver      string
	PCIAddr     string
	Speed       string
}

type ARPEntry struct {
	IP    string
	MAC   string
	Dev   string
	Flags string
}

type VMBridgeNIC struct {
	TargetDev string
	Type      string `json:"type,omitempty"`
	Bridge    string
	Network   string `json:"network,omitempty"`
	DirectDev string `json:"direct_dev,omitempty"`
	MAC       string
	Model     string
}

type VMHostdev struct {
	HostPCI  string `json:"host_pci"`
	GuestPCI string `json:"guest_pci,omitempty"`
}

type GatewayIface struct {
	Name     string `json:"name"`
	CIDR     string `json:"cidr,omitempty"`
	IP       string `json:"ip,omitempty"`
	MAC      string `json:"mac,omitempty"`
	State    string `json:"state,omitempty"`
	Speed    string `json:"speed,omitempty"`
	GuestPCI string `json:"guest_pci,omitempty"`
	HostPCI  string `json:"host_pci,omitempty"`
	Role     string `json:"role,omitempty"`
}

type GatewayRoute struct {
	Dest string `json:"dest"`
	Via  string `json:"via,omitempty"`
	Dev  string `json:"dev,omitempty"`
	Src  string `json:"src,omitempty"`
}

type GatewayNATRule struct {
	Gateway      string `json:"gateway"`
	Chain        string `json:"chain"`
	Action       string `json:"action"`
	Category     string `json:"category"`
	InIface      string `json:"in_iface,omitempty"`
	OutIface     string `json:"out_iface,omitempty"`
	Proto        string `json:"proto,omitempty"`
	Src          string `json:"src,omitempty"`
	Dst          string `json:"dst,omitempty"`
	DstPort      string `json:"dst_port,omitempty"`
	Target       string `json:"target,omitempty"`
	TargetStatus string `json:"target_status,omitempty"`
	Node         string `json:"node,omitempty"`
	Proxy        string `json:"proxy,omitempty"`
	VNI          string `json:"vni,omitempty"`
	Backend      string `json:"backend,omitempty"`
	Service      string `json:"service,omitempty"`
	Comment      string `json:"comment,omitempty"`
}

type GatewayDetails struct {
	Collected  bool             `json:"collected"`
	WANIP      string           `json:"wan_ip,omitempty"`
	WANCIDR    string           `json:"wan_cidr,omitempty"`
	WANGateway string           `json:"wan_gateway,omitempty"`
	WANHostPCI string           `json:"wan_host_pci,omitempty"`
	LANIP      string           `json:"lan_ip,omitempty"`
	LANCIDR    string           `json:"lan_cidr,omitempty"`
	LANNextHop string           `json:"lan_next_hop,omitempty"`
	LANHostPCI string           `json:"lan_host_pci,omitempty"`
	CTRLIP     string           `json:"ctrl_ip,omitempty"`
	CTRLCIDR   string           `json:"ctrl_cidr,omitempty"`
	Ifaces     []GatewayIface   `json:"ifaces,omitempty"`
	Routes     []GatewayRoute   `json:"routes,omitempty"`
	NATRules   []GatewayNATRule `json:"nat_rules,omitempty"`
}

type VMInfo struct {
	Name             string
	State            string
	VCPUs            int
	MemMiB           uint64
	Disks            []string
	BridgeNICs       []VMBridgeNIC
	PCIHostdevs      []string
	HostdevMappings  []VMHostdev
	ControlIPs       []string
	SSHPort          int
	SSHStatus        string
	SSHBanner        string
	IsIngressGateway bool
	Gateway          *GatewayDetails
	LiveStats        VMLiveStats
}

type PassthroughNIC struct {
	PCIAddr string
	Vendor  string
	Device  string
	Model   string
	Driver  string
}

type NetTopoInput struct {
	Interfaces      []NetIfaceInfo
	OVS             OVSInfo
	Hosts           []HostNode
	Probes          []Row
	DefaultGW       string
	DefaultDev      string
	ARPs            []ARPEntry
	VMs             []VMInfo
	PassthroughNICs []PassthroughNIC
	LinkNetns       map[string]string
	ListenTCP       map[int]bool
	ListenUDP       map[int]bool
	Switches        []SwitchStatus
	ComputeNets     []ComputeNodeNetwork
}

var (
	ovsOptRe     = regexp.MustCompile(`([A-Za-z0-9_.-]+)=("[^"]*"|[^,}\s]+)`)
	numberedRe   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*?)[0-9]+$`)
	vlanVIDRe    = regexp.MustCompile(`VID:\s*(\d+)`)
	vlanDeviceRe = regexp.MustCompile(`Device:\s*(\S+)`)
)

func parseARPTable(content string) []ARPEntry {
	var out []ARPEntry
	for _, raw := range strings.Split(content, "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 6 || fields[0] == "IP" {
			continue
		}
		mac := strings.ToLower(fields[3])
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		out = append(out, ARPEntry{
			IP:    fields[0],
			Flags: fields[2],
			MAC:   mac,
			Dev:   fields[5],
		})
	}
	return out
}

func decodeNetPCIModel(vendor, device string) string {
	v := strings.ToLower(strings.TrimSpace(vendor))
	d := strings.ToLower(strings.TrimSpace(device))
	models := map[string]string{
		"0x8086:0x1521": "Intel I350 1GbE",
		"0x8086:0x10fb": "Intel 82599ES 10GbE",
		"0x8086:0x1572": "Intel X710 10GbE",
		"0x8086:0x1583": "Intel XL710 40GbE",
		"0x8086:0x15ff": "Intel X710-BM2 10GbE",
		"0x8086:0x37d0": "Intel X722 10GbE",
		"0x15b3:0x1017": "Mellanox ConnectX-5",
		"0x15b3:0x1019": "Mellanox ConnectX-5 Ex",
		"0x15b3:0x101d": "Mellanox ConnectX-6 Dx",
	}
	if m, ok := models[v+":"+d]; ok {
		return m
	}
	if v != "" && d != "" {
		return v + ":" + d
	}
	return "PCI 网卡"
}

func parseVirshList(out string) []VMInfo {
	var vms []VMInfo
	for _, raw := range strings.Split(out, "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 3 {
			continue
		}
		if fields[0] == "Id" || strings.HasPrefix(fields[0], "---") {
			continue
		}
		if fields[0] != "-" {
			if _, err := strconv.Atoi(fields[0]); err != nil {
				continue
			}
		}
		name := fields[1]
		state := strings.Join(fields[2:], " ")
		vms = append(vms, VMInfo{Name: name, State: state})
	}
	return vms
}

func formatHexPCIAddr(domain, bus, slot, fn string) string {
	parseHex := func(s string) uint64 {
		s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
		v, _ := strconv.ParseUint(s, 16, 32)
		return v
	}
	if strings.TrimSpace(bus) == "" {
		return ""
	}
	return fmt.Sprintf("%04x:%02x:%02x.%x", parseHex(domain), parseHex(bus), parseHex(slot), parseHex(fn))
}

func parseVirshDomainXMLDetailed(xmlStr string) (nics []VMBridgeNIC, hostdevs []VMHostdev) {
	type domainDoc struct {
		Devices struct {
			Interfaces []struct {
				Type string `xml:"type,attr"`
				MAC  struct {
					Address string `xml:"address,attr"`
				} `xml:"mac"`
				Source struct {
					Bridge  string `xml:"bridge,attr"`
					Network string `xml:"network,attr"`
					Dev     string `xml:"dev,attr"`
				} `xml:"source"`
				Target struct {
					Dev string `xml:"dev,attr"`
				} `xml:"target"`
				Model struct {
					Type string `xml:"type,attr"`
				} `xml:"model"`
			} `xml:"interface"`
			Hostdevs []struct {
				Mode   string `xml:"mode,attr"`
				Type   string `xml:"type,attr"`
				Source struct {
					Address struct {
						Domain   string `xml:"domain,attr"`
						Bus      string `xml:"bus,attr"`
						Slot     string `xml:"slot,attr"`
						Function string `xml:"function,attr"`
					} `xml:"address"`
				} `xml:"source"`
				Address struct {
					Type     string `xml:"type,attr"`
					Domain   string `xml:"domain,attr"`
					Bus      string `xml:"bus,attr"`
					Slot     string `xml:"slot,attr"`
					Function string `xml:"function,attr"`
				} `xml:"address"`
			} `xml:"hostdev"`
		} `xml:"devices"`
	}
	var doc domainDoc
	if err := xml.Unmarshal([]byte(xmlStr), &doc); err != nil {
		return nil, nil
	}
	for _, ifc := range doc.Devices.Interfaces {
		if ifc.Source.Bridge == "" && ifc.Source.Network == "" && ifc.Source.Dev == "" && ifc.Target.Dev == "" {
			continue
		}
		nics = append(nics, VMBridgeNIC{
			TargetDev: ifc.Target.Dev,
			Type:      strings.TrimSpace(ifc.Type),
			Bridge:    ifc.Source.Bridge,
			Network:   strings.TrimSpace(ifc.Source.Network),
			DirectDev: strings.TrimSpace(ifc.Source.Dev),
			MAC:       strings.ToLower(ifc.MAC.Address),
			Model:     ifc.Model.Type,
		})
	}
	for _, hd := range doc.Devices.Hostdevs {
		if hd.Type != "pci" {
			continue
		}
		hostPCI := formatHexPCIAddr(hd.Source.Address.Domain, hd.Source.Address.Bus, hd.Source.Address.Slot, hd.Source.Address.Function)
		if hostPCI == "" {
			continue
		}
		var guestPCI string
		if hd.Address.Type == "pci" || hd.Address.Bus != "" {
			guestPCI = formatHexPCIAddr(hd.Address.Domain, hd.Address.Bus, hd.Address.Slot, hd.Address.Function)
		}
		hostdevs = append(hostdevs, VMHostdev{HostPCI: hostPCI, GuestPCI: guestPCI})
	}
	return nics, hostdevs
}

func convertVirshMemUnitMiB(val uint64, unit string) uint64 {
	if val == 0 {
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "b", "bytes":
		return val / (1024 * 1024)
	case "kb":
		return (val * 1000) / (1024 * 1024)
	case "mb":
		return (val * 1000 * 1000) / (1024 * 1024)
	case "mib", "m":
		return val
	case "gib", "g":
		return val * 1024
	case "gb":
		return (val * 1000 * 1000 * 1000) / (1024 * 1024)
	case "tib", "t":
		return val * 1024 * 1024
	default: // KiB / k / "" (libvirt default is KiB)
		return val / 1024
	}
}

func parseVirshDomainResources(xmlStr string) (vcpus int, memMiB uint64, disks []string) {
	type domainResDoc struct {
		VCPU struct {
			Value string `xml:",chardata"`
		} `xml:"vcpu"`
		Memory struct {
			Unit  string `xml:"unit,attr"`
			Value uint64 `xml:",chardata"`
		} `xml:"memory"`
		CurrentMemory struct {
			Unit  string `xml:"unit,attr"`
			Value uint64 `xml:",chardata"`
		} `xml:"currentMemory"`
		Devices struct {
			Disks []struct {
				Device string `xml:"device,attr"`
				Source struct {
					File string `xml:"file,attr"`
					Dev  string `xml:"dev,attr"`
					Name string `xml:"name,attr"`
				} `xml:"source"`
			} `xml:"disk"`
		} `xml:"devices"`
	}
	var doc domainResDoc
	if err := xml.Unmarshal([]byte(xmlStr), &doc); err != nil {
		return 0, 0, nil
	}
	if v, err := strconv.Atoi(strings.TrimSpace(doc.VCPU.Value)); err == nil && v > 0 {
		vcpus = v
	}
	if doc.CurrentMemory.Value > 0 {
		memMiB = convertVirshMemUnitMiB(doc.CurrentMemory.Value, doc.CurrentMemory.Unit)
	} else if doc.Memory.Value > 0 {
		memMiB = convertVirshMemUnitMiB(doc.Memory.Value, doc.Memory.Unit)
	}
	seenDisk := map[string]bool{}
	for _, d := range doc.Devices.Disks {
		if d.Device != "" && d.Device != "disk" {
			continue
		}
		src := strings.TrimSpace(d.Source.File)
		if src == "" {
			src = strings.TrimSpace(d.Source.Dev)
		}
		if src == "" {
			src = strings.TrimSpace(d.Source.Name)
		}
		if src != "" && !seenDisk[src] {
			seenDisk[src] = true
			disks = append(disks, src)
		}
	}
	return vcpus, memMiB, disks
}

var (
	vmDomHeaderRe   = regexp.MustCompile(`^Domain:\s*['"]?([^'"]+)['"]?$`)
	vmNetStatKeyRe  = regexp.MustCompile(`^net\.(\d+)\.(rx\.bytes|tx\.bytes|rx\.drop|tx\.drop|rx\.errs|tx\.errs)$`)
	vmCPUCacheMu    sync.Mutex
	vmCPUSampleData = map[string]struct {
		cpuSec float64
		at     time.Time
	}{}
)

func parseVirshDomStats(raw string) map[string]VMLiveStats {
	out := map[string]VMLiveStats{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	var curName string
	var rssKiB, curMemKiB, usableKiB uint64
	hasRSS, hasCurMem, hasUsable := false, false, false
	flush := func(st *VMLiveStats) {
		if curName == "" || st == nil {
			return
		}
		if hasRSS {
			st.MemRSSMiB = int(rssKiB / 1024)
			st.HasLiveStats = true
		} else if hasCurMem && hasUsable && curMemKiB >= usableKiB {
			st.MemRSSMiB = int((curMemKiB - usableKiB) / 1024)
			st.HasLiveStats = true
		}
		out[curName] = *st
	}
	var cur VMLiveStats
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if m := vmDomHeaderRe.FindStringSubmatch(trim); len(m) == 2 {
			flush(&cur)
			curName = strings.TrimSpace(m[1])
			cur = VMLiveStats{}
			rssKiB, curMemKiB, usableKiB = 0, 0, 0
			hasRSS, hasCurMem, hasUsable = false, false, false
			continue
		}
		if curName == "" {
			continue
		}
		k, v, ok := strings.Cut(trim, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "cpu.time":
			if ns, err := strconv.ParseUint(v, 10, 64); err == nil {
				cur.CPUTimeSec = round1(float64(ns) / 1e9)
				cur.HasLiveStats = true
			}
		case "balloon.rss":
			if kb, err := strconv.ParseUint(v, 10, 64); err == nil {
				rssKiB = kb
				hasRSS = true
			}
		case "balloon.current":
			if kb, err := strconv.ParseUint(v, 10, 64); err == nil {
				curMemKiB = kb
				hasCurMem = true
			}
		case "balloon.usable":
			if kb, err := strconv.ParseUint(v, 10, 64); err == nil {
				usableKiB = kb
				hasUsable = true
			}
		default:
			if nm := vmNetStatKeyRe.FindStringSubmatch(k); len(nm) == 3 {
				if val, err := strconv.ParseUint(v, 10, 64); err == nil {
					cur.HasLiveStats = true
					switch nm[2] {
					case "rx.bytes":
						cur.NetRxBytes += val
					case "tx.bytes":
						cur.NetTxBytes += val
					case "rx.drop", "tx.drop", "rx.errs", "tx.errs":
						cur.NetDropPkts += val
					}
				}
			}
		}
	}
	flush(&cur)
	return out
}

func finalizeVMLiveStats(scopeKey string, vcpus int, allocMemMiB uint64, st VMLiveStats, now time.Time) VMLiveStats {
	if !st.HasLiveStats {
		return st
	}
	if allocMemMiB > 0 && st.MemRSSMiB > 0 {
		pct := float64(st.MemRSSMiB) * 100.0 / float64(allocMemMiB)
		if pct > 100 {
			pct = 100
		}
		st.MemUsedPct = round1(pct)
	}
	if st.CPUTimeSec > 0 && scopeKey != "" {
		vmCPUCacheMu.Lock()
		prev, ok := vmCPUSampleData[scopeKey]
		vmCPUSampleData[scopeKey] = struct {
			cpuSec float64
			at     time.Time
		}{cpuSec: st.CPUTimeSec, at: now}
		vmCPUCacheMu.Unlock()
		if ok {
			dt := now.Sub(prev.at).Seconds()
			if dt >= 1.0 && st.CPUTimeSec >= prev.cpuSec {
				pct := ((st.CPUTimeSec - prev.cpuSec) / dt) * 100.0
				if vcpus > 0 {
					pct /= float64(vcpus)
				}
				if pct < 0 {
					pct = 0
				} else if pct > 100 {
					pct = 100
				}
				st.CPUUtilPct = round1(pct)
				st.HasCPUUtil = true
			}
		}
	}
	return st
}

func formatBytesHuman(b uint64) string {
	const (
		kb = 1024.0
		mb = kb * 1024
		gb = mb * 1024
		tb = gb * 1024
	)
	fb := float64(b)
	switch {
	case fb >= tb:
		return fmt.Sprintf("%.2f TiB", fb/tb)
	case fb >= gb:
		return fmt.Sprintf("%.2f GiB", fb/gb)
	case fb >= mb:
		return fmt.Sprintf("%.1f MiB", fb/mb)
	case fb >= kb:
		return fmt.Sprintf("%.1f KiB", fb/kb)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatVMLiveSummary(st VMLiveStats) string {
	if !st.HasLiveStats {
		return "—"
	}
	var parts []string
	if st.HasCPUUtil {
		parts = append(parts, fmt.Sprintf("CPU %.1f%%", st.CPUUtilPct))
	} else if st.CPUTimeSec > 0 {
		parts = append(parts, fmt.Sprintf("CPU累计 %.0fs", st.CPUTimeSec))
	}
	if st.MemRSSMiB > 0 {
		if st.MemUsedPct > 0 {
			parts = append(parts, fmt.Sprintf("RSS %dMiB(%.0f%%)", st.MemRSSMiB, st.MemUsedPct))
		} else {
			parts = append(parts, fmt.Sprintf("RSS %dMiB", st.MemRSSMiB))
		}
	}
	if st.NetRxBytes > 0 || st.NetTxBytes > 0 {
		netTxt := fmt.Sprintf("RX %s / TX %s", formatBytesHuman(st.NetRxBytes), formatBytesHuman(st.NetTxBytes))
		if st.NetDropPkts > 0 {
			netTxt += fmt.Sprintf(" (丢包 %d)", st.NetDropPkts)
		}
		parts = append(parts, netTxt)
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, " · ")
}

func parseLibvirtLeaseIPs(raw string) map[string]string {
	out := map[string]string{}
	trim := strings.TrimSpace(raw)
	if trim == "" {
		return out
	}
	if strings.HasPrefix(trim, "[") {
		var items []struct {
			MAC string `json:"mac-address"`
			IP  string `json:"ip-address"`
		}
		if json.Unmarshal([]byte(trim), &items) == nil {
			for _, it := range items {
				mac := strings.ToLower(strings.TrimSpace(it.MAC))
				ip := strings.TrimSpace(it.IP)
				if mac != "" && net.ParseIP(ip) != nil && out[mac] == "" {
					out[mac] = ip
				}
			}
			return out
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		// dnsmasq lease format: <expiry> <mac> <ip> ...
		if len(f) >= 3 && strings.Count(f[1], ":") == 5 && net.ParseIP(f[2]) != nil {
			mac := strings.ToLower(f[1])
			if out[mac] == "" {
				out[mac] = f[2]
			}
		}
	}
	return out
}

func parseVirshDomIfAddr(out string) map[string]string {
	res := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 4 {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(f[1]))
		if strings.Count(mac, ":") != 5 {
			continue
		}
		ipPart, _, _ := strings.Cut(strings.TrimSpace(f[3]), "/")
		if net.ParseIP(ipPart) != nil && res[mac] == "" {
			res[mac] = ipPart
		}
	}
	return res
}

func discoverLibvirtNetworkBridges() map[string]string {
	m := map[string]string{"default": "virbr0"}
	files, _ := filepath.Glob("/etc/libvirt/qemu/networks/*.xml")
	for _, fp := range files {
		b, err := os.ReadFile(fp)
		if err != nil {
			continue
		}
		var doc struct {
			Name   string `xml:"name"`
			Bridge struct {
				Name string `xml:"name,attr"`
			} `xml:"bridge"`
		}
		if xml.Unmarshal(b, &doc) == nil {
			n := strings.TrimSpace(doc.Name)
			br := strings.TrimSpace(doc.Bridge.Name)
			if n != "" && br != "" {
				m[n] = br
			}
		}
	}
	return m
}

func parseVirshDomainXML(xmlStr string) (nics []VMBridgeNIC, hostdevs []string) {
	nics, detailed := parseVirshDomainXMLDetailed(xmlStr)
	for _, hd := range detailed {
		hostdevs = append(hostdevs, hd.HostPCI)
	}
	return nics, hostdevs
}

var (
	pciBDFRe     = regexp.MustCompile(`^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$`)
	natNodeRe    = regexp.MustCompile(`<Node:\s*([^>]+)>`)
	natProxyRe   = regexp.MustCompile(`<Proxy:\s*([^>]+)>`)
	natVNIRe     = regexp.MustCompile(`<VNI:\s*([^>]+)>`)
	natBackendRe = regexp.MustCompile(`>:\s*(\S+)\s*$`)
)

func splitShellFields(line string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	hasToken := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			hasToken = true
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			hasToken = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			hasToken = true
			continue
		}
		if !inQuote && (c == ' ' || c == '\t') {
			if hasToken {
				out = append(out, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(c)
		hasToken = true
	}
	if hasToken {
		out = append(out, cur.String())
	}
	return out
}

func natServiceName(dstPort, backend string) string {
	known := func(p string) string {
		switch strings.TrimSpace(p) {
		case "22":
			return "SSH"
		case "53":
			return "DNS"
		case "80":
			return "HTTP"
		case "123":
			return "NTP"
		case "443":
			return "HTTPS"
		case "1194":
			return "OpenVPN"
		case "3306":
			return "MySQL"
		case "5236":
			return "达梦 DM"
		case "5601", "15601", "25601":
			return "Kibana"
		case "5671", "5672":
			return "RabbitMQ"
		case "6379":
			return "Redis"
		case "8088":
			return "Web"
		case "8765":
			return "InfraScope"
		case "9092":
			return "Kafka"
		case "19200", "19300", "29200", "29300":
			return "Elasticsearch"
		default:
			return ""
		}
	}
	if s := known(dstPort); s != "" {
		return s
	}
	if idx := strings.LastIndexByte(backend, ':'); idx >= 0 && idx+1 < len(backend) {
		bPort := strings.TrimSpace(backend[idx+1:])
		if s := known(bPort); s != "" {
			return s
		}
	}
	return ""
}

func gwRoleLabel(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "wan":
		return "WAN 入口"
	case "lan":
		return "LAN 数据转发"
	case "ctrl":
		return "CTRL 控制面"
	default:
		return "网关接口"
	}
}

func natCategoryOrder(cat string) int {
	switch cat {
	case "控制节点管理":
		return 0
	case "租户/业务代理":
		return 1
	case "LAN 回环":
		return 2
	case "出向 NAT":
		return 3
	default:
		return 9
	}
}

func parseGatewayInspectOutput(gwName, raw string, hostdevs []VMHostdev) *GatewayDetails {
	hostByGuest := map[string]string{}
	for _, hd := range hostdevs {
		if hd.GuestPCI != "" && hd.HostPCI != "" {
			hostByGuest[strings.ToLower(hd.GuestPCI)] = strings.ToLower(hd.HostPCI)
		}
	}

	details := &GatewayDetails{}
	ifaceIdx := map[string]int{}
	ensureIface := func(name string) *GatewayIface {
		if idx, ok := ifaceIdx[name]; ok {
			return &details.Ifaces[idx]
		}
		details.Ifaces = append(details.Ifaces, GatewayIface{
			Name: name,
			Role: gwRoleLabel(name),
		})
		idx := len(details.Ifaces) - 1
		ifaceIdx[name] = idx
		return &details.Ifaces[idx]
	}

	section := "IFACE"
	for _, rawLine := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		switch line {
		case "===ADDR===":
			section = "ADDR"
			continue
		case "===ROUTE===":
			section = "ROUTE"
			continue
		case "===NAT===":
			section = "NAT"
			continue
		}

		switch section {
		case "IFACE":
			parts := strings.SplitN(line, "|", 5)
			if len(parts) < 2 {
				continue
			}
			name := strings.TrimSpace(parts[0])
			if name == "" || name == "lo" {
				continue
			}
			ifc := ensureIface(name)
			sysPath := strings.TrimRight(strings.TrimSpace(parts[1]), "/")
			if sysPath != "" {
				lastSeg := sysPath
				if slash := strings.LastIndexByte(sysPath, '/'); slash >= 0 {
					lastSeg = sysPath[slash+1:]
				}
				if pciBDFRe.MatchString(lastSeg) {
					ifc.GuestPCI = strings.ToLower(lastSeg)
					if hp := hostByGuest[ifc.GuestPCI]; hp != "" {
						ifc.HostPCI = hp
					}
				}
			}
			if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
				ifc.MAC = strings.ToLower(strings.TrimSpace(parts[2]))
			}
			if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" {
				ifc.State = normalizeOperState(parts[3])
			}
			if len(parts) >= 5 {
				sp := strings.TrimSpace(parts[4])
				if n, err := strconv.Atoi(sp); err == nil && n > 0 {
					ifc.Speed = strconv.Itoa(n) + " Mb/s"
				}
			}

		case "ADDR":
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			name := strings.TrimSuffix(fields[1], ":")
			if name == "" || name == "lo" {
				continue
			}
			for i := 2; i+1 < len(fields); i++ {
				if fields[i] == "inet" {
					cidr := fields[i+1]
					ipStr := cidr
					if slash := strings.IndexByte(cidr, '/'); slash > 0 {
						ipStr = cidr[:slash]
					}
					ifc := ensureIface(name)
					if ifc.CIDR == "" {
						ifc.CIDR = cidr
						ifc.IP = ipStr
					}
					break
				}
			}

		case "ROUTE":
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			rt := GatewayRoute{Dest: fields[0]}
			for i := 1; i+1 < len(fields); i++ {
				switch fields[i] {
				case "via":
					rt.Via = fields[i+1]
				case "dev":
					rt.Dev = fields[i+1]
				case "src":
					rt.Src = fields[i+1]
				}
			}
			details.Routes = append(details.Routes, rt)
			if rt.Dest == "default" && rt.Via != "" {
				details.WANGateway = rt.Via
			}
			if rt.Dev == "lan" && rt.Via != "" && details.LANNextHop == "" {
				details.LANNextHop = rt.Via
			}

		case "NAT":
			tokens := splitShellFields(line)
			if len(tokens) < 4 || tokens[0] != "-A" {
				continue
			}
			chain := tokens[1]
			if chain != "PREROUTING" && chain != "POSTROUTING" {
				continue
			}
			rule := GatewayNATRule{
				Gateway: gwName,
				Chain:   chain,
			}
			for i := 2; i < len(tokens); i++ {
				switch tokens[i] {
				case "-i":
					if i+1 < len(tokens) {
						rule.InIface = tokens[i+1]
						i++
					}
				case "-o":
					if i+1 < len(tokens) {
						rule.OutIface = tokens[i+1]
						i++
					}
				case "-p":
					if i+1 < len(tokens) {
						rule.Proto = tokens[i+1]
						i++
					}
				case "-s":
					if i+1 < len(tokens) {
						rule.Src = tokens[i+1]
						i++
					}
				case "-d":
					if i+1 < len(tokens) {
						rule.Dst = tokens[i+1]
						i++
					}
				case "--dport":
					if i+1 < len(tokens) {
						rule.DstPort = tokens[i+1]
						i++
					}
				case "-j":
					if i+1 < len(tokens) {
						rule.Action = tokens[i+1]
						i++
					}
				case "--to-destination", "--to-source":
					if i+1 < len(tokens) {
						rule.Target = tokens[i+1]
						i++
					}
				case "--comment":
					if i+1 < len(tokens) {
						rule.Comment = tokens[i+1]
						i++
					}
				}
			}
			if rule.Action == "" {
				continue
			}
			if rule.Comment != "" {
				if m := natNodeRe.FindStringSubmatch(rule.Comment); len(m) >= 2 {
					rule.Node = strings.TrimSpace(m[1])
				}
				if m := natProxyRe.FindStringSubmatch(rule.Comment); len(m) >= 2 {
					rule.Proxy = strings.TrimSpace(m[1])
				}
				if m := natVNIRe.FindStringSubmatch(rule.Comment); len(m) >= 2 {
					rule.VNI = strings.TrimSpace(m[1])
				}
				if m := natBackendRe.FindStringSubmatch(rule.Comment); len(m) >= 2 {
					rule.Backend = strings.TrimSpace(m[1])
				}
			}
			rule.Service = natServiceName(rule.DstPort, rule.Backend)
			switch {
			case rule.Chain == "POSTROUTING":
				rule.Category = "出向 NAT"
			case rule.InIface == "lan":
				rule.Category = "LAN 回环"
			case rule.Node != "" || strings.HasPrefix(rule.Target, "169.254.160.") || strings.HasPrefix(rule.Target, "100.64."):
				rule.Category = "租户/业务代理"
			default:
				rule.Category = "控制节点管理"
			}
			details.NATRules = append(details.NATRules, rule)
		}
	}

	// Derive WAN/LAN/CTRL convenience fields.
	defDev := ""
	for _, rt := range details.Routes {
		if rt.Dest == "default" && rt.Dev != "" {
			defDev = rt.Dev
			break
		}
	}
	for _, ifc := range details.Ifaces {
		switch {
		case strings.EqualFold(ifc.Name, "wan") || (defDev != "" && ifc.Name == defDev && details.WANIP == ""):
			details.WANIP = ifc.IP
			details.WANCIDR = ifc.CIDR
			details.WANHostPCI = ifc.HostPCI
		case strings.EqualFold(ifc.Name, "lan"):
			details.LANIP = ifc.IP
			details.LANCIDR = ifc.CIDR
			details.LANHostPCI = ifc.HostPCI
		case strings.EqualFold(ifc.Name, "ctrl"):
			details.CTRLIP = ifc.IP
			details.CTRLCIDR = ifc.CIDR
		}
	}

	sort.Slice(details.NATRules, func(i, j int) bool {
		a, b := details.NATRules[i], details.NATRules[j]
		oa, ob := natCategoryOrder(a.Category), natCategoryOrder(b.Category)
		if oa != ob {
			return oa < ob
		}
		if a.Node != b.Node {
			return a.Node < b.Node
		}
		va, ea := strconv.Atoi(a.VNI)
		vb, eb := strconv.Atoi(b.VNI)
		if ea == nil && eb == nil && va != vb {
			return va < vb
		}
		if a.VNI != b.VNI {
			return a.VNI < b.VNI
		}
		pa, epa := strconv.Atoi(a.DstPort)
		pb, epb := strconv.Atoi(b.DstPort)
		if epa == nil && epb == nil && pa != pb {
			return pa < pb
		}
		if a.DstPort != b.DstPort {
			return a.DstPort < b.DstPort
		}
		return a.Target < b.Target
	})

	if len(details.Ifaces) > 0 || len(details.Routes) > 0 || len(details.NATRules) > 0 {
		details.Collected = true
		return details
	}
	return nil
}

func collectGatewayDetails(ctx context.Context, gwName, ip string, port int, hostdevs []VMHostdev) *GatewayDetails {
	sshPath, err := exec.LookPath("ssh")
	if err != nil || sshPath == "" || ip == "" || port <= 0 {
		return nil
	}
	subCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	remoteCmd := `for p in /sys/class/net/*; do i=$(basename "$p"); [ "$i" = "lo" ] && continue; echo "$i|$(readlink -f "$p/device" 2>/dev/null)|$(cat "$p/address" 2>/dev/null)|$(cat "$p/operstate" 2>/dev/null)|$(cat "$p/speed" 2>/dev/null)"; done; echo "===ADDR==="; ip -o -4 addr show; echo "===ROUTE==="; ip route show; echo "===NAT==="; iptables -t nat -S`
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=2",
		"-o", "LogLevel=ERROR",
	}
	args = append(args, sshHostKeyArgs()...)
	args = append(args, "-p", strconv.Itoa(port), ip, remoteCmd)
	cmd := exec.CommandContext(subCtx, sshPath, args...)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return parseGatewayInspectOutput(gwName, string(out), hostdevs)
}

func unquoteOVS(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseOVSOptions(raw string) map[string]string {
	opts := map[string]string{}
	l := strings.IndexByte(raw, '{')
	r := strings.LastIndexByte(raw, '}')
	if l < 0 || r <= l {
		return opts
	}
	body := raw[l+1 : r]
	for _, m := range ovsOptRe.FindAllStringSubmatch(body, -1) {
		opts[m[1]] = unquoteOVS(m[2])
	}
	return opts
}

func parseOVSShow(out string) OVSInfo {
	var info OVSInfo
	curBridge := -1
	curPort := -1

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "ovs_version:") {
			info.Version = unquoteOVS(strings.TrimPrefix(line, "ovs_version:"))
			continue
		}
		if strings.HasPrefix(line, "Bridge ") {
			name := unquoteOVS(strings.TrimPrefix(line, "Bridge "))
			info.Bridges = append(info.Bridges, OVSBridge{Name: name})
			curBridge = len(info.Bridges) - 1
			curPort = -1
			continue
		}
		if curBridge < 0 {
			continue
		}
		b := &info.Bridges[curBridge]
		switch {
		case strings.HasPrefix(line, "Controller "):
			target := unquoteOVS(strings.TrimPrefix(line, "Controller "))
			b.Controllers = append(b.Controllers, OVSController{Target: target})
			curPort = -1
		case strings.HasPrefix(line, "is_connected:"):
			if len(b.Controllers) > 0 {
				val := strings.TrimSpace(strings.TrimPrefix(line, "is_connected:"))
				v := val == "true"
				b.Controllers[len(b.Controllers)-1].Connected = &v
			}
		case strings.HasPrefix(line, "fail_mode:"):
			b.FailMode = unquoteOVS(strings.TrimPrefix(line, "fail_mode:"))
		case strings.HasPrefix(line, "Port "):
			name := unquoteOVS(strings.TrimPrefix(line, "Port "))
			b.Ports = append(b.Ports, OVSPort{Name: name, Options: map[string]string{}})
			curPort = len(b.Ports) - 1
		case strings.HasPrefix(line, "Interface "):
			if curPort >= 0 {
				b.Ports[curPort].IfaceName = unquoteOVS(strings.TrimPrefix(line, "Interface "))
			}
		case strings.HasPrefix(line, "type:"):
			if curPort >= 0 {
				b.Ports[curPort].Type = unquoteOVS(strings.TrimPrefix(line, "type:"))
			}
		case strings.HasPrefix(line, "options:"):
			if curPort >= 0 {
				for k, v := range parseOVSOptions(line) {
					b.Ports[curPort].Options[k] = v
				}
			}
		}
	}
	return info
}

func parseDefaultRoute(routeContent string) (gw, dev string) {
	lines := strings.Split(routeContent, "\n")
	for _, raw := range lines {
		fields := strings.Fields(raw)
		if len(fields) < 3 || fields[0] == "Iface" {
			continue
		}
		if fields[1] != "00000000" {
			continue
		}
		val, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil {
			continue
		}
		// /proc/net/route stores IPv4 addresses in host/little-endian 32-bit hex on x86/arm/loongarch.
		ip := net.IPv4(byte(val), byte(val>>8), byte(val>>16), byte(val>>24))
		if !ip.IsUnspecified() {
			return ip.String(), fields[0]
		}
		return "", fields[0]
	}
	return "", ""
}

func isIgnoredNetIface(name string) bool {
	if name == "" || name == "lo" || name == "ovs-system" {
		return true
	}
	return strings.HasPrefix(name, "veth") ||
		strings.HasPrefix(name, "genev_sys_") ||
		strings.HasPrefix(name, "vxlan_sys_")
}

func normalizeOperState(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "up":
		return "up"
	case "down":
		return "down"
	default:
		if s == "" {
			return "unknown"
		}
		return "unknown"
	}
}

func resolveIfaceState(operstate, carrier string, isFlagUp bool) string {
	st := normalizeOperState(operstate)
	if st != "unknown" {
		return st
	}
	if strings.TrimSpace(carrier) == "0" {
		return "down"
	}
	if isFlagUp {
		return "up"
	}
	return "unknown"
}

var linkNetnsRe = regexp.MustCompile(`^\d+:\s+([^:@\s]+)(?:@[^:\s]+)?:\s+.*\blink-netns\s+(\S+)`)

func parseIPLinkNetns(out string) map[string]string {
	m := map[string]string{}
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if sub := linkNetnsRe.FindStringSubmatch(line); len(sub) >= 3 {
			m[strings.TrimSpace(sub[1])] = strings.TrimSpace(sub[2])
		}
	}
	return m
}

func collectNetTopoLocalInput(ctx context.Context, probeRows []Row) NetTopoInput {
	_, tcpListen := parseProcNetTCP(read("/proc/net/tcp"), read("/proc/net/tcp6"))
	udpListen := parseProcNetUDP(read("/proc/net/udp"), read("/proc/net/udp6"))
	in := NetTopoInput{
		Hosts:     effectiveHostNodes(read("/etc/hosts"), loadEnvironmentConfig()),
		Probes:    probeRows,
		LinkNetns: map[string]string{},
		ListenTCP: tcpListen,
		ListenUDP: udpListen,
	}
	in.DefaultGW, in.DefaultDev = parseDefaultRoute(read("/proc/net/route"))

	if ipBin, ie := exec.LookPath("ip"); ie == nil && ipBin != "" {
		subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		out, err := exec.CommandContext(subCtx, ipBin, "-o", "link", "show").Output()
		cancel()
		if err == nil {
			in.LinkNetns = parseIPLinkNetns(string(out))
		}
	}

	ifs, err := net.Interfaces()
	if err == nil {
		for _, nic := range ifs {
			if isIgnoredNetIface(nic.Name) {
				continue
			}
			p := "/sys/class/net/" + nic.Name
			addrs := []string{}
			if a, ae := nic.Addrs(); ae == nil {
				for _, x := range a {
					addrs = append(addrs, x.String())
				}
			}
			info := NetIfaceInfo{
				Name:  nic.Name,
				MAC:   nic.HardwareAddr.String(),
				MTU:   strconv.Itoa(nic.MTU),
				State: resolveIfaceState(read(p+"/operstate"), read(p+"/carrier"), nic.Flags&net.FlagUp != 0),
				Addrs: addrs,
			}
			if info.MAC == "" {
				info.MAC = read(p + "/address")
			}
			if sp := read(p + "/speed"); sp != "" {
				if n, se := strconv.Atoi(sp); se == nil && n > 0 {
					info.Speed = strconv.Itoa(n) + " Mb/s"
				}
			}
			if devTarget, de := filepath.EvalSymlinks(p + "/device"); de == nil {
				vfs := glob(p + "/device/physfn/net/*")
				if len(vfs) > 0 {
					info.PhysFN = filepath.Base(vfs[0])
				} else {
					info.IsPhysical = true
				}
				info.PCIAddr = filepath.Base(devTarget)
				if drvTarget, dre := filepath.EvalSymlinks(p + "/device/driver"); dre == nil {
					info.Driver = filepath.Base(drvTarget)
				}
			}
			if slaves := read(p + "/bonding/slaves"); slaves != "" {
				info.BondSlaves = strings.Fields(slaves)
			}
			if _, be := os.Stat(p + "/bridge"); be == nil {
				info.IsBridge = true
				for _, bp := range glob(p + "/brif/*") {
					info.BridgePorts = append(info.BridgePorts, filepath.Base(bp))
				}
				sort.Strings(info.BridgePorts)
			}
			if vlanRaw := read("/proc/net/vlan/" + nic.Name); vlanRaw != "" {
				if m := vlanVIDRe.FindStringSubmatch(vlanRaw); len(m) >= 2 {
					info.VLANID = m[1]
				}
				if m := vlanDeviceRe.FindStringSubmatch(vlanRaw); len(m) >= 2 {
					info.VLANParent = m[1]
				}
			}
			in.Interfaces = append(in.Interfaces, info)
		}
	}

	if p, _ := toolPath("ovs-vsctl"); p != "" {
		if out, err := runTool(ctx, "ovs-vsctl", "show"); err == nil {
			in.OVS = parseOVSShow(string(out))
		}
	}

	in.ARPs = parseARPTable(read("/proc/net/arp"))
	arpIPByMAC := map[string]string{}
	for _, a := range in.ARPs {
		if arpIPByMAC[a.MAC] == "" {
			arpIPByMAC[a.MAC] = a.IP
		}
	}
	for _, pat := range []string{"/var/lib/libvirt/dnsmasq/*.leases", "/var/lib/libvirt/dnsmasq/*.status"} {
		files, _ := filepath.Glob(pat)
		for _, fp := range files {
			if b, err := os.ReadFile(fp); err == nil {
				for mac, ip := range parseLibvirtLeaseIPs(string(b)) {
					if arpIPByMAC[mac] == "" {
						arpIPByMAC[mac] = ip
					}
				}
			}
		}
	}

	for _, p := range pci() {
		if strings.HasPrefix(strings.ToLower(p.Class), "0x02") && p.Driver == "vfio-pci" {
			in.PassthroughNICs = append(in.PassthroughNICs, PassthroughNIC{
				PCIAddr: p.Addr,
				Vendor:  p.Vendor,
				Device:  p.Device,
				Model:   decodeNetPCIModel(p.Vendor, p.Device),
				Driver:  p.Driver,
			})
		}
	}

	if vp, _ := toolPath("virsh"); vp != "" {
		netBridgeMap := discoverLibvirtNetworkBridges()
		if out, err := runTool(ctx, "virsh", "list", "--all"); err == nil {
			vms := parseVirshList(string(out))
			vmStatsByName := map[string]VMLiveStats{}
			anyRunning := false
			for i := range vms {
				if strings.EqualFold(vms[i].State, "running") {
					anyRunning = true
					break
				}
			}
			if anyRunning {
				if stOut, se := runTool(ctx, "virsh", "domstats", "--cpu-total", "--balloon", "--interface"); se == nil {
					vmStatsByName = parseVirshDomStats(string(stOut))
				}
			}
			nowSample := time.Now()
			inspected := 0
			for i := range vms {
				vm := &vms[i]
				if rawSt, ok := vmStatsByName[vm.Name]; ok && rawSt.HasLiveStats {
					vm.LiveStats = rawSt
				}
				upName := strings.ToUpper(vm.Name)
				running := strings.EqualFold(vm.State, "running")
				if inspected >= 60 {
					continue
				}
				inspected++
				xmlOut, xe := runTool(ctx, "virsh", "dumpxml", vm.Name)
				if xe != nil {
					continue
				}
				vm.BridgeNICs, vm.HostdevMappings = parseVirshDomainXMLDetailed(string(xmlOut))
				vm.VCPUs, vm.MemMiB, vm.Disks = parseVirshDomainResources(string(xmlOut))
				if vm.LiveStats.HasLiveStats {
					vm.LiveStats = finalizeVMLiveStats("local|"+vm.Name, vm.VCPUs, vm.MemMiB, vm.LiveStats, nowSample)
				}
				vm.PCIHostdevs = vm.PCIHostdevs[:0]
				for _, hd := range vm.HostdevMappings {
					vm.PCIHostdevs = append(vm.PCIHostdevs, hd.HostPCI)
				}
				hasGWBridge := false
				needDomIfAddr := false
				seenCtrlIP := map[string]bool{}
				for bi := range vm.BridgeNICs {
					bnic := &vm.BridgeNICs[bi]
					if bnic.Bridge == "" && bnic.Network != "" {
						bnic.Bridge = netBridgeMap[bnic.Network]
					}
					if ip := arpIPByMAC[bnic.MAC]; ip != "" {
						if !seenCtrlIP[ip] {
							seenCtrlIP[ip] = true
							vm.ControlIPs = append(vm.ControlIPs, ip)
						}
					} else if running && bnic.MAC != "" {
						needDomIfAddr = true
					}
					if strings.Contains(strings.ToLower(bnic.Bridge), "gateway") || strings.Contains(strings.ToLower(bnic.TargetDev), "gateway") {
						hasGWBridge = true
					}
				}
				if running && needDomIfAddr {
					if ifOut, ie := runTool(ctx, "virsh", "domifaddr", vm.Name); ie == nil {
						for _, ip := range parseVirshDomIfAddr(string(ifOut)) {
							if !seenCtrlIP[ip] {
								seenCtrlIP[ip] = true
								vm.ControlIPs = append(vm.ControlIPs, ip)
							}
						}
					}
				}
				vm.IsIngressGateway = (strings.Contains(upName, "NETFILTER") && strings.Contains(upName, "GATEWAY")) || (len(vm.PCIHostdevs) > 0 && hasGWBridge)
				if vm.IsIngressGateway && running {
					envCfg := loadEnvironmentConfig()
					candidates := append([]string{}, vm.ControlIPs...)
					seenCand := map[string]bool{}
					for _, cip := range candidates {
						seenCand[cip] = true
					}
					for _, extraIP := range envCfg.GatewayControlIPs {
						if extraIP != "" && !seenCand[extraIP] {
							seenCand[extraIP] = true
							candidates = append(candidates, extraIP)
						}
					}
					gwPort := envCfg.GatewaySSHPort
					if gwPort <= 0 || gwPort > 65535 {
						gwPort = 2222
					}
					vm.SSHPort = gwPort
					for _, cip := range candidates {
						st, banner, ok := probeSSH(ctx, cip, gwPort)
						if ok {
							vm.SSHStatus = st
							vm.SSHBanner = banner
							// Ensure working control IP is first.
							ordered := []string{cip}
							for _, oldIP := range vm.ControlIPs {
								if oldIP != cip {
									ordered = append(ordered, oldIP)
								}
							}
							vm.ControlIPs = ordered
							vm.Gateway = collectGatewayDetails(ctx, vm.Name, cip, gwPort, vm.HostdevMappings)
							break
						}
						if vm.SSHStatus == "" {
							vm.SSHStatus = st
						}
					}
				}
			}
			in.VMs = vms
		}
	}
	return in
}

func collectNetTopoInput(ctx context.Context, probeRows []Row) NetTopoInput {
	var wg sync.WaitGroup
	var in NetTopoInput
	var switches []SwitchStatus
	var compNets []ComputeNodeNetwork
	hostsRaw := read("/etc/hosts")
	wg.Add(3)
	go func() {
		defer wg.Done()
		in = collectNetTopoLocalInput(ctx, probeRows)
	}()
	go func() {
		defer wg.Done()
		switches = collectSwitches(ctx, false)
	}()
	go func() {
		defer wg.Done()
		compNets = collectComputeNodeNetworks(ctx, hostsRaw, probeRows)
	}()
	wg.Wait()
	in.Switches = switches
	in.ComputeNets = compNets
	return in
}

func topoNodeOrderKey(kind string) int {
	switch kind {
	case "ingress":
		return 0
	case "wan_nic":
		return 1
	case "vgateway":
		return 2
	case "lan_nic":
		return 3
	case "switch":
		return 4
	case "physical":
		return 5
	case "vf":
		return 6
	case "bond":
		return 7
	case "vlan":
		return 8
	case "ovs_bridge":
		return 9
	case "linux_bridge":
		return 10
	case "subnet":
		return 11
	case "vm":
		return 12
	case "workload":
		return 13
	case "controller":
		return 14
	case "vxlan":
		return 15
	case "peer":
		return 16
	case "remote_bridge":
		return 17
	case "remote_vm":
		return 18
	case "remote_container":
		return 19
	default:
		return 99
	}
}

func firstNonLoopbackIPv4(addrs []string) string {
	for _, a := range addrs {
		ip, _, err := net.ParseCIDR(a)
		if err != nil {
			ip = net.ParseIP(a)
		}
		if ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil || v4.IsLoopback() {
			continue
		}
		return v4.String()
	}
	return ""
}

type localSubnet struct {
	CIDR    string
	Net     *net.IPNet
	Ones    int
	Iface   string
	LocalIP string
}

func buildNetworkTopology(in NetTopoInput) NetTopology {
	topo := NetTopology{
		State:      "已采集",
		OVSVersion: in.OVS.Version,
		Nodes:      []TopoNode{},
		Edges:      []TopoEdge{},
		Summary:    map[string]int{},
	}

	nodeMap := map[string]*TopoNode{}
	upsertNode := func(n TopoNode, views ...string) *TopoNode {
		existing, ok := nodeMap[n.ID]
		if !ok {
			if n.Meta == nil {
				n.Meta = map[string]string{}
			}
			cp := n
			cp.Views = append([]string{}, views...)
			nodeMap[n.ID] = &cp
			return nodeMap[n.ID]
		}
		if existing.Label == "" && n.Label != "" {
			existing.Label = n.Label
		}
		if existing.Sub == "" && n.Sub != "" {
			existing.Sub = n.Sub
		}
		if existing.IP == "" && n.IP != "" {
			existing.IP = n.IP
		}
		if existing.MAC == "" && n.MAC != "" {
			existing.MAC = n.MAC
		}
		if existing.MTU == "" && n.MTU != "" {
			existing.MTU = n.MTU
		}
		if existing.State == "" || existing.State == "unknown" {
			if n.State != "" {
				existing.State = n.State
			}
		}
		for k, v := range n.Meta {
			if existing.Meta[k] == "" && v != "" {
				existing.Meta[k] = v
			}
		}
		for _, v := range views {
			if v == "" {
				continue
			}
			found := false
			for _, ev := range existing.Views {
				if ev == v {
					found = true
					break
				}
			}
			if !found {
				existing.Views = append(existing.Views, v)
			}
		}
		return existing
	}

	edgeMap := map[string]*TopoEdge{}
	addEdge := func(from, to, kind, label, state string, views ...string) {
		if from == "" || to == "" || from == to {
			return
		}
		key := from + "->" + to + "|" + kind + "|" + label
		e, ok := edgeMap[key]
		if !ok {
			edgeMap[key] = &TopoEdge{
				From:  from,
				To:    to,
				Kind:  kind,
				Label: label,
				State: state,
				Views: append([]string{}, views...),
			}
			return
		}
		if e.State == "" && state != "" {
			e.State = state
		}
		for _, v := range views {
			if v == "" {
				continue
			}
			found := false
			for _, ev := range e.Views {
				if ev == v {
					found = true
					break
				}
			}
			if !found {
				e.Views = append(e.Views, v)
			}
		}
	}

	ovsBridgeNames := map[string]bool{}
	for _, b := range in.OVS.Bridges {
		ovsBridgeNames[b.Name] = true
	}

	portOwnerVM := map[string]VMInfo{}
	vmHandledPorts := map[string]bool{}
	for _, vm := range in.VMs {
		running := strings.EqualFold(vm.State, "running")
		for _, nic := range vm.BridgeNICs {
			if nic.TargetDev != "" {
				portOwnerVM[nic.TargetDev] = vm
				if vm.IsIngressGateway || running {
					vmHandledPorts[nic.TargetDev] = true
				}
			}
		}
	}
	passthroughByPCI := map[string]PassthroughNIC{}
	for _, p := range in.PassthroughNICs {
		passthroughByPCI[p.PCIAddr] = p
	}

	ifaceByName := map[string]NetIfaceInfo{}
	localIPs := map[string]string{}
	subnets := []localSubnet{}

	for _, nic := range in.Interfaces {
		if isIgnoredNetIface(nic.Name) {
			continue
		}
		ifaceByName[nic.Name] = nic
		for _, a := range nic.Addrs {
			ip, ipNet, err := net.ParseCIDR(a)
			if err != nil {
				continue
			}
			v4 := ip.To4()
			if v4 == nil || v4.IsLoopback() {
				continue
			}
			localIPs[v4.String()] = nic.Name
			if ipNet != nil {
				ones, _ := ipNet.Mask.Size()
				subnets = append(subnets, localSubnet{
					CIDR:    ipNet.String(),
					Net:     ipNet,
					Ones:    ones,
					Iface:   nic.Name,
					LocalIP: v4.String(),
				})
			}
		}
	}

	// Track which interfaces are explicitly connected to switches or bridges.
	ovsPortIfaces := map[string]bool{}
	for _, br := range in.OVS.Bridges {
		for _, p := range br.Ports {
			if p.Name != "" && p.Name != br.Name && p.Type != "patch" && p.Type != "vxlan" && p.Type != "internal" {
				ovsPortIfaces[p.Name] = true
			}
		}
	}
	brPortIfaces := map[string]bool{}
	for _, nic := range in.Interfaces {
		if nic.IsBridge && !ovsBridgeNames[nic.Name] {
			for _, bp := range nic.BridgePorts {
				if !strings.HasPrefix(bp, "veth") {
					brPortIfaces[bp] = true
				}
			}
		}
	}

	// L0 physical NICs and L1 virtual NICs (SR-IOV VF / Bond / VLAN).
	knownNICNodes := map[string]bool{}
	for _, nic := range in.Interfaces {
		if isIgnoredNetIface(nic.Name) || ovsBridgeNames[nic.Name] || nic.IsBridge {
			continue
		}
		ip4 := firstNonLoopbackIPv4(nic.Addrs)
		kind := ""
		layer := 1
		switch {
		case nic.PhysFN != "":
			kind = "vf"
		case len(nic.BondSlaves) > 0:
			kind = "bond"
		case nic.VLANParent != "" || nic.VLANID != "":
			kind = "vlan"
		case nic.IsPhysical:
			kind = "physical"
			layer = 0
		case ip4 != "" && !ovsPortIfaces[nic.Name] && !brPortIfaces[nic.Name]:
			// Treat active non-OVS/bridge host interfaces with no PCI metadata conservatively as physical/uplink.
			if strings.HasPrefix(nic.Name, "virbr") {
				continue
			}
			kind = "physical"
			layer = 0
		default:
			continue
		}

		subParts := []string{}
		if ip4 != "" {
			subParts = append(subParts, ip4)
		} else if nic.State == "down" {
			subParts = append(subParts, "DOWN")
		}
		if nic.Speed != "" {
			subParts = append(subParts, nic.Speed)
		}
		meta := map[string]string{
			"接口": nic.Name,
		}
		if len(nic.Addrs) > 0 {
			meta["地址列表"] = strings.Join(nic.Addrs, ", ")
		}
		if nic.Driver != "" {
			meta["驱动"] = nic.Driver
		}
		if nic.PCIAddr != "" {
			meta["PCI 地址"] = nic.PCIAddr
		}
		if nic.PhysFN != "" {
			meta["所属物理口 (PF)"] = nic.PhysFN
		}
		if len(nic.BondSlaves) > 0 {
			meta["Bond 成员"] = strings.Join(nic.BondSlaves, ", ")
		}
		if nic.VLANID != "" {
			meta["VLAN ID"] = nic.VLANID
		}
		if nic.VLANParent != "" {
			meta["VLAN 父接口"] = nic.VLANParent
		}

		upsertNode(TopoNode{
			ID:    "nic:" + nic.Name,
			Label: nic.Name,
			Sub:   strings.Join(subParts, " · "),
			Kind:  kind,
			Layer: layer,
			State: nic.State,
			IP:    ip4,
			MAC:   nic.MAC,
			MTU:   nic.MTU,
			Meta:  meta,
		}, "full")
		knownNICNodes[nic.Name] = true
	}

	// Build L0 -> L1 edges (SR-IOV, Bond, VLAN).
	for _, nic := range in.Interfaces {
		if !knownNICNodes[nic.Name] {
			continue
		}
		if nic.PhysFN != "" {
			if !knownNICNodes[nic.PhysFN] {
				pf := ifaceByName[nic.PhysFN]
				st := pf.State
				if st == "" {
					st = "unknown"
				}
				upsertNode(TopoNode{
					ID:    "nic:" + nic.PhysFN,
					Label: nic.PhysFN,
					Sub:   firstNonLoopbackIPv4(pf.Addrs),
					Kind:  "physical",
					Layer: 0,
					State: st,
					MAC:   pf.MAC,
					MTU:   pf.MTU,
					Meta:  map[string]string{"接口": nic.PhysFN},
				}, "full")
				knownNICNodes[nic.PhysFN] = true
			}
			lbl := "SR-IOV VF"
			if nic.VLANID != "" {
				lbl = "VF · VLAN " + nic.VLANID
			}
			addEdge("nic:"+nic.PhysFN, "nic:"+nic.Name, "sriov", lbl, nic.State, "full")
		}
		for _, slave := range nic.BondSlaves {
			if knownNICNodes[slave] {
				addEdge("nic:"+slave, "nic:"+nic.Name, "bond", "Bond 聚合", nic.State, "full")
			}
		}
		if nic.VLANParent != "" && knownNICNodes[nic.VLANParent] {
			lbl := "VLAN"
			if nic.VLANID != "" {
				lbl = "VLAN " + nic.VLANID
			}
			addEdge("nic:"+nic.VLANParent, "nic:"+nic.Name, "vlan", lbl, nic.State, "full")
		}
	}

	// L2 OVS Bridges, Controllers, Patch Links, VXLAN, and Workloads.
	patchOwner := map[string]string{}
	for _, br := range in.OVS.Bridges {
		for _, p := range br.Ports {
			if p.Type == "patch" {
				patchOwner[p.Name] = br.Name
			}
		}
	}

	vxlanPeerConnected := map[string]bool{}
	seenPatch := map[string]bool{}

	for _, br := range in.OVS.Bridges {
		brID := "ovs:" + br.Name
		brState := "up"
		ctrlSummary := []string{}
		for idx, ctrl := range br.Controllers {
			cState := "unknown"
			cText := "未知"
			if ctrl.Connected != nil {
				if *ctrl.Connected {
					cState = "ok"
					cText = "已连接"
				} else {
					cState = "bad"
					cText = "未连接"
					brState = "warn"
				}
			}
			ctrlSummary = append(ctrlSummary, fmt.Sprintf("%s (%s)", ctrl.Target, cText))
			ctrlID := fmt.Sprintf("ctrl:%s:%d", br.Name, idx)
			upsertNode(TopoNode{
				ID:    ctrlID,
				Label: ctrl.Target,
				Sub:   "SDN 控制器 · " + cText,
				Kind:  "controller",
				Layer: 3,
				State: cState,
				Meta: map[string]string{
					"所属网桥": br.Name,
					"控制通道": ctrl.Target,
					"连接状态": cText,
				},
			}, "ovs")
			addEdge(brID, ctrlID, "controller", cText, cState, "ovs")
		}

		subText := fmt.Sprintf("%d 端口", len(br.Ports))
		if br.FailMode != "" {
			subText += " · " + br.FailMode
		}
		meta := map[string]string{
			"网桥":   br.Name,
			"端口数量": strconv.Itoa(len(br.Ports)),
		}
		if br.FailMode != "" {
			meta["Fail Mode"] = br.FailMode
		}
		if len(ctrlSummary) > 0 {
			meta["SDN 控制器"] = strings.Join(ctrlSummary, "; ")
		}
		if iface, ok := ifaceByName[br.Name]; ok && len(iface.Addrs) > 0 {
			meta["网桥 IP"] = strings.Join(iface.Addrs, ", ")
		}

		upsertNode(TopoNode{
			ID:    brID,
			Label: br.Name,
			Sub:   subText,
			Kind:  "ovs_bridge",
			Layer: 2,
			State: brState,
			Meta:  meta,
		}, "full", "ovs")

		var workloadPorts []OVSPort
		for _, p := range br.Ports {
			switch p.Type {
			case "patch":
				peerPort := p.Options["peer"]
				peerBridge := patchOwner[peerPort]
				if peerPort == "" || peerBridge == "" || peerBridge == br.Name {
					continue
				}
				aBr, bBr := br.Name, peerBridge
				aPort, bPort := p.Name, peerPort
				if bBr < aBr || (bBr == aBr && bPort < aPort) {
					aBr, bBr = bBr, aBr
					aPort, bPort = bPort, aPort
				}
				dedupKey := aBr + "<->" + bBr + ":" + aPort + "<->" + bPort
				if seenPatch[dedupKey] {
					continue
				}
				seenPatch[dedupKey] = true
				topo.Summary["patch_links"]++
				addEdge("ovs:"+aBr, "ovs:"+bBr, "patch", aPort+" ↔ "+bPort, "ok", "full", "ovs")

			case "vxlan":
				remoteIP := p.Options["remote_ip"]
				vKey := p.Options["key"]
				vID := "vxlan:" + br.Name + ":" + p.Name
				sub := "VXLAN"
				if remoteIP != "" {
					sub = "remote=" + remoteIP
				}
				vMeta := map[string]string{
					"所属网桥": br.Name,
					"隧道端口": p.Name,
				}
				if remoteIP != "" {
					vMeta["remote_ip"] = remoteIP
				}
				if vKey != "" {
					vMeta["key"] = vKey
				}
				upsertNode(TopoNode{
					ID:    vID,
					Label: p.Name,
					Sub:   sub,
					Kind:  "vxlan",
					Layer: 3,
					State: "up",
					Meta:  vMeta,
				}, "full", "ovs")
				addEdge(brID, vID, "vxlan", "VXLAN", "ok", "full", "ovs")
				topo.Summary["vxlan_tunnels"]++

				if rip := net.ParseIP(remoteIP); rip != nil && localIPs[rip.String()] == "" {
					peerID := "peer:" + rip.String()
					upsertNode(TopoNode{
						ID:    peerID,
						Label: rip.String(),
						Sub:   "VXLAN 对端节点",
						Kind:  "peer",
						Layer: 4,
						State: "unknown",
						IP:    rip.String(),
						Meta:  map[string]string{"IP 地址": rip.String(), "VXLAN 来源": br.Name + "/" + p.Name},
					}, "full", "ovs")
					addEdge(vID, peerID, "vxlan", "VTEP", "", "full", "ovs")
					vxlanPeerConnected[peerID] = true
				}

			default:
				if p.Type == "internal" || p.Name == br.Name || vmHandledPorts[p.Name] {
					continue
				}
				if knownNICNodes[p.Name] {
					nicNode := nodeMap["nic:"+p.Name]
					upsertNode(*nicNode, "ovs")
					addEdge("nic:"+p.Name, brID, "ovs_port", "接入端口", nicNode.State, "full", "ovs")
					continue
				}
				workloadPorts = append(workloadPorts, p)
			}
		}

		// Aggregate numbered repetitive ports (e.g. ovseth1..ovseth16) when count >= 4.
		prefixGroups := map[string][]OVSPort{}
		var ungrouped []OVSPort
		for _, p := range workloadPorts {
			if m := numberedRe.FindStringSubmatch(p.Name); len(m) >= 2 {
				prefixGroups[m[1]] = append(prefixGroups[m[1]], p)
			} else {
				ungrouped = append(ungrouped, p)
			}
		}

		var singlePorts []OVSPort
		singlePorts = append(singlePorts, ungrouped...)

		prefixes := make([]string, 0, len(prefixGroups))
		for k := range prefixGroups {
			prefixes = append(prefixes, k)
		}
		sort.Strings(prefixes)
		for _, pref := range prefixes {
			grp := prefixGroups[pref]
			if len(grp) >= 4 {
				sort.Slice(grp, func(i, j int) bool { return grp[i].Name < grp[j].Name })
				wlID := "wl:" + br.Name + ":" + pref
				sample := grp[0].Name + " .. " + grp[len(grp)-1].Name
				nsCounts := map[string]int{}
				for _, gp := range grp {
					if ns := in.LinkNetns[gp.Name]; ns != "" {
						nsCounts[ns]++
					}
				}
				subText := "批量虚拟接入组"
				edgeLbl := fmt.Sprintf("%d 端口", len(grp))
				grpMeta := map[string]string{
					"所属网桥": br.Name,
					"端口数量": strconv.Itoa(len(grp)),
					"命名范围": sample,
				}
				if len(nsCounts) > 0 {
					nsNames := make([]string, 0, len(nsCounts))
					for ns := range nsCounts {
						nsNames = append(nsNames, ns)
					}
					sort.Strings(nsNames)
					nsSummary := make([]string, 0, len(nsNames))
					for _, ns := range nsNames {
						nsSummary = append(nsSummary, fmt.Sprintf("%s(%d端口)", ns, nsCounts[ns]))
					}
					grpMeta["对端命名空间"] = strings.Join(nsSummary, ", ")
					if len(nsNames) <= 2 {
						subText = "netns: " + strings.Join(nsNames, ", ")
					} else {
						subText = fmt.Sprintf("netns: %s..%s (%d 个)", nsNames[0], nsNames[len(nsNames)-1], len(nsNames))
					}
					edgeLbl = fmt.Sprintf("%d 端口 · %d netns", len(grp), len(nsNames))
				}
				upsertNode(TopoNode{
					ID:    wlID,
					Label: fmt.Sprintf("%s* (%d 端口)", pref, len(grp)),
					Sub:   subText,
					Kind:  "workload",
					Layer: 3,
					State: "up",
					Meta:  grpMeta,
				}, "full", "ovs")
				addEdge(brID, wlID, "ovs_port", edgeLbl, "ok", "full", "ovs")
			} else {
				singlePorts = append(singlePorts, grp...)
			}
		}

		sort.Slice(singlePorts, func(i, j int) bool { return singlePorts[i].Name < singlePorts[j].Name })
		const maxIndividualPorts = 8
		limit := len(singlePorts)
		overflow := 0
		if limit > maxIndividualPorts {
			limit = maxIndividualPorts - 1
			overflow = len(singlePorts) - limit
		}
		for i := 0; i < limit; i++ {
			p := singlePorts[i]
			pState := "up"
			pIP, pMAC, pMTU := "", "", ""
			sub := "虚拟端口 (" + br.Name + ")"
			edgeLbl := ""
			meta := map[string]string{
				"所属网桥": br.Name,
				"端口名称": p.Name,
			}
			if nic, ok := ifaceByName[p.Name]; ok {
				if nic.State != "" {
					pState = nic.State
				}
				pIP = firstNonLoopbackIPv4(nic.Addrs)
				pMAC = nic.MAC
				pMTU = nic.MTU
				if pIP != "" {
					sub = pIP + " · " + br.Name
				}
				if len(nic.Addrs) > 0 {
					meta["地址列表"] = strings.Join(nic.Addrs, ", ")
				}
			}
			if ns := in.LinkNetns[p.Name]; ns != "" {
				meta["对端命名空间"] = ns
				if strings.Contains(strings.ToLower(ns), "blackhole") {
					meta["命名空间用途"] = "黑洞引流 (netns)"
				}
				sub = "netns: " + ns + " · " + br.Name
				edgeLbl = "netns:" + ns
			}
			if vm, ok := portOwnerVM[p.Name]; ok {
				meta["所属虚机"] = vm.Name
				if vm.State != "" {
					meta["虚机状态"] = vm.State
				}
				if pIP != "" {
					sub = pIP + " · " + vm.Name
				} else {
					sub = vm.Name + " · " + br.Name
				}
			}
			wlID := "wl:" + br.Name + ":" + p.Name
			upsertNode(TopoNode{
				ID:    wlID,
				Label: p.Name,
				Sub:   sub,
				Kind:  "workload",
				Layer: 3,
				State: pState,
				IP:    pIP,
				MAC:   pMAC,
				MTU:   pMTU,
				Meta:  meta,
			}, "full", "ovs")
			addEdge(brID, wlID, "ovs_port", edgeLbl, pState, "full", "ovs")
		}
		if overflow > 0 {
			restNames := make([]string, 0, overflow)
			for i := limit; i < len(singlePorts); i++ {
				restNames = append(restNames, singlePorts[i].Name)
			}
			wlID := "wl:" + br.Name + ":more"
			upsertNode(TopoNode{
				ID:    wlID,
				Label: fmt.Sprintf("其余虚拟端口 (+%d)", overflow),
				Sub:   br.Name,
				Kind:  "workload",
				Layer: 3,
				State: "up",
				Meta: map[string]string{
					"所属网桥": br.Name,
					"端口列表": strings.Join(restNames, ", "),
				},
			}, "full", "ovs")
			addEdge(brID, wlID, "ovs_port", fmt.Sprintf("+%d", overflow), "ok", "full", "ovs")
		}
	}

	// L2 Linux Bridges (non-OVS).
	for _, nic := range in.Interfaces {
		if !nic.IsBridge || ovsBridgeNames[nic.Name] {
			continue
		}
		brID := "br:" + nic.Name
		vethCount := 0
		var nonVeth []string
		for _, p := range nic.BridgePorts {
			if strings.HasPrefix(p, "veth") {
				vethCount++
			} else {
				nonVeth = append(nonVeth, p)
			}
		}
		ip4 := firstNonLoopbackIPv4(nic.Addrs)
		sub := fmt.Sprintf("Linux Bridge · %d 端口", len(nic.BridgePorts))
		if ip4 != "" {
			sub = ip4 + " · " + sub
		}
		upsertNode(TopoNode{
			ID:    brID,
			Label: nic.Name,
			Sub:   sub,
			Kind:  "linux_bridge",
			Layer: 2,
			State: nic.State,
			IP:    ip4,
			MAC:   nic.MAC,
			MTU:   nic.MTU,
			Meta: map[string]string{
				"网桥名称":    nic.Name,
				"成员端口数":   strconv.Itoa(len(nic.BridgePorts)),
				"veth 数量": strconv.Itoa(vethCount),
			},
		}, "full")

		if vethCount > 0 {
			wlID := "wl:" + nic.Name + ":veth"
			upsertNode(TopoNode{
				ID:    wlID,
				Label: fmt.Sprintf("容器 veth 组 (%d)", vethCount),
				Sub:   nic.Name + " 容器接入",
				Kind:  "workload",
				Layer: 3,
				State: "up",
				Meta: map[string]string{
					"所属网桥":    nic.Name,
					"veth 数量": strconv.Itoa(vethCount),
				},
			}, "full")
			addEdge(brID, wlID, "bridge", fmt.Sprintf("%d veth", vethCount), "ok", "full")
		}
		for _, p := range nonVeth {
			if knownNICNodes[p] {
				addEdge("nic:"+p, brID, "bridge", "桥接成员", ifaceByName[p].State, "full")
			} else {
				wlID := "wl:" + nic.Name + ":" + p
				upsertNode(TopoNode{
					ID:    wlID,
					Label: p,
					Sub:   "Bridge 接入端 (" + nic.Name + ")",
					Kind:  "workload",
					Layer: 3,
					State: "up",
					Meta:  map[string]string{"所属网桥": nic.Name, "端口": p},
				}, "full")
				addEdge(brID, wlID, "bridge", "", "ok", "full")
			}
		}
	}

	// L4 Cluster Multi-Plane (/etc/hosts + local IPv4 subnets + Ping/SSH probes).
	probeByIP := map[string]Row{}
	nodeProbeStatus := map[string]string{}
	for _, r := range in.Probes {
		if ip := r["IP 地址"]; ip != "" {
			probeByIP[ip] = r
		}
		if name := r["节点名称"]; name != "" && r["综合状态"] != "" {
			nodeProbeStatus[name] = r["综合状态"]
		}
	}
	for _, h := range in.Hosts {
		if row, ok := probeByIP[h.IP]; ok && row["综合状态"] != "" {
			nodeProbeStatus[h.Name] = row["综合状态"]
		}
	}

	matchSubnet := func(ip net.IP) (localSubnet, bool) {
		var best localSubnet
		bestOnes := -1
		for _, sub := range subnets {
			if sub.Net.Contains(ip) && sub.Ones > bestOnes {
				best = sub
				bestOnes = sub.Ones
			}
		}
		return best, bestOnes >= 0
	}

	localAliasBySubnet := map[string][]string{}
	remoteHosts := []HostNode{}
	for _, h := range in.Hosts {
		if localIface := localIPs[h.IP]; localIface != "" {
			if ip := net.ParseIP(h.IP); ip != nil {
				if sub, ok := matchSubnet(ip); ok {
					localAliasBySubnet[sub.CIDR] = append(localAliasBySubnet[sub.CIDR], h.Name+" ("+h.IP+")")
				}
			}
			continue
		}
		remoteHosts = append(remoteHosts, h)
	}

	ensureClusterIfaceNode := func(ifaceName string) string {
		if _, ok := nodeMap["ovs:"+ifaceName]; ok {
			upsertNode(*nodeMap["ovs:"+ifaceName], "cluster")
			return "ovs:" + ifaceName
		}
		if _, ok := nodeMap["br:"+ifaceName]; ok {
			upsertNode(*nodeMap["br:"+ifaceName], "cluster")
			return "br:" + ifaceName
		}
		id := "nic:" + ifaceName
		if _, ok := nodeMap[id]; ok {
			upsertNode(*nodeMap[id], "cluster")
			return id
		}
		nic, hasNic := ifaceByName[ifaceName]
		ip4 := firstNonLoopbackIPv4(nic.Addrs)
		state := nic.State
		if state == "" {
			state = "unknown"
		}
		kind := "physical"
		if nic.PhysFN != "" {
			kind = "vf"
		} else if nic.IsBridge {
			kind = "linux_bridge"
		}
		label := ifaceName
		if !hasNic && ifaceName == "" {
			label = "默认出口"
			id = "nic:default-gw"
		}
		upsertNode(TopoNode{
			ID:    id,
			Label: label,
			Sub:   ip4,
			Kind:  kind,
			Layer: 0,
			State: state,
			IP:    ip4,
			MAC:   nic.MAC,
			MTU:   nic.MTU,
			Meta:  map[string]string{"出口接口": label},
		}, "cluster")
		return id
	}

	peerStateFromRow := func(row Row) (state, sub string, meta map[string]string) {
		meta = map[string]string{}
		if len(row) == 0 {
			return "unknown", "未探测", meta
		}
		switch row["综合状态"] {
		case "正常":
			state = "ok"
		case "异常":
			state = "bad"
		case "警告", "采集受限":
			state = "warn"
		default:
			state = "unknown"
		}
		meta["Ping 状态"] = row["Ping 状态"]
		meta["丢包 / 延迟"] = row["丢包 / 延迟"]
		meta["SSH (22)"] = row["SSH (22)"]
		meta["综合状态"] = row["综合状态"]
		parts := []string{}
		if v := row["丢包 / 延迟"]; v != "" {
			parts = append(parts, v)
		}
		if v := row["SSH (22)"]; v != "" {
			parts = append(parts, "SSH "+v)
		}
		return state, strings.Join(parts, " · "), meta
	}

	for _, h := range remoteHosts {
		ip := net.ParseIP(h.IP)
		if ip == nil {
			continue
		}
		peerID := "peer:" + h.IP
		row := probeByIP[h.IP]
		pState, pSub, pMeta := peerStateFromRow(row)
		pMeta["主机别名"] = h.Name
		pMeta["IP 地址"] = h.IP
		if pSub != "" {
			pSub = h.IP + " · " + pSub
		} else {
			pSub = h.IP
		}

		sub, matched := matchSubnet(ip)
		subID := "sub:routed"
		edgeLabel := row["丢包 / 延迟"]
		if matched {
			pMeta["所属平面"] = sub.CIDR + " (" + sub.Iface + ")"
			subID = "sub:" + sub.CIDR
			exitID := ensureClusterIfaceNode(sub.Iface)
			subMeta := map[string]string{
				"子网平面":  sub.CIDR,
				"本机出口":  sub.Iface,
				"本机 IP": sub.LocalIP,
			}
			if aliases := localAliasBySubnet[sub.CIDR]; len(aliases) > 0 {
				subMeta["本机平面标识"] = strings.Join(aliases, ", ")
			}
			upsertNode(TopoNode{
				ID:    subID,
				Label: sub.CIDR,
				Sub:   "本机 " + sub.LocalIP + " (" + sub.Iface + ")",
				Kind:  "subnet",
				Layer: 2,
				State: ifaceByName[sub.Iface].State,
				Meta:  subMeta,
			}, "cluster")
			addEdge(exitID, subID, "cluster", sub.LocalIP, ifaceByName[sub.Iface].State, "cluster")
			addEdge(subID, peerID, "cluster", edgeLabel, pState, "cluster")
			if !vxlanPeerConnected[peerID] {
				addEdge(exitID, peerID, "cluster", edgeLabel, pState, "full")
			}
		} else {
			dev := in.DefaultDev
			exitID := ensureClusterIfaceNode(dev)
			gwLabel := "默认路由转发"
			if in.DefaultGW != "" {
				gwLabel = "网关 " + in.DefaultGW
			}
			pMeta["所属平面"] = "跨网段路由 (" + gwLabel + ")"
			upsertNode(TopoNode{
				ID:    subID,
				Label: "跨网段路由平面",
				Sub:   gwLabel,
				Kind:  "subnet",
				Layer: 2,
				State: "up",
				Meta: map[string]string{
					"默认网关": in.DefaultGW,
					"出口接口": dev,
				},
			}, "cluster")
			addEdge(exitID, subID, "cluster", in.DefaultGW, "up", "cluster")
			addEdge(subID, peerID, "cluster", edgeLabel, pState, "cluster")
			if !vxlanPeerConnected[peerID] {
				addEdge(exitID, peerID, "cluster", edgeLabel, pState, "full")
			}
		}

		pNode := upsertNode(TopoNode{
			ID:    peerID,
			Label: h.Name,
			Sub:   pSub,
			Kind:  "peer",
			Layer: 4,
			State: pState,
			IP:    h.IP,
			Meta:  pMeta,
		}, "full", "cluster")
		// Hostname & live probe metrics take precedence over placeholder VXLAN peer labels.
		if h.Name != "" {
			pNode.Label = h.Name
		}
		if pSub != "" {
			pNode.Sub = pSub
		}
		if pState != "unknown" {
			pNode.State = pState
		}
	}

	// If no remote /etc/hosts peers exist, still populate local non-bridge subnets for the cluster view.
	if len(remoteHosts) == 0 {
		for _, sub := range subnets {
			nic := ifaceByName[sub.Iface]
			if nic.IsBridge && !ovsBridgeNames[nic.Name] {
				continue
			}
			exitID := ensureClusterIfaceNode(sub.Iface)
			subID := "sub:" + sub.CIDR
			upsertNode(TopoNode{
				ID:    subID,
				Label: sub.CIDR,
				Sub:   "本机 " + sub.LocalIP + " (" + sub.Iface + ")",
				Kind:  "subnet",
				Layer: 2,
				State: nic.State,
				Meta: map[string]string{
					"子网平面":  sub.CIDR,
					"本机出口":  sub.Iface,
					"本机 IP": sub.LocalIP,
				},
			}, "cluster")
			addEdge(exitID, subID, "cluster", sub.LocalIP, nic.State, "cluster")
		}
	}

	// Virtual Gateway (e.g. NETFILTER-GATEWAY) & External Network Ingress Topology.
	type lanCtrlFallback struct {
		vfioID  string
		vgwID   string
		ctrlID  string
		fullLbl string
		cluLbl  string
		state   string
	}
	var pendingLANFallbacks []lanCtrlFallback

	var ingressGWs []VMInfo
	for _, vm := range in.VMs {
		if vm.IsIngressGateway {
			ingressGWs = append(ingressGWs, vm)
		}
	}
	if len(ingressGWs) > 0 {
		var primaryGW *GatewayDetails
		totalDNAT := 0
		hasMasq := false
		for _, vm := range ingressGWs {
			if vm.Gateway != nil && vm.Gateway.Collected {
				if primaryGW == nil && vm.Gateway.WANCIDR != "" {
					primaryGW = vm.Gateway
				}
				for _, r := range vm.Gateway.NATRules {
					if r.Action == "DNAT" {
						totalDNAT++
					}
					if r.Action == "MASQUERADE" {
						hasMasq = true
					}
				}
			}
		}

		inLabel := "外部网络入口"
		inSub := "经虚拟网关转发至控制节点"
		inIP := ""
		inMeta := map[string]string{
			"入口说明": "外部流量通过 PCI 直通物理网卡进入虚拟网关，再转发至控制节点",
		}
		if primaryGW != nil && primaryGW.WANCIDR != "" {
			inLabel = "内网/外部入口 (WAN)"
			inIP = primaryGW.WANIP
			inSub = "WAN " + primaryGW.WANCIDR
			if primaryGW.WANGateway != "" {
				inSub += " · 上联 " + primaryGW.WANGateway
			}
			inMeta["WAN IP"] = primaryGW.WANCIDR
			if primaryGW.WANGateway != "" {
				inMeta["上联默认网关"] = primaryGW.WANGateway
			}
			if primaryGW.WANHostPCI != "" {
				inMeta["直通入口网卡"] = primaryGW.WANHostPCI
			}
			if totalDNAT > 0 {
				inMeta["DNAT 规则数"] = fmt.Sprintf("%d 条入向端口转发", totalDNAT)
			}
			if hasMasq {
				inMeta["出向 SNAT"] = "MASQUERADE (-o wan)"
			}
		}
		upsertNode(TopoNode{
			ID:    "ingress:wan",
			Label: inLabel,
			Sub:   inSub,
			Kind:  "ingress",
			Layer: -1,
			State: "up",
			IP:    inIP,
			Meta:  inMeta,
		}, "full", "cluster")

		for _, vm := range ingressGWs {
			gw := vm.Gateway
			hasGW := gw != nil && gw.Collected

			vgwID := "vgw:" + vm.Name
			vgwState := "bad"
			if strings.EqualFold(vm.State, "running") {
				vgwState = "up"
				if strings.HasPrefix(vm.SSHStatus, "正常") || strings.HasPrefix(vm.SSHStatus, "端口开放") {
					vgwState = "ok"
				} else if vm.SSHStatus != "" {
					vgwState = "warn"
				}
			}
			primaryIP := ""
			if len(vm.ControlIPs) > 0 {
				primaryIP = vm.ControlIPs[0]
			} else if hasGW && gw.CTRLIP != "" {
				primaryIP = gw.CTRLIP
			}
			nodeIP := primaryIP
			subParts := []string{}
			if hasGW && gw.WANIP != "" {
				nodeIP = gw.WANIP
				subParts = append(subParts, "WAN "+gw.WANIP)
				if gw.LANIP != "" {
					subParts = append(subParts, "LAN "+gw.LANIP)
				}
			} else if primaryIP != "" {
				subParts = append(subParts, primaryIP)
			}
			if vm.SSHPort > 0 && vm.SSHStatus != "" {
				subParts = append(subParts, fmt.Sprintf("SSH:%d %s", vm.SSHPort, strings.SplitN(vm.SSHStatus, "（", 2)[0]))
			} else if vm.State != "" {
				subParts = append(subParts, vm.State)
			}
			meta := map[string]string{
				"角色":   "虚拟网关（网络入口转发至控制节点）",
				"虚机名称": vm.Name,
				"虚机状态": vm.State,
			}
			if len(vm.ControlIPs) > 0 {
				meta["控制面 IP"] = strings.Join(vm.ControlIPs, ", ")
			}
			if vm.SSHPort > 0 {
				sshTarget := primaryIP
				if sshTarget != "" {
					meta["远程连接方式"] = fmt.Sprintf("ssh -p %d %s", vm.SSHPort, sshTarget)
				} else {
					meta["远程连接方式"] = fmt.Sprintf("ssh -p %d <管理IP>", vm.SSHPort)
				}
				if vm.SSHStatus != "" {
					meta["SSH 端口检查"] = fmt.Sprintf("%d -> %s", vm.SSHPort, vm.SSHStatus)
				}
				if vm.SSHBanner != "" {
					meta["SSH Banner"] = vm.SSHBanner
				}
			}
			if len(vm.PCIHostdevs) > 0 {
				meta["PCI 直通网卡"] = strings.Join(vm.PCIHostdevs, ", ")
			}
			if len(vm.BridgeNICs) > 0 {
				ctrlPairs := make([]string, 0, len(vm.BridgeNICs))
				for _, bnic := range vm.BridgeNICs {
					ctrlPairs = append(ctrlPairs, fmt.Sprintf("%s -> %s (%s)", bnic.TargetDev, bnic.Bridge, bnic.MAC))
				}
				meta["控制面桥接接口"] = strings.Join(ctrlPairs, "; ")
			}
			if in.DefaultDev != "" {
				fwdTarget := in.DefaultDev
				if lip := firstNonLoopbackIPv4(ifaceByName[in.DefaultDev].Addrs); lip != "" {
					fwdTarget += " (" + lip + ")"
				}
				if in.DefaultGW != "" {
					fwdTarget += " / 网关 " + in.DefaultGW
				}
				meta["转发目标控制节点"] = fwdTarget
			}

			ctrlDNATCount := 0
			dnatCount := 0
			if hasGW {
				if gw.WANCIDR != "" {
					wanVal := "wan · " + gw.WANCIDR
					if gw.WANHostPCI != "" {
						wanVal += " (直通 " + gw.WANHostPCI + ")"
					}
					meta["WAN 接口 (入口)"] = wanVal
				}
				if gw.LANCIDR != "" {
					lanVal := "lan · " + gw.LANCIDR
					if gw.LANHostPCI != "" {
						lanVal += " (直通 " + gw.LANHostPCI + ")"
					}
					meta["LAN 接口 (转发)"] = lanVal
				}
				if gw.CTRLCIDR != "" {
					meta["CTRL 接口 (管理)"] = "ctrl · " + gw.CTRLCIDR
				}
				if gw.WANGateway != "" {
					meta["上联默认网关"] = gw.WANGateway
				}
				var lanDests []string
				for _, rt := range gw.Routes {
					if rt.Dev == "lan" && rt.Via != "" {
						lanDests = append(lanDests, rt.Dest)
					}
				}
				if gw.LANNextHop != "" {
					routeText := "经 " + gw.LANNextHop
					if len(lanDests) > 0 {
						routeText += " -> " + strings.Join(lanDests, ", ")
					}
					meta["LAN 静态路由"] = routeText
				}

				var ctrlPorts []string
				tenantByNode := map[string]int{}
				var outbound []string
				for _, r := range gw.NATRules {
					rule := r
					tgtIP := rule.Target
					tgtPortStr := ""
					if colon := strings.LastIndexByte(tgtIP, ':'); colon > 0 {
						tgtPortStr = tgtIP[colon+1:]
						tgtIP = tgtIP[:colon]
					}
					if tgtPortStr == "" {
						tgtPortStr = rule.DstPort
					}
					tgtPort, _ := strconv.Atoi(tgtPortStr)

					switch rule.Category {
					case "控制节点管理", "LAN 回环":
						if tgtIP != "" && localIPs[tgtIP] != "" {
							portsMap := in.ListenTCP
							if strings.EqualFold(rule.Proto, "udp") {
								portsMap = in.ListenUDP
							}
							if len(portsMap) > 0 && tgtPort > 0 {
								if portsMap[tgtPort] {
									rule.TargetStatus = "本机监听正常"
								} else {
									rule.TargetStatus = "本机端口未监听"
									topo.Summary["dnat_unlistening"]++
								}
							} else {
								rule.TargetStatus = "本机正常"
							}
						} else {
							rule.TargetStatus = "已映射"
						}
					case "租户/业务代理":
						if rule.Node != "" {
							if st := nodeProbeStatus[rule.Node]; st != "" {
								switch st {
								case "正常":
									rule.TargetStatus = "正常"
								case "异常":
									rule.TargetStatus = "节点不可达"
								case "警告", "采集受限":
									rule.TargetStatus = "节点告警"
								default:
									rule.TargetStatus = st
								}
							} else if rule.Node == "control_services" {
								rule.TargetStatus = "控制服务平面"
							} else {
								rule.TargetStatus = "未探测"
							}
						}
					case "出向 NAT":
						rule.TargetStatus = "出向策略"
					}
					if rule.TargetStatus == "节点不可达" {
						topo.Summary["dnat_unreachable"]++
					}

					topo.GatewayNAT = append(topo.GatewayNAT, rule)
					topo.Summary["nat_rules"]++
					if rule.Action == "DNAT" {
						dnatCount++
						topo.Summary["dnat_rules"]++
					}
					switch rule.Category {
					case "控制节点管理":
						ctrlDNATCount++
						if rule.DstPort != "" {
							ctrlPorts = append(ctrlPorts, rule.DstPort)
						}
					case "租户/业务代理":
						key := rule.Node
						if key == "" {
							key = rule.Target
						}
						tenantByNode[key]++
					case "出向 NAT":
						if rule.Action == "MASQUERADE" && rule.OutIface != "" {
							outbound = append(outbound, "MASQUERADE (-o "+rule.OutIface+")")
						} else if rule.Target != "" {
							outbound = append(outbound, rule.Action+" -> "+rule.Target)
						}
					}
				}
				if len(ctrlPorts) > 0 {
					preview := ctrlPorts
					suffix := ""
					if len(preview) > 16 {
						preview = preview[:16]
						suffix = " 等"
					}
					meta["控制节点 DNAT 端口"] = fmt.Sprintf("%d 条 (%s%s)", ctrlDNATCount, strings.Join(preview, ", "), suffix)
				}
				if len(tenantByNode) > 0 {
					nodes := make([]string, 0, len(tenantByNode))
					for k := range tenantByNode {
						nodes = append(nodes, k)
					}
					sort.Strings(nodes)
					parts := make([]string, 0, len(nodes))
					for _, k := range nodes {
						parts = append(parts, fmt.Sprintf("%s(%d条)", k, tenantByNode[k]))
					}
					meta["业务/租户代理 DNAT"] = strings.Join(parts, ", ")
				}
				if len(outbound) > 0 {
					meta["出向 NAT 规则"] = strings.Join(outbound, "; ")
				}
			}

			upsertNode(TopoNode{
				ID:    vgwID,
				Label: vm.Name,
				Sub:   strings.Join(subParts, " · "),
				Kind:  "vgateway",
				Layer: 1,
				State: vgwState,
				IP:    nodeIP,
				Meta:  meta,
			}, "full", "ovs", "cluster")

			// Cluster view connects ingress -> vgateway directly.
			inLbl := "外部接入"
			if hasGW && gw.WANCIDR != "" {
				inLbl = "WAN " + gw.WANCIDR
			} else if len(vm.PCIHostdevs) > 0 {
				inLbl = fmt.Sprintf("%d×PCI 直通入口", len(vm.PCIHostdevs))
			}
			addEdge("ingress:wan", vgwID, "ingress", inLbl, vgwState, "cluster")

			ctrlID := ""
			if in.DefaultDev != "" {
				ctrlID = ensureClusterIfaceNode(in.DefaultDev)
			}

			// Full view: split WAN passthrough (ingress -> vfio -> vgw) and LAN passthrough (vgw -> vfio -> ctrlID) when mapped.
			lanPCIHandled := false
			if len(vm.PCIHostdevs) > 0 {
				for _, paddr := range vm.PCIHostdevs {
					pn := passthroughByPCI[paddr]
					model := pn.Model
					if model == "" {
						model = "PCI 直通物理网卡"
					}
					drv := pn.Driver
					if drv == "" {
						drv = "vfio-pci"
					}
					vfioID := "vfio:" + paddr
					isWANPCI := hasGW && gw.WANHostPCI != "" && strings.EqualFold(gw.WANHostPCI, paddr)
					isLANPCI := hasGW && gw.LANHostPCI != "" && strings.EqualFold(gw.LANHostPCI, paddr)

					vLabel := paddr
					vSub := model + " · " + drv + " 直通"
					vIP := ""
					vKind := "wan_nic"
					vMeta := map[string]string{
						"PCI 地址": paddr,
						"网卡型号":   model,
						"绑定驱动":   drv,
						"直通虚机":   vm.Name,
					}
					if isWANPCI {
						vLabel = paddr + " (wan)"
						vIP = gw.WANIP
						vSub = "wan " + gw.WANCIDR + " · " + model
						vMeta["网关接口"] = "wan (" + gw.WANCIDR + ")"
						vMeta["流向角色"] = "内网/外部总入口 (WAN)"
					} else if isLANPCI {
						vKind = "lan_nic"
						vLabel = paddr + " (lan)"
						vIP = gw.LANIP
						vSub = "lan " + gw.LANCIDR + " · " + model
						vMeta["网关接口"] = "lan (" + gw.LANCIDR + ")"
						vMeta["流向角色"] = "内网数据转发 (LAN)"
						if gw.LANNextHop != "" {
							vMeta["转发下一跳"] = gw.LANNextHop
						}
					}
					upsertNode(TopoNode{
						ID:    vfioID,
						Label: vLabel,
						Sub:   vSub,
						Kind:  vKind,
						Layer: 0,
						State: "up",
						IP:    vIP,
						Meta:  vMeta,
					}, "full")

					if isLANPCI {
						lanPCIHandled = true
						addEdge(vgwID, vfioID, "ingress", "lan 出向直通", vgwState, "full")
						if ctrlID != "" {
							lanEdgeLbl := "LAN 数据转发"
							if dnatCount > 0 && gw.LANNextHop != "" {
								lanEdgeLbl = fmt.Sprintf("DNAT %d条 · 经 %s", dnatCount, gw.LANNextHop)
							} else if gw.LANNextHop != "" {
								lanEdgeLbl = "经 " + gw.LANNextHop + " 转发"
							}
							cluLbl := "入口转发"
							if hasGW && gw.LANIP != "" && dnatCount > 0 {
								cluLbl = fmt.Sprintf("LAN %s · DNAT %d条", gw.LANIP, dnatCount)
							} else if in.DefaultGW != "" {
								cluLbl = "经 " + in.DefaultGW + " 转发"
							}
							pendingLANFallbacks = append(pendingLANFallbacks, lanCtrlFallback{
								vfioID:  vfioID,
								vgwID:   vgwID,
								ctrlID:  ctrlID,
								fullLbl: lanEdgeLbl,
								cluLbl:  cluLbl,
								state:   vgwState,
							})
						}
					} else if isWANPCI {
						inEdgeLbl := "外部入口"
						if gw.WANCIDR != "" {
							inEdgeLbl = "WAN " + gw.WANCIDR
						}
						addEdge("ingress:wan", vfioID, "ingress", inEdgeLbl, "up", "full")
						addEdge(vfioID, vgwID, "ingress", "wan 入向直通", vgwState, "full")
					} else {
						addEdge("ingress:wan", vfioID, "ingress", "外部入口", "up", "full")
						addEdge(vfioID, vgwID, "ingress", "PCI 直通", vgwState, "full")
					}
				}
			} else {
				addEdge("ingress:wan", vgwID, "ingress", "外部入口", vgwState, "full")
			}

			// Gateway control-plane bridge links & forwarding to control node.
			for _, bnic := range vm.BridgeNICs {
				if bnic.Bridge == "" {
					continue
				}
				brNodeID := "ovs:" + bnic.Bridge
				if _, ok := nodeMap[brNodeID]; !ok {
					brNicID := "br:" + bnic.Bridge
					if _, ok2 := nodeMap[brNicID]; ok2 {
						brNodeID = brNicID
					}
				}
				if _, ok := nodeMap[brNodeID]; ok {
					edgeLbl := bnic.TargetDev
					if primaryIP != "" {
						edgeLbl += " (" + primaryIP + ")"
					}
					addEdge(vgwID, brNodeID, "ingress", edgeLbl, vgwState, "full", "ovs")

					// In cluster view, expose gateway control-plane subnet if bridge holds an IP.
					if iface, okIf := ifaceByName[bnic.Bridge]; okIf {
						brIP := firstNonLoopbackIPv4(iface.Addrs)
						subSt := iface.State
						if (subSt == "" || subSt == "unknown") && brIP != "" {
							subSt = "up"
						}
						for _, sub := range subnets {
							if sub.Iface == bnic.Bridge {
								upsertNode(*nodeMap[brNodeID], "cluster")
								subID := "sub:" + sub.CIDR
								upsertNode(TopoNode{
									ID:    subID,
									Label: sub.CIDR,
									Sub:   "网关控制面 · " + brIP + " (" + bnic.Bridge + ")",
									Kind:  "subnet",
									Layer: 2,
									State: subSt,
									Meta: map[string]string{
										"子网平面":  sub.CIDR,
										"控制节点口": bnic.Bridge + " (" + brIP + ")",
										"虚拟网关口": bnic.TargetDev + " (" + primaryIP + ")",
									},
								}, "cluster")
								cLbl := "控制面"
								if primaryIP != "" {
									cLbl = fmt.Sprintf("CTRL SSH:%d %s", vm.SSHPort, primaryIP)
								}
								addEdge(vgwID, brNodeID, "ingress", cLbl, vgwState, "cluster")
								addEdge(brNodeID, subID, "cluster", sub.LocalIP, subSt, "cluster")
							}
						}
					}
				}
			}

			if ctrlID != "" && !lanPCIHandled {
				fwdLbl := "入口转发"
				if hasGW && gw.LANIP != "" && dnatCount > 0 {
					fwdLbl = fmt.Sprintf("LAN %s · DNAT %d条", gw.LANIP, dnatCount)
				} else if in.DefaultGW != "" {
					fwdLbl = "经 " + in.DefaultGW + " 转发"
				}
				addEdge(vgwID, ctrlID, "ingress", fwdLbl, vgwState, "cluster", "full")
			}
		}
	}

	// Record local VMs & attach all non-gateway local VMs (running, paused, crashed, or bridged shut-off) to topology.
	localVMs := make([]LocalVMStatus, 0, len(in.VMs))
	for _, vm := range in.VMs {
		var bridges, tdevs, macs []string
		seenB, seenD, seenM := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for _, bnic := range vm.BridgeNICs {
			bLbl := bnic.Bridge
			if bLbl == "" {
				bLbl = bnic.DirectDev
			}
			if bLbl == "" {
				bLbl = bnic.Network
			}
			if bLbl != "" && !seenB[bLbl] {
				seenB[bLbl] = true
				bridges = append(bridges, bLbl)
			}
			if bnic.TargetDev != "" && !seenD[bnic.TargetDev] {
				seenD[bnic.TargetDev] = true
				tdevs = append(tdevs, bnic.TargetDev)
			}
			if bnic.MAC != "" && !seenM[bnic.MAC] {
				seenM[bnic.MAC] = true
				macs = append(macs, bnic.MAC)
			}
		}

		if vm.IsIngressGateway {
			localVMs = append(localVMs, LocalVMStatus{
				Name:             vm.Name,
				State:            vm.State,
				Role:             "虚拟网关 (Ingress)",
				IsIngressGateway: true,
				VCPUs:            vm.VCPUs,
				MemMiB:           vm.MemMiB,
				Disks:            append([]string(nil), vm.Disks...),
				Bridges:          bridges,
				TargetDevs:       tdevs,
				IPs:              append([]string(nil), vm.ControlIPs...),
				MACs:             macs,
				PCIHostdevs:      append([]string(nil), vm.PCIHostdevs...),
				TopoNodeID:       "vgw:" + vm.Name,
			})
			continue
		}

		stLow := strings.ToLower(vm.State)
		running := strings.Contains(stLow, "run") || strings.Contains(vm.State, "运行")
		vmState := "idle"
		stateLbl := "已关机"
		switch {
		case running:
			vmState = "up"
			stateLbl = "运行中"
		case strings.Contains(stLow, "crash"):
			vmState = "bad"
			stateLbl = "崩溃异常"
		case strings.Contains(stLow, "pause") || strings.Contains(stLow, "suspend"):
			vmState = "warn"
			stateLbl = "暂停"
		}
		if !running {
			topo.Summary["stopped_vms"]++
		}

		upName := strings.ToUpper(vm.Name)
		role := "本机 KVM 虚机"
		switch {
		case strings.Contains(upName, "PROXY"):
			role = "跨桥代理虚机"
		case strings.Contains(upName, "META") || strings.Contains(upName, "GATEWAY"):
			role = "元数据/功能网关虚机"
		}

		parentOrder := []string{}
		portsByParent := map[string][]string{}
		parentViews := map[string][]string{}
		attachNames := []string{}
		seenAttach := map[string]bool{}
		nicLines := make([]string, 0, len(vm.BridgeNICs)+len(vm.PCIHostdevs))

		addParentAttachment := func(pID, portLbl string, views ...string) {
			if pID == "" {
				return
			}
			if _, exists := portsByParent[pID]; !exists {
				parentOrder = append(parentOrder, pID)
			}
			if portLbl != "" {
				portsByParent[pID] = append(portsByParent[pID], portLbl)
			}
			parentViews[pID] = append(parentViews[pID], views...)
		}

		for _, bnic := range vm.BridgeNICs {
			srcName := bnic.Bridge
			if srcName == "" {
				srcName = bnic.DirectDev
			}
			if srcName == "" {
				srcName = bnic.Network
			}
			portLbl := bnic.TargetDev
			if portLbl == "" && bnic.DirectDev != "" {
				portLbl = "macvtap@" + bnic.DirectDev
			}
			if srcName != "" {
				nicLines = append(nicLines, fmt.Sprintf("%s -> %s (%s)", portLbl, srcName, bnic.MAC))
				if !seenAttach[srcName] {
					seenAttach[srcName] = true
					attachNames = append(attachNames, srcName)
				}
			}

			if bnic.Bridge != "" {
				ovsID := "ovs:" + bnic.Bridge
				brID := "br:" + bnic.Bridge
				if _, ok := nodeMap[ovsID]; ok {
					addParentAttachment(ovsID, portLbl, "full", "ovs")
					continue
				}
				if _, ok := nodeMap[brID]; ok {
					addParentAttachment(brID, portLbl, "full")
					continue
				}
				brSt := "up"
				brIP := ""
				if ifc, ok := ifaceByName[bnic.Bridge]; ok {
					if ifc.State != "" {
						brSt = ifc.State
					}
					brIP = firstNonLoopbackIPv4(ifc.Addrs)
				} else if !running {
					brSt = "idle"
				}
				upsertNode(TopoNode{
					ID:    brID,
					Label: bnic.Bridge,
					Sub:   "Linux 网桥",
					Kind:  "linux_bridge",
					Layer: 2,
					State: brSt,
					IP:    brIP,
					Meta:  map[string]string{"网桥": bnic.Bridge, "来源": "本机 libvirt 虚拟机引用"},
				}, "full")
				addParentAttachment(brID, portLbl, "full")
			} else if bnic.DirectDev != "" {
				nicID := "nic:" + bnic.DirectDev
				if _, ok := nodeMap[nicID]; !ok {
					nicSt := "up"
					nicIP := ""
					if ifc, ok2 := ifaceByName[bnic.DirectDev]; ok2 {
						if ifc.State != "" {
							nicSt = ifc.State
						}
						nicIP = firstNonLoopbackIPv4(ifc.Addrs)
					}
					upsertNode(TopoNode{
						ID:    nicID,
						Label: bnic.DirectDev,
						Sub:   "宿主机直连网卡",
						Kind:  "physical",
						Layer: 0,
						State: nicSt,
						IP:    nicIP,
						Meta:  map[string]string{"网卡": bnic.DirectDev},
					}, "full")
				}
				addParentAttachment(nicID, portLbl, "full")
			}
		}

		for _, pciAddr := range vm.PCIHostdevs {
			vfID := "vfio:" + pciAddr
			if _, ok := nodeMap[vfID]; ok {
				nicLines = append(nicLines, "PCI直通 -> "+pciAddr)
				addParentAttachment(vfID, pciAddr, "full")
				if !seenAttach[pciAddr] {
					seenAttach[pciAddr] = true
					attachNames = append(attachNames, pciAddr)
				}
			}
		}

		topoNodeID := ""
		if len(parentOrder) > 0 {
			vmIP := ""
			if len(vm.ControlIPs) > 0 {
				vmIP = vm.ControlIPs[0]
			}
			firstMAC := ""
			if len(macs) > 0 {
				firstMAC = macs[0]
			}
			vmMeta := map[string]string{
				"虚机名称": vm.Name,
				"虚机状态": vm.State,
				"功能角色": role,
			}
			if vm.VCPUs > 0 || vm.MemMiB > 0 {
				vmMeta["计算规格"] = fmt.Sprintf("%d vCPU · %.1f GiB", vm.VCPUs, float64(vm.MemMiB)/1024.0)
			}
			if len(nicLines) > 0 {
				vmMeta["桥接/直连端口"] = strings.Join(nicLines, "; ")
			}
			if len(vm.ControlIPs) > 0 {
				vmMeta["ARP / 分配 IP"] = strings.Join(vm.ControlIPs, ", ")
			}
			if len(vm.PCIHostdevs) > 0 {
				vmMeta["PCI 直通设备"] = strings.Join(vm.PCIHostdevs, ", ")
			}
			if len(vm.Disks) > 0 {
				vmMeta["虚拟磁盘镜像"] = strings.Join(vm.Disks, ", ")
			}
			if vm.LiveStats.HasLiveStats {
				vmMeta["实时负载"] = formatVMLiveSummary(vm.LiveStats)
			}

			topoNodeID = "vm:" + vm.Name
			subText := fmt.Sprintf("%s · %d 接口 (%s)", stateLbl, len(vm.BridgeNICs)+len(vm.PCIHostdevs), strings.Join(attachNames, " ↔ "))
			if vmIP != "" {
				subText = fmt.Sprintf("%s · %s · %s", stateLbl, vmIP, strings.Join(attachNames, " ↔ "))
			}

			nodeViews := []string{"full"}
			for _, pID := range parentOrder {
				for _, vw := range parentViews[pID] {
					if vw == "ovs" {
						nodeViews = append(nodeViews, "ovs")
						break
					}
				}
			}
			upsertNode(TopoNode{
				ID:    topoNodeID,
				Label: vm.Name,
				Sub:   subText,
				Kind:  "vm",
				Layer: 3,
				State: vmState,
				IP:    vmIP,
				MAC:   firstMAC,
				Meta:  vmMeta,
			}, nodeViews...)
			for _, pID := range parentOrder {
				edgeViews := parentViews[pID]
				if len(edgeViews) == 0 {
					edgeViews = []string{"full"}
				}
				addEdge(pID, topoNodeID, "vm_port", strings.Join(portsByParent[pID], ", "), vmState, edgeViews...)
			}
		}

		localVMs = append(localVMs, LocalVMStatus{
			Name:         vm.Name,
			State:        vm.State,
			Role:         role,
			VCPUs:        vm.VCPUs,
			MemMiB:       vm.MemMiB,
			Disks:        append([]string(nil), vm.Disks...),
			Bridges:      bridges,
			TargetDevs:   tdevs,
			IPs:          append([]string(nil), vm.ControlIPs...),
			MACs:         macs,
			PCIHostdevs:  append([]string(nil), vm.PCIHostdevs...),
			TopoNodeID:   topoNodeID,
			HasLiveStats: vm.LiveStats.HasLiveStats,
			MemRSSMiB:    vm.LiveStats.MemRSSMiB,
			MemUsedPct:   vm.LiveStats.MemUsedPct,
			CPUTimeSec:   vm.LiveStats.CPUTimeSec,
			CPUUtilPct:   vm.LiveStats.CPUUtilPct,
			HasCPUUtil:   vm.LiveStats.HasCPUUtil,
			NetRxBytes:   vm.LiveStats.NetRxBytes,
			NetTxBytes:   vm.LiveStats.NetTxBytes,
			NetDropPkts:  vm.LiveStats.NetDropPkts,
		})
	}
	sort.Slice(localVMs, func(i, j int) bool {
		ri := strings.Contains(strings.ToLower(localVMs[i].State), "run")
		rj := strings.Contains(strings.ToLower(localVMs[j].State), "run")
		if ri != rj {
			return ri
		}
		return localVMs[i].Name < localVMs[j].Name
	})
	topo.LocalVMs = localVMs
	topo.Summary["local_vms"] = len(localVMs)
	for _, lvm := range localVMs {
		if strings.Contains(strings.ToLower(lvm.State), "run") {
			topo.Summary["local_vms_running"]++
		}
	}

	// Populate any remaining local non-Linux-bridge functional subnets (e.g. PXE / auxiliary mgmt) in cluster view.
	for _, sub := range subnets {
		nic := ifaceByName[sub.Iface]
		if nic.IsBridge && !ovsBridgeNames[nic.Name] {
			continue
		}
		subID := "sub:" + sub.CIDR
		if _, exists := nodeMap[subID]; exists {
			continue
		}
		exitID := ensureClusterIfaceNode(sub.Iface)
		subSt := nic.State
		if subSt == "" || subSt == "unknown" {
			subSt = "up"
		}
		upsertNode(TopoNode{
			ID:    subID,
			Label: sub.CIDR,
			Sub:   "本机功能平面 · " + sub.LocalIP + " (" + sub.Iface + ")",
			Kind:  "subnet",
			Layer: 2,
			State: subSt,
			Meta: map[string]string{
				"子网平面":  sub.CIDR,
				"本机出口":  sub.Iface,
				"本机 IP": sub.LocalIP,
			},
		}, "cluster")
		addEdge(exitID, subID, "cluster", sub.LocalIP, subSt, "cluster")
	}

	// Physical / Upstream Access Switches (TOR) & Server Port Correlation.
	switchLinkedVFIO := map[string]bool{}
	switchLinkedCluster := map[string]bool{}
	for _, sw := range in.Switches {
		swCopy := sw
		correlateSwitchPorts(&swCopy, in)
		swID := "sw:" + swCopy.ID
		swState := "ok"
		if !swCopy.Reachable {
			swState = "bad"
		} else if swCopy.PowerAlert != "" || swCopy.FanAlert != "" || swCopy.TempAlert != "" {
			swState = "warn"
		}
		swLabel := swCopy.Name
		if swLabel == "" {
			swLabel = swCopy.Host
		}
		swSub := swCopy.Host
		if !swCopy.Reachable {
			swSub = swCopy.Host + " · SSH 失联"
		} else if swCopy.Model != "" {
			swSub = swCopy.Model + " · " + swCopy.Host
		}
		swMeta := map[string]string{
			"管理 IP": swCopy.Host,
			"名称":    swCopy.Name,
		}
		if swCopy.DetectedNOS != "" {
			swMeta["操作系统"] = swCopy.DetectedNOS
		}
		if swCopy.Model != "" {
			swMeta["设备型号"] = swCopy.Model
		}
		if swCopy.Version != "" {
			swMeta["软件版本"] = swCopy.Version
		}
		if swCopy.Uptime != "" {
			swMeta["运行时长"] = swCopy.Uptime
		}
		if swCopy.HasCPU {
			swMeta["CPU 负载"] = fmt.Sprintf("5s=%d%% 1m=%d%% 5m=%d%%", swCopy.CPU5s, swCopy.CPU1m, swCopy.CPU5m)
		}
		if swCopy.HasMem {
			swMeta["内存空闲"] = fmt.Sprintf("%.1f%% (%d MiB)", swCopy.MemFreePct, swCopy.MemTotalKB/1024)
		}
		if swCopy.PowerSummary != "" {
			swMeta["电源状态"] = swCopy.PowerSummary
		}
		if swCopy.FanSummary != "" {
			swMeta["风扇状态"] = swCopy.FanSummary
		}
		if swCopy.TempSummary != "" {
			swMeta["环境温度"] = swCopy.TempSummary
		}
		if len(swCopy.SVIs) > 0 {
			var sviTexts []string
			for _, svi := range swCopy.SVIs {
				if svi.IP != "" {
					sviTexts = append(sviTexts, fmt.Sprintf("%s=%s", svi.Name, svi.IP))
				}
			}
			if len(sviTexts) > 0 {
				swMeta["三层 SVI 网关"] = strings.Join(sviTexts, ", ")
			}
		}
		if !swCopy.Reachable && swCopy.Error != "" {
			swMeta["连接错误"] = swCopy.Error
		}
		if len(swCopy.HostLinks) > 0 {
			var localTexts, peerTexts []string
			for _, lnk := range swCopy.HostLinks {
				item := fmt.Sprintf("%s(%s) ↔ %s", lnk.SwitchPort, lnk.Speed, lnk.HostTargetLabel)
				if lnk.TargetType == "peer" || strings.HasPrefix(lnk.HostTargetID, "peer:") {
					peerTexts = append(peerTexts, item)
				} else {
					localTexts = append(localTexts, item)
				}
			}
			if len(localTexts) > 0 {
				swMeta["本机网口接线"] = strings.Join(localTexts, "; ")
			}
			if len(peerTexts) > 0 {
				swMeta["计算节点接线"] = strings.Join(peerTexts, "; ")
			}
		}

		swViews := []string{"full"}
		if len(swCopy.HostLinks) > 0 {
			swViews = append(swViews, "cluster")
		}
		upsertNode(TopoNode{
			ID:    swID,
			Label: swLabel,
			Sub:   swSub,
			Kind:  "switch",
			Layer: 0,
			State: swState,
			IP:    swCopy.Host,
			Meta:  swMeta,
		}, swViews...)

		for _, lnk := range swCopy.HostLinks {
			edgeLbl := lnk.SwitchPort
			if lnk.Speed != "" {
				edgeLbl += " · " + lnk.Speed
			}
			if lnk.VLANs != "" {
				vShow := lnk.VLANs
				if len(vShow) > 18 {
					vShow = strings.SplitN(vShow, ",", 2)[0] + "…"
				}
				edgeLbl += " · V" + strings.ReplaceAll(vShow, " ", "")
			}

			if lnk.TargetType == "peer" || strings.HasPrefix(lnk.HostTargetID, "peer:") {
				pidList := lnk.PeerTargetIDs
				if len(pidList) == 0 && lnk.HostTargetID != "" {
					pidList = []string{lnk.HostTargetID}
				}
				for _, pid := range pidList {
					if pNode, okP := nodeMap[pid]; okP {
						if pNode.Meta == nil {
							pNode.Meta = map[string]string{}
						}
						prev := pNode.Meta["接入交换机端口"]
						val := fmt.Sprintf("%s · %s", swLabel, edgeLbl)
						if prev != "" && !strings.Contains(prev, val) {
							pNode.Meta["接入交换机端口"] = prev + "; " + val
						} else if prev == "" {
							pNode.Meta["接入交换机端口"] = val
						}
					}
				}
				if tNode, okT := nodeMap[lnk.HostTargetID]; okT {
					if hasTopoView(tNode.Views, "full") {
						addEdge(swID, lnk.HostTargetID, "switch_link", edgeLbl, lnk.State, "full")
					}
					if hasTopoView(tNode.Views, "cluster") {
						addEdge(swID, lnk.HostTargetID, "switch_link", edgeLbl, lnk.State, "cluster")
					}
				}
				continue
			}

			if strings.HasPrefix(lnk.HostTargetID, "vfio:") {
				if _, ok := nodeMap[lnk.HostTargetID]; ok {
					addEdge(lnk.HostTargetID, swID, "switch_link", edgeLbl, lnk.State, "full")
					switchLinkedVFIO[lnk.HostTargetID] = true
					for _, fb := range pendingLANFallbacks {
						if fb.vfioID == lnk.HostTargetID {
							addEdge(fb.vgwID, swID, "switch_link", edgeLbl, lnk.State, "cluster")
							switchLinkedCluster[fb.vgwID] = true
						}
					}
				}
			} else if _, ok := nodeMap[lnk.HostTargetID]; ok {
				addEdge(swID, lnk.HostTargetID, "switch_link", edgeLbl, lnk.State, "full")
				// In cluster view, link switch to any local interface belonging to HostIfaces that already exists in cluster view.
				for _, hIf := range lnk.HostIfaces {
					cid := "nic:" + hIf
					if n, ok2 := nodeMap[cid]; ok2 && hasTopoView(n.Views, "cluster") {
						addEdge(swID, cid, "switch_link", edgeLbl, lnk.State, "cluster")
					}
				}
			}
		}
		topo.Switches = append(topo.Switches, swCopy)
	}

	// Emit fallback LAN -> control-node edges where no physical switch link bridged them.
	for _, fb := range pendingLANFallbacks {
		if !switchLinkedVFIO[fb.vfioID] {
			addEdge(fb.vfioID, fb.ctrlID, "ingress", fb.fullLbl, fb.state, "full")
		}
		if !switchLinkedCluster[fb.vgwID] {
			addEdge(fb.vgwID, fb.ctrlID, "ingress", fb.cluLbl, fb.state, "cluster")
		}
	}

	// Integrate remote compute node bridges, KVM VMs, and containers collected via SSH.
	topo.ComputeNets = in.ComputeNets
	if len(in.ComputeNets) > 0 {
		topo.Summary["compute_nodes_net"] = len(in.ComputeNets)
		computePeerIDs := map[string]bool{}
		for _, cn := range in.ComputeNets {
			if cn.Status == "已采集" {
				topo.Summary["compute_nodes_ok"]++
			}
			peerID := ""
			if _, ok := nodeMap["peer:"+cn.SSHHost]; ok {
				peerID = "peer:" + cn.SSHHost
			} else {
				for _, ip := range cn.AllIPs {
					if _, ok := nodeMap["peer:"+ip]; ok {
						peerID = "peer:" + ip
						break
					}
				}
			}
			peerState := "unknown"
			switch cn.Status {
			case "已采集":
				peerState = "up"
			case "认证受限":
				peerState = "warn"
			case "不可达":
				peerState = "bad"
			}
			if peerID == "" {
				peerID = "peer:" + cn.SSHHost
				upsertNode(TopoNode{
					ID:    peerID,
					Label: cn.NodeName,
					Sub:   cn.SSHHost,
					Kind:  "peer",
					Layer: 4,
					State: peerState,
					IP:    cn.SSHHost,
					Meta:  map[string]string{"节点名": cn.NodeName, "IP 地址": cn.SSHHost},
				}, "full", "cluster", "compute")
			} else {
				upsertNode(TopoNode{ID: peerID}, "compute")
			}
			computePeerIDs[peerID] = true

			upIfaces := 0
			for _, ifc := range cn.Ifaces {
				if ifc.State == "up" {
					upIfaces++
				}
			}
			topo.Summary["remote_ifaces"] += len(cn.Ifaces)
			topo.Summary["remote_ifaces_up"] += upIfaces

			if pNode, ok := nodeMap[peerID]; ok {
				if pNode.Meta == nil {
					pNode.Meta = map[string]string{}
				}
				pNode.Meta["SSH 登录"] = "root@" + cn.SSHHost
				stTxt := cn.Status
				if cn.Error != "" {
					stTxt += " (" + cn.Error + ")"
				}
				pNode.Meta["远端网络采集"] = stTxt
				if len(cn.Ifaces) > 0 {
					pNode.Meta["物理/宿主机网卡"] = fmt.Sprintf("%d/%d UP", upIfaces, len(cn.Ifaces))
				}
				pNode.Meta["虚拟网桥"] = fmt.Sprint(len(cn.Bridges))
				pNode.Meta["虚拟机"] = fmt.Sprint(len(cn.VMs))
				pNode.Meta["容器"] = fmt.Sprint(len(cn.Containers))
				if cn.OVSVersion != "" {
					pNode.Meta["OVS 版本"] = cn.OVSVersion
				}
			}

			topo.Summary["remote_bridges"] += len(cn.Bridges)
			topo.Summary["remote_vms"] += len(cn.VMs)
			topo.Summary["remote_containers"] += len(cn.Containers)

			nodeKey := cn.NodeName
			if nodeKey == "" {
				nodeKey = cn.SSHHost
			}
			bridgeNodeByName := map[string]string{}
			for _, br := range cn.Bridges {
				switch br.Kind {
				case "ovs_bridge":
					topo.Summary["remote_ovs_bridges"]++
				case "docker_bridge":
					topo.Summary["remote_docker_bridges"]++
				default:
					topo.Summary["remote_linux_bridges"]++
				}
				topo.Summary["remote_vxlan_tunnels"] += len(br.VXLANRemotes)

				brNodeID := "rbr:" + nodeKey + ":" + br.Name
				bridgeNodeByName[br.Name] = brNodeID
				brSubKind := "Linux网桥"
				if br.Kind == "ovs_bridge" {
					brSubKind = "OVS网桥"
				} else if br.Kind == "docker_bridge" {
					brSubKind = "Docker网桥"
				}
				subParts := []string{brSubKind}
				if br.IP != "" {
					subParts = append(subParts, br.IP)
				}
				if len(br.VXLANRemotes) > 0 {
					subParts = append(subParts, fmt.Sprintf("VXLAN x%d", len(br.VXLANRemotes)))
				}
				brState := br.State
				if brState == "" {
					brState = "up"
				}
				meta := map[string]string{
					"所属计算节点": cn.NodeName + " (" + cn.SSHHost + ")",
					"网桥类型":   brSubKind,
				}
				if br.Kind == "ovs_bridge" && br.LinkState == "down" {
					meta["本机内部口"] = "DOWN（纯二层/VXLAN 转发正常）"
				}
				if brState == "idle" {
					meta["网桥状态"] = "空闲（NO-CARRIER，当前无活跃挂载）"
				}
				if br.IP != "" {
					meta["网桥 IP"] = br.IP
				}
				if br.Driver != "" {
					meta["网络驱动"] = br.Driver
				}
				if br.FailMode != "" {
					meta["Fail Mode"] = br.FailMode
				}
				if len(br.Controllers) > 0 {
					meta["SDN 控制器"] = strings.Join(br.Controllers, "; ")
				}
				if len(br.PatchPeers) > 0 {
					meta["Patch 对端"] = strings.Join(br.PatchPeers, ", ")
				}
				if len(br.Ports) > 0 {
					meta["挂载端口"] = strings.Join(br.Ports, ", ")
				}
				if len(br.VXLANRemotes) > 0 {
					meta["VXLAN 对端"] = strings.Join(br.VXLANRemotes, ", ")
				}
				upsertNode(TopoNode{
					ID:    brNodeID,
					Label: br.Name,
					Sub:   strings.Join(subParts, " · "),
					Kind:  "remote_bridge",
					Layer: 5,
					State: brState,
					IP:    br.IP,
					Meta:  meta,
				}, "full", "cluster", "compute")
				addEdge(peerID, brNodeID, "remote_bridge", br.Driver, brState, "full", "cluster", "compute")
			}

			// Group VMs by parent bridge (cap >8 per parent to keep canvas clean)
			vmsByParent := map[string][]RemoteVMNet{}
			var vmParentOrder []string
			for _, vm := range cn.VMs {
				if strings.Contains(strings.ToLower(vm.State), "run") || strings.Contains(vm.State, "运行") {
					topo.Summary["remote_vms_running"]++
				}
				parentID := peerID
				if bid, ok := bridgeNodeByName[vm.Bridge]; ok {
					parentID = bid
				}
				if _, seen := vmsByParent[parentID]; !seen {
					vmParentOrder = append(vmParentOrder, parentID)
				}
				vmsByParent[parentID] = append(vmsByParent[parentID], vm)
			}
			for _, parentID := range vmParentOrder {
				list := vmsByParent[parentID]
				limit := len(list)
				if limit > 8 {
					limit = 6
				}
				for _, vm := range list[:limit] {
					vmID := "rvm:" + nodeKey + ":" + vm.Name
					vmSt := "down"
					if strings.Contains(strings.ToLower(vm.State), "run") || strings.Contains(vm.State, "运行") {
						vmSt = "up"
					}
					subParts := []string{"KVM 虚机"}
					if vm.IP != "" {
						subParts = append(subParts, vm.IP)
					} else if vm.TargetDev != "" {
						subParts = append(subParts, vm.TargetDev)
					}
					meta := map[string]string{
						"所属计算节点": cn.NodeName + " (" + cn.SSHHost + ")",
						"运行状态":   vm.State,
					}
					if vm.Bridge != "" {
						meta["接入网桥"] = vm.Bridge
					}
					if vm.TargetDev != "" {
						meta["宿主机端口"] = vm.TargetDev
					}
					if len(vm.PCIHostdevs) > 0 {
						meta["PCI 直通"] = strings.Join(vm.PCIHostdevs, ", ")
					}
					upsertNode(TopoNode{
						ID:    vmID,
						Label: vm.Name,
						Sub:   strings.Join(subParts, " · "),
						Kind:  "remote_vm",
						Layer: 6,
						State: vmSt,
						IP:    vm.IP,
						MAC:   vm.MAC,
						Meta:  meta,
					}, "full", "cluster", "compute")
					addEdge(parentID, vmID, "remote_vm", vm.TargetDev, vmSt, "full", "cluster", "compute")
				}
				if len(list) > 8 {
					rem := len(list) - limit
					grpID := "rvmgrp:" + nodeKey + ":" + parentID
					upsertNode(TopoNode{
						ID:    grpID,
						Label: fmt.Sprintf("其余 %d 台虚机", rem),
						Sub:   "详见下方计算节点明细表",
						Kind:  "remote_vm",
						Layer: 6,
						State: "up",
						Meta:  map[string]string{"所属计算节点": cn.NodeName, "聚合数量": fmt.Sprint(rem)},
					}, "full", "cluster", "compute")
					addEdge(parentID, grpID, "remote_vm", fmt.Sprintf("+%d 台", rem), "up", "full", "cluster", "compute")
				}
			}

			// Group containers by parent bridge (cap >8 per parent to keep canvas clean)
			ctByParent := map[string][]RemoteContainerNet{}
			var ctParentOrder []string
			for _, ct := range cn.Containers {
				ctLow := strings.ToLower(ct.State)
				if strings.Contains(ctLow, "run") || strings.Contains(ctLow, "up") {
					topo.Summary["remote_containers_running"]++
				}
				parentID := peerID
				if bid, ok := bridgeNodeByName[ct.Bridge]; ok {
					parentID = bid
				}
				if _, seen := ctByParent[parentID]; !seen {
					ctParentOrder = append(ctParentOrder, parentID)
				}
				ctByParent[parentID] = append(ctByParent[parentID], ct)
			}
			for _, parentID := range ctParentOrder {
				list := ctByParent[parentID]
				sort.SliceStable(list, func(i, j int) bool {
					ri := strings.Contains(strings.ToLower(list[i].State), "run")
					rj := strings.Contains(strings.ToLower(list[j].State), "run")
					if ri != rj {
						return ri
					}
					return list[i].Name < list[j].Name
				})
				limit := len(list)
				if limit > 8 {
					limit = 6
				}
				for _, ct := range list[:limit] {
					ctID := "rct:" + nodeKey + ":" + ct.Name
					ctSt := "down"
					if strings.Contains(strings.ToLower(ct.State), "run") || strings.Contains(strings.ToLower(ct.State), "up") {
						ctSt = "up"
					}
					subParts := []string{}
					if ct.Runtime != "" {
						subParts = append(subParts, ct.Runtime)
					} else {
						subParts = append(subParts, "容器")
					}
					if ct.IP != "" {
						subParts = append(subParts, ct.IP)
					} else if ct.NetworkMode != "" {
						subParts = append(subParts, ct.NetworkMode)
					}
					meta := map[string]string{
						"所属计算节点": cn.NodeName + " (" + cn.SSHHost + ")",
						"运行状态":   ct.State,
					}
					if ct.Image != "" {
						meta["容器镜像"] = ct.Image
					}
					if ct.NetworkMode != "" {
						meta["网络模式"] = ct.NetworkMode
					}
					if ct.Bridge != "" {
						meta["接入网桥"] = ct.Bridge
					}
					if len(ct.Networks) > 0 {
						meta["加入网络"] = strings.Join(ct.Networks, ", ")
					}
					upsertNode(TopoNode{
						ID:    ctID,
						Label: ct.Name,
						Sub:   strings.Join(subParts, " · "),
						Kind:  "remote_container",
						Layer: 6,
						State: ctSt,
						IP:    ct.IP,
						MAC:   ct.MAC,
						Meta:  meta,
					}, "full", "cluster", "compute")
					edgeLbl := ct.NetworkMode
					if ct.IP != "" {
						edgeLbl = ct.IP
					}
					addEdge(parentID, ctID, "remote_container", edgeLbl, ctSt, "full", "cluster", "compute")
				}
				if len(list) > 8 {
					rem := len(list) - limit
					grpID := "rctgrp:" + nodeKey + ":" + parentID
					upsertNode(TopoNode{
						ID:    grpID,
						Label: fmt.Sprintf("其余 %d 个容器", rem),
						Sub:   "详见下方计算节点明细表",
						Kind:  "remote_container",
						Layer: 6,
						State: "up",
						Meta:  map[string]string{"所属计算节点": cn.NodeName, "聚合数量": fmt.Sprint(rem)},
					}, "full", "cluster", "compute")
					addEdge(parentID, grpID, "remote_container", fmt.Sprintf("+%d 个", rem), "up", "full", "cluster", "compute")
				}
			}
		}

		// Bring upstream switch / subnet / control-plane connections pointing to compute peers into "compute" view
		for _, e := range edgeMap {
			if computePeerIDs[e.To] && (e.Kind == "switch_link" || e.Kind == "cluster" || e.Kind == "vxlan") {
				if !hasTopoView(e.Views, "compute") {
					e.Views = append(e.Views, "compute")
				}
				if fromNode, okF := nodeMap[e.From]; okF {
					upsertNode(TopoNode{ID: fromNode.ID}, "compute")
				}
			}
		}
	}

	// Materialize nodes and compute summary.
	for _, n := range nodeMap {
		sort.Strings(n.Views)
		topo.Nodes = append(topo.Nodes, *n)
		switch n.Kind {
		case "physical", "wan_nic", "lan_nic":
			topo.Summary["physical"]++
		case "switch":
			topo.Summary["switches"]++
		case "vgateway":
			topo.Summary["vgateways"]++
		case "vm":
			if n.State != "idle" && n.State != "down" {
				topo.Summary["net_vms"]++
			}
		case "vf", "bond", "vlan":
			topo.Summary["virtual"]++
		case "ovs_bridge":
			topo.Summary["ovs_bridges"]++
		case "linux_bridge":
			topo.Summary["linux_bridges"]++
		case "workload":
			topo.Summary["workloads"]++
		case "subnet":
			topo.Summary["planes"]++
		case "peer":
			topo.Summary["peers"]++
		}
	}
	for _, e := range edgeMap {
		sort.Strings(e.Views)
		topo.Edges = append(topo.Edges, *e)
	}

	sort.Slice(topo.Nodes, func(i, j int) bool {
		if topo.Nodes[i].Layer != topo.Nodes[j].Layer {
			return topo.Nodes[i].Layer < topo.Nodes[j].Layer
		}
		ki, kj := topoNodeOrderKey(topo.Nodes[i].Kind), topoNodeOrderKey(topo.Nodes[j].Kind)
		if ki != kj {
			return ki < kj
		}
		return topo.Nodes[i].ID < topo.Nodes[j].ID
	})
	sort.Slice(topo.Edges, func(i, j int) bool {
		if topo.Edges[i].From != topo.Edges[j].From {
			return topo.Edges[i].From < topo.Edges[j].From
		}
		if topo.Edges[i].To != topo.Edges[j].To {
			return topo.Edges[i].To < topo.Edges[j].To
		}
		return topo.Edges[i].Kind < topo.Edges[j].Kind
	})

	if len(topo.Nodes) == 0 {
		topo.State = "不适用"
		topo.Note = "未识别到可用的网络接口或虚拟交换拓扑。"
	} else {
		topo.Note = fmt.Sprintf(
			"自动识别 %d 个物理网卡、%d 个虚拟网卡（VF/Bond/VLAN）、%d 个虚拟网关入口、%d 个 OVS 网桥、%d 个 Linux 网桥、%d 个网络平面与 %d 个集群节点。",
			topo.Summary["physical"], topo.Summary["virtual"], topo.Summary["vgateways"], topo.Summary["ovs_bridges"],
			topo.Summary["linux_bridges"], topo.Summary["planes"], topo.Summary["peers"],
		)
		if topo.Summary["switches"] > 0 {
			topo.Note += fmt.Sprintf(" 已接入并关联 %d 台物理交换机。", topo.Summary["switches"])
		}
		if topo.Summary["net_vms"] > 0 {
			topo.Note += fmt.Sprintf(" 运行中网络功能虚机 %d 台", topo.Summary["net_vms"])
			if topo.Summary["stopped_vms"] > 0 {
				topo.Note += fmt.Sprintf("（另有 %d 台已关机）", topo.Summary["stopped_vms"])
			}
			topo.Note += "。"
		} else if topo.Summary["stopped_vms"] > 0 {
			topo.Note += fmt.Sprintf(" 另有 %d 台已关机备用虚机。", topo.Summary["stopped_vms"])
		}
		if topo.Summary["nat_rules"] > 0 {
			topo.Note += fmt.Sprintf(" 已分析网关 NAT 规则 %d 条（其中 DNAT 端口转发 %d 条）。", topo.Summary["nat_rules"], topo.Summary["dnat_rules"])
		}
		if topo.Summary["dnat_unreachable"] > 0 {
			topo.Note += fmt.Sprintf(" 注意：%d 条 DNAT 指向不可达计算节点。", topo.Summary["dnat_unreachable"])
		}
		if topo.Summary["dnat_unlistening"] > 0 {
			topo.Note += fmt.Sprintf(" 另有 %d 条控制面 DNAT 目标端口当前未在本机监听。", topo.Summary["dnat_unlistening"])
		}
		if topo.Summary["compute_nodes_net"] > 0 {
			topo.Note += fmt.Sprintf(" 已深入 %d 台计算节点内部，识别 %d 个虚拟网桥、%d 台虚机与 %d 个容器网络。",
				topo.Summary["compute_nodes_net"], topo.Summary["remote_bridges"], topo.Summary["remote_vms"], topo.Summary["remote_containers"])
		}
	}
	return topo
}

func networkTopologyAudit(ctx context.Context, probeRows []Row) NetTopology {
	return buildNetworkTopology(collectNetTopoInput(ctx, probeRows))
}

func topoKindLabel(kind string) string {
	switch kind {
	case "ingress":
		return "外部网络入口"
	case "wan_nic":
		return "入口直通网卡 (WAN)"
	case "lan_nic":
		return "LAN 直通网卡"
	case "switch":
		return "接入交换机 (TOR)"
	case "vgateway":
		return "虚拟网关 VM"
	case "vm":
		return "网络功能虚机"
	case "physical":
		return "物理网卡"
	case "vf":
		return "SR-IOV VF"
	case "bond":
		return "Bond 聚合口"
	case "vlan":
		return "VLAN 子接口"
	case "ovs_bridge":
		return "OVS 网桥"
	case "linux_bridge":
		return "Linux 网桥"
	case "controller":
		return "SDN 控制器"
	case "vxlan":
		return "VXLAN 隧道"
	case "workload":
		return "虚拟端口 / 容器组"
	case "subnet":
		return "网络平面 / 子网"
	case "peer":
		return "远端集群节点"
	case "remote_bridge":
		return "计算节点网桥"
	case "remote_vm":
		return "计算节点虚机"
	case "remote_container":
		return "计算节点容器"
	default:
		return kind
	}
}

func topoEdgeKindLabel(kind string) string {
	switch kind {
	case "ingress":
		return "网络入口 / 网关转发"
	case "switch_link":
		return "交换机物理接线"
	case "vm_port":
		return "虚机桥接端口"
	case "sriov":
		return "SR-IOV 虚拟化"
	case "bond":
		return "Bond 聚合"
	case "vlan":
		return "VLAN 子接口"
	case "ovs_port":
		return "OVS 端口接入"
	case "patch":
		return "OVS Patch 互连"
	case "vxlan":
		return "VXLAN 隧道"
	case "bridge":
		return "Linux Bridge 桥接"
	case "controller":
		return "SDN 控制通道"
	case "cluster":
		return "集群平面直连/可达"
	case "remote_bridge":
		return "计算节点网桥挂载"
	case "remote_vm":
		return "计算节点虚机接线"
	case "remote_container":
		return "计算节点容器网络"
	default:
		return kind
	}
}

func topoStateLabel(st string) string {
	switch st {
	case "up", "ok":
		return "正常"
	case "warn":
		return "警告"
	case "idle":
		return "空闲"
	case "down", "bad":
		return "异常"
	default:
		return "未知"
	}
}

func topoViewsLabel(views []string) string {
	names := make([]string, 0, len(views))
	for _, v := range views {
		switch v {
		case "full":
			names = append(names, "完整拓扑")
		case "ovs":
			names = append(names, "OVS 虚拟交换")
		case "cluster":
			names = append(names, "集群多平面")
		case "compute":
			names = append(names, "计算节点网络")
		default:
			names = append(names, v)
		}
	}
	return strings.Join(names, " / ")
}

func topologyExportSections(t *NetTopology) []Section {
	if t == nil || len(t.Nodes) == 0 {
		return nil
	}
	note := t.Note
	if t.OVSVersion != "" {
		if note != "" {
			note += " "
		}
		note += "OVS 版本：" + t.OVSVersion + "。"
	}
	state := t.State
	if state == "" {
		state = "已采集"
	}

	nodeSec := sec("网络结构拓扑 · 节点清单", state, note, "名称", "类型", "状态", "IP 地址", "MAC / MTU", "所属视图", "关键属性")
	labelByID := map[string]string{}
	for _, n := range t.Nodes {
		labelByID[n.ID] = n.Label
		macMTU := n.MAC
		if n.MTU != "" {
			if macMTU != "" {
				macMTU += " / MTU " + n.MTU
			} else {
				macMTU = "MTU " + n.MTU
			}
		}
		metaKeys := make([]string, 0, len(n.Meta))
		for k, v := range n.Meta {
			if v != "" {
				metaKeys = append(metaKeys, k)
			}
		}
		sort.Strings(metaKeys)
		metaParts := make([]string, 0, len(metaKeys))
		for _, k := range metaKeys {
			metaParts = append(metaParts, k+"="+n.Meta[k])
		}
		nodeSec.Rows = append(nodeSec.Rows, Row{
			"名称":        n.Label,
			"类型":        topoKindLabel(n.Kind),
			"状态":        topoStateLabel(n.State),
			"IP 地址":     n.IP,
			"MAC / MTU": macMTU,
			"所属视图":      topoViewsLabel(n.Views),
			"关键属性":      strings.Join(metaParts, "；"),
		})
	}

	edgeSec := sec("网络结构拓扑 · 链路关系", state, "包含物理/SR-IOV 绑定、OVS 去重 Patch 互连、VXLAN 隧道、SDN 控制器通道与集群多平面可达链路。", "源节点", "链路类型", "目标节点", "链路说明", "状态", "所属视图")
	for _, e := range t.Edges {
		fromName := labelByID[e.From]
		if fromName == "" {
			fromName = e.From
		}
		toName := labelByID[e.To]
		if toName == "" {
			toName = e.To
		}
		st := ""
		if e.State != "" {
			st = topoStateLabel(e.State)
		}
		edgeSec.Rows = append(edgeSec.Rows, Row{
			"源节点":  fromName,
			"链路类型": topoEdgeKindLabel(e.Kind),
			"目标节点": toName,
			"链路说明": e.Label,
			"状态":   st,
			"所属视图": topoViewsLabel(e.Views),
		})
	}
	sections := []Section{nodeSec, edgeSec}
	if len(t.GatewayNAT) > 0 {
		natSec := sec(
			"虚拟网关 NAT 端口转发规则",
			state,
			fmt.Sprintf("通过只读 SSH 采集虚拟网关 iptables -t nat -S，共识别 %d 条规则（含 DNAT / SNAT / MASQUERADE）。", len(t.GatewayNAT)),
			"分类", "虚拟网关", "链 / 动作", "协议", "入口条件 / 端口", "转发目标", "目标状态", "节点 / VNI / 代理", "服务 / 后端映射",
		)
		for _, r := range t.GatewayNAT {
			proto := strings.ToUpper(r.Proto)
			if proto == "" {
				proto = "ALL"
			}
			var inParts []string
			if r.InIface != "" {
				inParts = append(inParts, "in:"+r.InIface)
			}
			if r.OutIface != "" {
				inParts = append(inParts, "out:"+r.OutIface)
			}
			if r.Src != "" {
				inParts = append(inParts, "src:"+r.Src)
			}
			if r.Dst != "" {
				inParts = append(inParts, r.Dst)
			}
			if r.DstPort != "" {
				inParts = append(inParts, "端口 "+r.DstPort)
			}
			var nodeParts []string
			if r.Node != "" {
				nodeParts = append(nodeParts, r.Node)
			}
			if r.VNI != "" {
				nodeParts = append(nodeParts, "VNI "+r.VNI)
			}
			if r.Proxy != "" {
				nodeParts = append(nodeParts, r.Proxy)
			}
			svc := r.Service
			if r.Backend != "" {
				if svc != "" {
					svc += " · " + r.Backend
				} else {
					svc = r.Backend
				}
			}
			target := r.Target
			if target == "" && r.Action == "MASQUERADE" {
				target = "出接口地址伪装"
			}
			tState := r.TargetStatus
			if tState == "" {
				tState = "—"
			}
			natSec.Rows = append(natSec.Rows, Row{
				"分类":            r.Category,
				"虚拟网关":          r.Gateway,
				"链 / 动作":        r.Chain + " / " + r.Action,
				"协议":            proto,
				"入口条件 / 端口":     strings.Join(inParts, " "),
				"转发目标":          target,
				"目标状态":          tState,
				"节点 / VNI / 代理": strings.Join(nodeParts, " · "),
				"服务 / 后端映射":     svc,
			})
		}
		sections = append(sections, natSec)
	}
	if len(t.ComputeNets) > 0 {
		compSec := sec(
			"计算节点网络、虚拟机与容器明细",
			state,
			fmt.Sprintf("通过控制节点免密 SSH（支持 /etc/hosts 自动发现与设置中心自定义节点清单）采集 %d 台计算节点宿主机网卡、OVS/Linux/Docker 网桥、KVM 虚拟机与容器网络。", len(t.ComputeNets)),
			"计算节点", "管理 IP", "对象类型", "名称", "所属网桥 / 网络", "IP 地址", "MAC 地址", "状态", "端口 / 镜像说明",
		)
		for _, cn := range t.ComputeNets {
			for _, ifc := range cn.Ifaces {
				kindLbl := "虚拟接口"
				switch ifc.Kind {
				case "physical":
					kindLbl = "物理网卡"
				case "bond":
					kindLbl = "Bond 聚合"
				case "vlan":
					kindLbl = "VLAN 接口"
				case "tunnel":
					kindLbl = "隧道接口"
				}
				netCol := kindLbl
				if ifc.Master != "" {
					netCol += " -> " + ifc.Master
				}
				det := ""
				if ifc.MTU != "" {
					det = "MTU " + ifc.MTU
				}
				compSec.Rows = append(compSec.Rows, Row{
					"计算节点": cn.NodeName, "管理 IP": cn.SSHHost, "对象类型": "节点网卡",
					"名称": ifc.Name, "所属网桥 / 网络": netCol, "IP 地址": ifc.IP,
					"MAC 地址": ifc.MAC, "状态": strings.ToUpper(ifc.State), "端口 / 镜像说明": det,
				})
			}
			for _, br := range cn.Bridges {
				detail := strings.Join(br.Ports, ", ")
				if len(br.VXLANRemotes) > 0 {
					if detail != "" {
						detail += " · "
					}
					detail += "VXLAN: " + strings.Join(br.VXLANRemotes, ", ")
				}
				if len(br.PatchPeers) > 0 {
					if detail != "" {
						detail += " · "
					}
					detail += "Patch: " + strings.Join(br.PatchPeers, ", ")
				}
				if len(br.Controllers) > 0 {
					if detail != "" {
						detail += " · "
					}
					detail += "Controller: " + strings.Join(br.Controllers, "; ")
				}
				stLabel := br.State
				if br.Kind == "ovs_bridge" && br.State == "up" && br.LinkState == "down" {
					stLabel = "正常（二层转发）"
				} else if br.State == "idle" {
					stLabel = "空闲（无挂载）"
				}
				compSec.Rows = append(compSec.Rows, Row{
					"计算节点": cn.NodeName, "管理 IP": cn.SSHHost, "对象类型": "虚拟网桥",
					"名称": br.Name, "所属网桥 / 网络": br.Driver, "IP 地址": br.IP,
					"MAC 地址": "—", "状态": stLabel, "端口 / 镜像说明": detail,
				})
			}
			for _, vm := range cn.VMs {
				compSec.Rows = append(compSec.Rows, Row{
					"计算节点": cn.NodeName, "管理 IP": cn.SSHHost, "对象类型": "虚拟机",
					"名称": vm.Name, "所属网桥 / 网络": vm.Bridge, "IP 地址": vm.IP,
					"MAC 地址": vm.MAC, "状态": vm.State, "端口 / 镜像说明": vm.TargetDev,
				})
			}
			for _, ct := range cn.Containers {
				netDesc := ct.Bridge
				if netDesc == "" {
					netDesc = ct.NetworkMode
				}
				compSec.Rows = append(compSec.Rows, Row{
					"计算节点": cn.NodeName, "管理 IP": cn.SSHHost, "对象类型": "容器",
					"名称": ct.Name, "所属网桥 / 网络": netDesc, "IP 地址": ct.IP,
					"MAC 地址": ct.MAC, "状态": ct.State, "端口 / 镜像说明": ct.Image,
				})
			}
			if len(cn.Ifaces) == 0 && len(cn.Bridges) == 0 && len(cn.VMs) == 0 && len(cn.Containers) == 0 {
				compSec.Rows = append(compSec.Rows, Row{
					"计算节点": cn.NodeName, "管理 IP": cn.SSHHost, "对象类型": "计算节点",
					"名称": cn.NodeName, "所属网桥 / 网络": "—", "IP 地址": cn.SSHHost,
					"MAC 地址": "—", "状态": cn.Status, "端口 / 镜像说明": cn.Error,
				})
			}
		}
		sections = append(sections, compSec)
	}
	if len(t.LocalVMs) > 0 {
		lvmSec := sec(
			"本机虚拟机监控与网络关联明细",
			state,
			fmt.Sprintf("在本机通过 virsh 监控 %d 台 KVM 虚拟机（运行中 %d 台），包含 CPU/内存/磁盘规格、实时负载及网桥/网卡/PCI 直通拓扑关联。", len(t.LocalVMs), t.Summary["local_vms_running"]),
			"虚拟机名称", "角色", "状态", "vCPU / 内存", "实时负载", "IP 地址", "MAC 地址", "接入网桥 / 网卡", "宿主机端口 / 直通", "磁盘镜像",
		)
		for _, vm := range t.LocalVMs {
			spec := "—"
			if vm.VCPUs > 0 || vm.MemMiB > 0 {
				spec = fmt.Sprintf("%d vCPU · %.1f GiB", vm.VCPUs, float64(vm.MemMiB)/1024.0)
			}
			live := formatVMLiveSummary(VMLiveStats{
				HasLiveStats: vm.HasLiveStats,
				MemRSSMiB:    vm.MemRSSMiB,
				MemUsedPct:   vm.MemUsedPct,
				CPUTimeSec:   vm.CPUTimeSec,
				CPUUtilPct:   vm.CPUUtilPct,
				HasCPUUtil:   vm.HasCPUUtil,
				NetRxBytes:   vm.NetRxBytes,
				NetTxBytes:   vm.NetTxBytes,
				NetDropPkts:  vm.NetDropPkts,
			})
			attach := append([]string{}, vm.TargetDevs...)
			for _, pciAddr := range vm.PCIHostdevs {
				attach = append(attach, "PCI:"+pciAddr)
			}
			lvmSec.Rows = append(lvmSec.Rows, Row{
				"虚拟机名称":      vm.Name,
				"角色":         vm.Role,
				"状态":         vm.State,
				"vCPU / 内存":  spec,
				"实时负载":       live,
				"IP 地址":      strings.Join(vm.IPs, ", "),
				"MAC 地址":     strings.Join(vm.MACs, ", "),
				"接入网桥 / 网卡":  strings.Join(vm.Bridges, ", "),
				"宿主机端口 / 直通": strings.Join(attach, ", "),
				"磁盘镜像":       strings.Join(vm.Disks, ", "),
			})
		}
		sections = append(sections, lvmSec)
	}
	return sections
}

func appendTopologyFindings(r *Report, topo *NetTopology) {
	if r == nil || topo == nil {
		return
	}
	for _, lvm := range topo.LocalVMs {
		stLow := strings.ToLower(lvm.State)
		if strings.Contains(stLow, "crash") {
			r.add(
				"高风险",
				"虚拟化",
				lvm.Name,
				fmt.Sprintf("本机 KVM 虚拟机处于崩溃状态 (%s)", lvm.State),
				fmt.Sprintf("检查 /var/log/libvirt/qemu/%s.log 与宿主机 dmesg 排查崩溃原因", lvm.Name),
			)
		} else if strings.Contains(stLow, "pause") {
			r.add(
				"警告",
				"虚拟化",
				lvm.Name,
				fmt.Sprintf("本机 KVM 虚拟机处于暂停状态 (%s)", lvm.State),
				"确认是否为预期挂起或宿主机存储空间不足导致 QEMU 暂停",
			)
		}
	}
	if len(topo.GatewayNAT) == 0 {
		return
	}
	byNode := map[string]int{}
	total := 0
	var unlistenPorts []string
	for _, nr := range topo.GatewayNAT {
		if nr.TargetStatus == "节点不可达" {
			total++
			k := nr.Node
			if k == "" {
				k = nr.Target
			}
			byNode[k]++
		} else if nr.TargetStatus == "本机端口未监听" {
			lbl := nr.DstPort
			if nr.Service != "" {
				lbl += "(" + nr.Service + ")"
			}
			if lbl != "" {
				unlistenPorts = append(unlistenPorts, lbl)
			}
		}
	}
	if total > 0 {
		nodes := make([]string, 0, len(byNode))
		for k := range byNode {
			nodes = append(nodes, k)
		}
		sort.Strings(nodes)
		parts := make([]string, 0, len(nodes))
		for _, k := range nodes {
			parts = append(parts, fmt.Sprintf("%s: %d 条", k, byNode[k]))
		}
		r.add(
			"警告",
			"网络",
			"虚拟网关 DNAT 转发",
			fmt.Sprintf("虚拟网关存在 %d 条指向当前不可达计算节点的活跃 DNAT 端口转发规则（%s），外部访问相应端口将超时失败。", total, strings.Join(parts, ", ")),
			"请先排查目标计算节点的网络连通性与电源状态并在「网卡与集群监控」刷新探测；若节点已下线，建议清理网关中过期 NAT 规则。",
		)
	}
	if len(unlistenPorts) > 0 {
		preview := unlistenPorts
		if len(preview) > 12 {
			preview = append(preview[:12], fmt.Sprintf("等共 %d 个端口", len(unlistenPorts)))
		}
		r.add(
			"警告",
			"网络",
			"虚拟网关控制面 DNAT",
			fmt.Sprintf("虚拟网关向控制节点本机转发了 %d 个未在 LISTEN 状态的端口（%s），外部访问将连接被拒。", len(unlistenPorts), strings.Join(preview, ", ")),
			"请核查对应组件服务是否已停服或端口迁移，在「网络拓扑与网关」可筛选「端口未监听」规则定位。",
		)
	}
}

func clipRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

func hasTopoView(views []string, target string) bool {
	for _, v := range views {
		if v == target {
			return true
		}
	}
	return false
}

func renderTopologyExportSVG(t *NetTopology) string {
	return renderTopologyExportSVGMode(t, "full")
}

func renderTopologyExportSVGMode(t *NetTopology, mode string) string {
	if t == nil || len(t.Nodes) == 0 {
		return ""
	}
	if mode == "" {
		mode = "full"
	}
	nodeByID := map[string]TopoNode{}
	var vNodes []TopoNode
	for _, n := range t.Nodes {
		if hasTopoView(n.Views, mode) {
			vNodes = append(vNodes, n)
			nodeByID[n.ID] = n
		}
	}
	if len(vNodes) == 0 {
		return ""
	}
	var vEdges []TopoEdge
	for _, e := range t.Edges {
		if hasTopoView(e.Views, mode) {
			if _, ok1 := nodeByID[e.From]; ok1 {
				if _, ok2 := nodeByID[e.To]; ok2 {
					vEdges = append(vEdges, e)
				}
			}
		}
	}

	type colSpec struct {
		title string
		kinds map[string]bool
	}
	var colSpecs []colSpec
	switch mode {
	case "ovs":
		colSpecs = []colSpec{
			{"虚拟网关 / 接入网卡", map[string]bool{"vgateway": true, "physical": true, "vf": true, "bond": true, "vlan": true}},
			{"OVS 网桥", map[string]bool{"ovs_bridge": true}},
			{"网络虚机 / 端口 / 控制器", map[string]bool{"vm": true, "workload": true, "controller": true}},
			{"VXLAN / 对端节点", map[string]bool{"vxlan": true, "peer": true}},
		}
	case "cluster":
		colSpecs = []colSpec{
			{"外部网络入口", map[string]bool{"ingress": true}},
			{"虚拟网关 (入口转发)", map[string]bool{"vgateway": true}},
			{"接入交换机 (TOR)", map[string]bool{"switch": true}},
			{"本机出口与控制口", map[string]bool{"physical": true, "vf": true, "bond": true, "vlan": true, "ovs_bridge": true, "linux_bridge": true}},
			{"网络平面 / 子网", map[string]bool{"subnet": true}},
			{"远端计算节点", map[string]bool{"peer": true}},
			{"计算节点网桥 (OVS/Bridge)", map[string]bool{"remote_bridge": true}},
			{"计算节点虚机 / 容器", map[string]bool{"remote_vm": true, "remote_container": true}},
		}
	case "compute":
		colSpecs = []colSpec{
			{"接入交换机 / 控制平面", map[string]bool{"switch": true, "physical": true, "lan_nic": true, "vf": true, "bond": true, "vlan": true, "ovs_bridge": true, "linux_bridge": true, "vxlan": true, "subnet": true}},
			{"远端计算节点", map[string]bool{"peer": true}},
			{"计算节点网桥 (OVS/Bridge)", map[string]bool{"remote_bridge": true}},
			{"计算节点虚机 / 容器", map[string]bool{"remote_vm": true, "remote_container": true}},
		}
	default:
		colSpecs = []colSpec{
			{"外部网络入口", map[string]bool{"ingress": true}},
			{"入口直通网卡 (WAN)", map[string]bool{"wan_nic": true}},
			{"虚拟网关", map[string]bool{"vgateway": true}},
			{"LAN 转发直通口", map[string]bool{"lan_nic": true}},
			{"接入交换机 (TOR)", map[string]bool{"switch": true}},
			{"物理网卡", map[string]bool{"physical": true}},
			{"虚拟网卡 (VF/Bond/VLAN)", map[string]bool{"vf": true, "bond": true, "vlan": true}},
			{"虚拟交换 (OVS/Bridge)", map[string]bool{"ovs_bridge": true, "linux_bridge": true}},
			{"网络虚机 / 负载 / VXLAN", map[string]bool{"vm": true, "workload": true, "vxlan": true}},
			{"远端集群节点", map[string]bool{"peer": true}},
			{"计算节点网桥 (OVS/Bridge)", map[string]bool{"remote_bridge": true}},
			{"计算节点虚机 / 容器", map[string]bool{"remote_vm": true, "remote_container": true}},
		}
	}
	type colGroup struct {
		title string
		nodes []TopoNode
	}
	var cols []colGroup
	for _, cs := range colSpecs {
		var list []TopoNode
		for _, n := range vNodes {
			if cs.kinds[n.Kind] {
				list = append(list, n)
			}
		}
		if len(list) > 0 {
			cols = append(cols, colGroup{cs.title, list})
		}
	}
	if len(cols) == 0 {
		return ""
	}

	colOfNode := map[string]int{}
	for ci, c := range cols {
		for _, n := range c.nodes {
			colOfNode[n.ID] = ci
		}
	}
	sameColCounts := make([]int, len(cols))
	for _, e := range vEdges {
		ca, okA := colOfNode[e.From]
		cb, okB := colOfNode[e.To]
		if okA && okB && ca == cb {
			sameColCounts[ca]++
		}
	}

	const (
		nodeW    = 190
		nodeH    = 52
		rowGap   = 12
		colGap   = 76
		topY     = 42
		padRight = 32
		botPad   = 20
	)
	colX := make([]int, len(cols))
	curX := 24
	maxRows := 1
	for ci, c := range cols {
		extraLeft := 0
		if sameColCounts[ci] > 0 {
			extraLeft = sameColCounts[ci]*20 + 24
			if extraLeft > 160 {
				extraLeft = 160
			}
		}
		if ci == 0 {
			curX += extraLeft
		} else {
			curX += colGap + extraLeft
		}
		colX[ci] = curX
		curX += nodeW
		if len(c.nodes) > maxRows {
			maxRows = len(c.nodes)
		}
	}
	totalW := curX + padRight
	if totalW < 760 {
		totalW = 760
	}
	totalH := topY + maxRows*nodeH + (maxRows-1)*rowGap + botPad
	if totalH < 220 {
		totalH = 220
	}

	type nodePos struct {
		x, y, col int
		n         TopoNode
	}
	pos := map[string]nodePos{}
	for ci, c := range cols {
		colH := len(c.nodes)*nodeH + (len(c.nodes)-1)*rowGap
		avail := totalH - topY - botPad - colH
		if avail < 0 {
			avail = 0
		}
		startY := topY + avail/2
		for ri, n := range c.nodes {
			pos[n.ID] = nodePos{x: colX[ci], y: startY + ri*(nodeH+rowGap), col: ci, n: n}
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" style="max-width:100%%;height:auto;display:block;border:1px solid #cbd5e1;border-radius:8px;background:#fafbfc;margin:10px 0 18px" role="img" aria-label="网络结构拓扑图">`, totalW, totalH)

	for ci, c := range cols {
		cx := colX[ci] + nodeW/2
		if ci > 0 {
			divX := colX[ci] - colGap/2
			if sameColCounts[ci] > 0 {
				extra := sameColCounts[ci]*20 + 24
				if extra > 160 {
					extra = 160
				}
				divX = colX[ci] - extra - 16
			}
			fmt.Fprintf(&sb, `<line x1="%d" y1="12" x2="%d" y2="%d" stroke="#e2e6ec" stroke-dasharray="3 4"/>`, divX, divX, totalH-10)
		}
		fmt.Fprintf(&sb, `<text x="%d" y="23" text-anchor="middle" fill="#4f5866" font-size="12" font-weight="600">%s</text>`, cx, html.EscapeString(c.title))
	}

	sameColSeen := make([]int, len(cols))
	for _, e := range vEdges {
		a, okA := pos[e.From]
		b, okB := pos[e.To]
		if !okA || !okB {
			continue
		}
		color := "#64748b"
		dash := ""
		switch {
		case e.State == "bad":
			color = "#e11d48"
		case e.State == "warn":
			color = "#d97706"
		case e.Kind == "patch":
			color = "#4f46e5"
			dash = ` stroke-dasharray="5 3"`
		case e.Kind == "vxlan":
			color = "#9333ea"
			dash = ` stroke-dasharray="6 3"`
		case e.Kind == "controller":
			color = "#7c3aed"
			dash = ` stroke-dasharray="2 3"`
		case e.Kind == "ingress":
			color = "#ea580c"
		case e.Kind == "switch_link":
			color = "#7c3aed"
		case e.Kind == "vm_port":
			color = "#0d9488"
		case e.Kind == "sriov" || e.Kind == "bond" || e.Kind == "vlan":
			color = "#0284c7"
		case e.Kind == "cluster" && e.State == "ok":
			color = "#16a34a"
		}
		if e.Kind == "vxlan" && dash == "" {
			dash = ` stroke-dasharray="6 3"`
		}
		var dAttr string
		if a.col == b.col {
			k := sameColSeen[a.col]
			sameColSeen[a.col]++
			offset := 26 + k*18
			y1, y2 := a.y+nodeH/2, b.y+nodeH/2
			dAttr = fmt.Sprintf("M%d %d C%d %d %d %d %d %d", a.x, y1, a.x-offset, y1, a.x-offset, y2, a.x, y2)
		} else if a.col < b.col {
			x1, y1 := a.x+nodeW, a.y+nodeH/2
			x2, y2 := b.x, b.y+nodeH/2
			mx := x1 + (x2-x1)/2
			dAttr = fmt.Sprintf("M%d %d C%d %d %d %d %d %d", x1, y1, mx, y1, mx, y2, x2, y2)
		} else {
			x1, y1 := a.x, a.y+nodeH/2
			x2, y2 := b.x+nodeW, b.y+nodeH/2
			mx := x1 + (x2-x1)/2
			dAttr = fmt.Sprintf("M%d %d C%d %d %d %d %d %d", x1, y1, mx, y1, mx, y2, x2, y2)
		}
		fmt.Fprintf(&sb, `<path d="%s" fill="none" stroke="%s" stroke-width="1.5"%s/>`, dAttr, color, dash)
	}

	kindColor := func(k string) string {
		switch k {
		case "ingress":
			return "#ea580c"
		case "wan_nic":
			return "#f97316"
		case "lan_nic":
			return "#d97706"
		case "switch":
			return "#7c3aed"
		case "vgateway":
			return "#d97706"
		case "vm":
			return "#0d9488"
		case "physical":
			return "#2563eb"
		case "vf":
			return "#0891b2"
		case "bond":
			return "#0284c7"
		case "vlan":
			return "#0d9488"
		case "ovs_bridge":
			return "#4f46e5"
		case "linux_bridge":
			return "#6366f1"
		case "controller":
			return "#7c3aed"
		case "vxlan":
			return "#9333ea"
		case "subnet":
			return "#0f766e"
		case "workload":
			return "#475569"
		case "peer":
			return "#15803d"
		default:
			return "#64748b"
		}
	}
	stateColor := func(st string) string {
		switch st {
		case "ok", "up":
			return "#15803d"
		case "warn":
			return "#d97706"
		case "idle":
			return "#94a3b8"
		case "bad", "down":
			return "#be123c"
		default:
			return "#94a3b8"
		}
	}

	for _, c := range cols {
		for _, n := range c.nodes {
			p := pos[n.ID]
			stCol := stateColor(n.State)
			barCol := kindColor(n.Kind)
			if n.Kind == "peer" {
				barCol = stCol
			}
			subVal := n.Sub
			if subVal == "" {
				subVal = n.IP
			}
			if subVal == "" {
				subVal = topoKindLabel(n.Kind)
			}
			fmt.Fprintf(&sb, `<g><rect x="%d" y="%d" width="%d" height="%d" rx="8" fill="#ffffff" stroke="#cbd5e1"/><rect x="%d" y="%d" width="4" height="%d" rx="2" fill="%s"/><circle cx="%d" cy="%d" r="3.6" fill="%s"/><text x="%d" y="%d" fill="#11161d" font-size="12" font-weight="600">%s</text><text x="%d" y="%d" fill="#4f5866" font-size="11">%s</text></g>`,
				p.x, p.y, nodeW, nodeH,
				p.x+1, p.y+6, nodeH-12, barCol,
				p.x+nodeW-11, p.y+14, stCol,
				p.x+11, p.y+21, html.EscapeString(clipRunes(n.Label, 21)),
				p.x+11, p.y+39, html.EscapeString(clipRunes(subVal, 26)),
			)
		}
	}
	sb.WriteString(`</svg>`)
	return sb.String()
}
