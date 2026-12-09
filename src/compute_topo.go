package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type RemoteIfaceNet struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"` // physical | bond | vlan | tunnel | virtual
	State  string `json:"state"`
	IP     string `json:"ip,omitempty"`
	MAC    string `json:"mac,omitempty"`
	Master string `json:"master,omitempty"`
	MTU    string `json:"mtu,omitempty"`
}

type RemoteBridgeNet struct {
	Name         string   `json:"name"`
	Kind         string   `json:"kind"` // ovs_bridge | linux_bridge | docker_bridge
	State        string   `json:"state,omitempty"`
	LinkState    string   `json:"link_state,omitempty"`
	IP           string   `json:"ip,omitempty"`
	Ports        []string `json:"ports,omitempty"`
	VXLANRemotes []string `json:"vxlan_remotes,omitempty"`
	FailMode     string   `json:"fail_mode,omitempty"`
	Controllers  []string `json:"controllers,omitempty"`
	PatchPeers   []string `json:"patch_peers,omitempty"`
	Driver       string   `json:"driver,omitempty"`
}

type RemoteVMNet struct {
	Name         string        `json:"name"`
	State        string        `json:"state"`
	VCPUs        int           `json:"vcpus,omitempty"`
	MemMiB       uint64        `json:"mem_mib,omitempty"`
	Bridge       string        `json:"bridge,omitempty"`
	TargetDev    string        `json:"target_dev,omitempty"`
	IP           string        `json:"ip,omitempty"`
	MAC          string        `json:"mac,omitempty"`
	NICs         []VMBridgeNIC `json:"nics,omitempty"`
	PCIHostdevs  []string      `json:"pci_hostdevs,omitempty"`
	HasLiveStats bool          `json:"has_live_stats,omitempty"`
	MemRSSMiB    int           `json:"mem_rss_mib,omitempty"`
	MemUsedPct   float64       `json:"mem_used_pct,omitempty"`
	CPUTimeSec   float64       `json:"cpu_time_sec,omitempty"`
	CPUUtilPct   float64       `json:"cpu_util_pct,omitempty"`
	HasCPUUtil   bool          `json:"has_cpu_util,omitempty"`
	NetRxBytes   uint64        `json:"net_rx_bytes,omitempty"`
	NetTxBytes   uint64        `json:"net_tx_bytes,omitempty"`
	NetDropPkts  uint64        `json:"net_drop_pkts,omitempty"`
}

type RemoteContainerNet struct {
	ID          string   `json:"id,omitempty"`
	Name        string   `json:"name"`
	Runtime     string   `json:"runtime,omitempty"`
	State       string   `json:"state"`
	Image       string   `json:"image,omitempty"`
	NetworkMode string   `json:"network_mode,omitempty"`
	Bridge      string   `json:"bridge,omitempty"`
	IP          string   `json:"ip,omitempty"`
	MAC         string   `json:"mac,omitempty"`
	Networks    []string `json:"networks,omitempty"`
}

type ComputeNodeNetwork struct {
	NodeName   string               `json:"node_name"`
	SSHHost    string               `json:"ssh_host"`
	AllIPs     []string             `json:"all_ips,omitempty"`
	Status     string               `json:"status"` // 已采集 | 认证受限 | 不可达
	Error      string               `json:"error,omitempty"`
	OVSVersion string               `json:"ovs_version,omitempty"`
	Ifaces     []RemoteIfaceNet     `json:"ifaces,omitempty"`
	Bridges    []RemoteBridgeNet    `json:"bridges,omitempty"`
	VMs        []RemoteVMNet        `json:"vms,omitempty"`
	Containers []RemoteContainerNet `json:"containers,omitempty"`
}

type computeTopoTarget struct {
	Name    string
	SSHHost string
	SSHOpts RemoteSSHOpts
	AllIPs  []string
	SkipSSH bool
	SkipErr string
}

const computeTopoScript = `
echo ===IP_LINK===
ip -o link show 2>/dev/null
echo ===IP_ADDR===
ip -o addr show 2>/dev/null
echo ===OVS===
ovs-vsctl show 2>/dev/null
echo ===LINUX_BR===
for p in /sys/class/net/*/bridge; do
  [ -e "$p" ] || continue
  d=$(dirname "$p")
  b=$(basename "$d")
  echo "BR:$b:$(ls "$d/brif" 2>/dev/null | tr '\n' ' ')"
done
echo ===ARP===
cat /proc/net/arp 2>/dev/null
cat /var/lib/libvirt/dnsmasq/*.leases 2>/dev/null
echo ===VMS===
if command -v virsh >/dev/null 2>&1; then
  virsh list --all 2>/dev/null
  virsh list --all --name 2>/dev/null | head -n 30 | while IFS= read -r vm; do
    [ -n "$vm" ] || continue
    echo "===VMXML:$vm==="
    virsh dumpxml "$vm" 2>/dev/null
  done
  echo ===VMSTATS===
  virsh domstats --cpu-total --balloon --interface 2>/dev/null
fi
echo ===DOCKER_NET===
docker network ls --no-trunc --format '{{.ID}}|{{.Name}}|{{.Driver}}' 2>/dev/null
echo ===CONTAINERS===
if command -v docker >/dev/null 2>&1; then
  ids=$(docker ps -a -q 2>/dev/null | head -n 60)
  [ -n "$ids" ] && docker inspect $ids 2>/dev/null
elif command -v crictl >/dev/null 2>&1; then
  echo "===CRICTL_PS==="
  crictl ps -a -o json 2>/dev/null
fi
`

func selectComputeTopologyTargetsWithEnv(hostsRaw, localHost string, probeRows []Row, env EnvironmentConfig) []computeTopoTarget {
	env = normalizeEnvironmentConfig(env)
	assets, sshOptsByIP := effectiveClusterNodeAssets(hostsRaw, localHost, env)
	if len(assets) == 0 {
		return nil
	}
	probeByIP := map[string]Row{}
	for _, r := range probeRows {
		if ip := strings.TrimSpace(r["IP 地址"]); ip != "" {
			probeByIP[ip] = r
		}
	}

	var targets []computeTopoTarget
	for _, nd := range assets {
		if nd.IsLocal {
			continue
		}
		sshHost := ""
		if env.ClusterPreferCIDR != "" {
			for _, ip := range nd.AllIPs {
				if matchPreferIP(ip, env.ClusterPreferCIDR) {
					sshHost = ip
					break
				}
			}
		}
		if sshHost == "" {
			sshHost = nd.IP
		}
		if sshHost == "" {
			continue
		}
		opts := sshOptsByIP[sshHost]
		if opts.User == "" && opts.Port == 0 && opts.IdentityFile == "" {
			opts = sshOptsByIP[nd.IP]
		}
		if opts.User == "" {
			opts.User = env.ClusterSSHUser
		}
		if opts.Port == 0 {
			opts.Port = env.ClusterSSHPort
		}
		if opts.IdentityFile == "" {
			opts.IdentityFile = env.ClusterSSHKeyPath
		}
		tgt := computeTopoTarget{
			Name:    nd.Name,
			SSHHost: sshHost,
			SSHOpts: opts,
			AllIPs:  append([]string(nil), nd.AllIPs...),
		}
		if row, ok := probeByIP[sshHost]; ok {
			sshSt := row["SSH (22)"]
			if strings.HasPrefix(sshSt, "不可达") || row["Ping 状态"] == "不可达" && sshSt != "端口开放" && !strings.HasPrefix(sshSt, "端口开放") {
				tgt.SkipSSH = true
				if sshSt != "" {
					tgt.SkipErr = "管理地址 " + sshHost + " " + sshSt
				} else {
					tgt.SkipErr = "管理地址 " + sshHost + " 不可达"
				}
			}
		}
		targets = append(targets, tgt)
	}
	return targets
}

func selectComputeTopologyTargets(hostsRaw, localHost string, probeRows []Row) []computeTopoTarget {
	return selectComputeTopologyTargetsWithEnv(hostsRaw, localHost, probeRows, defaultEnvironmentConfig())
}

var (
	ipLinkNameRe    = regexp.MustCompile(`^\d+:\s+([^:@]+)(?:@[^:]+)?:\s*<([^>]*)>\s*(.*)$`)
	ipLinkMACRe     = regexp.MustCompile(`link/\S+\s+([0-9a-fA-F:]{17})`)
	ipLinkMasterRe  = regexp.MustCompile(`\bmaster\s+(\S+)`)
	ipLinkStateRe   = regexp.MustCompile(`\bstate\s+(\S+)`)
	ipLinkMTURe     = regexp.MustCompile(`\bmtu\s+(\d+)`)
	physIfPrefixPRe = regexp.MustCompile(`^p\d+p\d+`)
	ipAddrLineRe    = regexp.MustCompile(`^\d+:\s+([^:\s]+)(?:@[^:\s]+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)`)
)

func isVirtualPortName(name string) bool {
	if name == "" || name == "lo" || name == "ovs-system" ||
		name == "sit0" || name == "gre0" || name == "gretap0" || name == "erspan0" || name == "ip6tnl0" {
		return true
	}
	for _, pfx := range []string{
		"veth", "vnet", "tap", "cali", "flannel", "cni",
		"vxlan_sys_", "genev_sys_", "fwbr", "fwpr", "fwln",
		"docker", "virbr", "proxy_",
	} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

func classifyRemoteIfaceKind(name string) string {
	low := strings.ToLower(name)
	if strings.Contains(name, ".") || strings.HasPrefix(low, "vlan") {
		return "vlan"
	}
	if strings.HasPrefix(low, "bond") || strings.HasPrefix(low, "team") {
		return "bond"
	}
	if strings.HasPrefix(low, "vxlan") || strings.HasPrefix(low, "tun") || strings.HasPrefix(low, "wg") || strings.HasPrefix(low, "gre") {
		return "tunnel"
	}
	if strings.HasPrefix(low, "en") || strings.HasPrefix(low, "eth") || strings.HasPrefix(low, "em") || strings.HasPrefix(low, "ib") || physIfPrefixPRe.MatchString(low) {
		return "physical"
	}
	return "virtual"
}

func parseComputeNodeNetworkSnapshot(raw string, base ComputeNodeNetwork) ComputeNodeNetwork {
	res := base
	res.Status = "已采集"
	res.Error = ""

	sections := map[string][]string{}
	vmXMLs := map[string][]string{}
	curSec := ""
	curVM := ""
	inCrictl := false
	var crictlLines []string

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===VMXML:") && strings.HasSuffix(trim, "===") {
			curVM = strings.TrimSuffix(strings.TrimPrefix(trim, "===VMXML:"), "===")
			curSec = "VMXML"
			continue
		}
		if trim == "===CRICTL_PS===" {
			inCrictl = true
			continue
		}
		if strings.HasPrefix(trim, "===") && strings.HasSuffix(trim, "===") && len(trim) > 6 {
			curSec = strings.Trim(trim, "=")
			curVM = ""
			inCrictl = false
			continue
		}
		if curSec == "VMXML" && curVM != "" {
			vmXMLs[curVM] = append(vmXMLs[curVM], line)
		} else if inCrictl {
			crictlLines = append(crictlLines, line)
		} else if curSec != "" {
			sections[curSec] = append(sections[curSec], line)
		}
	}

	ifaceState := map[string]string{}
	ifaceFlags := map[string]string{}
	ifaceMAC := map[string]string{}
	ifaceMaster := map[string]string{}
	ifaceMTU := map[string]string{}
	ifaceIP := map[string]string{}
	var ifaceNames []string

	for _, l := range sections["IP_LINK"] {
		m := ipLinkNameRe.FindStringSubmatch(strings.TrimSpace(l))
		if len(m) < 4 {
			continue
		}
		name := m[1]
		flags := "," + strings.ToUpper(m[2]) + ","
		rest := m[3]
		st := "down"
		if sm := ipLinkStateRe.FindStringSubmatch(rest); len(sm) >= 2 {
			st = normalizeOperState(sm[1])
		}
		if st == "unknown" {
			if strings.Contains(flags, ",UP,") || strings.Contains(flags, ",LOWER_UP,") {
				st = "up"
			}
		} else if st == "down" && strings.Contains(flags, ",LOWER_UP,") {
			st = "up"
		}
		if _, seen := ifaceState[name]; !seen {
			ifaceNames = append(ifaceNames, name)
		}
		ifaceState[name] = st
		ifaceFlags[name] = flags
		if mm := ipLinkMACRe.FindStringSubmatch(rest); len(mm) >= 2 {
			ifaceMAC[name] = strings.ToLower(mm[1])
		}
		if ms := ipLinkMasterRe.FindStringSubmatch(rest); len(ms) >= 2 {
			ifaceMaster[name] = ms[1]
		}
		if mt := ipLinkMTURe.FindStringSubmatch(rest); len(mt) >= 2 {
			ifaceMTU[name] = mt[1]
		}
	}

	for _, l := range sections["IP_ADDR"] {
		m := ipAddrLineRe.FindStringSubmatch(strings.TrimSpace(l))
		if len(m) < 3 {
			continue
		}
		ifName := m[1]
		cidr := m[2]
		if strings.HasPrefix(cidr, "127.") {
			continue
		}
		if ifaceIP[ifName] == "" {
			ifaceIP[ifName] = cidr
		}
	}

	bridgeIdx := map[string]int{}
	addOrMergeBridge := func(b RemoteBridgeNet) {
		if b.Name == "" {
			return
		}
		if idx, ok := bridgeIdx[b.Name]; ok {
			if res.Bridges[idx].Driver == "" && b.Driver != "" {
				res.Bridges[idx].Driver = b.Driver
			}
			if res.Bridges[idx].Kind == "linux_bridge" && b.Kind != "linux_bridge" {
				res.Bridges[idx].Kind = b.Kind
			}
			if res.Bridges[idx].IP == "" && b.IP != "" {
				res.Bridges[idx].IP = b.IP
			}
			if res.Bridges[idx].LinkState == "" && b.LinkState != "" {
				res.Bridges[idx].LinkState = b.LinkState
			}
			if res.Bridges[idx].Kind != "ovs_bridge" && res.Bridges[idx].State == "" && b.State != "" {
				res.Bridges[idx].State = b.State
			}
			if res.Bridges[idx].FailMode == "" && b.FailMode != "" {
				res.Bridges[idx].FailMode = b.FailMode
			}
			if len(res.Bridges[idx].Controllers) == 0 && len(b.Controllers) > 0 {
				res.Bridges[idx].Controllers = append(res.Bridges[idx].Controllers, b.Controllers...)
			}
			if len(res.Bridges[idx].PatchPeers) == 0 && len(b.PatchPeers) > 0 {
				res.Bridges[idx].PatchPeers = append(res.Bridges[idx].PatchPeers, b.PatchPeers...)
			}
			seenP := map[string]bool{}
			for _, p := range res.Bridges[idx].Ports {
				seenP[p] = true
			}
			for _, p := range b.Ports {
				if p != "" && !seenP[p] {
					seenP[p] = true
					res.Bridges[idx].Ports = append(res.Bridges[idx].Ports, p)
				}
			}
			return
		}
		if b.LinkState == "" {
			b.LinkState = ifaceState[b.Name]
		}
		if b.State == "" {
			if st := ifaceState[b.Name]; st != "" {
				b.State = st
			} else {
				b.State = "up"
			}
		}
		if b.IP == "" {
			b.IP = ifaceIP[b.Name]
		}
		bridgeIdx[b.Name] = len(res.Bridges)
		res.Bridges = append(res.Bridges, b)
	}

	// 1. Parse OVS bridges & ports
	ovsPortBridge := map[string]string{}
	ovsOut := strings.Join(sections["OVS"], "\n")
	if strings.TrimSpace(ovsOut) != "" {
		ovsInfo := parseOVSShow(ovsOut)
		res.OVSVersion = ovsInfo.Version
		for _, br := range ovsInfo.Bridges {
			brState := "up"
			var ctrls []string
			for _, ctrl := range br.Controllers {
				cText := "未知"
				if ctrl.Connected != nil {
					if *ctrl.Connected {
						cText = "已连接"
					} else {
						cText = "未连接"
						brState = "warn"
					}
				}
				ctrls = append(ctrls, ctrl.Target+" ("+cText+")")
			}
			rb := RemoteBridgeNet{
				Name:        br.Name,
				Kind:        "ovs_bridge",
				State:       brState,
				LinkState:   ifaceState[br.Name],
				IP:          ifaceIP[br.Name],
				FailMode:    br.FailMode,
				Controllers: ctrls,
				Driver:      "openvswitch",
			}
			seenRemote := map[string]bool{}
			seenPatch := map[string]bool{}
			for _, pt := range br.Ports {
				if pt.Type == "internal" || pt.Name == br.Name {
					if ifaceIP[pt.IfaceName] != "" && rb.IP == "" {
						rb.IP = ifaceIP[pt.IfaceName]
					}
					continue
				}
				ovsPortBridge[pt.Name] = br.Name
				rb.Ports = append(rb.Ports, pt.Name)
				if pt.Type == "vxlan" || pt.Options["remote_ip"] != "" {
					if rip := pt.Options["remote_ip"]; rip != "" && !seenRemote[rip] {
						seenRemote[rip] = true
						rb.VXLANRemotes = append(rb.VXLANRemotes, rip)
					}
				}
				if pt.Type == "patch" && pt.Options["peer"] != "" && !seenPatch[pt.Options["peer"]] {
					seenPatch[pt.Options["peer"]] = true
					rb.PatchPeers = append(rb.PatchPeers, pt.Options["peer"])
				}
			}
			addOrMergeBridge(rb)
		}
	}

	// 2. Parse Linux bridges (/sys/class/net/*/bridge)
	for _, l := range sections["LINUX_BR"] {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "BR:") {
			continue
		}
		parts := strings.SplitN(strings.TrimPrefix(l, "BR:"), ":", 2)
		if len(parts) != 2 {
			continue
		}
		brName := strings.TrimSpace(parts[0])
		ports := strings.Fields(parts[1])
		addOrMergeBridge(RemoteBridgeNet{
			Name:      brName,
			Kind:      "linux_bridge",
			State:     ifaceState[brName],
			LinkState: ifaceState[brName],
			IP:        ifaceIP[brName],
			Ports:     ports,
		})
	}
	// Supplement bridge ports from ip link master
	for dev, master := range ifaceMaster {
		if master != "" {
			if _, ok := bridgeIdx[master]; ok {
				addOrMergeBridge(RemoteBridgeNet{Name: master, Kind: "linux_bridge", Ports: []string{dev}})
			}
		}
	}

	// 3. Parse Docker networks -> map network name to bridge device name
	dockerNetToBridge := map[string]string{}
	for _, l := range sections["DOCKER_NET"] {
		parts := strings.Split(strings.TrimSpace(l), "|")
		if len(parts) < 3 {
			continue
		}
		nid, nname, ndrv := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2])
		if nname == "" || ndrv == "null" || ndrv == "host" {
			continue
		}
		if ndrv == "bridge" {
			brDev := "docker0"
			if nname != "bridge" && len(nid) >= 12 {
				brDev = "br-" + nid[:12]
			}
			dockerNetToBridge[nname] = brDev
			addOrMergeBridge(RemoteBridgeNet{
				Name:      brDev,
				Kind:      "docker_bridge",
				Driver:    "docker(" + nname + ")",
				State:     ifaceState[brDev],
				LinkState: ifaceState[brDev],
				IP:        ifaceIP[brDev],
			})
		} else if len(nid) >= 12 {
			brDev := "br-" + nid[:12]
			if _, hasBr := ifaceState[brDev]; hasBr {
				dockerNetToBridge[nname] = brDev
			}
		}
	}

	// 4. Parse ARP + dnsmasq leases for MAC -> IP correlation
	macToIP := map[string]string{}
	arpRaw := strings.Join(sections["ARP"], "\n")
	for _, a := range parseARPTable(arpRaw) {
		if a.MAC != "" && a.IP != "" && macToIP[strings.ToLower(a.MAC)] == "" {
			macToIP[strings.ToLower(a.MAC)] = a.IP
		}
	}
	for _, l := range sections["ARP"] {
		f := strings.Fields(strings.TrimSpace(l))
		// dnsmasq lease format: <expiry> <mac> <ip> <hostname> <client-id>
		if len(f) >= 4 && strings.Count(f[1], ":") == 5 && net.ParseIP(f[2]) != nil {
			mac := strings.ToLower(f[1])
			if macToIP[mac] == "" {
				macToIP[mac] = f[2]
			}
		}
	}

	// 5. Parse KVM virtual machines & their network interfaces
	vmStatsMap := parseVirshDomStats(strings.Join(sections["VMSTATS"], "\n"))
	nowSample := time.Now()
	vmsOut := strings.Join(sections["VMS"], "\n")
	if strings.TrimSpace(vmsOut) != "" {
		for _, vm := range parseVirshList(vmsOut) {
			xmlStr := strings.Join(vmXMLs[vm.Name], "\n")
			nics, hostdevs := parseVirshDomainXMLDetailed(xmlStr)
			vcpus, memMiB, _ := parseVirshDomainResources(xmlStr)
			var pciList []string
			for _, hd := range hostdevs {
				if hd.HostPCI != "" {
					pciList = append(pciList, hd.HostPCI)
				}
			}
			bridge := ""
			targetDev := ""
			mac := ""
			ip := ""
			for _, nic := range nics {
				if bridge == "" && nic.Bridge != "" {
					bridge = nic.Bridge
				}
				if targetDev == "" && nic.TargetDev != "" {
					targetDev = nic.TargetDev
				}
				if mac == "" && nic.MAC != "" {
					mac = strings.ToLower(nic.MAC)
				}
				if ip == "" && nic.MAC != "" {
					ip = macToIP[strings.ToLower(nic.MAC)]
				}
			}
			if bridge == "" && targetDev != "" {
				bridge = ifaceMaster[targetDev]
			}
			if bridge != "" {
				if _, ok := bridgeIdx[bridge]; !ok {
					addOrMergeBridge(RemoteBridgeNet{Name: bridge, Kind: "linux_bridge", State: ifaceState[bridge], IP: ifaceIP[bridge]})
				}
			}
			var live VMLiveStats
			if rawSt, ok := vmStatsMap[vm.Name]; ok && rawSt.HasLiveStats {
				scope := "remote:" + res.NodeName + ":" + vm.Name
				live = finalizeVMLiveStats(scope, vcpus, memMiB, rawSt, nowSample)
			}
			res.VMs = append(res.VMs, RemoteVMNet{
				Name:         vm.Name,
				State:        vm.State,
				VCPUs:        vcpus,
				MemMiB:       memMiB,
				Bridge:       bridge,
				TargetDev:    targetDev,
				IP:           ip,
				MAC:          mac,
				NICs:         nics,
				PCIHostdevs:  pciList,
				HasLiveStats: live.HasLiveStats,
				MemRSSMiB:    live.MemRSSMiB,
				MemUsedPct:   live.MemUsedPct,
				CPUTimeSec:   live.CPUTimeSec,
				CPUUtilPct:   live.CPUUtilPct,
				HasCPUUtil:   live.HasCPUUtil,
				NetRxBytes:   live.NetRxBytes,
				NetTxBytes:   live.NetTxBytes,
				NetDropPkts:  live.NetDropPkts,
			})
		}
	}

	// 6. Parse Docker / crictl containers & their network attachments
	cRaw := strings.TrimSpace(strings.Join(sections["CONTAINERS"], "\n"))
	if cRaw != "" && strings.HasPrefix(cRaw, "[") {
		var inspectList []struct {
			ID     string `json:"Id"`
			Name   string `json:"Name"`
			Config struct {
				Image string `json:"Image"`
			} `json:"Config"`
			State struct {
				Status string `json:"Status"`
			} `json:"State"`
			HostConfig struct {
				NetworkMode string `json:"NetworkMode"`
			} `json:"HostConfig"`
			NetworkSettings struct {
				Bridge     string `json:"Bridge"`
				IPAddress  string `json:"IPAddress"`
				MacAddress string `json:"MacAddress"`
				Networks   map[string]struct {
					NetworkID  string `json:"NetworkID"`
					IPAddress  string `json:"IPAddress"`
					MacAddress string `json:"MacAddress"`
				} `json:"Networks"`
			} `json:"NetworkSettings"`
		}
		if json.Unmarshal([]byte(cRaw), &inspectList) == nil {
			for _, item := range inspectList {
				cname := strings.TrimPrefix(strings.TrimSpace(item.Name), "/")
				if cname == "" {
					cname = item.ID
					if len(cname) > 12 {
						cname = cname[:12]
					}
				}
				cid := item.ID
				if len(cid) > 12 {
					cid = cid[:12]
				}
				ip := strings.TrimSpace(item.NetworkSettings.IPAddress)
				mac := strings.ToLower(strings.TrimSpace(item.NetworkSettings.MacAddress))
				bridge := strings.TrimSpace(item.NetworkSettings.Bridge)
				var nets []string
				for nName, ep := range item.NetworkSettings.Networks {
					nets = append(nets, nName)
					if ip == "" && ep.IPAddress != "" {
						ip = ep.IPAddress
					}
					if mac == "" && ep.MacAddress != "" {
						mac = strings.ToLower(ep.MacAddress)
					}
					if bridge == "" {
						if b, ok := dockerNetToBridge[nName]; ok {
							bridge = b
						} else if nName == "bridge" {
							bridge = "docker0"
						} else if len(ep.NetworkID) >= 12 && nName != "host" && nName != "none" {
							bridge = "br-" + ep.NetworkID[:12]
						}
					}
				}
				sort.Strings(nets)
				mode := strings.TrimSpace(item.HostConfig.NetworkMode)
				if mode == "" && len(nets) > 0 {
					mode = nets[0]
				}
				if mode == "host" || strings.HasPrefix(mode, "container:") || mode == "none" {
					bridge = ""
				}
				if bridge != "" {
					if _, ok := bridgeIdx[bridge]; !ok {
						kind := "linux_bridge"
						if strings.HasPrefix(bridge, "docker") || strings.HasPrefix(bridge, "br-") {
							kind = "docker_bridge"
						}
						addOrMergeBridge(RemoteBridgeNet{Name: bridge, Kind: kind, State: ifaceState[bridge], IP: ifaceIP[bridge]})
					}
				}
				res.Containers = append(res.Containers, RemoteContainerNet{
					ID:          cid,
					Name:        cname,
					Runtime:     "docker",
					State:       strings.TrimSpace(item.State.Status),
					Image:       strings.TrimSpace(item.Config.Image),
					NetworkMode: mode,
					Bridge:      bridge,
					IP:          ip,
					MAC:         mac,
					Networks:    nets,
				})
			}
		}
	} else if len(crictlLines) > 0 {
		if cs, ok := parseCRICtlPS([]byte(strings.Join(crictlLines, "\n"))); ok {
			for _, ct := range cs {
				rt := ct.Runtime
				if rt == "" {
					rt = "containerd"
				}
				netMode := ct.HostConfig.NetworkMode
				if netMode == "" {
					netMode = "cni"
				}
				cid := ct.ID
				if len(cid) > 12 {
					cid = cid[:12]
				}
				res.Containers = append(res.Containers, RemoteContainerNet{
					ID:          cid,
					Name:        ct.Name,
					Runtime:     rt,
					State:       ct.State.Status,
					Image:       ct.Namespace,
					NetworkMode: netMode,
				})
			}
		}
	}

	// 7. Refine non-OVS bridge states (idle vs active vs down) and collect host interfaces
	activeBridgeWorkload := map[string]bool{}
	vmDevs := map[string]bool{}
	for _, vm := range res.VMs {
		if vm.TargetDev != "" {
			vmDevs[vm.TargetDev] = true
		}
		isRun := strings.Contains(strings.ToLower(vm.State), "run") || strings.Contains(vm.State, "运行")
		if isRun && vm.Bridge != "" {
			activeBridgeWorkload[vm.Bridge] = true
		}
		for _, nic := range vm.NICs {
			if nic.TargetDev != "" {
				vmDevs[nic.TargetDev] = true
			}
			if isRun && nic.Bridge != "" {
				activeBridgeWorkload[nic.Bridge] = true
			}
		}
	}
	for _, ct := range res.Containers {
		stLow := strings.ToLower(ct.State)
		if (strings.Contains(stLow, "run") || strings.Contains(stLow, "up")) && ct.Bridge != "" {
			activeBridgeWorkload[ct.Bridge] = true
		}
	}
	for i := range res.Bridges {
		b := &res.Bridges[i]
		if b.Kind == "ovs_bridge" || b.State == "up" {
			continue
		}
		hasActivePort := activeBridgeWorkload[b.Name]
		if !hasActivePort {
			for _, p := range b.Ports {
				if strings.HasSuffix(p, "-nic") {
					continue
				}
				if ifaceState[p] == "up" {
					hasActivePort = true
					break
				}
			}
		}
		if hasActivePort {
			b.State = "up"
		} else if strings.Contains(ifaceFlags[b.Name], ",UP,") {
			b.State = "idle"
		}
	}

	for _, name := range ifaceNames {
		if _, isBr := bridgeIdx[name]; isBr {
			continue
		}
		if vmDevs[name] || strings.HasSuffix(name, "-nic") || isVirtualPortName(name) {
			continue
		}
		master := ifaceMaster[name]
		if master == "" {
			master = ovsPortBridge[name]
		}
		if strings.Contains(name, "_eth") && master != "" {
			continue
		}
		res.Ifaces = append(res.Ifaces, RemoteIfaceNet{
			Name:   name,
			Kind:   classifyRemoteIfaceKind(name),
			State:  ifaceState[name],
			IP:     ifaceIP[name],
			MAC:    ifaceMAC[name],
			Master: master,
			MTU:    ifaceMTU[name],
		})
	}

	sort.Slice(res.Ifaces, func(i, j int) bool { return res.Ifaces[i].Name < res.Ifaces[j].Name })
	sort.Slice(res.Bridges, func(i, j int) bool { return res.Bridges[i].Name < res.Bridges[j].Name })
	sort.Slice(res.VMs, func(i, j int) bool { return res.VMs[i].Name < res.VMs[j].Name })
	sort.Slice(res.Containers, func(i, j int) bool { return res.Containers[i].Name < res.Containers[j].Name })
	return res
}

func collectComputeNodeNetworks(ctx context.Context, hostsRaw string, probeRows []Row) []ComputeNodeNetwork {
	hostName, _ := os.Hostname()
	targets := selectComputeTopologyTargetsWithEnv(hostsRaw, hostName, probeRows, loadEnvironmentConfig())
	if len(targets) == 0 {
		return nil
	}
	sshBin, err := exec.LookPath("ssh")
	hasSSH := err == nil && sshBin != ""

	out := make([]ComputeNodeNetwork, len(targets))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t computeTopoTarget) {
			defer wg.Done()
			base := ComputeNodeNetwork{
				NodeName: t.Name,
				SSHHost:  t.SSHHost,
				AllIPs:   t.AllIPs,
			}
			if t.SkipSSH {
				base.Status = "不可达"
				base.Error = t.SkipErr
				out[idx] = base
				return
			}
			if !hasSSH {
				base.Status = "认证受限"
				base.Error = "控制节点未安装 ssh 客户端"
				out[idx] = base
				return
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				base.Status = "不可达"
				base.Error = "全局拓扑采集超时"
				out[idx] = base
				return
			}
			txt, errSt, errMsg, ok := runRemoteSSHProbeWithOpts(ctx, sshBin, t.SSHHost, t.SSHOpts, computeTopoScript, 10*time.Second)
			if !ok {
				base.Status = errSt
				base.Error = errMsg
				out[idx] = base
				return
			}
			out[idx] = parseComputeNodeNetworkSnapshot(txt, base)
		}(i, tgt)
	}
	wg.Wait()
	return out
}
