package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newTrustedTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", ".test-trusted-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("Abs failed: %v", err)
	}
	if err := os.Chmod(abs, 0o700); err != nil {
		_ = os.RemoveAll(abs)
		t.Fatalf("Chmod failed: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(abs) })
	return abs
}

func TestMountStale(t *testing.T) {
	h := parseMounts("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 253:0 / /mnt/data rw - xfs /dev/mapper/san rw")
	m, ok := best("/mnt/data/mysql", h)
	if !ok || m.Device != "253:0" {
		t.Fatal(m)
	}
	if !stale("/mnt/data/mysql", "/data", m, MI{"8:1", "/mnt/data/mysql", "/data", "ext4", "/dev/sda1"}) {
		t.Fatal("stale not detected")
	}
	if stale("/mnt/data/mysql", "/data", m, MI{"253:0", "/mysql", "/data", "xfs", "/dev/mapper/san"}) {
		t.Fatal("false stale")
	}
	if _, ok = best("/mnt/data2", h[1:]); ok {
		t.Fatal("prefix match")
	}
}
func TestRaid(t *testing.T) {
	r := Report{}
	rows, ok := parseRaidJSON([]byte(`{"Controllers":[{"Command Status":{"Controller":0,"Status":"Success"},"Response Data":{"VD LIST":[{"DG/VD":"0/0","State":"Dgrd"}],"PD LIST":[{"EID:Slt":"32:4","State":"Offln"}]}}]}`), "storcli", &r)
	if !ok || len(rows) != 2 || len(r.Findings) != 2 {
		t.Fatal(rows, r)
	}
	_, ok = parseRaidJSON([]byte(`{"Controllers":[{"Command Status":{"Status":"Failure"},"Response Data":{"VD LIST":[{"DG/VD":"0/0","State":"Optl"}]}}]}`), "storcli", &r)
	if ok {
		t.Fatal("accepted failed command")
	}
}
func TestIRCU(t *testing.T) {
	r := Report{}
	if len(ircuIDs(" 0 SAS3008 00:01:00:00\n 1 SAS2308 00:02:00:00")) != 2 {
		t.Fatal("LIST")
	}
	a := parseIRCU("IR Volume information\nVolume ID : 0\nStatus of volume : Degraded\nVolume ID : 1\nStatus of volume : Okay (OKY)\nPhysical device information", "SAS3IRCU C0", &r)
	if len(a) != 2 || len(r.Findings) != 1 || a[1]["状态"] != "正常" {
		t.Fatal(a, r)
	}
}
func TestDefaultServiceProfile(t *testing.T) {
	var s ServiceProfile
	b, err := assets.ReadFile("services.default.json")
	if err != nil {
		t.Fatalf("read services.default.json failed: %v", err)
	}
	if err := json.Unmarshal(b, &s); err != nil || len(s.Services) != 5 {
		t.Fatalf("unexpected default service template: err=%v len=%d", err, len(s.Services))
	}
	edges := 0
	for _, v := range s.Services {
		edges += len(v.Deps)
		if v.ID == "backend-api" && len(v.Deps) != 2 {
			t.Fatalf("expected backend-api to depend on 2 middlewares, got %+v", v.Deps)
		}
	}
	if edges != 5 {
		t.Fatalf("expected 5 total dependency edges in default template, got %d", edges)
	}
}
func TestReports(t *testing.T) {
	r := Report{Host: "<test>&", Sections: []Section{sec("测试", "未知", "", "值")}}
	r.Sections[0].Rows = append(r.Sections[0].Rows, Row{"值": "=1+1"})
	var b bytes.Buffer
	writeHTML(&b, r)
	if strings.Contains(b.String(), "<test>") {
		t.Fatal("html escape")
	}
	b.Reset()
	writeCSV(&b, r)
	if !strings.HasPrefix(b.String(), "\ufeff") || !strings.Contains(b.String(), "'=1+1") {
		t.Fatal("csv")
	}
	d, e := docx(r)
	if e != nil {
		t.Fatal(e)
	}
	z, e := zip.NewReader(bytes.NewReader(d), int64(len(d)))
	if e != nil || len(z.File) != 3 {
		t.Fatal("word package")
	}
}
func TestImportRejectTraversal(t *testing.T) {
	old := home
	home = t.TempDir()
	defer func() { home = old }()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("../escape")
	w.Write([]byte("bad"))
	z.Close()
	p := filepath.Join(home, "bad.zip")
	os.WriteFile(p, b.Bytes(), 0600)
	h := sha256.Sum256(b.Bytes())
	if e := importTool(p, hex.EncodeToString(h[:])); e == nil {
		t.Fatal("traversal accepted")
	}
	if _, e := os.Stat(filepath.Join(home, "tools", "escape")); e == nil {
		t.Fatal("escaped")
	}
}

func TestDependencyAlwaysVisible(t *testing.T) {
	old := home
	home = t.TempDir()
	defer func() { home = old }()
	for _, st := range []string{"未巡检", "不适用", "采集受限", "已采集"} {
		r := Report{}
		s := serviceAudit(&r, nil, st)
		if len(s.Rows) != 5 || len(r.Findings) != 0 {
			t.Fatal(st, s, r.Findings)
		}
		for _, row := range s.Rows {
			if row["服务"] == "nginx-gateway" && row["启动层级"] != "3" {
				t.Fatal(row)
			}
		}
	}
}
func TestDependencyPatternAndOrder(t *testing.T) {
	old := home
	home = t.TempDir()
	defer func() { home = old }()
	os.MkdirAll(filepath.Join(home, "profiles"), 0700)
	os.WriteFile(filepath.Join(home, "profiles", "services.json"), []byte(`{"services":[{"id":"svc-core","container_patterns":["tenant-*"]},{"id":"svc-api","container_names":["base-1"],"depends_on":["svc-core"]}]}`), 0600)
	var a, b Container
	a.Name = "tenant-1"
	a.State.Running = true
	a.State.StartedAt = "2026-12-01T01:00:00Z"
	a.State.Health = &struct{ Status string }{"healthy"}
	b = a
	b.Name = "base-1"
	b.State.StartedAt = "2026-12-01T00:00:00Z"
	r := Report{}
	s := serviceAudit(&r, []Container{a, b}, "已采集")
	if len(s.Rows) != 2 || s.Rows[0]["容器"] != "tenant-1" || s.Rows[1]["依赖结果"] != "满足" || !strings.Contains(s.Rows[1]["启动时间对比"], "下游早于上游") {
		t.Fatal(s)
	}
}
func TestDependencyRejectCycle(t *testing.T) {
	old := home
	home = t.TempDir()
	defer func() { home = old }()
	os.MkdirAll(filepath.Join(home, "profiles"), 0700)
	os.WriteFile(filepath.Join(home, "profiles", "services.json"), []byte(`{"services":[{"id":"a","depends_on":["b"]},{"id":"b","depends_on":["a"]}]}`), 0600)
	s := serviceAudit(&Report{}, nil, "未巡检")
	if s.State != "采集受限" || !strings.Contains(s.Note, "循环依赖") {
		t.Fatal(s)
	}
}

func TestDependencyCustomProfileAndRoles(t *testing.T) {
	old := home
	home = t.TempDir()
	defer func() { home = old }()
	os.MkdirAll(filepath.Join(home, "profiles"), 0700)
	os.WriteFile(filepath.Join(home, "profiles", "services.json"), []byte(`{
		"name": "Custom Biz",
		"services": [
			{"id": "pg", "role": "middleware", "container_names": ["pg-main"]},
			{"id": "biz-api", "role": "app", "container_names": ["biz-api"], "depends_on": ["pg"]}
		]
	}`), 0600)

	var pg Container
	pg.Name = "pg-main"
	pg.State.Running = true
	pg.State.StartedAt = "2026-12-01T00:00:00Z"
	pg.State.Health = &struct{ Status string }{"healthy"}

	r1 := Report{}
	s1 := serviceAudit(&r1, []Container{pg}, "已采集")
	if s1.State != "未识别目标应用" || len(r1.Findings) != 0 || s1.Rows[1]["启动时间对比"] != "未评估" {
		t.Fatal("middleware-only should not activate", s1, r1.Findings)
	}

	api := pg
	api.Name = "biz-api"
	api.State.StartedAt = "2026-12-01T00:01:00Z"
	r2 := Report{}
	s2 := serviceAudit(&r2, []Container{pg, api}, "已采集")
	if s2.State != "已采集" || s2.Rows[1]["依赖结果"] != "满足" || s2.Rows[1]["启动时间对比"] != "最近启动时间符合顺序" {
		t.Fatal("custom app role failed", s2)
	}

	// Custom template without roles activates when downstream service is matched, or active_when=any
	os.WriteFile(filepath.Join(home, "profiles", "services.json"), []byte(`{
		"active_when": "any",
		"services": [
			{"id": "cache", "container_names": ["redis-1"]},
			{"id": "worker", "container_names": ["worker-1"], "depends_on": ["cache"]}
		]
	}`), 0600)
	c := pg
	c.Name = "redis-1"
	r3 := Report{}
	s3 := serviceAudit(&r3, []Container{c}, "已采集")
	if s3.State != "已采集" {
		t.Fatal("active_when=any failed", s3)
	}
}

func TestRaidExtraParsers(t *testing.T) {
	r := Report{}
	ssa := parseSSACLI(`Smart Array P408i-a SR Gen10 in Slot 0 (Embedded)
   Array A
      logicaldrive 1 (1.82 TB, RAID 1, OK)
         Status: OK
      logicaldrive 2 (3.64 TB, RAID 5, Failed)
         Status: Failed
      physicaldrive 1I:1:1
         Status: Rebuilding
         Model: VK001920GWSSE`, &r)
	if len(ssa) != 3 || ssa[0]["状态"] != "正常" || !strings.HasPrefix(ssa[1]["状态"], "异常") || ssa[2]["状态"] != "重建中" || len(r.Findings) != 2 {
		t.Fatal("ssacli", ssa, r.Findings)
	}

	ids := arcconfIDs("Controllers found: 2\n   Controller 1: : Optimal\n   Controller 2: : Optimal")
	if len(ids) != 2 || ids[0] != "1" || ids[1] != "2" {
		t.Fatal("arcconfIDs", ids)
	}
	r2 := Report{}
	arc := parseArcconf(`Logical Device number 0
   Status of Logical Device : Degraded
Device #0
   State : Online
   Model : ST2000NM0001
   S.M.A.R.T. warnings : 2`, "arcconf C1", &r2)
	if len(arc) != 2 || !strings.HasPrefix(arc[0]["状态"], "异常") || len(r2.Findings) != 2 {
		t.Fatal("arcconf", arc, r2.Findings)
	}

	r3 := Report{}
	mega := parseMegaCLI(`Adapter 0 -- Virtual Drive Information:
Virtual Drive: 0 (Target Id: 0)
State               : Optimal
Virtual Drive: 1 (Target Id: 1)
State               : Degraded`, `Adapter #0
Enclosure Device ID: 32
Slot Number: 4
Media Error Count: 1
Predictive Failure Count: 3
Firmware state: Online, Spun Up
Inquiry Data: SEAGATE ST4000NM`, &r3)
	if len(mega) != 3 || mega[0]["状态"] != "正常" || !strings.HasPrefix(mega[1]["状态"], "异常") || len(r3.Findings) != 2 {
		t.Fatal("megacli", mega, r3.Findings)
	}
}

func TestNVMeSmart(t *testing.T) {
	h1, ok := parseNVMeSmart([]byte(`{"critical_warning":0,"temperature":312,"avail_spare":100,"spare_thresh":10,"percent_used":2,"media_errors":0,"num_err_log_entries":0}`))
	if !ok || h1.TempC != 39 || h1.AvailSpare != 100 || h1.PercentUsed != 2 {
		t.Fatal("nvme json", h1, ok)
	}
	r1 := Report{}
	st1, _ := evalNVMeHealth("nvme0n1", h1, nil, &r1)
	if st1 != "NVMe 正常" || len(r1.Findings) != 0 {
		t.Fatal("nvme eval healthy", st1, r1.Findings)
	}

	h2, ok := parseNVMeSmart([]byte("critical_warning : 1\ntemperature : 85 C\navailable_spare : 5%\navailable_spare_threshold : 10%\npercentage_used : 92%\nmedia_errors : 2\nnum_err_log_entries : 4"))
	if !ok || h2.CriticalWarning != 1 || h2.TempC != 85 {
		t.Fatal("nvme text", h2, ok)
	}
	r2 := Report{}
	st2, _ := evalNVMeHealth("nvme1n1", h2, nil, &r2)
	if st2 != "NVMe 异常" || len(r2.Findings) == 0 || r2.Findings[0].Level != "高风险" {
		t.Fatal("nvme eval bad", st2, r2.Findings)
	}

	h3, ok := parseNVMeSmart([]byte(`{"nvme_smart_health_information_log":{"critical_warning":0,"temperature":42,"available_spare":100,"available_spare_threshold":10,"percentage_used":95,"media_errors":0,"num_err_log_entries":0}}`))
	if !ok || h3.PercentUsed != 95 {
		t.Fatal("smartctl nvme json", h3, ok)
	}
	r3 := Report{}
	st3, _ := evalNVMeHealth("nvme2n1", h3, nil, &r3)
	if st3 != "NVMe 警告" || len(r3.Findings) != 1 || r3.Findings[0].Level != "警告" {
		t.Fatal("nvme eval warn", st3, r3.Findings)
	}
}

func TestGPUNPUParsers(t *testing.T) {
	if !isBMCDisplay(PCI{Vendor: "0x19e5", Device: "0x1711"}) || isBMCDisplay(PCI{Vendor: "0x19e5", Device: "0xd801"}) {
		t.Fatal("Huawei BMC filter failed")
	}
	if !isBMCDisplay(PCI{Vendor: "0x1a03", Device: "0x2000"}) || !isBMCDisplay(PCI{Vendor: "0x102b", Device: "0x0536"}) {
		t.Fatal("ASPEED/Matrox BMC filter failed")
	}

	r := Report{}
	rows := []Row{
		{"设备": "0000:81:00.0", "状态": "指标采集受限"},
		{"设备": "0000:82:00.0", "状态": "指标采集受限"},
		{"设备": "0000:41:00.0", "状态": "指标采集受限"},
		{"设备": "0000:21:00.0", "状态": "指标采集受限"},
		{"设备": "0000:1a:00.0", "状态": "指标采集受限"},
		{"设备": "0000:3b:00.0", "状态": "指标采集受限"},
	}
	npuOut := `+--------------------------------------------------------------------------------------------------------+
| npu-smi 23.0.rc2                                 Version: 23.0.rc2                                     |
+-------------------------------+-----------------+------------------------------------------------------+
| NPU     Name                  | Health          | Power(W)     Temp(C)           Hugepages-Usage(page) |
| Chip    Device                | Bus-Id          | AICore(%)    Memory-Usage(MB)                        |
+===============================+=================+======================================================+
| 0       910B2                 | OK              | 92.4         38                0    / 0              |
| 0       0                     | 0000:81:00.0    | 12           1234 / 65536                            |
+===============================+=================+======================================================+
| 1       310P3                 | Warning         | 22.1         45                0    / 0              |
| 0       1                     | 0000:82:00.0    | 0            512  / 21527                            |
+===============================+=================+======================================================+`
	if n := parseNPUSMI(npuOut, rows, &r); n != 2 || rows[0]["状态"] != "已采集" || rows[0]["显存 MiB"] != "1234 / 65536" || len(r.Findings) != 1 || r.Findings[0].Level != "警告" {
		t.Fatal("npu-smi", n, rows[0], r.Findings)
	}

	if n := parseROCmJSON([]byte(`{"card0":{"PCI Bus":"0000:41:00.0","Card series":"Hygon DCU Z100","GPU use (%)":"45","VRAM Total Memory (B)":"34359738368","VRAM Total Used Memory (B)":"17179869184","Temperature (Sensor edge) (C)":"52","Average Graphics Package Power (W)":"118.5"}}`), "hy-smi", rows, &r); n != 1 || rows[2]["显存 MiB"] != "16384 / 32768" {
		t.Fatal("rocm/hy-smi", n, rows[2])
	}

	if n := parseAMDSMIJSON([]byte(`{"gpu_data":[{"bdf":"0000:21:00.0","asic":{"market_name":"AMD Instinct MI210"},"usage":{"gfx_activity":{"value":30}},"mem_usage":{"used_visible_vram":{"value":2048},"total_visible_vram":{"value":65536}},"temperature":{"edge":{"value":49}},"power":{"socket_power":{"value":110}}}]}`), rows, &r); n != 1 || rows[3]["厂商 / 型号"] != "AMD Instinct MI210" {
		t.Fatal("amd-smi", n, rows[3])
	}

	if n := parseCNMon([]byte(`{"cards":[{"bus_id":"0000:1a:00.0","product_name":"MLU370-X4","temperature":42,"power_usage":"65 W","mlu_usage":30,"memory_used":1024,"memory_total":24576}]}`), rows, &r); n != 1 || rows[4]["显存 MiB"] != "1024 / 24576" {
		t.Fatal("cnmon json", n, rows[4])
	}

	if n := parseNvidiaCSV([]byte("00000000:3B:00.0, NVIDIA A100, 535.129, 75, 4096, 81920, 88, 250.5\n"), rows, &r); n != 1 || rows[5]["状态"] != "已采集" || len(r.Findings) != 2 {
		t.Fatal("nvidia csv", n, rows[5], r.Findings)
	}
}

func TestDistroAndCPUDetection(t *testing.T) {
	cases := []struct {
		files map[string]string
		id    string
		want  string
	}{
		{map[string]string{"/etc/os-release": "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nID=ubuntu\nVERSION_ID=\"22.04\""}, "ubuntu", "Ubuntu 22.04.4 LTS"},
		{map[string]string{"/etc/centos-release": "CentOS Linux release 7.9.2009 (Core)"}, "centos", "CentOS Linux release 7.9.2009 (Core)"},
		{map[string]string{"/etc/kylin-release": "Kylin Linux Advanced Server release V10 (Lance)"}, "kylin", "Kylin Linux Advanced Server release V10 (Lance)"},
		{map[string]string{"/etc/uos-release": "UnionTech OS Server 20"}, "uos", "UnionTech OS Server 20"},
		{map[string]string{"/etc/openEuler-release": "openEuler release 22.03 LTS"}, "openEuler", "openEuler release 22.03 LTS"},
	}
	for _, tc := range cases {
		p, id, _ := detectOS(func(path string) string { return tc.files[path] })
		if id != tc.id || p != tc.want {
			t.Fatalf("detectOS(%v) = %q %q, want %q %q", tc.files, id, p, tc.want, tc.id)
		}
	}

	if got := parseCPUModel("model name\t: Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz\n"); !strings.Contains(got, "6248R") {
		t.Fatal("x86 cpu", got)
	}
	if got := parseCPUModel("processor\t: 0\nCPU implementer\t: 0x48\nCPU part\t: 0xd01\n"); !strings.Contains(got, "Kunpeng-920") {
		t.Fatal("arm kunpeng", got)
	}
	if got := parseCPUModel("processor\t: 0\nCPU implementer\t: 0x70\nCPU part\t: 0x663\n"); !strings.Contains(got, "Phytium") {
		t.Fatal("arm phytium", got)
	}
}

func TestParseHostNodes(t *testing.T) {
	hosts := `
127.0.0.1	localhost
127.0.1.1	local-alias
::1	ip6-localhost
ff02::1	ip6-allnodes
# comment line
10.20.10.1	node-ctrl # inline comment
10.20.10.2	node-worker-1
10.20.10.2	node-worker-1-alias
10.20.10.3	node-worker-2
invalid-ip	ignored
`
	nodes := parseHostNodes(hosts)
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d: %+v", len(nodes), nodes)
	}
	if nodes[0].IP != "10.20.10.1" || nodes[0].Name != "node-ctrl" {
		t.Fatalf("node 0 mismatch: %+v", nodes[0])
	}
	if nodes[1].IP != "10.20.10.2" || nodes[1].Name != "node-worker-1, node-worker-1-alias" {
		t.Fatalf("node 1 merge mismatch: %+v", nodes[1])
	}
	if nodes[2].IP != "10.20.10.3" || nodes[2].Name != "node-worker-2" {
		t.Fatalf("node 2 mismatch: %+v", nodes[2])
	}
}

func TestParsePingOutput(t *testing.T) {
	linuxOK := `PING 10.20.10.2 (10.20.10.2) 56(84) bytes of data.
64 bytes from 10.20.10.2: icmp_seq=1 ttl=64 time=0.241 ms
64 bytes from 10.20.10.2: icmp_seq=2 ttl=64 time=0.259 ms
--- 10.20.10.2 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1001ms
rtt min/avg/max/mdev = 0.241/0.250/0.259/0.009 ms`
	loss, rtt, ok := parsePingOutput(linuxOK)
	if !ok || loss != 0 || rtt != "0.250 ms" {
		t.Fatalf("linux ok failed: loss=%v rtt=%q ok=%v", loss, rtt, ok)
	}

	bsdPartial := `--- 10.0.0.2 ping statistics ---
2 packets transmitted, 1 packets received, 50.0% packet loss
round-trip min/avg/max/stddev = 1.200/1.200/1.200/0.000 ms`
	loss, rtt, ok = parsePingOutput(bsdPartial)
	if !ok || loss != 50 || rtt != "1.200 ms" {
		t.Fatalf("bsd partial failed: loss=%v rtt=%q ok=%v", loss, rtt, ok)
	}

	linuxDown := `2 packets transmitted, 0 received, 100% packet loss, time 1005ms`
	loss, rtt, ok = parsePingOutput(linuxDown)
	if !ok || loss != 100 || rtt != "" {
		t.Fatalf("linux down failed: loss=%v rtt=%q ok=%v", loss, rtt, ok)
	}
}

func TestProbeSSH(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err == nil {
			_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"))
			conn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, detail, ok := probeSSH(ctx, "127.0.0.1", port)
	if !ok || !strings.HasPrefix(st, "正常（") || !strings.HasPrefix(detail, "SSH-2.0-") {
		t.Fatalf("probeSSH open failed: st=%q detail=%q ok=%v", st, detail, ok)
	}
	<-done
	ln.Close()

	st2, _, ok2 := probeSSH(ctx, "127.0.0.1", port)
	if ok2 || !strings.HasPrefix(st2, "不可达") {
		t.Fatalf("probeSSH closed expected unreachable, got st=%q ok=%v", st2, ok2)
	}
}

func TestLoongArchSupport(t *testing.T) {
	if got := parseCPUModel("system type\t\t: generic-loongson-machine\nprocessor\t\t: 0\ncpu family\t\t: Loongson-64bit\nModel Name\t\t: Loongson-3C5000\n"); got != "Loongson-3C5000" {
		t.Fatalf("loongson cpu mismatch: %q", got)
	}
	if got := parseCPUModel("system type\t\t: generic-loongson-machine\ncpu family\t\t: Loongson-64bit\n"); !strings.Contains(got, "Loongson-64bit") {
		t.Fatalf("loongson fallback mismatch: %q", got)
	}
	p, id, _ := detectOS(func(path string) string {
		if path == "/etc/loongnix-release" {
			return "Loongnix Server release 20.4 (DaoXiangHu)"
		}
		return ""
	})
	if id != "loongnix" || !strings.Contains(p, "Loongnix") {
		t.Fatalf("loongnix detectOS failed: %q %q", id, p)
	}
	tmp := t.TempDir()
	mf := filepath.Join(tmp, "manifest.json")
	os.WriteFile(mf, []byte(`{"name":"smartctl","version":"7.4","architecture":"loongarch64","entrypoint":"bin/smartctl","source":"Loongnix"}`), 0600)
	m, err := manifest(mf)
	if err != nil || m.Architecture != "loongarch64" {
		t.Fatalf("manifest loongarch64 failed: %+v err=%v", m, err)
	}
}

func TestContainerdParsers(t *testing.T) {
	criJSON := []byte(`{"containers":[
		{"id":"aaa111222333","metadata":{"name":"svc-core","attempt":2},"state":"CONTAINER_RUNNING","createdAt":"1733040000000000000","labels":{"io.kubernetes.pod.namespace":"prod"}},
		{"id":"bbb111222333","metadata":{"name":"job-init","attempt":0},"state":"CONTAINER_EXITED","createdAt":"1733040100000000000","labels":{}}
	]}`)
	cs, ok := parseCRICtlPS(criJSON)
	if !ok || len(cs) != 2 || !cs[0].State.Running || cs[0].Namespace != "prod" || cs[0].RestartCount != 2 || cs[1].State.Status != "exited" {
		t.Fatalf("parseCRICtlPS failed: ok=%v cs=%+v", ok, cs)
	}
	parseCRICtlInspect([]byte(`{"status":{"exitCode":0,"startedAt":"2026-12-01T01:00:00Z"},"info":{"pid":4321,"config":{"mounts":[{"host_path":"/mnt/data","container_path":"/data","readonly":false}]}}}`), &cs[0])
	if cs[0].State.Pid != 4321 || len(cs[0].Mounts) != 1 || cs[0].Mounts[0].Source != "/mnt/data" || cs[0].Mounts[0].Destination != "/data" {
		t.Fatalf("parseCRICtlInspect failed: %+v", cs[0])
	}

	nerdJSON := []byte("{\"ID\":\"111222333444\",\"Names\":\"redis\",\"Status\":\"Up 2 hours\",\"CreatedAt\":\"2026-12-01 01:00:00 +0800 CST\",\"Namespace\":\"default\"}\n{\"ID\":\"555666777888\",\"Names\":\"worker\",\"Status\":\"Exited (137) 5 minutes ago\",\"CreatedAt\":\"2026-12-01 01:05:00 +0800 CST\"}\n")
	ncs, ok := parseNerdctlPS(nerdJSON)
	if !ok || len(ncs) != 2 || !ncs[0].State.Running || ncs[1].State.Status != "exited" || ncs[1].State.ExitCode != 137 {
		t.Fatalf("parseNerdctlPS failed: ok=%v ncs=%+v", ok, ncs)
	}

	imgs := parseCtrContainers("CONTAINER    IMAGE                         RUNTIME\nc1           docker.io/library/redis:7     io.containerd.runc.v2\nc2           docker.io/library/nginx:1.25  io.containerd.runc.v2\n")
	if len(imgs) != 2 {
		t.Fatalf("parseCtrContainers failed: %+v", imgs)
	}
	tcs := parseCtrTasks("TASK    PID     STATUS\nc1      9876    RUNNING\n", "k8s.io", imgs)
	if len(tcs) != 2 || tcs[0].State.Pid != 9876 || !tcs[0].State.Running || tcs[1].Name != "c2" || tcs[1].State.Status != "created" {
		t.Fatalf("parseCtrTasks failed: %+v", tcs)
	}
}

func TestToolDiagnostics(t *testing.T) {
	tmp := t.TempDir()
	script := filepath.Join(tmp, "fake.sh")
	os.WriteFile(script, []byte("#!/bin/sh\necho hi\n"), 0700)
	if r := diagnoseMachine(script, "x86_64"); !strings.Contains(r, "脚本文件") {
		t.Fatalf("expected script rejection, got %q", r)
	}

	nonELF := filepath.Join(tmp, "bin.dat")
	os.WriteFile(nonELF, []byte("not-elf"), 0700)
	if r := diagnoseMachine(nonELF, "x86_64"); !strings.Contains(r, "非有效 ELF") {
		t.Fatalf("expected non-ELF rejection, got %q", r)
	}

	armBin := filepath.Join("..", "bin", "infrascope-linux-arm64")
	if _, err := os.Stat(armBin); err == nil {
		if r := diagnoseMachine(armBin, "x86_64"); !strings.Contains(r, "架构不匹配") {
			t.Fatalf("expected arch mismatch, got %q", r)
		}
		if r := diagnoseMachine(armBin, "aarch64"); r != "" {
			t.Fatalf("expected arm64 bin valid for aarch64, got %q", r)
		}
	}

	wide := filepath.Join(tmp, "wide-perm")
	os.WriteFile(wide, []byte("x"), 0700)
	os.Chmod(wide, 0777)
	if r := diagnoseTrust(wide); !strings.Contains(r, "权限过宽") || !strings.Contains(r, "chmod go-w") {
		t.Fatalf("expected wide-perm trust rejection, got %q", r)
	}

	pcis := []PCI{
		{Addr: "0000:01:00.0", Vendor: "0x1000", SubVendor: "0x1028", Class: "0x010400", Driver: "megaraid_sas"},
		{Addr: "0000:81:00.0", Vendor: "0x19e5", Device: "0xd801", Class: "0x120000", Driver: "drv_ascend"},
		{Addr: "0000:02:00.0", Vendor: "0x19e5", Device: "0x1711", Class: "0x030000", Driver: "hibmc-drm"},
	}
	needs := computeNeededTools(pcis, []string{"nvme0n1", "sda"}, true, false, false, false, true, true)
	for _, want := range []string{"perccli", "storcli", "npu-smi", "nvme", "smartctl", "crictl", "nerdctl", "ctr", "systemctl", "ping"} {
		if _, ok := needs[want]; !ok {
			t.Fatalf("expected %s to be needed, got %+v", want, needs)
		}
	}
	if _, ok := needs["nvidia-smi"]; ok {
		t.Fatalf("unexpected nvidia-smi need: %+v", needs["nvidia-smi"])
	}
	if _, ok := needs["virsh"]; ok {
		t.Fatalf("unexpected virsh need: %+v", needs["virsh"])
	}
}

func TestNetworkTopology(t *testing.T) {
	ovsOut := `e9f2c8b2-0001
    Bridge br_access
        Controller "tcp:10.20.10.1:6631"
            is_connected: true
        fail_mode: secure
        Port patch-inject-0
            Interface patch-inject-0
                type: patch
                options: {peer=patch-inject-1}
        Port vxlan-flow
            Interface vxlan-flow
                type: vxlan
                options: {key=flow, remote_ip=flow}
        Port physical2
            Interface physical2
                type: patch
                options: {peer=physical1}
        Port core-patch
            Interface core-patch
                type: patch
                options: {peer=core-peer}
        Port br_access
            Interface br_access
                type: internal
    Bridge office
        Port eth1_float
            Interface eth1_float
        Port proxy_wan_0
            Interface proxy_wan_0
    Bridge vxlan_mirror
        Controller "tcp:127.0.0.1:6634"
            is_connected: true
        Port eth2_mirror
            Interface eth2_mirror
    Bridge br_inject
        Controller "tcp:127.0.0.1:6637"
            is_connected: true
        Port patch-inject-1
            Interface patch-inject-1
                type: patch
                options: {peer=patch-inject-0}
    Bridge eth5_gateway
        Port gateway_ctrl
            Interface gateway_ctrl
        Port meta_ctrl
            Interface meta_ctrl
    Bridge flow-generate
        Controller "tcp:127.0.0.1:9401"
            is_connected: true
        Port ovseth1
            Interface ovseth1
        Port ovseth2
            Interface ovseth2
        Port ovseth3
            Interface ovseth3
        Port ovseth4
            Interface ovseth4
        Port ovseth5
            Interface ovseth5
        Port ovseth6
            Interface ovseth6
        Port ovseth7
            Interface ovseth7
        Port ovseth8
            Interface ovseth8
        Port ovseth9
            Interface ovseth9
        Port ovseth10
            Interface ovseth10
        Port ovseth11
            Interface ovseth11
        Port ovseth12
            Interface ovseth12
        Port ovseth13
            Interface ovseth13
        Port ovseth14
            Interface ovseth14
        Port ovseth15
            Interface ovseth15
        Port ovseth16
            Interface ovseth16
        Port vtep-node-worker-1
            Interface vtep-node-worker-1
                type: vxlan
                options: {remote_ip="10.20.20.2"}
        Port vtep-node-worker-2
            Interface vtep-node-worker-2
                type: vxlan
                options: {remote_ip="10.20.20.3"}
        Port physical1
            Interface physical1
                type: patch
                options: {peer=physical2}
    Bridge br_legacy
        Controller "tcp:10.20.10.1:6639"
            is_connected: false
        Port "legacy-10.20.20.2"
            Interface "legacy-10.20.20.2"
                type: vxlan
                options: {key="16777215", remote_ip="10.20.20.2"}
        Port peer-legacy
            Interface peer-legacy
                type: patch
                options: {peer=patch-legacy}
        Port proxy_lan_0
            Interface proxy_lan_0
    Bridge br0
        Controller "tcp:127.0.0.1:6633"
            is_connected: true
        Port eth3_phy
            Interface eth3_phy
        Port core-peer
            Interface core-peer
                type: patch
                options: {peer=core-patch}
        Port patch-legacy
            Interface patch-legacy
                type: patch
                options: {peer=peer-legacy}
    ovs_version: "2.17.7"
`
	ovs := parseOVSShow(ovsOut)
	if ovs.Version != "2.17.7" || len(ovs.Bridges) != 8 {
		t.Fatalf("parseOVSShow failed: version=%q bridges=%d", ovs.Version, len(ovs.Bridges))
	}
	if ovs.Bridges[0].FailMode != "secure" || len(ovs.Bridges[0].Controllers) != 1 || ovs.Bridges[0].Controllers[0].Connected == nil || !*ovs.Bridges[0].Controllers[0].Connected {
		t.Fatalf("bridge 0 controller/fail_mode parse failed: %+v", ovs.Bridges[0])
	}
	if ovs.Bridges[5].Ports[16].Options["remote_ip"] != "10.20.20.2" {
		t.Fatalf("vxlan remote_ip parse failed: %+v", ovs.Bridges[5].Ports[16])
	}

	gw, dev := parseDefaultRoute("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0_mgmt\t00000000\t010A140A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	if gw != "10.20.10.1" || dev != "eth0_mgmt" {
		t.Fatalf("parseDefaultRoute failed: gw=%q dev=%q", gw, dev)
	}

	in := NetTopoInput{
		Interfaces: []NetIfaceInfo{
			{Name: "enp59s0f0", MTU: "1600", State: "up", IsPhysical: true, Driver: "ixgbe"},
			{Name: "eth0_mgmt", MTU: "1500", State: "up", PhysFN: "enp59s0f0", VLANID: "20", Addrs: []string{"10.20.10.1/24"}},
			{Name: "eth1_float", MTU: "1500", State: "up", PhysFN: "enp59s0f0", VLANID: "30"},
			{Name: "eth4_vtep", MTU: "1600", State: "up", PhysFN: "enp59s0f0", VLANID: "50", Addrs: []string{"10.20.20.1/24"}},
			{Name: "eth6_tunnel", MTU: "1600", State: "up", PhysFN: "enp59s0f0", VLANID: "60", Addrs: []string{"10.20.30.1/24"}},
			{Name: "eth2_mirror", MTU: "1500", State: "up", IsPhysical: true},
			{Name: "eth3_phy", MTU: "1500", State: "down", IsPhysical: true},
			{Name: "gateway_ctrl", MTU: "1500", State: "up"},
			{Name: "proxy_wan_0", MTU: "1500", State: "up"},
			{Name: "ovseth1", MTU: "1500", State: "up"},
			{Name: "ovseth2", MTU: "1500", State: "up"},
			{Name: "ovseth16", MTU: "1500", State: "up"},
			{
				Name:        "docker0",
				MTU:         "1500",
				State:       "up",
				IsBridge:    true,
				Addrs:       []string{"172.17.0.1/16"},
				BridgePorts: []string{"veth1", "veth2", "veth3", "veth4", "veth5", "veth6", "veth7", "veth8", "veth9", "veth10", "veth11", "veth12", "veth13"},
			},
		},
		OVS: ovs,
		Hosts: []HostNode{
			{IP: "10.20.10.1", Name: "node-ctrl"},
			{IP: "10.20.10.2", Name: "node-worker-1"},
			{IP: "10.20.10.3", Name: "node-worker-2"},
			{IP: "10.20.20.1", Name: "vtep-node-ctrl"},
			{IP: "10.20.20.2", Name: "vtep-node-worker-1"},
			{IP: "10.20.20.3", Name: "vtep-node-worker-2"},
			{IP: "10.20.30.2", Name: "vxlan-node-worker-1"},
		},
		Probes: []Row{
			{"节点名称": "node-worker-1", "IP 地址": "10.20.10.2", "Ping 状态": "正常", "丢包 / 延迟": "0% 丢包 / 0.25 ms", "SSH (22)": "正常（1.2 ms）", "综合状态": "正常"},
			{"节点名称": "vtep-node-worker-2", "IP 地址": "10.20.20.3", "Ping 状态": "异常", "丢包 / 延迟": "100% 丢包", "SSH (22)": "不可达（超时）", "综合状态": "异常"},
		},
		DefaultGW:  "10.20.10.1",
		DefaultDev: "eth0_mgmt",
	}

	topo := buildNetworkTopology(in)
	if topo.Summary["patch_links"] != 4 {
		t.Fatalf("expected 4 deduplicated patch_links, got %d", topo.Summary["patch_links"])
	}
	if topo.Summary["ovs_bridges"] != 8 || topo.Summary["linux_bridges"] != 1 {
		t.Fatalf("bridge summary mismatch: %+v", topo.Summary)
	}
	if topo.Summary["physical"] != 3 {
		t.Fatalf("expected 3 real physical NICs (virtual OVS ports must not be classified as physical), got %d", topo.Summary["physical"])
	}
	if topo.Summary["peers"] != 5 {
		t.Fatalf("expected 5 remote peers (local .1 filtered), got %d", topo.Summary["peers"])
	}

	nodeByID := map[string]TopoNode{}
	for _, n := range topo.Nodes {
		nodeByID[n.ID] = n
	}
	if _, hasLocalPeer := nodeByID["peer:10.20.10.1"]; hasLocalPeer {
		t.Fatalf("local IP 10.20.10.1 should not appear as remote peer")
	}
	if n, ok := nodeByID["wl:flow-generate:ovseth"]; !ok || !strings.Contains(n.Label, "16 端口") {
		t.Fatalf("expected ovseth1..16 aggregation, got %+v", n)
	}
	if n, ok := nodeByID["wl:eth5_gateway:gateway_ctrl"]; !ok || n.Kind != "workload" {
		t.Fatalf("expected gateway_ctrl as workload node, got %+v", n)
	}
	if n, ok := nodeByID["wl:docker0:veth"]; !ok || !strings.Contains(n.Label, "13") {
		t.Fatalf("expected docker0 13 veth aggregation, got %+v", n)
	}
	if n, ok := nodeByID["peer:10.20.20.2"]; !ok || n.Label != "vtep-node-worker-1" {
		t.Fatalf("expected hostname label on vxlan peer, got %+v", n)
	}
	if n, ok := nodeByID["peer:10.20.20.3"]; !ok || n.State != "bad" {
		t.Fatalf("expected failed probe to color peer state bad, got %+v", n)
	}
	if n, ok := nodeByID["ovs:br_legacy"]; !ok || n.State != "warn" {
		t.Fatalf("expected disconnected controller bridge to warn, got %+v", n)
	}

	// Verify zero dangling edges and non-empty nodes/edges in every view.
	for _, view := range []string{"full", "ovs", "cluster"} {
		inView := map[string]bool{}
		for _, n := range topo.Nodes {
			for _, v := range n.Views {
				if v == view {
					inView[n.ID] = true
				}
			}
		}
		edgeCount := 0
		for _, e := range topo.Edges {
			for _, v := range e.Views {
				if v == view {
					edgeCount++
					if !inView[e.From] || !inView[e.To] {
						t.Fatalf("dangling edge in view %s: %+v", view, e)
					}
				}
			}
		}
		if len(inView) == 0 || edgeCount == 0 {
			t.Fatalf("view %s empty: nodes=%d edges=%d", view, len(inView), edgeCount)
		}
	}
}

func TestTopologyExports(t *testing.T) {
	topo := NetTopology{
		State:      "已采集",
		Note:       "识别 1 个物理网卡、2 个 OVS 网桥。",
		OVSVersion: "2.17.7",
		Nodes: []TopoNode{
			{ID: "nic:eth0", Label: "eth0", Sub: "10.0.0.10", Kind: "physical", Layer: 0, State: "up", IP: "10.0.0.10", MAC: "00:11:22:33:44:55", MTU: "1500", Meta: map[string]string{"驱动": "ixgbe"}, Views: []string{"full", "ovs", "cluster"}},
			{ID: "ovs:br_access", Label: "br_access", Sub: "2 端口 · secure", Kind: "ovs_bridge", Layer: 2, State: "up", Views: []string{"full", "ovs"}},
			{ID: "ovs:br_inject", Label: "br_inject", Sub: "1 端口", Kind: "ovs_bridge", Layer: 2, State: "up", Views: []string{"full", "ovs"}},
			{ID: "wl:flow-generate:ovseth", Label: "ovseth* (16 端口)<script>alert(1)</script>", Sub: "批量虚拟接入组", Kind: "workload", Layer: 3, State: "up", Views: []string{"full", "ovs"}},
			{ID: "sub:10.0.0.0/24", Label: "10.0.0.0/24", Sub: "eth0", Kind: "subnet", Layer: 2, State: "up", Views: []string{"cluster"}},
			{ID: "peer:10.0.0.11", Label: "compute-1", Sub: "10.0.0.11", Kind: "peer", Layer: 4, State: "ok", IP: "10.0.0.11", Views: []string{"full", "cluster"}},
		},
		Edges: []TopoEdge{
			{From: "nic:eth0", To: "ovs:br_access", Kind: "ovs_port", Label: "接入端口", State: "up", Views: []string{"full", "ovs"}},
			{From: "ovs:br_access", To: "ovs:br_inject", Kind: "patch", Label: "patch-inject-0 ↔ patch-inject-1", State: "ok", Views: []string{"full", "ovs"}},
			{From: "ovs:br_inject", To: "wl:flow-generate:ovseth", Kind: "ovs_port", Label: "16 端口", State: "ok", Views: []string{"full", "ovs"}},
			{From: "nic:eth0", To: "sub:10.0.0.0/24", Kind: "cluster", Label: "10.0.0.10", State: "up", Views: []string{"cluster"}},
			{From: "sub:10.0.0.0/24", To: "peer:10.0.0.11", Kind: "cluster", Label: "0.2 ms", State: "ok", Views: []string{"cluster"}},
			{From: "nic:eth0", To: "peer:10.0.0.11", Kind: "cluster", Label: "0.2 ms", State: "ok", Views: []string{"full"}},
		},
	}
	secSys := sec("系统概览", "已采集", "", "项目", "值")
	secSys.Rows = []Row{{"项目": "主机名", "值": "topo-host"}}
	r := Report{
		ID:       "20261201T234000.000000000Z",
		Host:     "topo-host",
		Time:     "2026-12-01T23:40:00+08:00",
		Duration: "0.8s",
		Sections: []Section{secSys},
		Findings: []Finding{{Level: "警告", Module: "网络", Target: "eth1", Detail: "链路 DOWN", Advice: "检查网线与交换端口"}},
		Topology: &topo,
	}

	var hb bytes.Buffer
	writeHTML(&hb, r)
	htmlOut := hb.String()
	for _, want := range []string{"<svg", "网络结构拓扑视图", "OVS 与虚拟交换拓扑视图", "集群多平面拓扑视图", "<details", "网络结构拓扑 · 节点清单", "网络结构拓扑 · 链路关系", "patch-inject-0 ↔ patch-inject-1"} {
		if !strings.Contains(htmlOut, want) {
			t.Fatalf("HTML export missing %q", want)
		}
	}
	if strings.Contains(htmlOut, "<script>alert(1)</script>") {
		t.Fatalf("HTML export failed to escape node label script tag")
	}

	var cb bytes.Buffer
	writeCSV(&cb, r)
	csvOut := cb.String()
	for _, want := range []string{"网络结构拓扑 · 节点清单", "网络结构拓扑 · 链路关系", "patch-inject-0 ↔ patch-inject-1", "10.0.0.10"} {
		if !strings.Contains(csvOut, want) {
			t.Fatalf("CSV export missing %q", want)
		}
	}

	docBytes, err := docx(r)
	if err != nil {
		t.Fatalf("docx export error: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(docBytes), int64(len(docBytes)))
	if err != nil {
		t.Fatalf("docx zip reader error: %v", err)
	}
	var docXML string
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				t.Fatal(err)
			}
			docXML = string(b)
		}
	}
	dec := xml.NewDecoder(strings.NewReader(docXML))
	for {
		if _, err := dec.Token(); err != nil {
			if err == io.EOF {
				break
			}
			t.Fatalf("invalid DOCX XML: %v", err)
		}
	}
	for _, want := range []string{"<w:tbl>", "<w:tblHeader/>", "<w:tc>", "网络结构拓扑 · 节点清单", "网络结构拓扑 · 链路关系", "patch-inject-0 ↔ patch-inject-1"} {
		if !strings.Contains(docXML, want) {
			t.Fatalf("DOCX export missing %q", want)
		}
	}
}

func TestHostProfileAndToolRecommend(t *testing.T) {
	if got := detectPkgManager("ubuntu", "22.04"); got != "apt" {
		t.Fatalf("ubuntu pkg manager = %q", got)
	}
	if got := detectPkgManager("kylin", "V10"); got != "dnf" {
		t.Fatalf("kylin pkg manager = %q", got)
	}
	if got := detectPkgManager("centos", "7"); got != "yum" {
		t.Fatalf("centos 7 pkg manager = %q", got)
	}
	if got := detectPkgManager("centos", "8"); got != "dnf" {
		t.Fatalf("centos 8 pkg manager = %q", got)
	}

	cat1, mod1 := decodePCIModel(PCI{Addr: "0000:01:00.0", Vendor: "0x1000", Device: "0x0097", SubVendor: "0x1028", Class: "0x010700", Driver: "mpt3sas"})
	if !strings.Contains(cat1, "HBA") || !strings.Contains(mod1, "SAS3008") || !strings.Contains(mod1, "Dell") {
		t.Fatalf("sas3008 decode mismatch: %q %q", cat1, mod1)
	}
	cat2, mod2 := decodePCIModel(PCI{Addr: "0000:02:00.0", Vendor: "0x1000", Device: "0x005d", SubVendor: "0x1028", Class: "0x010400", Driver: "megaraid_sas"})
	if !strings.Contains(cat2, "RAID") || !strings.Contains(mod2, "3108") || !strings.Contains(mod2, "Dell") {
		t.Fatalf("3108 decode mismatch: %q %q", cat2, mod2)
	}
	cat3, mod3 := decodePCIModel(PCI{Addr: "0000:81:00.0", Vendor: "0x19e5", Device: "0xd801", Class: "0x120000", Driver: "drv_ascend"})
	if !strings.Contains(cat3, "NPU") || !strings.Contains(mod3, "Ascend 910") {
		t.Fatalf("ascend decode mismatch: %q %q", cat3, mod3)
	}

	pcis := []PCI{
		{Addr: "0000:01:00.0", Vendor: "0x1000", Device: "0x0097", SubVendor: "0x1028", Class: "0x010700", Driver: "mpt3sas"},
		{Addr: "0000:81:00.0", Vendor: "0x19e5", Device: "0xd801", Class: "0x120000", Driver: "drv_ascend"},
	}
	needs := computeNeededTools(pcis, []string{"nvme0n1", "sda"}, false, false, false, false, false, false)
	prof := HostProfile{
		Hostname:   "node-1",
		OSPretty:   "Kylin Linux Advanced Server V10",
		OSID:       "kylin",
		OSVersion:  "V10",
		PkgManager: "dnf",
		Arch:       "x86_64",
		Vendor:     "Dell Inc.",
		Product:    "PowerEdge R740",
	}
	diags := map[string]ToolDiag{
		"smartctl": {Name: "smartctl", Found: true, Source: "预置工具", Path: "/opt/infrascope/tools/x86_64/smartctl/bin/smartctl"},
		"sas3ircu": {Name: "sas3ircu", Found: false},
		"nvme":     {Name: "nvme", Found: false, RejectedPath: "/tmp/nvme", RejectReason: "路径权限过宽"},
		"npu-smi":  {Name: "npu-smi", Found: false},
	}
	resp := buildToolRecommendations(prof, needs, diags)
	if len(resp.BundledSummary) != 1 || resp.BundledSummary[0] != "smartctl" {
		t.Fatalf("bundled summary mismatch: %+v", resp.BundledSummary)
	}
	recMap := map[string]ToolRecommendation{}
	for _, item := range resp.Recommendations {
		recMap[item.Tool] = item
	}
	if recMap["nvme"].Status != "已被拒绝" || !strings.Contains(recMap["nvme"].OSInstallCmd, "dnf install -y nvme-cli") {
		t.Fatalf("nvme recommendation mismatch: %+v", recMap["nvme"])
	}
	if recMap["sas3ircu"].Status != "缺失（需配置）" || !strings.Contains(recMap["sas3ircu"].DownloadSource, "Broadcom") || !strings.Contains(recMap["sas3ircu"].BundleCmd, "bundle-tools.sh") {
		t.Fatalf("sas3ircu recommendation mismatch: %+v", recMap["sas3ircu"])
	}
	if recMap["smartctl"].Status != "已预置" {
		t.Fatalf("smartctl expected 已预置, got %+v", recMap["smartctl"])
	}
	if recMap["npu-smi"].BundleReady {
		t.Fatalf("npu-smi should not be marked BundleReady")
	}

	// Test inspectTool recognizing bundled manifest if matching arch binary exists in ../bin/.
	var matchBin string
	if arch() == "aarch64" {
		matchBin = filepath.Join("..", "bin", "infrascope-linux-arm64")
	} else if arch() == "x86_64" {
		matchBin = filepath.Join("..", "bin", "infrascope-linux-amd64")
	}
	if matchBin != "" {
		if binData, err := os.ReadFile(matchBin); err == nil {
			oldHome := home
			home = newTrustedTempDir(t)
			defer func() { home = oldHome }()
			toolDir := filepath.Join(home, "tools", arch(), "smartctl")
			os.MkdirAll(filepath.Join(home, "tools"), 0755)
			os.MkdirAll(filepath.Join(home, "tools", arch()), 0700)
			os.MkdirAll(filepath.Join(toolDir, "bin"), 0700)
			os.Chmod(toolDir, 0700)
			os.WriteFile(filepath.Join(toolDir, "bin", "smartctl"), binData, 0700)
			os.WriteFile(filepath.Join(toolDir, "manifest.json"), []byte(fmt.Sprintf(`{"name":"smartctl","version":"7.4","architecture":"%s","entrypoint":"bin/smartctl","source":"static","bundled":true}`, arch())), 0600)
			td := inspectTool("smartctl")
			if !td.Found || td.Source != "预置工具" {
				t.Fatalf("expected inspectTool bundled match, got %+v", td)
			}
		}
	}
}

func TestParseGatewayInspectOutput(t *testing.T) {
	hostdevs := []VMHostdev{
		{HostPCI: "0000:3c:00.0", GuestPCI: "0000:02:00.0"},
		{HostPCI: "0000:3c:00.1", GuestPCI: "0000:12:00.0"},
	}
	raw := `wan|/sys/devices/pci0000:00/0000:00:02.1/0000:02:00.0|e8:61:1f:12:d2:56|up|1000
lan|/sys/devices/pci0000:00/0000:00:04.1/0000:12:00.0|e8:61:1f:12:d2:57|up|1000
ctrl|/sys/devices/pci0000:00/0000:00:02.0/0000:01:00.0/virtio0|52:54:00:e5:f8:fd|up|-1
===ADDR===
1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
2: ctrl    inet 10.20.1.12/29 brd 10.20.1.15 scope global ctrl\       valid_lft forever preferred_lft forever
3: wan    inet 198.51.100.149/24 brd 198.51.100.255 scope global wan\       valid_lft forever preferred_lft forever
4: lan    inet 10.20.1.1/30 brd 10.20.1.3 scope global lan\       valid_lft forever preferred_lft forever
===ROUTE===
default via 198.51.100.254 dev wan proto static
198.51.100.0/24 dev wan proto kernel scope link src 198.51.100.149
100.64.0.0/10 via 10.20.1.2 dev lan proto static
10.20.1.0/30 dev lan proto kernel scope link src 10.20.1.1
10.20.1.8/29 dev ctrl proto kernel scope link src 10.20.1.12
10.20.10.0/24 via 10.20.1.2 dev lan proto static
169.254.160.0/20 via 10.20.1.2 dev lan proto static
===NAT===
-P PREROUTING ACCEPT
-P POSTROUTING ACCEPT
-A PREROUTING -i wan -p tcp -m tcp --dport 8765 -j DNAT --to-destination 10.20.10.1:8765
-A PREROUTING -i wan -p tcp -m tcp --dport 22 -j DNAT --to-destination 10.20.10.1:22
-A PREROUTING -d 198.51.100.149/32 -i lan -p tcp -m tcp --dport 80 -j DNAT --to-destination 10.20.1.9:80
-A PREROUTING -d 198.51.100.149/32 -i wan -p tcp -m tcp --dport 10151 -m comment --comment "<Node: control_services> <Proxy: ns_2> <VNI: 0>: tcp://169.254.160.1:1194" -j DNAT --to-destination 169.254.160.1:1194
-A PREROUTING -d 198.51.100.149/32 -i wan -p tcp -m tcp --dport 20205 -m comment --comment "<Node: node-worker-2> <Proxy: ns_22> <VNI: 344>: tcp://172.157.144.101:22" -j DNAT --to-destination 100.64.32.22:20205
-A POSTROUTING -o wan -j MASQUERADE
-A POSTROUTING -s 10.20.10.1/32 -d 10.20.1.9/32 -p tcp -m tcp --dport 80 -j SNAT --to-source 10.20.1.12
`
	gw := parseGatewayInspectOutput("NETFILTER-GATEWAY", raw, hostdevs)
	if gw == nil || !gw.Collected {
		t.Fatalf("expected collected gateway details")
	}
	if gw.WANIP != "198.51.100.149" || gw.WANCIDR != "198.51.100.149/24" || gw.WANGateway != "198.51.100.254" || gw.WANHostPCI != "0000:3c:00.0" {
		t.Fatalf("WAN mapping mismatch: %+v", gw)
	}
	if gw.LANIP != "10.20.1.1" || gw.LANCIDR != "10.20.1.1/30" || gw.LANNextHop != "10.20.1.2" || gw.LANHostPCI != "0000:3c:00.1" {
		t.Fatalf("LAN mapping mismatch: %+v", gw)
	}
	if gw.CTRLIP != "10.20.1.12" || gw.CTRLCIDR != "10.20.1.12/29" {
		t.Fatalf("CTRL mapping mismatch: %+v", gw)
	}
	if len(gw.Ifaces) != 3 || gw.Ifaces[2].HostPCI != "" {
		t.Fatalf("expected ctrl HostPCI empty (virtio0), got %+v", gw.Ifaces)
	}
	if len(gw.NATRules) != 7 {
		t.Fatalf("expected 7 NAT rules, got %d: %+v", len(gw.NATRules), gw.NATRules)
	}
	if gw.NATRules[0].Category != "控制节点管理" || gw.NATRules[0].DstPort != "22" || gw.NATRules[0].Service != "SSH" {
		t.Fatalf("expected rule 0 SSH 22, got %+v", gw.NATRules[0])
	}
	if gw.NATRules[1].DstPort != "8765" || gw.NATRules[1].Service != "InfraScope" {
		t.Fatalf("expected rule 1 InfraScope 8765, got %+v", gw.NATRules[1])
	}
	foundTenant := false
	for _, r := range gw.NATRules {
		if r.DstPort == "20205" && r.Node == "node-worker-2" && r.VNI == "344" && r.Proxy == "ns_22" && r.Service == "SSH" {
			foundTenant = true
		}
	}
	if !foundTenant {
		t.Fatalf("missing parsed tenant comment metadata in %+v", gw.NATRules)
	}
}

func TestParseIPLinkNetnsAndIfaceState(t *testing.T) {
	if got := resolveIfaceState("unknown", "", true); got != "up" {
		t.Fatalf("expected unknown+FlagUp=up, got %s", got)
	}
	if got := resolveIfaceState("unknown", "0", true); got != "down" {
		t.Fatalf("expected unknown+carrier=0=down, got %s", got)
	}
	if got := resolveIfaceState("down", "1", true); got != "down" {
		t.Fatalf("expected explicit operstate down, got %s", got)
	}

	linkOut := `1392: peer_bh_1@if1393: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue master ovs-system state UP mode DEFAULT group default qlen 1000\    link/ether 02:00:f0:e1:11:e2 brd ff:ff:ff:ff:ff:ff link-netns ns_blackhole
121: ovseth1@if120: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue master ovs-system state UP mode DEFAULT group default qlen 1000\    link/ether ca:38:f7:fb:22:6d brd ff:ff:ff:ff:ff:ff link-netns flowtrex1
129: ovseth5@if128: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue master ovs-system state UP mode DEFAULT group default qlen 1000\    link/ether 8e:0d:52:7c:10:6d brd ff:ff:ff:ff:ff:ff link-netns flowtrex2
28: proxy_wan_0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel master ovs-system state UNKNOWN mode DEFAULT group default qlen 1000
`
	m := parseIPLinkNetns(linkOut)
	if m["peer_bh_1"] != "ns_blackhole" || m["ovseth1"] != "flowtrex1" || m["ovseth5"] != "flowtrex2" {
		t.Fatalf("parseIPLinkNetns mismatch: %+v", m)
	}
	if _, ok := m["proxy_wan_0"]; ok {
		t.Fatalf("unexpected netns for proxy_wan_0: %+v", m)
	}
}

func TestVirtualGatewayTopology(t *testing.T) {
	arpRaw := `IP address       HW type     Flags       HW address            Mask     Device
10.20.1.12   0x1         0x2         52:54:00:e5:f8:fd     *        eth5_gateway
10.20.10.254  0x1         0x2         dc:da:80:bc:24:86     *        eth0_mgmt
10.20.10.2    0x1         0x0         00:00:00:00:00:00     *        eth0_mgmt
`
	arps := parseARPTable(arpRaw)
	if len(arps) != 2 || arps[0].IP != "10.20.1.12" || arps[0].MAC != "52:54:00:e5:f8:fd" {
		t.Fatalf("parseARPTable mismatch: %+v", arps)
	}

	virshOut := ` Id   Name                State
------------------------------------
 1    CONTROL-PROXY-0     running
 2    DPDK-META-GATEWAY   running
 3    NETFILTER-GATEWAY   running
 -    CONTROL-PROXY-1     shut off
`
	vms := parseVirshList(virshOut)
	if len(vms) != 4 || vms[2].Name != "NETFILTER-GATEWAY" || vms[2].State != "running" || vms[3].State != "shut off" {
		t.Fatalf("parseVirshList mismatch: %+v", vms)
	}

	domXML := `<domain type='kvm'>
  <devices>
    <interface type='bridge'>
      <mac address='52:54:00:e5:f8:fd'/>
      <source bridge='eth5_gateway'/>
      <target dev='gateway_ctrl'/>
      <model type='virtio'/>
    </interface>
    <hostdev mode='subsystem' type='pci' managed='yes'>
      <driver name='vfio'/>
      <source><address domain='0x0000' bus='0x3c' slot='0x00' function='0x0'/></source>
      <address type='pci' domain='0x0000' bus='0x02' slot='0x00' function='0x0'/>
    </hostdev>
    <hostdev mode='subsystem' type='pci' managed='yes'>
      <driver name='vfio'/>
      <source><address domain='0x0000' bus='0x3c' slot='0x00' function='0x1'/></source>
      <address type='pci' domain='0x0000' bus='0x12' slot='0x00' function='0x0'/>
    </hostdev>
  </devices>
</domain>`
	nics, detailedHD := parseVirshDomainXMLDetailed(domXML)
	if len(nics) != 1 || nics[0].TargetDev != "gateway_ctrl" || nics[0].Bridge != "eth5_gateway" {
		t.Fatalf("parseVirshDomainXML nics mismatch: %+v", nics)
	}
	if len(detailedHD) != 2 || detailedHD[0].HostPCI != "0000:3c:00.0" || detailedHD[0].GuestPCI != "0000:02:00.0" || detailedHD[1].GuestPCI != "0000:12:00.0" {
		t.Fatalf("parseVirshDomainXMLDetailed hostdevs mismatch: %+v", detailedHD)
	}
	_, hostdevs := parseVirshDomainXML(domXML)
	if len(hostdevs) != 2 || hostdevs[0] != "0000:3c:00.0" || hostdevs[1] != "0000:3c:00.1" {
		t.Fatalf("parseVirshDomainXML hostdevs mismatch: %+v", hostdevs)
	}

	gwDetails := parseGatewayInspectOutput("NETFILTER-GATEWAY", `wan|/sys/devices/pci0000:00/0000:00:02.1/0000:02:00.0|e8:61:1f:12:d2:56|up|1000
lan|/sys/devices/pci0000:00/0000:00:04.1/0000:12:00.0|e8:61:1f:12:d2:57|up|1000
ctrl|/sys/devices/pci0000:00/0000:00:02.0/0000:01:00.0/virtio0|52:54:00:e5:f8:fd|up|-1
===ADDR===
2: ctrl    inet 10.20.1.12/29 brd 10.20.1.15 scope global ctrl
3: wan    inet 198.51.100.149/24 brd 198.51.100.255 scope global wan
4: lan    inet 10.20.1.1/30 brd 10.20.1.3 scope global lan
===ROUTE===
default via 198.51.100.254 dev wan proto static
10.20.10.0/24 via 10.20.1.2 dev lan proto static
===NAT===
-A PREROUTING -i wan -p tcp -m tcp --dport 8765 -j DNAT --to-destination 10.20.10.1:8765
-A PREROUTING -i wan -p tcp -m tcp --dport 9999 -j DNAT --to-destination 10.20.10.1:9999
-A PREROUTING -d 198.51.100.149/32 -i wan -p tcp -m tcp --dport 20205 -m comment --comment "<Node: node-worker-2> <Proxy: ns_22> <VNI: 344>: tcp://172.157.144.101:22" -j DNAT --to-destination 100.64.32.22:20205
-A POSTROUTING -o wan -j MASQUERADE
`, detailedHD)

	in := NetTopoInput{
		Interfaces: []NetIfaceInfo{
			{Name: "enp59s0f0", MTU: "1600", State: "up", IsPhysical: true},
			{Name: "eth0_mgmt", MTU: "1500", State: "up", PhysFN: "enp59s0f0", Addrs: []string{"10.20.10.1/24", "10.20.39.1/24"}},
			{Name: "eth_pxe", MTU: "1500", State: "up", PhysFN: "enp59s0f0", Addrs: []string{"10.20.30.1/24"}},
			{Name: "eth5_gateway", MTU: "1500", State: "up", Addrs: []string{"10.20.1.9/29"}},
		},
		OVS: OVSInfo{
			Version: "2.17.7",
			Bridges: []OVSBridge{
				{
					Name: "eth5_gateway",
					Ports: []OVSPort{
						{Name: "gateway_ctrl", IfaceName: "gateway_ctrl"},
						{Name: "meta_ctrl", IfaceName: "meta_ctrl"},
					},
				},
				{
					Name: "br0",
					Ports: []OVSPort{
						{Name: "meta_wan", IfaceName: "meta_wan"},
						{Name: "meta_lan", IfaceName: "meta_lan"},
						{Name: "peer_bh_1", IfaceName: "peer_bh_1"},
					},
				},
				{
					Name: "office",
					Ports: []OVSPort{
						{Name: "proxy_wan_0", IfaceName: "proxy_wan_0"},
					},
				},
				{
					Name: "br_legacy",
					Ports: []OVSPort{
						{Name: "proxy_lan_0", IfaceName: "proxy_lan_0"},
					},
				},
				{
					Name: "flow-generate",
					Ports: []OVSPort{
						{Name: "ovseth1", IfaceName: "ovseth1"},
						{Name: "ovseth2", IfaceName: "ovseth2"},
						{Name: "ovseth5", IfaceName: "ovseth5"},
						{Name: "ovseth6", IfaceName: "ovseth6"},
					},
				},
			},
		},
		Hosts: []HostNode{
			{IP: "10.20.10.2", Name: "node-worker-1"},
			{IP: "10.20.10.3", Name: "node-worker-2"},
		},
		Probes: []Row{
			{"节点名称": "node-worker-1", "IP 地址": "10.20.10.2", "Ping 状态": "正常", "SSH (22)": "正常（0.2 ms）", "综合状态": "正常"},
			{"节点名称": "node-worker-2", "IP 地址": "10.20.10.3", "Ping 状态": "异常", "丢包 / 延迟": "100% 丢包", "SSH (22)": "不可达", "综合状态": "异常"},
		},
		DefaultGW:  "10.20.10.254",
		DefaultDev: "eth0_mgmt",
		ARPs:       arps,
		ListenTCP:  map[int]bool{8765: true},
		LinkNetns: map[string]string{
			"peer_bh_1": "ns_blackhole",
			"ovseth1":   "flowtrex1",
			"ovseth2":   "flowtrex1",
			"ovseth5":   "flowtrex2",
			"ovseth6":   "flowtrex2",
		},
		PassthroughNICs: []PassthroughNIC{
			{PCIAddr: "0000:3c:00.0", Vendor: "0x8086", Device: "0x1521", Model: "Intel I350 1GbE", Driver: "vfio-pci"},
			{PCIAddr: "0000:3c:00.1", Vendor: "0x8086", Device: "0x1521", Model: "Intel I350 1GbE", Driver: "vfio-pci"},
		},
		VMs: []VMInfo{
			{
				Name:             "NETFILTER-GATEWAY",
				State:            "running",
				BridgeNICs:       nics,
				PCIHostdevs:      hostdevs,
				HostdevMappings:  detailedHD,
				ControlIPs:       []string{"10.20.1.12", "10.20.1.1"},
				SSHPort:          2222,
				SSHStatus:        "正常（0.6 ms）",
				SSHBanner:        "SSH-2.0-OpenSSH_8.9p1",
				IsIngressGateway: true,
				Gateway:          gwDetails,
			},
			{
				Name:  "CONTROL-PROXY-0",
				State: "running",
				BridgeNICs: []VMBridgeNIC{
					{TargetDev: "proxy_wan_0", Bridge: "office", MAC: "00:00:00:00:00:01"},
					{TargetDev: "proxy_lan_0", Bridge: "br_legacy", MAC: "52:54:00:92:ad:ee"},
				},
			},
			{
				Name:  "DPDK-META-GATEWAY",
				State: "running",
				BridgeNICs: []VMBridgeNIC{
					{TargetDev: "meta_ctrl", Bridge: "eth5_gateway", MAC: "52:54:00:61:26:93"},
					{TargetDev: "meta_wan", Bridge: "br0", MAC: "52:54:00:8b:ec:a3"},
					{TargetDev: "meta_lan", Bridge: "br0", MAC: "52:54:00:1b:c7:fb"},
				},
			},
			{
				Name:  "CONTROL-PROXY-1",
				State: "shut off",
			},
		},
	}

	topo := buildNetworkTopology(in)
	if topo.Summary["vgateways"] != 1 || topo.Summary["net_vms"] != 2 || topo.Summary["stopped_vms"] != 1 || topo.Summary["nat_rules"] != 4 || topo.Summary["dnat_unreachable"] != 1 || topo.Summary["dnat_unlistening"] != 1 || len(topo.GatewayNAT) != 4 {
		t.Fatalf("unexpected topology summary: %+v / nat=%d", topo.Summary, len(topo.GatewayNAT))
	}
	nodeMap := map[string]TopoNode{}
	for _, n := range topo.Nodes {
		nodeMap[n.ID] = n
	}
	for _, id := range []string{
		"ingress:wan", "vfio:0000:3c:00.0", "vfio:0000:3c:00.1", "vgw:NETFILTER-GATEWAY",
		"vm:CONTROL-PROXY-0", "vm:DPDK-META-GATEWAY",
		"ovs:eth5_gateway", "sub:10.20.1.8/29", "sub:10.20.30.0/24", "sub:10.20.39.0/24", "nic:eth0_mgmt",
		"wl:br0:peer_bh_1", "wl:flow-generate:ovseth",
	} {
		if _, ok := nodeMap[id]; !ok {
			t.Fatalf("expected node %s missing", id)
		}
	}
	if nodeMap["ingress:wan"].IP != "198.51.100.149" || !strings.Contains(nodeMap["ingress:wan"].Sub, "198.51.100.254") {
		t.Fatalf("expected ingress:wan WAN IP & gateway, got %+v", nodeMap["ingress:wan"])
	}
	if nodeMap["vfio:0000:3c:00.0"].Kind != "wan_nic" || !strings.Contains(nodeMap["vfio:0000:3c:00.0"].Label, "(wan)") {
		t.Fatalf("expected wan_nic kind & (wan) label, got %+v", nodeMap["vfio:0000:3c:00.0"])
	}
	if nodeMap["vfio:0000:3c:00.1"].Kind != "lan_nic" || !strings.Contains(nodeMap["vfio:0000:3c:00.1"].Label, "(lan)") {
		t.Fatalf("expected lan_nic kind & (lan) label, got %+v", nodeMap["vfio:0000:3c:00.1"])
	}
	if nodeMap["wl:br0:peer_bh_1"].Meta["对端命名空间"] != "ns_blackhole" {
		t.Fatalf("expected peer_bh_1 netns ns_blackhole, got %+v", nodeMap["wl:br0:peer_bh_1"])
	}
	if !strings.Contains(nodeMap["wl:flow-generate:ovseth"].Meta["对端命名空间"], "flowtrex1") {
		t.Fatalf("expected ovseth netns flowtrex1, got %+v", nodeMap["wl:flow-generate:ovseth"])
	}
	for _, dupID := range []string{"wl:eth5_gateway:gateway_ctrl", "wl:eth5_gateway:meta_ctrl", "wl:br0:meta_wan", "wl:br0:meta_lan", "wl:office:proxy_wan_0", "wl:br_legacy:proxy_lan_0"} {
		if _, dup := nodeMap[dupID]; dup {
			t.Fatalf("unexpected redundant VM port workload node: %s", dupID)
		}
	}

	foundUnreach, foundListen, foundUnlisten := false, false, false
	for _, r := range topo.GatewayNAT {
		if r.DstPort == "20205" && r.TargetStatus == "节点不可达" {
			foundUnreach = true
		}
		if r.DstPort == "8765" && r.TargetStatus == "本机监听正常" {
			foundListen = true
		}
		if r.DstPort == "9999" && r.TargetStatus == "本机端口未监听" {
			foundUnlisten = true
		}
	}
	if !foundUnreach || !foundListen || !foundUnlisten {
		t.Fatalf("expected unreach/listen/unlisten statuses, got %+v", topo.GatewayNAT)
	}

	hasEdge := func(from, to, view string) bool {
		for _, e := range topo.Edges {
			if e.From == from && e.To == to {
				for _, v := range e.Views {
					if v == view {
						return true
					}
				}
			}
		}
		return false
	}
	if !hasEdge("ingress:wan", "vfio:0000:3c:00.0", "full") ||
		!hasEdge("vfio:0000:3c:00.0", "vgw:NETFILTER-GATEWAY", "full") ||
		!hasEdge("vgw:NETFILTER-GATEWAY", "vfio:0000:3c:00.1", "full") ||
		!hasEdge("vfio:0000:3c:00.1", "nic:eth0_mgmt", "full") ||
		!hasEdge("ovs:office", "vm:CONTROL-PROXY-0", "ovs") ||
		!hasEdge("ovs:br_legacy", "vm:CONTROL-PROXY-0", "ovs") ||
		!hasEdge("ovs:br0", "vm:DPDK-META-GATEWAY", "ovs") {
		t.Fatalf("missing expected edges in %+v", topo.Edges)
	}
	if hasEdge("ingress:wan", "vfio:0000:3c:00.1", "full") {
		t.Fatalf("LAN passthrough NIC 0000:3c:00.1 should not be connected directly from ingress:wan")
	}

	// Zero dangling edges across all 3 views + vgateway present in all 3 views.
	for _, view := range []string{"full", "ovs", "cluster"} {
		inView := map[string]bool{}
		for _, n := range topo.Nodes {
			for _, v := range n.Views {
				if v == view {
					inView[n.ID] = true
				}
			}
		}
		if !inView["vgw:NETFILTER-GATEWAY"] {
			t.Fatalf("vgw:NETFILTER-GATEWAY missing from view %s", view)
		}
		for _, e := range topo.Edges {
			for _, v := range e.Views {
				if v == view && (!inView[e.From] || !inView[e.To]) {
					t.Fatalf("dangling edge in view %s: %+v", view, e)
				}
			}
		}
	}

	// Degraded fallback (Gateway == nil) still produces valid non-dangling topology.
	degradedIn := in
	degradedVM := in.VMs[0]
	degradedVM.Gateway = nil
	degradedIn.VMs = []VMInfo{degradedVM}
	degradedTopo := buildNetworkTopology(degradedIn)
	if len(degradedTopo.GatewayNAT) != 0 || degradedTopo.Summary["vgateways"] != 1 {
		t.Fatalf("degraded topology mismatch: %+v", degradedTopo.Summary)
	}

	rep := Report{ID: "20261203T161500.000000000Z", Host: "node-ctrl", Topology: &topo}
	appendTopologyFindings(&rep, &topo)
	if len(rep.Findings) != 2 || rep.Findings[0].Module != "网络" || !strings.Contains(rep.Findings[0].Detail, "node-worker-2") || !strings.Contains(rep.Findings[1].Detail, "9999") {
		t.Fatalf("expected unreachable + unlistening DNAT findings, got %+v", rep.Findings)
	}
	var hb bytes.Buffer
	writeHTML(&hb, rep)
	if !strings.Contains(hb.String(), "NETFILTER-GATEWAY") || !strings.Contains(hb.String(), "198.51.100.149") || !strings.Contains(hb.String(), "虚拟网关 NAT 端口转发规则") {
		t.Fatalf("HTML report missing virtual gateway WAN or NAT table")
	}

	docxBytes, err := docx(rep)
	if err != nil {
		t.Fatalf("docx failed: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(docxBytes), int64(len(docxBytes)))
	if err != nil {
		t.Fatalf("docx zip invalid: %v", err)
	}
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			xmlBytes, _ := io.ReadAll(rc)
			rc.Close()
			if !strings.Contains(string(xmlBytes), "虚拟网关 NAT 端口转发规则") {
				t.Fatalf("docx missing NAT section")
			}
			dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
			for {
				if _, err := dec.Token(); err == io.EOF {
					break
				} else if err != nil {
					t.Fatalf("docx document.xml invalid XML: %v", err)
				}
			}
		}
	}
}

func TestHardwareAndOSHealthParsers(t *testing.T) {
	tmp := t.TempDir()

	// 1. EDAC ECC
	edacRoot := filepath.Join(tmp, "edac")
	os.MkdirAll(filepath.Join(edacRoot, "mc0"), 0o755)
	os.MkdirAll(filepath.Join(edacRoot, "mc1"), 0o755)
	os.WriteFile(filepath.Join(edacRoot, "mc0/mc_name"), []byte("Skylake IMC#0"), 0o644)
	os.WriteFile(filepath.Join(edacRoot, "mc0/ce_count"), []byte("0"), 0o644)
	os.WriteFile(filepath.Join(edacRoot, "mc0/ue_count"), []byte("0"), 0o644)
	os.WriteFile(filepath.Join(edacRoot, "mc1/mc_name"), []byte("Skylake IMC#1"), 0o644)
	os.WriteFile(filepath.Join(edacRoot, "mc1/ce_count"), []byte("5"), 0o644)
	os.WriteFile(filepath.Join(edacRoot, "mc1/ue_count"), []byte("1"), 0o644)

	var rep Report
	edacRows := collectEDACRows(edacRoot, &rep)
	if len(edacRows) != 2 || edacRows[0]["状态"] != "正常" || edacRows[1]["状态"] != "异常" || len(rep.Findings) != 1 || rep.Findings[0].Level != "高风险" {
		t.Fatalf("EDAC mismatch: rows=%+v findings=%+v", edacRows, rep.Findings)
	}

	// 2. hwmon temp + fan
	hwRoot := filepath.Join(tmp, "hwmon")
	os.MkdirAll(filepath.Join(hwRoot, "hwmon0"), 0o755)
	os.WriteFile(filepath.Join(hwRoot, "hwmon0/name"), []byte("coretemp"), 0o644)
	os.WriteFile(filepath.Join(hwRoot, "hwmon0/temp1_input"), []byte("45000"), 0o644)
	os.WriteFile(filepath.Join(hwRoot, "hwmon0/temp1_label"), []byte("Package id 0"), 0o644)
	os.WriteFile(filepath.Join(hwRoot, "hwmon0/temp1_max"), []byte("85000"), 0o644)
	os.WriteFile(filepath.Join(hwRoot, "hwmon0/temp1_crit"), []byte("100000"), 0o644)
	os.WriteFile(filepath.Join(hwRoot, "hwmon0/fan1_input"), []byte("3200"), 0o644)
	hwRows := collectHwmonRows(hwRoot, &rep)
	if len(hwRows) != 2 || hwRows[0]["状态"] != "正常" || !strings.Contains(hwRows[0]["指标详情"], "45.0°C") || hwRows[1]["状态"] != "正常" {
		t.Fatalf("hwmon mismatch: %+v", hwRows)
	}

	// 3. PCIe link check (ignore bridge empty slot x0, flag downgraded NIC endpoint)
	pciRoot := filepath.Join(tmp, "pci")
	os.MkdirAll(filepath.Join(pciRoot, "0000:00:1c.0"), 0o755)
	os.WriteFile(filepath.Join(pciRoot, "0000:00:1c.0/class"), []byte("0x060400"), 0o644)
	os.WriteFile(filepath.Join(pciRoot, "0000:00:1c.0/current_link_speed"), []byte("2.5 GT/s PCIe"), 0o644)
	os.WriteFile(filepath.Join(pciRoot, "0000:00:1c.0/max_link_speed"), []byte("8.0 GT/s PCIe"), 0o644)
	os.WriteFile(filepath.Join(pciRoot, "0000:00:1c.0/current_link_width"), []byte("0"), 0o644)
	os.WriteFile(filepath.Join(pciRoot, "0000:00:1c.0/max_link_width"), []byte("4"), 0o644)

	os.MkdirAll(filepath.Join(pciRoot, "0000:3b:00.0"), 0o755)
	os.WriteFile(filepath.Join(pciRoot, "0000:3b:00.0/class"), []byte("0x020000"), 0o644)
	os.WriteFile(filepath.Join(pciRoot, "0000:3b:00.0/current_link_speed"), []byte("5.0 GT/s PCIe"), 0o644)
	os.WriteFile(filepath.Join(pciRoot, "0000:3b:00.0/max_link_speed"), []byte("8.0 GT/s PCIe"), 0o644)
	os.WriteFile(filepath.Join(pciRoot, "0000:3b:00.0/current_link_width"), []byte("4"), 0o644)
	os.WriteFile(filepath.Join(pciRoot, "0000:3b:00.0/max_link_width"), []byte("8"), 0o644)

	pcieRows := checkPCIeLinkHealth(pciRoot, &rep)
	if len(pcieRows) != 1 || pcieRows[0]["状态"] != "警告" || !strings.Contains(pcieRows[0]["对象"], "0000:3b:00.0") {
		t.Fatalf("PCIe link check mismatch: %+v", pcieRows)
	}

	// 4. Ethtool SFP DOM
	sfpOut := `	Transceiver type                          : 10G Ethernet: 10G Base-SR
	Vendor name                               : HG GENUINE
	Vendor PN                                 : MTRS-01X11-H3C
	Module temperature                        : 38.50 degrees C / 101.30 degrees F
	Laser output power                        : 0.5620 mW / -2.50 dBm
	Receiver signal average optical power     : 0.0100 mW / -20.00 dBm
	Laser rx power low alarm                  : On
`
	sfpRow, sfpLvl, _ := parseEthtoolModule("enp59s0f0", sfpOut)
	if sfpRow["状态"] != "异常" || sfpLvl != "高风险" || !strings.Contains(sfpRow["指标详情"], "MTRS-01X11-H3C") {
		t.Fatalf("SFP DOM mismatch: row=%+v lvl=%s", sfpRow, sfpLvl)
	}

	// 5. Chrony / timedatectl / file-nr / conntrack / df -i / proc net tcp+udp / softnet / dmesg
	chRow, chLvl, _ := parseChronyTracking("Reference ID    : 771CB7B8 (119.28.183.184)\nStratum         : 3\nSystem time     : 0.000817896 seconds fast of NTP time\nLeap status     : Normal\n")
	if chRow["状态"] != "正常" || chLvl != "" {
		t.Fatalf("chrony mismatch: %+v", chRow)
	}
	tdRow, tdLvl, _ := parseTimedatectl("System clock synchronized: no\nNTP service: inactive\nTime zone: UTC\n")
	if tdRow["状态"] != "异常" || tdLvl != "高风险" {
		t.Fatalf("timedatectl mismatch: %+v", tdRow)
	}
	fnrRow, _, _ := parseFileNR("47552\t0\t9223372036854775807")
	if fnrRow["状态"] != "正常" || !strings.Contains(fnrRow["当前指标"], "47552") {
		t.Fatalf("file-nr mismatch: %+v", fnrRow)
	}
	ctRow, ctLvl, _ := parseConntrack("240000", "262144")
	if ctRow["状态"] != "异常" || ctLvl != "高风险" {
		t.Fatalf("conntrack mismatch: %+v", ctRow)
	}
	dfRow, dfLvl, _ := parseDFInodes("Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/sdb1 1000 880 120 88% /\n/dev/sda1 0 0 0 - /boot/efi\n")
	if dfRow["状态"] != "警告" || dfLvl != "警告" {
		t.Fatalf("df inode mismatch: %+v", dfRow)
	}

	tcpRaw := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:223D 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 123 1 00000000 100 0 0 10 0
   1: 0100007F:0035 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 124 1 00000000 100 0 0 10 0
`
	tcpCnts, tcpPorts := parseProcNetTCP(tcpRaw, "")
	if tcpCnts["LISTEN"] != 1 || tcpCnts["ESTABLISHED"] != 1 || !tcpPorts[8765] {
		t.Fatalf("parseProcNetTCP mismatch: cnts=%+v ports=%+v", tcpCnts, tcpPorts)
	}
	udpPorts := parseProcNetUDP("   0: 00000000:007B 00000000:0000 07 00000000:00000000\n", "")
	if !udpPorts[123] {
		t.Fatalf("parseProcNetUDP mismatch: %+v", udpPorts)
	}

	dropped, sq := parseSoftnetStat("00010000 00000002 00000005 00000000\n00020000 00000001 00000000 00000000\n")
	if dropped != 3 || sq != 5 {
		t.Fatalf("parseSoftnetStat mismatch: dropped=%d sq=%d", dropped, sq)
	}

	dmRow, dmLvl, _ := parseDmesgErrors("[Thu Dec  3 10:00:00 2026] i40e 0000:1a:00.0 eth2_mirror: Module EEPROM memory read not supported\n[Thu Dec  3 10:00:01 2026] Out of memory: Killed process 1234 (java)\n")
	if dmRow["状态"] != "异常" || dmLvl != "高风险" || !strings.Contains(dmRow["当前指标"], "共 1 条") || !strings.Contains(dmRow["当前指标"], "OOM(1)") {
		t.Fatalf("parseDmesgErrors mismatch: %+v", dmRow)
	}
}

func TestH3CSwitchParsersAndCorrelation(t *testing.T) {
	cfg := SwitchConfig{
		ID:       "sw_tor1",
		Name:     "机架接入交换机 H3C",
		Host:     "192.0.2.254",
		Port:     22,
		Username: "admin",
		Password: "MockSwitch#Secret!",
		Vendor:   "h3c",
		Enabled:  true,
	}

	outputs := map[string]string{
		"display version": `H3C Comware Software, Version 7.1.070, Release 1118P06
H3C S5560X-54C-EI uptime is 106 weeks, 1 day, 4 hours, 12 minutes
BOARD TYPE: S5560X-54C-EI
`,
		"display cpu-usage summary": `Slot  CPU  5Sec  1Min  5Min
1     0    5%    6%    5%
`,
		"display memory": `Memory statistics are measured in KB:
Mem: 2048000 452000 1596000 0 12000 24000 77.9%
`,
		"display power": `PowerID State Mode Current(A) Voltage(V) Power(W)
1       Normal AC   0.50       220.0      110.0
2       Normal AC   0.48       220.0      105.6
`,
		"display fan": `Slot 1:
Fan 1:
 State : Normal
 Airflow Direction : Port-to-Power
Fan 2:
 State : Normal
 Airflow Direction : Port-to-Power
`,
		"display environment": `System temperature information (degree centigrade):
Slot Sensor   Temperature Lower Warning Alarm Shutdown
1    hotspot 1 29          0     63      68    NA
`,
		"display lldp neighbor-information list": `There is no LLDP neighbor information!
`,
		"display interface brief": `Brief information on interfaces in route mode:
Link: ADM - administratively down; Stby - standby
Interface            Link Protocol Main IP         Description
Vlan10               UP   UP       10.20.10.254
Brief information on interfaces in bridge mode:
Link: ADM - administratively down; Stby - standby
Speed or Duplex: (a)/A - auto; H - half; F - full
Type: A - access; T - trunk; H - hybrid
Interface            Link Speed   Duplex Type PVID Description
GE1/0/1              UP   1G(a)   F(a)   A    10   FW-LAN
XGE1/0/49            UP   10G(a)  F(a)   T    1    CTRL-UPLINK
GE1/0/2              DOWN --      --     A    1
`,
		"display counters inbound interface": `Interface              Total (pkts) Broadcast (pkts) Multicast (pkts) Err (pkts)
GE1/0/1                123456       12               34               0
XGE1/0/49              987654       45               67               2
`,
		"display counters outbound interface": `Interface              Total (pkts) Broadcast (pkts) Multicast (pkts) Err (pkts)
GE1/0/1                223344       10               20               0
XGE1/0/49              887766       30               40               0
`,
		"display mac-address": `MAC Address      VLAN ID    State          Port/Nickname            Aging
e861-1f12-d257   10         Learned        GE1/0/1                  Y
6c92-bf10-2233   20         Learned        XGE1/0/49                Y
6c92-bf10-2244   30         Learned        XGE1/0/49                Y
`,
		"display arp": `IP address      MAC address    VLAN/VSI Name/SI       Interface                Aging Type
10.20.10.1   6c92-bf10-2233 20                     Vlan20                   1195  D
`,
	}

	if got := detectSwitchPrompt("*****\r\r\n\r\r\n\x00<H3C>"); got != "<H3C>" {
		t.Fatalf("detectSwitchPrompt NUL banner mismatch: %q", got)
	}

	sw := parseH3CSwitchOutputs(cfg, outputs)
	if !sw.Reachable || sw.Model != "H3C S5560X-54C-EI" || !strings.Contains(sw.Version, "7.1.070") {
		t.Fatalf("version/model parse mismatch: %+v", sw)
	}
	if !sw.HasCPU || sw.CPU5s != 5 || sw.CPU1m != 6 || !sw.HasMem || sw.MemTotalKB != 2048000 || sw.MemFreePct < 77.8 {
		t.Fatalf("cpu/mem parse mismatch: %+v", sw)
	}
	if !strings.Contains(sw.PowerSummary, "2/2 正常") || !strings.Contains(sw.FanSummary, "2/2 正常") || !strings.Contains(sw.TempSummary, "29°C") {
		t.Fatalf("env/power/fan parse mismatch: power=%q fan=%q temp=%q", sw.PowerSummary, sw.FanSummary, sw.TempSummary)
	}
	if len(sw.SVIs) != 1 || sw.SVIs[0].IP != "10.20.10.254" || len(sw.Ports) != 3 || sw.Ports[1].InErr != 2 || len(sw.MACTables) != 3 || len(sw.ARPTables) != 1 {
		t.Fatalf("ports/mac/arp parse mismatch: svis=%+v ports=%+v macs=%+v arps=%+v", sw.SVIs, sw.Ports, sw.MACTables, sw.ARPTables)
	}

	// Verify switch <-> host correlation & closed-loop network topology
	domXML := `<domain type='kvm'>
  <devices>
    <interface type='bridge'>
      <mac address='52:54:00:e5:f8:fd'/>
      <source bridge='eth5_gateway'/>
      <target dev='gateway_ctrl'/>
      <model type='virtio'/>
    </interface>
    <hostdev mode='subsystem' type='pci' managed='yes'>
      <driver name='vfio'/>
      <source><address domain='0x0000' bus='0x3c' slot='0x00' function='0x0'/></source>
      <address type='pci' domain='0x0000' bus='0x02' slot='0x00' function='0x0'/>
    </hostdev>
    <hostdev mode='subsystem' type='pci' managed='yes'>
      <driver name='vfio'/>
      <source><address domain='0x0000' bus='0x3c' slot='0x00' function='0x1'/></source>
      <address type='pci' domain='0x0000' bus='0x12' slot='0x00' function='0x0'/>
    </hostdev>
  </devices>
</domain>`
	nics, detailedHD := parseVirshDomainXMLDetailed(domXML)
	_, hostdevs := parseVirshDomainXML(domXML)
	gwDetails := parseGatewayInspectOutput("NETFILTER-GATEWAY", `wan|/sys/devices/pci0000:00/0000:00:02.1/0000:02:00.0|e8:61:1f:12:d2:56|up|1000
lan|/sys/devices/pci0000:00/0000:00:04.1/0000:12:00.0|e8:61:1f:12:d2:57|up|1000
===ADDR===
3: wan    inet 198.51.100.149/24 brd 198.51.100.255 scope global wan
4: lan    inet 10.20.1.1/30 brd 10.20.1.3 scope global lan
===ROUTE===
default via 198.51.100.254 dev wan proto static
10.20.10.0/24 via 10.20.1.2 dev lan proto static
`, detailedHD)

	in := NetTopoInput{
		Interfaces: []NetIfaceInfo{
			{Name: "enp59s0f0", MAC: "6c:92:bf:10:22:00", MTU: "1600", State: "up", Speed: "10000Mb/s", IsPhysical: true},
			{Name: "eth0_mgmt", MAC: "6c:92:bf:10:22:33", MTU: "1500", State: "up", PhysFN: "enp59s0f0", Addrs: []string{"10.20.10.1/24"}},
			{Name: "eth1_float", MAC: "6c:92:bf:10:22:44", MTU: "1500", State: "up", PhysFN: "enp59s0f0", Addrs: []string{"10.20.39.1/24"}},
			{Name: "eth5_gateway", MAC: "52:54:00:e5:f8:01", MTU: "1500", State: "up", Addrs: []string{"10.20.1.9/29"}},
		},
		OVS: OVSInfo{
			Bridges: []OVSBridge{
				{Name: "eth5_gateway", Ports: []OVSPort{{Name: "gateway_ctrl", IfaceName: "gateway_ctrl"}}},
			},
		},
		PassthroughNICs: []PassthroughNIC{
			{PCIAddr: "0000:3c:00.0", Vendor: "0x8086", Device: "0x1521", Model: "Intel I350 1GbE", Driver: "vfio-pci"},
			{PCIAddr: "0000:3c:00.1", Vendor: "0x8086", Device: "0x1521", Model: "Intel I350 1GbE", Driver: "vfio-pci"},
		},
		VMs: []VMInfo{
			{
				Name:             "NETFILTER-GATEWAY",
				State:            "running",
				BridgeNICs:       nics,
				PCIHostdevs:      hostdevs,
				HostdevMappings:  detailedHD,
				IsIngressGateway: true,
				Gateway:          gwDetails,
			},
		},
		Switches: []SwitchStatus{sw},
	}

	correlateSwitchPorts(&in.Switches[0], in)
	var geFound, xgeFound bool
	for _, l := range in.Switches[0].HostLinks {
		if l.SwitchPort == "GE1/0/1" && l.HostTargetID == "vfio:0000:3c:00.1" {
			geFound = true
		}
		if l.SwitchPort == "XGE1/0/49" && l.HostTargetID == "nic:enp59s0f0" && strings.Contains(l.VLANs, "20") && strings.Contains(l.VLANs, "30") {
			xgeFound = true
		}
	}
	if !geFound || !xgeFound {
		t.Fatalf("correlateSwitchPorts mismatch: %+v", in.Switches[0].HostLinks)
	}

	topo := buildNetworkTopology(in)
	if topo.Summary["switches"] != 1 {
		t.Fatalf("expected switches summary=1, got %+v", topo.Summary)
	}
	nodeByID := map[string]TopoNode{}
	for _, n := range topo.Nodes {
		nodeByID[n.ID] = n
	}
	if nodeByID["sw:sw_tor1"].Kind != "switch" || nodeByID["vfio:0000:3c:00.1"].Kind != "lan_nic" {
		t.Fatalf("expected sw:sw_tor1 and lan_nic node, got sw=%+v lan=%+v", nodeByID["sw:sw_tor1"], nodeByID["vfio:0000:3c:00.1"])
	}
	hasSwitchEdge := false
	for _, view := range []string{"full", "ovs", "cluster"} {
		inView := map[string]bool{}
		for _, n := range topo.Nodes {
			for _, nv := range n.Views {
				if nv == view {
					inView[n.ID] = true
				}
			}
		}
		for _, e := range topo.Edges {
			hasView := false
			for _, ev := range e.Views {
				if ev == view {
					hasView = true
				}
			}
			if !hasView {
				continue
			}
			if !inView[e.From] || !inView[e.To] {
				t.Fatalf("dangling edge in view %s: %+v", view, e)
			}
			if e.Kind == "switch_link" && view == "full" {
				hasSwitchEdge = true
			}
		}
	}
	if !hasSwitchEdge {
		t.Fatalf("expected switch_link edge in full topology")
	}

	// Verify store persistence (0600), password preservation & redaction, and report exports without password leak
	oldHome := home
	home = t.TempDir()
	defer func() { home = oldHome }()
	invalidateSwitchCache()

	saved, err := upsertSwitchConfig(cfg)
	if err != nil {
		t.Fatalf("upsertSwitchConfig failed: %v", err)
	}
	st, err := os.Stat(switchConfigPath())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected switches.json perm 0600, err=%v mode=%v", err, st)
	}
	updated, err := upsertSwitchConfig(SwitchConfig{
		ID:       saved.ID,
		Name:     "H3C-TOR-Updated",
		Host:     cfg.Host,
		Port:     22,
		Username: cfg.Username,
		Password: "",
		Enabled:  true,
	})
	if err != nil || updated.Password != cfg.Password {
		t.Fatalf("expected empty password update to preserve original password, err=%v", err)
	}
	pub := toSwitchConfigPublic(loadSwitchConfigs())
	if len(pub) != 1 || !pub[0].HasPassword || pub[0].Name != "H3C-TOR-Updated" {
		t.Fatalf("public config mismatch: %+v", pub)
	}
	pubJSON, _ := json.Marshal(pub)
	if strings.Contains(string(pubJSON), cfg.Password) {
		t.Fatalf("plaintext password leaked in SwitchConfigPublic JSON")
	}

	rep := Report{Host: "test-host"}
	rep.Topology = &topo
	rep.Sections = []Section{switchAudit(context.Background(), &rep, in.Switches)}
	if len(rep.Sections) != 1 || rep.Sections[0].Name != "交换机监控" || rep.Sections[0].State != "已采集" {
		t.Fatalf("switchAudit mismatch: %+v", rep.Sections)
	}

	repJSON, _ := json.Marshal(rep)
	var htmlBuf bytes.Buffer
	writeHTML(&htmlBuf, rep)
	docxBytes, err := docx(rep)
	if err != nil {
		t.Fatalf("docx export failed: %v", err)
	}
	if strings.Contains(string(repJSON), cfg.Password) || strings.Contains(htmlBuf.String(), cfg.Password) || strings.Contains(string(docxBytes), cfg.Password) {
		t.Fatalf("plaintext password leaked in report/html/docx")
	}
	if !strings.Contains(htmlBuf.String(), "交换机监控") || !strings.Contains(htmlBuf.String(), "H3C S5560X-54C-EI") {
		t.Fatalf("expected switch section in HTML export")
	}

	if err := deleteSwitchConfig(saved.ID); err != nil {
		t.Fatalf("deleteSwitchConfig failed: %v", err)
	}
	if got := loadSwitchConfigs(); len(got) != 0 {
		t.Fatalf("expected empty configs after delete, got %+v", got)
	}
}

type mockSwitchSession struct {
	banner  string
	prompt  string
	outputs map[string]string
	calls   []string
	exitCmd string
}

func (m *mockSwitchSession) Banner() string { return m.banner }
func (m *mockSwitchSession) Prompt() string { return m.prompt }
func (m *mockSwitchSession) Exec(cmd string, _ time.Duration) (string, bool) {
	m.calls = append(m.calls, cmd)
	if out, ok := m.outputs[cmd]; ok {
		return out, true
	}
	return "% Unrecognized command found at '^' position.", true
}
func (m *mockSwitchSession) Close(exitCmd string) { m.exitCmd = exitCmd }

func TestMultiVendorSwitchAutoDetectAndDrivers(t *testing.T) {
	oldOpen := openSwitchSessionFn
	defer func() { openSwitchSessionFn = oldOpen }()

	topoIn := NetTopoInput{
		Interfaces: []NetIfaceInfo{
			{Name: "enp59s0f0", MAC: "6c:92:bf:10:22:00", MTU: "1600", State: "up", Speed: "10000Mb/s", IsPhysical: true},
			{Name: "eth0_mgmt", MAC: "6c:92:bf:10:22:33", MTU: "1500", State: "up", PhysFN: "enp59s0f0"},
		},
	}

	cases := []struct {
		name        string
		vendorPref  string
		banner      string
		prompt      string
		outputs     map[string]string
		wantDriver  string
		wantNOS     string
		wantModel   string
		wantPort    string
		wantInErr   uint64
		wantSVIs    int
		wantExit    string
		checkNoDup  string
		checkFallbk string
	}{
		{
			name:       "h3c_comware7_auto_and_precache",
			vendorPref: "auto",
			banner:     "New H3C Technologies Co., Ltd.",
			prompt:     "<H3C>",
			outputs: map[string]string{
				"screen-length disable": "",
				"display version": `H3C Comware Software, Version 7.1.070, Release 1118P06
H3C S5560X-54C-EI uptime is 10 weeks, 1 day, 2 hours, 0 minutes
BOARD TYPE: S5560X-54C-EI`,
				"display cpu-usage summary": `Slot CPU 5Sec 1Min 5Min
1 0 5% 6% 5%`,
				"display memory":                      `Mem: 2048000 452000 1596000 0 12000 24000 77.9%`,
				"display power":                       "1 Normal AC 0.5 220 110",
				"display fan":                         "Fan 1:\n State : Normal",
				"display environment":                 "1 hotspot 1 30 0 63 68 NA",
				"display interface brief":             "Vlan10 UP UP 10.20.10.254\nXGE1/0/49 UP 10G(a) F(a) T 1 UPLINK",
				"display counters inbound interface":  "XGE1/0/49 1000 1 2 3",
				"display counters outbound interface": "XGE1/0/49 2000 1 2 0",
				"display mac-address":                 "6c92-bf10-2233 20 Learned XGE1/0/49 Y",
				"display arp":                         "10.20.10.1 6c92-bf10-2233 20 Vlan20 100 D",
			},
			wantDriver: "h3c_comware7",
			wantNOS:    "H3C Comware 7",
			wantModel:  "H3C S5560X-54C-EI",
			wantPort:   "XGE1/0/49",
			wantInErr:  3,
			wantSVIs:   1,
			wantExit:   "quit",
			checkNoDup: "display version",
		},
		{
			name:       "h3c_comware5_fallback_cpu_mem",
			vendorPref: "auto",
			banner:     "H3C",
			prompt:     "<SwitchV5>",
			outputs: map[string]string{
				"screen-length disable": "",
				"display version": `H3C Comware Software, Version 5.20, Release 2222P01
H3C S5120-28P-EI uptime is 20 weeks, 2 days, 1 hour, 5 minutes`,
				"display cpu-usage summary": `% Unrecognized command found at '^' position.`,
				"display cpu-usage":         "4% in last 5 seconds\n5% in last 1 minute\n6% in last 5 minutes",
				"display memory":            "System Total Memory Is: 524288 KB\nMemory Using Percentage Is: 35%",
				"display power":             "1 Normal AC 0.2 220 44",
				"display fan":               "Fan 1:\n State : Normal",
				"display environment":       "1 board 36 0 70 80 NA",
				"display interface brief":   "Vlan1 UP UP 10.0.0.1\nGE1/0/1 UP 1G F A 1",
				"display mac-address":       "6c92-bf10-2233 10 Learned GE1/0/1 Y",
			},
			wantDriver:  "h3c_comware5",
			wantNOS:     "H3C Comware 5",
			wantModel:   "H3C S5120-28P-EI",
			wantPort:    "GE1/0/1",
			wantSVIs:    1,
			wantExit:    "quit",
			checkFallbk: "display cpu-usage",
		},
		{
			name:       "huawei_vrp_cloudengine",
			vendorPref: "auto",
			banner:     "Huawei Versatile Routing Platform Software",
			prompt:     "<CE6881>",
			outputs: map[string]string{
				"screen-length 0 temporary": "",
				"display version": `Huawei Versatile Routing Platform Software
VRP (R) software, Version 8.191 (CE6881 V200R019C00SPC800)
HUAWEI CE6881-48S6CQ uptime is 45 days, 3 hours, 10 minutes`,
				"display cpu-usage":          "Five seconds: 11%: One minute: 12%: Five minutes: 10%",
				"display memory-usage":       "Memory Using Percentage Is: 28%",
				"display power":              "1 Normal AC 1.0 220 220",
				"display fan":                "Fan 1:\n State : Normal",
				"display temperature all":    "1 BASE 34 0 65 75 NA",
				"display interface brief":    "Vlanif20 up up 0.01% 0.01% 0 0\n10GE1/0/1 up up 12% 8% 4 0",
				"display ip interface brief": "Vlanif20 10.20.10.254/24 up up",
				"display mac-address":        "6c92-bf10-2233 20 dynamic 10GE1/0/1",
				"display arp brief":          "10.20.10.1 6c92-bf10-2233 20 Vlanif20",
			},
			wantDriver: "huawei_vrp",
			wantNOS:    "华为 VRP / CloudEngine",
			wantModel:  "Huawei CE6881-48S6CQ",
			wantPort:   "XGE1/0/1",
			wantInErr:  4,
			wantSVIs:   1,
			wantExit:   "quit",
		},
		{
			name:       "ruijie_rgos_auto_probe_fallback",
			vendorPref: "auto",
			banner:     "Welcome to RGOS",
			prompt:     "Ruijie#",
			outputs: map[string]string{
				"terminal length 0": "",
				"display version":   "% Invalid input detected at '^' marker.",
				"show version": `System description      : Ruijie RG-S6220-48XS6QXS-H
System version          : RGOS 12.5(1)B0101
System uptime           : 30 days, 5 hours, 11 minutes`,
				"show cpu":         "CPU utilization in five seconds: 7%, one minute: 8%, five minutes: 9%",
				"show memory":      "Total Memory: 4096 MB\nFree Memory: 3072 MB",
				"show power":       "PSU1: OK",
				"show fan":         "Fan1: Normal",
				"show temperature": "Temp1: 37 C",
				"show interfaces status": `Interface   Status      Vlan  Duplex Speed Type
TenGigabitEthernet 0/1  connected 20 full 10G`,
				"show interfaces counters errors": "TenGigabitEthernet0/1 1 2 3 0",
				"show ip interface brief":         "VLAN 20 10.20.10.254 UP",
				"show mac-address-table":          "20 6c92.bf10.2233 DYNAMIC Te0/1",
				"show arp":                        "10.20.10.1 6c92.bf10.2233 Vlan20",
			},
			wantDriver: "ruijie_rgos",
			wantNOS:    "锐捷 RGOS",
			wantModel:  "Ruijie RG-S6220-48XS6QXS-H",
			wantPort:   "XGE0/1",
			wantInErr:  3,
			wantSVIs:   1,
			wantExit:   "exit",
		},
		{
			name:       "cisco_ios_xe",
			vendorPref: "auto",
			banner:     "",
			prompt:     "SW-CORE#",
			outputs: map[string]string{
				"terminal length 0": "",
				"show version": `Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4
SW-CORE uptime is 12 weeks, 4 days, 1 hour
cisco C9300-48UXM (X86) processor`,
				"show processes cpu":              "CPU utilization for five seconds: 9%/2%; one minute: 10%; five minutes: 8%",
				"show processes memory summary":   "Processor Pool Total: 4194304000 Used: 1048576000 Free: 3145728000",
				"show env all":                    "Power Supply 1: OK\nFan Tray 1: GOOD\nSystem Temp: 38 C",
				"show interfaces status":          "Te1/0/1 uplink connected trunk full 10G 10GBase-SR",
				"show interfaces counters errors": "Te1/0/1 0 5 0 0 0 0",
				"show ip interface brief":         "Vlan20 10.20.10.254 YES NVRAM up up",
				"show mac address-table":          "20 6c92.bf10.2233 DYNAMIC Te1/0/1",
				"show ip arp":                     "Internet 10.20.10.1 10 6c92.bf10.2233 ARPA Vlan20",
			},
			wantDriver: "cisco_ios",
			wantNOS:    "Cisco IOS / IOS-XE",
			wantModel:  "Cisco C9300-48UXM",
			wantPort:   "XGE1/0/1",
			wantInErr:  5,
			wantSVIs:   1,
			wantExit:   "exit",
		},
		{
			name:       "cisco_nxos",
			vendorPref: "auto",
			banner:     "Cisco Nexus Operating System (NX-OS) Software",
			prompt:     "N9K-TOR#",
			outputs: map[string]string{
				"terminal length 0": "",
				"show version": `Cisco Nexus Operating System (NX-OS) Software
NXOS: version 9.3(8)
cisco Nexus9000 C93180YC-FX Chassis
Kernel uptime is 55 day(s), 10 hour(s), 2 minute(s)`,
				"show system resources": `CPU states : 4.00% user, 2.00% kernel, 94.00% idle
Memory usage: 16401256K total, 4210100K used, 12191156K free`,
				"show environment power":         "1 PSU1 Ok",
				"show environment fan":           "Fan1 Ok",
				"show environment temperature":   "Module 1 Inlet 28 C",
				"show interface status":          "Eth1/1 srv-01 connected 20 full 25G SFP28",
				"show interface counters errors": "Eth1/1 0 0 0 2 0 0",
				"show ip interface brief":        "Vlan20 10.20.10.254 protocol-up/link-up",
				"show mac address-table":         "* 20 6c92.bf10.2233 dynamic 0 F F Eth1/1",
				"show ip arp":                    "10.20.10.1 00:10:00 6c92.bf10.2233 Vlan20",
			},
			wantDriver: "cisco_nxos",
			wantNOS:    "Cisco NX-OS",
			wantModel:  "Cisco Nexus9000 C93180YC-FX Chassis",
			wantPort:   "Eth1/1",
			wantInErr:  2,
			wantSVIs:   1,
			wantExit:   "exit",
		},
		{
			name:       "sonic_linux_tor",
			vendorPref: "auto",
			banner:     "You are on SONiC",
			prompt:     "admin@sonic:~$",
			outputs: map[string]string{
				"show version": `SONiC Software Version: SONiC.202311
Platform: x86_64-accton_as7726_32x-r0
HwSKU: Accton-AS7726-32X`,
				"uptime":                   " 11:05:00 up 42 days, 3:14, 1 user, load average: 0.25, 0.20, 0.18",
				"top -bn1 | head -n 5":     "%Cpu(s): 6.5 us, 2.5 sy, 0.0 ni, 91.0 id, 0.0 wa",
				"show system-memory":       "Mem: 8192000 2048000 5000000 100000 1000000 6144000",
				"show platform psustatus":  "PSU 1 OK",
				"show platform fan":        "FAN 1 OK",
				"show environment":         "TEMP1 33 C",
				"show interfaces status":   "Ethernet0 0,1,2,3 100G 9100 etp1 routed up up QSFP28",
				"show interfaces counters": "Ethernet0 U 5000 100 1% 7 0 0 6000 200 1% 0 0",
				"show ip interfaces":       "Vlan20 10.20.10.254/24 up/up",
				"show mac":                 "1 20 6c:92:bf:10:22:33 Ethernet0 Dynamic",
				"show arp":                 "10.20.10.1 6c:92:bf:10:22:33 Ethernet0 Vlan20",
			},
			wantDriver: "sonic",
			wantNOS:    "SONiC Linux",
			wantModel:  "Accton-AS7726-32X",
			wantPort:   "Eth0",
			wantInErr:  7,
			wantSVIs:   1,
			wantExit:   "exit",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sess := &mockSwitchSession{
				banner:  tc.banner,
				prompt:  tc.prompt,
				outputs: tc.outputs,
			}
			openSwitchSessionFn = func(ctx context.Context, host string, port int, username, password string) (switchSession, error) {
				return sess, nil
			}
			sw := probeSwitch(context.Background(), SwitchConfig{
				ID:       "sw_" + tc.name,
				Name:     tc.name,
				Host:     "192.0.2.10",
				Port:     22,
				Username: "admin",
				Password: "MockSwitch#Secret!",
				Vendor:   tc.vendorPref,
				Enabled:  true,
			})
			if !sw.Reachable || sw.Driver != tc.wantDriver || sw.DetectedNOS != tc.wantNOS {
				t.Fatalf("driver/detect mismatch: got driver=%q nos=%q reachable=%v err=%q", sw.Driver, sw.DetectedNOS, sw.Reachable, sw.Error)
			}
			if !strings.Contains(sw.Model, tc.wantModel) {
				t.Fatalf("model mismatch: got %q want contains %q", sw.Model, tc.wantModel)
			}
			if !sw.HasCPU || !sw.HasMem || sw.PowerSummary == "" || sw.FanSummary == "" || sw.TempSummary == "" {
				t.Fatalf("expected full CPU/Mem/Env health: %+v", sw)
			}
			if len(sw.SVIs) != tc.wantSVIs {
				t.Fatalf("SVIs mismatch: got %d want %d (%+v)", len(sw.SVIs), tc.wantSVIs, sw.SVIs)
			}
			if sess.exitCmd != tc.wantExit {
				t.Fatalf("exitCmd mismatch: got %q want %q", sess.exitCmd, tc.wantExit)
			}

			var portHit *SwitchPort
			for i := range sw.Ports {
				if sw.Ports[i].Name == tc.wantPort {
					portHit = &sw.Ports[i]
					break
				}
			}
			if portHit == nil || portHit.LinkState != "UP" || portHit.InErr != tc.wantInErr {
				t.Fatalf("port %s mismatch: got %+v across ports %+v", tc.wantPort, portHit, sw.Ports)
			}

			if tc.checkNoDup != "" {
				cnt := 0
				for _, c := range sess.calls {
					if c == tc.checkNoDup {
						cnt++
					}
				}
				if cnt != 1 {
					t.Fatalf("expected probe command %q called exactly once, got %d (%v)", tc.checkNoDup, cnt, sess.calls)
				}
			}
			if tc.checkFallbk != "" {
				found := false
				for _, c := range sess.calls {
					if c == tc.checkFallbk {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected fallback command %q to run, calls=%v", tc.checkFallbk, sess.calls)
				}
			}

			correlateSwitchPorts(&sw, topoIn)
			if len(sw.HostLinks) != 1 || sw.HostLinks[0].SwitchPort != tc.wantPort || sw.HostLinks[0].HostTargetID != "nic:enp59s0f0" {
				t.Fatalf("expected MAC rollup correlation to nic:enp59s0f0 via %s, got %+v (macs=%+v)", tc.wantPort, sw.HostLinks, sw.MACTables)
			}
		})
	}
}

func TestSwitchComputeNodeCorrelationAndTopology(t *testing.T) {
	sw := SwitchStatus{
		ID:          "sw_cluster",
		Name:        "机架接入交换机 H3C",
		Host:        "10.20.10.254",
		Port:        22,
		Vendor:      "auto",
		Driver:      "h3c_comware7",
		DetectedNOS: "H3C Comware 7",
		Reachable:   true,
		Model:       "H3C S5560X-54C-EI",
		Ports: []SwitchPort{
			{Name: "XGE1/0/49", LinkState: "UP", Speed: "10G(a)", Type: "T", PVID: "1", Description: "CONTROL-UPLINK"},
			{Name: "XGE1/0/50", LinkState: "UP", Speed: "10G(a)", Type: "T", PVID: "1"},
			{Name: "XGE1/0/51", LinkState: "UP", Speed: "10G(a)", Type: "T", PVID: "1"},
			{Name: "XGE1/0/52", LinkState: "UP", Speed: "10G(a)", Type: "A", PVID: "20"},
			{Name: "GE1/0/10", LinkState: "DOWN", Speed: "--", Type: "A", PVID: "20", Description: "UPLINK-cluster-compute-4"},
		},
		// Scenario C: compute-3 matched via LLDP
		LLDPNeighbors: []SwitchLLDPNeighbor{
			{LocalPort: "XGE1/0/52", ChassisID: "001b-21aa-cc03", PeerPort: "ens3f0", SysName: "cluster-compute-3"},
		},
		// Scenario A (switch ARP+MAC multi-plane on XGE1/0/50), B (host ARP+MAC on XGE1/0/51), and local XGE1/0/49
		MACTables: []SwitchMAC{
			{MAC: "6c:92:bf:10:22:33", VLAN: "20", State: "Learned", Port: "XGE1/0/49"},
			{MAC: "aa:bb:cc:01:01:01", VLAN: "20", State: "Learned", Port: "XGE1/0/50"},
			{MAC: "aa:bb:cc:01:01:02", VLAN: "50", State: "Learned", Port: "XGE1/0/50"},
			{MAC: "aa:bb:cc:02:02:01", VLAN: "20", State: "Learned", Port: "XGE1/0/51"},
		},
		ARPTables: []SwitchARP{
			{IP: "10.20.10.1", MAC: "6c:92:bf:10:22:33", VLAN: "20", Iface: "Vlan20"},
			{IP: "10.20.10.2", MAC: "aa:bb:cc:01:01:01", VLAN: "20", Iface: "Vlan20"},
			{IP: "10.20.20.2", MAC: "aa:bb:cc:01:01:02", VLAN: "50", Iface: "Vlan50"},
		},
	}

	in := NetTopoInput{
		Interfaces: []NetIfaceInfo{
			{Name: "enp59s0f0", MAC: "6c:92:bf:10:22:00", MTU: "1600", State: "up", Speed: "10000Mb/s", IsPhysical: true},
			{Name: "eth0_mgmt", MAC: "6c:92:bf:10:22:33", MTU: "1500", State: "up", PhysFN: "enp59s0f0", Addrs: []string{"10.20.10.1/24"}},
			{Name: "eth4_vtep", MAC: "6c:92:bf:10:22:44", MTU: "1500", State: "up", PhysFN: "enp59s0f0", Addrs: []string{"10.20.20.1/24"}},
		},
		Hosts: []HostNode{
			{IP: "10.20.10.1", Name: "node-ctrl"},
			{IP: "10.20.10.2", Name: "node-worker-1"},
			{IP: "10.20.20.2", Name: "vtep-node-worker-1"},
			{IP: "10.20.10.3", Name: "node-worker-2"},
			{IP: "10.20.10.4", Name: "cluster-compute-3"},
			{IP: "10.20.10.5", Name: "cluster-compute-4"},
		},
		Probes: []Row{
			{"节点名称": "node-worker-1", "IP 地址": "10.20.10.2", "Ping 状态": "正常", "丢包 / 延迟": "0% 0.2ms", "SSH (22)": "正常", "综合状态": "正常"},
			{"节点名称": "vtep-node-worker-1", "IP 地址": "10.20.20.2", "Ping 状态": "正常", "丢包 / 延迟": "0% 0.3ms", "SSH (22)": "正常", "综合状态": "正常"},
			{"节点名称": "node-worker-2", "IP 地址": "10.20.10.3", "Ping 状态": "正常", "丢包 / 延迟": "0% 0.3ms", "SSH (22)": "正常", "综合状态": "正常"},
			{"节点名称": "cluster-compute-3", "IP 地址": "10.20.10.4", "Ping 状态": "正常", "丢包 / 延迟": "0% 0.4ms", "SSH (22)": "正常", "综合状态": "正常"},
			{"节点名称": "cluster-compute-4", "IP 地址": "10.20.10.5", "Ping 状态": "异常", "丢包 / 延迟": "100% 丢包", "SSH (22)": "不可达", "综合状态": "异常"},
		},
		ARPs: []ARPEntry{
			// Scenario B: L2-only switch where switch ARP doesn't have 10.20.10.3, but control node kernel ARP does
			{IP: "10.20.10.3", MAC: "aa:bb:cc:02:02:01", Dev: "eth0_mgmt"},
			{IP: "10.20.10.5", MAC: "00:00:00:00:00:00", Dev: "eth0_mgmt"},
		},
		Switches: []SwitchStatus{sw},
	}

	correlateSwitchPorts(&in.Switches[0], in)
	byPort := map[string]SwitchHostLink{}
	for _, l := range in.Switches[0].HostLinks {
		if l.TargetType == "peer" {
			byPort[l.SwitchPort] = l
		}
	}
	// Scenario A: multi-plane deduplicated into single link on XGE1/0/50
	l50, ok50 := byPort["XGE1/0/50"]
	if !ok50 || l50.HostTargetID != "peer:10.20.10.2" || l50.HostTargetLabel != "node-worker-1" || len(l50.PeerTargetIDs) != 2 || l50.VLANs != "20, 50" || !strings.Contains(l50.Method, "交换机 ARP/MAC") {
		t.Fatalf("scenario A mismatch on XGE1/0/50: %+v", byPort["XGE1/0/50"])
	}
	// Scenario B: L2 host ARP + switch MAC
	l51, ok51 := byPort["XGE1/0/51"]
	if !ok51 || l51.HostTargetID != "peer:10.20.10.3" || !strings.Contains(l51.Method, "控制节点 ARP") {
		t.Fatalf("scenario B mismatch on XGE1/0/51: %+v", byPort["XGE1/0/51"])
	}
	// Scenario C: LLDP compute peer
	l52, ok52 := byPort["XGE1/0/52"]
	if !ok52 || l52.HostTargetID != "peer:10.20.10.4" || !strings.Contains(l52.Method, "LLDP") || len(l52.HostIfaces) == 0 || l52.HostIfaces[0] != "ens3f0" {
		t.Fatalf("scenario C mismatch on XGE1/0/52: %+v", byPort["XGE1/0/52"])
	}
	// Scenario D: DOWN port Description fallback
	l10, ok10 := byPort["GE1/0/10"]
	if !ok10 || l10.HostTargetID != "peer:10.20.10.5" || l10.State != "down" || !strings.Contains(l10.Method, "端口描述匹配") {
		t.Fatalf("scenario D mismatch on GE1/0/10: %+v", byPort["GE1/0/10"])
	}

	topo := buildNetworkTopology(in)
	nodeByID := map[string]TopoNode{}
	for _, n := range topo.Nodes {
		nodeByID[n.ID] = n
	}
	for _, view := range []string{"full", "ovs", "cluster"} {
		inView := map[string]bool{}
		for _, n := range topo.Nodes {
			for _, nv := range n.Views {
				if nv == view {
					inView[n.ID] = true
				}
			}
		}
		for _, e := range topo.Edges {
			hasView := false
			for _, ev := range e.Views {
				if ev == view {
					hasView = true
				}
			}
			if !hasView {
				continue
			}
			if !inView[e.From] || !inView[e.To] {
				t.Fatalf("dangling edge in view %s: %+v", view, e)
			}
		}
	}

	peerEdgeHits := map[string]bool{}
	for _, e := range topo.Edges {
		if e.Kind == "switch_link" && e.From == "sw:sw_cluster" && strings.HasPrefix(e.To, "peer:") {
			peerEdgeHits[e.To] = true
		}
	}
	for _, pid := range []string{"peer:10.20.10.2", "peer:10.20.10.3", "peer:10.20.10.4", "peer:10.20.10.5"} {
		if !peerEdgeHits[pid] {
			t.Fatalf("expected switch_link edge to %s, got %+v", pid, peerEdgeHits)
		}
		if nodeByID[pid].Meta["接入交换机端口"] == "" {
			t.Fatalf("expected peer %s Meta[接入交换机端口] populated, got %+v", pid, nodeByID[pid].Meta)
		}
	}
	if nodeByID["peer:10.20.20.2"].Meta["接入交换机端口"] == "" {
		t.Fatalf("expected secondary plane peer:10.20.20.2 Meta[接入交换机端口] populated, got %+v", nodeByID["peer:10.20.20.2"].Meta)
	}

	rep := Report{Host: "node-ctrl"}
	sec := switchAudit(context.Background(), &rep, topo.Switches)
	foundPeerRow := false
	for _, row := range sec.Rows {
		if row["指标类别"] == "计算节点接线" && strings.Contains(row["当前指标"], "已关联 4 条节点接线") {
			foundPeerRow = true
		}
	}
	if !foundPeerRow {
		t.Fatalf("expected 计算节点接线 row with 4 links in switchAudit, got %+v", sec.Rows)
	}
}

func TestComboA_TopProcsReportDiffAndSwitchTransceivers(t *testing.T) {
	// A1: Top 10 CPU / Memory processes via synthetic /proc tree
	procRoot := t.TempDir()
	for _, spec := range []struct {
		pid, comm, rss, cmd string
	}{
		{"101", "python3 worker", "204800", "/usr/bin/python3\x00worker.py"},
		{"202", "redis-server", "1048576", "/usr/bin/redis-server\x00*:6379"},
	} {
		dir := filepath.Join(procRoot, spec.pid)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		statContent := fmt.Sprintf("%s (%s) R 1 1 1 0 -1 0 0 0 0 0 150 50 0 0 20 0 1 0 100 0 0", spec.pid, spec.comm)
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(statContent), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte("Uid:\t0\t0\t0\t0\nVmRSS:\t"+spec.rss+" kB\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(spec.cmd), 0644); err != nil {
			t.Fatal(err)
		}
	}
	a := map[int]procSnap{
		101: {comm: "python3 worker", ticks: 100},
		202: {comm: "redis-server", ticks: 190},
	}
	b := snapshotProcs(procRoot)
	topCPU, topMem := collectTopProcs(procRoot, a, b, 1000, 4*1024*1024)
	if len(topCPU) != 2 || topCPU[0]["PID"] != "101" || topCPU[0]["进程"] != "python3 worker" {
		t.Fatalf("unexpected topCPU: %+v", topCPU)
	}
	if !strings.Contains(topCPU[0]["命令"], "/usr/bin/python3 worker.py") {
		t.Fatalf("expected joined cmdline, got %+v", topCPU[0])
	}
	if len(topMem) != 2 || topMem[0]["PID"] != "202" || topMem[0]["内存 MiB"] != "1024.0" {
		t.Fatalf("unexpected topMem: %+v", topMem)
	}

	// A2: Report retention pruning + baseline diff
	oldHome := home
	defer func() { home = oldHome }()
	home = t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "reports"), 0755); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 7; i++ {
		id := fmt.Sprintf("20261204T10000%d.000000000Z", i)
		if err := saveReport(Report{ID: id, Host: "node-a", Time: "2026-12-04 10:00:0" + fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if rem := pruneOldReports(4); rem != 3 {
		t.Fatalf("expected 3 pruned reports, got %d", rem)
	}
	if got := len(reportFiles()); got != 4 {
		t.Fatalf("expected 4 remaining reports, got %d", got)
	}
	baseRep := Report{
		ID:       "20261204T100001.000000000Z",
		Host:     "node-a",
		Findings: []Finding{{Level: "警告", Module: "存储", Target: "/data", Detail: "old issue"}},
		Sections: []Section{{Name: "存储", State: "正常", Columns: []string{"设备", "状态"}, Rows: []Row{{"设备": "/dev/sda1", "状态": "正常"}}}},
	}
	currRep := Report{
		ID:       "20261204T100002.000000000Z",
		Host:     "node-a",
		Findings: []Finding{{Level: "高风险", Module: "网络", Target: "eth0", Detail: "link down"}},
		Sections: []Section{{Name: "存储", State: "警告", Columns: []string{"设备", "状态"}, Rows: []Row{{"设备": "/dev/sda1", "状态": "异常"}, {"设备": "/dev/sdb1", "状态": "正常"}}}},
	}
	df := diffReports(baseRep, currRep)
	if df.Summary["added_findings"] != 1 || df.Summary["resolved_findings"] != 1 || df.Summary["changed_sections"] != 1 || df.Summary["changed_rows"] != 2 {
		t.Fatalf("unexpected diff summary: %+v", df.Summary)
	}

	// A3: Switch transceiver parsing (H3C DDM restricted + Rx power alarm)
	swRestricted := SwitchStatus{ID: "sw1", Reachable: true, Name: "H3C-SW", Host: "10.20.10.254"}
	h3cInfo := `
Ten-GigabitEthernet1/0/49 transceiver information:
  Transceiver Type              : 10G_BASE_SR_SFP
  Connector Type                : LC
  Wavelength(nm)                : 850
  Vendor Name                   : FINISAR CORP.
  Part Number                   : FTLX8574D3BCL
  Digital Diagnostic Monitoring : YES
`
	h3cDomRestricted := `
Ten-GigabitEthernet1/0/49 transceiver diagnostic information:
  The transceiver does not support this function.
`
	parseSwitchTransceivers(h3cInfo, h3cDomRestricted, &swRestricted)
	if len(swRestricted.Transceivers) != 1 || swRestricted.Transceivers[0].Status != "DDM 受限" {
		t.Fatalf("expected 1 transceiver with DDM 受限, got %+v", swRestricted.Transceivers)
	}

	swAlarm := SwitchStatus{ID: "sw2", Reachable: true, Name: "Core-SW", Host: "10.0.0.1"}
	domLowRx := `
Ten-GigabitEthernet1/0/1 transceiver information:
  Transceiver Type              : 10G_BASE_LR_SFP
  Vendor Name                   : H3C
  Digital Diagnostic Monitoring : YES
`
	domDiag := `
Ten-GigabitEthernet1/0/1 transceiver diagnostic information:
  Current diagnostic parameters:
    Temperature(Celsius) : 41.5
    Voltage(V)           : 3.30
    Bias Current(mA)     : 18.2
    TX Power(dBm)        : -2.10
    RX Power(dBm)        : -22.50
`
	parseSwitchTransceivers(domLowRx, domDiag, &swAlarm)
	if len(swAlarm.Transceivers) != 1 || swAlarm.Transceivers[0].Status != "异常" {
		t.Fatalf("expected Rx -22.50 dBm -> 异常, got %+v", swAlarm.Transceivers)
	}
	rep := Report{Host: "host-a"}
	switchAudit(context.Background(), &rep, []SwitchStatus{swAlarm})
	hasOpticalFinding := false
	for _, fn := range rep.Findings {
		if fn.Module == "交换机" && strings.Contains(fn.Detail, "-22.50") {
			hasOpticalFinding = true
		}
	}
	if !hasOpticalFinding {
		t.Fatalf("expected switchAudit optical power alert finding, got %+v", rep.Findings)
	}
}

func TestComboB_IPMIThresholdsWebhookAndClusterMetrics(t *testing.T) {
	oldHome := home
	defer func() {
		home = oldHome
		invalidateThresholdsCache()
	}()
	home = t.TempDir()
	invalidateThresholdsCache()

	// 1. Custom thresholds persist as 0600 and drive alerts
	th := defaultAlertThresholds()
	th.GPUTempWarn = 72
	th.OpticsRxWarn = -10
	th.OpticsRxCrit = -14
	savedTh, err := saveAlertThresholds(th)
	if err != nil {
		t.Fatal(err)
	}
	if savedTh.GPUTempWarn != 72 || loadAlertThresholds().OpticsRxWarn != -10 {
		t.Fatalf("unexpected saved thresholds: %+v", savedTh)
	}
	st, err := os.Stat(thresholdsPath())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on thresholds.json, got err=%v mode=%v", err, st)
	}
	gpuRep := Report{}
	checkGPUTemp("0000:17:00.0", "75", &gpuRep)
	if len(gpuRep.Findings) != 1 || gpuRep.Findings[0].Module != "GPU" {
		t.Fatalf("expected custom GPU threshold finding, got %+v", gpuRep.Findings)
	}
	tr := SwitchTransceiver{Port: "XGE1/0/1", RxPowerDBm: "-11.5"}
	evalTransceiverHealth(&tr, false)
	if tr.Status != "警告" {
		t.Fatalf("expected optics Rx -11.5 dBm < -10 custom warn -> 警告, got %+v", tr)
	}

	// 2. Webhook payloads, masked monitor config, and real HTTP POST delivery
	var gotMu []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotMu = append(gotMu, string(b))
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"errcode":0}`))
	}))
	defer srv.Close()

	for _, wt := range []string{"dingtalk", "wecom", "feishu", "generic"} {
		if err := sendWebhook(context.Background(), wt, srv.URL+"/hook?access_token=secret123456", "Test Alert", "body", map[string]any{"k": "v"}); err != nil {
			t.Fatalf("sendWebhook(%s) failed: %v", wt, err)
		}
	}
	if len(gotMu) != 4 || !strings.Contains(gotMu[0], `"msgtype":"markdown"`) || !strings.Contains(gotMu[2], `"msgtype":"text"`) || !strings.Contains(gotMu[3], `"source":"InfraScope"`) {
		t.Fatalf("unexpected webhook payloads: %+v", gotMu)
	}
	savedMon, err := saveMonitorConfig(MonitorConfig{
		Enabled:            true,
		IntervalMin:        15,
		WebhookType:        "dingtalk",
		WebhookURL:         srv.URL + "/robot/send?access_token=abcd12345678",
		NotifyOnChangeOnly: true,
		MinLevel:           "警告",
	})
	if err != nil {
		t.Fatal(err)
	}
	pub := toMonitorConfigPublic(savedMon)
	if !pub.HasWebhook || strings.Contains(pub.WebhookMasked, "abcd12345678") {
		t.Fatalf("expected masked webhook URL, got %+v", pub)
	}

	// 3. IPMI SDR & SEL parsers
	sdrOut := `
Inlet Temp       | 04h | ok  |  7.1 | 24 degrees C
CPU1 Temp        | 0Eh | ok  |  3.1 | 51 degrees C
PS2 Status       | C1h | cr  | 10.2 | Power Supply Failure
`
	sdrRows, sdrFinds := parseIPMISDR(sdrOut)
	if len(sdrRows) != 1 || sdrRows[0]["状态"] != "异常" || len(sdrFinds) != 1 || sdrFinds[0].Level != "高风险" {
		t.Fatalf("unexpected IPMI SDR result rows=%+v finds=%+v", sdrRows, sdrFinds)
	}
	selOut := `
   1 | 12/01/2026 | 08:00:00 | Fan #0x10 | Lower Non-recoverable | Asserted
   2 | 12/02/2026 | 09:00:00 | Power Supply #0x20 | Predictive Failure | Deasserted
`
	selRows, selFinds := parseIPMISEL(selOut)
	if len(selRows) != 1 || len(selFinds) != 1 || !strings.Contains(selRows[0]["说明"], "Fan") {
		t.Fatalf("unexpected IPMI SEL result rows=%+v finds=%+v", selRows, selFinds)
	}

	// 4. Cluster node snapshot parser
	snap := `
===LOAD===
12.40 8.10 5.50 3/421 9821
===NPROC===
8
===MEM===
MemTotal:       33554432 kB
MemAvailable:    8388608 kB
SwapTotal:       4194304 kB
SwapFree:        4194304 kB
===DF===
Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/sda1        104857600  96468992   8388608      92% /
===UPTIME===
90061.22 12345.00
`
	var nm ComputeNodeMetrics
	nm.Reachable = true
	parseRemoteNodeSnapshot(snap, &nm)
	if nm.CPUCores != 8 || nm.Load1 != 12.40 || nm.RootDiskPct != 92 || nm.Uptime != "1d 1h 1m" || nm.Status != "警告" {
		t.Fatalf("unexpected ComputeNodeMetrics: %+v", nm)
	}

	// 5. Switch key_path-only authentication configuration
	keyFile := filepath.Join(home, "sw_id_rsa")
	if err := os.WriteFile(keyFile, []byte("DUMMY-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	swSaved, err := upsertSwitchConfig(SwitchConfig{
		Name:     "TOR-Key",
		Host:     "10.0.10.1",
		Port:     22,
		Username: "netops",
		KeyPath:  keyFile,
		Vendor:   "auto",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("upsertSwitchConfig with key_path failed: %v", err)
	}
	swPubs := toSwitchConfigPublic([]SwitchConfig{swSaved})
	if len(swPubs) != 1 || swPubs[0].HasPassword || !swPubs[0].HasKey || swPubs[0].KeyPath != keyFile {
		t.Fatalf("unexpected SwitchConfigPublic: %+v", swPubs)
	}
}

func TestRaidLevelPassthroughAndDegraded(t *testing.T) {
	// 1. storcli JSON: RAID5 degraded VD + JBOD passthrough PD + healthy Onln/GHS filtered out + Offln shown
	r1 := Report{}
	rows1, ok1 := parseRaidJSON([]byte(`{
		"Controllers":[{
			"Command Status":{"Controller":0,"Status":"Success"},
			"Response Data":{
				"Virtual Drives":[{"DG/VD":"0/0","TYPE":"RAID5","State":"Dgrd","Size":"3.638 TB"}],
				"Physical Drives":[
					{"EID:Slt":"64:0","State":"JBOD","DG":"-","Size":"894.25 GB","Model":"INTEL SSDSC2KB"},
					{"EID:Slt":"64:1","State":"GHS","DG":"-","Size":"3.638 TB","Model":"ST4000NM"},
					{"EID:Slt":"64:2","State":"Onln","DG":"0","Size":"3.638 TB","Model":"ST4000NM"},
					{"EID:Slt":"64:3","State":"Offln","DG":"0","Size":"3.638 TB","Model":"ST4000NM"}
				]
			}
		}]
	}`), "storcli", &r1)
	if !ok1 || len(rows1) != 3 {
		t.Fatalf("expected 3 focused storcli rows (degraded VD + JBOD + failed PD), got: %+v", rows1)
	}
	if rows1[0]["RAID 级别"] != "RAID5" || rows1[0]["是否降级"] != "已降级" || rows1[0]["状态"] != "异常（降级）" {
		t.Fatalf("expected RAID5 degraded VD, got %+v", rows1[0])
	}
	if rows1[1]["存储模式"] != "直通 (JBOD)" || rows1[1]["RAID 级别"] != "直通" || rows1[1]["是否降级"] != "不适用" || rows1[1]["状态"] != "正常" {
		t.Fatalf("expected JBOD passthrough PD, got %+v", rows1[1])
	}
	if !strings.HasSuffix(rows1[2]["对象"], "64:3") || !strings.HasPrefix(rows1[2]["状态"], "异常") {
		t.Fatalf("expected failed PD 64:3 only (healthy Onln/GHS suppressed), got %+v", rows1[2])
	}

	// 2. sas3ircu: RAID level + member summary + degraded + IT Ready passthrough + healthy OPT suppressed
	r2 := Report{}
	ircuOut := `IR Volume information
  Volume ID                               : 1
  Status of volume                        : Degraded (DGD)
  RAID level                              : RAID1E
  Size (in MB)                            : 5718000
  Physical hard disks                     :
  PHY[0] Enclosure#/Slot#                 : 2:0
  PHY[1] Enclosure#/Slot#                 : 2:1
Physical device information
  Device is a Hard disk
    Enclosure #                           : 2
    Slot #                                : 0
    State                                 : Optimal (OPT)
    Model Number                          : INTEL SSDSC2KB01
    Protocol                              : SATA
  Device is a Hard disk
    Enclosure #                           : 1
    Slot #                                : 4
    State                                 : Ready (RDY)
    Model Number                          : SAMSUNG MZ7L31T9
    Protocol                              : SATA`
	rows2 := parseIRCU(ircuOut, "sas3ircu C0", &r2)
	if len(rows2) != 2 {
		t.Fatalf("expected 2 ircu rows (healthy PD 2:0 suppressed, RDY 1:4 kept), got %+v", rows2)
	}
	if rows2[0]["RAID 级别"] != "RAID1E" || rows2[0]["是否降级"] != "已降级" || rows2[0]["状态"] != "异常（降级）" || !strings.Contains(rows2[0]["详情"], "成员盘 2 块 (2:0, 2:1)") {
		t.Fatalf("expected RAID1E degraded IR volume with member summary, got %+v", rows2[0])
	}
	if rows2[1]["存储模式"] != "直通 (HBA / IT)" || rows2[1]["RAID 级别"] != "直通" || rows2[1]["是否降级"] != "不适用" || rows2[1]["状态"] != "正常" {
		t.Fatalf("expected IT Ready passthrough disk, got %+v", rows2[1])
	}
	if stOpt, _ := classifyRaidStatus("Optimal (OPT)"); stOpt != "正常" {
		t.Fatalf("expected Optimal (OPT) -> 正常, got %q", stOpt)
	}

	// 3. ssacli / arcconf / megacli levels & JBOD & degraded
	r3 := Report{}
	arcRows := parseArcconf(`Logical Device number 0
   RAID level                             : Simple_volume
   Status of logical device               : Optimal
Logical Device number 1
   RAID level                             : 6
   Status of logical device               : Degraded`, "arcconf C1", &r3)
	if len(arcRows) != 2 || arcRows[0]["RAID 级别"] != "直通" || arcRows[0]["是否降级"] != "不适用" || arcRows[1]["RAID 级别"] != "RAID6" || arcRows[1]["是否降级"] != "已降级" || arcRows[1]["状态"] != "异常（降级）" {
		t.Fatalf("unexpected arcconf rows: %+v", arcRows)
	}
	r4 := Report{}
	megaRows := parseMegaCLI(`Adapter 0 -- Virtual Drive Information:
Virtual Drive: 0 (Target Id: 0)
RAID Level          : Primary-1, Secondary-3, RAID Level Qualifier-0
Size                : 1.818 TB
State               : Degraded`, `Adapter #0
Enclosure Device ID: 32
Slot Number: 6
Firmware state: JBOD
Inquiry Data: TOSHIBA AL15SE`, &r4)
	if len(megaRows) != 2 || megaRows[0]["RAID 级别"] != "RAID10" || megaRows[0]["是否降级"] != "已降级" || megaRows[1]["存储模式"] != "直通 (JBOD)" || megaRows[1]["是否降级"] != "不适用" {
		t.Fatalf("unexpected megacli rows: %+v", megaRows)
	}

	// 4. Linux sysfs raid_devices + HBA passthrough + NVMe direct passthrough
	root := t.TempDir()
	sysBlock := filepath.Join(root, "sys", "block")
	sysScsiHost := filepath.Join(root, "sys", "class", "scsi_host")
	h6Real := filepath.Join(root, "sys", "devices", "pci0000:5d", "0000:5e:00.0", "host6")
	tA := filepath.Join(h6Real, "target6:1:0", "6:1:0:0")
	tB := filepath.Join(h6Real, "target6:1:1", "6:1:1:0")
	tC := filepath.Join(h6Real, "target6:0:2", "6:0:2:0")
	for _, dir := range []string{
		sysBlock, sysScsiHost,
		filepath.Join(tA, "raid_devices", "6:1:0:0"),
		filepath.Join(tB, "raid_devices", "6:1:1:0"),
		tC,
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(h6Real, filepath.Join(sysScsiHost, "host6")); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(h6Real, "proc_name"), []byte("mpt3sas"), 0o644)
	_ = os.WriteFile(filepath.Join(h6Real, "board_name"), []byte("LSI3008-IT"), 0o644)
	_ = os.WriteFile(filepath.Join(h6Real, "version_product"), []byte("LSISAS3008"), 0o644)
	_ = os.WriteFile(filepath.Join(h6Real, "version_fw"), []byte("16.00.10.00"), 0o644)

	mkSD := func(name, targetDir, vendor, model, sectors string) {
		bp := filepath.Join(sysBlock, name)
		if err := os.MkdirAll(bp, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(targetDir, filepath.Join(bp, "device")); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(bp, "size"), []byte(sectors), 0o644)
		_ = os.WriteFile(filepath.Join(targetDir, "vendor"), []byte(vendor), 0o644)
		_ = os.WriteFile(filepath.Join(targetDir, "model"), []byte(model), 0o644)
	}
	mkSD("sda", tA, "LSI", "Logical Volume", "11718750000")
	_ = os.WriteFile(filepath.Join(tA, "raid_devices", "6:1:0:0", "level"), []byte("raid1e"), 0o644)
	_ = os.WriteFile(filepath.Join(tA, "raid_devices", "6:1:0:0", "state"), []byte("active"), 0o644)
	_ = os.WriteFile(filepath.Join(tA, "raid_devices", "6:1:0:0", "resync"), []byte("0"), 0o644)

	mkSD("sdb", tB, "LSI", "Logical Volume", "3906250000")
	_ = os.WriteFile(filepath.Join(tB, "raid_devices", "6:1:1:0", "level"), []byte("raid5"), 0o644)
	_ = os.WriteFile(filepath.Join(tB, "raid_devices", "6:1:1:0", "state"), []byte("degraded"), 0o644)
	_ = os.WriteFile(filepath.Join(tB, "raid_devices", "6:1:1:0", "resync"), []byte("0"), 0o644)

	mkSD("sdc", tC, "SEAGATE", "ST4000NM0023", "7814037168")

	nvmeDev := filepath.Join(sysBlock, "nvme0n1", "device")
	if err := os.MkdirAll(nvmeDev, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(sysBlock, "nvme0n1", "size"), []byte("3750748848"), 0o644)
	_ = os.WriteFile(filepath.Join(nvmeDev, "model"), []byte("SAMSUNG MZQL21T9HCJR"), 0o644)

	r5 := Report{}
	pciMap := map[string]PCI{"0000:5e:00.0": {Addr: "0000:5e:00.0", Driver: "mpt3sas"}}
	sysRows, raidPCIs, passPCIs := collectSysfsRaidAndPassthrough(sysBlock, sysScsiHost, pciMap, map[string]bool{}, &r5)
	if !raidPCIs["0000:5e:00.0"] || !passPCIs["0000:5e:00.0"] || len(sysRows) != 4 {
		t.Fatalf("expected 4 sysfs rows and raid/pass PCI marked, got rows=%+v raid=%+v pass=%+v", sysRows, raidPCIs, passPCIs)
	}
	byObj := map[string]Row{}
	for _, row := range sysRows {
		byObj[row["对象"]] = row
	}
	if byObj["/dev/sda"]["RAID 级别"] != "RAID1E" || byObj["/dev/sda"]["是否降级"] != "未降级" || byObj["/dev/sda"]["状态"] != "正常" {
		t.Fatalf("unexpected /dev/sda row: %+v", byObj["/dev/sda"])
	}
	if byObj["/dev/sdb"]["RAID 级别"] != "RAID5" || byObj["/dev/sdb"]["是否降级"] != "已降级" || byObj["/dev/sdb"]["状态"] != "异常（降级）" {
		t.Fatalf("unexpected /dev/sdb row: %+v", byObj["/dev/sdb"])
	}
	if byObj["/dev/sdc"]["存储模式"] != "直通 (HBA / JBOD)" || byObj["/dev/sdc"]["RAID 级别"] != "直通" || byObj["/dev/sdc"]["是否降级"] != "不适用" {
		t.Fatalf("unexpected /dev/sdc row: %+v", byObj["/dev/sdc"])
	}
	if byObj["/dev/nvme0n1"]["存储模式"] != "直通 (NVMe 直连)" || byObj["/dev/nvme0n1"]["RAID 级别"] != "直通" || byObj["/dev/nvme0n1"]["是否降级"] != "不适用" {
		t.Fatalf("unexpected /dev/nvme0n1 row: %+v", byObj["/dev/nvme0n1"])
	}
	if len(r5.Findings) != 1 || r5.Findings[0].Level != "高风险" || !strings.Contains(r5.Findings[0].Detail, "降级") {
		t.Fatalf("expected 1 high-risk degraded finding from sysfs, got %+v", r5.Findings)
	}
}

func TestIgnoreLoopAndSnapMounts(t *testing.T) {
	ignoredCases := []MI{
		{FS: "squashfs", Source: "/dev/loop0", Point: "/snap/core22/766"},
		{FS: "squashfs", Source: "/dev/loop1", Point: "/snap/lxd/25086"},
		{FS: "iso9660", Source: "/dev/sr0", Point: "/media/cdrom"},
		{FS: "overlay", Source: "overlay", Point: "/var/lib/docker/overlay2/abc/merged"},
		{FS: "tmpfs", Source: "tmpfs", Point: "/run"},
		{FS: "ext4", Source: "/dev/loop2", Point: "/mnt/loopimg"},
	}
	for _, m := range ignoredCases {
		if !isIgnoredStorageMount(m) {
			t.Fatalf("expected mount to be ignored: %+v", m)
		}
	}

	keptCases := []MI{
		{FS: "ext4", Source: "/dev/sda1", Point: "/"},
		{FS: "xfs", Source: "/dev/mapper/ubuntu--vg-ubuntu--lv", Point: "/data"},
		{FS: "nfs4", Source: "10.0.0.10:/export/share", Point: "/mnt/nfs"},
	}
	for _, m := range keptCases {
		if isIgnoredStorageMount(m) {
			t.Fatalf("expected normal mount to be kept: %+v", m)
		}
	}

	dfOut := `Filesystem     Inodes  IUsed  IFree IUse% Mounted on
/dev/loop0       1000   1000      0  100% /snap/core22/766
/dev/loop1        500    500      0  100% /snap/lxd/25086
/dev/sda1     1000000  42000 958000    5% /
/dev/sdb1      500000 480000  20000   96% /data`
	row, lvl, _ := parseDFInodes(dfOut)
	if lvl != "高风险" || !strings.Contains(row["当前指标"], "/data (96%)") || strings.Contains(row["当前指标"], "/snap/") {
		t.Fatalf("expected /snap/* ignored and /data 96%% caught, got row=%+v lvl=%s", row, lvl)
	}
}

func TestDiskSlowJitterOutlierAndSmartErrors(t *testing.T) {
	// Layer 1: Low-load intermittent latency spikes (gray failure: mostly 2ms, 4 spikes 85-140ms under <40% util)
	now := time.Now()
	var jitterSamples []diskWindowSample
	for i := 0; i < 40; i++ {
		await := 2.0
		util := 8.0
		switch i {
		case 7:
			await, util = 85.0, 25.0
		case 18:
			await, util = 110.0, 32.0
		case 29:
			await, util = 95.0, 22.0
		case 37:
			await, util = 140.0, 38.0
		}
		jitterSamples = append(jitterSamples, diskWindowSample{
			TS:       now.Add(time.Duration(i*2) * time.Second),
			ReadOps:  20,
			WriteOps: 5,
			IOPS:     12.5,
			AwaitMs:  await,
			UtilPct:  util,
		})
	}
	prof1 := evaluateDiskPerfSamples("sdf", "HGST HUS724020AL", "HDD", 1863.0, jitterSamples, 0x47, nil, nil, 50.0)
	if prof1.Status != "疑似慢盘" || prof1.LowLoadSpikeCount != 4 || prof1.P95AwaitMs < 85.0 || prof1.JitterRatio < 4.0 {
		t.Fatalf("expected Layer 1 intermittent jitter -> 疑似慢盘, got %+v", prof1)
	}
	if prof1.IOErrTotal != 0x47 || prof1.IOErrDelta != 0 {
		t.Fatalf("expected static ioerr_cnt=0x47 with delta=0 not to alert, got total=%d delta=%d", prof1.IOErrTotal, prof1.IOErrDelta)
	}

	// Steady healthy disk with static boot-time ioerr_cnt=0x47 stays 正常
	var okSamples []diskWindowSample
	for i := 0; i < 20; i++ {
		okSamples = append(okSamples, diskWindowSample{
			TS:       now.Add(time.Duration(i*2) * time.Second),
			ReadOps:  30,
			WriteOps: 10,
			IOPS:     20,
			AwaitMs:  3.8,
			UtilPct:  15.0,
		})
	}
	profOK := evaluateDiskPerfSamples("sda", "Logical Volume", "HDD", 5000.0, okSamples, 0x47, nil, nil, 50.0)
	if profOK.Status != "正常" || profOK.Severity != "" {
		t.Fatalf("expected steady disk with static ioerr_cnt=0x47 -> 正常, got %+v", profOK)
	}

	// Layer 2: Homogeneous peer outlier detection (sda=4ms, sdb=4.2ms, sdc=45ms HDD)
	peerList := []DiskPerfProfile{
		{Device: "sda", MediaType: "HDD", ActiveSamples: 20, TotalSamples: 20, P95AwaitMs: 4.0, Status: "正常"},
		{Device: "sdb", MediaType: "HDD", ActiveSamples: 20, TotalSamples: 20, P95AwaitMs: 4.2, Status: "正常"},
		{Device: "sdc", MediaType: "HDD", ActiveSamples: 20, TotalSamples: 20, P95AwaitMs: 45.0, Status: "正常"},
	}
	applyDiskPeerOutliers(peerList, 3.0)
	if peerList[0].IsOutlier || peerList[1].IsOutlier || !peerList[2].IsOutlier || peerList[2].Status != "疑似慢盘" {
		t.Fatalf("expected only sdc flagged as peer outlier 疑似慢盘, got %+v", peerList)
	}

	// Layer 3: SMART passed=true with UDMA_CRC + Pending sectors, plus dmesg I/O errors & IOErrDelta>0
	smartJSON := []byte(`{
		"smart_status":{"passed":true},
		"temperature":{"current":39},
		"ata_smart_attributes":{"table":[
			{"id":5,"name":"Reallocated_Sector_Ct","raw":{"value":2,"string":"2"}},
			{"id":197,"name":"Current_Pending_Sector","raw":{"value":2,"string":"2"}},
			{"id":199,"name":"UDMA_CRC_Error_Count","raw":{"value":15,"string":"15"}}
		]}
	}`)
	sd, ok := parseSATASmartJSON(smartJSON)
	if !ok || !sd.Passed || sd.Pending != 2 || sd.UDMACRC != 15 || !hasSevereSmartIssue(sd.Issues) {
		t.Fatalf("unexpected parseSATASmartJSON result: ok=%v sd=%+v", ok, sd)
	}

	dmesgOut := `
[Mon Dec  4 04:10:01 2026] ata4: exception Emask 0x0 SAct 0x10 SErr 0x0 action 0x6 frozen
[Mon Dec  4 04:10:02 2026] ata4: hard resetting link
[Mon Dec  4 04:10:04 2026] blk_update_request: I/O error, dev sdg, sector 102488 op 0x0:(READ)
[Mon Dec  4 04:10:04 2026] sd 4:0:0:0: [sdg] hard resetting link after I/O error`
	dmap := parseDmesgDiskErrors(dmesgOut)
	if len(dmap["sdg"]) != 2 {
		t.Fatalf("expected 2 dmesg errors mapped to sdg, got %+v", dmap)
	}

	// IOErrDelta > 0 + dmesg error + latency spike -> 异常 / 高风险
	spikePlusErr := append(append([]diskWindowSample(nil), okSamples[:5]...), diskWindowSample{
		TS: now.Add(20 * time.Second), ReadOps: 5, AwaitMs: 90.0, UtilPct: 12.0, IOErrDelta: 3,
	})
	profBad := evaluateDiskPerfSamples("sdg", "ST4000NM", "HDD", 3726.0, spikePlusErr, 10, dmap["sdg"], sd.Issues, 50.0)
	if profBad.Status != "异常" || profBad.Severity != "高风险" || profBad.IOErrDelta != 3 {
		t.Fatalf("expected 异常 / 高风险 when SMART+dmesg+delta error fire, got %+v", profBad)
	}
}

func TestSFPOpticalPrecheckAndSkip(t *testing.T) {
	if ethtoolSupportsOpticalModule("Settings for eth2_mirror:\n\tSupported ports: [ TP ]\n\tPort: Twisted Pair\n\tTransceiver: internal\n\tLink detected: yes\n") {
		t.Fatal("expected Twisted Pair copper NIC to skip ethtool -m")
	}
	if ethtoolSupportsOpticalModule("Settings for eno2:\n\tSupported ports: [  ]\n\tPort: Other\n\tTransceiver: internal\n\tLink detected: no\n") {
		t.Fatal("expected internal/Other unsupported i40e port to skip ethtool -m")
	}
	if !ethtoolSupportsOpticalModule("Settings for ens3f0:\n\tSupported ports: [ FIBRE ]\n\tPort: FIBRE\n\tTransceiver: external\n\tLink detected: yes\n") {
		t.Fatal("expected FIBRE external optical port to allow ethtool -m")
	}
	if !ethtoolSupportsOpticalModule("Settings for eth0:\n\tSupported ports: [ Backplane ]\n\tPort: Direct Attach Copper\n\tTransceiver: internal\n") {
		t.Fatal("expected Direct Attach Copper DAC port to allow ethtool -m")
	}
}

func TestCSTTimeKeyMountsAndComputeNodeAssets(t *testing.T) {
	utc := time.Date(2026, 12, 4, 5, 30, 0, 0, time.UTC)
	if got := formatRFC3339CST(utc); got != "2026-12-04T13:30:00+08:00" {
		t.Fatalf("formatRFC3339CST = %q", got)
	}
	if got := formatTimeStrCST("2026-12-04T05:30:00Z"); got != "2026-12-04 13:30:00 CST" {
		t.Fatalf("formatTimeStrCST(Z) = %q", got)
	}
	if got := formatTimeStrCST("not-a-time"); got != "not-a-time" {
		t.Fatalf("formatTimeStrCST should passthrough invalid input, got %q", got)
	}

	ms := []MI{
		{Device: "8:17", Root: "/", Point: "/", FS: "ext4", Source: "/dev/sdb1"},
		{Device: "8:33", Root: "/", Point: "/data", FS: "xfs", Source: "/dev/sdc1"},
	}
	statFn := func(p string) bool { return p != "/missing" }
	usageFn := func(p string) (float64, float64, uint64, uint64, bool) { return 100, 84, 0, 0, true }
	dm := collectKeyDiskMounts([]string{"/", "/mnt/data", "/data", "/missing"}, ms, statFn, usageFn)
	if len(dm) != 4 {
		t.Fatalf("expected 4 mount metrics, got %d", len(dm))
	}
	if !dm[0].Exists || dm[0].SameAsRoot || dm[0].Device != "/dev/sdb1" || dm[0].UsedPct != 84 {
		t.Fatalf("unexpected root metric: %+v", dm[0])
	}
	if !dm[1].Exists || !dm[1].SameAsRoot || dm[1].MountPoint != "/" {
		t.Fatalf("expected /mnt/data on root partition: %+v", dm[1])
	}
	if dm[2].SameAsRoot || dm[2].MountPoint != "/data" || dm[2].FreeGiB < 15.9 || dm[2].FreeGiB > 16.1 {
		t.Fatalf("expected independent /data mount: %+v", dm[2])
	}
	if dm[3].Exists {
		t.Fatalf("expected /missing to be non-existent: %+v", dm[3])
	}

	hosts := `127.0.0.1 localhost
::1 ip6-localhost ip6-loopback
10.20.10.1 node-ctrl
10.20.10.2 node-worker-1
10.20.10.3 node-worker-2
10.20.20.1 vtep-node-ctrl
10.20.20.2 vtep-node-worker-1
10.20.20.3 vtep-node-worker-2
10.20.30.1 vxlan-node-ctrl
10.20.30.2 vxlan-node-worker-1
10.20.30.3 vxlan-node-worker-2
`
	nodes := collectComputeNodeAssets(hosts, "unit-test-not-in-hosts")
	if len(nodes) != 3 {
		t.Fatalf("expected 3 logical nodes, got %d: %+v", len(nodes), nodes)
	}
	if nodes[0].Name != "node-ctrl" || nodes[0].Role != "控制节点" {
		t.Fatalf("expected control node first: %+v", nodes[0])
	}
	for _, nd := range nodes[1:] {
		if nd.Role != "计算节点" || len(nd.AllIPs) != 3 || !strings.HasPrefix(nd.IP, "10.20.10.") || len(nd.Aliases) != 3 {
			t.Fatalf("unexpected compute node grouping: %+v", nd)
		}
	}
	local := collectComputeNodeAssets(hosts, "node-ctrl")
	if !local[0].IsLocal || local[0].Status != "本机" {
		t.Fatalf("expected local control node to be marked: %+v", local[0])
	}

	raw := `===OS===
NAME="Ubuntu"
PRETTY_NAME="Ubuntu 22.04.4 LTS"
VERSION_ID="22.04"
===KERNEL===
5.15.0-105-generic
===ARCH===
x86_64
===CPU===
processor	: 0
model name	: Intel(R) Xeon(R) Gold 6330 CPU @ 2.00GHz
===NPROC===
112
===MEM===
MemTotal:       527958016 kB
===DMI===
Inspur
---DMI---
NF5280M6
===UPTIME===
90061.5 1000.0
`
	a := ClusterNodeAsset{Name: "node-worker-1"}
	parseRemoteNodeAssetSnapshot(raw, &a)
	if a.OS != "Ubuntu 22.04.4 LTS" || a.Kernel != "5.15.0-105-generic" || a.Arch != "x86_64" || a.CPUCores != 112 ||
		!strings.Contains(a.CPUModel, "Gold 6330") || a.Vendor != "Inspur" || a.Product != "NF5280M6" ||
		a.MemTotalGiB < 503 || a.MemTotalGiB > 504 || a.Uptime != "1d 1h 1m" || a.Status != "已采集" {
		t.Fatalf("unexpected remote asset parse: %+v", a)
	}
}

func TestSwitchVLANPortAssociationAndSVIEnrichment(t *testing.T) {
	// 1. H3C Comware 7 display vlan all + SVI association + natural port sorting
	h3cVlanAll := `
 VLAN ID: 10
 VLAN Type: static
 Route Interface: configured
 IPv4 address: 10.10.10.1
 IPv4 subnet mask: 255.255.255.0
 Description: MGMT_PLANE
 Name: VLAN 0010
 Tagged Ports:
    Bridge-Aggregation1(U)   Ten-GigabitEthernet1/0/49(U)
 Untagged Ports:
    GigabitEthernet1/0/10(D) GigabitEthernet1/0/1(U)
    GigabitEthernet1/0/2 to GigabitEthernet1/0/4

 VLAN ID: 20
 VLAN Type: static
 Name: STORAGE
 Tagged Ports:
    Bridge-Aggregation1(U)   Ten-GigabitEthernet1/0/50(U)
 Untagged Ports: none
`
	h3cIfBrief := `
Interface            Link Speed  Duplex Type PVID Description
Vlan-interface10     UP   --     --     --   --   10.10.10.1
Vlan20               UP   --     --     --   --
GigabitEthernet1/0/1 UP   1G(a)  F(a)   A    10   host-nic1
Ten-GigabitEthernet1/0/49 UP 10G F      T    1    uplink
`
	// Also verify canonical Vlan10 brief style parsing via H3C driver
	h3cBriefIP := `
Interface            Link Protocol Primary IP      Description
Vlan10               UP   UP       10.10.10.1
Vlan20               UP   UP       10.20.20.1
`
	swH3C := h3cComware7Driver{}.Parse(SwitchConfig{ID: "sw1", Name: "core-h3c", Host: "10.0.0.1"}, map[string]string{
		"iface_brief": h3cIfBrief + "\n" + h3cBriefIP,
		"vlan":        h3cVlanAll,
	})
	enrichSwitchVLANsAndSVIs(&swH3C)
	if len(swH3C.VLANs) < 2 {
		t.Fatalf("expected at least 2 H3C VLANs, got %+v", swH3C.VLANs)
	}
	var v10 *SwitchVLAN
	for i := range swH3C.VLANs {
		if swH3C.VLANs[i].ID == "10" {
			v10 = &swH3C.VLANs[i]
		}
	}
	if v10 == nil {
		t.Fatalf("missing VLAN 10 in H3C parse: %+v", swH3C.VLANs)
	}
	wantUT10 := []string{"GE1/0/1", "GE1/0/2", "GE1/0/3", "GE1/0/4", "GE1/0/10"}
	if strings.Join(v10.UntaggedPorts, ",") != strings.Join(wantUT10, ",") {
		t.Fatalf("expected naturally sorted VLAN 10 untagged ports %v, got %v", wantUT10, v10.UntaggedPorts)
	}
	wantTG10 := []string{"BAGG1", "XGE1/0/49"}
	if strings.Join(v10.TaggedPorts, ",") != strings.Join(wantTG10, ",") {
		t.Fatalf("expected VLAN 10 tagged ports %v, got %v", wantTG10, v10.TaggedPorts)
	}
	var svi10 *SwitchSVI
	for i := range swH3C.SVIs {
		if swH3C.SVIs[i].VLAN == "10" {
			svi10 = &swH3C.SVIs[i]
		}
	}
	if svi10 == nil || len(svi10.Ports) != 7 || svi10.Description != "MGMT_PLANE" {
		t.Fatalf("expected SVI 10 enriched with 7 ports & description MGMT_PLANE, got %+v", svi10)
	}

	// 2. Huawei VRP display vlan (UT:/TG: multiline)
	hwVlan := `
VID  Type    Ports
--------------------------------------------------------------------------------
10   common  UT:GE0/0/1(U)     GE0/0/2(D)
                GE0/0/3(U)
             TG:XGigabitEthernet0/0/1(U)    XGigabitEthernet0/0/2(U)
20   common  TG:XGigabitEthernet0/0/1(U)
`
	swHW := huaweiVRPDriver{}.Parse(SwitchConfig{ID: "sw2", Name: "ce-hw", Host: "10.0.0.2"}, map[string]string{
		"iface_brief": "Vlanif10  up  up  0%  0%  0  0\nGE0/0/1  up  up  0%  0%  0  0\n",
		"ip_brief":    "Vlanif10  172.16.10.1/24  up  up\n",
		"vlan":        hwVlan,
	})
	if len(swHW.SVIs) != 1 || swHW.SVIs[0].VLAN != "10" || len(swHW.SVIs[0].UntaggedPorts) != 3 || len(swHW.SVIs[0].TaggedPorts) != 2 {
		t.Fatalf("unexpected Huawei VRP SVI/VLAN enrichment: SVIs=%+v VLANs=%+v", swHW.SVIs, swHW.VLANs)
	}

	// 3. Cisco / Ruijie show vlan brief + MAC table trunk inference + ignore empty 1002-1005
	ciscoVlan := `
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Gi1/0/1
10   MGMT                             active    Gi1/0/2, Gi1/0/3
                                                Gi1/0/10
1002 fddi-default                     act/unsup
1003 token-ring-default               active

VLAN Type  SAID       MTU   Parent RingNo BridgeNo Stp  BrdgMode Trans1 Trans2
---- ----- ---------- ----- ------ ------ -------- ---- -------- ------ ------
1    enet  100001     1500  -      -      -        -    -        0      0
`
	swCisco := ciscoIOSDriver{}.Parse(SwitchConfig{ID: "sw3", Name: "cat-sw", Host: "10.0.0.3"}, map[string]string{
		"iface_status": "Port      Name   Status    Vlan   Duplex  Speed Type\nGi1/0/24  uplink connected trunk  a-full  a-1000 10Gbase-SR\n",
		"ip_brief":     "Vlan10  192.168.10.1  YES manual up up\n",
		"mac":          " 10  0011.2233.4455  DYNAMIC  Gi1/0/24\n",
		"vlan":         ciscoVlan,
	})
	for _, vl := range swCisco.VLANs {
		if vl.ID == "1002" || vl.ID == "1003" {
			t.Fatalf("expected empty legacy VLAN %s skipped, got %+v", vl.ID, vl)
		}
	}
	if len(swCisco.SVIs) != 1 || len(swCisco.SVIs[0].UntaggedPorts) != 3 || len(swCisco.SVIs[0].TaggedPorts) != 1 || swCisco.SVIs[0].TaggedPorts[0] != "GE1/0/24" {
		t.Fatalf("expected Cisco SVI 10 untagged=[GE1/0/2,GE1/0/3,GE1/0/10] tagged=[GE1/0/24], got %+v", swCisco.SVIs)
	}

	// 4. SONiC show vlan brief
	sonicVlan := `
+-----------+--------------+------------+----------------+-----------------------+
|   VLAN ID | IP Address   | Ports      | Port Tagging   | DHCP Helper Address   |
+===========+==============+============+================+=======================+
|        30 | 10.30.30.1/24| Ethernet0  | untagged       |                       |
|           |              | Ethernet4  | untagged       |                       |
|           |              | Ethernet48 | tagged         |                       |
+-----------+--------------+------------+----------------+-----------------------+
`
	swSonic := sonicDriver{}.Parse(SwitchConfig{ID: "sw4", Name: "sonic-leaf", Host: "10.0.0.4"}, map[string]string{
		"ip_brief": "Vlan30  10.30.30.1/24  up/up\n",
		"vlan":     sonicVlan,
	})
	if len(swSonic.VLANs) != 1 || swSonic.VLANs[0].SVIIP != "10.30.30.1" ||
		strings.Join(swSonic.VLANs[0].UntaggedPorts, ",") != "Eth0,Eth4" ||
		strings.Join(swSonic.VLANs[0].TaggedPorts, ",") != "Eth48" {
		t.Fatalf("unexpected SONiC VLAN parse: %+v", swSonic.VLANs)
	}

	// 5. Fallback association when no VLAN CLI output is available (via PVID + MACTables)
	swFallback := SwitchStatus{
		Name: "fallback-sw",
		Host: "10.0.0.5",
		SVIs: []SwitchSVI{{Name: "Vlan40", IP: "10.40.0.1", LinkState: "UP"}},
		Ports: []SwitchPort{
			{Name: "GE1/0/1", LinkState: "UP", Type: "A", PVID: "40"},
			{Name: "XGE1/0/1", LinkState: "UP", Type: "T", PVID: "1"},
		},
		MACTables: []SwitchMAC{
			{MAC: "aa:bb:cc:dd:ee:01", VLAN: "40", Port: "XGE1/0/1"},
		},
	}
	enrichSwitchVLANsAndSVIs(&swFallback)
	if len(swFallback.SVIs[0].UntaggedPorts) != 1 || swFallback.SVIs[0].UntaggedPorts[0] != "GE1/0/1" ||
		len(swFallback.SVIs[0].TaggedPorts) != 1 || swFallback.SVIs[0].TaggedPorts[0] != "XGE1/0/1" {
		t.Fatalf("unexpected fallback SVI port inference: %+v", swFallback.SVIs[0])
	}

	// 6. switchAudit includes VLAN 与端口映射 summary row
	swH3C.Reachable = true
	var rep Report
	sec := switchAudit(context.Background(), &rep, []SwitchStatus{swH3C})
	foundVLANRow := false
	for _, row := range sec.Rows {
		if row["指标类别"] == "VLAN 与端口映射" && strings.Contains(row["说明"], "VLAN 10") && strings.Contains(row["说明"], "GE1/0/1") {
			foundVLANRow = true
		}
	}
	if !foundVLANRow {
		t.Fatalf("expected VLAN 与端口映射 row in switchAudit section, got %+v", sec.Rows)
	}
}

func TestSwitchMirroringAndTrafficPorts(t *testing.T) {
	// 1. H3C display mirroring-group all + counters rate inbound/outbound + host mirror desc
	h3cMirror := `
Mirroring group 1:
   Type: Local
   Status: Active
   Mirroring port:
      GigabitEthernet1/0/1   Both
      GigabitEthernet1/0/2 to GigabitEthernet1/0/3  Inbound
      Ten-GigabitEthernet1/0/49  Outbound
   Mirroring VLAN: 10, 20
   Monitor port: GigabitEthernet1/0/24
`
	h3cBrief := `
Interface            Link Speed  Duplex Type PVID Description
GigabitEthernet1/0/1 UP   1G(a)  F(a)   A    10   compute-node-1
GigabitEthernet1/0/2 UP   1G(a)  F(a)   A    10   compute-node-2
GigabitEthernet1/0/3 UP   1G(a)  F(a)   A    10   compute-node-3
GigabitEthernet1/0/24 UP  1G(a)  F(a)   A    1    to-node-eth2_mirror
Ten-GigabitEthernet1/0/49 UP 10G F      T    1    uplink-core
`
	h3cRateIn := `
Interface   Usage(%)   Total(pps)   Broadcast(pps)   Bytes(Bps)
GE1/0/1     12%        15000        120              12500000
GE1/0/24    0%         10           0                1200
`
	h3cRateOut := `
Interface   Usage(%)   Total(pps)   Broadcast(pps)   Bytes(Bps)
GE1/0/1     8%         9000         0                8000000
GE1/0/24    18%        45000        200              25000000
`
	swH3C := h3cComware7Driver{}.Parse(SwitchConfig{ID: "sw1", Name: "h3c-core", Host: "10.0.0.1"}, map[string]string{
		"iface_brief": h3cBrief,
		"rate_in":     h3cRateIn,
		"rate_out":    h3cRateOut,
		"mirror":      h3cMirror,
	})
	enrichSwitchMirrorAndTraffic(&swH3C)
	if len(swH3C.MirrorSessions) != 1 {
		t.Fatalf("expected 1 H3C mirror session, got %+v", swH3C.MirrorSessions)
	}
	ms := swH3C.MirrorSessions[0]
	if ms.MonitorPort != "GE1/0/24" || ms.MonitorState != "UP" || !strings.Contains(ms.Description, "to-node-eth2_mirror") ||
		len(ms.SourceBoth) != 1 || len(ms.SourceInbound) != 2 || len(ms.SourceOutbound) != 1 || len(ms.SourceVLANs) != 2 {
		t.Fatalf("unexpected H3C mirror session: %+v", ms)
	}
	if !strings.Contains(ms.MonitorRate, "18%") || !strings.Contains(ms.MonitorRate, "200.0Mbps") {
		t.Fatalf("expected H3C monitor port outbound rate on GE1/0/24, got %q", ms.MonitorRate)
	}
	portMap := map[string]SwitchPort{}
	for _, p := range swH3C.Ports {
		portMap[p.Name] = p
	}
	if portMap["GE1/0/24"].MirrorRole != "流量采集口(组1)" || portMap["GE1/0/1"].MirrorRole != "镜像源口(组1·双向)" ||
		!strings.Contains(portMap["GE1/0/1"].InRate, "100.0Mbps") {
		t.Fatalf("unexpected port mirror roles/rates: %+v / %+v", portMap["GE1/0/24"], portMap["GE1/0/1"])
	}

	// 2. Huawei display observe-port + display port-mirroring + InUti/OutUti
	swHW := huaweiVRPDriver{}.Parse(SwitchConfig{ID: "sw2", Name: "hw-ce", Host: "10.0.0.2"}, map[string]string{
		"iface_brief":  "GE0/0/1  up  up  15%  9%  0  0\nXGigabitEthernet0/0/24  up  up  0%  22%  0  0\n",
		"observe_port": "Observe-port 1 : XGigabitEthernet0/0/24\n",
		"mirror":       "both  1  GigabitEthernet0/0/1\n",
	})
	if len(swHW.MirrorSessions) != 1 || swHW.MirrorSessions[0].MonitorPort != "XGE0/0/24" || len(swHW.MirrorSessions[0].SourceBoth) != 1 ||
		swHW.Ports[0].InRate != "15%" || swHW.Ports[1].OutRate != "22%" {
		t.Fatalf("unexpected Huawei mirror/rate parse: sessions=%+v ports=%+v", swHW.MirrorSessions, swHW.Ports)
	}

	// 3. Cisco / Ruijie show monitor + show interfaces counters packet sums
	ciscoCounters := `
Port          InOctets    InUcastPkts    InMcastPkts    InBcastPkts
Gi1/0/1       100000      1200           50             10
Gi1/0/24      5000        20             0              0

Port          OutOctets   OutUcastPkts   OutMcastPkts   OutBcastPkts
Gi1/0/1       200000      1800           20             5
Gi1/0/24      990000      5500           30             2
`
	ciscoMonitor := `
Session 1
---------
Type                   : Local Session
Status                 : Admin Enabled
Source Ports           :
    Both               : Gi1/0/1-2
    RX Only            : Gi1/0/3
Source VLANs           :
    Both               : 10, 20
Destination Ports      : Gi1/0/24
`
	swCisco := ciscoIOSDriver{}.Parse(SwitchConfig{ID: "sw3", Name: "cat-sw", Host: "10.0.0.3"}, map[string]string{
		"iface_status":  "Port      Name             Status    Vlan   Duplex  Speed Type\nGi1/0/1   srv-nic1         connected 10     a-full  a-1000 1000BaseT\nGi1/0/24  traffic-probe    connected 1      a-full  a-1000 1000BaseT\n",
		"counters_pkts": ciscoCounters,
		"mirror":        ciscoMonitor,
	})
	if len(swCisco.MirrorSessions) != 1 || len(swCisco.MirrorSessions[0].SourceBoth) != 2 || len(swCisco.MirrorSessions[0].SourceInbound) != 1 ||
		swCisco.MirrorSessions[0].MonitorPort != "GE1/0/24" ||
		swCisco.Ports[0].InPkts != 1260 || swCisco.Ports[1].OutPkts != 5532 {
		t.Fatalf("unexpected Cisco monitor/counters parse: sessions=%+v ports=%+v", swCisco.MirrorSessions, swCisco.Ports)
	}

	// 4. SONiC show mirror_session + rates
	swSonic := sonicDriver{}.Parse(SwitchConfig{ID: "sw4", Name: "sonic-tor", Host: "10.0.0.4"}, map[string]string{
		"iface_status": "Ethernet0  0  100G  9100  srv0  trunk  up  up  QSFP28\nEthernet48  48  100G  9100  cap-mirror  trunk  up  up  QSFP28\n",
		"counters":     "Ethernet0 U 5000 1250000 12% 0 0 0 6000 2500000 24% 0 0\nEthernet48 U 10 0 0% 0 0 0 11000 3750000 36% 0 0\n",
		"mirror":       "SPAN Sessions\nName  Status  DST Port    SRC Port   Direction\n----  ------  ----------  ---------  ---------\nspan1 active  Ethernet48  Ethernet0  BOTH\n",
	})
	if len(swSonic.MirrorSessions) != 1 || swSonic.MirrorSessions[0].MonitorPort != "Eth48" ||
		!strings.Contains(swSonic.Ports[0].InRate, "10.0Mbps") || !strings.Contains(swSonic.Ports[1].OutRate, "30.0Mbps") {
		t.Fatalf("unexpected SONiC mirror/rates parse: sessions=%+v ports=%+v", swSonic.MirrorSessions, swSonic.Ports)
	}

	// 5. Suspected capture port matched by description/peer keyword without mirror config
	swDesc := SwitchStatus{
		Name: "desc-only",
		Host: "10.0.0.5",
		Ports: []SwitchPort{
			{Name: "GE1/0/5", LinkState: "UP", Description: "uplink-normal"},
			{Name: "GE1/0/6", LinkState: "UP", Description: "to-eth2_mirror 流量采集探针"},
		},
	}
	enrichSwitchMirrorAndTraffic(&swDesc)
	if swDesc.Ports[0].MirrorRole != "" || swDesc.Ports[1].MirrorRole != "疑似采集口(描述匹配)" {
		t.Fatalf("unexpected description-based capture port detection: %+v", swDesc.Ports)
	}

	// 6. switchAudit includes 流量镜像与采集口 summary row
	swH3C.Reachable = true
	var rep Report
	sec := switchAudit(context.Background(), &rep, []SwitchStatus{swH3C})
	foundMirrorRow := false
	for _, row := range sec.Rows {
		if row["指标类别"] == "流量镜像与采集口" && strings.Contains(row["说明"], "GE1/0/24") {
			foundMirrorRow = true
		}
	}
	if !foundMirrorRow {
		t.Fatalf("expected 流量镜像与采集口 row in switchAudit section, got %+v", sec.Rows)
	}
}

func TestNvidiaRTX4090DeepMetricsAndXid(t *testing.T) {
	xmlSample := `<?xml version="1.0" ?>
<nvidia_smi_log>
  <driver_version>550.90.07</driver_version>
  <cuda_version>12.4</cuda_version>
  <gpu id="00000000:01:00.0">
    <product_name>NVIDIA GeForce RTX 4090</product_name>
    <uuid>GPU-4090-test-0001</uuid>
    <vbios_version>95.02.3C.40.01</vbios_version>
    <performance_state>P0</performance_state>
    <fan_speed>62 %</fan_speed>
    <pci>
      <pci_bus_id>00000000:01:00.0</pci_bus_id>
      <pci_gpu_link_info>
        <pcie_gen><max_link_gen>4</max_link_gen><current_link_gen>4</current_link_gen></pcie_gen>
        <link_widths><max_link_width>16x</max_link_width><current_link_width>16x</current_link_width></link_widths>
      </pci_gpu_link_info>
      <tx_util>512000 KB/s</tx_util>
      <rx_util>1024000 KB/s</rx_util>
    </pci>
    <fb_memory_usage>
      <total>24564 MiB</total>
      <used>18432 MiB</used>
      <free>6132 MiB</free>
    </fb_memory_usage>
    <utilization>
      <gpu_util>94 %</gpu_util>
      <memory_util>78 %</memory_util>
      <encoder_util>15 %</encoder_util>
      <decoder_util>5 %</decoder_util>
    </utilization>
    <temperature>
      <gpu_temp>71 C</gpu_temp>
      <gpu_temp_slow_threshold>84 C</gpu_temp_slow_threshold>
      <gpu_temp_max_threshold>90 C</gpu_temp_max_threshold>
      <memory_temp>N/A</memory_temp>
    </temperature>
    <gpu_power_readings>
      <power_draw>385.50 W</power_draw>
      <current_power_limit>450.00 W</current_power_limit>
      <default_power_limit>450.00 W</default_power_limit>
    </gpu_power_readings>
    <clocks>
      <graphics_clock>2520 MHz</graphics_clock>
      <mem_clock>10501 MHz</mem_clock>
    </clocks>
    <max_clocks>
      <graphics_clock>2640 MHz</graphics_clock>
      <mem_clock>10501 MHz</mem_clock>
    </max_clocks>
    <clocks_event_reasons>
      <clocks_event_reason_sw_power_cap>Not Active</clocks_event_reason_sw_power_cap>
      <clocks_event_reason_hw_thermal_slowdown>Not Active</clocks_event_reason_hw_thermal_slowdown>
      <clocks_event_reason_sw_thermal_slowdown>Not Active</clocks_event_reason_sw_thermal_slowdown>
      <clocks_event_reason_hw_power_brake_slowdown>Not Active</clocks_event_reason_hw_power_brake_slowdown>
    </clocks_event_reasons>
    <ecc_errors>
      <aggregate><single_bit><total>N/A</total></single_bit><double_bit><total>N/A</total></double_bit></aggregate>
    </ecc_errors>
    <processes>
      <process_info>
        <pid>22450</pid>
        <type>C</type>
        <process_name>/opt/conda/bin/python3 -m vllm.entrypoints</process_name>
        <used_memory>18100 MiB</used_memory>
      </process_info>
    </processes>
  </gpu>
  <gpu id="00000000:41:00.0">
    <product_name>NVIDIA GeForce RTX 4090</product_name>
    <performance_state>P2</performance_state>
    <fan_speed>0 %</fan_speed>
    <pci>
      <pci_bus_id>00000000:41:00.0</pci_bus_id>
      <pci_gpu_link_info>
        <pcie_gen><max_link_gen>4</max_link_gen><current_link_gen>3</current_link_gen></pcie_gen>
        <link_widths><max_link_width>16x</max_link_width><current_link_width>8x</current_link_width></link_widths>
      </pci_gpu_link_info>
    </pci>
    <fb_memory_usage><total>24564 MiB</total><used>24000 MiB</used><free>564 MiB</free></fb_memory_usage>
    <utilization><gpu_util>60 %</gpu_util><memory_util>40 %</memory_util></utilization>
    <temperature><gpu_temp>88 C</gpu_temp><gpu_temp_slow_threshold>84 C</gpu_temp_slow_threshold><gpu_temp_max_threshold>90 C</gpu_temp_max_threshold></temperature>
    <power_readings><power_draw>310.0 W</power_draw><power_limit>450.0 W</power_limit></power_readings>
    <clocks_throttle_reasons>
      <clocks_throttle_reason_hw_thermal_slowdown>Active</clocks_throttle_reason_hw_thermal_slowdown>
      <clocks_throttle_reason_hw_power_brake_slowdown>Active</clocks_throttle_reason_hw_power_brake_slowdown>
    </clocks_throttle_reasons>
  </gpu>
</nvidia_smi_log>`

	drv, cuda, gpus, err := parseNvidiaSMIQueryXML([]byte(xmlSample))
	if err != nil || drv != "550.90.07" || cuda != "12.4" || len(gpus) != 2 {
		t.Fatalf("parseNvidiaSMIQueryXML failed: err=%v drv=%q cuda=%q len=%d", err, drv, cuda, len(gpus))
	}

	th := defaultAlertThresholds()
	evaluateGPUDeviceHealth(&gpus[0], th)
	if gpus[0].Status != "正常" || gpus[0].PCIeDegraded || !gpus[0].HasFan || gpus[0].FanSpeedPct != 62 ||
		gpus[0].PowerDrawW != 385.5 || gpus[0].PowerLimitW != 450 || gpus[0].ClockGraphicsMHz != 2520 ||
		len(gpus[0].Processes) != 1 || gpus[0].Processes[0].PID != "22450" {
		t.Fatalf("unexpected healthy RTX 4090 metric: %+v", gpus[0])
	}

	evaluateGPUDeviceHealth(&gpus[1], th)
	if gpus[1].Status != "异常" || !gpus[1].PCIeDegraded || !gpus[1].HWThermalThrottle || !gpus[1].HWPowerBrake || len(gpus[1].Issues) < 4 {
		t.Fatalf("expected critical health & degraded PCIe on unhealthy RTX 4090: %+v", gpus[1])
	}

	// Idle Gen1 power-saving state should NOT trigger PCIe link degradation warning when width is max
	idleCard := GPUDeviceMetric{
		BusID: "0000:02:00.0", UtilGPUPct: 2, TempC: 38,
		PCIeGenCur: 1, PCIeGenMax: 4, PCIeWidthCur: 16, PCIeWidthMax: 16,
	}
	evaluateGPUDeviceHealth(&idleCard, th)
	if idleCard.Status != "正常" || idleCard.PCIeDegraded {
		t.Fatalf("expected idle Gen1 x16 not to warn as PCIe degraded: %+v", idleCard)
	}

	// Xid & fallen-off-bus dmesg parsing
	dmesgSample := `
[Fri Dec  4 15:10:01 2026] NVRM: Xid (PCI:0000:41:00): 79, pid='<unknown>', name=<unknown>, GPU has fallen off the bus.
[Fri Dec  4 15:10:02 2026] NVRM: Xid (PCI:0000:01:00): 31, Ch 00000010, engmask 00000101, intr 10000000
`
	xids := parseNvidiaXidDmesg(dmesgSample)
	if len(xids) != 2 || xids[0].Code != 79 || xids[0].Severity != "高风险" || xids[1].Code != 31 || xids[1].Severity != "警告" {
		t.Fatalf("unexpected Xid parse: %+v", xids)
	}

	// Ring history cap (60 samples max)
	for i := 0; i < 65; i++ {
		appendGPUHistoryPoint(&gpus[0])
	}
	if len(gpus[0].UtilSeries) != gpuHistoryMaxPoints || len(gpus[0].PowerSeries) != gpuHistoryMaxPoints {
		t.Fatalf("expected history capped at %d, got %d", gpuHistoryMaxPoints, len(gpus[0].UtilSeries))
	}
}

func TestWebhookSigningAndErrorDetection(t *testing.T) {
	home = t.TempDir()
	os.MkdirAll(filepath.Join(home, "data"), 0700)

	// 1. DingTalk HMAC-SHA256 signing & server verification
	secret := "SECtestSecretKey987654321"
	var gotQuery url.Values
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query()
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		if gotQuery.Get("sign") == "BAD" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"errcode":310000,"errmsg":"sign not match"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer srv.Close()

	if err := sendWebhookSigned(context.Background(), "dingtalk", srv.URL+"/robot/send?access_token=abc", secret, "InfraScope 告警", "detail", nil); err != nil {
		t.Fatalf("sendWebhookSigned dingtalk failed: %v", err)
	}
	tsStr := gotQuery.Get("timestamp")
	signStr := gotQuery.Get("sign")
	if tsStr == "" || signStr == "" || gotQuery.Get("access_token") != "abc" {
		t.Fatalf("expected timestamp, sign, and access_token in DingTalk URL query, got %+v", gotQuery)
	}
	uCheck, _ := url.Parse(srv.URL + "/robot/send?access_token=abc")
	tsMilli, _ := strconv.ParseInt(tsStr, 10, 64)
	expectedSignedURL := signDingTalkWebhookURL(uCheck, secret, tsMilli)
	expU, _ := url.Parse(expectedSignedURL)
	if expU.Query().Get("sign") != signStr {
		t.Fatalf("DingTalk signature mismatch: got %q want %q", signStr, expU.Query().Get("sign"))
	}

	// 2. Feishu signing payload verification
	if err := sendWebhookSigned(context.Background(), "feishu", srv.URL+"/open-apis/bot/v2/hook/xyz", "fsSecret123", "InfraScope 告警", "body", nil); err != nil {
		t.Fatalf("sendWebhookSigned feishu failed: %v", err)
	}
	var fsBody map[string]any
	if json.Unmarshal([]byte(gotBody), &fsBody) != nil || fsBody["sign"] == "" || fsBody["timestamp"] == "" {
		t.Fatalf("expected timestamp and sign in Feishu JSON payload, got %s", gotBody)
	}

	// 3. HTTP 200 with DingTalk business error code should return an error
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"errcode":310000,"errmsg":"sign not match"}`))
	}))
	defer errSrv.Close()
	if err := sendWebhookSigned(context.Background(), "dingtalk", errSrv.URL+"/robot/send?access_token=abc", secret, "Test", "body", nil); err == nil || !strings.Contains(err.Error(), "310000") {
		t.Fatalf("expected errcode 310000 error on HTTP 200 business rejection, got %v", err)
	}

	// 4. Secret persistence, masking, preserve-on-empty, and clear
	saved, err := saveMonitorConfig(MonitorConfig{
		Enabled:       true,
		WebhookType:   "dingtalk",
		WebhookURL:    srv.URL + "/robot/send?access_token=tok123456",
		WebhookSecret: "SEC1234567890abcdef",
	})
	if err != nil {
		t.Fatal(err)
	}
	pub := toMonitorConfigPublic(saved)
	if !pub.HasWebhookSecret || pub.WebhookSecretMasked != "SEC1****cdef" || strings.Contains(pub.WebhookSecretMasked, "567890") {
		t.Fatalf("unexpected masked secret: %+v", pub)
	}
	kept, err := saveMonitorConfig(MonitorConfig{
		Enabled:     true,
		WebhookType: "dingtalk",
	})
	if err != nil || kept.WebhookSecret != "SEC1234567890abcdef" {
		t.Fatalf("expected empty secret submission to preserve existing secret, got %+v err=%v", kept, err)
	}
	cleared, err := saveMonitorConfig(MonitorConfig{
		Enabled:            true,
		WebhookType:        "dingtalk",
		ClearWebhookSecret: true,
	})
	if err != nil || cleared.WebhookSecret != "" || toMonitorConfigPublic(cleared).HasWebhookSecret {
		t.Fatalf("expected ClearWebhookSecret to remove secret, got %+v err=%v", cleared, err)
	}
}

func TestComputeNodeNetworkTopologyParsingAndIntegration(t *testing.T) {
	// 1. selectComputeTopologyTargets prefers 10.20.10.* and skips probe-confirmed unreachable nodes
	hosts := `127.0.0.1 localhost
10.20.10.1 node-ctrl
10.20.20.2 vtep-node-worker-1
10.20.10.2 node-worker-1
10.20.10.3 node-worker-2
`
	probeRows := []Row{
		{"IP 地址": "10.20.10.2", "Ping 状态": "正常", "SSH (22)": "端口开放 (0.4ms)"},
		{"IP 地址": "10.20.10.3", "Ping 状态": "不可达", "SSH (22)": "不可达（超时）"},
	}
	tgts := selectComputeTopologyTargets(hosts, "node-ctrl", probeRows)
	if len(tgts) != 2 || tgts[0].SSHHost != "10.20.10.2" || tgts[0].SkipSSH ||
		tgts[1].SSHHost != "10.20.10.3" || !tgts[1].SkipSSH {
		t.Fatalf("unexpected compute topology targets: %+v", tgts)
	}

	// 2. parseComputeNodeNetworkSnapshot parses OVS, Linux bridge, Docker nets, ARP, KVM VMs, and containers
	rawSnap := `===IP_LINK===
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\    link/ether 00:11:22:33:44:01 brd ff:ff:ff:ff:ff:ff
3: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default\    link/ether 02:42:ac:11:00:01 brd ff:ff:ff:ff:ff:ff
4: br-app123456789: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default\    link/ether 02:42:ac:12:00:01 brd ff:ff:ff:ff:ff:ff
5: virbr0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default\    link/ether 52:54:00:11:22:01 brd ff:ff:ff:ff:ff:ff
6: vnet0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel master virbr0 state UNKNOWN mode DEFAULT group default\    link/ether fe:54:00:aa:bb:01 brd ff:ff:ff:ff:ff:ff
7: br_access: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN mode DEFAULT group default\    link/ether 11:22:33:44:55:66 brd ff:ff:ff:ff:ff:ff
8: dd6a0ae0_eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc fq_codel master ovs-system state UNKNOWN mode DEFAULT group default\    link/ether fe:54:00:cc:dd:01 brd ff:ff:ff:ff:ff:ff
9: virbr1: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN mode DEFAULT group default\    link/ether 52:54:00:11:22:99 brd ff:ff:ff:ff:ff:ff
===IP_ADDR===
2: eth0    inet 10.20.10.2/24 brd 10.20.10.255 scope global eth0
3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
4: br-app123456789    inet 172.18.0.1/16 brd 172.18.255.255 scope global br-app123456789
5: virbr0    inet 192.168.122.1/24 brd 192.168.122.255 scope global virbr0
===OVS===
aabbccdd-0000-0000-0000-000000000001
    Bridge br-tun
        Port br-tun
            Interface br-tun
                type: internal
        Port vxlan-control
            Interface vxlan-control
                type: vxlan
                options: {remote_ip="10.20.30.1"}
    Bridge br_access
        fail_mode: standalone
        Port br_access
            Interface br_access
                type: internal
        Port dd6a0ae0_eth0
            Interface dd6a0ae0_eth0
        Port vxlan-peer1
            Interface vxlan-peer1
                type: vxlan
                options: {remote_ip="10.20.30.3"}
    Bridge br-sdn
        Controller "tcp:127.0.0.1:6653"
            is_connected: false
        Port br-sdn
            Interface br-sdn
                type: internal
    ovs_version: "2.17.9"
===LINUX_BR===
BR:virbr0:vnet0 virbr0-nic 
BR:virbr1: 
BR:docker0:veth999 
===ARP===
IP address       HW type     Flags       HW address            Mask     Device
192.168.122.50   0x1         0x2         52:54:00:aa:bb:01     *        virbr0
===VMS===
 Id   Name          State
-----------------------------
 1    tenant-vm-01  running
 2    dd6a0ae0-vm   running
===VMXML:tenant-vm-01===
<domain type='kvm'>
  <name>tenant-vm-01</name>
  <devices>
    <interface type='bridge'>
      <mac address='52:54:00:aa:bb:01'/>
      <source bridge='virbr0'/>
      <target dev='vnet0'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
===VMXML:dd6a0ae0-vm===
<domain type='kvm'>
  <name>dd6a0ae0-vm</name>
  <devices>
    <interface type='bridge'>
      <mac address='52:54:00:cc:dd:01'/>
      <source bridge='br_access'/>
      <target dev='dd6a0ae0_eth0'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
===DOCKER_NET===
app1234567890abcdef|app-net|bridge
000000000001|bridge|bridge
===CONTAINERS===
[
  {"Id":"c111111111111111","Name":"/worker-api","Config":{"Image":"nginx:1.25"},"State":{"Status":"running"},"HostConfig":{"NetworkMode":"app-net"},"NetworkSettings":{"Networks":{"app-net":{"NetworkID":"app1234567890abcdef","IPAddress":"172.18.0.5","MacAddress":"02:42:ac:12:00:05"}}}},
  {"Id":"c222222222222222","Name":"/host-agent","Config":{"Image":"prom/node-exporter"},"State":{"Status":"running"},"HostConfig":{"NetworkMode":"host"},"NetworkSettings":{"Networks":{"host":{}}}}
]
`
	cn := parseComputeNodeNetworkSnapshot(rawSnap, ComputeNodeNetwork{NodeName: "node-worker-1", SSHHost: "10.20.10.2"})
	if cn.Status != "已采集" || cn.OVSVersion != "2.17.9" || len(cn.Bridges) != 7 || len(cn.VMs) != 2 || len(cn.Containers) != 2 || len(cn.Ifaces) != 1 {
		t.Fatalf("unexpected parsed ComputeNodeNetwork: %+v", cn)
	}
	if cn.Ifaces[0].Name != "eth0" || cn.Ifaces[0].Kind != "physical" || cn.Ifaces[0].State != "up" || cn.Ifaces[0].MTU != "1500" || cn.Ifaces[0].IP != "10.20.10.2/24" {
		t.Fatalf("unexpected compute node host iface: %+v", cn.Ifaces[0])
	}
	brByName := map[string]RemoteBridgeNet{}
	for _, b := range cn.Bridges {
		brByName[b.Name] = b
	}
	if b := brByName["br_access"]; b.State != "up" || b.LinkState != "down" || b.FailMode != "standalone" {
		t.Fatalf("expected br_access L2 OVS bridge up despite link_state=down, got %+v", b)
	}
	if b := brByName["br-sdn"]; b.State != "warn" || len(b.Controllers) != 1 {
		t.Fatalf("expected br-sdn disconnected controller warn, got %+v", b)
	}
	if b := brByName["virbr1"]; b.State != "idle" {
		t.Fatalf("expected virbr1 NO-CARRIER bridge idle, got %+v", b)
	}
	vmMap := map[string]RemoteVMNet{}
	for _, vm := range cn.VMs {
		vmMap[vm.Name] = vm
	}
	if vmMap["tenant-vm-01"].Bridge != "virbr0" || vmMap["tenant-vm-01"].IP != "192.168.122.50" || vmMap["tenant-vm-01"].MAC != "52:54:00:aa:bb:01" {
		t.Fatalf("unexpected VM enrichment: %+v", vmMap["tenant-vm-01"])
	}
	var cApp, cHost *RemoteContainerNet
	for i := range cn.Containers {
		if cn.Containers[i].Name == "worker-api" {
			cApp = &cn.Containers[i]
		} else if cn.Containers[i].Name == "host-agent" {
			cHost = &cn.Containers[i]
		}
	}
	if cApp == nil || cApp.Bridge != "br-app123456789" || cApp.IP != "172.18.0.5" || cHost == nil || cHost.Bridge != "" {
		t.Fatalf("unexpected container network mapping: app=%+v host=%+v", cApp, cHost)
	}

	// 3. Integration with buildNetworkTopology + >8 anti-crowding + compute/cluster/full SVG & export sections
	cnMany := cn
	for i := 0; i < 10; i++ {
		cnMany.Containers = append(cnMany.Containers, RemoteContainerNet{
			Name:   fmt.Sprintf("batch-%02d", i),
			State:  "running",
			Bridge: "docker0",
			IP:     fmt.Sprintf("172.17.0.%d", 10+i),
		})
	}
	topo := buildNetworkTopology(NetTopoInput{
		Interfaces: []NetIfaceInfo{
			{Name: "eth0", State: "up", Addrs: []string{"10.20.10.1/24"}, IsPhysical: true, Speed: "10Gb/s"},
		},
		Hosts:       parseHostNodes(hosts),
		ComputeNets: []ComputeNodeNetwork{cnMany},
	})
	if topo.Summary["compute_nodes_net"] != 1 || topo.Summary["compute_nodes_ok"] != 1 ||
		topo.Summary["remote_ifaces"] != 1 || topo.Summary["remote_ifaces_up"] != 1 ||
		topo.Summary["remote_bridges"] != 7 || topo.Summary["remote_ovs_bridges"] != 3 ||
		topo.Summary["remote_vxlan_tunnels"] != 2 ||
		topo.Summary["remote_vms"] != 2 || topo.Summary["remote_vms_running"] != 2 ||
		topo.Summary["remote_containers"] != 12 || topo.Summary["remote_containers_running"] != 12 {
		t.Fatalf("unexpected topology compute summary: %+v", topo.Summary)
	}
	hasComputeBr, hasComputeVM, hasGroupNode := false, false, false
	for _, n := range topo.Nodes {
		if n.Kind == "remote_bridge" && hasTopoView(n.Views, "compute") && hasTopoView(n.Views, "full") {
			hasComputeBr = true
		}
		if n.Kind == "remote_vm" && n.Label == "tenant-vm-01" && hasTopoView(n.Views, "compute") {
			hasComputeVM = true
		}
		if n.Kind == "remote_container" && strings.Contains(n.Label, "其余") {
			hasGroupNode = true
		}
	}
	if !hasComputeBr || !hasComputeVM || !hasGroupNode {
		t.Fatalf("missing remote_bridge=%v remote_vm=%v groupNode=%v in topology", hasComputeBr, hasComputeVM, hasGroupNode)
	}
	if svg := renderTopologyExportSVGMode(&topo, "compute"); !strings.Contains(svg, "node-worker-1") || !strings.Contains(svg, "tenant-vm-01") {
		t.Fatalf("expected compute mode SVG to contain compute node and VM")
	}
	secs := topologyExportSections(&topo)
	foundCompSec, foundIfaceRow, foundL2Row := false, false, false
	for _, s := range secs {
		if s.Name == "计算节点网络、虚拟机与容器明细" && len(s.Rows) >= 20 {
			foundCompSec = true
			for _, r := range s.Rows {
				if r["对象类型"] == "节点网卡" && r["名称"] == "eth0" {
					foundIfaceRow = true
				}
				if r["对象类型"] == "虚拟网桥" && r["名称"] == "br_access" && r["状态"] == "正常（二层转发）" {
					foundL2Row = true
				}
			}
		}
	}
	if !foundCompSec || !foundIfaceRow || !foundL2Row {
		t.Fatalf("expected 计算节点网络、虚拟机与容器明细 export rows comp=%v iface=%v l2=%v", foundCompSec, foundIfaceRow, foundL2Row)
	}
}

func TestGeneralizationAndEnvironmentConfig(t *testing.T) {
	oldHome := home
	home = t.TempDir()
	defer func() {
		home = oldHome
		invalidateEnvironmentCache()
	}()
	invalidateEnvironmentCache()

	// 1. Reject unsafe SSH flag injection in EnvironmentConfig, then verify persistence with 0600
	if _, err := saveEnvironmentConfig(EnvironmentConfig{ClusterSSHUser: "-oProxyCommand=id"}); err == nil {
		t.Fatalf("expected leading '-' SSH user to be rejected")
	}
	if _, err := saveEnvironmentConfig(EnvironmentConfig{ClusterSSHKeyPath: "-oBadOption"}); err == nil {
		t.Fatalf("expected leading '-' SSH key path to be rejected")
	}
	savedEnv, err := saveEnvironmentConfig(EnvironmentConfig{
		KeyDiskMounts:     []string{"/", "/data", "/var/lib/docker"},
		ClusterSSHUser:    "ops",
		ClusterSSHPort:    2222,
		ClusterPreferCIDR: "10.20.0.0/16",
		IncludeEtcHosts:   boolPtr(false),
		CustomNodes: []ClusterCustomNode{
			{Name: "gpu-worker-1", Host: "10.20.1.11", Role: "计算节点", SSHUser: "ubuntu", SSHPort: 2200},
		},
		GatewayControlIPs: []string{"192.168.100.1"},
		GatewaySSHPort:    2022,
	})
	if err != nil {
		t.Fatalf("saveEnvironmentConfig failed: %v", err)
	}
	if st, e := os.Stat(environmentConfigPath()); e != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected environment.json perm 0600, got st=%v err=%v", st, e)
	}
	invalidateEnvironmentCache()
	loadedEnv := loadEnvironmentConfig()
	if loadedEnv.ClusterSSHUser != "ops" || loadedEnv.ClusterSSHPort != 2222 || loadedEnv.IncludeEtcHosts == nil || *loadedEnv.IncludeEtcHosts || len(loadedEnv.CustomNodes) != 1 || savedEnv.GatewaySSHPort != 2022 {
		t.Fatalf("unexpected loaded EnvironmentConfig: %+v", loadedEnv)
	}

	// 2. resolveKeyDiskMountPaths: explicit config & generic largest real mount auto-detection
	mounts := []MI{
		{Point: "/", FS: "ext4", Source: "/dev/sda1"},
		{Point: "/boot", FS: "ext4", Source: "/dev/sda2"},
		{Point: "/run/user/0", FS: "tmpfs", Source: "tmpfs"},
		{Point: "/var/lib/docker/overlay2/abc/merged", FS: "overlay", Source: "overlay"},
		{Point: "/data", FS: "xfs", Source: "/dev/nvme0n1"},
	}
	usageStub := func(p string) (float64, float64, uint64, uint64, bool) {
		switch p {
		case "/data":
			return 2000, 30, 100, 100, true
		case "/boot":
			return 4000, 10, 100, 100, true
		case "/run/user/0":
			return 8000, 1, 100, 100, true
		default:
			return 100, 20, 100, 100, true
		}
	}
	explicit := resolveKeyDiskMountPaths([]string{"/", "/data"}, mounts, func(string) bool { return true }, usageStub)
	if len(explicit) != 2 || explicit[0] != "/" || explicit[1] != "/data" {
		t.Fatalf("unexpected explicit key mounts: %v", explicit)
	}
	genericMounts := resolveKeyDiskMountPaths(nil, mounts, func(string) bool { return true }, usageStub)
	if len(genericMounts) != 2 || genericMounts[0] != "/" || genericMounts[1] != "/data" {
		t.Fatalf("expected generic server to pick largest real mount /data, got %v", genericMounts)
	}

	// 3. effectiveClusterNodeAssets & selectComputeTopologyTargetsWithEnv with IncludeEtcHosts=false, PreferCIDR & overrides
	hostsRaw := "192.168.1.10 compute-a\n10.20.1.10 vtep-compute-a\n"
	assetsCustom, optsMap := effectiveClusterNodeAssets(hostsRaw, "ctrl-1", loadedEnv)
	if len(assetsCustom) != 1 || assetsCustom[0].Name != "gpu-worker-1" || assetsCustom[0].IP != "10.20.1.11" {
		t.Fatalf("expected only custom node when IncludeEtcHosts=false, got %+v", assetsCustom)
	}
	if optsMap["10.20.1.11"].User != "ubuntu" || optsMap["10.20.1.11"].Port != 2200 {
		t.Fatalf("expected per-node SSH override ubuntu:2200, got %+v", optsMap["10.20.1.11"])
	}
	tgts := selectComputeTopologyTargetsWithEnv(hostsRaw, "ctrl-1", nil, EnvironmentConfig{
		ClusterPreferCIDR: "10.20.0.0/16",
		ClusterSSHUser:    "ops",
		ClusterSSHPort:    2222,
	})
	if len(tgts) != 1 || tgts[0].SSHHost != "10.20.1.10" || tgts[0].SSHOpts.User != "ops" || tgts[0].SSHOpts.Port != 2222 {
		t.Fatalf("expected PreferCIDR to pick 10.20.1.10 with ops:2222, got %+v", tgts)
	}

	// 4. Service profile priority: profiles/services.json > embedded generic example
	if _, _, err := validateServiceProfileBytes([]byte(defaultGenericServiceProfileJSON)); err != nil {
		t.Fatalf("defaultGenericServiceProfileJSON should be valid: %v", err)
	}
	if _, err := saveCustomServiceProfile([]byte(`{"services":[{"id":"custom-svc","container_names":["c1"]}]}`)); err != nil {
		t.Fatalf("saveCustomServiceProfile failed: %v", err)
	}
	prof, _, src, err := loadServices()
	if err != nil || src != "profiles/services.json" || len(prof.Services) != 1 || prof.Services[0].ID != "custom-svc" {
		t.Fatalf("expected profiles/services.json precedence, got src=%q services=%+v err=%v", src, prof.Services, err)
	}
	if err := resetCustomServiceProfile(); err != nil {
		t.Fatalf("resetCustomServiceProfile failed: %v", err)
	}
	prof2, _, src2, err := loadServices()
	if err != nil || src2 != "程序内置默认模板" || prof2.Name != "通用微服务依赖示例" {
		t.Fatalf("expected fallback to embedded default after reset, got src=%q name=%q err=%v", src2, prof2.Name, err)
	}
}

func TestMetricsHistoryPersistenceAndQuery(t *testing.T) {
	oldHome := home
	home = t.TempDir()
	defer func() {
		home = oldHome
		invalidateMetricsHistoryCache()
	}()
	invalidateMetricsHistoryCache()

	now := time.Now().Truncate(time.Minute)
	// Expired 8-day-old point should be pruned
	appendMetricsHistoryPointRaw(MetricHistoryPoint{
		TS:  now.Add(-8 * 24 * time.Hour).Unix(),
		CPU: 99,
	}, 0)

	// 240 points over last 4 hours with known peaks at index 100
	start := now.Add(-240 * time.Minute)
	for i := 0; i < 240; i++ {
		ts := start.Add(time.Duration(i) * time.Minute)
		pt := MetricHistoryPoint{
			TS:           ts.Unix(),
			Time:         formatRFC3339CST(ts),
			CPU:          20,
			Memory:       40,
			IOWait:       2,
			Load1:        1.5,
			DiskMaxAwait: 4.5,
			GPUMaxTemp:   55,
			GPUMaxUtil:   30,
			HasGPU:       true,
		}
		if i == 100 {
			pt.CPU = 92.5
			pt.Memory = 78.0
			pt.DiskMaxAwait = 68.4
			pt.GPUMaxTemp = 81.0
		}
		appendMetricsHistoryPointRaw(pt, 0)
	}

	histFile := metricsHistoryPath()
	if st, err := os.Stat(histFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected metrics_history.jsonl perm 0600, got st=%v err=%v", st, err)
	}

	// Reload from disk across cache invalidation
	invalidateMetricsHistoryCache()
	resp := queryMetricsHistory("24h", 60, now)
	if resp.RawCount != 240 || len(resp.Points) != 60 {
		t.Fatalf("expected 240 raw points downsampled to 60, got raw=%d pts=%d", resp.RawCount, len(resp.Points))
	}
	if resp.Summary.CPUPeak != 92.5 || resp.Summary.MemPeak != 78.0 || resp.Summary.DiskAwaitPeak != 68.4 || resp.Summary.GPUMaxTempPeak != 81.0 || !resp.Summary.HasGPU {
		t.Fatalf("unexpected metrics history peaks: %+v", resp.Summary)
	}
	if resp.Summary.CPUPeakTime == "" || resp.Summary.DiskAwaitPeakAt == "" || resp.Summary.GPUMaxTempAt == "" {
		t.Fatalf("expected peak CST timestamps populated: %+v", resp.Summary)
	}

	resp1h := queryMetricsHistory("1h", 180, now)
	if resp1h.RawCount != 60 {
		t.Fatalf("expected 60 raw points in 1h window, got %d", resp1h.RawCount)
	}
}

func TestSwitchSNMPv2cCollectionAndCorrelation(t *testing.T) {
	oldHome := home
	home = t.TempDir()
	defer func() {
		home = oldHome
		invalidateSwitchCache()
	}()
	invalidateSwitchCache()

	// Build sorted mock MIB entries for local UDP SNMP v2c agent
	type mibEntry struct {
		oid string
		tag byte
		val []byte
	}
	mkIntVal := func(v int64) []byte {
		full := encodeBERInt(v)
		_, val, _, _ := readBERTLV(full)
		return val
	}
	mkUintVal := func(v uint64) []byte {
		if v == 0 {
			return []byte{0}
		}
		var buf [8]byte
		i := 7
		for v > 0 {
			buf[i] = byte(v & 0xff)
			v >>= 8
			i--
		}
		return buf[i+1:]
	}
	mkOIDVal := func(oid string) []byte {
		full, _ := encodeOID(oid)
		_, val, _, _ := readBERTLV(full)
		return val
	}
	mib := []mibEntry{
		{"1.0.8802.1.1.2.1.3.7.1.3.1", berOctetStr, []byte("GigabitEthernet1/0/1")},
		{"1.0.8802.1.1.2.1.4.1.1.5.0.1.1", berOctetStr, []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}},
		{"1.0.8802.1.1.2.1.4.1.1.7.0.1.1", berOctetStr, []byte("eth0")},
		{"1.0.8802.1.1.2.1.4.1.1.9.0.1.1", berOctetStr, []byte("compute-host-1")},
		{"1.3.6.1.2.1.1.1.0", berOctetStr, []byte("H3C Comware Software, Version 7.1.070, S5560X-54C-EI")},
		{"1.3.6.1.2.1.1.2.0", berOID, mkOIDVal("1.3.6.1.4.1.25506.1.1")},
		{"1.3.6.1.2.1.1.3.0", berTimeTicks, mkUintVal(8640000)},
		{"1.3.6.1.2.1.1.5.0", berOctetStr, []byte("TOR-SW-SNMP")},
		{"1.3.6.1.2.1.2.2.1.3.1", berInt, mkIntVal(6)},
		{"1.3.6.1.2.1.2.2.1.3.2", berInt, mkIntVal(6)},
		{"1.3.6.1.2.1.2.2.1.3.100", berInt, mkIntVal(53)},
		{"1.3.6.1.2.1.2.2.1.5.1", berGauge32, mkUintVal(1000000000)},
		{"1.3.6.1.2.1.2.2.1.8.1", berInt, mkIntVal(1)},
		{"1.3.6.1.2.1.2.2.1.8.2", berInt, mkIntVal(1)},
		{"1.3.6.1.2.1.2.2.1.8.100", berInt, mkIntVal(1)},
		{"1.3.6.1.2.1.2.2.1.11.1", berCounter32, mkUintVal(1200)},
		{"1.3.6.1.2.1.2.2.1.14.1", berCounter32, mkUintVal(0)},
		{"1.3.6.1.2.1.2.2.1.14.2", berCounter32, mkUintVal(2)},
		{"1.3.6.1.2.1.2.2.1.17.1", berCounter32, mkUintVal(950)},
		{"1.3.6.1.2.1.4.20.1.2.10.10.10.1", berInt, mkIntVal(100)},
		{"1.3.6.1.2.1.4.22.1.2.100.10.10.10.2", berOctetStr, []byte{0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03}},
		{"1.3.6.1.2.1.17.1.4.1.2.1", berInt, mkIntVal(1)},
		{"1.3.6.1.2.1.17.7.1.2.2.1.2.10.170.187.204.1.2.3", berInt, mkIntVal(1)},
		{"1.3.6.1.2.1.17.7.1.4.3.1.1.10", berOctetStr, []byte("MGMT_VLAN")},
		{"1.3.6.1.2.1.17.7.1.4.5.1.1.1", berInt, mkIntVal(10)},
		{"1.3.6.1.2.1.31.1.1.1.1.1", berOctetStr, []byte("GigabitEthernet1/0/1")},
		{"1.3.6.1.2.1.31.1.1.1.1.2", berOctetStr, []byte("Ten-GigabitEthernet1/0/49")},
		{"1.3.6.1.2.1.31.1.1.1.1.100", berOctetStr, []byte("Vlan-interface10")},
		{"1.3.6.1.2.1.31.1.1.1.15.1", berGauge32, mkUintVal(1000)},
		{"1.3.6.1.2.1.31.1.1.1.15.2", berGauge32, mkUintVal(10000)},
		{"1.3.6.1.2.1.31.1.1.1.18.1", berOctetStr, []byte("srv-eth0")},
		{"1.3.6.1.4.1.25506.2.6.1.1.1.1.6.1", berInt, mkIntVal(18)},
		{"1.3.6.1.4.1.25506.2.6.1.1.1.1.8.1", berInt, mkIntVal(35)},
	}
	sort.Slice(mib, func(i, j int) bool { return oidCompare(mib[i].oid, mib[j].oid) < 0 })

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp failed: %v", err)
	}
	defer pc.Close()
	udpPort := pc.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, msgBody, _, err := readBERTLV(buf[:n])
			if err != nil {
				continue
			}
			_, verRaw, rest, _ := readBERTLV(msgBody)
			_, commRaw, rest, _ := readBERTLV(rest)
			if string(commRaw) != "ro-secret" {
				continue
			}
			pduTag, pduBody, _, _ := readBERTLV(rest)
			_, reqRaw, pduRest, _ := readBERTLV(pduBody)
			reqID := decodeBERInt(reqRaw)
			_, _, pduRest, _ = readBERTLV(pduRest) // err-status
			_, _, pduRest, _ = readBERTLV(pduRest) // err-index
			_, vbBody, _, _ := readBERTLV(pduRest)

			var respVBs []byte
			for len(vbBody) > 0 {
				_, itemBody, nextItem, err := readBERTLV(vbBody)
				if err != nil {
					break
				}
				vbBody = nextItem
				_, oRaw, _, _ := readBERTLV(itemBody)
				reqOID, _ := decodeOID(oRaw)

				var hit *mibEntry
				if pduTag == pduGet {
					for idx := range mib {
						if mib[idx].oid == reqOID {
							hit = &mib[idx]
							break
						}
					}
				} else if pduTag == pduGetNext {
					for idx := range mib {
						if oidCompare(mib[idx].oid, reqOID) > 0 {
							hit = &mib[idx]
							break
						}
					}
				}
				var pair []byte
				if hit != nil {
					eo, _ := encodeOID(hit.oid)
					pair = append(eo, wrapBERTLV(hit.tag, hit.val)...)
				} else {
					eo, _ := encodeOID(reqOID)
					tag := berNoSuchObj
					if pduTag == pduGetNext {
						tag = berEndOfMib
					}
					pair = append(eo, tag, 0x00)
				}
				respVBs = append(respVBs, wrapBERTLV(berSeq, pair)...)
			}
			var rpdu []byte
			rpdu = append(rpdu, encodeBERInt(reqID)...)
			rpdu = append(rpdu, encodeBERInt(0)...)
			rpdu = append(rpdu, encodeBERInt(0)...)
			rpdu = append(rpdu, wrapBERTLV(berSeq, respVBs)...)
			var rmsg []byte
			rmsg = append(rmsg, wrapBERTLV(berInt, verRaw)...)
			rmsg = append(rmsg, wrapBERTLV(berOctetStr, commRaw)...)
			rmsg = append(rmsg, wrapBERTLV(pduGetResp, rpdu)...)
			_, _ = pc.WriteTo(wrapBERTLV(berSeq, rmsg), addr)
		}
	}()

	// 1. Config persistence via upsertSwitchConfig without SSH username/password
	savedCfg, err := upsertSwitchConfig(SwitchConfig{
		Name:          "Mock-SNMP-TOR",
		Host:          "127.0.0.1",
		Port:          udpPort,
		Protocol:      "snmp",
		SNMPVersion:   "v2c",
		SNMPCommunity: "ro-secret",
		Enabled:       true,
	})
	if err != nil {
		t.Fatalf("upsertSwitchConfig snmp failed: %v", err)
	}
	pub := toSwitchConfigPublic(loadSwitchConfigs())
	if len(pub) != 1 || pub[0].Protocol != "snmp" || !pub[0].HasSNMPCommunity || pub[0].HasPassword {
		t.Fatalf("unexpected SwitchConfigPublic for SNMP: %+v", pub)
	}

	// 2. Collect via probeSwitch -> collectSwitchSNMP + correlateSwitchPorts
	sw := probeSwitch(context.Background(), savedCfg)
	if !sw.Reachable || sw.Driver != "snmp_v2c" || !strings.Contains(sw.DetectedNOS, "H3C") {
		t.Fatalf("unexpected SNMP probeSwitch result: reachable=%v driver=%s nos=%s err=%s", sw.Reachable, sw.Driver, sw.DetectedNOS, sw.Error)
	}
	if len(sw.Ports) != 2 || sw.Ports[0].PVID != "10" || sw.Ports[1].InErr != 2 || sw.Ports[1].Speed != "10Gb/s" {
		t.Fatalf("unexpected SNMP ports: %+v", sw.Ports)
	}
	if len(sw.SVIs) != 1 || sw.SVIs[0].IP != "10.10.10.1" || len(sw.VLANs) != 1 || len(sw.MACTables) != 1 || len(sw.ARPTables) != 1 || len(sw.LLDPNeighbors) != 1 {
		t.Fatalf("unexpected SNMP L2/L3 tables: svis=%+v vlans=%+v mac=%+v arp=%+v lldp=%+v", sw.SVIs, sw.VLANs, sw.MACTables, sw.ARPTables, sw.LLDPNeighbors)
	}
	if !sw.HasCPU || sw.CPU1m != 18 || !sw.HasMem || sw.MemFreePct != 65 {
		t.Fatalf("unexpected SNMP CPU/Mem: cpu=%v/%d mem=%v/%.1f", sw.HasCPU, sw.CPU1m, sw.HasMem, sw.MemFreePct)
	}

	correlateSwitchPorts(&sw, NetTopoInput{
		Interfaces: []NetIfaceInfo{{Name: "eth0", MAC: "aa:bb:cc:01:02:03", State: "up"}},
	})
	if len(sw.HostLinks) != 1 || sw.HostLinks[0].SwitchPort != "GigabitEthernet1/0/1" {
		t.Fatalf("expected MAC/LLDP host link on GigabitEthernet1/0/1, got %+v", sw.HostLinks)
	}

	// 3. Wrong community returns Reachable=false cleanly
	badCfg := savedCfg
	badCfg.SNMPCommunity = "wrong-comm"
	ctxShort, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()
	swBad := collectSwitchSNMP(ctxShort, badCfg)
	if swBad.Reachable || swBad.Error == "" {
		t.Fatalf("expected bad community to fail cleanly, got %+v", swBad)
	}
}

func TestLocalVMMonitoringAndTopologyAssociation(t *testing.T) {
	// 1. Parse domain XML interfaces (network='default', direct macvtap dev='eth0') & resources (vcpu, memory, disks)
	xmlStr := `<domain type='kvm'>
  <name>app-vm-01</name>
  <memory unit='KiB'>8388608</memory>
  <currentMemory unit='KiB'>8388608</currentMemory>
  <vcpu placement='static'>4</vcpu>
  <devices>
    <disk type='file' device='disk'>
      <source file='/var/lib/libvirt/images/app-vm-01.qcow2'/>
    </disk>
    <disk type='file' device='cdrom'>
      <source file='/tmp/boot.iso'/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:11:22:33'/>
      <source network='default'/>
      <target dev='vnet5'/>
      <model type='virtio'/>
    </interface>
    <interface type='direct'>
      <mac address='52:54:00:11:22:44'/>
      <source dev='eth0' mode='bridge'/>
      <target dev='macvtap0'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>`
	nics, _ := parseVirshDomainXMLDetailed(xmlStr)
	vcpus, memMiB, disks := parseVirshDomainResources(xmlStr)
	if len(nics) != 2 || nics[0].Network != "default" || nics[1].DirectDev != "eth0" || nics[1].Type != "direct" {
		t.Fatalf("unexpected parsed domain interfaces: %+v", nics)
	}
	if vcpus != 4 || memMiB != 8192 || len(disks) != 1 || disks[0] != "/var/lib/libvirt/images/app-vm-01.qcow2" {
		t.Fatalf("unexpected parsed VM resources: vcpu=%d mem=%d disks=%v", vcpus, memMiB, disks)
	}

	// 2. Parse libvirt leases & virsh domifaddr
	leases := parseLibvirtLeaseIPs(`1796620000 52:54:00:11:22:33 192.168.122.88 app-vm-01 *`)
	domif := parseVirshDomIfAddr(` vnet5      52:54:00:11:22:33    ipv4         192.168.122.88/24`)
	if leases["52:54:00:11:22:33"] != "192.168.122.88" || domif["52:54:00:11:22:33"] != "192.168.122.88" {
		t.Fatalf("unexpected libvirt IP parsing: leases=%+v domif=%+v", leases, domif)
	}

	// Resolve network='default' -> virbr0 before building topology
	nics[0].Bridge = "virbr0"

	// 3. Build topology with running VM (virbr0 + direct eth0), shut-off bridged VM (ovs:br0), and crashed VM
	in := NetTopoInput{
		Interfaces: []NetIfaceInfo{
			{Name: "eth0", State: "up", Addrs: []string{"10.0.0.10/24"}, IsPhysical: true, Speed: "10Gb/s"},
			{Name: "virbr0", State: "up", Addrs: []string{"192.168.122.1/24"}, IsBridge: true, BridgePorts: []string{"vnet5"}},
		},
		OVS: OVSInfo{
			Bridges: []OVSBridge{{Name: "br0"}},
		},
		VMs: []VMInfo{
			{
				Name:       "app-vm-01",
				State:      "running",
				VCPUs:      vcpus,
				MemMiB:     memMiB,
				Disks:      disks,
				BridgeNICs: nics,
				ControlIPs: []string{"192.168.122.88"},
			},
			{
				Name:  "standby-vm-02",
				State: "shut off",
				VCPUs: 2, MemMiB: 4096,
				BridgeNICs: []VMBridgeNIC{{Bridge: "br0", TargetDev: "tap2", MAC: "52:54:00:99:88:77"}},
			},
			{
				Name:  "broken-vm-03",
				State: "crashed",
			},
		},
	}

	topo := buildNetworkTopology(in)
	if topo.Summary["local_vms"] != 3 || topo.Summary["local_vms_running"] != 1 || topo.Summary["net_vms"] != 1 || topo.Summary["stopped_vms"] != 2 {
		t.Fatalf("unexpected local VM topology summary: %+v", topo.Summary)
	}

	nodeMap := map[string]TopoNode{}
	for _, n := range topo.Nodes {
		nodeMap[n.ID] = n
	}
	if n, ok := nodeMap["vm:app-vm-01"]; !ok || n.State != "up" || n.IP != "192.168.122.88" {
		t.Fatalf("expected running vm:app-vm-01 node in topology, got %+v", n)
	}
	if n, ok := nodeMap["vm:standby-vm-02"]; !ok || n.State != "idle" {
		t.Fatalf("expected shut-off bridged vm:standby-vm-02 with state=idle, got %+v", n)
	}
	if _, ok := nodeMap["br:virbr0"]; !ok {
		t.Fatalf("expected br:virbr0 bridge node ensured for app-vm-01")
	}

	hasVirbrEdge, hasDirectEdge, hasOVSEdge := false, false, false
	for _, e := range topo.Edges {
		if e.From == "br:virbr0" && e.To == "vm:app-vm-01" {
			hasVirbrEdge = true
		}
		if e.From == "nic:eth0" && e.To == "vm:app-vm-01" {
			hasDirectEdge = true
		}
		if e.From == "ovs:br0" && e.To == "vm:standby-vm-02" {
			hasOVSEdge = true
		}
	}
	if !hasVirbrEdge || !hasDirectEdge || !hasOVSEdge {
		t.Fatalf("missing VM topology edges: virbr=%v direct=%v ovs=%v", hasVirbrEdge, hasDirectEdge, hasOVSEdge)
	}

	// Export section & crashed finding
	secs := topologyExportSections(&topo)
	foundLocalVMSec := false
	for _, s := range secs {
		if s.Name == "本机虚拟机监控与网络关联明细" && len(s.Rows) == 3 {
			foundLocalVMSec = true
		}
	}
	if !foundLocalVMSec {
		t.Fatalf("expected 本机虚拟机监控与网络关联明细 export section")
	}
	r := &Report{}
	appendTopologyFindings(r, &topo)
	foundCrash := false
	for _, f := range r.Findings {
		if f.Module == "虚拟化" && f.Target == "broken-vm-03" && f.Level == "高风险" {
			foundCrash = true
		}
	}
	if !foundCrash {
		t.Fatalf("expected high-risk virtualization finding for crashed VM, got %+v", r.Findings)
	}
}

func TestSwitchPortErrorDeltaTracking(t *testing.T) {
	oldHome := home
	home = t.TempDir()
	defer func() { home = oldHome }()

	mkSW := func(ts string, inErr, outErr uint64) SwitchStatus {
		return SwitchStatus{
			ID:          "sw-delta-1",
			Name:        "TOR-Delta",
			Host:        "10.0.0.254",
			Port:        22,
			Reachable:   true,
			CollectedAt: ts,
			Ports: []SwitchPort{
				{Name: "GE1/0/1", LinkState: "UP", InErr: inErr, OutErr: outErr},
				{Name: "GE1/0/2", LinkState: "UP", InErr: 0, OutErr: 0},
			},
		}
	}

	// 1. First baseline capture: ErrDeltaValid=false, switchAudit reports "警告"
	sw1 := mkSW("2026-12-07T15:00:00+08:00", 12, 3)
	applySwitchErrorDeltas(&sw1)
	if sw1.Ports[0].ErrDeltaValid || sw1.ErrBaselineAt != "" {
		t.Fatalf("expected initial capture without prior baseline, got %+v", sw1.Ports[0])
	}
	if st, err := os.Stat(switchErrBaselinePath()); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected switch_err_baseline.json perm 0600, got st=%v err=%v", st, err)
	}
	r1 := Report{}
	sec1 := switchAudit(context.Background(), &r1, []SwitchStatus{sw1})
	if len(r1.Findings) != 1 || r1.Findings[0].Level != "警告" || len(sec1.Rows) == 0 {
		t.Fatalf("expected initial error count warning finding, got findings=%+v rows=%+v", r1.Findings, sec1.Rows)
	}

	// 2. Second capture with unchanged errors: ErrDeltaValid=true, delta=0, finding notes "增量 +0"
	sw2 := mkSW("2026-12-07T15:05:00+08:00", 12, 3)
	applySwitchErrorDeltas(&sw2)
	if !sw2.Ports[0].ErrDeltaValid || sw2.Ports[0].InErrDelta != 0 || sw2.Ports[0].OutErrDelta != 0 || sw2.ErrDeltaPorts != 0 || sw2.ErrBaselineAt == "" {
		t.Fatalf("expected zero delta against baseline, got sw=%+v port=%+v", sw2.ErrBaselineAt, sw2.Ports[0])
	}
	r2 := Report{}
	_ = switchAudit(context.Background(), &r2, []SwitchStatus{sw2})
	if len(r2.Findings) != 1 || r2.Findings[0].Level != "警告" || !strings.Contains(r2.Findings[0].Detail, "增量 +0") {
		t.Fatalf("expected legacy zero-delta warning, got %+v", r2.Findings)
	}

	// 3. Third capture with growing errors (+5 / +2): ErrDeltaPorts=1, switchAudit escalates to "高风险"
	sw3 := mkSW("2026-12-07T15:10:00+08:00", 17, 5)
	applySwitchErrorDeltas(&sw3)
	if !sw3.Ports[0].ErrDeltaValid || sw3.Ports[0].InErrDelta != 5 || sw3.Ports[0].OutErrDelta != 2 || sw3.ErrDeltaPorts != 1 {
		t.Fatalf("expected +5/+2 delta on GE1/0/1, got port=%+v deltaPorts=%d", sw3.Ports[0], sw3.ErrDeltaPorts)
	}
	r3 := Report{}
	sec3 := switchAudit(context.Background(), &r3, []SwitchStatus{sw3})
	if len(r3.Findings) != 1 || r3.Findings[0].Level != "高风险" || !strings.Contains(r3.Findings[0].Detail, "实时链路异常") {
		t.Fatalf("expected live growing errors high-risk finding, got %+v", r3.Findings)
	}
	var portSummaryRow Row
	for _, rw := range sec3.Rows {
		if rw["指标类别"] == "物理端口汇总" {
			portSummaryRow = rw
			break
		}
	}
	if portSummaryRow["状态"] != "异常" || !strings.Contains(portSummaryRow["当前指标"], "实时新增错包 1") {
		t.Fatalf("expected port summary row to reflect live delta error, got %+v", portSummaryRow)
	}
}

func TestComputeNodeUnifiedHealthAndAlerts(t *testing.T) {
	rawSnap := `===DF===
Filesystem     Type     1B-blocks          Used     Available Use% Mounted on
udev           devtmpfs 1073741824            0    1073741824   0% /dev
/dev/sda1      ext4    107374182400  53687091200  53687091200  50% /
/dev/nvme0n1   xfs    1099511627776 1055531162624 43980465152 96% /data
===MOUNTS===
/dev/sda1 / ext4 rw,relatime 0 0
/dev/nvme0n1 /data xfs ro,relatime 0 0
===GPU===
0, NVIDIA GeForce RTX 4090, 88, 99, 22500, 24564, 415.2
===RAID===
Personalities : [raid1]
md0 : active raid1 sdb1[0] sdc1[1](F)
      1953383424 blocks super 1.2 [2/1] [U_]
===DMESG===
[Mon Dec  7 15:01:02 2026] NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.
[Mon Dec  7 15:02:10 2026] Out of memory: Killed process 4321 (python3) total-vm:32000kB
`
	th := defaultAlertThresholds()
	nd := parseComputeNodeHealthSnapshot(rawSnap, ComputeNodeHealth{NodeName: "gpu-compute-1", IP: "10.0.0.21"}, th)
	if !nd.Reachable || nd.Status != "异常" || nd.MaxDiskPct != 96 || nd.MaxDiskMount != "/data" {
		t.Fatalf("unexpected compute health summary: %+v", nd)
	}
	if len(nd.ROMounts) != 1 || nd.ROMounts[0] != "/data" || len(nd.RAIDAlerts) != 1 || len(nd.GPUXidLines) != 1 || len(nd.KernelErrs) != 1 {
		t.Fatalf("expected RO mount, RAID alert, Xid line, and kernel error: ro=%v raid=%v xid=%v kern=%v", nd.ROMounts, nd.RAIDAlerts, nd.GPUXidLines, nd.KernelErrs)
	}
	if len(nd.GPUs) != 1 || nd.GPUs[0].Name != "NVIDIA GeForce RTX 4090" || nd.GPUs[0].TempC != 88 || nd.GPUs[0].XidCount != 1 {
		t.Fatalf("unexpected parsed remote RTX 4090 GPU: %+v", nd.GPUs)
	}
	if len(nd.Alerts) < 5 {
		t.Fatalf("expected multiple unified alerts (RO, disk full, RAID, Xid, GPU temp, OOM), got %+v", nd.Alerts)
	}

	r := Report{}
	unreach := ComputeNodeHealth{NodeName: "gpu-compute-2", IP: "10.0.0.22", Status: "不可达", Error: "SSH 超时"}
	sec := buildComputeHealthSection(&r, []ComputeNodeHealth{nd, unreach})
	if sec.Name != "计算节点硬件与 GPU 健康" || len(sec.Rows) != 2 {
		t.Fatalf("unexpected compute health section: %+v", sec)
	}
	highCnt := 0
	for _, f := range r.Findings {
		if f.Module == "计算节点" && f.Level == "高风险" {
			highCnt++
		}
	}
	if highCnt < 4 {
		t.Fatalf("expected >=4 high-risk unified compute node findings, got %d (%+v)", highCnt, r.Findings)
	}
}

func TestVersionMatchesRootFile(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "VERSION"))
	if err != nil {
		t.Fatalf("read ../VERSION failed: %v", err)
	}
	rootVer := strings.TrimSpace(string(b))
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$`).MatchString(rootVer) {
		t.Fatalf("VERSION file must be a semantic version, got %q", rootVer)
	}
	// 版本号由构建时 -ldflags "-X main.version=..." 从 VERSION 注入；
	// 未注入时为 dev，注入后必须与 VERSION 一致。
	if version != "dev" && rootVer != version {
		t.Fatalf("VERSION mismatch: root=%q injected=%q", rootVer, version)
	}
}

func TestAlertSilencesAndWebhookSuppression(t *testing.T) {
	oldHome := home
	home = t.TempDir()
	defer func() { home = oldHome }()
	if err := os.MkdirAll(filepath.Join(home, "data"), 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	list, created, err := addAlertSilence("交换机", "TOR-SW-1 (10.0.0.254)", "PSU2 Fault", "等待备件更换", 24)
	if err != nil {
		t.Fatalf("addAlertSilence failed: %v", err)
	}
	if len(list) != 1 || created.ID == "" || created.ExpiresAt == "" {
		t.Fatalf("unexpected created silence: list=%d created=%+v", len(list), created)
	}
	st, err := os.Stat(alertSilencesPath())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 alert_silences.json, err=%v mode=%v", err, st)
	}

	_, permSil, err := addAlertSilence("虚拟化", "vm-test-1", "", "永久维护", 0)
	if err != nil {
		t.Fatalf("addAlertSilence permanent failed: %v", err)
	}
	if permSil.ExpiresAt != "" {
		t.Fatalf("expected empty expires_at for permanent silence, got %q", permSil.ExpiresAt)
	}

	findings := []Finding{
		{Level: "高风险", Module: "交换机", Target: "TOR-SW-1 (10.0.0.254)", Detail: "电源告警：PSU2 Fault (slot 2)"},
		{Level: "警告", Module: "虚拟化", Target: "vm-test-1", Detail: "本机 KVM 虚拟机处于暂停状态"},
		{Level: "高风险", Module: "磁盘", Target: "/dev/nvme0n1", Detail: "介质错误计数新增 5"},
	}
	silences := activeAlertSilences(now)
	active, silenced := splitFindingsBySilences(findings, silences, now)
	if len(active) != 1 || active[0].Module != "磁盘" || len(silenced) != 2 {
		t.Fatalf("unexpected silence split: active=%+v silenced=%+v", active, silenced)
	}

	// Expired silence should not suppress findings and loadAlertSilences prunes it.
	expired := AlertSilence{
		ID:        "sil-expired",
		Module:    "磁盘",
		Target:    "/dev/nvme0n1",
		CreatedAt: formatRFC3339CST(now.Add(-48 * time.Hour)),
		ExpiresAt: formatRFC3339CST(now.Add(-1 * time.Hour)),
	}
	alertSilenceMu.Lock()
	_ = saveAlertSilencesLocked(append(silences, expired))
	alertSilenceMu.Unlock()
	active2, _ := splitFindingsBySilences(findings, activeAlertSilences(now), now)
	if len(active2) != 1 || active2[0].Module != "磁盘" {
		t.Fatalf("expired silence should not match: %+v", active2)
	}
	afterPrune := loadAlertSilences()
	for _, s := range afterPrune {
		if s.ID == "sil-expired" {
			t.Fatalf("expected expired rule pruned by loadAlertSilences")
		}
	}

	// Unsilence removes matching rule.
	rem, err := deleteAlertSilence(created.ID)
	if err != nil {
		t.Fatalf("deleteAlertSilence failed: %v", err)
	}
	active3, _ := splitFindingsBySilences(findings, rem, now)
	if len(active3) != 2 {
		t.Fatalf("expected 2 active findings after unsilence, got %+v", active3)
	}
}

func TestWebhookMultiChannelAndHistoryPersistence(t *testing.T) {
	oldHome := home
	home = t.TempDir()
	defer func() { home = oldHome }()
	if err := os.MkdirAll(filepath.Join(home, "data"), 0o700); err != nil {
		t.Fatal(err)
	}

	var primaryHits, extraHits int
	srvPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits++
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer srvPrimary.Close()
	srvExtra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extraHits++
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srvExtra.Close()

	saved, err := saveMonitorConfig(MonitorConfig{
		Enabled:            true,
		IntervalMin:        15,
		WebhookType:        "generic",
		WebhookURL:         srvPrimary.URL + "?access_token=secret123",
		WebhookSecret:      "SEC_PRIMARY_KEY",
		NotifyOnChangeOnly: true,
		MinLevel:           "警告",
		ExtraChannels: []WebhookChannelConfig{
			{
				ID:          "oncall-high",
				Name:        "紧急值班群",
				Enabled:     true,
				WebhookType: "feishu",
				WebhookURL:  srvExtra.URL + "/hook/highonly",
				MinLevel:    "高风险",
			},
		},
	})
	if err != nil {
		t.Fatalf("saveMonitorConfig with extra channels failed: %v", err)
	}
	// Empty URL/secret on re-save preserves existing primary & extra secrets.
	resaved, err := saveMonitorConfig(MonitorConfig{
		Enabled:            true,
		IntervalMin:        15,
		WebhookType:        "generic",
		NotifyOnChangeOnly: true,
		MinLevel:           "警告",
		ExtraChannels: []WebhookChannelConfig{
			{
				ID:          "oncall-high",
				Name:        "紧急值班群",
				Enabled:     true,
				WebhookType: "feishu",
				MinLevel:    "高风险",
			},
		},
	})
	if err != nil || resaved.WebhookURL != saved.WebhookURL || len(resaved.ExtraChannels) != 1 || resaved.ExtraChannels[0].WebhookURL == "" {
		t.Fatalf("expected secrets preserved across re-save: err=%v resaved=%+v", err, resaved)
	}
	pub := toMonitorConfigPublic(resaved)
	if !pub.HasWebhook || len(pub.ExtraChannels) != 1 || !pub.ExtraChannels[0].HasWebhook || strings.Contains(pub.WebhookMasked, "secret123") {
		t.Fatalf("unexpected public masking: %+v", pub)
	}

	// Verify level routing & dispatch across channels + webhook history recording.
	warnFindings := []Finding{{Level: "警告", Module: "存储", Target: "/data", Detail: "使用率 91%"}}
	for _, tgt := range []webhookDispatchTarget{
		{Name: "默认主通道", Type: resaved.WebhookType, URL: resaved.WebhookURL, Secret: resaved.WebhookSecret, MinLvl: resaved.MinLevel},
		{Name: resaved.ExtraChannels[0].Name, Type: resaved.ExtraChannels[0].WebhookType, URL: resaved.ExtraChannels[0].WebhookURL, MinLvl: resaved.ExtraChannels[0].MinLevel},
	} {
		matched := filterFindingsByLevel(warnFindings, tgt.MinLvl)
		if len(matched) == 0 {
			continue
		}
		if err := sendWebhookSigned(context.Background(), tgt.Type, tgt.URL, tgt.Secret, "告警路由测试", "detail", nil); err != nil {
			t.Fatalf("sendWebhookSigned failed: %v", err)
		}
		appendWebhookHistory(WebhookHistoryRecord{
			Event:        "scheduled_audit",
			ChannelName:  tgt.Name,
			WebhookType:  tgt.Type,
			TargetMasked: maskWebhookURL(tgt.URL),
			Title:        "告警路由测试",
			Status:       "成功",
			AddedCount:   len(matched),
		})
	}
	if primaryHits != 1 || extraHits != 0 {
		t.Fatalf("expected primary=1 extra=0 for warn-only finding, got primary=%d extra=%d", primaryHits, extraHits)
	}

	// Append >200 history records and verify ring cap & 0600 file permissions.
	for i := 0; i < 205; i++ {
		appendWebhookHistory(WebhookHistoryRecord{
			Time:        formatRFC3339CST(time.Now().Add(time.Duration(i) * time.Second)),
			Event:       "test",
			ChannelName: "默认主通道",
			WebhookType: "generic",
			Title:       fmt.Sprintf("hist-%d", i),
			Status:      "成功",
		})
	}
	hist := loadWebhookHistory(maxWebhookHistoryRecords)
	if len(hist) != maxWebhookHistoryRecords || hist[0].Title != "hist-204" {
		t.Fatalf("unexpected webhook history count/order: len=%d first=%+v", len(hist), hist[0])
	}
	st, err := os.Stat(webhookHistoryPath())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 webhook_history.jsonl, err=%v mode=%v", err, st)
	}
}

func TestSwitchSNMPEnvAndOpticalMIBCollection(t *testing.T) {
	oldHome := home
	home = t.TempDir()
	defer func() {
		home = oldHome
		invalidateSwitchCache()
	}()
	invalidateSwitchCache()

	type mibEntry struct {
		oid string
		tag byte
		val []byte
	}
	mkIntVal := func(v int64) []byte {
		full := encodeBERInt(v)
		_, val, _, _ := readBERTLV(full)
		return val
	}
	mkUintVal := func(v uint64) []byte {
		if v == 0 {
			return []byte{0}
		}
		var buf [8]byte
		i := 7
		for v > 0 {
			buf[i] = byte(v & 0xff)
			v >>= 8
			i--
		}
		return buf[i+1:]
	}
	mkOIDVal := func(oid string) []byte {
		full, _ := encodeOID(oid)
		_, val, _, _ := readBERTLV(full)
		return val
	}
	mib := []mibEntry{
		{"1.3.6.1.2.1.1.1.0", berOctetStr, []byte("H3C Comware Software, Version 7.1.070, S5560X-54C-EI")},
		{"1.3.6.1.2.1.1.2.0", berOID, mkOIDVal("1.3.6.1.4.1.25506.1.1")},
		{"1.3.6.1.2.1.1.5.0", berOctetStr, []byte("H3C-ENV-OPT")},
		{"1.3.6.1.2.1.2.2.1.3.49", berInt, mkIntVal(6)},
		{"1.3.6.1.2.1.2.2.1.8.49", berInt, mkIntVal(1)},
		{"1.3.6.1.2.1.31.1.1.1.1.49", berOctetStr, []byte("Ten-GigabitEthernet1/0/49")},
		// ENTITY-MIB physical entries: 101=PSU1, 102=PSU2(fault), 201=Fan1, 301=Temp1, 401=Transceiver->ifIndex 49
		{"1.3.6.1.2.1.47.1.1.1.1.2.102", berOctetStr, []byte("Power Supply 2")},
		{"1.3.6.1.2.1.47.1.1.1.1.5.101", berInt, mkIntVal(6)},
		{"1.3.6.1.2.1.47.1.1.1.1.5.102", berInt, mkIntVal(6)},
		{"1.3.6.1.2.1.47.1.1.1.1.5.201", berInt, mkIntVal(7)},
		{"1.3.6.1.2.1.47.1.1.1.1.5.301", berInt, mkIntVal(8)},
		{"1.3.6.1.2.1.47.1.1.1.1.7.101", berOctetStr, []byte("PWR1")},
		{"1.3.6.1.2.1.47.1.1.1.1.7.102", berOctetStr, []byte("PWR2")},
		{"1.3.6.1.2.1.47.1.1.1.1.7.201", berOctetStr, []byte("FAN1")},
		{"1.3.6.1.2.1.47.1.1.1.1.7.301", berOctetStr, []byte("TEMP-BOARD")},
		{"1.3.6.1.2.1.47.1.1.1.1.7.401", berOctetStr, []byte("Ten-GigabitEthernet1/0/49")},
		{"1.3.6.1.2.1.47.1.3.2.1.2.401.0", berOID, mkOIDVal("1.3.6.1.2.1.2.2.1.1.49")},
		// H3C Entity Ext Temperature & Error Status
		{"1.3.6.1.4.1.25506.2.6.1.1.1.1.12.301", berInt, mkIntVal(46)},
		{"1.3.6.1.4.1.25506.2.6.1.1.1.1.13.301", berInt, mkIntVal(75)},
		{"1.3.6.1.4.1.25506.2.6.1.1.1.1.19.101", berInt, mkIntVal(2)},  // PSU1 normal
		{"1.3.6.1.4.1.25506.2.6.1.1.1.1.19.102", berInt, mkIntVal(51)}, // PSU2 psuError
		{"1.3.6.1.4.1.25506.2.6.1.1.1.1.19.201", berInt, mkIntVal(2)},  // FAN1 normal
		// H3C Transceiver Table (entIdx 401 -> Ten-GigabitEthernet1/0/49): RX -19.50 dBm triggers crit alert
		{"1.3.6.1.4.1.25506.2.70.1.1.1.2.401", berOctetStr, []byte("10GBASE-SR-SFP+")},
		{"1.3.6.1.4.1.25506.2.70.1.1.1.6.401", berInt, mkIntVal(38)},
		{"1.3.6.1.4.1.25506.2.70.1.1.1.7.401", berInt, mkIntVal(330)},
		{"1.3.6.1.4.1.25506.2.70.1.1.1.8.401", berInt, mkIntVal(650)},
		{"1.3.6.1.4.1.25506.2.70.1.1.1.9.401", berInt, mkIntVal(-1950)},
		{"1.3.6.1.4.1.25506.2.70.1.1.1.10.401", berInt, mkIntVal(-250)},
		{"1.3.6.1.4.1.25506.2.70.1.1.1.11.401", berOctetStr, []byte("H3C")},
		{"1.3.6.1.4.1.25506.2.70.1.1.1.13.401", berOctetStr, []byte("SN123456")},
	}
	_ = mkUintVal
	sort.Slice(mib, func(i, j int) bool { return oidCompare(mib[i].oid, mib[j].oid) < 0 })

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp failed: %v", err)
	}
	defer pc.Close()
	udpPort := pc.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, msgBody, _, err := readBERTLV(buf[:n])
			if err != nil {
				continue
			}
			_, verRaw, rest, _ := readBERTLV(msgBody)
			_, commRaw, rest, _ := readBERTLV(rest)
			if string(commRaw) != "env-ro" {
				continue
			}
			pduTag, pduBody, _, _ := readBERTLV(rest)
			_, reqRaw, pduRest, _ := readBERTLV(pduBody)
			reqID := decodeBERInt(reqRaw)
			_, _, pduRest, _ = readBERTLV(pduRest)
			_, _, pduRest, _ = readBERTLV(pduRest)
			_, vbBody, _, _ := readBERTLV(pduRest)

			var respVBs []byte
			for len(vbBody) > 0 {
				_, itemBody, nextItem, err := readBERTLV(vbBody)
				if err != nil {
					break
				}
				vbBody = nextItem
				_, oRaw, _, _ := readBERTLV(itemBody)
				reqOID, _ := decodeOID(oRaw)
				var hit *mibEntry
				if pduTag == pduGet {
					for idx := range mib {
						if mib[idx].oid == reqOID {
							hit = &mib[idx]
							break
						}
					}
				} else if pduTag == pduGetNext {
					for idx := range mib {
						if oidCompare(mib[idx].oid, reqOID) > 0 {
							hit = &mib[idx]
							break
						}
					}
				}
				var pair []byte
				if hit != nil {
					eo, _ := encodeOID(hit.oid)
					pair = append(eo, wrapBERTLV(hit.tag, hit.val)...)
				} else {
					eo, _ := encodeOID(reqOID)
					tag := berNoSuchObj
					if pduTag == pduGetNext {
						tag = berEndOfMib
					}
					pair = append(eo, tag, 0x00)
				}
				respVBs = append(respVBs, wrapBERTLV(berSeq, pair)...)
			}
			var rpdu []byte
			rpdu = append(rpdu, encodeBERInt(reqID)...)
			rpdu = append(rpdu, encodeBERInt(0)...)
			rpdu = append(rpdu, encodeBERInt(0)...)
			rpdu = append(rpdu, wrapBERTLV(berSeq, respVBs)...)
			var rmsg []byte
			rmsg = append(rmsg, wrapBERTLV(berInt, verRaw)...)
			rmsg = append(rmsg, wrapBERTLV(berOctetStr, commRaw)...)
			rmsg = append(rmsg, wrapBERTLV(pduGetResp, rpdu)...)
			_, _ = pc.WriteTo(wrapBERTLV(berSeq, rmsg), addr)
		}
	}()

	sw := collectSwitchSNMP(context.Background(), SwitchConfig{
		ID:            "sw-env-1",
		Name:          "H3C-ENV-OPT",
		Host:          "127.0.0.1",
		Port:          udpPort,
		Protocol:      "snmp",
		SNMPVersion:   "v2c",
		SNMPCommunity: "env-ro",
		Enabled:       true,
	})
	if !sw.Reachable {
		t.Fatalf("expected reachable switch, got error=%q", sw.Error)
	}
	if !strings.Contains(sw.PowerSummary, "异常 1") || !strings.Contains(sw.PowerAlert, "PWR2") {
		t.Fatalf("expected PWR2 power alert via SNMP, got summary=%q alert=%q", sw.PowerSummary, sw.PowerAlert)
	}
	if !strings.Contains(sw.FanSummary, "正常 1") || sw.FanAlert != "" {
		t.Fatalf("expected fan normal via SNMP, got summary=%q alert=%q", sw.FanSummary, sw.FanAlert)
	}
	if !strings.Contains(sw.TempSummary, "46°C") {
		t.Fatalf("expected 46C temp summary, got %q", sw.TempSummary)
	}
	if len(sw.Transceivers) != 1 || sw.Transceivers[0].Port != "XGE1/0/49" || sw.Transceivers[0].RxPowerDBm != "-19.50" || sw.Transceivers[0].Status != "异常" {
		t.Fatalf("expected XGE1/0/49 optical alert from -19.50 dBm, got %+v", sw.Transceivers)
	}

	r := Report{}
	_ = switchAudit(context.Background(), &r, []SwitchStatus{sw})
	foundPower, foundOptics := false, false
	for _, f := range r.Findings {
		if strings.Contains(f.Detail, "PWR2") && f.Level == "高风险" {
			foundPower = true
		}
		if strings.Contains(f.Detail, "XGE1/0/49") && f.Level == "高风险" {
			foundOptics = true
		}
	}
	if !foundPower || !foundOptics {
		t.Fatalf("expected switchAudit findings for PWR2 and XGE1/0/49 optics, got %+v", r.Findings)
	}
}

func TestVirshDomStatsParsingAndVMIntegration(t *testing.T) {
	rawStats := `Domain: 'app-vm-1'
  cpu.time=120000000000
  balloon.current=4194304
  balloon.rss=2097152
  net.count=1
  net.0.name=vnet0
  net.0.rx.bytes=10485760
  net.0.rx.drop=2
  net.0.tx.bytes=5242880
  net.0.tx.drop=1

Domain: 'db-vm-2'
  cpu.time=45500000000
  balloon.current=8388608
  balloon.usable=6291456
  net.0.rx.bytes=1024
  net.0.tx.bytes=2048
`
	parsed := parseVirshDomStats(rawStats)
	if len(parsed) != 2 {
		t.Fatalf("expected 2 domains in domstats, got %+v", parsed)
	}
	a := parsed["app-vm-1"]
	if !a.HasLiveStats || a.CPUTimeSec != 120 || a.MemRSSMiB != 2048 || a.NetRxBytes != 10485760 || a.NetTxBytes != 5242880 || a.NetDropPkts != 3 {
		t.Fatalf("unexpected app-vm-1 stats: %+v", a)
	}
	b := parsed["db-vm-2"]
	if !b.HasLiveStats || b.MemRSSMiB != 2048 {
		t.Fatalf("expected fallback balloon current-usable=2048 MiB, got %+v", b)
	}

	// Simulate two samples separated by 10s for CPU utilization% estimation.
	vmCPUCacheMu.Lock()
	vmCPUSampleData = map[string]struct {
		cpuSec float64
		at     time.Time
	}{}
	vmCPUCacheMu.Unlock()
	t0 := time.Now().Add(-10 * time.Second)
	_ = finalizeVMLiveStats("unit|app-vm-1", 4, 4096, VMLiveStats{HasLiveStats: true, CPUTimeSec: 100, MemRSSMiB: 2048}, t0)
	res2 := finalizeVMLiveStats("unit|app-vm-1", 4, 4096, a, time.Now())
	if !res2.HasCPUUtil || res2.CPUUtilPct <= 40 || res2.CPUUtilPct >= 60 || res2.MemUsedPct != 50 {
		t.Fatalf("expected ~50%% CPU across 4 vCPU and 50%% mem, got %+v", res2)
	}

	// Verify compute node snapshot integrates ===VMSTATS=== into RemoteVMNet.
	snap := `===IP_LINK===
2: br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP
===VMS===
 Id   Name       State
-------------------------
 1    app-vm-1   running
===VMXML:app-vm-1===
<domain type='kvm'><name>app-vm-1</name><vcpu>4</vcpu><memory unit='MiB'>4096</memory><devices><interface type='bridge'><source bridge='br0'/><target dev='vnet0'/><mac address='52:54:00:11:22:33'/></interface></devices></domain>
===VMSTATS===
` + rawStats
	cn := parseComputeNodeNetworkSnapshot(snap, ComputeNodeNetwork{NodeName: "cn-1", SSHHost: "10.0.0.11"})
	if len(cn.VMs) != 1 || !cn.VMs[0].HasLiveStats || cn.VMs[0].MemRSSMiB != 2048 || cn.VMs[0].VCPUs != 4 {
		t.Fatalf("expected RemoteVMNet live stats populated, got %+v", cn.VMs)
	}
}

func TestStorageBaselineCaptureAndCRUD(t *testing.T) {
	oldHome := home
	home = t.TempDir()
	defer func() { home = oldHome }()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		t.Fatal(err)
	}

	mountRaw := `22 0 8:1 / / rw - ext4 /dev/sda1 rw
23 22 7:0 / /snap/core/1 ro - squashfs /dev/loop0 ro
24 22 253:0 / /data rw - xfs /dev/mapper/vg-data rw
25 22 0:42 / /mnt/nfs rw - nfs4 10.0.0.50:/export/data rw`
	fstabRaw := `UUID=1111-2222 / xfs defaults 0 0
UUID=aaaa-bbbb /data xfs defaults 0 0
10.0.0.50:/export/data /mnt/nfs nfs4 defaults 0 0`

	capCfg := captureCurrentStorageBaselineFrom(mountRaw, fstabRaw)
	if len(capCfg.Mounts) != 3 {
		t.Fatalf("expected 3 captured mounts (ignoring squashfs/loop), got %+v", capCfg.Mounts)
	}
	byPath := map[string]string{}
	for _, m := range capCfg.Mounts {
		byPath[m.Path] = m.Source
	}
	if byPath["/"] != "UUID=1111-2222" || byPath["/data"] != "UUID=aaaa-bbbb" || byPath["/mnt/nfs"] != "10.0.0.50:/export/data" {
		t.Fatalf("expected fstab UUID/NFS sources preserved, got %+v", byPath)
	}

	if _, err := saveStorageBaseline(StorageBaselineConfig{Mounts: []StorageBaselineMount{{Path: "../etc", Source: "/dev/sda1"}}}); err == nil {
		t.Fatal("expected traversal path rejection")
	}
	saved, err := saveStorageBaseline(capCfg)
	if err != nil || len(saved.Mounts) != 3 {
		t.Fatalf("saveStorageBaseline failed: err=%v saved=%+v", err, saved)
	}
	st, err := os.Stat(storageBaselinePath())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 storage-baseline.json, err=%v mode=%v", err, st)
	}
	loaded, exists := loadStorageBaseline()
	if !exists || len(loaded.Mounts) != 3 {
		t.Fatalf("expected saved baseline loaded, exists=%v loaded=%+v", exists, loaded)
	}
	if err := deleteStorageBaseline(); err != nil {
		t.Fatalf("deleteStorageBaseline failed: %v", err)
	}
	_, existsAfter := loadStorageBaseline()
	if existsAfter {
		t.Fatal("expected baseline deleted")
	}
}

func TestPortableToolDisableEnableDelete(t *testing.T) {
	oldHome := home
	home = newTrustedTempDir(t)
	defer func() { home = oldHome }()

	curArch := arch()
	toolDir := filepath.Join(home, "tools", curArch, "smartctl")
	if err := os.MkdirAll(filepath.Join(toolDir, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Construct a minimal 64-bit ELF header matching curArch so diagnoseMachine passes.
	var elfHdr [64]byte
	copy(elfHdr[:4], []byte{0x7f, 'E', 'L', 'F'})
	elfHdr[4] = byte(elf.ELFCLASS64)
	elfHdr[5] = byte(elf.ELFDATA2LSB)
	elfHdr[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(elfHdr[16:18], uint16(elf.ET_EXEC))
	var mach elf.Machine
	switch curArch {
	case "x86_64":
		mach = elf.EM_X86_64
	case "aarch64":
		mach = elf.EM_AARCH64
	case "loongarch64":
		mach = elf.EM_LOONGARCH
	}
	binary.LittleEndian.PutUint16(elfHdr[18:20], uint16(mach))
	binary.LittleEndian.PutUint32(elfHdr[20:24], 1)

	binPath := filepath.Join(toolDir, "bin", "smartctl")
	if err := os.WriteFile(binPath, elfHdr[:], 0o700); err != nil {
		t.Fatal(err)
	}
	mfPath := filepath.Join(toolDir, "manifest.json")
	if err := os.WriteFile(mfPath, []byte(fmt.Sprintf(`{"name":"smartctl","version":"7.4","architecture":"%s","entrypoint":"bin/smartctl","source":"unit-test","bundled":true}`, curArch)), 0o600); err != nil {
		t.Fatal(err)
	}

	items := listPortableTools()
	if len(items) != 1 || !items[0].Valid || items[0].Disabled {
		t.Fatalf("expected 1 valid enabled portable tool, got %+v", items)
	}
	p, src := toolPath("smartctl")
	if p != binPath || src != "预置工具" {
		t.Fatalf("expected bundled portable smartctl selected, got path=%q src=%q", p, src)
	}

	if err := managePortableTool("../etc", "delete"); err == nil {
		t.Fatal("expected traversal tool name rejected")
	}
	if err := managePortableTool("smartctl", "disable"); err != nil {
		t.Fatalf("disable portable tool failed: %v", err)
	}
	td := inspectTool("smartctl")
	if td.Path == binPath {
		t.Fatalf("disabled portable tool must not be selected: %+v", td)
	}
	itemsDis := listPortableTools()
	if len(itemsDis) != 1 || !itemsDis[0].Disabled {
		t.Fatalf("expected Disabled=true after disable, got %+v", itemsDis)
	}

	if err := managePortableTool("smartctl", "enable"); err != nil {
		t.Fatalf("enable portable tool failed: %v", err)
	}
	p2, _ := toolPath("smartctl")
	if p2 != binPath {
		t.Fatalf("expected portable tool re-enabled, got %q", p2)
	}

	if err := managePortableTool("smartctl", "delete"); err != nil {
		t.Fatalf("delete portable tool failed: %v", err)
	}
	if len(listPortableTools()) != 0 {
		t.Fatal("expected portable tool directory deleted")
	}
}

func TestClusterHubConfigSSRFAndProxy(t *testing.T) {
	oldHome := home
	oldHubOnly := hubOnly
	home = t.TempDir()
	defer func() {
		home = oldHome
		hubOnly = oldHubOnly
	}()
	if err := os.MkdirAll(filepath.Join(home, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "reports"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. SSRF and malformed endpoint validation
	for _, badEp := range []string{
		"",
		"file:///etc/passwd",
		"ftp://10.0.0.1:21",
		"http://user:pass@10.0.0.1:8765",
		"http://169.254.169.254/latest/meta-data",
		"http://metadata.google.internal",
		"http://10.0.0.1:8765?foo=bar",
	} {
		if _, err := normalizeAndValidateClusterEndpoint(badEp); err == nil {
			t.Fatalf("expected endpoint %q rejected", badEp)
		}
	}
	normEp, err := normalizeAndValidateClusterEndpoint("https://ops.example.com/infrascope/")
	if err != nil || normEp != "https://ops.example.com/infrascope" {
		t.Fatalf("expected normalized subpath endpoint, got %q err=%v", normEp, err)
	}

	// 2. Spin up two mock remote clusters: root-path & Nginx-subpath
	const tokenA = "cluster-a-secret-token-0123456789"
	const tokenB = "cluster-b-secret-token-abcdefghij"

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tokenA {
			fail(w, http.StatusUnauthorized, "unauthorized A")
			return
		}
		switch r.URL.Path {
		case "/api/info":
			jsonOut(w, map[string]any{
				"version": "1.0.0",
				"system": Section{Rows: []Row{
					{"项目": "主机名", "值": "cluster-a-ctrl"},
					{"项目": "操作系统", "值": "Ubuntu 24.04"},
				}},
			})
		case "/api/report":
			if r.URL.Query().Get("format") == "html" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Content-Disposition", `attachment; filename="InfraScope-A.html"`)
				_, _ = w.Write([]byte("<h1>Cluster A Report</h1>"))
				return
			}
			jsonOut(w, Report{
				ID:       "20261208T010203.000000000Z",
				Host:     "cluster-a-ctrl",
				Time:     "2026-12-08T09:02:03+08:00",
				Duration: "2.1s",
				Findings: []Finding{
					{Level: "高风险", Module: "磁盘", Target: "/dev/sdb", Detail: "SMART warn"},
					{Level: "警告", Module: "交换机", Target: "tor-01", Detail: "RxErr"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srvA.Close()

	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tokenB {
			fail(w, http.StatusUnauthorized, "unauthorized B")
			return
		}
		switch r.URL.Path {
		case "/infrascope/api/info":
			jsonOut(w, map[string]any{
				"version": "1.0.0",
				"system": Section{Rows: []Row{
					{"项目": "主机名", "值": "cluster-b-ctrl"},
					{"项目": "操作系统", "值": "Kylin V10"},
				}},
			})
		case "/infrascope/api/report":
			jsonOut(w, Report{
				ID:       "20261208T020203.000000000Z",
				Host:     "cluster-b-ctrl",
				Time:     "2026-12-08T10:02:03+08:00",
				Duration: "1.8s",
				Findings: []Finding{},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srvB.Close()

	// 3. Persist cluster configs (0600), preserve token on empty update, redact public view
	savedA, err := upsertClusterConfig(ClusterConfig{
		Name:     "生产集群 A",
		EnvTag:   "生产",
		Endpoint: srvA.URL,
		Token:    tokenA,
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("upsert cluster A failed: %v", err)
	}
	st, err := os.Stat(clustersConfigPath())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected clusters.json perm 0600, err=%v st=%v", err, st)
	}
	updA, err := upsertClusterConfig(ClusterConfig{
		ID:       savedA.ID,
		Name:     "生产集群 A-核心",
		EnvTag:   "生产",
		Endpoint: srvA.URL,
		Token:    "",
		Enabled:  true,
	})
	if err != nil || updA.Token != tokenA {
		t.Fatalf("expected token preserved on blank update, got err=%v", err)
	}
	savedB, err := upsertClusterConfig(ClusterConfig{
		Name:     "测试集群 B",
		EnvTag:   "测试",
		Endpoint: srvB.URL + "/infrascope/",
		Token:    tokenB,
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("upsert cluster B failed: %v", err)
	}
	pubJSON, _ := json.Marshal(toClusterConfigPublic(loadClusterConfigs()))
	if strings.Contains(string(pubJSON), tokenA) || strings.Contains(string(pubJSON), tokenB) {
		t.Fatal("plaintext cluster token leaked in ClusterConfigPublic")
	}

	// 4. Connection test (using stored token by ID) and multi-cluster summary aggregation
	testRes := testClusterConnection(context.Background(), ClusterConfig{ID: savedB.ID})
	if !testRes.OK || testRes.Host != "cluster-b-ctrl" || testRes.OS != "Kylin V10" || testRes.Endpoint != srvB.URL+"/infrascope" {
		t.Fatalf("testClusterConnection mismatch: %+v", testRes)
	}

	sumHubOnly := collectClusterSummaries(context.Background(), true)
	if len(sumHubOnly) != 2 {
		t.Fatalf("expected 2 summary items in hubOnly mode, got %d", len(sumHubOnly))
	}
	if !sumHubOnly[0].Online || sumHubOnly[0].HighCount != 1 || sumHubOnly[0].WarnCount != 1 {
		t.Fatalf("cluster A summary mismatch: %+v", sumHubOnly[0])
	}
	if !sumHubOnly[1].Online || sumHubOnly[1].TotalFindings != 0 || sumHubOnly[1].Host != "cluster-b-ctrl" {
		t.Fatalf("cluster B summary mismatch: %+v", sumHubOnly[1])
	}
	sumHybrid := collectClusterSummaries(context.Background(), false)
	if len(sumHybrid) != 3 || !sumHybrid[0].IsLocal {
		t.Fatalf("expected local cluster + 2 remotes in hybrid mode, got %+v", sumHybrid)
	}

	// 5. Proxy routing & safety checks (including query params, HTML download, and proxy loop prevention)
	if _, _, ok := parseClusterProxyPath("/api/cluster-proxy/cls-1/api/cluster-proxy/cls-2/api/info"); ok {
		t.Fatal("expected recursive cluster-proxy path rejected")
	}
	if _, _, ok := parseClusterProxyPath("/api/cluster-proxy/cls-1/api/clusters"); ok {
		t.Fatal("expected /api/clusters via proxy rejected")
	}
	cid, sub, ok := parseClusterProxyPath("/api/cluster-proxy/" + url.PathEscape(savedA.ID) + "/api/report")
	if !ok || cid != savedA.ID || sub != "/api/report" {
		t.Fatalf("parseClusterProxyPath mismatch: cid=%q sub=%q ok=%v", cid, sub, ok)
	}

	req := httptest.NewRequest("GET", "/api/cluster-proxy/"+savedA.ID+"/api/report?id=latest&format=html", nil)
	req.Header.Set("Authorization", "Bearer hub-master-token-must-not-leak")
	rec := httptest.NewRecorder()
	serveClusterProxy(rec, req, cid, sub)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<h1>Cluster A Report</h1>") || !strings.Contains(rec.Header().Get("Content-Disposition"), "InfraScope-A.html") {
		t.Fatalf("serveClusterProxy HTML forward failed: code=%d headers=%v body=%q", rec.Code, rec.Header(), rec.Body.String())
	}

	reqB := httptest.NewRequest("GET", "/api/cluster-proxy/"+savedB.ID+"/api/info", nil)
	recB := httptest.NewRecorder()
	serveClusterProxy(recB, reqB, savedB.ID, "/api/info")
	if recB.Code != http.StatusOK || !strings.Contains(recB.Body.String(), "cluster-b-ctrl") {
		t.Fatalf("serveClusterProxy subpath cluster B failed: code=%d body=%q", recB.Code, recB.Body.String())
	}

	// Bad upstream token should map to 502 instead of 401 so hub UI doesn't log out the operator
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fail(w, http.StatusUnauthorized, "bad downstream token")
	}))
	defer badSrv.Close()
	savedBad, err := upsertClusterConfig(ClusterConfig{Name: "BadAuth", Endpoint: badSrv.URL, Token: "wrong", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	recErr := httptest.NewRecorder()
	serveClusterProxy(recErr, httptest.NewRequest("GET", "/api/cluster-proxy/"+savedBad.ID+"/api/info", nil), savedBad.ID, "/api/info")
	if recErr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream 401, got %d (%s)", recErr.Code, recErr.Body.String())
	}

	if err := deleteClusterConfig(savedBad.ID); err != nil {
		t.Fatalf("deleteClusterConfig failed: %v", err)
	}
}
