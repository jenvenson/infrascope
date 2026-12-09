package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type StorageBaselineMount struct {
	Path   string `json:"path"`
	Source string `json:"source"`
	Note   string `json:"note,omitempty"`
}

type StorageBaselineConfig struct {
	UpdatedAt string                 `json:"updated_at,omitempty"`
	Mounts    []StorageBaselineMount `json:"mounts"`
}

func storageBaselinePath() string {
	if strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, "config", "storage-baseline.json")
}

func normalizeStorageBaselineConfig(cfg StorageBaselineConfig) (StorageBaselineConfig, error) {
	seen := map[string]bool{}
	var clean []StorageBaselineMount
	for _, m := range cfg.Mounts {
		p := strings.TrimSpace(m.Path)
		s := strings.TrimSpace(m.Source)
		if p == "" && s == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
			return StorageBaselineConfig{}, fmt.Errorf("挂载点路径须为合法绝对路径：%s", p)
		}
		p = path.Clean(p)
		if s == "" {
			return StorageBaselineConfig{}, fmt.Errorf("挂载点 %s 缺少设备/UUID/远端来源", p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		clean = append(clean, StorageBaselineMount{
			Path:   p,
			Source: s,
			Note:   strings.TrimSpace(m.Note),
		})
	}
	sort.Slice(clean, func(i, j int) bool { return clean[i].Path < clean[j].Path })
	if clean == nil {
		clean = []StorageBaselineMount{}
	}
	cfg.Mounts = clean
	return cfg, nil
}

func loadStorageBaseline() (StorageBaselineConfig, bool) {
	p := storageBaselinePath()
	if p == "" {
		return StorageBaselineConfig{Mounts: []StorageBaselineMount{}}, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return StorageBaselineConfig{Mounts: []StorageBaselineMount{}}, false
	}
	var cfg StorageBaselineConfig
	if json.Unmarshal(b, &cfg) != nil {
		return StorageBaselineConfig{Mounts: []StorageBaselineMount{}}, false
	}
	if cfg.Mounts == nil {
		cfg.Mounts = []StorageBaselineMount{}
	}
	return cfg, true
}

func saveStorageBaseline(cfg StorageBaselineConfig) (StorageBaselineConfig, error) {
	if strings.TrimSpace(home) == "" {
		return StorageBaselineConfig{}, fmt.Errorf("未初始化数据目录")
	}
	clean, err := normalizeStorageBaselineConfig(cfg)
	if err != nil {
		return StorageBaselineConfig{}, err
	}
	clean.UpdatedAt = formatRFC3339CST(time.Now())
	b, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return StorageBaselineConfig{}, err
	}
	if err := atomicWriteFile0600(storageBaselinePath(), b); err != nil {
		return StorageBaselineConfig{}, err
	}
	return clean, nil
}

func deleteStorageBaseline() error {
	p := storageBaselinePath()
	if p == "" {
		return fmt.Errorf("未初始化数据目录")
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func captureCurrentStorageBaselineFrom(mountinfoRaw, fstabRaw string) StorageBaselineConfig {
	ms := parseMounts(mountinfoRaw)
	fstabSourceByPoint := map[string]string{}
	for _, l := range strings.Split(fstabRaw, "\n") {
		f := strings.Fields(strings.TrimSpace(strings.SplitN(l, "#", 2)[0]))
		if len(f) < 4 || !strings.HasPrefix(f[1], "/") || f[2] == "swap" {
			continue
		}
		pt := path.Clean(unesc(f[1]))
		src := strings.TrimSpace(unesc(f[0]))
		if src != "" {
			fstabSourceByPoint[pt] = src
		}
	}
	seen := map[string]bool{}
	var out []StorageBaselineMount
	for _, m := range ms {
		if isIgnoredStorageMount(m) {
			continue
		}
		if !strings.HasPrefix(m.Source, "/dev/") && m.FS != "nfs" && m.FS != "nfs4" && m.FS != "cifs" && m.Point != "/" {
			continue
		}
		pt := path.Clean(m.Point)
		if seen[pt] {
			continue
		}
		seen[pt] = true
		src := m.Source
		note := m.FS
		if fsrc := fstabSourceByPoint[pt]; fsrc != "" {
			// 优先采用 fstab 中稳定的 UUID/PARTUUID/LABEL/NFS 描述
			if strings.HasPrefix(fsrc, "UUID=") || strings.HasPrefix(fsrc, "PARTUUID=") || strings.HasPrefix(fsrc, "LABEL=") || strings.Contains(fsrc, ":") {
				src = fsrc
			}
		}
		out = append(out, StorageBaselineMount{
			Path:   pt,
			Source: src,
			Note:   note,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if out == nil {
		out = []StorageBaselineMount{}
	}
	return StorageBaselineConfig{
		UpdatedAt: formatRFC3339CST(time.Now()),
		Mounts:    out,
	}
}

func captureCurrentStorageBaseline() StorageBaselineConfig {
	return captureCurrentStorageBaselineFrom(read("/proc/self/mountinfo"), read("/etc/fstab"))
}

type MI struct{ Device, Root, Point, FS, Source string }

func unesc(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}
func parseMounts(s string) []MI {
	a := []MI{}
	for _, l := range strings.Split(s, "\n") {
		left, right, ok := strings.Cut(l, " - ")
		if !ok {
			continue
		}
		f, g := strings.Fields(left), strings.Fields(right)
		if len(f) < 6 || len(g) < 3 {
			continue
		}
		a = append(a, MI{f[2], unesc(f[3]), unesc(f[4]), g[0], unesc(g[1])})
	}
	return a
}
func under(p, m string) bool {
	return p == m || m == "/" && strings.HasPrefix(p, "/") || strings.HasPrefix(p, strings.TrimSuffix(m, "/")+"/")
}
func best(p string, ms []MI) (MI, bool) {
	var x MI
	ok := false
	for _, m := range ms {
		if under(p, m.Point) && len(m.Point) >= len(x.Point) {
			x = m
			ok = true
		}
	}
	return x, ok
}
func origin(p string, m MI) string {
	return path.Clean(path.Join(m.Root, strings.TrimPrefix(p, m.Point)))
}
func stale(p, q string, a, b MI) bool { return a.Device != b.Device || origin(p, a) != origin(q, b) }
func identity(s string) (string, bool) {
	if strings.HasPrefix(s, "UUID=") {
		s = "/dev/disk/by-uuid/" + strings.Trim(strings.TrimPrefix(s, "UUID="), `"`)
	} else if strings.HasPrefix(s, "PARTUUID=") {
		s = "/dev/disk/by-partuuid/" + strings.Trim(strings.TrimPrefix(s, "PARTUUID="), `"`)
	} else if strings.HasPrefix(s, "LABEL=") {
		s = "/dev/disk/by-label/" + strings.Trim(strings.TrimPrefix(s, "LABEL="), `"`)
	}
	if strings.HasPrefix(s, "/dev/") {
		p, e := filepath.EvalSymlinks(s)
		return p, e == nil
	}
	return s, s != ""
}
func isIgnoredStorageMount(m MI) bool {
	fs := strings.ToLower(strings.TrimSpace(m.FS))
	switch fs {
	case "squashfs", "iso9660", "udf", "erofs", "cramfs", "romfs", "tmpfs", "devtmpfs", "overlay":
		return true
	}
	src := strings.TrimSpace(m.Source)
	if strings.HasPrefix(src, "/dev/loop") || strings.HasPrefix(src, "/dev/sr") {
		return true
	}
	pt := strings.TrimSpace(m.Point)
	if pt == "/snap" || strings.HasPrefix(pt, "/snap/") ||
		strings.HasPrefix(pt, "/var/lib/snapd/") || strings.HasPrefix(pt, "/run/snapd/") ||
		strings.HasPrefix(pt, "/var/lib/docker/overlay2/") || strings.HasPrefix(pt, "/var/lib/containerd/") ||
		strings.HasPrefix(pt, "/var/lib/kubelet/pods/") {
		return true
	}
	return false
}

func storageAudit(r *Report, cs []Container) Section {
	s := sec("存储与挂载", "已采集", "所有 Docker bind/volume 路径自动发现；无 SAN 不告警。已自动过滤 snap/squashfs/loop 只读镜像挂载；基于当前 mountinfo 与 fstab。", "对象", "宿主机 / 预期", "实际设备 / 容器", "状态", "证据")
	ms := parseMounts(read("/proc/self/mountinfo"))
	if len(ms) == 0 {
		s.State = "采集受限"
		return s
	}
	th := loadAlertThresholds()
	for _, m := range ms {
		if isIgnoredStorageMount(m) {
			continue
		}
		if !strings.HasPrefix(m.Source, "/dev/") && m.FS != "nfs" && m.FS != "nfs4" && m.FS != "cifs" && m.Point != "/" {
			continue
		}
		v := ""
		if m.FS != "nfs" && m.FS != "nfs4" && m.FS != "cifs" {
			if totalGiB, used, inUsed, inTotal, ok := fsUsage(m.Point); ok {
				v = fmt.Sprintf("容量 %.2f GiB；使用 %.1f%%；inode %d/%d", totalGiB, used, inUsed, inTotal)
				if used >= th.DiskUsedWarn {
					r.add("警告", "存储", m.Point, fmt.Sprintf("文件系统使用率 %.1f%%（阈值 %.0f%%）", used, th.DiskUsedWarn), "核对容量增长、日志与数据保留策略")
				}
			}
		}
		s.Rows = append(s.Rows, Row{"对象": m.Point, "宿主机 / 预期": m.Source, "实际设备 / 容器": m.Device, "状态": "已挂载", "证据": m.FS + "；" + v})
	}
	san := false
	for _, p := range append(glob("/sys/class/fc_host/*"), glob("/sys/class/iscsi_session/*")...) {
		san = true
		s.Rows = append(s.Rows, Row{"对象": filepath.Base(p), "宿主机 / 预期": p, "状态": "SAN 传输已发现", "证据": read(p+"/port_state") + " " + read(p+"/targetname")})
	}
	for _, p := range glob("/sys/block/dm-*/dm/uuid") {
		u := read(p)
		if strings.HasPrefix(u, "mpath-") {
			san = true
			s.Rows = append(s.Rows, Row{"对象": filepath.Base(filepath.Dir(filepath.Dir(p))), "宿主机 / 预期": read(filepath.Dir(p) + "/name"), "状态": "多路径设备已发现", "证据": u})
		}
	}
	if !san {
		s.Rows = append(s.Rows, Row{"对象": "SAN 专项", "状态": "未发现 / 不适用", "证据": "未发现 FC、iSCSI 会话或 multipath 映射；不代表排除所有远端存储"})
	}
	for _, l := range strings.Split(read("/etc/fstab"), "\n") {
		f := strings.Fields(strings.TrimSpace(strings.SplitN(l, "#", 2)[0]))
		if len(f) < 4 || !strings.HasPrefix(f[1], "/") || f[2] == "swap" || strings.Contains(","+f[3]+",", ",noauto,") {
			continue
		}
		point := unesc(f[1])
		m, ok := best(point, ms)
		if !ok || m.Point != point {
			r.add("警告", "存储", point, "fstab 预期挂载未激活", "核对设备、挂载单元和业务使用情况；noauto 已排除")
			s.Rows = append(s.Rows, Row{"对象": point, "宿主机 / 预期": f[0], "状态": "预期挂载未激活", "实际设备 / 容器": m.Source, "证据": "fstab"})
			continue
		}
		want, a := identity(unesc(f[0]))
		got, b := identity(m.Source)
		if a && b && want != got && (strings.HasPrefix(want, "/dev/") || strings.Contains(want, ":")) {
			r.add("警告", "存储", point, "预期来源与当前来源不一致", "核对 UUID、WWID 与设备映射")
		}
		if !a && strings.HasPrefix(f[0], "UUID=") {
			r.add("采集受限", "存储", point, "无法解析预期 UUID", "核对设备是否已发现")
		}
	}

	// Only explicitly confirmed expected mounts are checked; ordinary paths are not assumed to be SAN.
	baseline := filepath.Join(home, "config", "storage-baseline.json")
	if b, e := os.ReadFile(baseline); e == nil {
		var cfg struct {
			Mounts []struct {
				Path   string `json:"path"`
				Source string `json:"source"`
			}
		}
		if json.Unmarshal(b, &cfg) != nil {
			r.add("采集受限", "存储", "基线", "基线 JSON 无效", "检查配置格式")
		} else {
			for _, x := range cfg.Mounts {
				if !strings.HasPrefix(x.Path, "/") || x.Source == "" {
					continue
				}
				m, ok := best(x.Path, ms)
				status := "一致"
				if !ok || m.Point != x.Path {
					status = "预期挂载缺失"
					if m.Point == "/" {
						status = "回退到根分区"
					}
					r.add("高风险", "存储", x.Path, status, "核对已确认的设备与业务挂载；不要自动挂载或重启")
				} else {
					a, ao := identity(x.Source)
					b, bo := identity(m.Source)
					if !ao || !bo {
						status = "未知"
					} else if a != b {
						status = "设备不一致"
						r.add("高风险", "存储", x.Path, status, "核对 UUID / WWID 与挂载关系")
					}
				}
				s.Rows = append(s.Rows, Row{"对象": x.Path, "宿主机 / 预期": x.Source, "实际设备 / 容器": m.Source, "状态": status, "证据": "管理员确认的基线"})
			}
		}
	}

	for _, c := range cs {
		var cm []MI
		if c.State.Pid > 0 {
			cm = parseMounts(read("/proc/" + strconv.Itoa(c.State.Pid) + "/mountinfo"))
		}
		for _, m := range c.Mounts {
			if m.Type != "bind" && m.Type != "volume" {
				continue
			}
			p := m.Source
			if resolved, e := filepath.EvalSymlinks(p); e == nil {
				p = resolved
			}
			h, ok := best(p, ms)
			v, vok := best(m.Destination, cm)
			state := "未知"
			ev := "无法获取容器挂载证据"
			if ok && vok {
				if v.Point != m.Destination {
					state = "未知"
					ev = "容器目标不是独立挂载点"
				} else if stale(p, m.Destination, h, v) {
					state = "挂载不一致"
					ev = "设备号或文件系统根路径不一致"
					r.add("高风险", "存储", c.Name+" "+m.Destination, ev, "核对 SAN 延迟挂载、bind 传播及业务数据位置；不要直接重启容器")
				} else {
					state = "一致"
					ev = "设备号与文件系统内部路径一致"
				}
			}
			s.Rows = append(s.Rows, Row{"对象": c.Name + " → " + m.Destination, "宿主机 / 预期": m.Source + " [" + h.Device + " " + h.Root + "]", "实际设备 / 容器": v.Device + " " + v.Root, "状态": state, "证据": ev})
		}
	}
	return s
}
