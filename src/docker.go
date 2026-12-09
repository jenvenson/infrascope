package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Mount struct {
	Type, Source, Destination string
	RW                        bool
}
type Container struct {
	ID, Name           string
	Runtime, Namespace string
	State              struct {
		Status             string
		Running, OOMKilled bool
		Pid, ExitCode      int
		StartedAt          string
		Health             *struct{ Status string }
	}
	Mounts     []Mount
	HostConfig struct {
		RestartPolicy struct{ Name string }
		NetworkMode   string
	}
	RestartCount int
}

func containerRow(v Container) Row {
	rt := v.Runtime
	if rt == "" {
		rt = "Docker"
	}
	if v.Namespace != "" {
		rt += " / " + v.Namespace
	}
	h := "未配置"
	if v.State.Health != nil && v.State.Health.Status != "" {
		h = v.State.Health.Status
	}
	policy := v.HostConfig.RestartPolicy.Name
	if policy == "" {
		policy = "—"
	}
	netMode := v.HostConfig.NetworkMode
	if netMode == "" {
		netMode = "—"
	}
	started := v.State.StartedAt
	if started == "" {
		started = "—"
	}
	return Row{
		"容器":   v.Name,
		"运行时":  rt,
		"状态":   v.State.Status,
		"健康检查": h,
		"重启策略": policy,
		"网络模式": netMode,
		"启动时间": started,
		"重启次数": fmt.Sprint(v.RestartCount),
	}
}

func dockerAudit(ctx context.Context, r *Report) ([]Container, string) {
	if _, e := os.Stat("/var/run/docker.sock"); e != nil {
		if !os.IsNotExist(e) {
			r.add("采集受限", "Docker", "/var/run/docker.sock", e.Error(), "确认 Docker Socket 权限")
			return nil, "采集受限"
		}
		return nil, "不适用"
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
	}}
	defer tr.CloseIdleConnections()
	c := http.Client{Transport: tr, Timeout: 5 * time.Second}
	get := func(path string, v any) error {
		req, e := http.NewRequestWithContext(ctx, "GET", "http://docker"+path, nil)
		if e != nil {
			return e
		}
		res, e := c.Do(req)
		if e != nil {
			return e
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return fmt.Errorf("Docker API HTTP %d", res.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(v)
	}
	var list []struct{ ID string }
	if e := get("/containers/json?all=1", &list); e != nil {
		r.add("采集受限", "Docker", "Socket", e.Error(), "确认 Docker 服务及现有权限")
		return nil, "采集受限"
	}
	state := "已采集"
	out := []Container{}
	for _, x := range list {
		if ctx.Err() != nil {
			state = "采集受限"
			break
		}
		var v Container
		if e := get("/containers/"+x.ID+"/json", &v); e != nil {
			state = "采集受限"
			r.add("采集受限", "Docker", x.ID, e.Error(), "重试巡检")
			continue
		}
		v.Name = strings.TrimPrefix(v.Name, "/")
		v.Runtime = "Docker"
		h := "未配置"
		if v.State.Health != nil {
			h = v.State.Health.Status
		}
		if v.State.OOMKilled || h == "unhealthy" || v.State.Status == "restarting" {
			r.add("高风险", "Docker", v.Name, "运行状态异常："+v.State.Status+" / "+h, "检查容器日志、资源与上游依赖")
		}
		out = append(out, v)
	}
	return out, state
}

func normNanoTime(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "0" {
		return ""
	}
	if ns, err := strconv.ParseInt(raw, 10, 64); err == nil && ns > 1_000_000_000 {
		if ns < 1_000_000_000_000 {
			return formatRFC3339CST(time.Unix(ns, 0))
		}
		return formatRFC3339CST(time.Unix(0, ns))
	}
	return raw
}

func parseCRICtlPS(b []byte) ([]Container, bool) {
	var resp struct {
		Containers []struct {
			ID       string `json:"id"`
			Metadata struct {
				Name    string `json:"name"`
				Attempt int    `json:"attempt"`
			} `json:"metadata"`
			State     string            `json:"state"`
			CreatedAt json.RawMessage   `json:"createdAt"`
			Labels    map[string]string `json:"labels"`
		} `json:"containers"`
	}
	if json.Unmarshal(b, &resp) != nil || resp.Containers == nil {
		return nil, false
	}
	out := make([]Container, 0, len(resp.Containers))
	for _, x := range resp.Containers {
		var c Container
		c.ID = x.ID
		c.Runtime = "containerd"
		c.Namespace = x.Labels["io.kubernetes.pod.namespace"]
		if c.Namespace == "" {
			c.Namespace = "k8s.io"
		}
		c.Name = x.Metadata.Name
		if c.Name == "" && len(x.ID) >= 12 {
			c.Name = x.ID[:12]
		}
		c.RestartCount = x.Metadata.Attempt
		rawTime := strings.Trim(strings.TrimSpace(string(x.CreatedAt)), `"`)
		c.State.StartedAt = normNanoTime(rawTime)
		switch x.State {
		case "CONTAINER_RUNNING":
			c.State.Status = "running"
			c.State.Running = true
		case "CONTAINER_EXITED":
			c.State.Status = "exited"
		case "CONTAINER_CREATED":
			c.State.Status = "created"
		default:
			c.State.Status = strings.ToLower(strings.TrimPrefix(x.State, "CONTAINER_"))
			if c.State.Status == "" {
				c.State.Status = "unknown"
			}
		}
		out = append(out, c)
	}
	return out, true
}

func parseCRICtlInspect(b []byte, c *Container) {
	var v struct {
		Status struct {
			ExitCode  int    `json:"exitCode"`
			Reason    string `json:"reason"`
			StartedAt string `json:"startedAt"`
		} `json:"status"`
		Info struct {
			Pid    int `json:"pid"`
			Config struct {
				Mounts []struct {
					HostPath      string `json:"host_path"`
					HostPathCamel string `json:"hostPath"`
					ContPath      string `json:"container_path"`
					ContPathCamel string `json:"containerPath"`
					Readonly      bool   `json:"readonly"`
				} `json:"mounts"`
			} `json:"config"`
		} `json:"info"`
	}
	if json.Unmarshal(b, &v) != nil {
		return
	}
	if v.Info.Pid > 0 {
		c.State.Pid = v.Info.Pid
	}
	c.State.ExitCode = v.Status.ExitCode
	if strings.EqualFold(v.Status.Reason, "OOMKilled") {
		c.State.OOMKilled = true
	}
	if st := normNanoTime(v.Status.StartedAt); st != "" {
		c.State.StartedAt = st
	}
	for _, m := range v.Info.Config.Mounts {
		src := m.HostPath
		if src == "" {
			src = m.HostPathCamel
		}
		dst := m.ContPath
		if dst == "" {
			dst = m.ContPathCamel
		}
		if src != "" && dst != "" {
			c.Mounts = append(c.Mounts, Mount{Type: "bind", Source: src, Destination: dst, RW: !m.Readonly})
		}
	}
}

func parseNerdctlPS(b []byte) ([]Container, bool) {
	text := strings.TrimSpace(string(b))
	if text == "" {
		return []Container{}, true
	}
	type item struct {
		ID        string `json:"ID"`
		Names     string `json:"Names"`
		Status    string `json:"Status"`
		CreatedAt string `json:"CreatedAt"`
		Namespace string `json:"Namespace"`
	}
	var items []item
	if strings.HasPrefix(text, "[") {
		if json.Unmarshal(b, &items) != nil {
			return nil, false
		}
	} else {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var it item
			if json.Unmarshal([]byte(line), &it) != nil {
				return nil, false
			}
			items = append(items, it)
		}
	}
	out := make([]Container, 0, len(items))
	for _, x := range items {
		var c Container
		c.ID = x.ID
		c.Name = x.Names
		if c.Name == "" && len(x.ID) >= 12 {
			c.Name = x.ID[:12]
		}
		c.Runtime = "containerd"
		c.Namespace = x.Namespace
		c.State.StartedAt = x.CreatedAt
		low := strings.ToLower(strings.TrimSpace(x.Status))
		switch {
		case strings.HasPrefix(low, "up"):
			c.State.Status = "running"
			c.State.Running = true
		case strings.HasPrefix(low, "exited"):
			c.State.Status = "exited"
			if m := firstIntToken(x.Status); m != "" {
				c.State.ExitCode, _ = strconv.Atoi(m)
			}
		case low == "":
			c.State.Status = "unknown"
		default:
			c.State.Status = low
		}
		out = append(out, c)
	}
	return out, true
}

func parseCtrContainers(out string) map[string]string {
	res := map[string]string{}
	for i, raw := range strings.Split(out, "\n") {
		f := strings.Fields(raw)
		if len(f) < 2 {
			continue
		}
		if i == 0 && strings.EqualFold(f[0], "CONTAINER") {
			continue
		}
		res[f[0]] = f[1]
	}
	return res
}

func parseCtrTasks(out, ns string, images map[string]string) []Container {
	outList := []Container{}
	seen := map[string]bool{}
	for i, raw := range strings.Split(out, "\n") {
		f := strings.Fields(raw)
		if len(f) < 3 {
			continue
		}
		if i == 0 && strings.EqualFold(f[0], "TASK") {
			continue
		}
		id := f[0]
		seen[id] = true
		var c Container
		c.ID = id
		c.Name = id
		c.Runtime = "containerd"
		c.Namespace = ns
		c.State.Pid, _ = strconv.Atoi(f[1])
		st := strings.ToUpper(f[2])
		switch st {
		case "RUNNING":
			c.State.Status = "running"
			c.State.Running = true
		case "STOPPED":
			c.State.Status = "stopped"
		case "PAUSED":
			c.State.Status = "paused"
		default:
			c.State.Status = strings.ToLower(st)
		}
		outList = append(outList, c)
	}
	extra := []string{}
	for id := range images {
		if !seen[id] {
			extra = append(extra, id)
		}
	}
	sort.Strings(extra)
	for _, id := range extra {
		var c Container
		c.ID = id
		c.Name = id
		c.Runtime = "containerd"
		c.Namespace = ns
		c.State.Status = "created"
		outList = append(outList, c)
	}
	return outList
}

func containerdSocket() (string, error) {
	for _, p := range []string{"/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock"} {
		_, err := os.Stat(p)
		if err == nil {
			return p, nil
		}
		if !os.IsNotExist(err) {
			return p, err
		}
	}
	return "", os.ErrNotExist
}

func containerdAudit(ctx context.Context, r *Report, hasDocker bool) ([]Container, string) {
	sock, err := containerdSocket()
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "不适用"
		}
		r.add("采集受限", "containerd", sock, err.Error(), "确认 containerd socket 权限")
		return nil, "采集受限"
	}

	var errs []string
	var cs []Container
	collected := false

	if q, _ := toolPath("crictl"); q != "" {
		b, e := runTool(ctx, "crictl", "--runtime-endpoint", "unix://"+sock, "ps", "-a", "-o", "json")
		if e == nil {
			if parsed, ok := parseCRICtlPS(b); ok {
				cs = parsed
				collected = true
				inspected := 0
				for i := range cs {
					if !cs[i].State.Running || inspected >= 64 || ctx.Err() != nil {
						continue
					}
					inspected++
					if ib, ie := runTool(ctx, "crictl", "--runtime-endpoint", "unix://"+sock, "inspect", cs[i].ID); ie == nil {
						parseCRICtlInspect(ib, &cs[i])
					}
				}
			} else {
				errs = append(errs, "crictl 输出解析失败")
			}
		} else {
			errs = append(errs, "crictl: "+e.Error())
		}
	}

	if !collected {
		if q, _ := toolPath("nerdctl"); q != "" {
			b, e := runTool(ctx, "nerdctl", "--address", "unix://"+sock, "ps", "-a", "--no-trunc", "--format", "json")
			if e == nil {
				if parsed, ok := parseNerdctlPS(b); ok {
					cs = parsed
					collected = true
				} else {
					errs = append(errs, "nerdctl 输出解析失败")
				}
			} else {
				errs = append(errs, "nerdctl: "+e.Error())
			}
		}
	}

	if !collected {
		if q, _ := toolPath("ctr"); q != "" {
			nb, e := runTool(ctx, "ctr", "--address", sock, "namespaces", "list", "-q")
			if e == nil {
				nss := strings.Fields(string(nb))
				if len(nss) == 0 {
					nss = []string{"default"}
				}
				for _, ns := range nss {
					if hasDocker && ns == "moby" {
						continue
					}
					cb, ce := runTool(ctx, "ctr", "--address", sock, "-n", ns, "containers", "ls")
					tb, te := runTool(ctx, "ctr", "--address", sock, "-n", ns, "tasks", "ls")
					if ce != nil && te != nil {
						continue
					}
					cs = append(cs, parseCtrTasks(string(tb), ns, parseCtrContainers(string(cb)))...)
					collected = true
				}
				if !collected && hasDocker {
					collected = true
				}
			} else {
				errs = append(errs, "ctr: "+e.Error())
			}
		}
	}

	if !collected {
		detail := "已发现 containerd socket，但未找到可用的 crictl / nerdctl / ctr 工具"
		if len(errs) > 0 {
			detail = strings.Join(errs, "；")
		}
		r.add("采集受限", "containerd", sock, detail, "确认宿主机 crictl/nerdctl/ctr 工具路径与权限")
		return nil, "采集受限"
	}

	for _, v := range cs {
		if v.State.OOMKilled || (v.State.Status == "exited" && v.State.ExitCode != 0) {
			r.add("高风险", "containerd", v.Name, fmt.Sprintf("容器异常退出（status=%s exitCode=%d OOM=%v）", v.State.Status, v.State.ExitCode, v.State.OOMKilled), "检查容器日志与内存/依赖状态")
		}
	}
	return cs, "已采集"
}

func containerAudit(ctx context.Context, r *Report) ([]Container, Section) {
	s := sec("容器运行时", "不适用", "支持 Docker Socket（只读 GET）与 containerd（crictl/nerdctl/ctr 只读查询）；不修改容器。", "容器", "运行时", "状态", "健康检查", "重启策略", "网络模式", "启动时间", "重启次数")
	dcs, dState := dockerAudit(ctx, r)
	ccs, cState := containerdAudit(ctx, r, dState == "已采集")

	all := make([]Container, 0, len(dcs)+len(ccs))
	all = append(all, dcs...)
	all = append(all, ccs...)
	for _, c := range all {
		s.Rows = append(s.Rows, containerRow(c))
	}
	switch {
	case dState == "已采集" || cState == "已采集":
		s.State = "已采集"
	case dState == "采集受限" || cState == "采集受限":
		s.State = "采集受限"
	default:
		s.State = "不适用"
	}
	return all, s
}

func runtimeAudit(ctx context.Context) Section {
	s := sec("系统服务与虚拟化", "已采集", "只读查询；工具或权限缺失时不推断服务正常。", "对象", "状态", "证据")
	if _, e := os.Stat("/run/systemd/system"); e == nil {
		b, e := runTool(ctx, "systemctl", "--failed", "--no-legend", "--no-pager", "--plain")
		state := "已采集"
		if e != nil {
			state = "采集受限"
		}
		s.Rows = append(s.Rows, Row{"对象": "systemd 失败单元", "状态": state, "证据": clip(string(b), 5000)})
		for _, n := range []string{"docker.service", "containerd.service", "multipathd.service", "iscsid.service", "remote-fs.target", "local-fs.target"} {
			b, e := runTool(ctx, "systemctl", "show", n, "--property=Id,LoadState,ActiveState,After,Requires,Wants,ActiveEnterTimestamp")
			state := "已采集"
			if e != nil {
				state = "采集受限"
			}
			s.Rows = append(s.Rows, Row{"对象": n, "状态": state, "证据": clip(string(b), 4000)})
		}
	}
	if _, e := os.Stat("/dev/kvm"); e == nil || read("/sys/hypervisor/type") != "" {
		b, e := runTool(ctx, "virsh", "-r", "list", "--all")
		state := "已采集"
		if e != nil {
			state = "采集受限"
		}
		s.Rows = append(s.Rows, Row{"对象": "KVM / libvirt", "状态": state, "证据": clip(string(b), 5000)})
	}
	if _, e := os.Stat("/run/openvswitch/db.sock"); e == nil {
		b, e := runTool(ctx, "ovs-vsctl", "--timeout=5", "show")
		state := "已采集"
		if e != nil {
			state = "采集受限"
		}
		s.Rows = append(s.Rows, Row{"对象": "OVS", "状态": state, "证据": clip(string(b), 5000)})
	}
	if len(s.Rows) == 0 {
		s.State = "不适用"
	}
	return s
}
