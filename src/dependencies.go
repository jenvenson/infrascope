package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Service struct {
	ID        string   `json:"id"`
	Role      string   `json:"role,omitempty"`
	Names     []string `json:"container_names"`
	Patterns  []string `json:"container_patterns"`
	Deps      []string `json:"depends_on"`
	Readiness struct {
		Type string `json:"type"`
	} `json:"readiness"`
}

type ServiceProfile struct {
	Name       string    `json:"name,omitempty"`
	ActiveWhen string    `json:"active_when,omitempty"`
	Services   []Service `json:"services"`
}

var serviceID = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

const defaultGenericServiceProfileJSON = `{
  "name": "通用微服务依赖示例",
  "active_when": "any",
  "services": [
    {
      "id": "postgres",
      "role": "middleware",
      "container_names": ["postgres", "postgresql"],
      "container_patterns": ["*postgres*"],
      "depends_on": [],
      "readiness": {"type": "docker_health"}
    },
    {
      "id": "redis",
      "role": "middleware",
      "container_names": ["redis"],
      "container_patterns": ["*redis*"],
      "depends_on": [],
      "readiness": {"type": "docker_health"}
    },
    {
      "id": "backend-api",
      "role": "app",
      "container_names": ["backend-api", "api-server"],
      "container_patterns": ["*api*"],
      "depends_on": ["postgres", "redis"],
      "readiness": {"type": "docker_health"}
    },
    {
      "id": "worker",
      "role": "app",
      "container_names": ["worker"],
      "container_patterns": ["*worker*", "*celery*"],
      "depends_on": ["postgres", "redis"],
      "readiness": {"type": "docker_health"}
    },
    {
      "id": "nginx-gateway",
      "role": "app",
      "container_names": ["nginx", "gateway"],
      "container_patterns": ["*nginx*", "*gateway*"],
      "depends_on": ["backend-api"],
      "readiness": {"type": "docker_health"}
    }
  ]
}`

func validateServiceProfileBytes(b []byte) (ServiceProfile, map[string]int, error) {
	var t ServiceProfile
	if e := json.Unmarshal(b, &t); e != nil {
		return t, nil, e
	}
	if t.ActiveWhen != "" && t.ActiveWhen != "app" && t.ActiveWhen != "any" {
		return t, nil, fmt.Errorf("无效 active_when：%q", t.ActiveWhen)
	}
	if len(t.Services) == 0 || len(t.Services) > 500 {
		return t, nil, fmt.Errorf("服务数量必须为 1–500")
	}
	by := map[string]Service{}
	for _, v := range t.Services {
		if !serviceID.MatchString(v.ID) {
			return t, nil, fmt.Errorf("无效服务 ID：%q", v.ID)
		}
		if v.Role != "" && v.Role != "app" && v.Role != "middleware" {
			return t, nil, fmt.Errorf("%s：无效服务角色 %q", v.ID, v.Role)
		}
		if _, ok := by[v.ID]; ok {
			return t, nil, fmt.Errorf("重复服务 ID：%s", v.ID)
		}
		for _, p := range v.Patterns {
			if _, e := filepath.Match(p, ""); e != nil {
				return t, nil, fmt.Errorf("%s：无效容器匹配规则 %q", v.ID, p)
			}
		}
		by[v.ID] = v
	}
	levels := map[string]int{}
	visiting := map[string]bool{}
	var visit func(string) (int, error)
	visit = func(id string) (int, error) {
		if n, ok := levels[id]; ok {
			return n, nil
		}
		if visiting[id] {
			return 0, fmt.Errorf("检测到循环依赖：%s", id)
		}
		v, ok := by[id]
		if !ok {
			return 0, fmt.Errorf("依赖引用不存在的服务：%s", id)
		}
		visiting[id] = true
		n := 0
		seen := map[string]bool{}
		for _, d := range v.Deps {
			if seen[d] {
				return 0, fmt.Errorf("%s 重复引用 %s", id, d)
			}
			seen[d] = true
			k, e := visit(d)
			if e != nil {
				return 0, e
			}
			if k+1 > n {
				n = k + 1
			}
		}
		delete(visiting, id)
		levels[id] = n
		return n, nil
	}
	for _, v := range t.Services {
		if _, e := visit(v.ID); e != nil {
			return t, nil, e
		}
	}
	return t, levels, nil
}

func readActiveServiceProfileRaw() (raw string, source string, isCustom bool, err error) {
	if strings.TrimSpace(home) != "" {
		customPath := filepath.Join(home, "profiles", "services.json")
		if b, e := os.ReadFile(customPath); e == nil {
			return string(b), "profiles/services.json", true, nil
		}
	}
	b, e := assets.ReadFile("services.default.json")
	return string(b), "程序内置默认模板", false, e
}

func loadServices() (ServiceProfile, map[string]int, string, error) {
	var b []byte
	var e error
	source := "程序内置默认模板"
	if strings.TrimSpace(home) != "" {
		servicesPath := filepath.Join(home, "profiles", "services.json")
		if b, e = os.ReadFile(servicesPath); e == nil {
			source = "profiles/services.json"
		} else if os.IsNotExist(e) {
			b, e = assets.ReadFile("services.default.json")
		} else {
			return ServiceProfile{}, nil, "profiles/services.json", e
		}
	} else {
		b, e = assets.ReadFile("services.default.json")
	}
	if e != nil {
		return ServiceProfile{}, nil, source, e
	}
	t, levels, vErr := validateServiceProfileBytes(b)
	return t, levels, source, vErr
}

func saveCustomServiceProfile(raw []byte) (ServiceProfile, error) {
	if strings.TrimSpace(home) == "" {
		return ServiceProfile{}, fmt.Errorf("未初始化数据目录")
	}
	t, _, err := validateServiceProfileBytes(raw)
	if err != nil {
		return ServiceProfile{}, err
	}
	formatted, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return ServiceProfile{}, err
	}
	if err := atomicWriteFile0600(filepath.Join(home, "profiles", "services.json"), formatted); err != nil {
		return ServiceProfile{}, err
	}
	return t, nil
}

func resetCustomServiceProfile() error {
	if strings.TrimSpace(home) == "" {
		return fmt.Errorf("未初始化数据目录")
	}
	p := filepath.Join(home, "profiles", "services.json")
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func serviceAudit(r *Report, cs []Container, dockerState string) Section {
	s := sec("服务启动依赖", "未知", "", "服务", "启动层级", "上游服务", "容器", "就绪状态", "上游依赖", "依赖结果", "实际启动时间", "启动时间对比")
	profile, levels, source, e := loadServices()
	sv := profile.Services
	s.Note = "配置来源：" + source + "。箭头表示上游 → 下游；层级为配置推导的启动顺序，同层可并行。当前 Ready 依据 Docker Healthcheck；StartedAt 仅比较最近启动时间，不能证明历史 Ready 顺序。"
	if e != nil {
		s.State = "采集受限"
		s.Note += " 配置错误：" + e.Error()
		if dockerState != "未巡检" {
			r.add("采集受限", "服务依赖", source, e.Error(), "修复依赖模板后重新巡检")
		}
		return s
	}
	hasExplicitApp, hasDeps := false, false
	for _, v := range sv {
		if v.Role == "app" {
			hasExplicitApp = true
		}
		if len(v.Deps) > 0 {
			hasDeps = true
		}
	}
	matched := map[string][]Container{}
	owners := map[string]int{}
	active := false
	for _, v := range sv {
		for _, c := range cs {
			ok := false
			for _, n := range v.Names {
				if c.Name == n {
					ok = true
					break
				}
			}
			if !ok {
				for _, p := range v.Patterns {
					if yes, _ := filepath.Match(p, c.Name); yes {
						ok = true
						break
					}
				}
			}
			if ok {
				matched[v.ID] = append(matched[v.ID], c)
				owners[c.Name]++
			}
		}
		if len(matched[v.ID]) > 0 {
			switch {
			case profile.ActiveWhen == "any":
				active = true
			case hasExplicitApp:
				if v.Role == "app" {
					active = true
				}
			case hasDeps:
				if len(v.Deps) > 0 {
					active = true
				}
			default:
				active = true
			}
		}
	}
	switch {
	case dockerState == "未巡检":
		s.State = "待巡检"
	case dockerState == "采集受限":
		s.State = "采集受限"
	case dockerState == "不适用":
		s.State = "不适用"
	case !active:
		s.State = "未识别目标应用"
	default:
		s.State = "已采集"
	}
	state := map[string]string{}
	names := map[string]string{}
	times := map[string]time.Time{}
	for _, v := range sv {
		ms := matched[v.ID]
		ns := []string{}
		for _, c := range ms {
			ns = append(ns, c.Name)
		}
		sort.Strings(ns)
		names[v.ID] = strings.Join(ns, "、")
		switch {
		case dockerState == "未巡检":
			state[v.ID] = "待巡检"
		case len(ms) == 0:
			if dockerState == "采集受限" {
				state[v.ID] = "未知"
			} else {
				state[v.ID] = "未发现"
			}
		case len(ms) > 1 || owners[ms[0].Name] > 1:
			state[v.ID] = "匹配歧义"
		default:
			c := ms[0]
			if c.State.Running {
				if t, err := time.Parse(time.RFC3339Nano, c.State.StartedAt); err == nil && !t.IsZero() {
					times[v.ID] = t
				}
			}
			switch {
			case !c.State.Running:
				state[v.ID] = "未运行"
			case v.Readiness.Type != "" && v.Readiness.Type != "docker_health":
				state[v.ID] = "就绪检查未支持"
			case c.State.Health == nil:
				state[v.ID] = "未知"
			case c.State.Health.Status == "healthy":
				state[v.ID] = "Ready"
			case c.State.Health.Status == "unhealthy":
				state[v.ID] = "不健康"
			case c.State.Health.Status == "starting":
				state[v.ID] = "启动中"
			default:
				state[v.ID] = "未知"
			}
		}
	}
	for _, v := range sv {
		ds := []string{}
		bad, unknown := false, false
		later := []string{}
		timeUnknown := false
		t, hasTime := times[v.ID]
		for _, d := range v.Deps {
			x := state[d]
			ds = append(ds, d+": "+x)
			switch x {
			case "Ready":
			case "未运行", "不健康", "未发现":
				bad = true
			default:
				unknown = true
			}
			if upstream, ok := times[d]; ok && hasTime {
				if t.Before(upstream) {
					later = append(later, d)
				}
			} else {
				timeUnknown = true
			}
		}
		res := "满足"
		order := "最近启动时间符合顺序"
		switch {
		case len(v.Deps) == 0:
			res = "无上游依赖"
			order = "无上游依赖"
		case dockerState == "未巡检":
			res = "未评估"
			order = "待巡检"
		case !active || len(matched[v.ID]) == 0:
			res = "未评估"
			order = "未评估"
		case bad:
			res = "不满足"
		case unknown:
			res = "未知"
		}
		if len(v.Deps) > 0 && res != "未评估" {
			if len(later) > 0 {
				order = "下游早于上游：" + strings.Join(later, "、")
			} else if timeUnknown {
				order = "证据不足"
			}
		}
		started := "—"
		if hasTime {
			started = t.In(cstLoc).Format(time.RFC3339Nano)
		}
		s.Rows = append(s.Rows, Row{"服务": v.ID, "启动层级": strconv.Itoa(levels[v.ID] + 1), "上游服务": strings.Join(v.Deps, "、"), "容器": names[v.ID], "就绪状态": state[v.ID], "上游依赖": strings.Join(ds, "；"), "依赖结果": res, "实际启动时间": started, "启动时间对比": order})
		if active && len(matched[v.ID]) > 0 && dockerState != "未巡检" {
			if bad {
				r.add("警告", "服务依赖", v.ID, "当前上游未满足 Ready 条件", "核对上游服务健康状态；不会自动重启")
			}
			if len(later) > 0 {
				r.add("警告", "服务依赖", v.ID, order+"（最近启动时间，不证明历史就绪异常）", "核查上游是否发生重启及历史日志")
			}
			if state[v.ID] == "匹配歧义" {
				r.add("采集受限", "服务依赖", v.ID, "容器匹配不唯一", "调整 container_names 或 container_patterns")
			}
		}
	}
	return s
}
