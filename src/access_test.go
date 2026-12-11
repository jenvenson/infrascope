package main

import (
	"net/http/httptest"
	"testing"
)

func TestParseCIDRList(t *testing.T) {
	nets, err := parseCIDRList(" 10.20.0.0/24, 192.168.1.5 ,,fd00::/8 ")
	if err != nil {
		t.Fatalf("parseCIDRList: %v", err)
	}
	if len(nets) != 3 {
		t.Fatalf("want 3 nets, got %d", len(nets))
	}
	if ones, bits := nets[1].Mask.Size(); ones != 32 || bits != 32 {
		t.Fatalf("bare IPv4 should become /32, got /%d of %d", ones, bits)
	}
	if _, err := parseCIDRList("10.0.0.0/33"); err == nil {
		t.Fatal("invalid CIDR should fail")
	}
	if _, err := parseCIDRList("not-an-ip"); err == nil {
		t.Fatal("invalid IP should fail")
	}
	if nets, err := parseCIDRList(""); err != nil || len(nets) != 0 {
		t.Fatalf("empty list should be ok and empty, got %v %v", nets, err)
	}
}

func TestAccessPolicyAllowAllNet(t *testing.T) {
	all, _ := parseCIDRList("0.0.0.0/0")
	p := accessPolicy{allowed: all}
	for _, remote := range []string{"8.8.8.8:1", "[2001:db8::1]:1"} {
		r := httptest.NewRequest("GET", "/api/info", nil)
		r.RemoteAddr = remote
		if !p.allow(r) {
			t.Fatalf("0.0.0.0/0 should allow %s", remote)
		}
	}
	// Nginx 转发 IPv6 客户端时也不应被 0.0.0.0/0 拒绝（安装脚本默认值）。
	r := httptest.NewRequest("GET", "/api/info", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "2001:db8::1")
	if !p.allow(r) {
		t.Fatal("0.0.0.0/0 should allow forwarded IPv6 client")
	}
}

func TestAccessPolicyAllow(t *testing.T) {
	allowed, _ := parseCIDRList("10.20.0.0/24")
	trusted, _ := parseCIDRList("172.16.0.10")

	cases := []struct {
		name    string
		allowed bool // 是否配置了白名单
		remote  string
		headers map[string]string
		want    bool
	}{
		{name: "未配置白名单时全部放行", remote: "8.8.8.8:1234", want: true},
		{name: "直连-白名单内", allowed: true, remote: "10.20.0.5:1234", want: true},
		{name: "直连-白名单外", allowed: true, remote: "8.8.8.8:1234", want: false},
		{name: "直连-白名单外伪造转发头无效", allowed: true, remote: "8.8.8.8:1234",
			headers: map[string]string{"X-Forwarded-For": "10.20.0.5", "X-Real-IP": "10.20.0.5"}, want: false},
		{name: "本机直连无转发头放行", allowed: true, remote: "127.0.0.1:1234", want: true},
		{name: "本机 IPv6 直连放行", allowed: true, remote: "[::1]:1234", want: true},
		{name: "本机 Nginx 转发-白名单外客户端拒绝", allowed: true, remote: "127.0.0.1:1234",
			headers: map[string]string{"X-Forwarded-For": "8.8.8.8", "X-Real-IP": "8.8.8.8"}, want: false},
		{name: "本机 Nginx 转发-白名单内客户端放行", allowed: true, remote: "127.0.0.1:1234",
			headers: map[string]string{"X-Forwarded-For": "10.20.0.5"}, want: true},
		{name: "仅 X-Real-IP-白名单外拒绝", allowed: true, remote: "127.0.0.1:1234",
			headers: map[string]string{"X-Real-IP": "8.8.8.8"}, want: false},
		{name: "客户端在 XFF 左侧伪造白名单 IP 无效", allowed: true, remote: "127.0.0.1:1234",
			headers: map[string]string{"X-Forwarded-For": "10.20.0.5, 8.8.8.8"}, want: false},
		{name: "多级可信代理取最右不可信地址", allowed: true, remote: "127.0.0.1:1234",
			headers: map[string]string{"X-Forwarded-For": "8.8.8.8, 10.20.0.5, 172.16.0.10"}, want: true},
		{name: "XFF 与 X-Real-IP 任一不在白名单即拒绝", allowed: true, remote: "127.0.0.1:1234",
			headers: map[string]string{"X-Forwarded-For": "8.8.8.8", "X-Real-IP": "10.20.0.5"}, want: false},
		{name: "代理只写 X-Real-IP 时伪造 XFF 无效", allowed: true, remote: "127.0.0.1:1234",
			headers: map[string]string{"X-Forwarded-For": "10.20.0.5", "X-Real-IP": "8.8.8.8"}, want: false},
		{name: "XFF 伪造为回环地址无效", allowed: true, remote: "127.0.0.1:1234",
			headers: map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "8.8.8.8"}, want: false},
		{name: "XFF 含非法地址拒绝", allowed: true, remote: "127.0.0.1:1234",
			headers: map[string]string{"X-Forwarded-For": "garbage"}, want: false},
		{name: "远端可信代理转发-白名单内放行", allowed: true, remote: "172.16.0.10:1234",
			headers: map[string]string{"X-Forwarded-For": "10.20.0.5"}, want: true},
		{name: "远端可信代理转发-白名单外拒绝", allowed: true, remote: "172.16.0.10:1234",
			headers: map[string]string{"X-Forwarded-For": "8.8.8.8"}, want: false},
		{name: "远端可信代理无转发头按自身地址判断", allowed: true, remote: "172.16.0.10:1234", want: false},
		{name: "RemoteAddr 非法拒绝", allowed: true, remote: "bogus", want: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := accessPolicy{trusted: trusted}
			if c.allowed {
				p.allowed = allowed
			}
			r := httptest.NewRequest("GET", "/api/info", nil)
			r.RemoteAddr = c.remote
			for k, v := range c.headers {
				r.Header.Set(k, v)
			}
			if got := p.allow(r); got != c.want {
				ips, ok := p.candidates(r)
				t.Fatalf("allow() = %v, want %v (candidates=%v ok=%v)", got, c.want, ips, ok)
			}
		})
	}
}
