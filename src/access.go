package main

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// accessPolicy 负责来源地址白名单判定。
//
// 背景：生产推荐部署为「InfraScope 监听 127.0.0.1 + Nginx 反代」，此时所有请求的
// TCP 对端都是回环地址。若仅按 RemoteAddr 判断，白名单会被整体绕过。
// 因此当对端是回环地址或显式配置的可信代理时，改为根据代理写入的
// X-Forwarded-For / X-Real-IP 还原真实客户端地址再做判定。
type accessPolicy struct {
	allowed []*net.IPNet // INFRASCOPE_ALLOWED_CIDRS；为空表示不限制来源
	trusted []*net.IPNet // INFRASCOPE_TRUSTED_PROXIES；回环地址始终视为可信代理
}

// parseCIDRList 解析逗号分隔的 CIDR 列表，允许裸 IP（按 /32 或 /128 处理）。
func parseCIDRList(raw string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, v := range strings.Split(raw, ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if !strings.Contains(v, "/") {
			ip := net.ParseIP(v)
			if ip == nil {
				return nil, fmt.Errorf("无效的 IP 地址 %q", v)
			}
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip, bits = ip4, 32
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(v)
		if err != nil {
			return nil, fmt.Errorf("无效的 CIDR %q: %w", v, err)
		}
		out = append(out, n)
	}
	return out, nil
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		// /0（如安装脚本默认写入的 0.0.0.0/0）表示不限制来源，同时覆盖 IPv4 与 IPv6。
		if ones, _ := n.Mask.Size(); ones == 0 || n.Contains(ip) {
			return true
		}
	}
	return false
}

func (p accessPolicy) isTrustedProxy(ip net.IP) bool {
	return ip.IsLoopback() || ipInNets(ip, p.trusted)
}

// candidates 返回需要通过白名单校验的客户端地址集合；任一地址无法解析时 ok=false。
//
// 对端为可信代理时，X-Forwarded-For 与 X-Real-IP 两者都参与校验：
// 代理只覆盖其中一个头时，客户端可伪造另一个头，要求两者同时满足才能防止伪造放行。
func (p accessPolicy) candidates(r *http.Request) (ips []net.IP, ok bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return nil, false
	}
	peer := net.ParseIP(host)
	if peer == nil {
		return nil, false
	}
	if !p.isTrustedProxy(peer) {
		// 非可信对端发来的转发头一律忽略，防止直连客户端伪造来源。
		return []net.IP{peer}, true
	}

	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		var hops []net.IP
		for _, line := range xff {
			for _, part := range strings.Split(line, ",") {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				ip := net.ParseIP(part)
				if ip == nil {
					return nil, false
				}
				hops = append(hops, ip)
			}
		}
		if len(hops) > 0 {
			// 从右向左跳过可信代理，第一个不可信地址即真实客户端；
			// 左侧内容可由客户端任意伪造，不可采信。
			client := hops[0]
			for i := len(hops) - 1; i >= 0; i-- {
				if !p.isTrustedProxy(hops[i]) {
					client = hops[i]
					break
				}
			}
			ips = append(ips, client)
		}
	}

	if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
		ip := net.ParseIP(xr)
		if ip == nil {
			return nil, false
		}
		// 多级代理时 X-Real-IP 可能是上一跳代理地址，此时不提供客户端信息。
		if !p.isTrustedProxy(ip) || len(ips) == 0 {
			ips = append(ips, ip)
		}
	}

	if len(ips) == 0 {
		// 无转发头：本机直接访问（如运维在服务器上 curl）。
		ips = append(ips, peer)
	}
	return ips, true
}

// allow 判断请求来源是否在白名单内。未配置白名单时保持原有行为，全部放行。
func (p accessPolicy) allow(r *http.Request) bool {
	if len(p.allowed) == 0 {
		return true
	}
	ips, ok := p.candidates(r)
	if !ok {
		return false
	}
	for _, ip := range ips {
		if !ip.IsLoopback() && !ipInNets(ip, p.allowed) {
			return false
		}
	}
	return true
}
