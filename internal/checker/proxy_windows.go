//go:build windows

package checker

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

func readSystemProxy() (string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(
		ctx, "reg", "query",
		`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
	).Output()
	if err != nil {
		return "", ""
	}
	enabled := false
	server := ""
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if strings.EqualFold(fields[0], "ProxyEnable") && (fields[2] == "0x1" || fields[2] == "1") {
			enabled = true
		}
		if strings.EqualFold(fields[0], "ProxyServer") {
			server = strings.TrimSpace(strings.Join(fields[2:], " "))
		}
	}
	if !enabled || server == "" {
		return "", ""
	}
	parsed := parseWindowsProxyServer(server)
	return server, parsed
}

func parseWindowsProxyServer(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "=") {
		return normalizeProxyURL(raw)
	}
	parts := strings.Split(raw, ";")
	var fallback string
	for _, part := range parts {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		if k == "https" {
			return normalizeProxyURL(v)
		}
		if k == "http" && fallback == "" {
			fallback = normalizeProxyURL(v)
		}
		if k == "socks" && fallback == "" {
			fallback = "socks5://" + v
		}
	}
	return fallback
}

func detectLocalProxyPorts() []string {
	ports := []int{7890, 7897, 7891, 10808, 10809, 2080, 1080, 10801, 20171}
	var open []string
	for _, p := range ports {
		addr := fmt.Sprintf("127.0.0.1:%d", p)
		c, err := net.DialTimeout("tcp", addr, 120*time.Millisecond)
		if err == nil {
			_ = c.Close()
			open = append(open, fmt.Sprintf("%d", p))
		}
	}
	return open
}

func detectTUNAdapters() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	keywords := []string{"clash", "mihomo", "meta", "sing-box", "singbox", "wintun", "tun", "wireguard", "flclash", "v2ray", "nekoray", "tailscale"}
	var found []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		low := strings.ToLower(iface.Name)
		for _, kw := range keywords {
			if strings.Contains(low, kw) {
				found = append(found, iface.Name)
				break
			}
		}
	}
	return found
}
