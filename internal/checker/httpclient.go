package checker

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type ProxyInfo struct {
	Mode         string // "custom", "env", "sysproxy", "tun", "direct"
	ProxyURL     string // empty if direct/tun
	Display      string
	ActivePorts  []string
	TUNAdapters  []string
	SysProxyRaw  string
	EnvProxyVars []string
}

func DetectProxy(customProxy string) ProxyInfo {
	info := ProxyInfo{
		ActivePorts: detectLocalProxyPorts(),
		TUNAdapters: detectTUNAdapters(),
	}
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			info.EnvProxyVars = append(info.EnvProxyVars, fmt.Sprintf("%s=%s", k, v))
		}
	}
	if p := strings.TrimSpace(customProxy); p != "" {
		u := normalizeProxyURL(p)
		info.Mode = "custom"
		info.ProxyURL = u
		info.Display = "手动指定代理 (" + u + ")"
		return info
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			u := normalizeProxyURL(v)
			info.Mode = "env"
			info.ProxyURL = u
			info.Display = fmt.Sprintf("环境变量代理 %s (%s)", k, u)
			return info
		}
	}
	if sysRaw, sysURL := readSystemProxy(); sysURL != "" {
		info.Mode = "sysproxy"
		info.SysProxyRaw = sysRaw
		info.ProxyURL = sysURL
		info.Display = "系统代理 (" + sysURL + ")"
		return info
	}
	if len(info.TUNAdapters) > 0 {
		info.Mode = "tun"
		info.Display = "TUN 全局/虚拟网卡接管 (" + strings.Join(info.TUNAdapters, ", ") + ")"
		return info
	}
	info.Mode = "direct"
	info.Display = "直连（未检测到系统代理或 TUN 网卡）"
	return info
}

func normalizeProxyURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		return "http://" + s
	}
	return s
}

func NewHTTPClient(proxyURL string, timeout time.Duration, forceNet string) *http.Client {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	if forceNet == "tcp4" || forceNet == "tcp6" {
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, forceNet, addr)
		}
	} else {
		tr.DialContext = dialer.DialContext
	}
	if proxyURL != "" {
		if u, err := url.Parse(proxyURL); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}
