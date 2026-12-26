package checker

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type ClaudeTrace struct {
	IP         string
	Loc        string
	Colo       string
	TLS        string
	Warp       string
	ServerTime time.Time
	LatencyMs  int64
	Error      string
}

type EDNSResult struct {
	IP        string
	Geo       string
	LatencyMs int64
	Error     string
}

type AnthropicAPIResult struct {
	StatusCode int
	Reachable  bool
	GeoBlocked bool
	TLSVersion string
	LatencyMs  int64
	Detail     string
	Error      string
}

func FetchClaudeTrace(client *http.Client) ClaudeTrace {
	var res ClaudeTrace
	t0 := time.Now()
	req, _ := http.NewRequest("GET", "https://claude.ai/cdn-cgi/trace", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	resp, err := client.Do(req)
	res.LatencyMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode != 200 {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	for _, line := range strings.Split(string(b), "\n") {
		kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "ip":
			res.IP = kv[1]
		case "loc":
			res.Loc = kv[1]
		case "colo":
			res.Colo = kv[1]
		case "tls":
			res.TLS = kv[1]
		case "warp":
			res.Warp = kv[1]
		case "ts":
			if f, e := strconv.ParseFloat(kv[1], 64); e == nil {
				res.ServerTime = time.Unix(int64(f), 0)
			}
		}
	}
	return res
}

func FetchEDNS(client *http.Client) EDNSResult {
	var payload struct {
		DNS struct {
			Geo string `json:"geo"`
			IP  string `json:"ip"`
		} `json:"dns"`
	}
	lat, err := httpGetJSON(client, "https://edns.ip-api.com/json", &payload)
	res := EDNSResult{IP: payload.DNS.IP, Geo: payload.DNS.Geo, LatencyMs: lat}
	if err != nil {
		res.Error = err.Error()
	}
	return res
}

func ProbeDualStackIP(proxyURL string) (ipv4, ipv6 string) {
	c4 := NewHTTPClient(proxyURL, 4*time.Second, "tcp4")
	var v4 struct{ IP string }
	if _, err := httpGetJSON(c4, "https://api4.ipify.org?format=json", &v4); err == nil {
		ipv4 = v4.IP
	}
	c6 := NewHTTPClient(proxyURL, 3*time.Second, "tcp6")
	var v6 struct{ IP string }
	if _, err := httpGetJSON(c6, "https://api6.ipify.org?format=json", &v6); err == nil {
		ipv6 = v6.IP
	}
	return ipv4, ipv6
}

func CheckAnthropicAPI(client *http.Client) AnthropicAPIResult {
	var res AnthropicAPIResult
	t0 := time.Now()
	req, _ := http.NewRequest("GET", "https://api.anthropic.com/v1/models", nil)
	req.Header.Set("User-Agent", "ClaudeEnvCheck/1.0")
	resp, err := client.Do(req)
	res.LatencyMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode
	if resp.TLS != nil && resp.TLS.Version == 0x0304 {
		res.TLSVersion = "TLS 1.3"
	} else if resp.TLS != nil {
		res.TLSVersion = "TLS 1.2"
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	body := string(bodyBytes)
	low := strings.ToLower(body)
	if resp.StatusCode == 401 && strings.Contains(low, "authentication_error") {
		res.Reachable = true
		res.Detail = "Anthropic 网关直达正常 (HTTP 401 鉴权响应)"
	} else if resp.StatusCode == 403 || resp.StatusCode == 451 || strings.Contains(low, "not_allowed") || strings.Contains(low, "country") {
		res.GeoBlocked = true
		res.Detail = fmt.Sprintf("疑似地区或风控拦截 (HTTP %d)", resp.StatusCode)
	} else {
		res.Reachable = resp.StatusCode < 500
		res.Detail = fmt.Sprintf("返回 HTTP %d", resp.StatusCode)
	}
	return res
}
