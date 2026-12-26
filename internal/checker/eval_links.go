package checker

import (
	"fmt"
	"strings"
)

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func evalDNSAndClaudeLinks(edns EDNSResult, trace ClaudeTrace, apiRes AnthropicAPIResult, effCC string) []CheckItem {
	var items []CheckItem

	if edns.Error != "" {
		items = append(items, CheckItem{
			Category: "防泄漏检测", Name: "EDNS 递归 DNS 泄漏检测", Status: StatusWarn,
			Summary: "DNS 归属探测失败 (" + edns.Error + ")",
			Detail:  "未能连通 edns.ip-api.com，请检查代理 DNS 配置",
		})
	} else {
		geoLow := strings.ToLower(edns.Geo)
		leakedCN := strings.Contains(geoLow, "china") || strings.Contains(geoLow, "hong kong") || strings.Contains(geoLow, "macao")
		if leakedCN && effCC != "" {
			items = append(items, CheckItem{
				Category: "防泄漏检测", Name: "EDNS 递归 DNS 泄漏检测", Status: StatusFail,
				Summary: "检测到 DNS 泄漏 (" + edns.Geo + ")",
				Detail:  fmt.Sprintf("递归 DNS IP=%s (%s)，出口=%s；本地运营商 DNS 解析境外域名会暴露真实地区", edns.IP, edns.Geo, effCC),
				Advice:  "请在代理客户端开启 Fake-IP / 远程 DNS (DoH 1.1.1.1 / 8.8.8.8) 并关闭系统直连 DNS",
			})
		} else {
			items = append(items, CheckItem{
				Category: "防泄漏检测", Name: "EDNS 递归 DNS 泄漏检测", Status: StatusPass,
				Summary: "无境内 DNS 泄漏 (" + edns.Geo + ")",
				Detail:  fmt.Sprintf("递归 DNS 出口: %s | 耗时 %dms", edns.IP, edns.LatencyMs),
			})
		}
	}

	if trace.Error != "" {
		items = append(items, CheckItem{
			Category: "Claude 官方链路", Name: "Claude.ai 边缘连通性", Status: StatusFail,
			Summary: "无法连通 claude.ai (" + trace.Error + ")",
			Detail:  "请检查代理路由规则是否已包含 claude.ai 与 anthropic.com",
			Advice:  "确认代理已开启或把 claude.ai / anthropic.com 加入代理分流规则",
		})
	} else {
		st, adv := StatusPass, ""
		if trace.Warp != "" && trace.Warp != "off" {
			st = StatusWarn
			adv = "检测到经过 Cloudflare WARP (" + trace.Warp + ")，部分 WARP 出口易触发人机验证"
		}
		items = append(items, CheckItem{
			Category: "Claude 官方链路", Name: "Claude.ai 边缘连通性", Status: st,
			Summary: fmt.Sprintf("畅通 · %dms · 节点 %s · 地区 %s", trace.LatencyMs, trace.Colo, trace.Loc),
			Detail:  fmt.Sprintf("IP=%s | TLS=%s | WARP=%s", trace.IP, trace.TLS, trace.Warp),
			Advice:  adv,
		})
	}

	if apiRes.Error != "" {
		items = append(items, CheckItem{
			Category: "Claude 官方链路", Name: "Anthropic API 网关直达", Status: StatusFail,
			Summary: "连接失败 (" + apiRes.Error + ")",
			Detail:  "api.anthropic.com 无法建立 HTTPS 连接，Claude Code 与 API 均无法工作",
			Advice:  "检查代理是否支持 TLS 1.3 及终端代理环境变量是否正确配置",
		})
	} else if apiRes.GeoBlocked {
		items = append(items, CheckItem{
			Category: "Claude 官方链路", Name: "Anthropic API 网关直达", Status: StatusFail,
			Summary: apiRes.Detail,
			Detail:  fmt.Sprintf("HTTP=%d | %s | %dms", apiRes.StatusCode, apiRes.TLSVersion, apiRes.LatencyMs),
			Advice:  "当前出口被 Anthropic 网关拦截，请更换纯净支持地区 IP",
		})
	} else {
		items = append(items, CheckItem{
			Category: "Claude 官方链路", Name: "Anthropic API 网关直达", Status: StatusPass,
			Summary: fmt.Sprintf("直达正常 · %dms · %s", apiRes.LatencyMs, apiRes.TLSVersion),
			Detail:  apiRes.Detail,
		})
	}

	return items
}
