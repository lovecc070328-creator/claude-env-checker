package checker

import (
	"fmt"
	"strings"
)

func evalIPAndNetwork(
	proxy ProxyInfo,
	ipb IPBundle,
	scam ScamResult,
	dnsblHits []string,
	dnsblChecked int,
	edns EDNSResult,
	trace ClaudeTrace,
	apiRes AnthropicAPIResult,
	ipv4, ipv6 string,
) []CheckItem {
	var items []CheckItem

	// 1. Proxy / Route mode
	pDetail := proxy.Display
	if len(proxy.ActivePorts) > 0 {
		pDetail += " | 本机代理监听端口: " + strings.Join(proxy.ActivePorts, ",")
	}
	items = append(items, CheckItem{
		Category: "网络与代理路由", Name: "当前代理与路由模式", Status: StatusInfo,
		Summary: proxy.Display, Detail: pDetail,
	})

	// 2. Anthropic Supported Region check
	effCC := strings.ToUpper(trace.Loc)
	if effCC == "" {
		effCC = strings.ToUpper(ipb.PrimaryCC)
	}
	if effCC == "" {
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "Anthropic 支持地区校验", Status: StatusFail,
			Summary: "无法识别出口地区（网络不通或代理异常）",
			Detail:  "所有出口地区探测均失败，请检查代理软件节点与本地网络",
			Advice:  "请先确认代理节点可用，或在主菜单选 [5] 手动输入本地代理端口重测",
		})
	} else if bad, cnName := IsUnsupportedRegion(effCC); bad {
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "Anthropic 支持地区校验", Status: StatusFail,
			Summary: fmt.Sprintf("不支持地区: %s (%s)", effCC, cnName),
			Detail:  fmt.Sprintf("Claude 边缘识别国家=%s，处于 Anthropic 不支持区域，直连必定触发封锁或封号", effCC),
			Advice:  "请立即切换至美国 (US) / 日本 (JP) / 新加坡 (SG) / 英国 (GB) 等独享住宅出口并开启全局/规则接管",
		})
	} else if t1, t1Name := IsTier1Region(effCC); t1 {
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "Anthropic 支持地区校验", Status: StatusPass,
			Summary: fmt.Sprintf("推荐核心地区: %s (%s)", effCC, t1Name),
			Detail:  fmt.Sprintf("Claude 边缘识别 loc=%s, 节点=%s, 出口 IP=%s", trace.Loc, trace.Colo, ipb.PrimaryIP),
		})
	} else {
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "Anthropic 支持地区校验", Status: StatusPass,
			Summary: fmt.Sprintf("受支持地区: %s", effCC),
			Detail:  fmt.Sprintf("非受限地区 (loc=%s)；如追求最高稳定性建议优先美/日/新/英独享节点", effCC),
		})
	}

	// 3. Native vs Broadcast IP cross-DB check
	ccSet := map[string]int{}
	var ccLog []string
	for _, r := range ipb.Rows {
		if r.Error == "" && r.CountryCode != "" {
			c := strings.ToUpper(r.CountryCode)
			ccSet[c]++
			ccLog = append(ccLog, r.Source+":"+c)
		}
	}
	if trace.Error == "" && trace.Loc != "" {
		c := strings.ToUpper(trace.Loc)
		ccSet[c]++
		ccLog = append(ccLog, "ClaudeEdge:"+c)
	}
	if len(ccSet) == 1 && len(ccLog) >= 3 {
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "多库原生 IP 一致性", Status: StatusPass,
			Summary: fmt.Sprintf("多库一致原生 IP (%s)", effCC),
			Detail:  strings.Join(ccLog, " | "),
		})
	} else if len(ccSet) > 1 {
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "多库原生 IP 一致性", Status: StatusWarn,
			Summary: "检测到跨库地区分歧（疑似广播 IP）",
			Detail:  strings.Join(ccLog, " | "),
			Advice:  "部分库（如 MaxMind）归属地与实际落地区不同；长期主力 Claude Max 建议优先纯原生静态住宅 ISP",
		})
	}

	return append(items, evalIPRiskAndClaude(ipb, scam, dnsblHits, dnsblChecked, edns, trace, apiRes, ipv4, ipv6, effCC)...)
}
