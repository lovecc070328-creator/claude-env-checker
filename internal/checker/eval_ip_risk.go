package checker

import (
	"fmt"
	"strings"
)

func evalIPRiskAndClaude(
	ipb IPBundle,
	scam ScamResult,
	dnsblHits []string,
	dnsblChecked int,
	edns EDNSResult,
	trace ClaudeTrace,
	apiRes AnthropicAPIResult,
	ipv4, ipv6, effCC string,
) []CheckItem {
	var items []CheckItem

	// 4. IP Type + Fake Dual-ISP ASN + ipapi.is deep risk
	asnRisk := InspectASNs(ipb.Rows)
	apiDet := ipb.IPAPIDetail
	spurHint := ""
	if ipb.PrimaryIP != "" {
		spurHint = " | 复查: https://spur.us/context/" + ipb.PrimaryIP
	}
	if ipb.IsProxy || apiDet.IsProxy || apiDet.IsVPN {
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "IP 属性类型 (住宅/机房)", Status: StatusFail,
			Summary: "被标记为 Proxy / VPN 出口",
			Detail:  fmt.Sprintf("ip-api proxy=%v, ipapi.is proxy=%v vpn=%v, ipwho.is type=%s%s", ipb.IsProxy, apiDet.IsProxy, apiDet.IsVPN, ipb.IPWhoType, spurHint),
			Advice:  "公开 VPN 或代理池出口极易触发 Claude 风控，请更换独享静态真宽带/纯净双 ISP",
		})
	} else if asnRisk.Severity == StatusFail {
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "IP 属性类型 (住宅/机房)", Status: StatusFail,
			Summary: fmt.Sprintf("命中高危假双 ISP ASN: %s", asnRisk.ASN),
			Detail:  asnRisk.Label + spurHint,
			Advice:  "此类 ASN 虽常在 ping0/ipinfo 标绿，但商业情报库判为机房/高滥用，Claude Code 极易封号，强烈建议退换为 AT&T/Verizon/Comcast 等真宽带 ASN",
		})
	} else if ipb.IsHosting || ipb.IPWhoType == "hosting" || apiDet.IsDatacenter || apiDet.IsAbuser || asnRisk.Severity == StatusWarn {
		reason := fmt.Sprintf("ip-api hosting=%v, ipwho.is=%s", ipb.IsHosting, ipb.IPWhoType)
		if asnRisk.Severity == StatusWarn {
			reason += ", ASN=" + asnRisk.ASN + "(" + asnRisk.Label + ")"
		}
		if apiDet.HasRichData {
			reason += fmt.Sprintf(", ipapi.is dc=%v abuser=%v(%s)", apiDet.IsDatacenter, apiDet.IsAbuser, apiDet.AbuserScore)
		}
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "IP 属性类型 (住宅/机房)", Status: StatusWarn,
			Summary: "机房 / 数据中心或疑似商业段",
			Detail:  reason + spurHint,
			Advice:  "机房或商业段风控权重偏高；Max/Ultra 与重度 Claude Code 建议更换本土真宽带 ASN（AT&T / Verizon / Comcast / NTT）",
		})
	} else if ipb.PrimaryIP != "" {
		sum := fmt.Sprintf("住宅 / ISP 正常属性 (%s)", nonEmpty(ipb.IPWhoType, "isp"))
		det := "ip-api 校验 hosting=false, proxy=false"
		if asnRisk.Severity == StatusPass {
			sum = fmt.Sprintf("本土真宽带 ASN: %s", asnRisk.ASN)
			det = asnRisk.Label + " | " + det
		}
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "IP 属性类型 (住宅/机房)", Status: StatusPass,
			Summary: sum, Detail: det + spurHint,
		})
	}

	// 5. Scamalytics (score + Datacenter/Server/Proxy booleans) + DNSBL
	if scam.Error == "" && scam.Score >= 0 {
		var flags []string
		if scam.IsDatacenter {
			flags = append(flags, "Datacenter=Yes")
		}
		if scam.IsServer {
			flags = append(flags, "Server=Yes")
		}
		if scam.IsResProxy {
			flags = append(flags, "ResidentialProxy=Yes")
		}
		if scam.IsVPN {
			flags = append(flags, "VPN=Yes")
		}
		if scam.IsPublicProxy {
			flags = append(flags, "PublicProxy=Yes")
		}
		if scam.IsTor {
			flags = append(flags, "Tor=Yes")
		}
		st, adv := StatusPass, ""
		if scam.Score >= 75 || scam.Blacklisted || scam.IsResProxy || scam.IsVPN || scam.IsPublicProxy || scam.IsTor {
			st = StatusFail
			adv = "Scamalytics 命中高风险分/黑名单/代理或住宅代理池标签，严禁用于 Claude 交付，请立即更换 IP"
		} else if scam.Score >= 25 || scam.IsDatacenter || scam.IsServer {
			st = StatusWarn
			adv = "注意：即便风险分偏低，命中 Datacenter=Yes 或 Server=Yes 仍属假家宽/商业服务器特征（高频 Claude Code 易封），建议换纯住宅宽带"
		}
		flagText := "均否(干净)"
		if len(flags) > 0 {
			flagText = strings.Join(flags, ", ")
		}
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "Scamalytics 欺诈与机房特征", Status: st,
			Summary: fmt.Sprintf("风险分 %d/100 (%s) | 标记: %s", scam.Score, scam.Risk, flagText),
			Detail:  fmt.Sprintf("external_blacklisted=%v | dc=%v server=%v res_proxy=%v vpn=%v | 耗时 %dms", scam.Blacklisted, scam.IsDatacenter, scam.IsServer, scam.IsResProxy, scam.IsVPN, scam.LatencyMs),
			Advice:  adv,
		})
	} else {
		items = append(items, CheckItem{
			Category: "IP 纯净度 (IPQuality)", Name: "Scamalytics 欺诈风控分", Status: StatusInfo,
			Summary: "本次查询暂不可用 (" + scam.Error + ")", Detail: "不影响其他多库判定",
		})
	}

	if dnsblChecked > 0 {
		if len(dnsblHits) == 0 {
			items = append(items, CheckItem{
				Category: "IP 纯净度 (IPQuality)", Name: "公开 DNSBL 黑名单快查", Status: StatusPass,
				Summary: fmt.Sprintf("0/%d 命中（清白）", dnsblChecked),
				Detail:  "已查 SpamCop / Barracuda / CBL 公开黑名单均未命中",
			})
		} else {
			items = append(items, CheckItem{
				Category: "IP 纯净度 (IPQuality)", Name: "公开 DNSBL 黑名单快查", Status: StatusWarn,
				Summary: fmt.Sprintf("命中 %d 项: %s", len(dnsblHits), strings.Join(dnsblHits, ", ")),
				Detail:  "IP 历史上存在垃圾邮件/滥用记录", Advice: "建议更换干净独享 IP",
			})
		}
	}

	// 6. IPv6 & DNS Leak
	if ipv6 != "" {
		items = append(items, CheckItem{
			Category: "防泄漏检测", Name: "IPv4 / IPv6 双栈检测", Status: StatusWarn,
			Summary: fmt.Sprintf("检测到 IPv6 出口 (%s)", ipv6),
			Detail:  fmt.Sprintf("IPv4=%s | IPv6=%s；若代理未完全接管 IPv6 易发生直连地区泄漏", nonEmpty(ipv4, ipb.PrimaryIP), ipv6),
			Advice:  "建议在网卡设置或代理客户端中关闭 IPv6，或确认 IPv6 与 IPv4 位于同一住宅出口",
		})
	} else {
		items = append(items, CheckItem{
			Category: "防泄漏检测", Name: "IPv4 / IPv6 双栈检测", Status: StatusPass,
			Summary: "仅 IPv4 出口（无 IPv6 泄漏风险）",
			Detail:  "IPv4=" + nonEmpty(ipv4, ipb.PrimaryIP) + " | IPv6=未暴露",
		})
	}

	items = append(items, evalDNSAndClaudeLinks(edns, trace, apiRes, effCC)...)
	return items
}
