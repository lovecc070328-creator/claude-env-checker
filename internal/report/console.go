package report

import (
	"claude-env-checker/internal/checker"
	"fmt"
	"strings"
)

const (
	cReset  = "\033[0m"
	cBold   = "\033[1m"
	cRed    = "\033[31m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cCyan   = "\033[36m"
	cGray   = "\033[90m"
)

func badge(st checker.Status) string {
	switch st {
	case checker.StatusPass:
		return cGreen + "[PASS]" + cReset
	case checker.StatusWarn:
		return cYellow + "[WARN]" + cReset
	case checker.StatusFail:
		return cRed + "[FAIL]" + cReset
	default:
		return cCyan + "[INFO]" + cReset
	}
}

func PrintConsole(rep checker.Report) {
	fmt.Println()
	fmt.Println(cCyan + cBold + "======================================================================" + cReset)
	fmt.Printf("  %sOpenGate Claude 独立环境一键验收报告%s  (%s | %s)\n", cBold, cReset, rep.ToolVersion, rep.GeneratedAt.Format("2006-01-02 15:04:05"))
	fmt.Println(cCyan + cBold + "======================================================================" + cReset)
	fmt.Printf("  主机: %-22s 系统: %-15s 模式: %s\n", rep.Hostname, rep.OSArch, rep.Mode)
	fmt.Printf("  路由: %s\n", rep.ProxyUsed)
	fmt.Printf("  出口: IPv4=%-16s Claude地区=%-4s 节点=%-5s Scamalytics=%d (%s)\n",
		rep.EgressIPv4, rep.ClaudeLoc, rep.ClaudeColo, rep.ScamScore, rep.ScamRisk)

	fmt.Println()
	fmt.Println(cBold + "【一、多源 IP 情报矩阵（对标 GitHub xykt/IPQuality 交叉核验）】" + cReset)
	fmt.Printf("  %-15s %-16s %-4s %-14s %-12s %-18s %s\n", "数据源", "IP", "地区", "城市", "ASN", "属性/ISP", "耗时")
	fmt.Println("  " + strings.Repeat("-", 88))
	for _, r := range rep.IPSources {
		if r.Error != "" {
			fmt.Printf("  %-15s %s失败: %s%s\n", r.Source, cGray, r.Error, cReset)
			continue
		}
		isp := r.ISP
		if r.IPType != "" {
			isp = "[" + r.IPType + "] " + isp
		}
		if len(isp) > 26 {
			isp = isp[:23] + "..."
		}
		fmt.Printf("  %-15s %-16s %-4s %-14s %-12s %-26s %dms\n",
			r.Source, r.IP, r.CountryCode, trunc(r.City, 13), trunc(r.ASN, 11), isp, r.LatencyMs)
	}

	fmt.Println()
	fmt.Println(cBold + "【二、6 大维度逐项验收清单】" + cReset)
	lastCat := ""
	for _, item := range rep.Checks {
		if item.Category != lastCat {
			fmt.Printf("\n  %s▸ %s%s\n", cCyan+cBold, item.Category, cReset)
			lastCat = item.Category
		}
		fmt.Printf("    %s %-24s %s\n", badge(item.Status), item.Name, item.Summary)
		if item.Detail != "" {
			fmt.Printf("           %s%s%s\n", cGray, item.Detail, cReset)
		}
		if item.Advice != "" {
			fmt.Printf("           %s→ 建议: %s%s\n", cYellow, item.Advice, cReset)
		}
	}

	fmt.Println()
	verdictColor := cGreen
	verdictLabel := "验收通过 (PASS)"
	if rep.OverallStatus == checker.StatusWarn {
		verdictColor = cYellow
		verdictLabel = "基本通过 · 建议优化 (WARN)"
	} else if rep.OverallStatus == checker.StatusFail {
		verdictColor = cRed
		verdictLabel = "暂未通过 · 需先修复 (FAIL)"
	}
	fmt.Println(verdictColor + cBold + "======================================================================" + cReset)
	fmt.Printf("  %s综合结论: %s  |  得分: %d/100  (通过:%d 提示:%d 失败:%d)%s\n",
		verdictColor+cBold, verdictLabel, rep.Score, rep.PassCount, rep.WarnCount, rep.FailCount, cReset)
	fmt.Println(verdictColor + cBold + "======================================================================" + cReset)
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
