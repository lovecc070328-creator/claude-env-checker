package checker

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

var ConflictEnvKeys = []string{
	"ANTHROPIC_BASE_URL",
	"ANTHROPIC_API_KEY",
	"ANTHROPIC_AUTH_TOKEN",
	"CLAUDE_CODE_USE_BEDROCK",
	"CLAUDE_CODE_USE_VERTEX",
}

func IsolatedProfileDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "Claude-Isolated-Profile"
	}
	return filepath.Join(home, "Claude-Isolated-Profile")
}

func FindChromiumBrowser() (name, path string) {
	var candidates [][2]string
	if runtime.GOOS == "windows" {
		pf := os.Getenv("ProgramFiles")
		pf86 := os.Getenv("ProgramFiles(x86)")
		local := os.Getenv("LOCALAPPDATA")
		candidates = [][2]string{
			{"Google Chrome", filepath.Join(pf, "Google", "Chrome", "Application", "chrome.exe")},
			{"Google Chrome", filepath.Join(pf86, "Google", "Chrome", "Application", "chrome.exe")},
			{"Google Chrome", filepath.Join(local, "Google", "Chrome", "Application", "chrome.exe")},
			{"Microsoft Edge", filepath.Join(pf86, "Microsoft", "Edge", "Application", "msedge.exe")},
			{"Microsoft Edge", filepath.Join(pf, "Microsoft", "Edge", "Application", "msedge.exe")},
			{"Brave", filepath.Join(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")},
		}
	} else {
		candidates = [][2]string{
			{"Google Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
			{"Microsoft Edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"},
			{"Brave", "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"},
		}
	}
	for _, c := range candidates {
		if c[1] != "" {
			if _, err := os.Stat(c[1]); err == nil {
				return c[0], c[1]
			}
		}
	}
	return "", ""
}

func CheckTimezoneAndClock(ipTZ string, ipOffset int, hasOffset bool, serverTime time.Time) []CheckItem {
	var items []CheckItem
	tzName, localOffset := time.Now().Zone()
	if hasOffset {
		diffH := float64(localOffset-ipOffset) / 3600.0
		if localOffset == ipOffset {
			items = append(items, CheckItem{
				Category: "系统一致性", Name: "系统时区与出口 IP 一致性", Status: StatusPass,
				Summary: fmt.Sprintf("完全一致 (UTC%+.1f / %s)", float64(localOffset)/3600.0, ipTZ),
				Detail:  fmt.Sprintf("本机时区 %s (UTC%+.1f) 与出口时区 %s (UTC%+.1f) 对齐", tzName, float64(localOffset)/3600.0, ipTZ, float64(ipOffset)/3600.0),
			})
		} else {
			items = append(items, CheckItem{
				Category: "系统一致性", Name: "系统时区与出口 IP 一致性", Status: StatusWarn,
				Summary: fmt.Sprintf("时区差 %+.1f 小时 (本机 UTC%+.1f vs IP %s)", diffH, float64(localOffset)/3600.0, ipTZ),
				Detail:  fmt.Sprintf("本机时区 %s 与出口地区 %s 不一致，建议调整系统或浏览器时区保持同步", tzName, ipTZ),
				Advice:  "在 Windows「日期和时间」中关闭自动设置时区，并切至与出口 IP 所在州/国家一致的时区",
			})
		}
	}
	if !serverTime.IsZero() {
		skew := math.Abs(time.Since(serverTime).Seconds())
		st := StatusPass
		adv := ""
		if skew > 60 {
			st = StatusFail
			adv = "请在 Windows 时间设置中点击「立即同步」，时间偏差超过 60 秒会导致 OAuth/TLS/2FA 校验失败"
		} else if skew > 15 {
			st = StatusWarn
			adv = "建议同步系统时钟以减少误差"
		}
		items = append(items, CheckItem{
			Category: "系统一致性", Name: "系统时钟同步校验", Status: st,
			Summary: fmt.Sprintf("与 Claude 边缘时间偏差 %.1f 秒", skew),
			Detail:  fmt.Sprintf("本机 UTC: %s | 服务端 UTC: %s", time.Now().UTC().Format("15:04:05"), serverTime.UTC().Format("15:04:05")),
			Advice:  adv,
		})
	}
	return items
}
