package checker

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func runCmdVersion(bin string, args ...string) (string, bool) {
	p, err := exec.LookPath(bin)
	if err != nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, p, args...).CombinedOutput()
	if err != nil {
		return p, true
	}
	line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	return line, true
}

func CheckLocalResiduals(mode string) []CheckItem {
	var items []CheckItem
	var conflicts []string
	for _, k := range ConflictEnvKeys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			if strings.Contains(k, "KEY") || strings.Contains(k, "TOKEN") {
				conflicts = append(conflicts, k+"=<已脱敏>")
			} else {
				if len(v) > 36 {
					v = v[:33] + "..."
				}
				conflicts = append(conflicts, k+"="+v)
			}
		}
	}
	if len(conflicts) == 0 {
		items = append(items, CheckItem{
			Category: "独立工作区与残留", Name: "Anthropic/中转环境变量残留", Status: StatusPass,
			Summary: "未检出旧中转或冲突环境变量",
			Detail:  "ANTHROPIC_BASE_URL / ANTHROPIC_API_KEY 等均干净，不会劫持官号登录",
		})
	} else {
		st := StatusWarn
		if mode == "full" {
			st = StatusFail
		}
		items = append(items, CheckItem{
			Category: "独立工作区与残留", Name: "Anthropic/中转环境变量残留", Status: st,
			Summary: fmt.Sprintf("检出 %d 项残留变量: %s", len(conflicts), strings.Join(conflicts, ", ")),
			Detail:  "残留第三方中转 BASE_URL 或旧 API Key 会导致官方 Claude Code 认证失败或误走中转（网页版不受影响）",
			Advice:  "请在主菜单选 [4] 安全清理旧环境残留，或手动删除对应系统/用户环境变量后重开终端",
		})
	}

	bName, bPath := FindChromiumBrowser()
	profDir := IsolatedProfileDir()
	if _, err := os.Stat(profDir); err == nil {
		items = append(items, CheckItem{
			Category: "独立工作区与残留", Name: "独立隔离浏览器 Profile", Status: StatusPass,
			Summary: "已建立独立目录 (" + profDir + ")",
			Detail:  fmt.Sprintf("已检测到浏览器 %s (%s)，独立数据目录存在", bName, bPath),
		})
	} else {
		items = append(items, CheckItem{
			Category: "独立工作区与残留", Name: "独立隔离浏览器 Profile", Status: StatusWarn,
			Summary: "尚未创建独立隔离 Profile",
			Detail:  fmt.Sprintf("当前浏览器: %s；未发现 %s", bName, profDir),
			Advice:  "请在主菜单选 [3] 一键创建独立 Chrome 工作区与桌面快捷方式，避免与日常账号混用 Cookie",
		})
	}
	return items
}

func CheckClaudeCodeEnv(mode string, proxy ProxyInfo) []CheckItem {
	var items []CheckItem
	strict := mode == "full"

	nodeVer, hasNode := runCmdVersion("node", "-v")
	nodeMajor := 0
	if hasNode {
		nodeMajor = parseMajor(nodeVer)
		st := StatusPass
		adv := ""
		if nodeMajor > 0 && nodeMajor < 18 {
			st = StatusWarn
			adv = "建议升级 Node.js 至 v20/v22 LTS 或以上"
		}
		items = append(items, CheckItem{
			Category: "Claude Code 开发环境", Name: "Node.js 运行时", Status: st,
			Summary: "已安装 " + nodeVer, Detail: "满足 Claude Code / MCP 运行依赖", Advice: adv,
		})
	} else {
		st := StatusInfo
		if strict {
			st = StatusWarn
		}
		items = append(items, CheckItem{
			Category: "Claude Code 开发环境", Name: "Node.js 运行时", Status: st,
			Summary: "未检测到 Node.js", Detail: "仅使用网页版 Claude 可忽略；使用 Claude Code 建议安装 Node.js 20 LTS",
		})
	}

	gitVer, hasGit := runCmdVersion("git", "--version")
	bashPath := findGitBash()
	if hasGit && (runtime.GOOS != "windows" || bashPath != "") {
		items = append(items, CheckItem{
			Category: "Claude Code 开发环境", Name: "Git 与 Bash 终端", Status: StatusPass,
			Summary: gitVer, Detail: "Git Bash 路径: " + bashPath,
		})
	} else {
		st := StatusInfo
		if strict {
			st = StatusWarn
		}
		items = append(items, CheckItem{
			Category: "Claude Code 开发环境", Name: "Git 与 Bash 终端", Status: st,
			Summary: "未完整检测到 Git / Git Bash",
			Detail:  "Windows 运行官方 Claude Code 必须安装 Git for Windows (含 bash.exe)",
			Advice:  "安装 Git for Windows (https://git-scm.com/downloads/win) 即可解决",
		})
	}

	claudeVer, hasClaude := runCmdVersion("claude", "--version")
	if hasClaude {
		items = append(items, CheckItem{
			Category: "Claude Code 开发环境", Name: "Claude Code CLI", Status: StatusPass,
			Summary: "已就绪: " + claudeVer, Detail: "命令行可直接调用 `claude` 进行登录与开发",
		})
	} else {
		st := StatusInfo
		if strict {
			st = StatusWarn
		}
		items = append(items, CheckItem{
			Category: "Claude Code 开发环境", Name: "Claude Code CLI", Status: st,
			Summary: "未检测到 `claude` 命令",
			Detail:  "网页版套餐可忽略；如需终端版可在 PowerShell 执行: irm https://claude.ai/install.ps1 | iex",
		})
	}
	items = append(items, EvalNoTUNCLIProxyHygiene(mode, proxy, nodeMajor,
		os.Getenv("HTTPS_PROXY"), os.Getenv("https_proxy"),
		os.Getenv("ALL_PROXY"), os.Getenv("all_proxy"),
		os.Getenv("NO_PROXY"), os.Getenv("no_proxy"),
		os.Getenv("NODE_USE_ENV_PROXY"),
	)...)
	return items
}

func EvalNoTUNCLIProxyHygiene(mode string, proxy ProxyInfo, nodeMajor int, httpsUp, httpsLow, allUp, allLow, noUp, noLow, nodeUseEnv string) []CheckItem {
	var items []CheckItem
	strict := mode == "full"
	hasTUN := len(proxy.TUNAdapters) > 0

	// 1. Corporate wildcard no_proxy=* trap
	for _, v := range []string{noUp, noLow} {
		for _, tok := range strings.Split(v, ",") {
			if strings.TrimSpace(tok) == "*" {
				items = append(items, CheckItem{
					Category: "无 TUN 防泄漏 (公司内网)", Name: "NO_PROXY 通配符绕过检测", Status: StatusFail,
					Summary: "检测到 NO_PROXY/no_proxy 包含通配符 *（所有终端请求将静默直连！）",
					Detail:  fmt.Sprintf("NO_PROXY=%q | no_proxy=%q", noUp, noLow),
					Advice:  "请务必使用菜单 [7] 生成的 claude-safe 启动器（自动清空并重置大小写变量），切勿直接运行 claude",
				})
				break
			}
		}
	}

	// 2. SOCKS5 in CLI proxy env trap
	var socksHits []string
	for k, v := range map[string]string{"HTTPS_PROXY": httpsUp, "https_proxy": httpsLow, "ALL_PROXY": allUp, "all_proxy": allLow} {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "socks") {
			socksHits = append(socksHits, k+"="+v)
		}
	}
	if len(socksHits) > 0 {
		st := StatusWarn
		if strict {
			st = StatusFail
		}
		items = append(items, CheckItem{
			Category: "无 TUN 防泄漏 (公司内网)", Name: "CLI 代理协议兼容性", Status: st,
			Summary: "检测到 CLI 代理使用 SOCKS5（Claude Code 仅认 HTTP/Mixed 端口）",
			Detail:  strings.Join(socksHits, " | "),
			Advice:  "请清除 ALL_PROXY/all_proxy，并将 HTTPS_PROXY/https_proxy 改为本地 HTTP 混合端口（如 http://127.0.0.1:7890）",
		})
	}

	// 3. No-TUN full mode CLI guard check
	if strict && !hasTUN {
		hasBothCase := strings.TrimSpace(httpsUp) != "" && strings.TrimSpace(httpsLow) != ""
		nodeEnvOK := nodeMajor < 22 || strings.TrimSpace(nodeUseEnv) == "1"
		if hasBothCase && nodeEnvOK {
			items = append(items, CheckItem{
				Category: "无 TUN 防泄漏 (公司内网)", Name: "免 TUN 终端防裸连状态", Status: StatusPass,
				Summary: "大小写 HTTP 代理与 NODE_USE_ENV_PROXY 均就绪",
				Detail:  fmt.Sprintf("HTTPS_PROXY=%s | NODE_USE_ENV_PROXY=%s（公司免 TUN 建议仅用隔离 Chrome + Claude Code CLI，勿用 Desktop）", httpsUp, nodeUseEnv),
			})
		} else {
			items = append(items, CheckItem{
				Category: "无 TUN 防泄漏 (公司内网)", Name: "免 TUN 终端防裸连状态", Status: StatusWarn,
				Summary: "未开启 TUN 且当前终端未完整注入 CLI 代理变量，直接敲 claude 将裸连！",
				Detail:  fmt.Sprintf("HTTPS_PROXY=%q | https_proxy=%q | NODE_USE_ENV_PROXY=%q | Node=%d", httpsUp, httpsLow, nodeUseEnv, nodeMajor),
				Advice:  "请用菜单 [7] 一键生成 claude-safe Fail-Closed 启动器（自动探活+大小写变量+NODE_USE_ENV_PROXY=1），并劝退 Windows Claude Desktop",
			})
		}
	}
	return items
}

func parseMajor(v string) int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	p := strings.SplitN(v, ".", 2)
	n, _ := strconv.Atoi(p[0])
	return n
}

func findGitBash() string {
	if p := os.Getenv("CLAUDE_CODE_GIT_BASH_PATH"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if gitPath, err := exec.LookPath("git"); err == nil {
		gitRoot := filepath.Dir(filepath.Dir(gitPath))
		for _, sub := range []string{filepath.Join(gitRoot, "bin", "bash.exe"), filepath.Join(gitRoot, "usr", "bin", "bash.exe")} {
			if _, err := os.Stat(sub); err == nil {
				return sub
			}
		}
	}
	for _, c := range []string{
		filepath.Join(os.Getenv("ProgramFiles"), "Git", "bin", "bash.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Git", "bin", "bash.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "Git", "bin", "bash.exe"),
	} {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	if p, err := exec.LookPath("bash"); err == nil && !strings.EqualFold(p, `C:\Windows\system32\bash.exe`) {
		return p
	}
	return ""
}
