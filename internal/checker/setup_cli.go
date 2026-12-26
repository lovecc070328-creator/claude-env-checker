package checker

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// NormalizeCLIHTTPProxy ensures Claude Code CLI receives an HTTP mixed-port URL
// (Claude Code / Node undici does not support socks5:// in HTTPS_PROXY).
func NormalizeCLIHTTPProxy(raw string) (proxyURL string, convertedFromSocks bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, fmt.Errorf("代理地址不能为空，例如 http://127.0.0.1:7890")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", false, fmt.Errorf("无效代理地址: %s", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if strings.HasPrefix(scheme, "socks") {
		u.Scheme = "http"
		return u.String(), true, nil
	}
	if scheme != "http" && scheme != "https" {
		return "", false, fmt.Errorf("不支持的代理协议 %s，Claude Code 请使用本地 HTTP/Mixed 端口", u.Scheme)
	}
	return u.String(), false, nil
}

func CreateSafeClaudeCLILauncher(rawProxy string) (string, error) {
	httpProxy, converted, err := NormalizeCLIHTTPProxy(rawProxy)
	if err != nil {
		return "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	shPath := filepath.Join(home, "claude-safe.sh")
	shBody := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
unset https_proxy http_proxy no_proxy ALL_PROXY all_proxy ANTHROPIC_BASE_URL
export HTTPS_PROXY=%q
export HTTP_PROXY=%q
export https_proxy="$HTTPS_PROXY"
export http_proxy="$HTTP_PROXY"
export NO_PROXY="localhost,127.0.0.1,::1"
export no_proxy="$NO_PROXY"
export NODE_USE_ENV_PROXY=1
TRACE=$(curl --silent --show-error --fail --max-time 6 --proxy "$HTTPS_PROXY" --noproxy "" https://claude.ai/cdn-cgi/trace) || {
  echo "[FAIL-CLOSED] 本地代理 %s 不可达，已拦截启动 claude（防止大陆直连）" >&2
  exit 1
}
LOC=$(printf '%%s\n' "$TRACE" | awk -F= '$1=="loc"{print $2}')
case "$LOC" in
  ""|CN|HK|MO|RU|BY|IR|KP|SY|CU)
    echo "[FAIL-CLOSED] 检测到异常或受限出口地区 loc=$LOC，已拦截启动 claude" >&2
    exit 1 ;;
esac
echo "[PASS] Fail-Closed 门禁通过 (proxy=$HTTPS_PROXY, loc=$LOC)，正在启动 claude..."
exec claude "$@"
`, httpProxy, httpProxy, httpProxy)
	if err := os.WriteFile(shPath, []byte(shBody), 0o755); err != nil {
		return "", err
	}
	var notes []string
	if converted {
		notes = append(notes, "提示: Claude Code 不支持 socks5://，已自动转为同端口 HTTP Mixed 代理: "+httpProxy)
	}
	notes = append(notes, "已生成 Git Bash / macOS 安全启动器: "+shPath)

	if runtime.GOOS == "windows" {
		cmdPath := filepath.Join(home, "Desktop", "claude-safe.cmd")
		cmdBody := fmt.Sprintf(`@echo off
setlocal EnableExtensions
set "ALL_PROXY="
set "all_proxy="
set "ANTHROPIC_BASE_URL="
set "HTTPS_PROXY=%s"
set "HTTP_PROXY=%s"
set "https_proxy=%s"
set "http_proxy=%s"
set "NO_PROXY=localhost,127.0.0.1,::1"
set "no_proxy=localhost,127.0.0.1,::1"
set "NODE_USE_ENV_PROXY=1"
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $out = & curl.exe -sS -f --max-time 6 --proxy '%s' --noproxy '' https://claude.ai/cdn-cgi/trace; if ($out -match 'loc=([A-Z]{2})') { $loc=$Matches[1]; if ('CN','HK','MO','RU','BY','IR','KP','SY','CU' -contains $loc) { Write-Error ('Blocked loc=' + $loc); exit 1 }; Write-Host ('[PASS] Fail-Closed 门禁通过 loc=' + $loc) } else { Write-Error 'Missing loc'; exit 1 }"
if errorlevel 1 (
  echo [FAIL-CLOSED] 本地代理不可达或出口地区异常，已拒绝启动 claude！
  pause
  exit /b 1
)
claude %%*
`, httpProxy, httpProxy, httpProxy, httpProxy, httpProxy)
		if err := os.WriteFile(cmdPath, []byte(cmdBody), 0o644); err == nil {
			notes = append(notes, "已生成 Windows 桌面安全启动器: "+cmdPath)
		}
	}
	notes = append(notes, "用法: 以后不要直接裸敲 claude，请运行 claude-safe.cmd 或 bash ~/claude-safe.sh（公司无 TUN 场景请勿使用 Claude Desktop）")
	return strings.Join(notes, "\n"), nil
}
