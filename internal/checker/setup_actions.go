package checker

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func BuildChromeLaunchArgs(profDir, lockProxy string) []string {
	args := []string{
		"--user-data-dir=" + profDir,
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--disable-quic",
		"--no-first-run",
		"--no-default-browser-check",
	}
	if p := strings.TrimSpace(lockProxy); p != "" {
		if !strings.Contains(p, "://") {
			p = "socks5://" + p
		}
		args = append(args,
			"--proxy-server="+p,
			"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
		)
	}
	return args
}

func CreateIsolatedBrowserProfile(openVerifyTabs bool, lockProxy string) (string, error) {
	bName, bPath := FindChromiumBrowser()
	if bPath == "" {
		return "", fmt.Errorf("未检测到 Chrome / Edge / Brave 浏览器，请先安装 Chrome")
	}
	profDir := IsolatedProfileDir()
	if err := os.MkdirAll(profDir, 0o755); err != nil {
		return "", err
	}
	flagList := BuildChromeLaunchArgs(profDir, lockProxy)
	quoted := make([]string, 0, len(flagList))
	for _, f := range flagList {
		if idx := strings.IndexByte(f, '='); idx > 0 && strings.ContainsAny(f[idx+1:], " ,") {
			quoted = append(quoted, f[:idx+1]+`"`+f[idx+1:]+`"`)
		} else if strings.ContainsAny(f, " ,") {
			quoted = append(quoted, `"`+f+`"`)
		} else {
			quoted = append(quoted, f)
		}
	}
	argStr := strings.Join(quoted, " ")
	msg := fmt.Sprintf("已在 %s 创建独立隔离目录 (%s)", profDir, bName)
	if strings.TrimSpace(lockProxy) != "" {
		msg += "\n已启用公司免 TUN 强锁代理模式 (Fail-Closed + 禁本地 DNS / QUIC / 非代理 WebRTC)"
	}

	if runtime.GOOS == "windows" {
		home, _ := os.UserHomeDir()
		lnk := filepath.Join(home, "Desktop", "Claude 独立纯净环境.lnk")
		ps := fmt.Sprintf(
			`$ws=New-Object -ComObject WScript.Shell; $s=$ws.CreateShortcut('%s'); $s.TargetPath='%s'; $s.Arguments='%s https://claude.ai'; $s.Description='OpenGate Claude 独立隔离浏览器环境'; $s.Save()`,
			strings.ReplaceAll(lnk, "'", "''"),
			strings.ReplaceAll(bPath, "'", "''"),
			strings.ReplaceAll(argStr, "'", "''"),
		)
		if out, err := exec.Command("powershell", "-NoProfile", "-Command", ps).CombinedOutput(); err == nil {
			msg += "\n已生成桌面专属快捷方式: " + lnk
		} else {
			msg += "\n桌面快捷方式创建提示: " + strings.TrimSpace(string(out))
		}
	}

	if openVerifyTabs {
		launchArgs := append(append([]string{}, flagList...),
			"https://claude.ai",
			"https://ipcheck.ing",
			"https://browserleaks.com/webrtc",
		)
		_ = exec.Command(bPath, launchArgs...).Start()
		msg += "\n已拉起独立隔离窗口并打开 claude.ai + MyIP(ipcheck.ing) + WebRTC 实测页"
	}
	return msg, nil
}

func CleanupResidualConfigs() (string, error) {
	var logs []string
	ts := time.Now().Format("20060102-150405")
	home, _ := os.UserHomeDir()

	for _, k := range ConflictEnvKeys {
		if os.Getenv(k) != "" {
			_ = os.Unsetenv(k)
			if runtime.GOOS == "windows" {
				_ = exec.Command("powershell", "-NoProfile", "-Command",
					fmt.Sprintf(`[Environment]::SetEnvironmentVariable('%s', $null, 'User')`, k)).Run()
			}
			logs = append(logs, "已清除用户环境变量: "+k)
		}
	}

	for _, rel := range []string{".claude", ".claude.json"} {
		full := filepath.Join(home, rel)
		if _, err := os.Stat(full); err == nil {
			bak := full + ".bak-" + ts
			if err := os.Rename(full, bak); err == nil {
				logs = append(logs, fmt.Sprintf("已安全归档 %s -> %s", full, bak))
			}
		}
	}
	if len(logs) == 0 {
		return "未发现需要清理的旧中转变量或 ~/.claude 残留，环境已干净。", nil
	}
	return strings.Join(logs, "\n"), nil
}

func RunExternalIPQuality() error {
	if _, err := exec.LookPath("docker"); err == nil {
		fmt.Println("检测到 Docker，正在拉起 GitHub 开源项目 xykt/IPQuality ...")
		cmd := exec.Command("docker", "run", "--rm", "--net=host", "-it", "xykt/check", "-I")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()
	}
	if bash := findGitBash(); bash != "" {
		fmt.Println("检测到 Git Bash，正在尝试运行 GitHub 开源脚本 xykt/IPQuality (IP.Check.Place)...")
		cmd := exec.Command(bash, "-lc", "bash <(curl -sL IP.Check.Place)")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()
	}
	return fmt.Errorf("未检测到 Docker 或 Git Bash；内置多源 IPQuality 引擎已完成同等核心检测，无需额外依赖")
}
