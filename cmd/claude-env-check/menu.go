package main

import (
	"bufio"
	"claude-env-checker/internal/checker"
	"fmt"
	"os"
	"strings"
)

func interactiveMenu(initialProxy string) {
	reader := bufio.NewReader(os.Stdin)
	curProxy := initialProxy

	for {
		fmt.Println("\n======================================================================")
		fmt.Printf("   OpenGate Claude 独立环境远控配置与一键验收工具 (%s)\n", checker.ToolVersion)
		fmt.Println("   内置多源 IPQuality 核验 · DNS/IPv6防泄漏 · 独立隔离 · HTML验收单")
		fmt.Println("======================================================================")
		if curProxy != "" {
			fmt.Printf("   当前手动指定代理: %s\n", curProxy)
		}
		fmt.Println("  [1] 一键全面验收（网页版 Claude Pro / Max 套餐 · 推荐）")
		fmt.Println("  [2] 一键全面验收（全栈开发版 · 含 Node / Git Bash / Claude Code）")
		fmt.Println("  [3] 一键创建独立隔离 Chrome（支持公司免 TUN 硬锁代理+防 WebRTC/DNS/QUIC 泄漏）")
		fmt.Println("  [4] 安全扫描并归档清理旧中转环境变量 / ~/.claude 残留")
		fmt.Println("  [5] 调用 GitHub 原版 xykt/IPQuality 深度复检（需 Docker/GitBash）")
		fmt.Println("  [6] 手动指定代理端口（当前自动识别系统代理与 TUN 网卡）")
		fmt.Println("  [7] 生成公司免 TUN 专用 claude-safe CLI 启动器（防裸连+NODE_USE_ENV_PROXY=1）")
		fmt.Println("  [0] 退出程序")
		fmt.Print("\n请输入数字回车 [默认 1]: ")

		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		choice := strings.TrimSpace(line)
		if choice == "" {
			choice = "1"
		}

		switch choice {
		case "1":
			executeCheck("web", curProxy, false, true)
			pause(reader)
		case "2":
			executeCheck("full", curProxy, false, true)
			pause(reader)
		case "3":
			fmt.Printf("公司免 TUN 强锁代理地址（如 socks5://127.0.0.1:7890，直接回车沿用当前[%s]或普通隔离）: ", curProxy)
			lp, _ := reader.ReadString('\n')
			lockProxy := strings.TrimSpace(lp)
			if lockProxy == "" {
				lockProxy = curProxy
			}
			fmt.Print("创建后是否立即用独立窗口打开 claude.ai + MyIP/WebRTC 实测页？(Y/n): ")
			ans, _ := reader.ReadString('\n')
			openTabs := !strings.EqualFold(strings.TrimSpace(ans), "n")
			msg, e := checker.CreateIsolatedBrowserProfile(openTabs, lockProxy)
			if e != nil {
				fmt.Println("创建失败:", e)
			} else {
				fmt.Println("\n" + msg)
			}
			pause(reader)
		case "4":
			fmt.Print("确认清除旧中转环境变量并将 ~/.claude 安全重命名备份？(y/N): ")
			ans, _ := reader.ReadString('\n')
			if strings.EqualFold(strings.TrimSpace(ans), "y") {
				msg, e := checker.CleanupResidualConfigs()
				if e != nil {
					fmt.Println("清理失败:", e)
				} else {
					fmt.Println("\n" + msg)
				}
			} else {
				fmt.Println("已取消。")
			}
			pause(reader)
		case "5":
			if e := checker.RunExternalIPQuality(); e != nil {
				fmt.Println("\n提示:", e)
			}
			pause(reader)
		case "6":
			fmt.Print("请输入代理地址（如 http://127.0.0.1:7897 或留空恢复自动识别）: ")
			p, _ := reader.ReadString('\n')
			curProxy = strings.TrimSpace(p)
			fmt.Println("已更新代理设置。")
		case "7":
			defProxy := curProxy
			if defProxy == "" {
				defProxy = "http://127.0.0.1:7890"
			}
			fmt.Printf("请输入本地 HTTP/Mixed 代理地址 [默认 %s]: ", defProxy)
			p, _ := reader.ReadString('\n')
			target := strings.TrimSpace(p)
			if target == "" {
				target = defProxy
			}
			msg, e := checker.CreateSafeClaudeCLILauncher(target)
			if e != nil {
				fmt.Println("生成失败:", e)
			} else {
				fmt.Println("\n" + msg)
			}
			pause(reader)
		case "0":
			return
		default:
			fmt.Println("无效选项，请输入 0-7。")
		}
	}
}

func pause(r *bufio.Reader) {
	fmt.Print("\n按回车键返回主菜单...")
	_, _ = r.ReadString('\n')
}
