package main

import (
	"claude-env-checker/internal/checker"
	"claude-env-checker/internal/report"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	initConsole()
	runOnce := flag.Bool("run", false, "直接运行验收不进入菜单")
	mode := flag.String("mode", "web", "验收模式: web(网页套餐) 或 full(含Claude Code开发全栈)")
	proxy := flag.String("proxy", "", "手动指定代理，例如 http://127.0.0.1:7897")
	jsonOut := flag.Bool("json", false, "以 JSON 格式输出结果")
	noOpen := flag.Bool("no-open", false, "生成 HTML 报告但不自动打开浏览器")
	setupChrome := flag.Bool("setup-chrome", false, "一键创建独立隔离 Chrome 工作区（配合 -proxy 启用免TUN强锁模式）")
	setupCLISafe := flag.Bool("setup-claude-safe", false, "生成免 TUN Fail-Closed 的 claude-safe CLI 启动器（需配合 -proxy）")
	clean := flag.Bool("clean", false, "安全归档清理旧中转变量与 ~/.claude 残留")
	flag.Parse()

	if *setupChrome {
		msg, err := checker.CreateIsolatedBrowserProfile(!*noOpen, *proxy)
		if err != nil {
			fmt.Println("失败:", err)
			os.Exit(1)
		}
		fmt.Println(msg)
		return
	}
	if *setupCLISafe {
		target := strings.TrimSpace(*proxy)
		if target == "" {
			target = "http://127.0.0.1:7890"
		}
		msg, err := checker.CreateSafeClaudeCLILauncher(target)
		if err != nil {
			fmt.Println("失败:", err)
			os.Exit(1)
		}
		fmt.Println(msg)
		return
	}
	if *clean {
		msg, err := checker.CleanupResidualConfigs()
		if err != nil {
			fmt.Println("失败:", err)
			os.Exit(1)
		}
		fmt.Println(msg)
		return
	}
	if *runOnce || *jsonOut {
		code := executeCheck(*mode, *proxy, *jsonOut, !*noOpen)
		os.Exit(code)
	}
	interactiveMenu(*proxy)
}

func executeCheck(mode, proxy string, asJSON, openBrowser bool) int {
	if !asJSON {
		fmt.Printf("\n正在并发检测多源 IP / DNS / 时区 / 本地残留 / Claude 官方链路 (%s 模式)...\n", mode)
	}
	rep := checker.RunAll(checker.RunOptions{
		Mode:        mode,
		CustomProxy: proxy,
		Timeout:     8 * time.Second,
	})
	if asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	} else {
		report.PrintConsole(rep)
		outDir := reportDir()
		if htmlPath, err := report.GenerateHTML(rep, outDir); err == nil {
			fmt.Printf("\n已生成可视化验收报告: %s\n", htmlPath)
			if openBrowser {
				report.OpenInBrowser(htmlPath)
			}
		} else {
			fmt.Printf("\n生成 HTML 报告失败: %v\n", err)
		}
	}
	if rep.OverallStatus == checker.StatusFail {
		return 2
	}
	return 0
}

func reportDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	d := filepath.Dir(exe)
	if strings.Contains(strings.ToLower(d), "go-build") || strings.Contains(strings.ToLower(d), "temp") {
		return "."
	}
	return d
}
