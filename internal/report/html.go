package report

import (
	"claude-env-checker/internal/checker"
	_ "embed"
	"fmt"
	"html/template"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

//go:embed template.html
var htmlTemplate string

type htmlData struct {
	Report       checker.Report
	GeneratedStr string
	VerdictTitle string
	VerdictDesc  string
	VerdictClass string
	ScamText     string
	Advices      []checker.CheckItem
}

func GenerateHTML(rep checker.Report, outDir string) (string, error) {
	if outDir == "" {
		outDir = "."
	}
	name := fmt.Sprintf("Claude验收报告_%s.html", rep.GeneratedAt.Format("20060102_150405"))
	fullPath := filepath.Join(outDir, name)

	data := htmlData{
		Report:       rep,
		GeneratedStr: rep.GeneratedAt.Format("2006-01-02 15:04:05"),
		ScamText:     "N/A",
	}
	if rep.ScamScore >= 0 {
		data.ScamText = fmt.Sprintf("%d / 100 (%s)", rep.ScamScore, rep.ScamRisk)
	}
	switch rep.OverallStatus {
	case checker.StatusPass:
		data.VerdictTitle = "验收通过 · PASS"
		data.VerdictDesc = "出口地区、DNS/IPv6 防泄漏、时钟同步、环境隔离及 Claude 官方链路均达标，可直接交付使用。"
		data.VerdictClass = "pass"
	case checker.StatusWarn:
		data.VerdictTitle = "基本通过 · 建议优化"
		data.VerdictDesc = "核心红线项全部通过，但存在若干可优化项（详见下方建议清单），优化后长期稳定性更高。"
		data.VerdictClass = "warn"
	default:
		data.VerdictTitle = "暂未通过 · FAIL"
		data.VerdictDesc = "检测到高风险或阻断项，请先按下方修复清单处理后重新运行验收，切勿在此环境下登录主力号。"
		data.VerdictClass = "fail"
	}
	for _, c := range rep.Checks {
		if c.Advice != "" && (c.Status == checker.StatusFail || c.Status == checker.StatusWarn) {
			data.Advices = append(data.Advices, c)
		}
	}

	tmpl, err := template.New("report").Parse(htmlTemplate)
	if err != nil {
		return "", err
	}
	f, err := os.Create(fullPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := tmpl.Execute(f, data); err != nil {
		return "", err
	}
	return fullPath, nil
}

func OpenInBrowser(path string) {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", abs)
	case "darwin":
		cmd = exec.Command("open", abs)
	default:
		cmd = exec.Command("xdg-open", abs)
	}
	_ = cmd.Start()
	time.Sleep(150 * time.Millisecond)
}
