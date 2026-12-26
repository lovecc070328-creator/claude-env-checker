package report

import (
	"claude-env-checker/internal/checker"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGenerateHTMLReport(t *testing.T) {
	dir := t.TempDir()
	rep := checker.Report{
		ToolVersion:   "v1.0.0",
		GeneratedAt:   time.Now(),
		Hostname:      "TEST-PC",
		OSArch:        "windows/amd64",
		Mode:          "web",
		ProxyUsed:     "系统代理 (http://127.0.0.1:7897)",
		OverallStatus: checker.StatusPass,
		Score:         100,
		PassCount:     2,
		EgressIPv4:    "1.1.1.1",
		ClaudeLoc:     "US",
		ClaudeColo:    "EWR",
		ScamScore:     0,
		ScamRisk:      "low",
		IPSources: []checker.IPSourceRow{
			{Source: "ipwho.is", IP: "1.1.1.1", CountryCode: "US", City: "New York", ASN: "AS13335", ISP: "ISP", IPType: "isp", LatencyMs: 120},
		},
		Checks: []checker.CheckItem{
			{Category: "IP 纯净度", Name: "地区校验", Status: checker.StatusPass, Summary: "US"},
		},
	}
	path, err := GenerateHTML(rep, dir)
	if err != nil {
		t.Fatalf("GenerateHTML failed: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read html failed: %v", err)
	}
	html := string(b)
	if !strings.Contains(html, "验收通过 · PASS") || !strings.Contains(html, "1.1.1.1") {
		t.Fatalf("rendered html missing expected fields")
	}
}
