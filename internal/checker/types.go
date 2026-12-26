package checker

import "time"

type Status string

const (
	StatusPass Status = "PASS"
	StatusWarn Status = "WARN"
	StatusFail Status = "FAIL"
	StatusInfo Status = "INFO"
)

type CheckItem struct {
	Category string `json:"category"`
	Name     string `json:"name"`
	Status   Status `json:"status"`
	Summary  string `json:"summary"`
	Detail   string `json:"detail"`
	Advice   string `json:"advice,omitempty"`
}

type IPSourceRow struct {
	Source      string `json:"source"`
	IP          string `json:"ip"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	City        string `json:"city"`
	ASN         string `json:"asn"`
	ISP         string `json:"isp"`
	IPType      string `json:"ip_type"`
	RiskInfo    string `json:"risk_info"`
	LatencyMs   int64  `json:"latency_ms"`
	Error       string `json:"error,omitempty"`
}

type Report struct {
	ToolVersion   string        `json:"tool_version"`
	GeneratedAt   time.Time     `json:"generated_at"`
	Hostname      string        `json:"hostname"`
	OSArch        string        `json:"os_arch"`
	Mode          string        `json:"mode"`
	ProxyUsed     string        `json:"proxy_used"`
	OverallStatus Status        `json:"overall_status"`
	Score         int           `json:"score"`
	PassCount     int           `json:"pass_count"`
	WarnCount     int           `json:"warn_count"`
	FailCount     int           `json:"fail_count"`
	EgressIPv4    string        `json:"egress_ipv4"`
	EgressIPv6    string        `json:"egress_ipv6"`
	ClaudeLoc     string        `json:"claude_loc"`
	ClaudeColo    string        `json:"claude_colo"`
	ScamScore     int           `json:"scam_score"`
	ScamRisk      string        `json:"scam_risk"`
	IPSources     []IPSourceRow `json:"ip_sources"`
	Checks        []CheckItem   `json:"checks"`
}

type RunOptions struct {
	Mode        string // "web" or "full"
	CustomProxy string // optional override proxy URL
	Timeout     time.Duration
}
