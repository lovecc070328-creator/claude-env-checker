package checker

import (
	"os"
	"runtime"
	"sync"
	"time"
)

const ToolVersion = "v1.1.0"

func RunAll(opts RunOptions) Report {
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	if opts.Mode == "" {
		opts.Mode = "web"
	}

	proxy := DetectProxy(opts.CustomProxy)
	client := NewHTTPClient(proxy.ProxyURL, opts.Timeout, "")
	host, _ := os.Hostname()

	var (
		ipb    IPBundle
		trace  ClaudeTrace
		edns   EDNSResult
		apiRes AnthropicAPIResult
		ipv4   string
		ipv6   string
		wg     sync.WaitGroup
	)

	wg.Add(5)
	go func() { defer wg.Done(); ipb = FetchMultiSourceIP(client) }()
	go func() { defer wg.Done(); trace = FetchClaudeTrace(client) }()
	go func() { defer wg.Done(); edns = FetchEDNS(client) }()
	go func() { defer wg.Done(); apiRes = CheckAnthropicAPI(client) }()
	go func() { defer wg.Done(); ipv4, ipv6 = ProbeDualStackIP(proxy.ProxyURL) }()
	wg.Wait()

	effIP := nonEmpty(ipb.PrimaryIP, nonEmpty(trace.IP, ipv4))
	var scam ScamResult
	var dnsblHits []string
	var dnsblChecked int

	var wg2 sync.WaitGroup
	wg2.Add(2)
	go func() { defer wg2.Done(); scam = FetchScamalytics(client, effIP) }()
	go func() { defer wg2.Done(); dnsblHits, dnsblChecked = CheckDNSBL(effIP) }()
	wg2.Wait()

	var checks []CheckItem
	checks = append(checks, evalIPAndNetwork(proxy, ipb, scam, dnsblHits, dnsblChecked, edns, trace, apiRes, ipv4, ipv6)...)
	checks = append(checks, CheckTimezoneAndClock(ipb.PrimaryTZ, ipb.PrimaryOffset, ipb.HasOffset, trace.ServerTime)...)
	checks = append(checks, CheckLocalResiduals(opts.Mode)...)
	checks = append(checks, CheckClaudeCodeEnv(opts.Mode, proxy)...)

	rep := Report{
		ToolVersion: ToolVersion,
		GeneratedAt: time.Now(),
		Hostname:    host,
		OSArch:      runtime.GOOS + "/" + runtime.GOARCH,
		Mode:        opts.Mode,
		ProxyUsed:   proxy.Display,
		EgressIPv4:  effIP,
		EgressIPv6:  ipv6,
		ClaudeLoc:   trace.Loc,
		ClaudeColo:  trace.Colo,
		ScamScore:   scam.Score,
		ScamRisk:    scam.Risk,
		IPSources:   ipb.Rows,
		Checks:      checks,
	}
	ScoreReport(&rep)
	return rep
}

func ScoreReport(rep *Report) {
	score := 100
	for _, c := range rep.Checks {
		switch c.Status {
		case StatusPass:
			rep.PassCount++
		case StatusWarn:
			rep.WarnCount++
			score -= 8
		case StatusFail:
			rep.FailCount++
			score -= 28
		}
	}
	if score < 0 {
		score = 0
	}
	rep.Score = score
	switch {
	case rep.FailCount > 0:
		rep.OverallStatus = StatusFail
	case rep.WarnCount > 0:
		rep.OverallStatus = StatusWarn
	default:
		rep.OverallStatus = StatusPass
	}
}
