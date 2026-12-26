package checker

import (
	"testing"
	"time"
)

func TestUnsupportedAndTier1Regions(t *testing.T) {
	for _, bad := range []string{"CN", "cn", "HK", "MO", "RU", "BY", "IR"} {
		if ok, _ := IsUnsupportedRegion(bad); !ok {
			t.Fatalf("expected %s to be unsupported", bad)
		}
	}
	for _, good := range []string{"US", "JP", "SG", "GB", "CA"} {
		if ok, _ := IsUnsupportedRegion(good); ok {
			t.Fatalf("expected %s to be supported", good)
		}
		if ok, _ := IsTier1Region(good); !ok {
			t.Fatalf("expected %s to be tier1", good)
		}
	}
}

func TestScoreReportVerdicts(t *testing.T) {
	rPass := Report{Checks: []CheckItem{{Status: StatusPass}, {Status: StatusInfo}}}
	ScoreReport(&rPass)
	if rPass.OverallStatus != StatusPass || rPass.Score != 100 {
		t.Fatalf("got %s/%d want PASS/100", rPass.OverallStatus, rPass.Score)
	}

	rWarn := Report{Checks: []CheckItem{{Status: StatusPass}, {Status: StatusWarn}}}
	ScoreReport(&rWarn)
	if rWarn.OverallStatus != StatusWarn || rWarn.Score != 92 {
		t.Fatalf("got %s/%d want WARN/92", rWarn.OverallStatus, rWarn.Score)
	}

	rFail := Report{Checks: []CheckItem{{Status: StatusPass}, {Status: StatusFail}, {Status: StatusWarn}}}
	ScoreReport(&rFail)
	if rFail.OverallStatus != StatusFail || rFail.Score != 64 {
		t.Fatalf("got %s/%d want FAIL/64", rFail.OverallStatus, rFail.Score)
	}
}

func TestEvalRejectsUnsupportedRegionAndDNSLeak(t *testing.T) {
	items := evalIPAndNetwork(
		ProxyInfo{Display: "direct"},
		IPBundle{PrimaryIP: "1.2.3.4", PrimaryCC: "CN", IPWhoType: "isp"},
		ScamResult{Score: 5, Risk: "low"},
		nil, 3,
		EDNSResult{IP: "223.5.5.5", Geo: "China - Alibaba"},
		ClaudeTrace{IP: "1.2.3.4", Loc: "CN", Colo: "HKG", TLS: "TLSv1.3", Warp: "off"},
		AnthropicAPIResult{StatusCode: 403, GeoBlocked: true, Detail: "geo blocked"},
		"1.2.3.4", "",
	)
	rep := Report{Checks: items}
	ScoreReport(&rep)
	if rep.OverallStatus != StatusFail || rep.FailCount < 3 {
		t.Fatalf("expected FAIL with >=3 failures, got %s (%d fails)", rep.OverallStatus, rep.FailCount)
	}
}

func TestTimezoneAndClockSkew(t *testing.T) {
	_, localOff := time.Now().Zone()
	okItems := CheckTimezoneAndClock("Local", localOff, true, time.Now().Add(-2*time.Second))
	for _, it := range okItems {
		if it.Status != StatusPass {
			t.Fatalf("expected PASS for aligned tz/clock, got %s: %s", it.Status, it.Summary)
		}
	}
	badItems := CheckTimezoneAndClock("UTC", localOff+7200, true, time.Now().Add(-120*time.Second))
	if badItems[0].Status != StatusWarn || badItems[1].Status != StatusFail {
		t.Fatalf("unexpected skew statuses: tz=%s clock=%s", badItems[0].Status, badItems[1].Status)
	}
}

func TestScamalyticsAndFakeDualISPASN(t *testing.T) {
	html := `{"score":"5","risk":"low","is_blacklisted_external":false}
<tr><th>Datacenter</th><td><div class="risk stretch yes">Yes</div></td></tr>
<tr><th>Server</th><td><div class="risk yes">Yes</div></td></tr>
<tr><th>Residential Proxy</th><td><div class="risk no">No</div></td></tr>`
	sc := ParseScamalyticsHTML(html)
	if sc.Score != 5 || !sc.IsDatacenter || !sc.IsServer || sc.IsResProxy {
		t.Fatalf("unexpected scam parse: %+v", sc)
	}

	// AS174 Cogent must be caught as FAIL even when ip-api claims hosting=false
	items := evalIPRiskAndClaude(
		IPBundle{PrimaryIP: "38.1.2.3", IPWhoType: "isp", Rows: []IPSourceRow{{Source: "ipinfo.io", ASN: "AS174"}}},
		sc, nil, 0, EDNSResult{}, ClaudeTrace{}, AnthropicAPIResult{}, "38.1.2.3", "", "US",
	)
	if items[0].Status != StatusFail {
		t.Fatalf("expected AS174 fake dual-ISP FAIL, got %s: %s", items[0].Status, items[0].Summary)
	}
	if items[1].Status != StatusWarn {
		t.Fatalf("expected low-score Scamalytics with Datacenter=Yes to WARN, got %s", items[1].Status)
	}

	att := InspectASNs([]IPSourceRow{{Source: "ipinfo.io", ASN: "AS7018"}})
	if att.Severity != StatusPass {
		t.Fatalf("expected AS7018 AT&T to PASS, got %+v", att)
	}
}

func TestNoTUNChromeAndCLIHygiene(t *testing.T) {
	args := BuildChromeLaunchArgs(`C:\Profile`, "127.0.0.1:17890")
	joined := ""
	for _, a := range args {
		joined += a + " "
	}
	for _, want := range []string{
		"--proxy-server=socks5://127.0.0.1:17890",
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	} {
		if !containsStr(joined, want) {
			t.Fatalf("missing chrome hardening flag %q in %q", want, joined)
		}
	}

	httpURL, conv, err := NormalizeCLIHTTPProxy("socks5://127.0.0.1:17890")
	if err != nil || !conv || httpURL != "http://127.0.0.1:17890" {
		t.Fatalf("unexpected CLI proxy norm: url=%s conv=%v err=%v", httpURL, conv, err)
	}

	bad := EvalNoTUNCLIProxyHygiene("full", ProxyInfo{}, 22, "socks5://127.0.0.1:7890", "", "", "", "", "*", "")
	if len(bad) < 3 || bad[0].Status != StatusFail || bad[1].Status != StatusFail || bad[2].Status != StatusWarn {
		t.Fatalf("expected FAIL/FAIL/WARN for wildcard+socks5+no-node-env, got %+v", bad)
	}
	good := EvalNoTUNCLIProxyHygiene("full", ProxyInfo{}, 22, "http://127.0.0.1:17890", "http://127.0.0.1:17890", "", "", "localhost", "localhost", "1")
	if len(good) != 1 || good[0].Status != StatusPass {
		t.Fatalf("expected clean PASS for paired HTTP proxy + NODE_USE_ENV_PROXY=1, got %+v", good)
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
