package checker

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

func firstField(s string) string {
	f := strings.Fields(s)
	if len(f) > 0 {
		return f[0]
	}
	return s
}

func classifyIPAPI(hosting, proxy, mobile bool) string {
	if proxy {
		return "proxy/vpn"
	}
	if hosting {
		return "hosting/idc"
	}
	if mobile {
		return "mobile"
	}
	return "isp/residential"
}

func fetchIPInfo(client *http.Client) IPSourceRow {
	var d struct {
		IP, City, Region, Country, Org string
	}
	lat, err := httpGetJSON(client, "https://ipinfo.io/json", &d)
	r := IPSourceRow{Source: "ipinfo.io", LatencyMs: lat}
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.IP, r.CountryCode, r.Country, r.City = d.IP, d.Country, d.Country, d.City
	r.ASN = firstField(d.Org)
	r.ISP = strings.TrimSpace(strings.TrimPrefix(d.Org, r.ASN))
	return r
}

type IPAPIIsDetail struct {
	ASNType      string
	CompanyType  string
	AbuserScore  string
	IsDatacenter bool
	IsProxy      bool
	IsVPN        bool
	IsAbuser     bool
	HasRichData  bool
}

func fetchIPAPIIs(client *http.Client) (IPSourceRow, IPAPIIsDetail) {
	u := "https://api.ipapi.is/"
	if key := strings.TrimSpace(os.Getenv("IPAPI_IS_KEY")); key != "" {
		u += "?key=" + key
	}
	var raw map[string]json.RawMessage
	lat, err := httpGetJSON(client, u, &raw)
	r := IPSourceRow{Source: "ipapi.is", LatencyMs: lat}
	var det IPAPIIsDetail
	if err != nil {
		r.Error = err.Error()
		return r, det
	}
	r.IP = jsonStringField(raw["ip"])
	if b, ok := jsonBoolField(raw["is_bogon"]); ok && b {
		r.RiskInfo = "bogon=true"
	}
	// Rich schema (paid/keyed or full endpoint) vs flat free-tier schema
	if locObj := raw["location"]; len(locObj) > 0 && locObj[0] == '{' {
		var loc struct {
			Country     string `json:"country"`
			CountryCode string `json:"country_code"`
			City        string `json:"city"`
		}
		if json.Unmarshal(locObj, &loc) == nil {
			r.Country, r.CountryCode, r.City = loc.Country, loc.CountryCode, loc.City
		}
	} else {
		r.Country, r.City = jsonStringField(raw["country"]), jsonStringField(raw["city"])
		r.CountryCode = countryNameToCode(r.Country)
	}
	if asnObj := raw["asn"]; len(asnObj) > 0 && asnObj[0] == '{' {
		var a struct {
			ASN  int    `json:"asn"`
			Org  string `json:"org"`
			Type string `json:"type"`
		}
		if json.Unmarshal(asnObj, &a) == nil {
			if a.ASN > 0 {
				r.ASN = fmt.Sprintf("AS%d", a.ASN)
			}
			det.ASNType = strings.ToLower(a.Type)
			det.HasRichData = true
		}
	} else {
		r.ASN = firstField(jsonStringField(raw["asn"]))
	}
	if compObj := raw["company"]; len(compObj) > 0 && compObj[0] == '{' {
		var c struct {
			Name        string `json:"name"`
			Type        string `json:"type"`
			AbuserScore string `json:"abuser_score"`
		}
		if json.Unmarshal(compObj, &c) == nil {
			r.ISP = c.Name
			det.CompanyType = strings.ToLower(c.Type)
			det.AbuserScore = c.AbuserScore
			det.HasRichData = true
		}
	} else {
		r.ISP = jsonStringField(raw["company"])
	}
	if v, ok := jsonBoolField(raw["is_datacenter"]); ok {
		det.IsDatacenter, det.HasRichData = v, true
	}
	if v, ok := jsonBoolField(raw["is_proxy"]); ok {
		det.IsProxy, det.HasRichData = v, true
	}
	if v, ok := jsonBoolField(raw["is_vpn"]); ok {
		det.IsVPN, det.HasRichData = v, true
	}
	if v, ok := jsonBoolField(raw["is_abuser"]); ok {
		det.IsAbuser, det.HasRichData = v, true
	}
	if det.HasRichData {
		r.IPType = strings.Trim(det.ASNType+"/"+det.CompanyType, "/")
		r.RiskInfo = fmt.Sprintf("dc=%v proxy=%v vpn=%v abuser=%v(%s)",
			det.IsDatacenter, det.IsProxy, det.IsVPN, det.IsAbuser, nonEmpty(det.AbuserScore, "-"))
	}
	return r, det
}

func jsonStringField(raw json.RawMessage) string {
	var s string
	if len(raw) > 0 && json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

func jsonBoolField(raw json.RawMessage) (bool, bool) {
	var b bool
	if len(raw) > 0 && json.Unmarshal(raw, &b) == nil {
		return b, true
	}
	return false, false
}

func fetchIPSB(client *http.Client) IPSourceRow {
	var d struct {
		IP          string `json:"ip"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		ISP         string `json:"isp"`
		Org         string `json:"organization"`
		ASN         int    `json:"asn"`
	}
	lat, err := httpGetJSON(client, "https://api.ip.sb/geoip", &d)
	r := IPSourceRow{Source: "MaxMind(ip.sb)", LatencyMs: lat}
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.IP, r.CountryCode, r.Country = d.IP, d.CountryCode, d.Country
	r.ASN, r.ISP = fmt.Sprintf("AS%d", d.ASN), d.ISP
	return r
}

func countryNameToCode(name string) string {
	m := map[string]string{
		"united states": "US", "japan": "JP", "singapore": "SG",
		"united kingdom": "GB", "canada": "CA", "australia": "AU",
		"germany": "DE", "netherlands": "NL", "taiwan": "TW",
		"south korea": "KR", "china": "CN", "hong kong": "HK",
		"macao": "MO", "russia": "RU", "france": "FR", "bulgaria": "BG",
	}
	if c, ok := m[strings.ToLower(strings.TrimSpace(name))]; ok {
		return c
	}
	if len(name) == 2 {
		return strings.ToUpper(name)
	}
	return ""
}

type ScamResult struct {
	Score         int
	Risk          string
	Blacklisted   bool
	IsDatacenter  bool
	IsServer      bool
	IsVPN         bool
	IsPublicProxy bool
	IsTor         bool
	IsResProxy    bool
	LatencyMs     int64
	Error         string
}

var (
	reScamScore      = regexp.MustCompile(`"score"\s*:\s*"?(\d+)"?`)
	reScamRisk       = regexp.MustCompile(`"risk"\s*:\s*"([^"]+)"`)
	reScamBL         = regexp.MustCompile(`"is_blacklisted_external"\s*:\s*(true|false)`)
	reScamDatacenter = regexp.MustCompile(`(?is)<th>\s*Datacenter\s*</th>\s*<td>\s*<div[^>]*>\s*Yes\s*</div>`)
	reScamServer     = regexp.MustCompile(`(?is)<th>\s*Server\s*</th>\s*<td>\s*<div[^>]*>\s*Yes\s*</div>`)
	reScamVPN        = regexp.MustCompile(`(?is)<th>\s*Anonymizing VPN\s*</th>\s*<td>\s*<div[^>]*>\s*Yes\s*</div>`)
	reScamPubProxy   = regexp.MustCompile(`(?is)<th>\s*Public Proxy\s*</th>\s*<td>\s*<div[^>]*>\s*Yes\s*</div>`)
	reScamTor        = regexp.MustCompile(`(?is)<th>\s*Tor Exit Node\s*</th>\s*<td>\s*<div[^>]*>\s*Yes\s*</div>`)
	reScamResProxy   = regexp.MustCompile(`(?is)<th>\s*Residential Proxy\s*</th>\s*<td>\s*<div[^>]*>\s*Yes\s*</div>`)
)

func ParseScamalyticsHTML(body string) ScamResult {
	res := ScamResult{Score: -1}
	if m := reScamScore.FindStringSubmatch(body); len(m) == 2 {
		if v, e := strconv.Atoi(m[1]); e == nil {
			res.Score = v
		}
	}
	if m := reScamRisk.FindStringSubmatch(body); len(m) == 2 {
		res.Risk = m[1]
	}
	if m := reScamBL.FindStringSubmatch(body); len(m) == 2 {
		res.Blacklisted = m[1] == "true"
	}
	res.IsDatacenter = reScamDatacenter.MatchString(body)
	res.IsServer = reScamServer.MatchString(body)
	res.IsVPN = reScamVPN.MatchString(body)
	res.IsPublicProxy = reScamPubProxy.MatchString(body)
	res.IsTor = reScamTor.MatchString(body)
	res.IsResProxy = reScamResProxy.MatchString(body)
	if res.Score < 0 {
		res.Error = "parse unavailable"
	}
	return res
}

func FetchScamalytics(client *http.Client, ip string) ScamResult {
	res := ScamResult{Score: -1}
	if ip == "" {
		res.Error = "no ip"
		return res
	}
	t0 := time.Now()
	req, err := http.NewRequest("GET", "https://scamalytics.com/ip/"+ip, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	resp, err := client.Do(req)
	res.LatencyMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	parsed := ParseScamalyticsHTML(string(bodyBytes))
	parsed.LatencyMs = res.LatencyMs
	return parsed
}

func CheckDNSBL(ip string) (hits []string, checked int) {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return nil, 0
	}
	p := parsed.To4()
	rev := fmt.Sprintf("%d.%d.%d.%d", p[3], p[2], p[1], p[0])
	zones := []string{"bl.spamcop.net", "b.barracudacentral.org", "cbl.abuseat.org"}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, z := range zones {
		wg.Add(1)
		go func(zone string) {
			defer wg.Done()
			addrs, err := net.LookupHost(rev + "." + zone)
			mu.Lock()
			checked++
			if err == nil {
				for _, a := range addrs {
					if strings.HasPrefix(a, "127.0.0.") && a != "127.0.0.1" {
						hits = append(hits, zone+"("+a+")")
						break
					}
				}
			}
			mu.Unlock()
		}(z)
	}
	wg.Wait()
	return hits, checked
}
