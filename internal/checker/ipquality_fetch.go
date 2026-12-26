package checker

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type IPBundle struct {
	Rows          []IPSourceRow
	PrimaryIP     string
	PrimaryCC     string
	PrimaryTZ     string
	PrimaryOffset int // seconds from UTC
	HasOffset     bool
	IsHosting     bool
	IsProxy       bool
	IsMobile      bool
	IPWhoType     string
	IPAPIDetail   IPAPIIsDetail
}

func httpGetJSON(client *http.Client, url string, dst any) (int64, error) {
	t0 := time.Now()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "ClaudeEnvCheck/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return time.Since(t0).Milliseconds(), err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	lat := time.Since(t0).Milliseconds()
	if err != nil {
		return lat, err
	}
	if resp.StatusCode != 200 {
		return lat, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return lat, json.Unmarshal(body, dst)
}

func FetchMultiSourceIP(client *http.Client) IPBundle {
	var b IPBundle
	rows := make([]IPSourceRow, 5)
	var wg sync.WaitGroup
	var mu sync.Mutex

	wg.Add(5)
	go func() {
		defer wg.Done()
		var d struct {
			Success     bool   `json:"success"`
			IP          string `json:"ip"`
			Country     string `json:"country"`
			CountryCode string `json:"country_code"`
			City        string `json:"city"`
			Connection  struct {
				ASN  int    `json:"asn"`
				Org  string `json:"org"`
				ISP  string `json:"isp"`
				Type string `json:"type"`
			} `json:"connection"`
			Timezone struct {
				ID     string `json:"id"`
				Offset int    `json:"offset"`
			} `json:"timezone"`
		}
		lat, err := httpGetJSON(client, "https://ipwho.is/", &d)
		r := IPSourceRow{Source: "ipwho.is", LatencyMs: lat}
		if err != nil || !d.Success {
			if err != nil {
				r.Error = err.Error()
			} else {
				r.Error = "query failed"
			}
		} else {
			r.IP, r.CountryCode, r.Country, r.City = d.IP, d.CountryCode, d.Country, d.City
			r.ASN = fmt.Sprintf("AS%d", d.Connection.ASN)
			r.ISP, r.IPType = d.Connection.ISP, d.Connection.Type
			mu.Lock()
			b.PrimaryIP, b.PrimaryCC = d.IP, d.CountryCode
			b.PrimaryTZ, b.PrimaryOffset, b.HasOffset = d.Timezone.ID, d.Timezone.Offset, true
			b.IPWhoType = strings.ToLower(d.Connection.Type)
			mu.Unlock()
		}
		rows[0] = r
	}()

	go func() {
		defer wg.Done()
		var d struct {
			Status      string `json:"status"`
			Country     string `json:"country"`
			CountryCode string `json:"countryCode"`
			City        string `json:"city"`
			Timezone    string `json:"timezone"`
			ISP         string `json:"isp"`
			AS          string `json:"as"`
			Mobile      bool   `json:"mobile"`
			Proxy       bool   `json:"proxy"`
			Hosting     bool   `json:"hosting"`
			Query       string `json:"query"`
		}
		u := "http://ip-api.com/json/?fields=status,country,countryCode,city,timezone,isp,as,mobile,proxy,hosting,query"
		lat, err := httpGetJSON(client, u, &d)
		r := IPSourceRow{Source: "ip-api.com", LatencyMs: lat}
		if err != nil || d.Status != "success" {
			if err != nil {
				r.Error = err.Error()
			} else {
				r.Error = "status=" + d.Status
			}
		} else {
			r.IP, r.CountryCode, r.Country, r.City = d.Query, d.CountryCode, d.Country, d.City
			r.ASN, r.ISP = firstField(d.AS), d.ISP
			r.IPType = classifyIPAPI(d.Hosting, d.Proxy, d.Mobile)
			r.RiskInfo = fmt.Sprintf("hosting=%v proxy=%v mobile=%v", d.Hosting, d.Proxy, d.Mobile)
			mu.Lock()
			b.IsHosting, b.IsProxy, b.IsMobile = d.Hosting, d.Proxy, d.Mobile
			if b.PrimaryIP == "" {
				b.PrimaryIP, b.PrimaryCC, b.PrimaryTZ = d.Query, d.CountryCode, d.Timezone
			}
			mu.Unlock()
		}
		rows[1] = r
	}()

	go func() { defer wg.Done(); rows[2] = fetchIPInfo(client) }()
	go func() {
		defer wg.Done()
		r, det := fetchIPAPIIs(client)
		rows[3] = r
		mu.Lock()
		b.IPAPIDetail = det
		mu.Unlock()
	}()
	go func() { defer wg.Done(); rows[4] = fetchIPSB(client) }()

	wg.Wait()
	b.Rows = rows
	return b
}
