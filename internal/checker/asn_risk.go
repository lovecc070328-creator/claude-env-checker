package checker

import "strings"

type ASNRisk struct {
	ASN       string
	Label     string
	Severity  Status // StatusFail for notorious fake-ISP traps, StatusWarn for hosting, StatusPass for real broadband
	Note      string
}

var fakeDualISPASNs = map[string]string{
	"AS174": "Cogent Communications（知名假双 ISP 商业段，ipapi/Scamalytics 标机房，Claude Code 高封号率）",
	"AS979": "NetLab Global（丽萨等常见红标机房段，非真家宽）",
}

var cloudHostingASNs = map[string]string{
	"AS9009":   "M247（高频商业 VPN/机房段）",
	"AS14061":  "DigitalOcean（数据中心）",
	"AS20473":  "Vultr / Constant（数据中心）",
	"AS16509":  "Amazon AWS（数据中心）",
	"AS14618":  "Amazon AWS（数据中心）",
	"AS15169":  "Google Cloud（数据中心）",
	"AS396982": "Google Cloud（数据中心）",
	"AS8075":   "Microsoft Azure（数据中心）",
	"AS24940":  "Hetzner（数据中心）",
	"AS16276":  "OVHcloud（数据中心）",
	"AS63949":  "Akamai / Linode（数据中心）",
}

var trustedBroadbandASNs = map[string]string{
	"AS7018":  "AT&T（美国本土真宽带）",
	"AS7922":  "Comcast / Xfinity（美国本土真宽带）",
	"AS701":   "Verizon（美国本土真宽带）",
	"AS22394": "Verizon Wireless（美国本土运营商）",
	"AS20115": "Charter / Spectrum（美国本土真宽带）",
	"AS11427": "Spectrum（美国本土真宽带）",
	"AS22773": "Cox Communications（美国本土真宽带）",
	"AS21928": "T-Mobile US（美国本土运营商）",
	"AS5650":  "Frontier（美国本土真宽带）",
	"AS4713":  "NTT（日本本土真宽带）",
	"AS17676": "SoftBank（日本本土运营商）",
	"AS2516":  "KDDI（日本本土运营商）",
	"AS2856":  "BT（英国本土真宽带）",
	"AS5089":  "Virgin Media（英国本土真宽带）",
	"AS577":   "Bell Canada（加拿大本土真宽带）",
	"AS812":   "Rogers（加拿大本土真宽带）",
}

func NormalizeASN(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(firstField(raw)))
	if s == "" || s == "AS0" {
		return ""
	}
	if !strings.HasPrefix(s, "AS") {
		return "AS" + s
	}
	return s
}

func InspectASNs(rows []IPSourceRow) ASNRisk {
	var primary string
	for _, r := range rows {
		if r.Error != "" {
			continue
		}
		asn := NormalizeASN(r.ASN)
		if asn == "" {
			continue
		}
		if primary == "" {
			primary = asn
		}
		if desc, ok := fakeDualISPASNs[asn]; ok {
			return ASNRisk{ASN: asn, Label: desc, Severity: StatusFail, Note: "假双 ISP 高危 ASN"}
		}
		if desc, ok := cloudHostingASNs[asn]; ok {
			return ASNRisk{ASN: asn, Label: desc, Severity: StatusWarn, Note: "主流公有云/机房 ASN"}
		}
		if desc, ok := trustedBroadbandASNs[asn]; ok {
			return ASNRisk{ASN: asn, Label: desc, Severity: StatusPass, Note: "本土真宽带/运营商 ASN"}
		}
	}
	return ASNRisk{ASN: primary, Severity: StatusInfo}
}
