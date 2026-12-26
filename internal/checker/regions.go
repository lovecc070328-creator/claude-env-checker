package checker

import "strings"

// UnsupportedRegions lists ISO-3166 alpha-2 codes explicitly outside Anthropic supported regions.
var UnsupportedRegions = map[string]string{
	"CN": "中国大陆",
	"HK": "中国香港",
	"MO": "中国澳门",
	"RU": "俄罗斯",
	"BY": "白俄罗斯",
	"IR": "伊朗",
	"KP": "朝鲜",
	"SY": "叙利亚",
	"CU": "古巴",
	"VE": "委内瑞拉",
	"AF": "阿富汗",
	"MM": "缅甸",
	"SD": "苏丹",
	"SS": "南苏丹",
	"YE": "也门",
	"LY": "利比亚",
	"SO": "索马里",
}

// Tier1Recommended lists top stability regions for Claude accounts.
var Tier1Recommended = map[string]string{
	"US": "美国",
	"JP": "日本",
	"SG": "新加坡",
	"GB": "英国",
	"CA": "加拿大",
	"AU": "澳大利亚",
	"DE": "德国",
	"NL": "荷兰",
	"TW": "中国台湾",
	"KR": "韩国",
}

func IsUnsupportedRegion(code string) (bool, string) {
	c := strings.ToUpper(strings.TrimSpace(code))
	if c == "" {
		return false, ""
	}
	name, ok := UnsupportedRegions[c]
	return ok, name
}

func IsTier1Region(code string) (bool, string) {
	c := strings.ToUpper(strings.TrimSpace(code))
	name, ok := Tier1Recommended[c]
	return ok, name
}
