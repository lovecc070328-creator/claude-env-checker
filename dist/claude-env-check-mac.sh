#!/usr/bin/env bash
# OpenGate Claude 独立环境一键验收与隔离脚本 (macOS 版)
set -u

GREEN="\033[32m"; YELLOW="\033[33m"; RED="\033[31m"; CYAN="\033[36m"; RESET="\033[0m"; BOLD="\033[1m"
FAILS=0; WARNS=0

pass() { printf "  ${GREEN}[PASS]${RESET} %-24s %s\n" "$1" "$2"; }
warn() { printf "  ${YELLOW}[WARN]${RESET} %-24s %s\n" "$1" "$2"; WARNS=$((WARNS+1)); }
fail() { printf "  ${RED}[FAIL]${RESET} %-24s %s\n" "$1" "$2"; FAILS=$((FAILS+1)); }

create_isolated_chrome() {
  local prof="$HOME/Claude-Isolated-Profile"
  local chrome="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
  mkdir -p "$prof"
  if [[ ! -x "$chrome" ]]; then
    echo -e "${RED}未找到 Google Chrome，请先安装 Chrome。${RESET}"; return 1
  fi
  cat > "$HOME/Desktop/打开Claude独立纯净环境.command" <<EOF
#!/usr/bin/env bash
nohup "$chrome" --user-data-dir="$prof" --no-first-run --no-default-browser-check "https://claude.ai" >/dev/null 2>&1 &
EOF
  chmod +x "$HOME/Desktop/打开Claude独立纯净环境.command"
  echo -e "${GREEN}已创建独立目录: $prof${RESET}"
  echo -e "${GREEN}已生成桌面快捷启动器: ~/Desktop/打开Claude独立纯净环境.command${RESET}"
}

run_checks() {
  echo -e "\n${CYAN}${BOLD}=== OpenGate Claude 独立环境 macOS 一键验收 ===${RESET}"
  local trace loc ip colo warp
  trace=$(curl -fsS --max-time 8 "https://claude.ai/cdn-cgi/trace" 2>/dev/null || true)
  loc=$(echo "$trace" | awk -F= '/^loc=/{print $2}')
  ip=$(echo "$trace" | awk -F= '/^ip=/{print $2}')
  colo=$(echo "$trace" | awk -F= '/^colo=/{print $2}')
  warp=$(echo "$trace" | awk -F= '/^warp=/{print $2}')

  if [[ -z "$loc" ]]; then
    fail "Claude.ai 边缘连通" "无法连通 claude.ai/cdn-cgi/trace"
  elif [[ "$loc" =~ ^(CN|HK|MO|RU|BY|IR|KP|SY|CU|VE)$ ]]; then
    fail "Anthropic 支持地区" "不支持地区 loc=$loc (IP=$ip)"
  else
    pass "Anthropic 支持地区" "受支持 loc=$loc | 节点=$colo | IP=$ip | WARP=$warp"
  fi

  local ipapi hosting proxy
  ipapi=$(curl -fsS --max-time 8 "http://ip-api.com/json/?fields=status,countryCode,isp,proxy,hosting,query" 2>/dev/null || true)
  hosting=$(echo "$ipapi" | grep -o '"hosting":[a-z]*' | cut -d: -f2)
  proxy=$(echo "$ipapi" | grep -o '"proxy":[a-z]*' | cut -d: -f2)
  if [[ "$proxy" == "true" ]]; then
    fail "IP 属性类型" "ip-api 标记为 proxy/vpn"
  elif [[ "$hosting" == "true" ]]; then
    warn "IP 属性类型" "机房/数据中心 IP (hosting=true)"
  elif [[ -n "$ipapi" ]]; then
    pass "IP 属性类型" "住宅/ISP 正常 (hosting=false, proxy=false)"
  else
    warn "IP 属性类型" "ip-api 查询超时"
  fi

  local edns
  edns=$(curl -fsS --max-time 8 "https://edns.ip-api.com/json" 2>/dev/null || true)
  if echo "$edns" | grep -qiE "China|Hong Kong|Macao"; then
    fail "DNS 泄漏检测" "检测到境内 DNS 出口: $edns"
  elif [[ -n "$edns" ]]; then
    pass "DNS 泄漏检测" "未见境内 DNS 泄漏"
  else
    warn "DNS 泄漏检测" "EDNS 查询超时"
  fi

  local api_code
  api_code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 8 "https://api.anthropic.com/v1/models" || echo "000")
  if [[ "$api_code" == "401" ]]; then
    pass "Anthropic API 网关" "直达正常 (HTTP 401 鉴权响应)"
  elif [[ "$api_code" == "403" || "$api_code" == "451" ]]; then
    fail "Anthropic API 网关" "遭到地区或风控拦截 (HTTP $api_code)"
  else
    fail "Anthropic API 网关" "连接异常 (HTTP $api_code)"
  fi

  local conflicts=()
  for v in ANTHROPIC_BASE_URL ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN; do
    [[ -n "${!v:-}" ]] && conflicts+=("$v")
  done
  if (( ${#conflicts[@]} > 0 )); then
    fail "旧中转环境变量残留" "检出: ${conflicts[*]}"
  else
    pass "旧中转环境变量残留" "无残留变量"
  fi

  if [[ -d "$HOME/Claude-Isolated-Profile" ]]; then
    pass "独立浏览器 Profile" "已创建 ~/Claude-Isolated-Profile"
  else
    warn "独立浏览器 Profile" "尚未创建（可运行: $0 --setup-chrome）"
  fi

  echo ""
  if (( FAILS > 0 )); then
    echo -e "${RED}${BOLD}>>> 综合结论: 暂未通过 (FAIL=${FAILS}, WARN=${WARNS}) <<<${RESET}"
    return 2
  elif (( WARNS > 0 )); then
    echo -e "${YELLOW}${BOLD}>>> 综合结论: 基本通过·建议优化 (WARN=${WARNS}) <<<${RESET}"
  else
    echo -e "${GREEN}${BOLD}>>> 综合结论: 验收通过 (PASS) <<<${RESET}"
  fi
}

case "${1:-}" in
  --setup-chrome) create_isolated_chrome ;;
  --ipquality) bash <(curl -sL IP.Check.Place) ;;
  *) run_checks ;;
esac
