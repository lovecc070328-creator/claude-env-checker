# ClaudeEnvCheck — Claude Pro / Max 独立防封环境体检与免 TUN 隔离工具

[![Release](https://img.shields.io/github/v/release/lovecc070328-creator/claude-env-checker?style=flat-square)](https://github.com/lovecc070328-creator/claude-env-checker/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Go](https://img.shields.io/badge/Go-Zero_Dependency-00ADD8?style=flat-square)](https://go.dev/)

**零依赖、双击即用**的 Claude 网页版与 Claude Code 独立防封环境体检工具（支持 Windows / macOS），专治「刚充完 Claude Pro/Max 就提示账号异常 / 买到假双 ISP 住宅代理 / 公司内网不能开 TUN 导致 DNS & WebRTC 泄漏 / 历史中转站环境变量残留污染」四大高频痛点。

> 💬 **免费排错与交流 QQ 群：`1131676999`**（附上生成的 HTML 体检报告截图进群，免费帮忙排查假双 ISP、ASN 风险与 Claude Code 免 TUN 代理配置问题）

---

## 核心功能

| 模块 | 解决什么痛点 | 核心能力 |
| :--- | :--- | :--- |
| **1. 五源 IP 纯净度交叉体检** | 识别市面上常见**机房假双 ISP** | 并发核验 `ipwho.is` / `ip-api.com` / `ipinfo.io` / `ipapi.is` / `MaxMind ip.sb` + `Scamalytics` 欺诈评分 + `Claude Edge` 官方边缘直连视角，自动拦截高危假双 ISP ASN（如 `AS174` Cogent、`AS979` NetLab Global）、识别原生 IP vs 广播 IP 及公开 DNSBL 黑名单 |
| **2. 公司免 TUN 防泄漏隔离 Chrome** | 办公电脑无法开 TUN、日常浏览器 Cookie/指纹串号 | 一键创建 `%USERPROFILE%\Claude-Isolated-Profile` 独立工作区并注入 `--proxy-server`、`--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`、`--disable-quic`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`（断代理即断网 Fail-Closed，零本地 DNS/WebRTC/QUIC 泄漏） |
| **3. Claude Code Fail-Closed 启动器** | 终端环境变量冲突导致直连裸奔或连错中转 | 一键生成 `claude-safe.cmd` / `~/claude-safe.sh`，启动前自动清除冲突 `no_proxy=*` / `ALL_PROXY`，探活代理并核验出口地区后才放行启动 `claude`；附带 [Mihomo 免 TUN 链式代理模板](templates/mihomo-claude-failclosed.yaml) |
| **4. 历史残留与系统一致性排查** | 中转站旧配置残留、时区/时钟偏差触发风控 | 检测本机系统时区与出口 IP 时区偏移、核验与 Claude 边缘时钟偏差（>60s 标红）；安全备份清理历史 `ANTHROPIC_BASE_URL` / `ANTHROPIC_API_KEY` / `~/.claude`（重命名为 `.bak`，不丢数据） |
| **5. 可视化 HTML 体检报告** | 验收无依据、排错说不清 | 3–6 秒自动输出 0–100 综合评分与明确 `PASS / WARN / FAIL` 结论的离线 HTML 报告 |

---

## 快速开始（零依赖下载即用）

### Windows 用户（推荐）
1. 前往 [**Releases 页面**](https://github.com/lovecc070328-creator/claude-env-checker/releases/latest) 下载 `ClaudeEnvCheck.exe`；
2. 双击直接运行（无需安装 Python / Node / Docker）：
   - 选 **`[3]`** 一键创建独立防泄漏 Chrome 工作区；
   - 选 **`[4]`** 备份清理历史第三方中转残留；
   - 选 **`[1]`**（纯网页版）或 **`[2]`**（含 Claude Code 全栈）执行全面体检并自动弹出 HTML 报告。

```powershell
# 也支持命令行自动化调用
.\ClaudeEnvCheck.exe -run -mode full
.\ClaudeEnvCheck.exe -run -proxy http://127.0.0.1:7897 -json
.\ClaudeEnvCheck.exe -setup-chrome -proxy socks5://127.0.0.1:17890
.\ClaudeEnvCheck.exe -setup-claude-safe -proxy http://127.0.0.1:17890
```

### macOS 用户
从 Releases 下载 `claude-env-check-mac.sh`：
```bash
chmod +x claude-env-check-mac.sh
./claude-env-check-mac.sh --setup-chrome   # 创建独立 Chrome 与桌面启动器
./claude-env-check-mac.sh                  # 一键环境体检
./claude-env-check-mac.sh --ipquality      # 桥接调用 xykt/IPQuality
```

---

## 从源码编译

```powershell
go test -v ./...
go build -trimpath -ldflags="-s -w" -o dist/ClaudeEnvCheck.exe ./cmd/claude-env-check
```

---

## 社区交流与配套资源

- **技术交流 / 体检报告免费诊断 QQ 群**：**`1131676999`**
- **开源反馈**：欢迎提交 [Issue](https://github.com/lovecc070328-creator/claude-env-checker/issues) 补充新的假双 ISP ASN 黑名单或系统兼容建议
- **相关配套服务**：如需独享原生住宅 ISP、1 对 1 远程纯净环境搭建、透明质保 AI 订阅或原生 Anthropic 协议 API，可参考 [OpenGate 数字工具站](https://shop.opengate.stream/) 与 [OpenGate API 中转站](https://opengate.stream/)

## License

[MIT License](LICENSE)

