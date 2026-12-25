# PingTool Pro v2.0

<p align="center">
  <strong>轻量、现代、单文件开箱即用的 Windows 网络连通性诊断与内网排查工作台</strong><br/>
  纯 Go + 原生 Win32 / GDI+ 抗锯齿自绘 · 零外部运行库 · 兼容 Windows 10 / 11 及 Windows Server（无需 WebView2）
</p>

<p align="center">
  <a href="https://github.com/yangf707/pingtool/releases/latest"><strong>下载最新版 pingtool.exe（Releases）</strong></a> ·
  <a href="#核心功能">核心功能</a> ·
  <a href="#界面预览">界面预览</a> ·
  <a href="#快速上手">快速上手</a> ·
  <a href="#从源码构建">从源码构建</a> ·
  <a href="#安全加固">安全加固</a>
</p>

---

## 产品简介

**PingTool Pro** 是一款面向网络运维、系统管理员与开发排查场景的 Windows 桌面诊断工具。相较于传统命令行 `ping` 或早期简陋界面工具，PingTool Pro 在保持**单个独立 `.exe`、双击即用、无需管理员权限**的前提下，将多协议批量探测、实时延迟可视化、DNS 对比防劫持排查、内网设备辅助识别、路由追踪与 TCP 全端口扫描整合进统一的浅色极简 Fluent / Linear 风格工作台。

### 为什么选择 PingTool Pro？

- **单文件零依赖**：纯 Go 编写，通过原生 `GDI+`、`iphlpapi.dll`、`dwmapi.dll` 实现界面渲染与网络探测，无 WebView2 / Electron / .NET 运行时依赖，可直接拷入内网跳板机或 Windows Server 运行。
- **高分辨率清晰渲染**：全自绘圆角卡片、抗锯齿折线图、热力格与状态胶囊，基于 ClearType 与 DPI 自适应缩放（支持 100% / 125% / 150% 等高分屏）。
- **一站式排障闭环**：发现设备（内网识别）→ 多协议持续拨测（ICMP / TCP / HTTP）→ 解析比对（DNS 专项检测）→ 路径定位（Traceroute）→ 服务摸排（端口扫描）→ 报告归档（HTML / CSV / 日志）。

---

## 界面预览

### 主工作台：多协议批量探测 + 实时详情仪表盘
支持 ICMP、TCPing、HTTP(S) 同屏并发测试，顶部 KPI 卡片实时汇总连通率、平均延迟、P95 与丢包率；左侧提供状态/协议分段筛选与趋势微图，右侧展示探测热力格、延迟折线图、延迟分布直方图与最近明细。

![PingTool Pro 主工作台](docs/images/main.png)

### DNS 专项检测：多服务器对比 / 防劫持排查
内置国内主流与国际公共 DNS 预设，并自动读取本机系统 DNS；并发展示 RTT、TTL、UDP/TCP 传输方式与 CNAME 链，自动标记与多数派结果不一致的解析记录。

![DNS 专项检测](docs/images/dns.png)

### 内网设备辅助识别：ARP / MAC 厂商 / NetBIOS / PTR
自动填入本机私有 IPv4 网段，结合 ICMP、原生 `SendARP`（可发现禁 Ping 同网段设备）、NetBIOS 主机名、PTR 反查与常用端口特征，借助离线 OUI 厂商库快速区分路由器、交换机、监控/NVR、NAS、打印机与终端主机。

![内网设备辅助识别](docs/images/lan.png)

### 快速 TCP 端口扫描器（支持全端口 1–65535）
固定并发工作池扫描，支持常用运维/Web/数据库/远程管理/中间件快捷端口以及 `all` / `*` / `1-65535` 全端口扫描，可选轻量 Banner 探测并将开放端口一键导入主列表。

![快速 TCP 端口扫描器](docs/images/portscan.png)

### 告警与高级设置
支持连续失败次数、丢包率阈值、告警冷却时间、可选提示音及内网自签 HTTPS 证书忽略选项，集中查看实时故障/告警/恢复事件流。

![告警与高级设置](docs/images/alerts.png)

---

## 核心功能

| 模块 | 主要能力 |
| --- | --- |
| **多协议批量探测** | 同时支持 `ICMP`（IPv4/IPv6）、`TCP`（`host:port` / `tcp://`）、`HTTP/HTTPS`（`http://`、`https://`，TLS 1.2+，统计状态码与 TLS 握手耗时）；支持自定义包大小（8–65500B） |
| **灵活目标输入** | 支持域名、IP、CIDR 网段（如 `192.168.1.0/24`）、IP 段（如 `192.168.1.1-20:22`）、行尾 `# 备注`、文件导入（上限 5 MB）、一键展开校验与去重 |
| **测试控制** | 支持**按包数 / 按时长 / 持续测试**三种模式，运行中支持**暂停 / 继续 / 停止**、**单独重测**与**一键重测失败项** |
| **指标与可视化** | 实时统计最小/平均/最大延迟、**RFC 风格抖动（Jitter）**、**P95 / P99 分位延迟**、**最大连续丢包**、TTL / HTTP 状态码；内嵌 Sparkline、28 格热力图、延迟曲线与直方图 |
| **筛选、排序与检索** | 实时关键字过滤（目标/备注/解析 IP）、状态分类（全部/正常/高延迟/丢包/不通/等待）、协议分类（ICMP/TCP/HTTP）及列排序 |
| **DNS 专项检测** | 纯 Go RFC 1035 直连探测（UDP 优先，遇 `TC=1` 自动切换 TCP），支持 `A` / `AAAA` / `CNAME` / `MX` / `TXT` / `NS` / `PTR`；IP 目标自动切换 `PTR`；一致性判定、一键导入解析 IP、复制 TSV、导出 CSV |
| **内网设备辅助识别** | 自动识别活跃私有 IPv4 网段（大于 `/24` 默认收窄为 `/24` 防误扫）；可选 `ICMP` / `ARP(SendARP)` / `NetBIOS(UDP 137)` / `PTR` / 常用端口特征；内置离线 OUI 厂商库与设备类型推测；右键导入主列表（附 `# 设备类型 · 厂商 · 主机名` 备注）、追踪、扫端口、复制 IP/MAC、打开 HTTP |
| **路由追踪 (Traceroute)** | 基于原生 Windows ICMP API 逐跳追踪（无需管理员权限），支持最大跳数、超时设置、PTR 反查、延迟条展示与报告复制 |
| **TCP 端口扫描器** | 支持单端口、区间（`8000-8090`）及全端口（`1-65535` / `all` / `*` / `全部` / `全端口`）；固定并发池低内存运行、进度条与 ETA 预计剩余时间、Banner 预览、仅看开放筛选与一键导入 |
| **预设与持久化** | 支持目标分组预设的创建、编辑、覆盖、删除与快捷切换；配置自动原子保存至 `%APPDATA%\PingToolPro\config.json` |
| **告警与报告导出** | 支持故障/高延迟/丢包告警与恢复事件记录、可选提示音；支持导出**自包含离线 HTML 可视化报告**、**Excel 友好 UTF-8 BOM CSV**、**详细文本日志 `.txt`** 以及 **TSV 剪贴板复制** |

---

## 快速上手

### 1. 下载运行
前往 [Releases 页面](https://github.com/yangf707/pingtool/releases/latest) 下载 `pingtool.exe`，可使用附带的 `SHA256SUMS.txt` 校验文件完整性后直接双击运行：

```powershell
Get-FileHash .\pingtool.exe -Algorithm SHA256
```

> **运行环境**：Windows 10 / 11（x64）或 Windows Server 2016 及以上版本，**无需安装额外运行库，常规功能无需管理员权限**。

### 2. 目标输入格式示例

```text
# ICMP 检测（IP / 域名 / IPv6 / 行尾备注）
8.8.8.8 # Google DNS
www.baidu.com # 百度 ICMP
[::1] # IPv6 回环

# TCPing 检测（支持指定端口）
www.baidu.com:443 # TLS 端口
tcp://192.168.1.1:22 # SSH 端口

# HTTP(S) 健康检测
https://www.baidu.com # 状态码与 TLS 握手检测

# 网段与 IP 段自动展开（支持附带 :端口）
192.168.1.0/28 # 展开主机地址
192.168.1.1-10:80 # 批量检测段内 Web 端口
```

### 3. 常用快捷键与右键操作

- `Ctrl + Enter`：开始测试
- `Ctrl + F`：聚焦搜索过滤框
- `Ctrl + E`：导出 HTML 可视化报告
- `Esc`：停止当前测试
- **主表双击行**：直接对该目标发起路由追踪
- **主表右键菜单**：单独重测、DNS 专项检测、路由追踪、快速端口扫描、复制目标/IP、浏览器打开、调用系统 `ping.exe -t`、移除目标

### 4. 端口扫描输入示例

- 常用组合：`22,80,443,3306,6379,8080-8090`
- 全端口扫描：`1-65535`、`all`、`*`、`全部` 或 `全端口`（建议内网环境下将并发调至 `300–600`、超时设为 `200–400ms`）

---

## 安全加固

工具在设计与审计过程中实施了多项安全防护：

- **防命令注入**：所有主机名/域名经过 `ValidateHost` 白名单校验（拒绝空格、控制字符、前导连字符与元字符）；调用系统 `ping.exe -t` 时直接拉起可执行文件，完全绕过 `cmd.exe`。
- **安全外链打开**：`ShellExecuteW` 严格限制仅允许 `http://` / `https://` 链接与本地 `.html` / `.htm` 报告文件。
- **防 CSV / TSV 公式注入（CWE-1236）**：所有 CSV 导出（主结果、DNS、内网设备）及 TSV 复制均对前导 `=`、`+`、`-`、`@` 等字符执行转义，并去除制表符/换行符。
- **凭据脱敏与 HTML 安全**：HTTP URL 中的账号密码在告警事件、日志、CSV 与 HTML 报告中均经 `url.Redacted()` 脱敏；HTML 报告内置严格 `Content-Security-Policy` 并对动态字段执行 HTML 转义。
- **协议与解析边界防护**：HTTPS 探测强制 TLS 1.2+，阻止重定向至非 HTTP/HTTPS 协议；DNS 报文解析内置事务 ID 校验、长度边界检查与 16 跳压缩指针防死循环保护；Banner 抓取过滤 CRLF 与非可打印字符。
- **配置文件与并发安全**：配置采用 1 MB 读取上限、参数范围钳制及临时文件 `Rename` 原子写入；目标文件导入限制 5 MB；窗口关闭与后台协程之间采用 `atomic.Bool` 保护，退出时清理 Win32 子类钩子并释放 GDI+ 资源。

---

## 项目结构

```text
src/
├── app.go                       # 主窗口布局、测试调度、菜单、快捷键与导出流程
├── dialogs.go                   # 路由追踪、TCP 端口扫描、预设管理、告警设置窗口
├── dialogs_tools.go             # DNS 专项检测、内网设备辅助识别窗口
├── widgets.go                   # 自绘顶栏、KPI 卡片、ModernButton、筛选条、虚拟表格
├── widgets_detail.go            # 右侧详情仪表盘（热力格、折线图、直方图、明细）
├── app.ico / app.manifest / rsrc.syso
├── go.mod / go.sum
└── internal/
    ├── config/                  # 配置原子读写、参数钳制、预设管理及单元测试
    ├── gdi/                     # 纯 Go GDI+ 封装（DispCallFunc、ClearType）、DWM 与系统调用
    ├── pinger/                  # ICMP/ICMPv6、TCP、HTTP、Traceroute、端口扫描、DNS、OUI、内网识别及测试
    ├── report/                  # HTML 报告、CSV（主结果/DNS/内网）、TSV 与日志导出及安全测试
    └── theme/                   # 浅色极简 Fluent / Linear 设计令牌
docs/images/                     # README 展示截图
```

---

## 从源码构建

需要 **Windows** 环境与 **Go 1.27+**（本工具依赖 Windows 原生 API 与 `lxn/walk`，无需 CGO / gcc）：

```powershell
# 静态检查与单元测试
go -C src vet ./...
go -C src test -count=1 -v ./...

# 编译无控制台单文件可执行程序
go -C src build -ldflags="-s -w -H=windowsgui" -o "..\pingtool.exe" .
```

### 主要依赖

- [github.com/lxn/walk](https://github.com/lxn/walk)（Windows 原生窗体布局框架）
- [github.com/lxn/win](https://github.com/lxn/win)（Win32 API 绑定）
- `golang.org/x/sys`

---

## 常见问题

- **为什么运行内网识别时部分设备没有 MAC 地址？**
  `SendARP` 仅对**同二层局域网的 IPv4 设备**有效；跨路由器网段或回环地址（`127.0.0.1`）无法获取 ARP MAC，但仍可通过 ICMP、PTR 与常用端口特征进行识别。
- **为什么配置文件保存在 `%APPDATA%\PingToolPro\config.json`？**
  确保工具放在只读目录或桌面时也能安全持久化参数与分组预设，不影响程序目录整洁。
- **杀毒软件误报怎么办？**
  Go 编译的 Windows GUI 单文件工具且包含 ICMP / TCP 扫描逻辑时，偶有误报。你可以直接查看源码并通过上方命令自行编译验证，或比对 Release 页面公布的 `SHA256SUMS.txt`。

---

## 免责声明

请仅在你拥有合法权限的网络环境与主机上使用端口扫描与内网设备发现功能。
