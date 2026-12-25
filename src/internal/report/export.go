package report

import (
	"encoding/csv"
	"fmt"
	"html"
	"math"
	"net/url"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"pingtool/internal/pinger"
)

// csvSafe 防范 CSV/Excel 公式注入（CWE-1236）：将危险前导字符加上单引号转义。
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func tsvSafe(s string) string {
	s = strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(s)
	return csvSafe(s)
}

func redactURL(raw string) string {
	if raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Redacted()
}

func safeDisplayLabel(t pinger.Target) string {
	if t.Kind == pinger.KindHTTP && t.URL != "" {
		return redactURL(t.URL)
	}
	return t.Label()
}

func StateText(st pinger.TargetStatus, highMs float64) string {
	switch st.Status {
	case pinger.StatusWaiting:
		return "等待中"
	case pinger.StatusTesting:
		if st.Sent > 0 && st.Recv == 0 {
			return "不通(测)"
		}
		if st.Sent > 0 && st.Loss() > 0 {
			return "丢包(测)"
		}
		if highMs > 0 && st.Recv > 0 && st.Last > highMs {
			return "高延迟"
		}
		return "测试中"
	case pinger.StatusError:
		return "不通"
	case pinger.StatusDone:
		if st.Sent > 0 && st.Recv == 0 {
			return "不通"
		}
		if st.Loss() > 0 {
			return "丢包"
		}
		if highMs > 0 && st.Recv > 0 && st.Last > highMs {
			return "高延迟"
		}
		return "正常"
	}
	return "等待中"
}

func ModeText(cfg pinger.Config) string {
	switch cfg.Mode {
	case pinger.ModeDuration:
		return fmt.Sprintf("按时长 %s", FormatDuration(cfg.Duration))
	case pinger.ModeContinuous:
		return "持续测试"
	default:
		return fmt.Sprintf("按包数 %d", cfg.Count)
	}
}

func FormatDuration(d time.Duration) string {
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	return d.Round(time.Millisecond).String()
}

// WriteCSV 导出带 UTF-8 BOM 的 CSV（确保中文 Excel 直接打开不乱码）。
func WriteCSV(path string, statuses []pinger.TargetStatus, highMs float64) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// UTF-8 BOM
	if _, err := f.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return err
	}

	w := csv.NewWriter(f)
	header := []string{
		"目标", "备注", "协议", "解析IP", "DNS(ms)",
		"已发", "成功", "失败", "丢包率(%)", "最大连续丢包",
		"最新(ms)", "最小(ms)", "平均(ms)", "最大(ms)", "抖动(ms)", "P95(ms)", "P99(ms)",
		"TTL/HTTP状态", "状态", "最近错误",
	}
	if err := w.Write(header); err != nil {
		return err
	}
	for _, st := range statuses {
		resolved := ""
		if st.Resolved != nil {
			resolved = st.Resolved.String()
		}
		ttlHTTP := ""
		if st.Target.Kind == pinger.KindHTTP && st.HTTPStatus > 0 {
			ttlHTTP = fmt.Sprintf("HTTP %d", st.HTTPStatus)
		} else if st.Target.Kind == pinger.KindICMP && st.LastTTL > 0 {
			ttlHTTP = strconv.Itoa(st.LastTTL)
		}
		row := []string{
			csvSafe(safeDisplayLabel(st.Target)),
			csvSafe(st.Target.Alias),
			st.Target.Kind.String(),
			resolved,
			fmtOrEmpty(st.DNSTime > 0, "%.1f", st.DNSTime),
			strconv.Itoa(st.Sent),
			strconv.Itoa(st.Recv),
			strconv.Itoa(st.Fail),
			fmt.Sprintf("%.2f", st.Loss()),
			strconv.Itoa(st.MaxConsecFail),
			fmtOrEmpty(st.Recv > 0, "%.2f", st.Last),
			fmtOrEmpty(st.Recv > 0, "%.2f", st.Min),
			fmtOrEmpty(st.Recv > 0, "%.2f", st.Avg()),
			fmtOrEmpty(st.Recv > 0, "%.2f", st.Max),
			fmtOrEmpty(st.JitterCount > 0, "%.2f", st.Jitter()),
			fmtOrEmpty(st.Recv > 0, "%.2f", st.P95),
			fmtOrEmpty(st.Recv > 0, "%.2f", st.P99),
			ttlHTTP,
			StateText(st, highMs),
			csvSafe(st.LastErr),
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

// WriteDNSCSV 导出 DNS 专项检测结果（含 UTF-8 BOM 与公式注入转义）。
func WriteDNSCSV(path string, results []pinger.DNSResult) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if err := w.Write([]string{"DNS服务器", "名称", "查询域名", "记录类型", "耗时(ms)", "TTL(s)", "传输", "结果记录", "CNAME链", "状态", "说明"}); err != nil {
		return err
	}
	for _, r := range results {
		proto := "UDP"
		if r.TCPUsed {
			proto = "TCP"
		}
		state := "正常"
		if !r.OK {
			state = "失败"
		} else if r.Inconsist {
			state = "不一致"
		}
		ttlStr := ""
		if r.OK {
			ttlStr = strconv.FormatUint(uint64(r.TTL), 10)
		}
		row := []string{
			csvSafe(r.Server.Addr),
			csvSafe(r.Server.Name),
			csvSafe(r.Domain),
			r.Type,
			fmtOrEmpty(r.OK || r.RTTMs > 0, "%.1f", r.RTTMs),
			ttlStr,
			proto,
			csvSafe(strings.Join(r.Answers, "; ")),
			csvSafe(strings.Join(r.CNAMEs, " -> ")),
			state,
			csvSafe(r.Err),
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

// WriteLANCSV 导出内网设备识别结果（含 UTF-8 BOM 与公式注入转义）。
func WriteLANCSV(path string, devices []pinger.LANDevice) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if err := w.Write([]string{"IP地址", "延迟(ms)", "MAC地址", "厂商/OUI", "主机名(NetBIOS/PTR)", "工作组", "设备推测", "开放端口特征", "发现方式"}); err != nil {
		return err
	}
	for _, d := range devices {
		ports := make([]string, len(d.OpenPorts))
		for i, p := range d.OpenPorts {
			ports[i] = strconv.Itoa(p)
		}
		rtt := ""
		if d.RTTMs > 0 {
			rtt = fmt.Sprintf("%.1f", d.RTTMs)
		}
		row := []string{
			d.IP,
			rtt,
			d.MAC,
			csvSafe(d.Vendor),
			csvSafe(d.Hostname),
			csvSafe(d.Workgroup),
			csvSafe(d.DevType),
			strings.Join(ports, ","),
			d.Source,
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

func fmtOrEmpty(ok bool, format string, v float64) string {
	if !ok {
		return ""
	}
	return fmt.Sprintf(format, v)
}

// BuildTSV 构建适合粘贴到 Excel / 飞书 / 钉钉 的制表符表格文本。
func BuildTSV(statuses []pinger.TargetStatus, highMs float64) string {
	var b strings.Builder
	b.WriteString("目标\t备注\t协议\t解析IP\t已发\t成功\t失败\t丢包率\t最新(ms)\t平均(ms)\t最小(ms)\t最大(ms)\t抖动(ms)\tP95(ms)\t状态\n")
	for _, st := range statuses {
		resolved := ""
		if st.Resolved != nil {
			resolved = st.Resolved.String()
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%.1f%%\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			tsvSafe(safeDisplayLabel(st.Target)), tsvSafe(st.Target.Alias), st.Target.Kind.String(), resolved,
			st.Sent, st.Recv, st.Fail, st.Loss(),
			fmtDash(st.Recv > 0, st.Last), fmtDash(st.Recv > 0, st.Avg()),
			fmtDash(st.Recv > 0, st.Min), fmtDash(st.Recv > 0, st.Max),
			fmtDash(st.JitterCount > 0, st.Jitter()), fmtDash(st.Recv > 0, st.P95),
			StateText(st, highMs),
		)
	}
	return b.String()
}

func fmtDash(ok bool, v float64) string {
	if !ok {
		return "--"
	}
	return fmt.Sprintf("%.2f", v)
}

func localPrompt() string {
	name := "user"
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
		if i := strings.LastIndexAny(name, `\/`); i >= 0 && i+1 < len(name) {
			name = name[i+1:]
		}
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "localhost"
	}
	return fmt.Sprintf("%s@%s:~# ", name, host)
}

// BuildLog 导出详细文本日志（支持 ICMP / TCP / HTTP）。
func BuildLog(cfg pinger.Config, statuses []pinger.TargetStatus, probes [][]pinger.Probe, alerts []pinger.AlertEvent) string {
	var b strings.Builder
	prompt := localPrompt()
	fmt.Fprintf(&b, "# PingTool Pro 网络连通性测试详细日志\n")
	fmt.Fprintf(&b, "# 导出时间：%s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "# 测试方式：%s ｜ 间隔 %d ms ｜ 超时 %d ms ｜ 并发 %d ｜ 包大小 %d B\n",
		ModeText(cfg), cfg.Interval.Milliseconds(), cfg.Timeout.Milliseconds(), cfg.Concurrency, cfg.PacketSize)

	if len(alerts) > 0 {
		fmt.Fprintf(&b, "\n==== 告警事件记录 (%d) ====\n", len(alerts))
		for _, ev := range alerts {
			fmt.Fprintf(&b, "[%s] [%s] %s %s - %s\n",
				ev.At.Format("15:04:05"), strings.ToUpper(ev.Level), redactURL(ev.Target), ev.Alias, ev.Message)
		}
	}

	for i, st := range statuses {
		var ps []pinger.Probe
		if i < len(probes) {
			ps = probes[i]
		}
		alias := ""
		if st.Target.Alias != "" {
			alias = " (" + st.Target.Alias + ")"
		}
		fmt.Fprintf(&b, "\n==== %s%s   [%s] ====\n", safeDisplayLabel(st.Target), alias, st.Target.Kind.String())
		resolved := st.Target.Host
		if st.Resolved != nil {
			resolved = st.Resolved.String()
		}
		switch st.Target.Kind {
		case pinger.KindTCP:
			writeTCPLog(&b, prompt, st, ps, resolved)
		case pinger.KindHTTP:
			writeHTTPLog(&b, prompt, st, ps, resolved)
		default:
			writeICMPLog(&b, prompt, st, ps, resolved, cfg.PacketSize)
		}
	}
	return b.String()
}

func writeICMPLog(b *strings.Builder, prompt string, st pinger.TargetStatus, probes []pinger.Probe, resolved string, pktSize int) {
	fmt.Fprintf(b, "%sping -s %d %s\n", prompt, pktSize, st.Target.Host)
	fmt.Fprintf(b, "PING %s (%s) %d(%d) bytes of data.\n", st.Target.Host, resolved, pktSize, pktSize+28)
	for _, p := range probes {
		if p.OK {
			bytes := p.Bytes
			if bytes <= 0 {
				bytes = pktSize
			}
			addr := p.Addr
			if addr == "" {
				addr = resolved
			}
			fmt.Fprintf(b, "[%s] %d bytes from %s: icmp_seq=%d ttl=%d time=%.2f ms\n",
				p.At.Format("15:04:05"), bytes, addr, p.Seq, p.TTL, float64(p.RTT)/float64(time.Millisecond))
		} else {
			fmt.Fprintf(b, "[%s] Request timeout for icmp_seq=%d (%s)\n", p.At.Format("15:04:05"), p.Seq, p.Err)
		}
	}
	fmt.Fprintf(b, "\n--- %s ping statistics ---\n", st.Target.Host)
	fmt.Fprintf(b, "%d packets transmitted, %d received, %.2f%% packet loss, max consec loss=%d\n",
		st.Sent, st.Recv, st.Loss(), st.MaxConsecFail)
	fmt.Fprintf(b, "rtt min/avg/max/jitter/p95/p99 = %.2f/%.2f/%.2f/%.2f/%.2f/%.2f ms\n",
		st.Min, st.Avg(), st.Max, st.Jitter(), st.P95, st.P99)
}

func writeTCPLog(b *strings.Builder, prompt string, st pinger.TargetStatus, probes []pinger.Probe, resolved string) {
	fmt.Fprintf(b, "%stcping %s %d  (resolved %s)\n", prompt, st.Target.Host, st.Target.Port, resolved)
	for _, p := range probes {
		if p.OK {
			fmt.Fprintf(b, "[%s] port %d open, seq=%d time=%.2f ms\n",
				p.At.Format("15:04:05"), st.Target.Port, p.Seq, float64(p.RTT)/float64(time.Millisecond))
		} else {
			fmt.Fprintf(b, "[%s] port %d closed, seq=%d (%s)\n", p.At.Format("15:04:05"), st.Target.Port, p.Seq, p.Err)
		}
	}
	fmt.Fprintf(b, "\n--- %s:%d tcping statistics ---\n", st.Target.Host, st.Target.Port)
	fmt.Fprintf(b, "%d probes transmitted, %d successful, %.2f%% failed, max consec loss=%d\n",
		st.Sent, st.Recv, st.Loss(), st.MaxConsecFail)
	fmt.Fprintf(b, "rtt min/avg/max/jitter/p95/p99 = %.2f/%.2f/%.2f/%.2f/%.2f/%.2f ms\n",
		st.Min, st.Avg(), st.Max, st.Jitter(), st.P95, st.P99)
}

func writeHTTPLog(b *strings.Builder, prompt string, st pinger.TargetStatus, probes []pinger.Probe, resolved string) {
	safeURL := redactURL(st.Target.URL)
	fmt.Fprintf(b, "%scurl -sS -o /dev/null %s  (resolved %s)\n", prompt, safeURL, resolved)
	for _, p := range probes {
		if p.OK {
			tlsPart := ""
			if p.TLSMs > 0 {
				tlsPart = fmt.Sprintf(" tls=%.1fms", p.TLSMs)
			}
			fmt.Fprintf(b, "[%s] HTTP %d seq=%d time=%.2f ms%s\n",
				p.At.Format("15:04:05"), p.StatusCode, p.Seq, float64(p.RTT)/float64(time.Millisecond), tlsPart)
		} else {
			fmt.Fprintf(b, "[%s] FAILED seq=%d (%s)\n", p.At.Format("15:04:05"), p.Seq, p.Err)
		}
	}
	fmt.Fprintf(b, "\n--- %s http statistics ---\n", safeURL)
	fmt.Fprintf(b, "%d requests, %d ok, %.2f%% failed\n", st.Sent, st.Recv, st.Loss())
	fmt.Fprintf(b, "rtt min/avg/max/jitter/p95/p99 = %.2f/%.2f/%.2f/%.2f/%.2f/%.2f ms\n",
		st.Min, st.Avg(), st.Max, st.Jitter(), st.P95, st.P99)
}

// BuildHTMLReport 生成完全自包含、无外部依赖的现代化 HTML 可视化报告。
func BuildHTMLReport(cfg pinger.Config, statuses []pinger.TargetStatus, probes [][]pinger.Probe, alerts []pinger.AlertEvent) string {
	highMs := float64(cfg.HighLatency) / float64(time.Millisecond)
	totalSent, totalRecv, okTargets, warnTargets, errTargets := 0, 0, 0, 0, 0
	var avgSum float64
	avgCnt := 0
	for _, st := range statuses {
		totalSent += st.Sent
		totalRecv += st.Recv
		if st.Recv > 0 {
			avgSum += st.Avg()
			avgCnt++
		}
		if st.Sent > 0 && st.Recv == 0 {
			errTargets++
		} else if st.Loss() > 0 || (highMs > 0 && st.Recv > 0 && st.Last > highMs) {
			warnTargets++
		} else if st.Recv > 0 {
			okTargets++
		}
	}
	totalLoss := 0.0
	if totalSent > 0 {
		totalLoss = float64(totalSent-totalRecv) / float64(totalSent) * 100
	}
	avgAll := 0.0
	if avgCnt > 0 {
		avgAll = avgSum / float64(avgCnt)
	}

	var rows strings.Builder
	for i, st := range statuses {
		var ps []pinger.Probe
		if i < len(probes) {
			ps = probes[i]
		}
		badgeClass := "ok"
		stateLabel := StateText(st, highMs)
		switch {
		case st.Sent > 0 && st.Recv == 0:
			badgeClass = "err"
		case st.Loss() > 0 || (highMs > 0 && st.Recv > 0 && st.Last > highMs):
			badgeClass = "warn"
		case st.Recv == 0:
			badgeClass = "muted"
		}
		protoClass := strings.ToLower(st.Target.Kind.String())
		resolved := "--"
		if st.Resolved != nil {
			resolved = st.Resolved.String()
		}
		aliasHTML := ""
		if st.Target.Alias != "" {
			aliasHTML = `<div class="sub">` + html.EscapeString(st.Target.Alias) + `</div>`
		}
		ttlHTML := "--"
		if st.Target.Kind == pinger.KindHTTP && st.HTTPStatus > 0 {
			ttlHTML = fmt.Sprintf("HTTP %d", st.HTTPStatus)
		} else if st.Target.Kind == pinger.KindICMP && st.LastTTL > 0 {
			ttlHTML = strconv.Itoa(st.LastTTL)
		}
		fmt.Fprintf(&rows, `<tr>
<td><div class="tgt">%s</div>%s</td>
<td><span class="proto %s">%s</span></td>
<td class="mono">%s</td>
<td class="num">%d / %d</td>
<td class="num %s">%.1f%%</td>
<td class="num mono">%s</td>
<td class="num mono">%s</td>
<td class="num mono">%s / %s</td>
<td class="num mono">%s</td>
<td class="num mono">%s</td>
<td class="mono">%s</td>
<td>%s</td>
<td><span class="badge %s">%s</span></td>
</tr>`,
			html.EscapeString(safeDisplayLabel(st.Target)), aliasHTML,
			protoClass, st.Target.Kind.String(),
			html.EscapeString(resolved),
			st.Recv, st.Sent,
			lossClass(st.Loss()), st.Loss(),
			fmtDash(st.Recv > 0, st.Last),
			fmtDash(st.Recv > 0, st.Avg()),
			fmtDash(st.Recv > 0, st.Min), fmtDash(st.Recv > 0, st.Max),
			fmtDash(st.JitterCount > 0, st.Jitter()),
			fmtDash(st.Recv > 0, st.P95),
			html.EscapeString(ttlHTML),
			buildSparkSVG(ps, highMs),
			badgeClass, html.EscapeString(stateLabel),
		)
	}

	var alertHTML strings.Builder
	if len(alerts) > 0 {
		alertHTML.WriteString(`<section class="card"><h2>告警事件记录</h2><div class="alerts">`)
		for i := len(alerts) - 1; i >= 0; i-- {
			ev := alerts[i]
			cls := "warn"
			lbl := "WARN"
			switch ev.Level {
			case "error":
				cls, lbl = "err", "ERROR"
			case "ok":
				cls, lbl = "ok", "OK"
			}
			fmt.Fprintf(&alertHTML, `<div class="alert-row"><span class="badge %s">%s</span><span class="mono muted">%s</span><strong>%s</strong><span>%s</span></div>`,
				cls, lbl, ev.At.Format("15:04:05"),
				html.EscapeString(redactURL(ev.Target)), html.EscapeString(ev.Message))
		}
		alertHTML.WriteString(`</div></section>`)
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:;">
<title>PingTool Pro 网络连通性测试报告</title>
<style>
:root{--bg:#F4F6FA;--card:#fff;--border:#E2E8F0;--text:#0F172A;--sub:#64748B;--accent:#2563EB;--green:#059669;--green-bg:#ECFDF5;--amber:#D97706;--amber-bg:#FFFBEB;--red:#DC2626;--red-bg:#FEF2F2;}
*{box-sizing:border-box}
body{margin:0;padding:28px;background:var(--bg);color:var(--text);font-family:"Microsoft YaHei UI",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;font-size:13px;line-height:1.5}
.wrap{max-width:1380px;margin:0 auto}
header{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;flex-wrap:wrap;gap:12px}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:38px;height:38px;border-radius:10px;background:var(--accent);display:flex;align-items:center;justify-content:center;color:#fff;font-weight:700;box-shadow:0 4px 12px rgba(37,99,235,.22)}
h1{margin:0;font-size:20px;font-weight:700;letter-spacing:-.02em}
.meta{color:var(--sub);font-size:12px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin-bottom:20px}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px 18px;box-shadow:0 1px 2px rgba(15,23,42,.04)}
.kpi .label{color:var(--sub);font-size:12px;margin-bottom:6px}
.kpi .val{font-size:26px;font-weight:700;letter-spacing:-.03em}
.kpi .hint{color:var(--sub);font-size:11px;margin-top:4px}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px;box-shadow:0 1px 2px rgba(15,23,42,.04);margin-bottom:18px;overflow:hidden}
h2{margin:0 0 12px;font-size:15px}
.toolbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;gap:10px;flex-wrap:wrap}
input[type=search]{padding:7px 12px;border:1px solid var(--border);border-radius:8px;width:260px;font:inherit;outline:none}
input[type=search]:focus{border-color:var(--accent)}
.tbl-wrap{overflow-x:auto}
table{width:100%%;border-collapse:collapse;white-space:nowrap}
th{background:#F8FAFC;color:var(--sub);font-weight:600;font-size:12px;text-align:left;padding:10px 10px;border-bottom:1px solid var(--border);cursor:pointer;user-select:none}
th:hover{color:var(--text)}
td{padding:10px;border-bottom:1px solid #F1F5F9;vertical-align:middle}
tr:hover td{background:#F8FAFC}
.tgt{font-weight:600}
.sub{color:var(--sub);font-size:11px}
.mono{font-family:Consolas,"SF Mono",monospace;font-size:12px}
.num{text-align:right;font-variant-numeric:tabular-nums}
.proto{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}
.proto.icmp{background:#EFF6FF;color:#1D4ED8}
.proto.tcp{background:#F5F3FF;color:#6D28D9}
.proto.http{background:#F0FDFA;color:#0F766E}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:600}
.badge.ok{background:var(--green-bg);color:var(--green)}
.badge.warn{background:var(--amber-bg);color:var(--amber)}
.badge.err{background:var(--red-bg);color:var(--red)}
.badge.muted{background:#F1F5F9;color:var(--sub)}
.c-red{color:var(--red);font-weight:600}
.c-amber{color:var(--amber);font-weight:600}
.c-green{color:var(--green)}
.alerts{display:flex;flex-direction:column;gap:8px;max-height:280px;overflow-y:auto}
.alert-row{display:flex;align-items:center;gap:10px;font-size:12px;padding:6px 8px;border-radius:8px;background:#F8FAFC}
.muted{color:var(--sub)}
footer{text-align:center;color:var(--sub);font-size:12px;margin-top:16px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">PT</div>
      <div>
        <h1>PingTool Pro 网络连通性测试报告</h1>
        <div class="meta">生成时间：%s ｜ 模式：%s ｜ 间隔 %d ms ｜ 超时 %d ms ｜ 并发 %d ｜ 包大小 %d B</div>
      </div>
    </div>
  </header>
  <section class="kpis">
    <div class="kpi"><div class="label">目标总数</div><div class="val">%d</div><div class="hint">总探测 %d 包</div></div>
    <div class="kpi"><div class="label">正常连通</div><div class="val c-green">%d</div><div class="hint">无丢包且延迟正常</div></div>
    <div class="kpi"><div class="label">丢包 / 高延迟</div><div class="val c-amber">%d</div><div class="hint">阈值 %.0f ms</div></div>
    <div class="kpi"><div class="label">不可达 / 异常</div><div class="val c-red">%d</div><div class="hint">全部失败或解析异常</div></div>
    <div class="kpi"><div class="label">平均延迟</div><div class="val" style="color:var(--accent)">%.1f<span style="font-size:13px;font-weight:500"> ms</span></div><div class="hint">所有连通目标均值</div></div>
    <div class="kpi"><div class="label">总体丢包率</div><div class="val %s">%.2f<span style="font-size:13px;font-weight:500">%%</span></div><div class="hint">成功 %d / 发送 %d</div></div>
  </section>
  <section class="card">
    <div class="toolbar">
      <h2 style="margin:0">目标测试明细</h2>
      <input type="search" id="q" placeholder="搜索目标、备注或 IP…" oninput="filterRows()">
    </div>
    <div class="tbl-wrap">
      <table id="tbl">
        <thead><tr>
          <th onclick="sortTbl(0)">目标 / 备注</th>
          <th onclick="sortTbl(1)">协议</th>
          <th onclick="sortTbl(2)">解析 IP</th>
          <th class="num" onclick="sortTbl(3)">成功/已发</th>
          <th class="num" onclick="sortTbl(4)">丢包率</th>
          <th class="num" onclick="sortTbl(5)">最新(ms)</th>
          <th class="num" onclick="sortTbl(6)">平均(ms)</th>
          <th class="num">最小/最大</th>
          <th class="num" onclick="sortTbl(8)">抖动(ms)</th>
          <th class="num" onclick="sortTbl(9)">P95(ms)</th>
          <th>TTL/HTTP</th>
          <th>趋势</th>
          <th onclick="sortTbl(12)">状态</th>
        </tr></thead>
        <tbody>%s</tbody>
      </table>
    </div>
  </section>
  %s
  <footer>Generated by PingTool Pro v2.0 · 自包含离线报告</footer>
</div>
<script>
function filterRows(){
  const q=document.getElementById('q').value.toLowerCase();
  for(const tr of document.querySelectorAll('#tbl tbody tr')){
    tr.style.display=tr.innerText.toLowerCase().includes(q)?'':'none';
  }
}
let sortDir=1,sortCol=-1;
function sortTbl(col){
  const tb=document.querySelector('#tbl tbody');
  const rows=Array.from(tb.querySelectorAll('tr'));
  sortDir=(sortCol===col)?-sortDir:1;sortCol=col;
  rows.sort((a,b)=>{
    const ta=a.children[col].innerText.replace('%%','').trim();
    const tbv=b.children[col].innerText.replace('%%','').trim();
    const na=parseFloat(ta),nb=parseFloat(tbv);
    if(!isNaN(na)&&!isNaN(nb))return (na-nb)*sortDir;
    return ta.localeCompare(tbv,'zh')*sortDir;
  });
  for(const r of rows)tb.appendChild(r);
}
</script>
</body>
</html>`,
		time.Now().Format("2006-01-02 15:04:05"), ModeText(cfg),
		cfg.Interval.Milliseconds(), cfg.Timeout.Milliseconds(), cfg.Concurrency, cfg.PacketSize,
		len(statuses), totalSent,
		okTargets,
		warnTargets, highMs,
		errTargets,
		avgAll,
		lossClass(totalLoss), totalLoss, totalRecv, totalSent,
		rows.String(),
		alertHTML.String(),
	)
}

func lossClass(v float64) string {
	if v >= 20 {
		return "c-red"
	}
	if v > 0 {
		return "c-amber"
	}
	return "c-green"
}

func buildSparkSVG(probes []pinger.Probe, highMs float64) string {
	if len(probes) == 0 {
		return `<span class="muted">--</span>`
	}
	start := 0
	if len(probes) > 40 {
		start = len(probes) - 40
	}
	ps := probes[start:]
	maxV := 1.0
	for _, p := range ps {
		if p.OK {
			ms := float64(p.RTT) / float64(time.Millisecond)
			if ms > maxV {
				maxV = ms
			}
		}
	}
	const w, h = 110.0, 24.0
	var b strings.Builder
	b.WriteString(`<svg width="110" height="24" viewBox="0 0 110 24">`)
	var path strings.Builder
	open := false
	for i, p := range ps {
		x := w / 2
		if len(ps) > 1 {
			x = float64(i) * (w - 4) / float64(len(ps)-1) + 2
		}
		if !p.OK {
			open = false
			fmt.Fprintf(&b, `<rect x="%.1f" y="18" width="2.5" height="5" rx="1" fill="#EF4444"/>`, x-1.2)
			continue
		}
		ms := float64(p.RTT) / float64(time.Millisecond)
		if math.IsNaN(ms) || math.IsInf(ms, 0) || ms < 0 {
			ms = 0
		}
		y := h - 3 - math.Min(ms/maxV, 1)*(h-6)
		if !open {
			fmt.Fprintf(&path, "M%.1f,%.1f", x, y)
			open = true
		} else {
			fmt.Fprintf(&path, "L%.1f,%.1f", x, y)
		}
	}
	stroke := "#10B981"
	if highMs > 0 && maxV > highMs {
		stroke = "#F59E0B"
	}
	if path.Len() > 0 {
		fmt.Fprintf(&b, `<path d="%s" fill="none" stroke="%s" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>`, path.String(), stroke)
	}
	b.WriteString(`</svg>`)
	return b.String()
}
