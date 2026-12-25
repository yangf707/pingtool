//go:build windows

package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lxn/walk"
	d "github.com/lxn/walk/declarative"
	"github.com/lxn/win"

	"pingtool/internal/gdi"
	"pingtool/internal/pinger"
	"pingtool/internal/report"
	"pingtool/internal/theme"
)

func tsvCell(s string) string {
	s = strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(s)
	if s != "" {
		switch s[0] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	return s
}

func fixedBtn(b *ModernButton, w, h int) d.CustomWidget {
	cw := b.Declarative(w, h, 0)
	cw.MaxSize = d.Size{Width: w, Height: h}
	return cw
}

func applyDialogIcon(dlg *walk.Dialog) {
	if dlg == nil {
		return
	}
	for _, id := range []int{2, 1} {
		icon, err := walk.NewIconFromResourceId(id)
		if err != nil || icon == nil {
			continue
		}
		if err := dlg.SetIcon(icon); err == nil {
			return
		}
	}
}

// ---------- 5. DNS 专项检测窗口 ----------

const (
	dnsPresetDomestic = "223.5.5.5 # 阿里 DNS\n119.29.29.29 # 腾讯 DNSPod\n114.114.114.114 # 114 DNS\n180.76.76.76 # 百度 DNS"
	dnsPresetCompare  = "223.5.5.5 # 阿里 DNS\n119.29.29.29 # 腾讯 DNSPod\n114.114.114.114 # 114 DNS\n8.8.8.8 # Google DNS\n1.1.1.1 # Cloudflare DNS\n9.9.9.9 # Quad9 DNS"
)

func openDNSDialog(owner walk.Form, initialDomain string, onImport func([]string)) {
	var dlg *walk.Dialog
	var domainEdit *walk.LineEdit
	var typeCombo *walk.ComboBox
	var timeoutEdit *walk.NumberEdit
	var serversEdit *walk.TextEdit
	var tableCW *walk.CustomWidget
	var statusLbl *walk.TextLabel

	var mu sync.Mutex
	var results []pinger.DNSResult
	var scrollY int
	var closed atomic.Bool
	var cancelFn context.CancelFunc

	var startBtn, stopBtn, importBtn, copyBtn, csvBtn *ModernButton
	var preDomBtn, preCmpBtn, preSysBtn *ModernButton

	setServersText := func(text string) {
		text = strings.ReplaceAll(text, "\r\n", "\n")
		text = strings.ReplaceAll(text, "\r", "\n")
		text = strings.ReplaceAll(text, "\n", "\r\n")
		serversEdit.SetText(text)
	}

	buildDefaultServers := func() string {
		sys := pinger.SystemDNSServers()
		if len(sys) == 0 {
			return dnsPresetCompare
		}
		var b strings.Builder
		seen := make(map[string]struct{})
		for _, s := range sys {
			host, _, err := net.SplitHostPort(s.Addr)
			if err != nil {
				host = s.Addr
			}
			if _, dup := seen[host]; dup {
				continue
			}
			seen[host] = struct{}{}
			fmt.Fprintf(&b, "%s # 系统 DNS\n", host)
		}
		for _, line := range strings.Split(dnsPresetCompare, "\n") {
			clean, _ := pinger.ParseTarget(line)
			if _, dup := seen[clean.Host]; !dup {
				b.WriteString(line)
				b.WriteByte('\n')
			}
		}
		return strings.TrimSpace(b.String())
	}

	paintResults := func(hdc win.HDC) {
		w, h := clientSize(tableCW.Handle())
		s := dpiScale(tableCW)
		mu.Lock()
		snap := append([]pinger.DNSResult(nil), results...)
		sy := scrollY
		mu.Unlock()

		gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
			g.FillRect(theme.CanvasBG, 0, 0, w, h)
			g.FillCard(0, 0, w, h, sc(10, s))

			hdrH := sc(34, s)
			rowH := sc(38, s)
			g.Clip(1, 1, w-2, hdrH)
			g.FillRoundRect(theme.SurfaceMuted, 1, 1, w-2, hdrH+sc(10, s), sc(10, s))
			g.ResetClip()
			g.DrawLine(theme.Border, 1, 1, hdrH, w-2, hdrH)

			ansW := float32(w)/s - 506
			if ansW < 160 {
				ansW = 160
			}
			cols := []struct {
				t string
				x float32
				w float32
				a int32
			}{
				{"DNS 服务器", 12, 162, gdi.AlignNear},
				{"耗时(ms)", 178, 66, gdi.AlignFar},
				{"TTL", 252, 52, gdi.AlignFar},
				{"传输", 310, 48, gdi.AlignCenter},
				{"解析结果 / CNAME / 错误说明", 364, ansW, gdi.AlignNear},
				{"一致性 / 状态", float32(w)/s - 122, 108, gdi.AlignCenter},
			}
			for _, c := range cols {
				g.DrawText(c.t, theme.FontFamily, 11*s, false, theme.TextSecondary, c.x*s, 0, c.w*s, float32(hdrH), c.a, gdi.AlignCenter)
			}

			if len(snap) == 0 {
				g.DrawText("输入域名并选择记录类型后点击“开始检测”", theme.FontFamily, 12.2*s, false, theme.TextMuted, 0, float32(hdrH), float32(w), float32(h-hdrH), gdi.AlignCenter, gdi.AlignCenter)
				return
			}

			g.Clip(1, hdrH+1, w-2, h-hdrH-2)
			for i, r := range snap {
				ry := hdrH + i*rowH - sy
				if ry+rowH < hdrH || ry > h {
					continue
				}
				if i%2 == 1 {
					g.FillRect(theme.SurfaceMuted, 1, ry, w-2, rowH)
				}
				g.DrawLine(theme.BorderLight, 1, sc(8, s), ry+rowH-1, w-sc(8, s), ry+rowH-1)

				addr := r.Server.Addr
				addr = strings.TrimSuffix(addr, ":53")
				if r.Server.Name != "" {
					g.DrawText(addr, theme.MonoFamily, 11.2*s, true, theme.TextPrimary, cols[0].x*s, float32(ry+sc(3, s)), cols[0].w*s, float32(sc(18, s)), gdi.AlignNear, gdi.AlignCenter)
					g.DrawText(r.Server.Name, theme.FontFamily, 9.8*s, false, theme.TextMuted, cols[0].x*s, float32(ry+sc(19, s)), cols[0].w*s, float32(sc(15, s)), gdi.AlignNear, gdi.AlignCenter)
				} else {
					g.DrawText(addr, theme.MonoFamily, 11.2*s, true, theme.TextPrimary, cols[0].x*s, float32(ry), cols[0].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)
				}

				rttTxt := "--"
				rttCol := theme.TextMuted
				if r.RTTMs > 0 {
					rttTxt = fmt.Sprintf("%.1f", r.RTTMs)
					if r.OK {
						rttCol = theme.GreenText
						if r.RTTMs > 120 {
							rttCol = theme.AmberText
						}
					}
				}
				g.DrawText(rttTxt, theme.MonoFamily, 11.2*s, r.OK, rttCol, cols[1].x*s, float32(ry), cols[1].w*s, float32(rowH), gdi.AlignFar, gdi.AlignCenter)

				ttlTxt := "--"
				if r.OK {
					ttlTxt = fmt.Sprintf("%ds", r.TTL)
				}
				g.DrawText(ttlTxt, theme.MonoFamily, 10.6*s, false, theme.TextSecondary, cols[2].x*s, float32(ry), cols[2].w*s, float32(rowH), gdi.AlignFar, gdi.AlignCenter)

				proto := "UDP"
				if r.TCPUsed {
					proto = "TCP"
				}
				g.DrawText(proto, theme.MonoFamily, 10.2*s, false, theme.TextMuted, cols[3].x*s, float32(ry), cols[3].w*s, float32(rowH), gdi.AlignCenter, gdi.AlignCenter)

				detail := strings.Join(r.Answers, ", ")
				detCol := theme.TextPrimary
				if !r.OK {
					detail = r.Err
					detCol = theme.RedText
				} else if r.Inconsist {
					detCol = theme.AmberText
				}
				if r.OK && len(r.CNAMEs) > 0 && r.Type != "CNAME" {
					g.DrawText(detail, theme.MonoFamily, 10.8*s, false, detCol, cols[4].x*s, float32(ry+sc(3, s)), cols[4].w*s, float32(sc(18, s)), gdi.AlignNear, gdi.AlignCenter)
					g.DrawText("CNAME: "+strings.Join(r.CNAMEs, " → "), theme.MonoFamily, 9.6*s, false, theme.TextMuted, cols[4].x*s, float32(ry+sc(19, s)), cols[4].w*s, float32(sc(15, s)), gdi.AlignNear, gdi.AlignCenter)
				} else {
					g.DrawText(detail, theme.MonoFamily, 10.8*s, false, detCol, cols[4].x*s, float32(ry), cols[4].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)
				}

				bTxt, bBG, bFG, bBord := "● 一致", theme.GreenSoft, theme.GreenText, theme.GreenBord
				if !r.OK {
					bTxt, bBG, bFG, bBord = "● 失败", theme.RedSoft, theme.RedText, theme.RedBord
				} else if r.Inconsist {
					bTxt, bBG, bFG, bBord = "● 不一致", theme.AmberSoft, theme.AmberText, theme.AmberBord
				}
				g.DrawPill(bTxt, theme.FontFamily, 10*s, true, bBG, bFG, bBord, sc(cols[5].x+12, s), ry+(rowH-sc(21, s))/2, sc(21, s), sc(10, s))
			}
			g.ResetClip()
		})
	}

	stopQuery := func() {
		mu.Lock()
		fn := cancelFn
		cancelFn = nil
		mu.Unlock()
		if fn != nil {
			fn()
		}
	}

	recordTypes := []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR"}
	initTypeIdx := 0
	if ip := net.ParseIP(strings.TrimSpace(initialDomain)); ip != nil {
		initTypeIdx = 6 // PTR
	}
	startQuery := func() {
		dom := strings.TrimSpace(domainEdit.Text())
		if dom == "" {
			walk.MsgBox(dlg, "提示", "请输入要检测的域名（PTR 模式请输入 IP）", walk.MsgBoxIconWarning)
			return
		}
		qtype := recordTypes[0]
		if idx := typeCombo.CurrentIndex(); idx >= 0 && idx < len(recordTypes) {
			qtype = recordTypes[idx]
		}
		if qtype == "PTR" {
			if _, ok := pinger.ReverseARPA(dom); !ok {
				if _, err := pinger.ValidateHost(dom); err != nil {
					walk.MsgBox(dlg, "提示", "PTR 目标无效："+err.Error(), walk.MsgBoxIconWarning)
					return
				}
			}
		} else {
			if _, err := pinger.ValidateHost(dom); err != nil {
				walk.MsgBox(dlg, "提示", "域名无效："+err.Error(), walk.MsgBoxIconWarning)
				return
			}
		}
		servers, invalid := pinger.ParseDNSServers(serversEdit.Text())
		if len(servers) == 0 {
			msg := "请至少填写一个有效的 DNS 服务器地址。"
			if len(invalid) > 0 {
				msg += " 无效：" + strings.Join(invalid, "；")
			}
			walk.MsgBox(dlg, "提示", msg, walk.MsgBoxIconWarning)
			return
		}

		stopQuery()
		ctx, cancel := context.WithCancel(context.Background())
		mu.Lock()
		cancelFn = cancel
		results = nil
		scrollY = 0
		mu.Unlock()

		startBtn.SetEnabled(false)
		stopBtn.SetEnabled(true)
		statusLbl.SetText(fmt.Sprintf("正在向 %d 台 DNS 服务器查询 %s (%s)…", len(servers), dom, qtype))
		tableCW.Invalidate()

		to := time.Duration(timeoutEdit.Value()) * time.Millisecond
		go func() {
			final := pinger.BatchDNSQuery(ctx, servers, dom, qtype, to, func(r pinger.DNSResult) {
				if closed.Load() {
					return
				}
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
				if !closed.Load() && !dlg.IsDisposed() {
					dlg.Synchronize(func() {
						if closed.Load() || dlg.IsDisposed() {
							return
						}
						tableCW.Invalidate()
					})
				}
			})
			if closed.Load() || dlg.IsDisposed() {
				return
			}
			dlg.Synchronize(func() {
				if closed.Load() || dlg.IsDisposed() {
					return
				}
				mu.Lock()
				cancelFn = nil
				if ctx.Err() == nil {
					results = final
				}
				okCnt, diffCnt := 0, 0
				for _, r := range results {
					if r.OK {
						okCnt++
						if r.Inconsist {
							diffCnt++
						}
					}
				}
				total := len(results)
				mu.Unlock()
				startBtn.SetEnabled(true)
				stopBtn.SetEnabled(false)
				if ctx.Err() == context.Canceled {
					statusLbl.SetText(fmt.Sprintf("已停止查询（已返回 %d 台）", total))
				} else if diffCnt > 0 {
					statusLbl.SetText(fmt.Sprintf("检测完成：成功 %d / %d ｜ 注意：发现 %d 台 DNS 解析结果与多数派不一致（可能存在分流或劫持/污染）", okCnt, total, diffCnt))
				} else if okCnt > 0 {
					statusLbl.SetText(fmt.Sprintf("检测完成：成功 %d / %d ｜ 所有成功响应结果一致", okCnt, total))
				} else {
					statusLbl.SetText(fmt.Sprintf("检测完成：全部 %d 台 DNS 查询失败", total))
				}
				tableCW.Invalidate()
			})
		}()
	}

	importIPs := func() {
		mu.Lock()
		seen := make(map[string]struct{})
		var lines []string
		for _, r := range results {
			for _, ip := range r.IPs {
				if _, dup := seen[ip]; dup {
					continue
				}
				seen[ip] = struct{}{}
				rem := r.Domain
				if r.Server.Name != "" {
					rem += " (" + r.Server.Name + ")"
				}
				lines = append(lines, fmt.Sprintf("%s # %s", ip, rem))
			}
		}
		mu.Unlock()
		if len(lines) == 0 {
			walk.MsgBox(dlg, "提示", "暂无可导入的 A / AAAA 解析 IP", walk.MsgBoxIconInformation)
			return
		}
		if onImport != nil {
			onImport(lines)
		}
		statusLbl.SetText(fmt.Sprintf("已将 %d 个解析 IP 导入主目标列表", len(lines)))
	}

	copyResults := func() {
		mu.Lock()
		snap := append([]pinger.DNSResult(nil), results...)
		mu.Unlock()
		if len(snap) == 0 {
			return
		}
		var b strings.Builder
		b.WriteString("DNS服务器\t名称\t耗时(ms)\tTTL\t结果\t状态\n")
		for _, r := range snap {
			ans := strings.Join(r.Answers, ", ")
			st := "一致"
			if !r.OK {
				ans = r.Err
				st = "失败"
			} else if r.Inconsist {
				st = "不一致"
			}
			fmt.Fprintf(&b, "%s\t%s\t%.1f\t%d\t%s\t%s\n", tsvCell(strings.TrimSuffix(r.Server.Addr, ":53")), tsvCell(r.Server.Name), r.RTTMs, r.TTL, tsvCell(ans), st)
		}
		_ = walk.Clipboard().SetText(b.String())
		statusLbl.SetText("已复制 DNS 检测结果 (TSV)")
	}

	exportCSV := func() {
		mu.Lock()
		snap := append([]pinger.DNSResult(nil), results...)
		mu.Unlock()
		if len(snap) == 0 {
			walk.MsgBox(dlg, "提示", "暂无可导出的检测结果", walk.MsgBoxIconInformation)
			return
		}
		fd := new(walk.FileDialog)
		fd.Title = "导出 DNS 检测结果 CSV"
		fd.Filter = "CSV 文件 (*.csv)|*.csv|所有文件 (*.*)|*.*"
		fd.FilePath = fmt.Sprintf("dns-check-%s.csv", time.Now().Format("20060102-150405"))
		ok, err := fd.ShowSave(dlg)
		if err != nil || !ok {
			return
		}
		if err := report.WriteDNSCSV(fd.FilePath, snap); err != nil {
			walk.MsgBox(dlg, "写入失败", err.Error(), walk.MsgBoxIconError)
			return
		}
		statusLbl.SetText("已导出 CSV：" + fd.FilePath)
	}

	startBtn = newModernButton("开始检测", "play", btnPrimary, startQuery)
	stopBtn = newModernButton("停止", "stop", btnDangerSoft, stopQuery)
	stopBtn.SetEnabled(false)
	importBtn = newModernButton("导入解析IP", "import", btnSecondary, importIPs)
	copyBtn = newModernButton("复制结果", "export", btnSecondary, copyResults)
	csvBtn = newModernButton("导出CSV", "export", btnSecondary, exportCSV)
	preDomBtn = newModernButton("国内主流", "", btnGhost, func() { setServersText(dnsPresetDomestic) })
	preCmpBtn = newModernButton("国内外对比", "", btnGhost, func() { setServersText(dnsPresetCompare) })
	preSysBtn = newModernButton("含系统DNS", "", btnGhost, func() { setServersText(buildDefaultServers()) })
	for _, b := range []*ModernButton{startBtn, stopBtn, importBtn, copyBtn, csvBtn, preDomBtn, preCmpBtn, preSysBtn} {
		b.parentBG = theme.Surface
		b.fontPx = 11
	}

	var topCard *walk.Composite
	err := d.Dialog{
		AssignTo:   &dlg,
		Title:      "DNS 专项检测 — 多服务器对比 / 防劫持排查",
		Background: d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()},
		Font:       d.Font{Family: theme.FontFamily, PointSize: 9},
		MinSize:    d.Size{Width: 920, Height: 580},
		Size:       d.Size{Width: 960, Height: 600},
		Layout:     d.VBox{Margins: d.Margins{Left: 12, Top: 12, Right: 12, Bottom: 10}, Spacing: 10},
		Children: []d.Widget{
			d.Composite{
				AssignTo:   &topCard,
				Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
				Layout:     d.VBox{Margins: d.Margins{Left: 12, Top: 10, Right: 12, Bottom: 10}, Spacing: 8},
				Children: []d.Widget{
					d.Composite{
						Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
						Layout:     d.HBox{MarginsZero: true, Spacing: 8},
						Children: []d.Widget{
							d.TextLabel{Text: "查询域名", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.LineEdit{AssignTo: &domainEdit, Text: initialDomain, CueBanner: "如 www.baidu.com（PTR 模式可填 IP）", MinSize: d.Size{Width: 220}, StretchFactor: 1},
							d.TextLabel{Text: "类型", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.ComboBox{AssignTo: &typeCombo, Model: recordTypes, CurrentIndex: initTypeIdx, MinSize: d.Size{Width: 78}},
							d.TextLabel{Text: "超时(ms)", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.NumberEdit{AssignTo: &timeoutEdit, MinValue: 200, MaxValue: 15000, SpinButtonsVisible: true, MinSize: d.Size{Width: 68}},
							fixedBtn(startBtn, 94, 28),
							fixedBtn(stopBtn, 62, 28),
						},
					},
					d.Composite{
						Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
						Layout:     d.HBox{MarginsZero: true, Spacing: 10},
						Children: []d.Widget{
							d.Composite{
								Background:    d.SolidColorBrush{Color: theme.Surface.ToWalk()},
								StretchFactor: 1,
								Layout:        d.VBox{MarginsZero: true, Spacing: 4},
								Children: []d.Widget{
									d.Composite{
										Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
										Layout:     d.HBox{MarginsZero: true, Spacing: 4},
										Children: []d.Widget{
											d.TextLabel{Text: "DNS 服务器（每行一个，支持 # 备注与 :端口）", TextColor: theme.TextSecondary.ToWalk(), Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
											d.HSpacer{},
											fixedBtn(preSysBtn, 78, 22),
											fixedBtn(preDomBtn, 66, 22),
											fixedBtn(preCmpBtn, 78, 22),
										},
									},
									d.TextEdit{AssignTo: &serversEdit, VScroll: true, MinSize: d.Size{Height: 92}, Font: d.Font{Family: theme.MonoFamily, PointSize: 9}},
								},
							},
							d.Composite{
								Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
								Layout:     d.VBox{Margins: d.Margins{Top: 26}, Spacing: 6},
								Children: []d.Widget{
									fixedBtn(importBtn, 104, 28),
									fixedBtn(copyBtn, 104, 28),
									fixedBtn(csvBtn, 104, 28),
								},
							},
						},
					},
				},
			},
			d.CustomWidget{
				AssignTo:            &tableCW,
				StretchFactor:       100,
				PaintMode:           d.PaintNoErase,
				InvalidatesOnResize: true,
				PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
					paintResults(canvas.HDC())
					return nil
				},
			},
			d.TextLabel{AssignTo: &statusLbl, NoPrefix: true, MinSize: d.Size{Height: 18}, Text: "就绪。使用纯 Go RFC 1035 协议直连探测（UDP 优先，遇截断自动切换 TCP），可对比各 DNS 结果与 TTL 排查劫持/污染。", TextColor: theme.TextSecondary.ToWalk(), Background: d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()}},
		},
	}.Create(owner)

	if err != nil || dlg == nil {
		if err != nil {
			walk.MsgBox(owner, "打开窗口失败", err.Error(), walk.MsgBoxIconError)
		}
		return
	}
	_ = timeoutEdit.SetValue(2000)
	setServersText(buildDefaultServers())
	applyDialogIcon(dlg)
	gdi.ApplyModernWindowStyle(dlg.Handle())
	installCardBackground(topCard.Handle())
	gdi.SetExplorerTheme(serversEdit.Handle())
	for _, b := range []*ModernButton{startBtn, stopBtn, importBtn, copyBtn, csvBtn, preDomBtn, preCmpBtn, preSysBtn} {
		b.Init()
	}
	installWheelAndLeave(tableCW.Handle(), func(delta int) {
		mu.Lock()
		step := sc(38, dpiScale(tableCW)) * 2
		if delta > 0 {
			scrollY -= step
		} else {
			scrollY += step
		}
		_, h := clientSize(tableCW.Handle())
		maxS := len(results)*sc(38, dpiScale(tableCW)) - (h - sc(38, dpiScale(tableCW)))
		if maxS < 0 {
			maxS = 0
		}
		if scrollY > maxS {
			scrollY = maxS
		}
		if scrollY < 0 {
			scrollY = 0
		}
		mu.Unlock()
		tableCW.Invalidate()
	}, nil)

	dlg.Closing().Attach(func(_ *bool, _ walk.CloseReason) {
		closed.Store(true)
		stopQuery()
		uninstallSubclasses(topCard.Handle())
		uninstallSubclasses(tableCW.Handle())
		for _, b := range []*ModernButton{startBtn, stopBtn, importBtn, copyBtn, csvBtn, preDomBtn, preCmpBtn, preSysBtn} {
			uninstallSubclasses(b.cw.Handle())
		}
	})
	dlg.Run()
}

// ---------- 6. 内网设备辅助识别窗口 (ARP/MAC/厂商/NetBIOS/PTR) ----------

func openLANDiscoverDialog(owner walk.Form, onImport func([]string), onTrace func(string), onScan func(string)) {
	var dlg *walk.Dialog
	var cidrEdit *walk.LineEdit
	var searchEdit *walk.LineEdit
	var concEdit *walk.NumberEdit
	var timeoutEdit *walk.NumberEdit
	var icmpChk, arpChk, nbChk, ptrChk, portChk *walk.CheckBox
	var tableCW *walk.CustomWidget
	var statusLbl *walk.TextLabel

	var mu sync.Mutex
	var devices []pinger.LANDevice
	var viewCache []pinger.LANDevice
	var selectedIdx = -1
	var hoverIdx = -1
	var scrollY int
	var totalIPs int
	var doneIPs int
	var closed atomic.Bool
	var cancelFn context.CancelFunc

	var startBtn, stopBtn, importBtn, copyBtn, csvBtn *ModernButton

	defaultCIDR := "192.168.1.0/24"
	localSubnets := pinger.LocalLANSubnets()
	if len(localSubnets) > 0 {
		defaultCIDR = localSubnets[0]
	}

	sortAndFilter := func() []pinger.LANDevice {
		mu.Lock()
		defer mu.Unlock()
		q := ""
		if searchEdit != nil {
			q = strings.ToLower(strings.TrimSpace(searchEdit.Text()))
		}
		out := make([]pinger.LANDevice, 0, len(devices))
		for _, dev := range devices {
			if !dev.Online {
				continue
			}
			if q != "" {
				hay := strings.ToLower(dev.IP + " " + dev.MAC + " " + dev.Vendor + " " + dev.Hostname + " " + dev.DevType)
				if !strings.Contains(hay, q) {
					continue
				}
			}
			out = append(out, dev)
		}
		sort.Slice(out, func(i, j int) bool {
			a := net.ParseIP(out[i].IP).To4()
			b := net.ParseIP(out[j].IP).To4()
			if a != nil && b != nil {
				return bytes.Compare(a, b) < 0
			}
			return out[i].IP < out[j].IP
		})
		viewCache = out
		return out
	}

	paintDevices := func(hdc win.HDC) {
		w, h := clientSize(tableCW.Handle())
		s := dpiScale(tableCW)
		rows := sortAndFilter()
		mu.Lock()
		sy := scrollY
		sel := selectedIdx
		hov := hoverIdx
		dp, tp := doneIPs, totalIPs
		mu.Unlock()

		gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
			g.FillRect(theme.CanvasBG, 0, 0, w, h)
			g.FillCard(0, 0, w, h, sc(10, s))

			hdrH := sc(34, s)
			rowH := sc(36, s)
			g.Clip(1, 1, w-2, hdrH)
			g.FillRoundRect(theme.SurfaceMuted, 1, 1, w-2, hdrH+sc(10, s), sc(10, s))
			g.ResetClip()
			g.DrawLine(theme.Border, 1, 1, hdrH, w-2, hdrH)
			if tp > 0 && dp > 0 {
				pw := int(float64(w-2) * float64(dp) / float64(tp))
				if pw > w-2 {
					pw = w - 2
				}
				col := theme.Accent
				if dp >= tp {
					col = theme.Green
				}
				g.FillRect(col, 1, hdrH-sc(2, s), pw, sc(3, s))
			}

			logW := float32(w) / s
			cols := []struct {
				t string
				x float32
				w float32
				a int32
			}{
				{"IP 地址", 12, 118, gdi.AlignNear},
				{"延迟", 132, 54, gdi.AlignFar},
				{"MAC 地址", 196, 128, gdi.AlignNear},
				{"厂商 (OUI)", 328, 126, gdi.AlignNear},
				{"主机名 (NetBIOS/PTR)", 458, 178, gdi.AlignNear},
				{"设备推测", 640, 108, gdi.AlignCenter},
				{"开放特征", 752, logW - 832, gdi.AlignNear},
				{"来源", logW - 76, 64, gdi.AlignCenter},
			}
			for _, c := range cols {
				if c.w > 12 {
					g.DrawText(c.t, theme.FontFamily, 11*s, false, theme.TextSecondary, c.x*s, 0, c.w*s, float32(hdrH), c.a, gdi.AlignCenter)
				}
			}

			if len(rows) == 0 {
				g.DrawText("点击“开始扫描”发现局域网设备（支持 ICMP + ARP 发现禁 Ping 设备）", theme.FontFamily, 12.2*s, false, theme.TextMuted, 0, float32(hdrH), float32(w), float32(h-hdrH), gdi.AlignCenter, gdi.AlignCenter)
				return
			}

			g.Clip(1, hdrH+1, w-2, h-hdrH-2)
			for i, dev := range rows {
				ry := hdrH + i*rowH - sy
				if ry+rowH < hdrH || ry > h {
					continue
				}
				if i == sel {
					g.FillRect(theme.SurfaceSelect, 1, ry, w-2, rowH)
					g.FillRect(theme.Accent, 1, ry+sc(4, s), sc(3, s), rowH-sc(8, s))
				} else if i == hov {
					g.FillRect(theme.SurfaceHover, 1, ry, w-2, rowH)
				} else if i%2 == 1 {
					g.FillRect(theme.SurfaceMuted, 1, ry, w-2, rowH)
				}
				g.DrawLine(theme.BorderLight, 1, sc(8, s), ry+rowH-1, w-sc(8, s), ry+rowH-1)

				g.DrawText(dev.IP, theme.MonoFamily, 11.4*s, true, theme.TextPrimary, cols[0].x*s, float32(ry), cols[0].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)

				rttStr := "--"
				rttCol := theme.TextMuted
				if dev.RTTMs > 0 {
					rttStr = fmt.Sprintf("%.1f", dev.RTTMs)
					rttCol = theme.GreenText
					if dev.RTTMs > 80 {
						rttCol = theme.AmberText
					}
				}
				g.DrawText(rttStr, theme.MonoFamily, 11*s, false, rttCol, cols[1].x*s, float32(ry), cols[1].w*s, float32(rowH), gdi.AlignFar, gdi.AlignCenter)

				mac := dev.MAC
				if mac == "" {
					mac = "--"
				}
				g.DrawText(mac, theme.MonoFamily, 10.6*s, false, theme.TextSecondary, cols[2].x*s, float32(ry), cols[2].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)

				vendor := dev.Vendor
				if vendor == "" {
					vendor = "-"
				}
				g.DrawText(vendor, theme.FontFamily, 10.8*s, false, theme.TextPrimary, cols[3].x*s, float32(ry), cols[3].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)

				hostTxt := dev.Hostname
				if hostTxt != "" && dev.Workgroup != "" {
					hostTxt += " (" + dev.Workgroup + ")"
				} else if hostTxt == "" {
					hostTxt = "-"
				}
				g.DrawText(hostTxt, theme.FontFamily, 10.6*s, false, theme.TextSecondary, cols[4].x*s, float32(ry), cols[4].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)

				dBG, dFG := deviceTypeColors(dev.DevType, dev.IsGateway)
				g.DrawPill(dev.DevType, theme.FontFamily, 9.8*s, true, dBG, dFG, theme.Color(0), sc(cols[5].x+6, s), ry+(rowH-sc(20, s))/2, sc(20, s), sc(9, s))

				pStr := "-"
				if len(dev.OpenPorts) > 0 {
					ps := make([]string, len(dev.OpenPorts))
					for k, p := range dev.OpenPorts {
						ps[k] = strconv.Itoa(p)
					}
					pStr = strings.Join(ps, ",")
				}
				if cols[6].w > 12 {
					g.DrawText(pStr, theme.MonoFamily, 10.2*s, false, theme.TextSecondary, cols[6].x*s, float32(ry), cols[6].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)
				}
				g.DrawText(dev.Source, theme.MonoFamily, 9.4*s, false, theme.TextMuted, cols[7].x*s, float32(ry), cols[7].w*s, float32(rowH), gdi.AlignCenter, gdi.AlignCenter)
			}
			g.ResetClip()
		})
	}

	stopScan := func() {
		mu.Lock()
		fn := cancelFn
		cancelFn = nil
		mu.Unlock()
		if fn != nil {
			fn()
		}
	}

	startScan := func() {
		ips, err := pinger.ExpandIPv4TargetsToIPs(cidrEdit.Text(), 1024)
		if err != nil {
			walk.MsgBox(dlg, "网段无效", err.Error(), walk.MsgBoxIconWarning)
			return
		}
		opts := pinger.DiscoverOptions{
			UseICMP:     icmpChk.Checked(),
			UseARP:      arpChk.Checked(),
			UseNetBIOS:  nbChk.Checked(),
			UsePTR:      ptrChk.Checked(),
			UsePortHint: portChk.Checked(),
			Concurrency: int(concEdit.Value()),
			Timeout:     time.Duration(timeoutEdit.Value()) * time.Millisecond,
		}
		if !opts.UseICMP && !opts.UseARP && !opts.UsePortHint {
			walk.MsgBox(dlg, "提示", "请至少勾选 ICMP、ARP 或 端口特征 中的一项发现方式。", walk.MsgBoxIconWarning)
			return
		}

		stopScan()
		ctx, cancel := context.WithCancel(context.Background())
		mu.Lock()
		cancelFn = cancel
		devices = nil
		viewCache = nil
		selectedIdx = -1
		scrollY = 0
		totalIPs = len(ips)
		doneIPs = 0
		mu.Unlock()

		startBtn.SetEnabled(false)
		stopBtn.SetEnabled(true)
		statusLbl.SetText(fmt.Sprintf("正在扫描 %d 个内网地址…", len(ips)))
		tableCW.Invalidate()

		var lastNotify time.Time
		var notifyMu sync.Mutex
		startTime := time.Now()
		go func() {
			onlineCnt := 0
			serr := pinger.DiscoverLAN(ctx, ips, opts, func(dev pinger.LANDevice) {
				if closed.Load() {
					return
				}
				mu.Lock()
				doneIPs++
				if dev.Online {
					devices = append(devices, dev)
					onlineCnt++
				}
				dp, tp, oc := doneIPs, totalIPs, onlineCnt
				mu.Unlock()

				should := dev.Online || dp == tp
				if !should {
					notifyMu.Lock()
					if time.Since(lastNotify) >= 120*time.Millisecond {
						lastNotify = time.Now()
						should = true
					}
					notifyMu.Unlock()
				}
				if should && !closed.Load() && !dlg.IsDisposed() {
					notifyMu.Lock()
					lastNotify = time.Now()
					notifyMu.Unlock()
					dlg.Synchronize(func() {
						if closed.Load() || dlg.IsDisposed() {
							return
						}
						pct := float64(dp) / float64(tp) * 100
						statusLbl.SetText(fmt.Sprintf("扫描中：%d / %d (%.0f%%) ｜ 已发现活跃设备 %d 台（右键设备可执行追踪/扫描）", dp, tp, pct, oc))
						tableCW.Invalidate()
					})
				}
			})
			if closed.Load() || dlg.IsDisposed() {
				return
			}
			dlg.Synchronize(func() {
				if closed.Load() || dlg.IsDisposed() {
					return
				}
				mu.Lock()
				cancelFn = nil
				dp, tp := doneIPs, totalIPs
				oc := len(devices)
				mu.Unlock()
				elapsed := time.Since(startTime).Round(100 * time.Millisecond)
				startBtn.SetEnabled(true)
				stopBtn.SetEnabled(false)
				if serr == context.Canceled {
					statusLbl.SetText(fmt.Sprintf("已停止扫描（已完成 %d / %d，发现 %d 台设备，耗时 %s）", dp, tp, oc, elapsed))
				} else {
					statusLbl.SetText(fmt.Sprintf("扫描完成：共探测 %d 个地址，发现 %d 台在线设备，耗时 %s（双击/右键可进一步诊断）", tp, oc, elapsed))
				}
				tableCW.Invalidate()
			})
		}()
	}

	buildRemark := func(dev pinger.LANDevice) string {
		var parts []string
		if dev.DevType != "" && dev.DevType != "未知设备" {
			parts = append(parts, dev.DevType)
		}
		if dev.Vendor != "" {
			parts = append(parts, dev.Vendor)
		}
		if dev.Hostname != "" {
			parts = append(parts, dev.Hostname)
		}
		return strings.Join(parts, " · ")
	}

	importAll := func() {
		rows := sortAndFilter()
		if len(rows) == 0 {
			walk.MsgBox(dlg, "提示", "暂无可导入的在线设备", walk.MsgBoxIconInformation)
			return
		}
		lines := make([]string, 0, len(rows))
		for _, dev := range rows {
			rem := buildRemark(dev)
			if rem != "" {
				lines = append(lines, dev.IP+" # "+rem)
			} else {
				lines = append(lines, dev.IP)
			}
		}
		if onImport != nil {
			onImport(lines)
		}
		statusLbl.SetText(fmt.Sprintf("已将 %d 台在线设备（含厂商/主机名备注）导入主目标列表", len(lines)))
	}

	copyAll := func() {
		rows := sortAndFilter()
		if len(rows) == 0 {
			return
		}
		var b strings.Builder
		b.WriteString("IP\t延迟(ms)\tMAC\t厂商\t主机名\t设备推测\t端口特征\n")
		for _, dev := range rows {
			ps := make([]string, len(dev.OpenPorts))
			for i, p := range dev.OpenPorts {
				ps[i] = strconv.Itoa(p)
			}
			fmt.Fprintf(&b, "%s\t%.1f\t%s\t%s\t%s\t%s\t%s\n", dev.IP, dev.RTTMs, dev.MAC, tsvCell(dev.Vendor), tsvCell(dev.Hostname), tsvCell(dev.DevType), strings.Join(ps, ","))
		}
		_ = walk.Clipboard().SetText(b.String())
		statusLbl.SetText(fmt.Sprintf("已复制 %d 台设备信息 (TSV)", len(rows)))
	}

	exportCSV := func() {
		rows := sortAndFilter()
		if len(rows) == 0 {
			walk.MsgBox(dlg, "提示", "暂无可导出的在线设备", walk.MsgBoxIconInformation)
			return
		}
		fd := new(walk.FileDialog)
		fd.Title = "导出内网设备清单 CSV"
		fd.Filter = "CSV 文件 (*.csv)|*.csv|所有文件 (*.*)|*.*"
		fd.FilePath = fmt.Sprintf("lan-devices-%s.csv", time.Now().Format("20060102-150405"))
		ok, err := fd.ShowSave(dlg)
		if err != nil || !ok {
			return
		}
		if err := report.WriteLANCSV(fd.FilePath, rows); err != nil {
			walk.MsgBox(dlg, "写入失败", err.Error(), walk.MsgBoxIconError)
			return
		}
		statusLbl.SetText("已导出 CSV：" + fd.FilePath)
	}

	showDevMenu := func(idx int) {
		mu.Lock()
		if idx < 0 || idx >= len(viewCache) {
			mu.Unlock()
			return
		}
		dev := viewCache[idx]
		mu.Unlock()
		items := []gdi.MenuItem{
			{Title: "导入主目标列表", Action: func() {
				if onImport != nil {
					line := dev.IP
					if rem := buildRemark(dev); rem != "" {
						line += " # " + rem
					}
					onImport([]string{line})
					statusLbl.SetText("已导入：" + line)
				}
			}},
			{Title: "路由追踪 (Traceroute)", Action: func() {
				if onTrace != nil {
					onTrace(dev.IP)
				}
			}},
			{Title: "快速端口扫描", Action: func() {
				if onScan != nil {
					onScan(dev.IP)
				}
			}},
			{Title: "-"},
			{Title: "复制 IP (" + dev.IP + ")", Action: func() {
				_ = walk.Clipboard().SetText(dev.IP)
				statusLbl.SetText("已复制 IP：" + dev.IP)
			}},
		}
		if dev.MAC != "" {
			items = append(items, gdi.MenuItem{Title: "复制 MAC (" + dev.MAC + ")", Action: func() {
				_ = walk.Clipboard().SetText(dev.MAC)
				statusLbl.SetText("已复制 MAC：" + dev.MAC)
			}})
		}
		items = append(items, gdi.MenuItem{Title: "浏览器打开 http://" + dev.IP, Action: func() {
			_ = gdi.OpenHTTPURL(dlg.Handle(), "http://"+dev.IP)
		}})
		var pt win.POINT
		win.GetCursorPos(&pt)
		gdi.ShowPopupMenu(dlg.Handle(), pt.X, pt.Y, items)
	}

	startBtn = newModernButton("开始扫描", "scan", btnPrimary, startScan)
	stopBtn = newModernButton("停止", "stop", btnDangerSoft, stopScan)
	stopBtn.SetEnabled(false)
	importBtn = newModernButton("导入主列表", "import", btnSecondary, importAll)
	copyBtn = newModernButton("复制结果", "export", btnSecondary, copyAll)
	csvBtn = newModernButton("导出CSV", "export", btnSecondary, exportCSV)
	for _, b := range []*ModernButton{startBtn, stopBtn, importBtn, copyBtn, csvBtn} {
		b.parentBG = theme.Surface
		b.fontPx = 11
	}

	var topCard *walk.Composite
	err := d.Dialog{
		AssignTo:   &dlg,
		Title:      "内网设备辅助识别 — ARP / MAC 厂商 / NetBIOS / PTR",
		Background: d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()},
		Font:       d.Font{Family: theme.FontFamily, PointSize: 9},
		MinSize:    d.Size{Width: 980, Height: 580},
		Size:       d.Size{Width: 1060, Height: 620},
		Layout:     d.VBox{Margins: d.Margins{Left: 12, Top: 12, Right: 12, Bottom: 10}, Spacing: 10},
		Children: []d.Widget{
			d.Composite{
				AssignTo:   &topCard,
				Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
				Layout:     d.VBox{Margins: d.Margins{Left: 12, Top: 10, Right: 12, Bottom: 10}, Spacing: 8},
				Children: []d.Widget{
					d.Composite{
						Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
						Layout:     d.HBox{MarginsZero: true, Spacing: 8},
						Children: []d.Widget{
							d.TextLabel{Text: "网段/IP", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.LineEdit{AssignTo: &cidrEdit, Text: defaultCIDR, CueBanner: "如 192.168.1.0/24 或 192.168.1.1-254", MinSize: d.Size{Width: 200}},
							d.TextLabel{Text: "筛选", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.LineEdit{
								AssignTo:  &searchEdit,
								CueBanner: "IP / MAC / 厂商 / 主机名 / 类型…",
								StretchFactor: 1,
								OnTextChanged: func() {
									mu.Lock()
									scrollY = 0
									mu.Unlock()
									tableCW.Invalidate()
								},
							},
							d.TextLabel{Text: "并发", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.NumberEdit{AssignTo: &concEdit, MinValue: 1, MaxValue: 256, SpinButtonsVisible: true, MinSize: d.Size{Width: 52}},
							d.TextLabel{Text: "超时(ms)", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.NumberEdit{AssignTo: &timeoutEdit, MinValue: 100, MaxValue: 5000, SpinButtonsVisible: true, MinSize: d.Size{Width: 62}},
						},
					},
					d.Composite{
						Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
						Layout:     d.HBox{MarginsZero: true, Spacing: 10},
						Children: []d.Widget{
							d.CheckBox{AssignTo: &icmpChk, Text: "ICMP 延迟", Checked: true, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.CheckBox{AssignTo: &arpChk, Text: "ARP / MAC 厂商", Checked: true, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.CheckBox{AssignTo: &nbChk, Text: "NetBIOS 主机名", Checked: true, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.CheckBox{AssignTo: &ptrChk, Text: "PTR 反查", Checked: true, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.CheckBox{AssignTo: &portChk, Text: "常用端口特征", Checked: true, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.HSpacer{},
							fixedBtn(startBtn, 88, 28),
							fixedBtn(stopBtn, 60, 28),
							fixedBtn(importBtn, 92, 28),
							fixedBtn(copyBtn, 80, 28),
							fixedBtn(csvBtn, 78, 28),
						},
					},
				},
			},
			d.CustomWidget{
				AssignTo:            &tableCW,
				StretchFactor:       100,
				PaintMode:           d.PaintNoErase,
				InvalidatesOnResize: true,
				PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
					paintDevices(canvas.HDC())
					return nil
				},
				OnMouseMove: func(x, y int, _ walk.MouseButton) {
					s := dpiScale(tableCW)
					hdrH, rowH := sc(34, s), sc(36, s)
					mu.Lock()
					idx := -1
					if y >= hdrH {
						i := (y - hdrH + scrollY) / rowH
						if i >= 0 && i < len(viewCache) {
							idx = i
						}
					}
					changed := idx != hoverIdx
					hoverIdx = idx
					mu.Unlock()
					if changed {
						gdi.TrackMouseLeave(tableCW.Handle())
						tableCW.Invalidate()
					}
				},
				OnMouseDown: func(x, y int, button walk.MouseButton) {
					s := dpiScale(tableCW)
					hdrH, rowH := sc(34, s), sc(36, s)
					mu.Lock()
					idx := -1
					if y >= hdrH {
						i := (y - hdrH + scrollY) / rowH
						if i >= 0 && i < len(viewCache) {
							idx = i
						}
					}
					if idx >= 0 {
						selectedIdx = idx
					}
					mu.Unlock()
					if idx >= 0 {
						tableCW.Invalidate()
						if button == walk.RightButton {
							showDevMenu(idx)
						}
					}
				},
			},
			d.TextLabel{AssignTo: &statusLbl, NoPrefix: true, MinSize: d.Size{Height: 18}, Text: "就绪。已自动填入本机局域网网段；同网段下 ARP 可发现禁 Ping 设备，结合内置离线 OUI 厂商库自动识别路由器/交换机/监控/NAS/打印机。", TextColor: theme.TextSecondary.ToWalk(), Background: d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()}},
		},
	}.Create(owner)

	if err != nil || dlg == nil {
		if err != nil {
			walk.MsgBox(owner, "打开窗口失败", err.Error(), walk.MsgBoxIconError)
		}
		return
	}
	_ = concEdit.SetValue(64)
	_ = timeoutEdit.SetValue(450)
	applyDialogIcon(dlg)
	gdi.ApplyModernWindowStyle(dlg.Handle())
	installCardBackground(topCard.Handle())
	for _, b := range []*ModernButton{startBtn, stopBtn, importBtn, copyBtn, csvBtn} {
		b.Init()
	}
	installWheelAndLeave(tableCW.Handle(),
		func(delta int) {
			mu.Lock()
			step := sc(36, dpiScale(tableCW)) * 3
			if delta > 0 {
				scrollY -= step
			} else {
				scrollY += step
			}
			_, h := clientSize(tableCW.Handle())
			maxS := len(viewCache)*sc(36, dpiScale(tableCW)) - (h - sc(38, dpiScale(tableCW)))
			if maxS < 0 {
				maxS = 0
			}
			if scrollY > maxS {
				scrollY = maxS
			}
			if scrollY < 0 {
				scrollY = 0
			}
			mu.Unlock()
			tableCW.Invalidate()
		},
		func() {
			mu.Lock()
			changed := hoverIdx != -1
			hoverIdx = -1
			mu.Unlock()
			if changed {
				tableCW.Invalidate()
			}
		},
	)

	dlg.Closing().Attach(func(_ *bool, _ walk.CloseReason) {
		closed.Store(true)
		stopScan()
		uninstallSubclasses(topCard.Handle())
		uninstallSubclasses(tableCW.Handle())
		for _, b := range []*ModernButton{startBtn, stopBtn, importBtn, copyBtn, csvBtn} {
			uninstallSubclasses(b.cw.Handle())
		}
	})
	dlg.Run()
}

func deviceTypeColors(dt string, isGW bool) (bg, fg theme.Color) {
	if isGW {
		return theme.AccentSoft, theme.Accent
	}
	switch {
	case strings.Contains(dt, "监控"):
		return theme.AmberSoft, theme.AmberText
	case strings.Contains(dt, "交换机") || strings.Contains(dt, "路由器") || strings.Contains(dt, "防火墙") || strings.Contains(dt, "网络"):
		return theme.AccentSoft, theme.Accent
	case strings.Contains(dt, "NAS") || strings.Contains(dt, "存储") || strings.Contains(dt, "服务器") || strings.Contains(dt, "虚拟机"):
		return theme.TCPSoft, theme.TCPText
	case strings.Contains(dt, "打印机") || strings.Contains(dt, "物联网"):
		return theme.HTTPSoft, theme.HTTPText
	case strings.Contains(dt, "Windows") || strings.Contains(dt, "PC") || strings.Contains(dt, "终端"):
		return theme.GreenSoft, theme.GreenText
	default:
		return theme.SurfaceHover, theme.TextSecondary
	}
}
