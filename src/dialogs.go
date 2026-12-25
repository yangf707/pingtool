//go:build windows

package main

import (
	"context"
	"fmt"
	"math"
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

	"pingtool/internal/config"
	"pingtool/internal/gdi"
	"pingtool/internal/pinger"
	"pingtool/internal/theme"
)

// ---------- 1. 路由追踪 (Traceroute) 窗口 ----------

func openTraceDialog(owner walk.Form, initialHost string) {
	var dlg *walk.Dialog
	var hostEdit *walk.LineEdit
	var maxHopsEdit *walk.NumberEdit
	var timeoutEdit *walk.NumberEdit
	var ptrCheck *walk.CheckBox
	var tableCW *walk.CustomWidget
	var statusLbl *walk.TextLabel

	var mu sync.Mutex
	var hops []pinger.TraceHop
	var scrollY int
	var closed atomic.Bool
	var cancelFn context.CancelFunc
	var statusMsg = "输入目标主机或 IP 后点击“开始追踪”（使用原生 ICMP API，无需管理员权限）"

	var startBtn, stopBtn, copyBtn *ModernButton

	paintHops := func(hdc win.HDC) {
		w, h := clientSize(tableCW.Handle())
		s := dpiScale(tableCW)
		mu.Lock()
		snap := append([]pinger.TraceHop(nil), hops...)
		sy := scrollY
		mu.Unlock()

		gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
			g.FillRect(theme.CanvasBG, 0, 0, w, h)
			g.FillCard(0, 0, w, h, sc(10, s))

			hdrH := sc(32, s)
			rowH := sc(34, s)
			g.Clip(1, 1, w-2, hdrH)
			g.FillRoundRect(theme.SurfaceMuted, 1, 1, w-2, hdrH+sc(10, s), sc(10, s))
			g.ResetClip()
			g.DrawLine(theme.Border, 1, 1, hdrH, w-2, hdrH)

			cols := []struct {
				t string
				x float32
				w float32
				a int32
			}{
				{"跳数", 12, 46, gdi.AlignCenter},
				{"响应节点 IP", 62, 130, gdi.AlignNear},
				{"反向解析 (PTR)", 196, 175, gdi.AlignNear},
				{"探测1 / 2 / 3 (ms)", 375, 165, gdi.AlignCenter},
				{"平均", 544, 62, gdi.AlignFar},
				{"延迟分布", 616, 120, gdi.AlignNear},
				{"状态", 746, 86, gdi.AlignCenter},
			}
			for _, c := range cols {
				g.DrawText(c.t, theme.FontFamily, 11*s, false, theme.TextSecondary, c.x*s, 0, c.w*s, float32(hdrH), c.a, gdi.AlignCenter)
			}

			if len(snap) == 0 {
				g.DrawText("等待开始路由追踪…", theme.FontFamily, 12.5*s, false, theme.TextMuted, 0, float32(hdrH), float32(w), float32(h-hdrH), gdi.AlignCenter, gdi.AlignCenter)
				return
			}

			maxAvg := 10.0
			for _, hp := range snap {
				if hp.AvgMs > maxAvg {
					maxAvg = hp.AvgMs
				}
			}

			g.Clip(1, hdrH+1, w-2, h-hdrH-2)
			for i, hp := range snap {
				ry := hdrH + i*rowH - sy
				if ry+rowH < hdrH || ry > h {
					continue
				}
				if i%2 == 1 {
					g.FillRect(theme.SurfaceMuted, 1, ry, w-2, rowH)
				}
				g.DrawLine(theme.BorderLight, 1, sc(8, s), ry+rowH-1, w-sc(8, s), ry+rowH-1)

				g.DrawText(fmt.Sprintf("%d", hp.TTL), theme.MonoFamily, 11.5*s, true, theme.TextSecondary, cols[0].x*s, float32(ry), cols[0].w*s, float32(rowH), gdi.AlignCenter, gdi.AlignCenter)
				ipTxt := hp.IP
				ipCol := theme.TextPrimary
				if hp.Timeout || ipTxt == "" {
					ipTxt = "*  (超时无响应)"
					ipCol = theme.TextMuted
				}
				g.DrawText(ipTxt, theme.MonoFamily, 11.3*s, hp.Reached, ipCol, cols[1].x*s, float32(ry), cols[1].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)
				ptrTxt := hp.Hostname
				if ptrTxt == "" {
					ptrTxt = "-"
				}
				g.DrawText(ptrTxt, theme.MonoFamily, 10.2*s, false, theme.TextSecondary, cols[2].x*s, float32(ry), cols[2].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)

				var parts []string
				for _, rv := range hp.RTTs {
					if rv < 0 {
						parts = append(parts, "*")
					} else {
						parts = append(parts, fmt.Sprintf("%.0f", rv))
					}
				}
				g.DrawText(strings.Join(parts, " / "), theme.MonoFamily, 10.8*s, false, theme.TextPrimary, cols[3].x*s, float32(ry), cols[3].w*s, float32(rowH), gdi.AlignCenter, gdi.AlignCenter)

				avgTxt := "--"
				if !hp.Timeout {
					avgTxt = fmt.Sprintf("%.1f", hp.AvgMs)
				}
				g.DrawText(avgTxt, theme.MonoFamily, 11*s, true, theme.TextPrimary, cols[4].x*s, float32(ry), cols[4].w*s, float32(rowH), gdi.AlignFar, gdi.AlignCenter)

				// 延迟可视化条
				bx := sc(cols[5].x, s)
				bw := sc(cols[5].w, s)
				bh := sc(8, s)
				by := ry + (rowH-bh)/2
				g.FillRoundRect(theme.BorderLight, bx, by, bw, bh, 4)
				if !hp.Timeout {
					fw := int(float64(bw) * math.Min(hp.AvgMs/maxAvg, 1))
					if fw < 5 {
						fw = 5
					}
					barCol := theme.Accent
					if hp.Reached {
						barCol = theme.Green
					} else if hp.AvgMs > 120 {
						barCol = theme.Amber
					}
					g.FillRoundRect(barCol, bx, by, fw, bh, 4)
				}

				badgeTxt, bBG, bFG := "中间节点", theme.AccentSoft, theme.Accent
				if hp.Reached {
					badgeTxt, bBG, bFG = "目标到达", theme.GreenSoft, theme.GreenText
				} else if hp.Timeout {
					badgeTxt, bBG, bFG = "请求超时", theme.AmberSoft, theme.AmberText
				} else if hp.LossPct > 0 {
					badgeTxt, bBG, bFG = fmt.Sprintf("丢包 %.0f%%", hp.LossPct), theme.AmberSoft, theme.AmberText
				}
				g.DrawPill(badgeTxt, theme.FontFamily, 10*s, true, bBG, bFG, theme.Color(0), sc(cols[6].x+6, s), ry+(rowH-sc(20, s))/2, sc(20, s), sc(10, s))
			}
			g.ResetClip()
		})
	}

	stopTrace := func() {
		mu.Lock()
		fn := cancelFn
		cancelFn = nil
		mu.Unlock()
		if fn != nil {
			fn()
		}
	}

	startTrace := func() {
		rawHost := strings.TrimSpace(hostEdit.Text())
		host, herr := pinger.ValidateHost(rawHost)
		if herr != nil {
			walk.MsgBox(dlg, "提示", "目标地址无效："+herr.Error(), walk.MsgBoxIconWarning)
			return
		}
		stopTrace()
		ctx, cancel := context.WithCancel(context.Background())
		mu.Lock()
		cancelFn = cancel
		hops = nil
		scrollY = 0
		mu.Unlock()

		startBtn.SetEnabled(false)
		stopBtn.SetEnabled(true)
		statusLbl.SetText("正在追踪 " + host + " …")
		tableCW.Invalidate()

		opts := pinger.TraceOptions{
			MaxHops:      int(maxHopsEdit.Value()),
			ProbesPerHop: 3,
			Timeout:      time.Duration(timeoutEdit.Value()) * time.Millisecond,
			ResolvePTR:   ptrCheck.Checked(),
		}
		go func() {
			ip, err := pinger.TraceRoute(ctx, host, opts, func(hop pinger.TraceHop) {
				if closed.Load() {
					return
				}
				mu.Lock()
				hops = append(hops, hop)
				mu.Unlock()
				if closed.Load() || dlg.IsDisposed() {
					return
				}
				dlg.Synchronize(func() {
					if closed.Load() || dlg.IsDisposed() {
						return
					}
					statusLbl.SetText(fmt.Sprintf("正在追踪 %s：第 %d 跳 %s", host, hop.TTL, hop.IP))
					tableCW.Invalidate()
				})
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
				cnt := len(hops)
				reached := cnt > 0 && hops[cnt-1].Reached
				mu.Unlock()
				startBtn.SetEnabled(true)
				stopBtn.SetEnabled(false)
				ipStr := ""
				if ip != nil {
					ipStr = ip.String()
				}
				if err != nil && err != context.Canceled {
					statusLbl.SetText("追踪失败：" + err.Error())
				} else if err == context.Canceled {
					statusLbl.SetText("已停止追踪")
				} else if reached {
					statusLbl.SetText(fmt.Sprintf("追踪完成：%s (%s) 共 %d 跳到达目标", host, ipStr, cnt))
				} else {
					statusLbl.SetText(fmt.Sprintf("追踪结束：共 %d 跳（未在最大跳数内到达目标）", cnt))
				}
				tableCW.Invalidate()
			})
		}()
	}

	copyTrace := func() {
		mu.Lock()
		snap := append([]pinger.TraceHop(nil), hops...)
		mu.Unlock()
		if len(snap) == 0 {
			return
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Traceroute %s\n", strings.TrimSpace(hostEdit.Text()))
		for _, hp := range snap {
			if hp.Timeout {
				fmt.Fprintf(&b, "%2d  *\n", hp.TTL)
			} else {
				fmt.Fprintf(&b, "%2d  %-16s %-24s avg=%.1fms loss=%.0f%%\n", hp.TTL, hp.IP, hp.Hostname, hp.AvgMs, hp.LossPct)
			}
		}
		_ = walk.Clipboard().SetText(b.String())
		statusLbl.SetText("已复制路由追踪结果到剪贴板")
	}

	startBtn = newModernButton("开始追踪", "play", btnPrimary, startTrace)
	startBtn.parentBG = theme.Surface
	stopBtn = newModernButton("停止", "stop", btnDangerSoft, stopTrace)
	stopBtn.parentBG = theme.Surface
	stopBtn.SetEnabled(false)
	copyBtn = newModernButton("复制报告", "export", btnSecondary, copyTrace)
	copyBtn.parentBG = theme.Surface

	var topCard *walk.Composite
	err := d.Dialog{
		AssignTo:   &dlg,
		Title:      "路由追踪 (Traceroute) — 原生 ICMP",
		Background: d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()},
		Font:       d.Font{Family: theme.FontFamily, PointSize: 9},
		MinSize:    d.Size{Width: 880, Height: 540},
		Size:       d.Size{Width: 900, Height: 560},
		Layout:     d.VBox{Margins: d.Margins{Left: 12, Top: 12, Right: 12, Bottom: 10}, Spacing: 10},
		Children: []d.Widget{
			d.Composite{
				AssignTo:   &topCard,
				Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
				Layout:     d.HBox{Margins: d.Margins{Left: 12, Top: 10, Right: 12, Bottom: 10}, Spacing: 8},
				Children: []d.Widget{
					d.TextLabel{Text: "目标", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
					d.LineEdit{AssignTo: &hostEdit, Text: initialHost, CueBanner: "如 8.8.8.8 或 www.baidu.com", MinSize: d.Size{Width: 190}, StretchFactor: 1},
					d.TextLabel{Text: "最大跳数", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
					d.NumberEdit{AssignTo: &maxHopsEdit, MinValue: 1, MaxValue: 64, SpinButtonsVisible: true, MinSize: d.Size{Width: 56}},
					d.TextLabel{Text: "超时(ms)", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
					d.NumberEdit{AssignTo: &timeoutEdit, MinValue: 200, MaxValue: 10000, SpinButtonsVisible: true, MinSize: d.Size{Width: 68}},
					d.CheckBox{AssignTo: &ptrCheck, Text: "PTR反查", Checked: true, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
					startBtn.Declarative(86, 28, 0),
					stopBtn.Declarative(64, 28, 0),
					copyBtn.Declarative(78, 28, 0),
				},
			},
			d.CustomWidget{
				AssignTo:            &tableCW,
				StretchFactor:       100,
				PaintMode:           d.PaintNoErase,
				InvalidatesOnResize: true,
				PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
					paintHops(canvas.HDC())
					return nil
				},
			},
			d.TextLabel{AssignTo: &statusLbl, NoPrefix: true, Text: statusMsg, TextColor: theme.TextSecondary.ToWalk(), Background: d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()}},
		},
	}.Create(owner)

	if err != nil || dlg == nil {
		if err != nil {
			walk.MsgBox(owner, "打开窗口失败", err.Error(), walk.MsgBoxIconError)
		}
		return
	}
	_ = maxHopsEdit.SetValue(30)
	_ = timeoutEdit.SetValue(1500)
	applyDialogIcon(dlg)
	gdi.ApplyModernWindowStyle(dlg.Handle())
	installCardBackground(topCard.Handle())
	startBtn.Init()
	stopBtn.Init()
	copyBtn.Init()
	installWheelAndLeave(tableCW.Handle(), func(delta int) {
		mu.Lock()
		step := sc(34, dpiScale(tableCW)) * 2
		if delta > 0 {
			scrollY -= step
		} else {
			scrollY += step
		}
		_, h := clientSize(tableCW.Handle())
		maxS := len(hops)*sc(34, dpiScale(tableCW)) - (h - sc(36, dpiScale(tableCW)))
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
		stopTrace()
		uninstallSubclasses(topCard.Handle())
		uninstallSubclasses(tableCW.Handle())
		uninstallSubclasses(startBtn.cw.Handle())
		uninstallSubclasses(stopBtn.cw.Handle())
		uninstallSubclasses(copyBtn.cw.Handle())
	})
	dlg.Run()
}

// ---------- 2. 快速端口扫描 (Port Scanner) 窗口 ----------

func openPortScanDialog(owner walk.Form, initialHost string, onImport func([]string)) {
	var dlg *walk.Dialog
	var hostEdit *walk.LineEdit
	var portsEdit *walk.LineEdit
	var concEdit *walk.NumberEdit
	var timeoutEdit *walk.NumberEdit
	var bannerCheck *walk.CheckBox
	var onlyOpenCheck *walk.CheckBox
	var tableCW *walk.CustomWidget
	var statusLbl *walk.TextLabel

	const maxClosedKept = 2000

	var mu sync.Mutex
	var openList []pinger.PortResult
	var closedList []pinger.PortResult
	var closedDropped int
	var scrollY int
	var totalPorts int
	var donePorts int
	var openPorts int
	var scanStart time.Time
	var closed atomic.Bool
	var cancelFn context.CancelFunc
	var lastHost string

	var startBtn, stopBtn, importBtn, copyBtn *ModernButton

	defaultExpr := "21,22,23,25,53,80,110,135,139,143,443,445,1433,1521,3306,3389,5432,6379,8080,8443,9200,27017"

	visibleRows := func() []pinger.PortResult {
		mu.Lock()
		defer mu.Unlock()
		onlyOpen := onlyOpenCheck != nil && onlyOpenCheck.Checked()
		capLen := len(openList)
		if !onlyOpen {
			capLen += len(closedList)
		}
		out := make([]pinger.PortResult, 0, capLen)
		out = append(out, openList...)
		sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
		if !onlyOpen && len(closedList) > 0 {
			cl := make([]pinger.PortResult, len(closedList))
			copy(cl, closedList)
			sort.Slice(cl, func(i, j int) bool { return cl[i].Port < cl[j].Port })
			out = append(out, cl...)
		}
		return out
	}

	paintResults := func(hdc win.HDC) {
		w, h := clientSize(tableCW.Handle())
		s := dpiScale(tableCW)
		rows := visibleRows()
		mu.Lock()
		sy := scrollY
		dp, tp := donePorts, totalPorts
		mu.Unlock()

		gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
			g.FillRect(theme.CanvasBG, 0, 0, w, h)
			g.FillCard(0, 0, w, h, sc(10, s))

			hdrH := sc(32, s)
			rowH := sc(32, s)
			g.Clip(1, 1, w-2, hdrH)
			g.FillRoundRect(theme.SurfaceMuted, 1, 1, w-2, hdrH+sc(10, s), sc(10, s))
			g.ResetClip()
			g.DrawLine(theme.Border, 1, 1, hdrH, w-2, hdrH)
			if tp > 0 && dp > 0 {
				pw := int(float64(w-2) * math.Min(float64(dp)/float64(tp), 1))
				if pw > 0 {
					barCol := theme.Accent
					if dp >= tp {
						barCol = theme.Green
					}
					g.FillRect(barCol, 1, hdrH-sc(2, s), pw, sc(3, s))
				}
			}

			cols := []struct {
				t string
				x float32
				w float32
				a int32
			}{
				{"端口", 14, 68, gdi.AlignFar},
				{"常见服务", 94, 128, gdi.AlignNear},
				{"状态", 228, 78, gdi.AlignCenter},
				{"延迟(ms)", 312, 74, gdi.AlignFar},
				{"Banner / 响应摘要", 402, float32(w)/s - 418, gdi.AlignNear},
			}
			for _, c := range cols {
				g.DrawText(c.t, theme.FontFamily, 11*s, false, theme.TextSecondary, c.x*s, 0, c.w*s, float32(hdrH), c.a, gdi.AlignCenter)
			}

			if len(rows) == 0 {
				g.DrawText("暂无端口结果（默认仅展示开放端口，可取消勾选查看全部）", theme.FontFamily, 12*s, false, theme.TextMuted, 0, float32(hdrH), float32(w), float32(h-hdrH), gdi.AlignCenter, gdi.AlignCenter)
				return
			}

			g.Clip(1, hdrH+1, w-2, h-hdrH-2)
			for i, r := range rows {
				ry := hdrH + i*rowH - sy
				if ry+rowH < hdrH || ry > h {
					continue
				}
				if i%2 == 1 {
					g.FillRect(theme.SurfaceMuted, 1, ry, w-2, rowH)
				}
				g.DrawLine(theme.BorderLight, 1, sc(8, s), ry+rowH-1, w-sc(8, s), ry+rowH-1)

				g.DrawText(fmt.Sprintf("%d", r.Port), theme.MonoFamily, 11.5*s, true, theme.TextPrimary, cols[0].x*s, float32(ry), cols[0].w*s, float32(rowH), gdi.AlignFar, gdi.AlignCenter)
				g.DrawText(r.Service, theme.FontFamily, 11.2*s, false, theme.TextSecondary, cols[1].x*s, float32(ry), cols[1].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)
				if r.Open {
					g.DrawPill("● 开放", theme.FontFamily, 10*s, true, theme.GreenSoft, theme.GreenText, theme.GreenBord, sc(cols[2].x+4, s), ry+(rowH-sc(20, s))/2, sc(20, s), sc(10, s))
					g.DrawText(fmt.Sprintf("%.1f", r.RTTMs), theme.MonoFamily, 11.2*s, true, theme.GreenText, cols[3].x*s, float32(ry), cols[3].w*s, float32(rowH), gdi.AlignFar, gdi.AlignCenter)
				} else {
					g.DrawPill("关闭/超时", theme.FontFamily, 10*s, false, theme.SurfaceHover, theme.TextMuted, theme.Border, sc(cols[2].x, s), ry+(rowH-sc(20, s))/2, sc(20, s), sc(8, s))
					g.DrawText("--", theme.MonoFamily, 11*s, false, theme.TextMuted, cols[3].x*s, float32(ry), cols[3].w*s, float32(rowH), gdi.AlignFar, gdi.AlignCenter)
				}
				info := r.Banner
				if info == "" && !r.Open {
					info = "不可达或拒绝连接"
				} else if info == "" {
					info = "-"
				}
				g.DrawText(info, theme.MonoFamily, 10.2*s, false, theme.TextSecondary, cols[4].x*s, float32(ry), cols[4].w*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)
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
		rawHost := strings.TrimSpace(hostEdit.Text())
		host, herr := pinger.ValidateHost(rawHost)
		if herr != nil {
			walk.MsgBox(dlg, "提示", "目标地址无效："+herr.Error(), walk.MsgBoxIconWarning)
			return
		}
		ports, err := pinger.ParsePorts(portsEdit.Text())
		if err != nil {
			walk.MsgBox(dlg, "端口表达式无效", err.Error(), walk.MsgBoxIconWarning)
			return
		}
		stopScan()
		ctx, cancel := context.WithCancel(context.Background())
		mu.Lock()
		cancelFn = cancel
		openList = nil
		closedList = nil
		closedDropped = 0
		scrollY = 0
		totalPorts = len(ports)
		donePorts = 0
		openPorts = 0
		scanStart = time.Now()
		lastHost = host
		mu.Unlock()

		startBtn.SetEnabled(false)
		stopBtn.SetEnabled(true)
		statusLbl.SetText(fmt.Sprintf("正在扫描 %s 的 %d 个端口…", host, len(ports)))
		tableCW.Invalidate()

		conc := int(concEdit.Value())
		to := time.Duration(timeoutEdit.Value()) * time.Millisecond
		grab := bannerCheck.Checked()
		var lastNotify time.Time
		var notifyMu sync.Mutex
		go func() {
			ip, serr := pinger.ScanPorts(ctx, host, ports, conc, to, grab, func(res pinger.PortResult) {
				if closed.Load() {
					return
				}
				mu.Lock()
				if res.Open {
					openList = append(openList, res)
					openPorts++
				} else if len(closedList) < maxClosedKept {
					closedList = append(closedList, res)
				} else {
					closedDropped++
				}
				donePorts++
				dp, tp, op := donePorts, totalPorts, openPorts
				st := scanStart
				mu.Unlock()

				shouldNotify := res.Open || dp == tp
				if !shouldNotify {
					notifyMu.Lock()
					if time.Since(lastNotify) >= 120*time.Millisecond {
						lastNotify = time.Now()
						shouldNotify = true
					}
					notifyMu.Unlock()
				}
				if shouldNotify && !closed.Load() && !dlg.IsDisposed() {
					notifyMu.Lock()
					lastNotify = time.Now()
					notifyMu.Unlock()
					pct := float64(dp) / float64(tp) * 100
					elapsed := time.Since(st)
					etaStr := ""
					if dp > 0 && dp < tp && elapsed > time.Second {
						remain := time.Duration(float64(elapsed) * float64(tp-dp) / float64(dp))
						etaStr = fmt.Sprintf(" ｜ 预计剩余 %s", remain.Round(time.Second))
					}
					dlg.Synchronize(func() {
						if closed.Load() || dlg.IsDisposed() {
							return
						}
						statusLbl.SetText(fmt.Sprintf("扫描中：%d / %d (%.1f%%) ｜ 已发现开放端口 %d 个%s", dp, tp, pct, op, etaStr))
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
				dp, tp, op, drop := donePorts, totalPorts, openPorts, closedDropped
				elapsed := time.Since(scanStart).Round(100 * time.Millisecond)
				mu.Unlock()
				startBtn.SetEnabled(true)
				stopBtn.SetEnabled(false)
				dropNote := ""
				if drop > 0 {
					dropNote = fmt.Sprintf("（关闭/超时仅保留前 %d 条）", maxClosedKept)
				}
				ipStr := ""
				if ip != nil {
					ipStr = ip.String()
				}
				if serr != nil && serr != context.Canceled {
					statusLbl.SetText("扫描失败：" + serr.Error())
				} else if serr == context.Canceled {
					statusLbl.SetText(fmt.Sprintf("已停止扫描（已完成 %d / %d，开放 %d 个，耗时 %s）%s", dp, tp, op, elapsed, dropNote))
				} else {
					statusLbl.SetText(fmt.Sprintf("扫描完成：%s (%s) 共 %d 个端口，发现 %d 个开放，耗时 %s%s", host, ipStr, tp, op, elapsed, dropNote))
				}
				tableCW.Invalidate()
			})
		}()
	}

	importOpen := func() {
		mu.Lock()
		opCopy := make([]pinger.PortResult, len(openList))
		copy(opCopy, openList)
		lh := lastHost
		mu.Unlock()
		sort.Slice(opCopy, func(i, j int) bool { return opCopy[i].Port < opCopy[j].Port })
		lines := make([]string, 0, len(opCopy))
		for _, r := range opCopy {
			svc := ""
			if r.Service != "" && r.Service != "-" {
				svc = " # " + r.Service
			}
			lines = append(lines, net.JoinHostPort(lh, strconv.Itoa(r.Port))+svc)
		}
		if len(lines) == 0 {
			walk.MsgBox(dlg, "提示", "暂无已发现的开放端口", walk.MsgBoxIconInformation)
			return
		}
		if onImport != nil {
			onImport(lines)
		}
		statusLbl.SetText(fmt.Sprintf("已将 %d 个开放端口导入主目标列表", len(lines)))
	}

	copyOpen := func() {
		mu.Lock()
		opCopy := make([]pinger.PortResult, len(openList))
		copy(opCopy, openList)
		lh := lastHost
		mu.Unlock()
		sort.Slice(opCopy, func(i, j int) bool { return opCopy[i].Port < opCopy[j].Port })
		lines := make([]string, 0, len(opCopy))
		for _, r := range opCopy {
			lines = append(lines, fmt.Sprintf("%s:%d (%s) %.1fms %s", lh, r.Port, r.Service, r.RTTMs, r.Banner))
		}
		if len(lines) == 0 {
			return
		}
		_ = walk.Clipboard().SetText(strings.Join(lines, "\n"))
		statusLbl.SetText(fmt.Sprintf("已复制 %d 条开放端口结果", len(lines)))
	}

	startBtn = newModernButton("开始扫描", "scan", btnPrimary, startScan)
	startBtn.parentBG = theme.Surface
	stopBtn = newModernButton("停止", "stop", btnDangerSoft, stopScan)
	stopBtn.parentBG = theme.Surface
	stopBtn.SetEnabled(false)
	importBtn = newModernButton("导入主列表", "import", btnSecondary, importOpen)
	importBtn.parentBG = theme.Surface
	copyBtn = newModernButton("复制开放", "export", btnSecondary, copyOpen)
	copyBtn.parentBG = theme.Surface

	presetBtns := []*ModernButton{
		newModernButton("常用运维", "", btnGhost, func() { portsEdit.SetText(defaultExpr) }),
		newModernButton("Web服务", "", btnGhost, func() { portsEdit.SetText("80,443,8000,8080,8081,8443,8888,9000,3000,5000") }),
		newModernButton("数据库", "", btnGhost, func() { portsEdit.SetText("1433,1521,3306,5432,6379,9200,11211,27017") }),
		newModernButton("远程管理", "", btnGhost, func() { portsEdit.SetText("22,23,3389,5900,5985,5986") }),
		newModernButton("中间件", "", btnGhost, func() { portsEdit.SetText("2181,2375,2379,5672,6443,8848,9090,9092,15672") }),
		newModernButton("全端口", "", btnToggle, func() {
			portsEdit.SetText("1-65535")
			_ = concEdit.SetValue(400)
			_ = timeoutEdit.SetValue(300)
			statusLbl.SetText("已填入全端口 1-65535（建议并发 300-600、内网超时 200-400ms，点击“开始扫描”执行）")
		}),
	}
	presetBtns[5].SetActive(true)
	for _, pb := range presetBtns {
		pb.parentBG = theme.Surface
		pb.fontPx = 11
	}

	var topCard *walk.Composite
	err := d.Dialog{
		AssignTo:   &dlg,
		Title:      "快速 TCP 端口扫描器",
		Background: d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()},
		Font:       d.Font{Family: theme.FontFamily, PointSize: 9},
		MinSize:    d.Size{Width: 880, Height: 540},
		Size:       d.Size{Width: 920, Height: 560},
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
							d.TextLabel{Text: "目标", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.LineEdit{AssignTo: &hostEdit, Text: initialHost, CueBanner: "IP 或域名", MinSize: d.Size{Width: 160}, MaxSize: d.Size{Width: 220}},
							d.TextLabel{Text: "端口", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.LineEdit{AssignTo: &portsEdit, Text: defaultExpr, CueBanner: "如 22,80,443,8000-8090 或 all (1-65535)", StretchFactor: 1},
						},
					},
					d.Composite{
						Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
						Layout:     d.HBox{MarginsZero: true, Spacing: 5},
						Children: []d.Widget{
							d.TextLabel{Text: "快捷端口：", TextColor: theme.TextSecondary.ToWalk(), Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							presetBtns[0].Declarative(62, 24, 0),
							presetBtns[1].Declarative(58, 24, 0),
							presetBtns[2].Declarative(52, 24, 0),
							presetBtns[3].Declarative(62, 24, 0),
							presetBtns[4].Declarative(52, 24, 0),
							presetBtns[5].Declarative(56, 24, 0),
							d.HSpacer{},
							d.TextLabel{Text: "并发", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.NumberEdit{AssignTo: &concEdit, MinValue: 1, MaxValue: 1024, SpinButtonsVisible: true, MinSize: d.Size{Width: 56}},
							d.TextLabel{Text: "超时(ms)", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.NumberEdit{AssignTo: &timeoutEdit, MinValue: 50, MaxValue: 10000, SpinButtonsVisible: true, MinSize: d.Size{Width: 64}},
						},
					},
					d.Composite{
						Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
						Layout:     d.HBox{MarginsZero: true, Spacing: 8},
						Children: []d.Widget{
							d.CheckBox{AssignTo: &bannerCheck, Text: "抓取 Banner 预览", Checked: true, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.CheckBox{AssignTo: &onlyOpenCheck, Text: "仅显示开放端口", Checked: true, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}, OnCheckedChanged: func() {
								mu.Lock()
								scrollY = 0
								mu.Unlock()
								tableCW.Invalidate()
							}},
							d.HSpacer{},
							startBtn.Declarative(86, 28, 0),
							stopBtn.Declarative(64, 28, 0),
							importBtn.Declarative(88, 28, 0),
							copyBtn.Declarative(78, 28, 0),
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
			d.TextLabel{AssignTo: &statusLbl, NoPrefix: true, MinSize: d.Size{Height: 18}, Text: "就绪。支持 22,80,443,8000-8090 或 all / * / 1-65535（全端口）。", TextColor: theme.TextSecondary.ToWalk(), Background: d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()}},
		},
	}.Create(owner)

	if err != nil || dlg == nil {
		if err != nil {
			walk.MsgBox(owner, "打开窗口失败", err.Error(), walk.MsgBoxIconError)
		}
		return
	}
	_ = concEdit.SetValue(80)
	_ = timeoutEdit.SetValue(800)
	applyDialogIcon(dlg)
	gdi.ApplyModernWindowStyle(dlg.Handle())
	installCardBackground(topCard.Handle())
	for _, b := range append(presetBtns, startBtn, stopBtn, importBtn, copyBtn) {
		b.Init()
	}
	installWheelAndLeave(tableCW.Handle(), func(delta int) {
		rows := visibleRows()
		mu.Lock()
		step := sc(32, dpiScale(tableCW)) * 3
		if delta > 0 {
			scrollY -= step
		} else {
			scrollY += step
		}
		_, h := clientSize(tableCW.Handle())
		maxS := len(rows)*sc(32, dpiScale(tableCW)) - (h - sc(36, dpiScale(tableCW)))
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
		stopScan()
		uninstallSubclasses(topCard.Handle())
		uninstallSubclasses(tableCW.Handle())
		for _, b := range append(presetBtns, startBtn, stopBtn, importBtn, copyBtn) {
			uninstallSubclasses(b.cw.Handle())
		}
	})
	dlg.Run()
}

// ---------- 3. 分组预设管理窗口 ----------

func openPresetsDialog(owner walk.Form, currentTargets string, cfg *config.Settings, onLoad func(string), onSaved func()) {
	var dlg *walk.Dialog
	var listBox *walk.ListBox
	var nameEdit *walk.LineEdit
	var previewEdit *walk.TextEdit

	names := func() []string {
		out := make([]string, len(cfg.Presets))
		for i, p := range cfg.Presets {
			out[i] = p.Name
		}
		return out
	}

	refreshList := func(selectIdx int) {
		_ = listBox.SetModel(names())
		if len(cfg.Presets) > 0 {
			if selectIdx < 0 || selectIdx >= len(cfg.Presets) {
				selectIdx = 0
			}
			_ = listBox.SetCurrentIndex(selectIdx)
			nameEdit.SetText(cfg.Presets[selectIdx].Name)
			previewEdit.SetText(strings.ReplaceAll(cfg.Presets[selectIdx].Targets, "\n", "\r\n"))
		} else {
			nameEdit.SetText("")
			previewEdit.SetText("")
		}
	}

	var loadBtn, saveNewBtn, overwriteBtn, delBtn *ModernButton
	loadBtn = newModernButton("载入到主窗口", "play", btnPrimary, func() {
		idx := listBox.CurrentIndex()
		if idx < 0 || idx >= len(cfg.Presets) {
			return
		}
		if onLoad != nil {
			onLoad(cfg.Presets[idx].Targets)
		}
		dlg.Accept()
	})
	saveNewBtn = newModernButton("用当前目标新建", "preset", btnSecondary, func() {
		if len(cfg.Presets) >= 100 {
			walk.MsgBox(dlg, "提示", "预设数量已达上限（100 个）", walk.MsgBoxIconWarning)
			return
		}
		name := pinger.SanitizeText(nameEdit.Text(), 80)
		if name == "" {
			walk.MsgBox(dlg, "提示", "请输入预设名称", walk.MsgBoxIconWarning)
			return
		}
		tgt := strings.TrimSpace(strings.ReplaceAll(currentTargets, "\r\n", "\n"))
		if tgt == "" {
			walk.MsgBox(dlg, "提示", "主窗口目标列表为空", walk.MsgBoxIconWarning)
			return
		}
		cfg.Presets = append(cfg.Presets, config.Preset{Name: name, Targets: tgt})
		if onSaved != nil {
			onSaved()
		}
		refreshList(len(cfg.Presets) - 1)
	})
	overwriteBtn = newModernButton("覆盖所选", "retry", btnSecondary, func() {
		idx := listBox.CurrentIndex()
		if idx < 0 || idx >= len(cfg.Presets) {
			return
		}
		name := pinger.SanitizeText(nameEdit.Text(), 80)
		if name == "" {
			name = cfg.Presets[idx].Name
		}
		cfg.Presets[idx] = config.Preset{
			Name:    name,
			Targets: strings.TrimSpace(strings.ReplaceAll(previewEdit.Text(), "\r\n", "\n")),
		}
		if onSaved != nil {
			onSaved()
		}
		refreshList(idx)
	})
	delBtn = newModernButton("删除", "trash", btnDangerSoft, func() {
		idx := listBox.CurrentIndex()
		if idx < 0 || idx >= len(cfg.Presets) {
			return
		}
		cfg.Presets = append(cfg.Presets[:idx], cfg.Presets[idx+1:]...)
		if onSaved != nil {
			onSaved()
		}
		refreshList(idx - 1)
	})
	for _, b := range []*ModernButton{loadBtn, saveNewBtn, overwriteBtn, delBtn} {
		b.parentBG = theme.Surface
	}

	var card *walk.Composite
	err := d.Dialog{
		AssignTo:   &dlg,
		Title:      "目标分组预设管理",
		Background: d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()},
		Font:       d.Font{Family: theme.FontFamily, PointSize: 9},
		MinSize:    d.Size{Width: 720, Height: 450},
		Size:       d.Size{Width: 740, Height: 470},
		Layout:     d.VBox{Margins: d.Margins{Left: 12, Top: 12, Right: 12, Bottom: 12}, Spacing: 10},
		Children: []d.Widget{
			d.Composite{
				AssignTo:      &card,
				StretchFactor: 100,
				Background:    d.SolidColorBrush{Color: theme.Surface.ToWalk()},
				Layout:        d.HBox{Margins: d.Margins{Left: 14, Top: 12, Right: 14, Bottom: 12}, Spacing: 12},
				Children: []d.Widget{
					d.Composite{
						Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
						MinSize:    d.Size{Width: 235, Height: 380},
						Layout:     d.VBox{MarginsZero: true, Spacing: 6},
						Children: []d.Widget{
							d.TextLabel{Text: "已保存分组", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}, Font: d.Font{Family: theme.FontFamily, PointSize: 9, Bold: true}},
							d.ListBox{
								AssignTo:      &listBox,
								MinSize:       d.Size{Width: 235, Height: 340},
								StretchFactor: 100,
								OnCurrentIndexChanged: func() {
									idx := listBox.CurrentIndex()
									if idx >= 0 && idx < len(cfg.Presets) {
										nameEdit.SetText(cfg.Presets[idx].Name)
										previewEdit.SetText(strings.ReplaceAll(cfg.Presets[idx].Targets, "\n", "\r\n"))
									}
								},
							},
						},
					},
					d.Composite{
						Background:    d.SolidColorBrush{Color: theme.Surface.ToWalk()},
						MinSize:       d.Size{Height: 380},
						StretchFactor: 100,
						Layout:        d.VBox{MarginsZero: true, Spacing: 6},
						Children: []d.Widget{
							d.TextLabel{Text: "分组名称", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.LineEdit{AssignTo: &nameEdit, CueBanner: "输入新分组名称…"},
							d.TextLabel{Text: "目标内容（可直接编辑并点“覆盖所选”保存）", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.TextEdit{AssignTo: &previewEdit, VScroll: true, MinSize: d.Size{Height: 240}, StretchFactor: 100},
							d.Composite{
								Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
								MinSize:    d.Size{Height: 28},
								MaxSize:    d.Size{Height: 28},
								Layout:     d.HBox{MarginsZero: true, Spacing: 6},
								Children: []d.Widget{
									loadBtn.Declarative(100, 28, 1),
									saveNewBtn.Declarative(104, 28, 1),
									overwriteBtn.Declarative(76, 28, 0),
									delBtn.Declarative(60, 28, 0),
								},
							},
						},
					},
				},
			},
		},
	}.Create(owner)

	if err != nil || dlg == nil {
		if err != nil {
			walk.MsgBox(owner, "打开窗口失败", err.Error(), walk.MsgBoxIconError)
		}
		return
	}
	applyDialogIcon(dlg)
	gdi.ApplyModernWindowStyle(dlg.Handle())
	installCardBackground(card.Handle())
	for _, b := range []*ModernButton{loadBtn, saveNewBtn, overwriteBtn, delBtn} {
		b.Init()
	}
	refreshList(0)
	dlg.Closing().Attach(func(_ *bool, _ walk.CloseReason) {
		uninstallSubclasses(card.Handle())
		for _, b := range []*ModernButton{loadBtn, saveNewBtn, overwriteBtn, delBtn} {
			uninstallSubclasses(b.cw.Handle())
		}
	})
	dlg.Run()
}

// ---------- 4. 告警设置与事件记录窗口 ----------

func openAlertsDialog(owner walk.Form, cfg *config.Settings, events []pinger.AlertEvent, onClear func(), onApply func()) {
	var dlg *walk.Dialog
	var enableChk, soundChk, insecureChk *walk.CheckBox
	var consecEdit, coolEdit *walk.NumberEdit
	var lossEdit *walk.NumberEdit
	var listCW *walk.CustomWidget
	var scrollY int
	curEvents := append([]pinger.AlertEvent(nil), events...)

	var saveBtn, clearBtn *ModernButton
	saveBtn = newModernButton("保存设置", "play", btnPrimary, func() {
		cfg.AlertEnabled = enableChk.Checked()
		cfg.AlertSound = soundChk.Checked()
		cfg.InsecureHTTPS = insecureChk.Checked()
		cfg.AlertConsecFail = int(consecEdit.Value())
		cfg.AlertLossPct = lossEdit.Value()
		cfg.AlertCooldownS = int(coolEdit.Value())
		if onApply != nil {
			onApply()
		}
		dlg.Accept()
	})
	clearBtn = newModernButton("清空记录", "trash", btnDangerSoft, func() {
		curEvents = nil
		scrollY = 0
		if onClear != nil {
			onClear()
		}
		listCW.Invalidate()
	})
	saveBtn.parentBG = theme.Surface
	clearBtn.parentBG = theme.Surface

	paintEvents := func(hdc win.HDC) {
		w, h := clientSize(listCW.Handle())
		s := dpiScale(listCW)
		gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
			g.FillRect(theme.CanvasBG, 0, 0, w, h)
			g.FillCard(0, 0, w, h, sc(10, s))

			hdrH := sc(32, s)
			rowH := sc(32, s)
			g.Clip(1, 1, w-2, hdrH)
			g.FillRoundRect(theme.SurfaceMuted, 1, 1, w-2, hdrH+sc(10, s), sc(10, s))
			g.ResetClip()
			g.DrawLine(theme.Border, 1, 1, hdrH, w-2, hdrH)
			g.DrawText("告警事件记录", theme.FontFamily, 11.2*s, true, theme.TextPrimary, float32(sc(14, s)), 0, 200*s, float32(hdrH), gdi.AlignNear, gdi.AlignCenter)
			g.DrawText(fmt.Sprintf("共 %d 条", len(curEvents)), theme.FontFamily, 10.5*s, false, theme.TextMuted, float32(w-sc(100, s)), 0, 86*s, float32(hdrH), gdi.AlignFar, gdi.AlignCenter)

			if len(curEvents) == 0 {
				g.DrawText("暂无告警或恢复事件", theme.FontFamily, 12*s, false, theme.TextMuted, 0, float32(hdrH), float32(w), float32(h-hdrH), gdi.AlignCenter, gdi.AlignCenter)
				return
			}
			g.Clip(1, hdrH+1, w-2, h-hdrH-2)
			for i := 0; i < len(curEvents); i++ {
				ev := curEvents[len(curEvents)-1-i] // 最新在上
				ry := hdrH + i*rowH - scrollY
				if ry+rowH < hdrH || ry > h {
					continue
				}
				g.DrawLine(theme.BorderLight, 1, sc(10, s), ry+rowH-1, w-sc(10, s), ry+rowH-1)
				lbl, bg, fg := "告警", theme.AmberSoft, theme.AmberText
				switch ev.Level {
				case "error":
					lbl, bg, fg = "故障", theme.RedSoft, theme.RedText
				case "ok":
					lbl, bg, fg = "恢复", theme.GreenSoft, theme.GreenText
				}
				g.DrawPill(lbl, theme.FontFamily, 9.8*s, true, bg, fg, theme.Color(0), sc(12, s), ry+(rowH-sc(19, s))/2, sc(19, s), sc(9, s))
				g.DrawText(ev.At.Format("15:04:05"), theme.MonoFamily, 10.5*s, false, theme.TextMuted, float32(sc(66, s)), float32(ry), 68*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)
				tgt := ev.Target
				if ev.Alias != "" {
					tgt += " (" + ev.Alias + ")"
				}
				g.DrawText(tgt, theme.FontFamily, 11*s, true, theme.TextPrimary, float32(sc(138, s)), float32(ry), 200*s, float32(rowH), gdi.AlignNear, gdi.AlignCenter)
				g.DrawText(ev.Message, theme.FontFamily, 10.8*s, false, theme.TextSecondary, float32(sc(344, s)), float32(ry), float32(w-sc(356, s)), float32(rowH), gdi.AlignNear, gdi.AlignCenter)
			}
			g.ResetClip()
		})
	}

	var topCard *walk.Composite
	err := d.Dialog{
		AssignTo:   &dlg,
		Title:      "告警与高级设置",
		Background: d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()},
		Font:       d.Font{Family: theme.FontFamily, PointSize: 9},
		MinSize:    d.Size{Width: 680, Height: 460},
		Size:       d.Size{Width: 720, Height: 480},
		Layout:     d.VBox{Margins: d.Margins{Left: 12, Top: 12, Right: 12, Bottom: 12}, Spacing: 10},
		Children: []d.Widget{
			d.Composite{
				AssignTo:   &topCard,
				Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
				Layout:     d.VBox{Margins: d.Margins{Left: 14, Top: 12, Right: 14, Bottom: 12}, Spacing: 8},
				Children: []d.Widget{
					d.Composite{
						Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
						Layout:     d.HBox{MarginsZero: true, Spacing: 16},
						Children: []d.Widget{
							d.CheckBox{AssignTo: &enableChk, Text: "启用告警记录", Checked: cfg.AlertEnabled, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.CheckBox{AssignTo: &soundChk, Text: "故障/告警提示音", Checked: cfg.AlertSound, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.CheckBox{AssignTo: &insecureChk, Text: "忽略 HTTPS 证书校验（内网自签）", Checked: cfg.InsecureHTTPS, Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
						},
					},
					d.Composite{
						Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()},
						Layout:     d.HBox{MarginsZero: true, Spacing: 8},
						Children: []d.Widget{
							d.TextLabel{Text: "连续失败触发", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.NumberEdit{AssignTo: &consecEdit, MinValue: 1, MaxValue: 100, SpinButtonsVisible: true, MinSize: d.Size{Width: 54}},
							d.TextLabel{Text: "丢包阈值(%)", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.NumberEdit{AssignTo: &lossEdit, MinValue: 0, MaxValue: 100, SpinButtonsVisible: true, MinSize: d.Size{Width: 58}},
							d.TextLabel{Text: "冷却(秒)", Background: d.SolidColorBrush{Color: theme.Surface.ToWalk()}},
							d.NumberEdit{AssignTo: &coolEdit, MinValue: 3, MaxValue: 600, SpinButtonsVisible: true, MinSize: d.Size{Width: 56}},
							d.HSpacer{},
							clearBtn.Declarative(74, 28, 0),
							saveBtn.Declarative(84, 28, 0),
						},
					},
				},
			},
			d.CustomWidget{
				AssignTo:            &listCW,
				StretchFactor:       100,
				PaintMode:           d.PaintNoErase,
				InvalidatesOnResize: true,
				PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
					paintEvents(canvas.HDC())
					return nil
				},
			},
		},
	}.Create(owner)

	if err != nil || dlg == nil {
		if err != nil {
			walk.MsgBox(owner, "打开窗口失败", err.Error(), walk.MsgBoxIconError)
		}
		return
	}
	_ = consecEdit.SetValue(float64(cfg.AlertConsecFail))
	_ = lossEdit.SetValue(cfg.AlertLossPct)
	_ = coolEdit.SetValue(float64(cfg.AlertCooldownS))
	applyDialogIcon(dlg)
	gdi.ApplyModernWindowStyle(dlg.Handle())
	installCardBackground(topCard.Handle())
	saveBtn.Init()
	clearBtn.Init()
	installWheelAndLeave(listCW.Handle(), func(delta int) {
		step := sc(32, dpiScale(listCW)) * 3
		if delta > 0 {
			scrollY -= step
		} else {
			scrollY += step
		}
		_, h := clientSize(listCW.Handle())
		maxS := len(curEvents)*sc(32, dpiScale(listCW)) - (h - sc(36, dpiScale(listCW)))
		if maxS < 0 {
			maxS = 0
		}
		if scrollY > maxS {
			scrollY = maxS
		}
		if scrollY < 0 {
			scrollY = 0
		}
		listCW.Invalidate()
	}, nil)

	dlg.Closing().Attach(func(_ *bool, _ walk.CloseReason) {
		uninstallSubclasses(topCard.Handle())
		uninstallSubclasses(listCW.Handle())
		uninstallSubclasses(saveBtn.cw.Handle())
		uninstallSubclasses(clearBtn.cw.Handle())
	})
	dlg.Run()
}
