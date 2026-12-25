//go:build windows

package main

import (
	"fmt"
	"math"
	"time"

	"github.com/lxn/walk"
	d "github.com/lxn/walk/declarative"
	"github.com/lxn/win"

	"pingtool/internal/gdi"
	"pingtool/internal/pinger"
	"pingtool/internal/theme"
)

type hitRect struct {
	x, y, w, h int
}

func (r hitRect) contains(px, py int) bool {
	return px >= r.x && px <= r.x+r.w && py >= r.y && py <= r.y+r.h
}

type chartTab uint8

const (
	tabLine chartTab = iota
	tabHist
	tabLog
)

type DetailPanel struct {
	cw          *walk.CustomWidget
	hasTarget   bool
	st          pinger.TargetStatus
	probes      []pinger.Probe
	thresholdMs float64

	activeTab chartTab
	hoverX    int
	hoverY    int
	mouseIn   bool

	// 动态计算点击热区
	copyIPRect  hitRect
	tabRects    [3]hitRect
	actTrace    hitRect
	actScan     hitRect
	actRetest   hitRect
	gridRect    hitRect
	gridCells   []probeHit
	chartPlot   hitRect
	chartPoints []chartPtHit

	onCopyIP func(ip string)
	onTrace  func(host string)
	onScan   func(host string)
	onRetest func(origIdx int)
}

type probeHit struct {
	rect  hitRect
	probe pinger.Probe
}

type chartPtHit struct {
	x, y  int
	probe pinger.Probe
}

func newDetailPanel() *DetailPanel {
	return &DetailPanel{activeTab: tabLine}
}

func (dp *DetailPanel) Init() {
	if dp.cw == nil {
		return
	}
	installHoverLeave(dp.cw.Handle(), func() {
		if dp.mouseIn {
			dp.mouseIn = false
			dp.cw.Invalidate()
		}
	})
}

func (dp *DetailPanel) Declarative() d.CustomWidget {
	return d.CustomWidget{
		AssignTo:            &dp.cw,
		MinSize:             d.Size{Width: 340, Height: 240},
		PaintMode:           d.PaintNoErase,
		InvalidatesOnResize: true,
		PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
			dp.paint(canvas.HDC())
			return nil
		},
		OnMouseMove: func(x, y int, _ walk.MouseButton) {
			dp.mouseIn = true
			dp.hoverX = x
			dp.hoverY = y
			gdi.TrackMouseLeave(dp.cw.Handle())
			dp.cw.Invalidate()
		},
		OnMouseDown: func(x, y int, button walk.MouseButton) {
			if button != walk.LeftButton || !dp.hasTarget {
				return
			}
			for i := 0; i < 3; i++ {
				if dp.tabRects[i].contains(x, y) {
					if dp.activeTab != chartTab(i) {
						dp.activeTab = chartTab(i)
						dp.cw.Invalidate()
					}
					return
				}
			}
			if dp.copyIPRect.contains(x, y) && dp.st.Resolved != nil && dp.onCopyIP != nil {
				dp.onCopyIP(dp.st.Resolved.String())
				return
			}
			if dp.actTrace.contains(x, y) && dp.onTrace != nil {
				dp.onTrace(dp.st.Target.Host)
				return
			}
			if dp.actScan.contains(x, y) && dp.onScan != nil {
				dp.onScan(dp.st.Target.Host)
				return
			}
			if dp.actRetest.contains(x, y) && dp.onRetest != nil {
				dp.onRetest(dp.st.OrigIndex)
				return
			}
		},
	}
}

func (dp *DetailPanel) Update(has bool, st pinger.TargetStatus, probes []pinger.Probe, thresholdMs float64) {
	dp.hasTarget = has
	dp.st = st
	dp.probes = probes
	dp.thresholdMs = thresholdMs
	if dp.cw != nil {
		dp.cw.Invalidate()
	}
}

func (dp *DetailPanel) paint(hdc win.HDC) {
	w, h := clientSize(dp.cw.Handle())
	s := dpiScale(dp.cw)
	dp.gridCells = dp.gridCells[:0]
	dp.chartPoints = dp.chartPoints[:0]
	dp.copyIPRect = hitRect{}
	dp.actTrace, dp.actScan, dp.actRetest = hitRect{}, hitRect{}, hitRect{}

	gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
		g.FillRect(theme.CanvasBG, 0, 0, w, h)
		g.FillCard(0, 0, w, h, sc(10, s))

		pad := sc(14, s)
		innerW := w - pad*2

		if !dp.hasTarget {
			g.DrawText("选择左侧目标查看详情", theme.FontFamily, 14*s, true, theme.TextSecondary, 0, float32(h/2-sc(20, s)), float32(w), float32(sc(24, s)), gdi.AlignCenter, gdi.AlignCenter)
			g.DrawText("可查看实时热力格、延迟曲线、直方图与统计指标", theme.FontFamily, 11.2*s, false, theme.TextMuted, 0, float32(h/2+sc(6, s)), float32(w), float32(sc(20, s)), gdi.AlignCenter, gdi.AlignCenter)
			return
		}

		st := dp.st
		y := sc(10, s)

		// --- 头部：协议徽标 + 目标名称 + 复制 IP ---
		protoBG, protoFG := theme.ICMPSoft, theme.ICMPText
		switch st.Target.Kind {
		case pinger.KindTCP:
			protoBG, protoFG = theme.TCPSoft, theme.TCPText
		case pinger.KindHTTP:
			protoBG, protoFG = theme.HTTPSoft, theme.HTTPText
		}
		pw := g.DrawPill(st.Target.Kind.String(), theme.FontFamily, 9.8*s, true, protoBG, protoFG, theme.Color(0), pad, y+sc(2, s), sc(18, s), sc(8, s))

		copyW := 0
		if st.Resolved != nil {
			txt := "复制 IP"
			copyW = int(math.Ceil(float64(g.MeasureTextWidth(txt, theme.FontFamily, 10*s, false)))) + sc(12, s)
			cx := w - pad - copyW
			dp.copyIPRect = hitRect{cx, y + sc(1, s), copyW, sc(19, s)}
			bg := theme.SurfaceMuted
			if dp.mouseIn && dp.copyIPRect.contains(dp.hoverX, dp.hoverY) {
				bg = theme.SurfaceHover
			}
			g.FillRoundRect(bg, cx, y+sc(1, s), copyW, sc(19, s), sc(5, s))
			g.DrawRoundRect(theme.Border, 1, cx, y+sc(1, s), copyW-1, sc(18, s), sc(5, s))
			g.DrawText(txt, theme.FontFamily, 10*s, false, theme.TextSecondary, float32(cx), float32(y+sc(1, s)), float32(copyW), float32(sc(19, s)), gdi.AlignCenter, gdi.AlignCenter)
		}

		titleX := pad + pw + sc(7, s)
		titleW := innerW - pw - sc(7, s) - copyW - sc(6, s)
		g.DrawText(st.Target.Label(), theme.FontFamily, 13*s, true, theme.TextPrimary, float32(titleX), float32(y), float32(titleW), float32(sc(20, s)), gdi.AlignNear, gdi.AlignCenter)
		y += sc(20, s)

		// 副标题：备注 · 解析 IP · DNS 耗时
		sub := ""
		if st.Target.Alias != "" {
			sub = st.Target.Alias + "  ·  "
		}
		if st.Resolved != nil {
			sub += st.Resolved.String()
			if st.DNSTime >= 0.5 && st.Resolved.String() != st.Target.Host {
				sub += fmt.Sprintf("  (DNS %.0fms)", st.DNSTime)
			}
		} else if st.LastErr != "" {
			sub += st.LastErr
		} else {
			sub += "正在解析…"
		}
		g.DrawText(sub, theme.FontFamily, 10.4*s, false, theme.TextSecondary, float32(pad), float32(y), float32(innerW), float32(sc(15, s)), gdi.AlignNear, gdi.AlignCenter)
		y += sc(17, s)

		// --- Hero 延迟数字 + 趋势 + 质量评级 ---
		heroH := sc(32, s)
		valStr := "--"
		valCol := theme.TextMuted
		if st.Recv > 0 {
			valStr = fmt.Sprintf("%.2f", st.Last)
			valCol = theme.TextPrimary
			if dp.thresholdMs > 0 && st.Last > dp.thresholdMs {
				valCol = theme.AmberText
			}
		} else if st.Sent > 0 {
			valCol = theme.RedText
		}
		vw := g.MeasureTextWidth(valStr, theme.FontFamily, 23*s, true)
		g.DrawText(valStr, theme.FontFamily, 23*s, true, valCol, float32(pad), float32(y), vw+8*s, float32(heroH), gdi.AlignNear, gdi.AlignCenter)
		g.DrawText("ms", theme.FontFamily, 11.5*s, false, theme.TextMuted, float32(pad)+vw+2*s, float32(y+sc(5, s)), 32*s, float32(sc(20, s)), gdi.AlignNear, gdi.AlignCenter)

		if st.Recv > 1 {
			diff := st.Last - st.Avg()
			dStr := fmt.Sprintf("↓ %.1f ms", -diff)
			dCol := theme.GreenText
			if diff > 0.2 {
				dStr = fmt.Sprintf("↑ +%.1f ms", diff)
				dCol = theme.AmberText
			} else if math.Abs(diff) <= 0.2 {
				dStr = "≈ 均值"
				dCol = theme.TextMuted
			}
			g.DrawText(dStr, theme.MonoFamily, 10.2*s, false, dCol, float32(pad)+vw+float32(sc(28, s)), float32(y+sc(6, s)), 90*s, float32(sc(18, s)), gdi.AlignNear, gdi.AlignCenter)
		}

		// 右侧质量评级徽标
		qText, qBG, qFG, qBord := qualityGrade(st, dp.thresholdMs)
		qw := int(math.Ceil(float64(g.MeasureTextWidth(qText, theme.FontFamily, 10.5*s, true)))) + sc(16, s)
		g.FillRoundRect(qBG, w-pad-qw, y+sc(5, s), qw, sc(22, s), sc(11, s))
		g.DrawRoundRect(qBord, 1, w-pad-qw, y+sc(5, s), qw-1, sc(21, s), sc(11, s))
		g.DrawText(qText, theme.FontFamily, 10.5*s, true, qFG, float32(w-pad-qw), float32(y+sc(5, s)), float32(qw), float32(sc(22, s)), gdi.AlignCenter, gdi.AlignCenter)
		y += heroH + sc(5, s)

		// --- 2×4 紧凑统计指标瓦片 ---
		tileCols := 4
		tGap := sc(5, s)
		tileW := (innerW - tGap*(tileCols-1)) / tileCols
		tileH := sc(34, s)
		tiles := [8][2]string{
			{"已发 / 成功", fmt.Sprintf("%d / %d", st.Sent, st.Recv)},
			{"丢包 / 连丢", fmt.Sprintf("%.1f%% (%d)", st.Loss(), st.MaxConsecFail)},
			{"最小 / 最大", minMaxStr(st)},
			{"平均 / 抖动", avgJitStr(st)},
			{"P95 / P99", p95p99Str(st)},
			{ttlTileTitle(st), ttlTileVal(st)},
			{"最近成功", lastOKStr(st)},
			{"已运行", fmtElapsed(st.Elapsed)},
		}
		for i, t := range tiles {
			r := i / tileCols
			c := i % tileCols
			tx := pad + c*(tileW+tGap)
			ty := y + r*(tileH+tGap)
			tw := tileW
			if c == tileCols-1 {
				tw = w - pad - tx
			}
			g.FillRoundRect(theme.SurfaceMuted, tx, ty, tw, tileH, sc(6, s))
			g.DrawRoundRect(theme.BorderLight, 1, tx, ty, tw-1, tileH-1, sc(6, s))
			g.DrawText(t[0], theme.FontFamily, 9.2*s, false, theme.TextMuted, float32(tx+sc(6, s)), float32(ty+sc(2, s)), float32(tw-sc(10, s)), float32(sc(13, s)), gdi.AlignNear, gdi.AlignCenter)
			valC := theme.TextPrimary
			if i == 1 && st.Loss() > 0 {
				valC = theme.RedText
			}
			g.DrawText(t[1], theme.MonoFamily, 10.2*s, true, valC, float32(tx+sc(6, s)), float32(ty+sc(15, s)), float32(tw-sc(8, s)), float32(sc(16, s)), gdi.AlignNear, gdi.AlignCenter)
		}
		y += tileH*2 + tGap + sc(7, s)

		// --- 探测热力格 ---
		g.DrawText("探测热力格", theme.FontFamily, 10.5*s, true, theme.TextSecondary, float32(pad), float32(y), 120*s, float32(sc(15, s)), gdi.AlignNear, gdi.AlignCenter)
		// 右侧小图例
		lx := w - pad
		for _, lg := range []struct {
			t string
			c theme.Color
		}{
			{"不通", theme.Red},
			{"高延迟", theme.Amber},
			{"正常", theme.Green},
		} {
			tw := int(math.Ceil(float64(g.MeasureTextWidth(lg.t, theme.FontFamily, 9.4*s, false))))
			lx -= tw
			g.DrawText(lg.t, theme.FontFamily, 9.4*s, false, theme.TextMuted, float32(lx), float32(y), float32(tw+4), float32(sc(15, s)), gdi.AlignNear, gdi.AlignCenter)
			lx -= sc(9, s)
			g.FillRoundRect(lg.c, lx, y+sc(4, s), sc(7, s), sc(7, s), 2)
			lx -= sc(7, s)
		}
		y += sc(17, s)

		gridH := sc(32, s)
		dp.gridRect = hitRect{pad, y, innerW, gridH}
		dp.paintHeatmap(g, dp.gridRect, s)
		y += gridH + sc(7, s)

		// --- 底部动作按钮与错误栏预留高度 ---
		btnH := sc(26, s)
		errH := 0
		if st.LastErr != "" {
			errH = sc(24, s)
		}
		bottomReserved := btnH + pad + sc(6, s) + errH

		// --- 图表选项卡 ---
		tabH := sc(22, s)
		tabTitles := [3]string{"折线图", "延迟分布", "最近明细"}
		g.FillRoundRect(theme.SurfaceMuted, pad, y, innerW, tabH, sc(6, s))
		twEach := (innerW - sc(6, s)) / 3
		for i := 0; i < 3; i++ {
			tx := pad + sc(3, s) + i*twEach
			dp.tabRects[i] = hitRect{tx, y + sc(2, s), twEach, tabH - sc(4, s)}
			isAct := dp.activeTab == chartTab(i)
			if isAct {
				g.FillRoundRect(theme.Surface, tx, y+sc(2, s), twEach, tabH-sc(4, s), sc(5, s))
				g.DrawRoundRect(theme.Border, 1, tx, y+sc(2, s), twEach-1, tabH-sc(5, s), sc(5, s))
			}
			fc := theme.TextSecondary
			if isAct {
				fc = theme.Accent
			}
			g.DrawText(tabTitles[i], theme.FontFamily, 10.4*s, isAct, fc, float32(tx), float32(y), float32(twEach), float32(tabH), gdi.AlignCenter, gdi.AlignCenter)
		}
		y += tabH + sc(5, s)

		// --- 图表内容区域（严禁溢出遮挡底部按钮）---
		chartH := h - y - bottomReserved
		if chartH >= sc(44, s) {
			chartBox := hitRect{pad, y, innerW, chartH}
			g.FillRoundRect(theme.SurfaceMuted, chartBox.x, chartBox.y, chartBox.w, chartBox.h, sc(8, s))
			g.DrawRoundRect(theme.BorderLight, 1, chartBox.x, chartBox.y, chartBox.w-1, chartBox.h-1, sc(8, s))

			switch dp.activeTab {
			case tabLine:
				dp.paintLineChart(g, chartBox, s)
			case tabHist:
				dp.paintHistogram(g, chartBox, s)
			case tabLog:
				dp.paintRecentLog(g, chartBox, s)
			}
		}

		// --- 错误提示条（锚定在按钮正上方，绝不重叠）---
		by := h - sc(11, s) - btnH
		if st.LastErr != "" {
			ey := by - sc(24, s)
			g.FillRoundRect(theme.RedSoft, pad, ey, innerW, sc(20, s), sc(5, s))
			g.DrawRoundRect(theme.RedBord, 1, pad, ey, innerW-1, sc(19, s), sc(5, s))
			g.DrawText("最近错误："+st.LastErr, theme.FontFamily, 9.8*s, false, theme.RedText, float32(pad+sc(8, s)), float32(ey), float32(innerW-sc(14, s)), float32(sc(20, s)), gdi.AlignNear, gdi.AlignCenter)
		}

		// --- 底部快捷操作按钮 ---
		bGap := sc(8, s)
		bw := (innerW - bGap*2) / 3
		acts := []struct {
			rc   *hitRect
			text string
			icon string
		}{
			{&dp.actTrace, "路由追踪", "trace"},
			{&dp.actScan, "端口扫描", "scan"},
			{&dp.actRetest, "重测此项", "retry"},
		}
		for i, a := range acts {
			bx := pad + i*(bw+bGap)
			bww := bw
			if i == 2 {
				bww = w - pad - bx
			}
			*a.rc = hitRect{bx, by, bww, btnH}
			bg := theme.Surface
			bord := theme.Border
			fg := theme.TextPrimary
			if dp.mouseIn && a.rc.contains(dp.hoverX, dp.hoverY) {
				bg = theme.AccentSoft
				bord = theme.AccentBord
				fg = theme.Accent
			}
			g.FillRoundRect(bg, bx, by, bww, btnH, sc(6, s))
			g.DrawRoundRect(bord, 1, bx, by, bww-1, btnH-1, sc(6, s))
			tw := g.MeasureTextWidth(a.text, theme.FontFamily, 11*s, false)
			icSz := float32(11) * s
			sx := float32(bx) + (float32(bww)-icSz-scF(4, s)-tw)/2
			drawMiniIcon(g, a.icon, sx+icSz/2, float32(by+btnH/2), icSz, fg)
			g.DrawText(a.text, theme.FontFamily, 11*s, false, fg, sx+icSz+scF(4, s), float32(by), tw+8*s, float32(btnH), gdi.AlignNear, gdi.AlignCenter)
		}

		// --- 悬停浮层 Tooltip（画在最顶层）---
		dp.paintTooltips(g, w, h, s)
	})
}

func scF(v, s float32) float32 { return v * s }

func (dp *DetailPanel) paintHeatmap(g *gdi.Graphics, rc hitRect, s float32) {
	g.FillRoundRect(theme.SurfaceMuted, rc.x, rc.y, rc.w, rc.h, sc(6, s))
	g.DrawRoundRect(theme.BorderLight, 1, rc.x, rc.y, rc.w-1, rc.h-1, sc(6, s))
	if len(dp.probes) == 0 {
		g.DrawText("等待探测数据…", theme.FontFamily, 10.5*s, false, theme.TextMuted, float32(rc.x), float32(rc.y), float32(rc.w), float32(rc.h), gdi.AlignCenter, gdi.AlignCenter)
		return
	}
	pad := sc(4, s)
	cellW := sc(7, s)
	cellH := sc(10, s)
	gap := sc(2, s)
	cols := (rc.w - pad*2 + gap) / (cellW + gap)
	rows := (rc.h - pad*2 + gap) / (cellH + gap)
	if cols < 1 {
		cols = 1
	}
	if rows < 1 {
		rows = 1
	}
	maxCells := cols * rows
	start := 0
	if len(dp.probes) > maxCells {
		start = len(dp.probes) - maxCells
	}
	for i, p := range dp.probes[start:] {
		col := i % cols
		row := i / cols
		x := rc.x + pad + col*(cellW+gap)
		y := rc.y + pad + row*(cellH+gap)
		c := theme.Green
		if !p.OK {
			c = theme.Red
		} else if dp.isHigh(p.RTT) {
			c = theme.Amber
		}
		g.FillRoundRect(c, x, y, cellW, cellH, 2)
		cellRC := hitRect{x, y, cellW, cellH}
		if dp.mouseIn && cellRC.contains(dp.hoverX, dp.hoverY) {
			g.DrawRoundRect(theme.TextPrimary, 1.5, x-1, y-1, cellW+1, cellH+1, 2)
		}
		dp.gridCells = append(dp.gridCells, probeHit{rect: cellRC, probe: p})
	}
}

func (dp *DetailPanel) paintLineChart(g *gdi.Graphics, box hitRect, s float32) {
	if len(dp.probes) == 0 {
		g.DrawText("等待探测数据…", theme.FontFamily, 11*s, false, theme.TextMuted, float32(box.x), float32(box.y), float32(box.w), float32(box.h), gdi.AlignCenter, gdi.AlignCenter)
		return
	}
	padL := sc(38, s)
	padR := sc(12, s)
	padT := sc(10, s)
	padB := sc(18, s)
	plot := hitRect{box.x + padL, box.y + padT, box.w - padL - padR, box.h - padT - padB}
	dp.chartPlot = plot
	if plot.w < 20 || plot.h < 20 {
		return
	}

	maxPts := plot.w / 3
	if maxPts < 2 {
		maxPts = 2
	}
	pts := downsampleProbes(dp.probes, maxPts)

	minV, maxV := math.Inf(1), math.Inf(-1)
	okCnt := 0
	for _, p := range pts {
		if !p.OK {
			continue
		}
		ms := float64(p.RTT) / float64(time.Millisecond)
		if ms < minV {
			minV = ms
		}
		if ms > maxV {
			maxV = ms
		}
		okCnt++
	}
	if okCnt == 0 {
		// 全失败时仍绘制底部红色标记
		for i, p := range pts {
			px := plot.x + plot.w/2
			if len(pts) > 1 {
				px = plot.x + i*plot.w/(len(pts)-1)
			}
			g.FillRoundRect(theme.Red, px-2, plot.y+plot.h-8, 4, 8, 1)
			dp.chartPoints = append(dp.chartPoints, chartPtHit{x: px, y: plot.y + plot.h - 4, probe: p})
		}
		g.DrawText("全部探测失败", theme.FontFamily, 11*s, false, theme.RedText, float32(plot.x), float32(plot.y), float32(plot.w), float32(plot.h-sc(12, s)), gdi.AlignCenter, gdi.AlignCenter)
		return
	}

	if dp.thresholdMs > 0 && dp.thresholdMs > maxV && dp.thresholdMs < maxV*2.5 {
		maxV = dp.thresholdMs * 1.12
	}
	minV = 0
	span := maxV - minV
	if span < 1 {
		span = 1
		maxV = 1
	} else {
		maxV = maxV * 1.12
		span = maxV
	}

	// Y 轴网格线 + 刻度
	ticks := 3
	for i := 0; i <= ticks; i++ {
		ratio := float64(i) / float64(ticks)
		yy := plot.y + plot.h - int(ratio*float64(plot.h))
		g.DrawLine(theme.BorderLight, 1, plot.x, yy, plot.x+plot.w, yy)
		val := ratio * maxV
		lbl := fmt.Sprintf("%.0f", val)
		if maxV < 5 {
			lbl = fmt.Sprintf("%.1f", val)
		}
		g.DrawText(lbl, theme.MonoFamily, 9.2*s, false, theme.TextMuted, float32(box.x+sc(2, s)), float32(yy-sc(7, s)), float32(padL-sc(6, s)), float32(sc(14, s)), gdi.AlignFar, gdi.AlignCenter)
	}

	// X 轴首尾时间标签
	firstT := pts[0].At.Format("15:04:05")
	lastT := pts[len(pts)-1].At.Format("15:04:05")
	g.DrawText(firstT, theme.MonoFamily, 9*s, false, theme.TextMuted, float32(plot.x), float32(plot.y+plot.h+sc(3, s)), 70*s, float32(sc(14, s)), gdi.AlignNear, gdi.AlignCenter)
	if len(pts) > 1 {
		g.DrawText(lastT, theme.MonoFamily, 9*s, false, theme.TextMuted, float32(plot.x+plot.w-sc(64, s)), float32(plot.y+plot.h+sc(3, s)), 64*s, float32(sc(14, s)), gdi.AlignFar, gdi.AlignCenter)
	}

	xFor := func(i int) int {
		if len(pts) == 1 {
			return plot.x + plot.w/2
		}
		return plot.x + i*plot.w/(len(pts)-1)
	}
	yFor := func(ms float64) int {
		r := ms / span
		if r < 0 {
			r = 0
		}
		if r > 1 {
			r = 1
		}
		return plot.y + plot.h - int(r*float64(plot.h))
	}

	// 平均值虚线
	if dp.st.Recv > 0 {
		avgY := yFor(dp.st.Avg())
		g.DrawDashedLine(theme.Accent.WithAlpha(120), 1, plot.x, avgY, plot.x+plot.w, avgY)
	}
	// 高延迟阈值虚线
	if dp.thresholdMs > 0 && dp.thresholdMs <= maxV {
		thY := yFor(dp.thresholdMs)
		g.DrawDashedLine(theme.Amber.WithAlpha(180), 1.2, plot.x, thY, plot.x+plot.w, thY)
		g.DrawText(fmt.Sprintf("阈值 %.0f", dp.thresholdMs), theme.FontFamily, 9*s, false, theme.AmberText, float32(plot.x+plot.w-sc(58, s)), float32(thY-sc(13, s)), 56*s, float32(sc(12, s)), gdi.AlignFar, gdi.AlignCenter)
	}

	// 分段绘制渐变面积 + 抗锯齿折线
	var seg []gdi.PointI
	flush := func() {
		if len(seg) >= 2 {
			poly := make([]gdi.PointI, 0, len(seg)+2)
			poly = append(poly, seg...)
			poly = append(poly,
				gdi.PointI{X: seg[len(seg)-1].X, Y: int32(plot.y + plot.h)},
				gdi.PointI{X: seg[0].X, Y: int32(plot.y + plot.h)},
			)
			g.FillPolygonGradient(poly, plot.y, plot.y+plot.h, theme.Accent.WithAlpha(58), theme.Accent.WithAlpha(4))
			g.DrawLines(theme.Accent, 1.8, seg)
		}
		seg = seg[:0]
	}

	for i, p := range pts {
		px := xFor(i)
		if !p.OK {
			flush()
			g.FillRoundRect(theme.Red, px-2, plot.y+plot.h-7, 4, 7, 1)
			dp.chartPoints = append(dp.chartPoints, chartPtHit{x: px, y: plot.y + plot.h - 3, probe: p})
			continue
		}
		ms := float64(p.RTT) / float64(time.Millisecond)
		py := yFor(ms)
		seg = append(seg, gdi.PointI{X: int32(px), Y: int32(py)})
		dp.chartPoints = append(dp.chartPoints, chartPtHit{x: px, y: py, probe: p})
	}
	flush()

	// 数据节点圆点（高延迟高亮琥珀色）
	showDots := len(pts) <= 60
	for _, pt := range dp.chartPoints {
		if !pt.probe.OK {
			continue
		}
		high := dp.isHigh(pt.probe.RTT)
		if showDots || high {
			col := theme.Accent
			if high {
				col = theme.Amber
			}
			g.FillEllipse(theme.Surface, pt.x-3, pt.y-3, 6, 6)
			g.FillEllipse(col, pt.x-2, pt.y-2, 4, 4)
		}
	}
}

func (dp *DetailPanel) paintHistogram(g *gdi.Graphics, box hitRect, s float32) {
	buckets := []struct {
		label string
		lo    float64
		hi    float64
		col   theme.Color
		cnt   int
	}{
		{"<10", 0, 10, theme.Green, 0},
		{"10-30", 10, 30, theme.Green, 0},
		{"30-50", 30, 50, theme.Accent, 0},
		{"50-100", 50, 100, theme.Accent, 0},
		{"100-200", 100, 200, theme.Amber, 0},
		{">200", 200, 1e9, theme.Red, 0},
		{"超时", -1, -1, theme.Red, 0},
	}
	total := len(dp.probes)
	if total == 0 {
		g.DrawText("等待探测数据…", theme.FontFamily, 11*s, false, theme.TextMuted, float32(box.x), float32(box.y), float32(box.w), float32(box.h), gdi.AlignCenter, gdi.AlignCenter)
		return
	}
	for _, p := range dp.probes {
		if !p.OK {
			buckets[len(buckets)-1].cnt++
			continue
		}
		ms := float64(p.RTT) / float64(time.Millisecond)
		for i := 0; i < len(buckets)-1; i++ {
			if ms >= buckets[i].lo && ms < buckets[i].hi {
				buckets[i].cnt++
				break
			}
		}
	}
	maxCnt := 1
	for _, b := range buckets {
		if b.cnt > maxCnt {
			maxCnt = b.cnt
		}
	}
	padX := sc(12, s)
	padT := sc(20, s)
	padB := sc(22, s)
	plotW := box.w - padX*2
	plotH := box.h - padT - padB
	if plotH < 20 {
		return
	}
	gap := sc(6, s)
	barW := (plotW - gap*(len(buckets)-1)) / len(buckets)
	for i, b := range buckets {
		bx := box.x + padX + i*(barW+gap)
		bh := int(float64(plotH) * float64(b.cnt) / float64(maxCnt))
		if b.cnt > 0 && bh < 4 {
			bh = 4
		}
		by := box.y + padT + plotH - bh
		g.FillRoundRect(theme.BorderLight, bx, box.y+padT, barW, plotH, 4)
		if bh > 0 {
			g.FillRoundRect(b.col, bx, by, barW, bh, 4)
			pct := fmt.Sprintf("%.0f%%", float64(b.cnt)/float64(total)*100)
			g.DrawText(pct, theme.MonoFamily, 9*s, true, theme.TextSecondary, float32(bx-4), float32(by-sc(15, s)), float32(barW+8), float32(sc(14, s)), gdi.AlignCenter, gdi.AlignCenter)
		}
		g.DrawText(b.label, theme.FontFamily, 9*s, false, theme.TextMuted, float32(bx-4), float32(box.y+padT+plotH+sc(3, s)), float32(barW+8), float32(sc(16, s)), gdi.AlignCenter, gdi.AlignCenter)
	}
}

func (dp *DetailPanel) paintRecentLog(g *gdi.Graphics, box hitRect, s float32) {
	if len(dp.probes) == 0 {
		g.DrawText("等待探测数据…", theme.FontFamily, 11*s, false, theme.TextMuted, float32(box.x), float32(box.y), float32(box.w), float32(box.h), gdi.AlignCenter, gdi.AlignCenter)
		return
	}
	lineH := sc(17, s)
	maxLines := (box.h - sc(12, s)) / lineH
	if maxLines < 1 {
		return
	}
	start := len(dp.probes) - maxLines
	if start < 0 {
		start = 0
	}
	y := box.y + sc(6, s)
	for i := len(dp.probes) - 1; i >= start; i-- {
		p := dp.probes[i]
		ts := p.At.Format("15:04:05")
		var msg string
		col := theme.GreenText
		if p.OK {
			ms := float64(p.RTT) / float64(time.Millisecond)
			if dp.isHigh(p.RTT) {
				col = theme.AmberText
			}
			extra := ""
			if dp.st.Target.Kind == pinger.KindICMP && p.TTL > 0 {
				extra = fmt.Sprintf("  TTL=%d", p.TTL)
			} else if dp.st.Target.Kind == pinger.KindHTTP && p.StatusCode > 0 {
				extra = fmt.Sprintf("  HTTP %d", p.StatusCode)
			}
			msg = fmt.Sprintf("#%-4d %s   %6.2f ms%s", p.Seq, ts, ms, extra)
		} else {
			col = theme.RedText
			msg = fmt.Sprintf("#%-4d %s   失败 (%s)", p.Seq, ts, p.Err)
		}
		g.DrawText(msg, theme.MonoFamily, 10.2*s, false, col, float32(box.x+sc(10, s)), float32(y), float32(box.w-sc(20, s)), float32(lineH), gdi.AlignNear, gdi.AlignCenter)
		y += lineH
	}
}

func (dp *DetailPanel) paintTooltips(g *gdi.Graphics, w, h int, s float32) {
	if !dp.mouseIn {
		return
	}
	// 1. 热力格 Tooltip
	for _, cell := range dp.gridCells {
		if cell.rect.contains(dp.hoverX, dp.hoverY) {
			p := cell.probe
			l1 := fmt.Sprintf("#%d · %s", p.Seq, p.At.Format("15:04:05"))
			l2 := "失败：" + p.Err
			if p.OK {
				l2 = fmt.Sprintf("%.2f ms", float64(p.RTT)/float64(time.Millisecond))
				if p.TTL > 0 {
					l2 += fmt.Sprintf("  TTL %d", p.TTL)
				} else if p.StatusCode > 0 {
					l2 += fmt.Sprintf("  HTTP %d", p.StatusCode)
				}
			}
			drawFloatingTooltip(g, cell.rect.x+cell.rect.w/2, cell.rect.y-sc(6, s), l1, l2, w, h, s)
			return
		}
	}
	// 2. 折线图十字准线 Tooltip
	if dp.activeTab == tabLine && dp.chartPlot.contains(dp.hoverX, dp.hoverY) && len(dp.chartPoints) > 0 {
		best := -1
		bestDist := 1 << 30
		for i, pt := range dp.chartPoints {
			d := pt.x - dp.hoverX
			if d < 0 {
				d = -d
			}
			if d < bestDist {
				bestDist = d
				best = i
			}
		}
		if best >= 0 && bestDist <= sc(24, s) {
			pt := dp.chartPoints[best]
			g.DrawDashedLine(theme.BorderStrong, 1, pt.x, dp.chartPlot.y, pt.x, dp.chartPlot.y+dp.chartPlot.h)
			if pt.probe.OK {
				g.FillEllipse(theme.Accent, pt.x-4, pt.y-4, 8, 8)
				g.DrawEllipse(theme.Surface, 1.5, pt.x-4, pt.y-4, 8, 8)
			}
			p := pt.probe
			l1 := fmt.Sprintf("#%d · %s", p.Seq, p.At.Format("15:04:05"))
			l2 := "失败：" + p.Err
			if p.OK {
				l2 = fmt.Sprintf("%.2f ms", float64(p.RTT)/float64(time.Millisecond))
				if p.TLSMs > 0 {
					l2 += fmt.Sprintf(" (TLS %.0fms)", p.TLSMs)
				} else if p.TTL > 0 {
					l2 += fmt.Sprintf(" (TTL %d)", p.TTL)
				} else if p.StatusCode > 0 {
					l2 += fmt.Sprintf(" (HTTP %d)", p.StatusCode)
				}
			}
			drawFloatingTooltip(g, pt.x, pt.y-sc(8, s), l1, l2, w, h, s)
		}
	}
}

func drawFloatingTooltip(g *gdi.Graphics, anchorX, anchorY int, line1, line2 string, maxW, maxH int, s float32) {
	w1 := g.MeasureTextWidth(line1, theme.MonoFamily, 9.8*s, false)
	w2 := g.MeasureTextWidth(line2, theme.FontFamily, 10.6*s, true)
	tw := int(math.Ceil(math.Max(float64(w1), float64(w2)))) + sc(18, s)
	th := sc(38, s)
	x := anchorX - tw/2
	y := anchorY - th
	if x < sc(6, s) {
		x = sc(6, s)
	}
	if x+tw > maxW-sc(6, s) {
		x = maxW - sc(6, s) - tw
	}
	if y < sc(6, s) {
		y = anchorY + sc(18, s)
	}
	if y+th > maxH-sc(6, s) {
		y = maxH - sc(6, s) - th
	}
	g.FillRoundRect(theme.TooltipBG, x, y, tw, th, sc(6, s))
	g.DrawText(line1, theme.MonoFamily, 9.6*s, false, theme.TooltipMuted, float32(x+sc(9, s)), float32(y+sc(4, s)), float32(tw-sc(16, s)), float32(sc(14, s)), gdi.AlignNear, gdi.AlignCenter)
	g.DrawText(line2, theme.FontFamily, 10.5*s, true, theme.TooltipText, float32(x+sc(9, s)), float32(y+sc(18, s)), float32(tw-sc(16, s)), float32(sc(16, s)), gdi.AlignNear, gdi.AlignCenter)
}

func (dp *DetailPanel) isHigh(d time.Duration) bool {
	if dp.thresholdMs <= 0 {
		return false
	}
	return float64(d)/float64(time.Millisecond) > dp.thresholdMs
}

func qualityGrade(st pinger.TargetStatus, highMs float64) (string, theme.Color, theme.Color, theme.Color) {
	if st.Sent == 0 {
		return "等待中", theme.SurfaceHover, theme.TextSecondary, theme.Border
	}
	if st.Recv == 0 {
		return "中断", theme.RedSoft, theme.RedText, theme.RedBord
	}
	loss := st.Loss()
	avg := st.Avg()
	if loss >= 20 || (highMs > 0 && avg > highMs*1.8) {
		return "较差", theme.RedSoft, theme.RedText, theme.RedBord
	}
	if loss > 0 || (highMs > 0 && avg > highMs) {
		return "一般", theme.AmberSoft, theme.AmberText, theme.AmberBord
	}
	if avg <= 30 && st.Jitter() <= 10 {
		return "极佳", theme.GreenSoft, theme.GreenText, theme.GreenBord
	}
	return "良好", theme.GreenSoft, theme.GreenText, theme.GreenBord
}

func minMaxStr(st pinger.TargetStatus) string {
	if st.Recv == 0 {
		return "-- / --"
	}
	return fmt.Sprintf("%.1f / %.1f", st.Min, st.Max)
}

func avgJitStr(st pinger.TargetStatus) string {
	if st.Recv == 0 {
		return "-- / --"
	}
	return fmt.Sprintf("%.1f / %.1f", st.Avg(), st.Jitter())
}

func p95p99Str(st pinger.TargetStatus) string {
	if st.Recv == 0 {
		return "-- / --"
	}
	return fmt.Sprintf("%.1f / %.1f", st.P95, st.P99)
}

func ttlTileTitle(st pinger.TargetStatus) string {
	if st.Target.Kind == pinger.KindHTTP {
		return "HTTP / TLS"
	}
	if st.Target.Kind == pinger.KindTCP {
		return "目标端口"
	}
	return "TTL 跳数"
}

func ttlTileVal(st pinger.TargetStatus) string {
	if st.Target.Kind == pinger.KindHTTP {
		if st.HTTPStatus == 0 {
			return "--"
		}
		if st.LastTLSMs > 0 {
			return fmt.Sprintf("%d / %.0fms", st.HTTPStatus, st.LastTLSMs)
		}
		return fmt.Sprintf("HTTP %d", st.HTTPStatus)
	}
	if st.Target.Kind == pinger.KindTCP {
		return fmt.Sprintf("TCP %d", st.Target.Port)
	}
	if st.LastTTL > 0 {
		return fmt.Sprintf("%d", st.LastTTL)
	}
	return "--"
}

func lastOKStr(st pinger.TargetStatus) string {
	if st.LastOKAt.IsZero() {
		return "--"
	}
	return st.LastOKAt.Format("15:04:05")
}

func fmtElapsed(dur time.Duration) string {
	if dur < 0 {
		dur = 0
	}
	dur = dur.Round(time.Second)
	if dur < time.Second {
		return "0s"
	}
	return dur.String()
}

func downsampleProbes(probes []pinger.Probe, maxPoints int) []pinger.Probe {
	if maxPoints < 1 {
		maxPoints = 1
	}
	if len(probes) <= maxPoints {
		return probes
	}
	if maxPoints == 1 {
		return probes[len(probes)-1:]
	}
	out := make([]pinger.Probe, 0, maxPoints)
	step := float64(len(probes)-1) / float64(maxPoints-1)
	for i := 0; i < maxPoints; i++ {
		idx := int(math.Round(float64(i) * step))
		if idx >= len(probes) {
			idx = len(probes) - 1
		}
		out = append(out, probes[idx])
	}
	return out
}
