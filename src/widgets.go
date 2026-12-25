//go:build windows

package main

import (
	"fmt"
	"math"
	"syscall"
	"time"
	"unsafe"

	"github.com/lxn/walk"
	d "github.com/lxn/walk/declarative"
	"github.com/lxn/win"

	"pingtool/internal/gdi"
	"pingtool/internal/pinger"
	"pingtool/internal/report"
	"pingtool/internal/theme"
)

const (
	wmMouseLeave = 0x02A3
	wmMouseWheel = 0x020A
	wmEraseBkgnd = 0x0014
)

func dpiScale(cw *walk.CustomWidget) float32 {
	if cw == nil {
		return 1
	}
	dpi := cw.DPI()
	if dpi <= 0 {
		return 1
	}
	return float32(dpi) / 96.0
}

func clientSize(hwnd win.HWND) (int, int) {
	var rc win.RECT
	win.GetClientRect(hwnd, &rc)
	return int(rc.Right - rc.Left), int(rc.Bottom - rc.Top)
}

func sc(v float32, s float32) int {
	return int(math.Round(float64(v * s)))
}

// 注册 WM_MOUSELEAVE / WM_MOUSEWHEEL / 圆角卡片背景子类回调。
var (
	hoverSubMap = make(map[win.HWND]func())
	hoverCB             = syscall.NewCallback(func(hwnd win.HWND, msg uint32, wParam, lParam, id, refData uintptr) uintptr {
		if msg == wmMouseLeave {
			if fn, ok := hoverSubMap[hwnd]; ok && fn != nil {
				fn()
			}
		}
		return gdi.DefSubclassProc(hwnd, msg, wParam, lParam)
	})
	wheelSubMap = make(map[win.HWND]func(delta int))
	wheelCB     = syscall.NewCallback(func(hwnd win.HWND, msg uint32, wParam, lParam, id, refData uintptr) uintptr {
		if msg == wmMouseWheel {
			delta := int(int16(uint16(wParam >> 16)))
			if fn, ok := wheelSubMap[hwnd]; ok && fn != nil {
				fn(delta)
				return 0
			}
		}
		if msg == wmMouseLeave {
			if fn, ok := hoverSubMap[hwnd]; ok && fn != nil {
				fn()
			}
		}
		return gdi.DefSubclassProc(hwnd, msg, wParam, lParam)
	})
	cardBGMap = make(map[win.HWND]struct{})
	cardBGCB  = syscall.NewCallback(func(hwnd win.HWND, msg uint32, wParam, lParam, id, refData uintptr) uintptr {
		if msg == wmEraseBkgnd {
			hdc := win.HDC(wParam)
			w, h := clientSize(hwnd)
			if w > 2 && h > 2 {
				gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
					g.FillRect(theme.CanvasBG, 0, 0, w, h)
					g.FillCard(0, 0, w, h, 10)
				})
				return 1
			}
		}
		return gdi.DefSubclassProc(hwnd, msg, wParam, lParam)
	})
)

func installHoverLeave(hwnd win.HWND, onLeave func()) {
	hoverSubMap[hwnd] = onLeave
	gdi.SetSubclass(hwnd, hoverCB, 101)
}

func installWheelAndLeave(hwnd win.HWND, onWheel func(delta int), onLeave func()) {
	wheelSubMap[hwnd] = onWheel
	hoverSubMap[hwnd] = onLeave
	gdi.SetSubclass(hwnd, wheelCB, 102)
}

func installCardBackground(hwnd win.HWND) {
	cardBGMap[hwnd] = struct{}{}
	gdi.SetSubclass(hwnd, cardBGCB, 103)
}

func uninstallSubclasses(hwnd win.HWND) {
	if _, ok := hoverSubMap[hwnd]; ok {
		gdi.RemoveSubclass(hwnd, hoverCB, 101)
		delete(hoverSubMap, hwnd)
	}
	if _, ok := wheelSubMap[hwnd]; ok {
		gdi.RemoveSubclass(hwnd, wheelCB, 102)
		delete(wheelSubMap, hwnd)
	}
	if _, ok := cardBGMap[hwnd]; ok {
		gdi.RemoveSubclass(hwnd, cardBGCB, 103)
		delete(cardBGMap, hwnd)
	}
}

// ---------- ModernButton ----------

type btnVariant uint8

const (
	btnPrimary btnVariant = iota
	btnSecondary
	btnDangerSoft
	btnWarnSoft
	btnGhost
	btnToggle
)

type ModernButton struct {
	cw       *walk.CustomWidget
	text     string
	icon     string // "play"|"pause"|"stop"|"import"|"expand"|"preset"|"trash"|"scan"|"trace"|"bell"|"pin"|"export"|"fold"|"unfold"|"retry"
	variant  btnVariant
	active   bool
	enabled  bool
	hover    bool
	pressed  bool
	parentBG theme.Color
	fontPx   float32
	onClick  func()
}

func newModernButton(text, icon string, variant btnVariant, onClick func()) *ModernButton {
	return &ModernButton{
		text:     text,
		icon:     icon,
		variant:  variant,
		enabled:  true,
		parentBG: theme.Surface,
		fontPx:   12,
		onClick:  onClick,
	}
}

func (b *ModernButton) Declarative(minW, minH int, stretch int) d.CustomWidget {
	return d.CustomWidget{
		AssignTo:            &b.cw,
		MinSize:             d.Size{Width: minW, Height: minH},
		MaxSize:             d.Size{Height: minH},
		StretchFactor:       stretch,
		PaintMode:           d.PaintNoErase,
		InvalidatesOnResize: true,
		PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
			b.paint(canvas.HDC())
			return nil
		},
		OnMouseMove: func(x, y int, button walk.MouseButton) {
			if !b.hover {
				b.hover = true
				gdi.TrackMouseLeave(b.cw.Handle())
				b.cw.Invalidate()
			}
		},
		OnMouseDown: func(x, y int, button walk.MouseButton) {
			if button != walk.LeftButton || !b.enabled {
				return
			}
			b.pressed = true
			win.SetCapture(b.cw.Handle())
			b.cw.Invalidate()
		},
		OnMouseUp: func(x, y int, button walk.MouseButton) {
			if button != walk.LeftButton || !b.pressed {
				return
			}
			b.pressed = false
			win.ReleaseCapture()
			b.cw.Invalidate()
			if b.enabled && b.onClick != nil {
				w, h := clientSize(b.cw.Handle())
				if x >= 0 && y >= 0 && x <= w && y <= h {
					b.onClick()
				}
			}
		},
	}
}

func (b *ModernButton) Init() {
	if b.cw == nil {
		return
	}
	installHoverLeave(b.cw.Handle(), func() {
		if b.hover {
			b.hover = false
			b.cw.Invalidate()
		}
	})
}

func (b *ModernButton) SetText(t string) {
	if b.text == t {
		return
	}
	b.text = t
	if b.cw != nil {
		b.cw.Invalidate()
	}
}

func (b *ModernButton) SetIcon(ic string) {
	b.icon = ic
	if b.cw != nil {
		b.cw.Invalidate()
	}
}

func (b *ModernButton) SetEnabled(en bool) {
	if b.enabled == en {
		return
	}
	b.enabled = en
	if !en {
		b.hover = false
		b.pressed = false
	}
	if b.cw != nil {
		b.cw.Invalidate()
	}
}

func (b *ModernButton) SetActive(act bool) {
	if b.active == act {
		return
	}
	b.active = act
	if b.cw != nil {
		b.cw.Invalidate()
	}
}

func (b *ModernButton) paint(hdc win.HDC) {
	w, h := clientSize(b.cw.Handle())
	s := dpiScale(b.cw)
	gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
		g.FillRect(b.parentBG, 0, 0, w, h)
		pad := 1
		rw, rh := w-pad*2, h-pad*2
		rad := sc(7, s)

		bg, fg, bord := theme.Surface, theme.TextPrimary, theme.Border
		switch b.variant {
		case btnPrimary:
			bg, fg, bord = theme.Accent, theme.TextInverse, theme.Accent
			if !b.enabled {
				bg, fg, bord = theme.RGB(191, 219, 254), theme.TextInverse, theme.RGB(191, 219, 254)
			} else if b.pressed {
				bg, bord = theme.AccentPress, theme.AccentPress
			} else if b.hover {
				bg, bord = theme.AccentHover, theme.AccentHover
			}
		case btnDangerSoft:
			bg, fg, bord = theme.RedSoft, theme.RedText, theme.RedBord
			if !b.enabled {
				bg, fg, bord = theme.SurfaceMuted, theme.TextMuted, theme.BorderLight
			} else if b.pressed {
				bg = theme.RGB(254, 226, 226)
			} else if b.hover {
				bg = theme.RGB(254, 232, 232)
			}
		case btnWarnSoft:
			bg, fg, bord = theme.AmberSoft, theme.AmberText, theme.AmberBord
			if !b.enabled {
				bg, fg, bord = theme.SurfaceMuted, theme.TextMuted, theme.BorderLight
			} else if b.pressed {
				bg = theme.RGB(254, 243, 199)
			} else if b.hover {
				bg = theme.RGB(254, 246, 214)
			}
		case btnGhost:
			bg, fg, bord = b.parentBG, theme.TextSecondary, theme.Color(0)
			if !b.enabled {
				fg = theme.TextMuted
			} else if b.pressed {
				bg, fg = theme.Border, theme.TextPrimary
			} else if b.hover {
				bg, fg = theme.SurfaceHover, theme.TextPrimary
			}
		case btnToggle:
			if b.active {
				bg, fg, bord = theme.AccentSoft, theme.Accent, theme.AccentBord
				if b.hover {
					bg = theme.RGB(219, 234, 254)
				}
			} else {
				bg, fg, bord = theme.Surface, theme.TextSecondary, theme.Border
				if b.hover {
					bg, fg = theme.SurfaceHover, theme.TextPrimary
				}
			}
		default: // secondary
			bg, fg, bord = theme.Surface, theme.TextPrimary, theme.Border
			if !b.enabled {
				bg, fg, bord = theme.SurfaceMuted, theme.TextMuted, theme.BorderLight
			} else if b.pressed {
				bg, bord = theme.SurfaceHover, theme.BorderStrong
			} else if b.hover {
				bg, bord = theme.SurfaceMuted, theme.BorderStrong
			}
		}

		g.FillRoundRect(bg, pad, pad, rw, rh, rad)
		if (bord>>24)&0xFF > 0 {
			g.DrawRoundRect(bord, 1, pad, pad, rw-1, rh-1, rad)
		}

		fontSize := b.fontPx * s
		bold := b.variant == btnPrimary || b.active
		tw := g.MeasureTextWidth(b.text, theme.FontFamily, fontSize, bold)
		iconSize := float32(12) * s
		gap := float32(5) * s
		if b.icon == "" {
			iconSize = 0
			gap = 0
		}
		if b.text == "" {
			gap = 0
		}
		totalW := iconSize + gap + tw
		startX := (float32(w) - totalW) / 2
		cy := float32(h) / 2

		if b.icon != "" {
			drawMiniIcon(g, b.icon, startX+iconSize/2, cy, iconSize, fg)
		}
		if b.text != "" {
			g.DrawText(b.text, theme.FontFamily, fontSize, bold, fg, startX+iconSize+gap, 0, tw+8*s, float32(h), gdi.AlignNear, gdi.AlignCenter)
		}
	})
}

func drawMiniIcon(g *gdi.Graphics, name string, cx, cy, sz float32, c theme.Color) {
	r := sz * 0.42
	switch name {
	case "play":
		pts := []gdi.PointI{
			{X: int32(cx - r*0.7), Y: int32(cy - r*0.9)},
			{X: int32(cx + r*0.95), Y: int32(cy)},
			{X: int32(cx - r*0.7), Y: int32(cy + r*0.9)},
		}
		g.FillPolygon(c, pts)
	case "pause":
		bw := int(math.Max(2, float64(r*0.52)))
		bh := int(r * 1.7)
		g.FillRoundRect(c, int(cx-r*0.75), int(cy-r*0.85), bw, bh, 1)
		g.FillRoundRect(c, int(cx+r*0.22), int(cy-r*0.85), bw, bh, 1)
	case "stop":
		side := int(r * 1.55)
		g.FillRoundRect(c, int(cx)-side/2, int(cy)-side/2, side, side, 2)
	case "trash":
		g.DrawLine(c, 1.4, int(cx-r*0.85), int(cy-r*0.45), int(cx+r*0.85), int(cy-r*0.45))
		g.DrawLine(c, 1.4, int(cx-r*0.35), int(cy-r*0.78), int(cx+r*0.35), int(cy-r*0.78))
		g.DrawRoundRect(c, 1.3, int(cx-r*0.62), int(cy-r*0.45), int(r*1.24), int(r*1.35), 2)
	case "import":
		g.DrawLine(c, 1.4, int(cx), int(cy-r*0.85), int(cx), int(cy+r*0.35))
		g.DrawLine(c, 1.4, int(cx-r*0.45), int(cy-r*0.08), int(cx), int(cy+r*0.35))
		g.DrawLine(c, 1.4, int(cx+r*0.45), int(cy-r*0.08), int(cx), int(cy+r*0.35))
		g.DrawLine(c, 1.4, int(cx-r*0.85), int(cy+r*0.8), int(cx+r*0.85), int(cy+r*0.8))
	case "export":
		g.DrawLine(c, 1.4, int(cx), int(cy+r*0.35), int(cx), int(cy-r*0.85))
		g.DrawLine(c, 1.4, int(cx-r*0.45), int(cy-r*0.4), int(cx), int(cy-r*0.85))
		g.DrawLine(c, 1.4, int(cx+r*0.45), int(cy-r*0.4), int(cx), int(cy-r*0.85))
		g.DrawLine(c, 1.4, int(cx-r*0.85), int(cy+r*0.8), int(cx+r*0.85), int(cy+r*0.8))
	case "expand":
		g.DrawLine(c, 1.4, int(cx-r*0.85), int(cy-r*0.85), int(cx-r*0.25), int(cy-r*0.25))
		g.DrawLine(c, 1.4, int(cx+r*0.85), int(cy-r*0.85), int(cx+r*0.25), int(cy-r*0.25))
		g.DrawLine(c, 1.4, int(cx-r*0.85), int(cy+r*0.85), int(cx-r*0.25), int(cy+r*0.25))
		g.DrawLine(c, 1.4, int(cx+r*0.85), int(cy+r*0.85), int(cx+r*0.25), int(cy+r*0.25))
		g.FillEllipse(c, int(cx-2), int(cy-2), 4, 4)
	case "preset":
		g.DrawRoundRect(c, 1.3, int(cx-r*0.8), int(cy-r*0.8), int(r*1.6), int(r*1.6), 2)
		g.DrawLine(c, 1.3, int(cx-r*0.45), int(cy-r*0.25), int(cx+r*0.45), int(cy-r*0.25))
		g.DrawLine(c, 1.3, int(cx-r*0.45), int(cy+r*0.25), int(cx+r*0.45), int(cy+r*0.25))
	case "scan":
		g.DrawEllipse(c, 1.3, int(cx-r*0.85), int(cy-r*0.85), int(r*1.7), int(r*1.7))
		g.DrawEllipse(c, 1.2, int(cx-r*0.42), int(cy-r*0.42), int(r*0.84), int(r*0.84))
		g.DrawLine(c, 1.4, int(cx), int(cy), int(cx+r*0.72), int(cy-r*0.5))
	case "trace":
		g.FillEllipse(c, int(cx-r*0.9), int(cy+r*0.2), 4, 4)
		g.FillEllipse(c, int(cx-2), int(cy-r*0.85), 4, 4)
		g.FillEllipse(c, int(cx+r*0.5), int(cy+r*0.2), 4, 4)
		g.DrawLine(c, 1.3, int(cx-r*0.7), int(cy+r*0.4), int(cx), int(cy-r*0.65))
		g.DrawLine(c, 1.3, int(cx), int(cy-r*0.65), int(cx+r*0.7), int(cy+r*0.4))
	case "bell":
		g.DrawEllipse(c, 1.3, int(cx-r*0.58), int(cy-r*0.72), int(r*1.16), int(r*1.16))
		g.DrawLine(c, 1.4, int(cx-r*0.8), int(cy+r*0.46), int(cx+r*0.8), int(cy+r*0.46))
		g.FillEllipse(c, int(cx-1.5), int(cy+r*0.55), 3, 3)
	case "pin":
		g.DrawLine(c, 1.4, int(cx), int(cy+r*0.1), int(cx), int(cy+r*0.9))
		g.DrawRoundRect(c, 1.3, int(cx-r*0.55), int(cy-r*0.78), int(r*1.1), int(r*0.9), 2)
	case "retry":
		g.DrawEllipse(c, 1.4, int(cx-r*0.78), int(cy-r*0.78), int(r*1.56), int(r*1.56))
		pts := []gdi.PointI{
			{X: int32(cx + r*0.3), Y: int32(cy - r*0.95)},
			{X: int32(cx + r*0.95), Y: int32(cy - r*0.5)},
			{X: int32(cx + r*0.35), Y: int32(cy - r*0.2)},
		}
		g.FillPolygon(c, pts)
	case "fold":
		g.DrawLine(c, 1.5, int(cx-r*0.65), int(cy+r*0.25), int(cx), int(cy-r*0.4))
		g.DrawLine(c, 1.5, int(cx), int(cy-r*0.4), int(cx+r*0.65), int(cy+r*0.25))
	case "dns":
		g.DrawEllipse(c, 1.3, int(cx-r*0.82), int(cy-r*0.82), int(r*1.64), int(r*1.64))
		g.DrawEllipse(c, 1.1, int(cx-r*0.36), int(cy-r*0.82), int(r*0.72), int(r*1.64))
		g.DrawLine(c, 1.1, int(cx-r*0.82), int(cy), int(cx+r*0.82), int(cy))
	case "lan":
		g.DrawRoundRect(c, 1.3, int(cx-r*0.38), int(cy-r*0.85), int(r*0.76), int(r*0.58), 2)
		g.DrawRoundRect(c, 1.3, int(cx-r*0.92), int(cy+r*0.26), int(r*0.66), int(r*0.58), 2)
		g.DrawRoundRect(c, 1.3, int(cx+r*0.26), int(cy+r*0.26), int(r*0.66), int(r*0.58), 2)
		g.DrawLine(c, 1.2, int(cx), int(cy-r*0.27), int(cx), int(cy+r*0.02))
		g.DrawLine(c, 1.2, int(cx-r*0.58), int(cy+r*0.02), int(cx+r*0.58), int(cy+r*0.02))
		g.DrawLine(c, 1.2, int(cx-r*0.58), int(cy+r*0.02), int(cx-r*0.58), int(cy+r*0.26))
		g.DrawLine(c, 1.2, int(cx+r*0.58), int(cy+r*0.02), int(cx+r*0.58), int(cy+r*0.26))
	case "unfold":
		g.DrawLine(c, 1.5, int(cx-r*0.65), int(cy-r*0.25), int(cx), int(cy+r*0.4))
		g.DrawLine(c, 1.5, int(cx), int(cy+r*0.4), int(cx+r*0.65), int(cy-r*0.25))
	}
}

// ---------- HeaderBar ----------

type HeaderState struct {
	BadgeText string
	BadgeBG   theme.Color
	BadgeFG   theme.Color
	BadgeBord theme.Color
	Elapsed   string
	Running   bool
	Paused    bool
	AlertCnt  int
}

type HeaderBar struct {
	cw    *walk.CustomWidget
	state HeaderState
}

func (hb *HeaderBar) paint(hdc win.HDC) {
	w, h := clientSize(hb.cw.Handle())
	s := dpiScale(hb.cw)
	gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
		g.FillRect(theme.Surface, 0, 0, w, h)

		logoSz := sc(32, s)
		lx := sc(14, s)
		ly := (h - logoSz) / 2
		g.DrawIconLogo(lx, ly, logoSz)

		tx := float32(lx + logoSz + sc(10, s))
		g.DrawText("PingTool Pro", theme.FontFamily, 15.5*s, true, theme.TextPrimary, tx, float32(sc(5, s)), 220*s, float32(sc(22, s)), gdi.AlignNear, gdi.AlignCenter)
		g.DrawText("ICMP · TCPing · HTTP 批量网络诊断", theme.FontFamily, 11*s, false, theme.TextSecondary, tx, float32(sc(26, s)), 280*s, float32(sc(18, s)), gdi.AlignNear, gdi.AlignCenter)

		// 状态胶囊与计时器
		st := hb.state
		if st.BadgeText == "" {
			st.BadgeText = "● 就绪"
			st.BadgeBG = theme.SurfaceHover
			st.BadgeFG = theme.TextSecondary
			st.BadgeBord = theme.Border
		}
		pillX := int(tx) + sc(230, s)
		pillH := sc(24, s)
		pillY := (h - pillH) / 2
		pw := g.DrawPill(st.BadgeText, theme.FontFamily, 11.5*s, true, st.BadgeBG, st.BadgeFG, st.BadgeBord, pillX, pillY, pillH, sc(11, s))

		if st.Elapsed != "" {
			g.DrawText(st.Elapsed, theme.MonoFamily, 12*s, false, theme.TextSecondary, float32(pillX+pw+sc(10, s)), 0, 120*s, float32(h), gdi.AlignNear, gdi.AlignCenter)
		}
	})
}

// ---------- KPIStrip ----------

type KPIData struct {
	Total       int
	ICMPCount   int
	TCPCount    int
	HTTPCount   int
	Connected   int
	Warning     int
	Unreachable int
	AvgMs       float64
	P95AvgMs    float64
	HasAvg      bool
	Sent        int
	Recv        int
	LossPct     float64
	Progress    float64 // 0..1, <0 为持续不确定模式
	Running     bool
	ThresholdMs float64
	Tick        int
}

type KPIStrip struct {
	cw   *walk.CustomWidget
	data KPIData
}

func (k *KPIStrip) paint(hdc win.HDC) {
	w, h := clientSize(k.cw.Handle())
	s := dpiScale(k.cw)
	d := k.data
	gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
		g.FillRect(theme.CanvasBG, 0, 0, w, h)

		barH := sc(4, s)
		cardAreaH := h - barH - sc(6, s)
		if cardAreaH < sc(40, s) {
			cardAreaH = h
		}
		gap := sc(10, s)
		n := 6
		cardW := (w - gap*(n-1)) / n
		if cardW < 60 {
			return
		}

		type cardInfo struct {
			title string
			val   string
			unit  string
			sub   string
			color theme.Color
			tint  theme.Color
		}

		connPct := "--"
		if d.Total > 0 {
			connPct = fmt.Sprintf("连通率 %.0f%%", float64(d.Connected)/float64(d.Total)*100)
		}
		avgStr := "--"
		p95Sub := "暂无采样"
		if d.HasAvg {
			avgStr = fmt.Sprintf("%.1f", d.AvgMs)
			p95Sub = fmt.Sprintf("均值 P95 %.1f ms", d.P95AvgMs)
		}
		lossColor := theme.GreenText
		lossTint := theme.GreenSoft
		if d.LossPct >= 10 {
			lossColor, lossTint = theme.RedText, theme.RedSoft
		} else if d.LossPct > 0 {
			lossColor, lossTint = theme.AmberText, theme.AmberSoft
		}
		thSub := "告警已关闭"
		if d.ThresholdMs > 0 {
			thSub = fmt.Sprintf("阈值 > %.0f ms", d.ThresholdMs)
		}
		protoSub := fmt.Sprintf("ICMP %d · TCP %d · HTTP %d", d.ICMPCount, d.TCPCount, d.HTTPCount)

		cards := []cardInfo{
			{"目标总数", fmt.Sprintf("%d", d.Total), "项", protoSub, theme.TextPrimary, theme.SurfaceHover},
			{"正常连通", fmt.Sprintf("%d", d.Connected), "项", connPct, theme.GreenText, theme.GreenSoft},
			{"高延迟 / 丢包", fmt.Sprintf("%d", d.Warning), "项", thSub, theme.AmberText, theme.AmberSoft},
			{"不可达 / 异常", fmt.Sprintf("%d", d.Unreachable), "项", "全失败或解析错误", theme.RedText, theme.RedSoft},
			{"平均延迟", avgStr, "ms", p95Sub, theme.Accent, theme.AccentSoft},
			{"总体丢包率", fmt.Sprintf("%.1f", d.LossPct), "%", fmt.Sprintf("成功 %d / 已发 %d", d.Recv, d.Sent), lossColor, lossTint},
		}

		rad := sc(10, s)
		for i, c := range cards {
			x := i * (cardW + gap)
			cw := cardW
			if i == n-1 {
				cw = w - x
			}
			g.FillCard(x, 0, cw, cardAreaH, rad)
			// 顶部左侧微弱语义圆点 + 标题
			dotSz := sc(7, s)
			g.FillEllipse(c.color, x+sc(13, s), sc(14, s), dotSz, dotSz)
			g.DrawText(c.title, theme.FontFamily, 11.5*s, false, theme.TextSecondary, float32(x+sc(25, s)), float32(sc(8, s)), float32(cw-sc(32, s)), float32(sc(18, s)), gdi.AlignNear, gdi.AlignCenter)

			// 主数值 + 单位
			valW := g.MeasureTextWidth(c.val, theme.FontFamily, 21*s, true)
			g.DrawText(c.val, theme.FontFamily, 21*s, true, c.color, float32(x+sc(13, s)), float32(sc(22, s)), valW+8*s, float32(sc(26, s)), gdi.AlignNear, gdi.AlignCenter)
			if c.unit != "" {
				g.DrawText(c.unit, theme.FontFamily, 11*s, false, theme.TextMuted, float32(x+sc(13, s))+valW+2*s, float32(sc(28, s)), 36*s, float32(sc(18, s)), gdi.AlignNear, gdi.AlignCenter)
			}

			// 底部副说明
			g.DrawText(c.sub, theme.FontFamily, 10*s, false, theme.TextMuted, float32(x+sc(13, s)), float32(cardAreaH-sc(19, s)), float32(cw-sc(20, s)), float32(sc(15, s)), gdi.AlignNear, gdi.AlignCenter)

			// 右上角装饰色块条
			accentW := sc(3, s)
			g.FillRoundRect(c.tint, x+cw-sc(10, s)-accentW, sc(12, s), accentW+sc(2, s), cardAreaH-sc(24, s), sc(2, s))
		}

		// 总体进度条
		py := cardAreaH + sc(5, s)
		g.FillRoundRect(theme.Border, 0, py, w, barH, barH/2)
		if d.Progress < 0 && d.Running {
			// 持续模式流动高光条
			segW := w / 4
			pos := (d.Tick * sc(18, s)) % (w + segW)
			sx := pos - segW
			g.Clip(0, py, w, barH)
			g.FillRoundRect(theme.Accent, sx, py, segW, barH, barH/2)
			g.ResetClip()
		} else if d.Progress > 0 {
			pw := int(float64(w) * math.Min(d.Progress, 1))
			if pw > 0 {
				col := theme.Accent
				if !d.Running && d.Progress >= 0.999 {
					col = theme.Green
				}
				g.FillRoundRect(col, 0, py, pw, barH, barH/2)
			}
		}
	})
}

// ---------- FilterTabs ----------

type FilterTab struct {
	Key   string
	Label string
	Count int
	Color theme.Color
	Soft  theme.Color
	x0    int
	x1    int
}

type FilterBar struct {
	cw       *walk.CustomWidget
	tabs     []FilterTab
	active   string
	hoverIdx int
	showCnt  bool
	onChange func(key string)
}

func newFilterBar(tabs []FilterTab, active string, showCnt bool, onChange func(key string)) *FilterBar {
	return &FilterBar{tabs: tabs, active: active, hoverIdx: -1, showCnt: showCnt, onChange: onChange}
}

func (fb *FilterBar) Init() {
	if fb.cw == nil {
		return
	}
	installHoverLeave(fb.cw.Handle(), func() {
		if fb.hoverIdx != -1 {
			fb.hoverIdx = -1
			fb.cw.Invalidate()
		}
	})
}

func (fb *FilterBar) Declarative(minW, minH int) d.CustomWidget {
	return d.CustomWidget{
		AssignTo:            &fb.cw,
		MinSize:             d.Size{Width: minW, Height: minH},
		PaintMode:           d.PaintNoErase,
		InvalidatesOnResize: true,
		PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
			fb.paint(canvas.HDC())
			return nil
		},
		OnMouseMove: func(x, y int, _ walk.MouseButton) {
			idx := fb.hitTest(x)
			if idx != fb.hoverIdx {
				fb.hoverIdx = idx
				gdi.TrackMouseLeave(fb.cw.Handle())
				fb.cw.Invalidate()
			}
		},
		OnMouseDown: func(x, y int, button walk.MouseButton) {
			if button != walk.LeftButton {
				return
			}
			idx := fb.hitTest(x)
			if idx >= 0 && fb.tabs[idx].Key != fb.active {
				fb.active = fb.tabs[idx].Key
				fb.cw.Invalidate()
				if fb.onChange != nil {
					fb.onChange(fb.active)
				}
			}
		},
	}
}

func (fb *FilterBar) hitTest(x int) int {
	for i, t := range fb.tabs {
		if x >= t.x0 && x <= t.x1 {
			return i
		}
	}
	return -1
}

func (fb *FilterBar) SetCounts(counts map[string]int) {
	changed := false
	for i := range fb.tabs {
		c := counts[fb.tabs[i].Key]
		if fb.tabs[i].Count != c {
			fb.tabs[i].Count = c
			changed = true
		}
	}
	if changed && fb.cw != nil {
		fb.cw.Invalidate()
	}
}

func (fb *FilterBar) paint(hdc win.HDC) {
	w, h := clientSize(fb.cw.Handle())
	s := dpiScale(fb.cw)
	gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
		g.FillRect(theme.CanvasBG, 0, 0, w, h)
		// 分段胶囊底槽
		g.FillRoundRect(theme.Surface, 0, 1, w, h-2, sc(8, s))
		g.DrawRoundRect(theme.Border, 1, 0, 1, w-1, h-3, sc(8, s))

		x := sc(4, s)
		pillH := h - sc(8, s)
		pillY := sc(4, s)
		for i := range fb.tabs {
			t := &fb.tabs[i]
			txt := t.Label
			if fb.showCnt {
				txt = fmt.Sprintf("%s %d", t.Label, t.Count)
			}
			tw := int(math.Ceil(float64(g.MeasureTextWidth(txt, theme.FontFamily, 11.2*s, t.Key == fb.active))))
			pw := tw + sc(16, s)
			t.x0 = x
			t.x1 = x + pw

			isAct := t.Key == fb.active
			if isAct {
				bg := t.Soft
				if (bg>>24)&0xFF == 0 {
					bg = theme.AccentSoft
				}
				fg := t.Color
				if (fg>>24)&0xFF == 0 {
					fg = theme.Accent
				}
				g.FillRoundRect(bg, x, pillY, pw, pillH, sc(6, s))
				g.DrawText(txt, theme.FontFamily, 11.2*s, true, fg, float32(x), float32(pillY), float32(pw), float32(pillH), gdi.AlignCenter, gdi.AlignCenter)
			} else {
				if i == fb.hoverIdx {
					g.FillRoundRect(theme.SurfaceHover, x, pillY, pw, pillH, sc(6, s))
				}
				g.DrawText(txt, theme.FontFamily, 11.2*s, false, theme.TextSecondary, float32(x), float32(pillY), float32(pw), float32(pillH), gdi.AlignCenter, gdi.AlignCenter)
			}
			x += pw + sc(2, s)
		}
	})
}

// ---------- TargetTable (100% GDI+ 自绘虚拟表格) ----------

type tableColDef struct {
	key      string
	title    string
	width    float32 // 96dpi 基准宽度，<=0 为弹性主列
	minWidth float32
	align    int32
	prio     int // 0=必显，1/2=窄窗自动隐藏
	sortable bool
}

var targetCols = []tableColDef{
	{"target", "目标 / 备注", 0, 165, gdi.AlignNear, 0, true},
	{"proto", "协议", 54, 48, gdi.AlignCenter, 0, true},
	{"sent", "已发", 44, 38, gdi.AlignFar, 0, true},
	{"loss", "丢包率", 68, 58, gdi.AlignFar, 0, true},
	{"last", "最新(ms)", 62, 54, gdi.AlignFar, 0, true},
	{"avg", "平均(ms)", 62, 54, gdi.AlignFar, 0, true},
	{"jitter", "抖动", 50, 44, gdi.AlignFar, 1, true},
	{"p95", "P95", 48, 42, gdi.AlignFar, 2, true},
	{"meta", "TTL/码", 56, 48, gdi.AlignCenter, 2, false},
	{"spark", "趋势", 78, 64, gdi.AlignCenter, 1, false},
	{"state", "状态", 74, 66, gdi.AlignCenter, 0, true},
}

type colLayout struct {
	def tableColDef
	x   int
	w   int
}

type TargetTable struct {
	cw          *walk.CustomWidget
	rows        []pinger.TargetStatus
	thresholdMs float64
	selectedIdx int // 视图行索引
	hoverRow    int
	hoverCol    int // 表头悬停列
	scrollY     int // 像素
	sortKey     string
	sortAsc     bool
	draggingSB  bool
	dragStartY  int
	dragStartSY int
	lastClickT  time.Time
	lastClickR  int
	layouts     []colLayout

	onSelect      func(origIdx int)
	onDoubleClick func(origIdx int)
	onRightClick  func(x, y, origIdx int)
	onSortChange  func(key string, asc bool)
}

func newTargetTable() *TargetTable {
	return &TargetTable{selectedIdx: -1, hoverRow: -1, hoverCol: -1, lastClickR: -1}
}

func (tt *TargetTable) Init() {
	if tt.cw == nil {
		return
	}
	installWheelAndLeave(tt.cw.Handle(),
		func(delta int) {
			s := dpiScale(tt.cw)
			step := sc(42, s) * 2
			if delta > 0 {
				tt.scrollY -= step
			} else {
				tt.scrollY += step
			}
			tt.clampScroll()
			tt.cw.Invalidate()
		},
		func() {
			if tt.hoverRow != -1 || tt.hoverCol != -1 {
				tt.hoverRow = -1
				tt.hoverCol = -1
				tt.cw.Invalidate()
			}
		},
	)
}

func (tt *TargetTable) Declarative() d.CustomWidget {
	return d.CustomWidget{
		AssignTo:            &tt.cw,
		MinSize:             d.Size{Width: 460, Height: 240},
		StretchFactor:       100,
		PaintMode:           d.PaintNoErase,
		InvalidatesOnResize: true,
		Style:               win.WS_TABSTOP,
		PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
			tt.paint(canvas.HDC())
			return nil
		},
		OnMouseMove: func(x, y int, _ walk.MouseButton) {
			if tt.draggingSB {
				_, h := clientSize(tt.cw.Handle())
				s := dpiScale(tt.cw)
				hdrH := sc(34, s)
				rowH := sc(40, s)
				bodyH := h - hdrH - sc(4, s)
				totalH := len(tt.rows) * rowH
				if totalH > bodyH && bodyH > 0 {
					dy := y - tt.dragStartY
					tt.scrollY = tt.dragStartSY + int(float64(dy)*float64(totalH)/float64(bodyH))
					tt.clampScroll()
					tt.cw.Invalidate()
				}
				return
			}
			gdi.TrackMouseLeave(tt.cw.Handle())
			hdrH := sc(34, dpiScale(tt.cw))
			newHRow, newHCol := -1, -1
			if y >= 0 && y < hdrH {
				for i, cl := range tt.layouts {
					if x >= cl.x && x < cl.x+cl.w && cl.def.sortable {
						newHCol = i
						break
					}
				}
			} else if y >= hdrH {
				rowH := sc(40, dpiScale(tt.cw))
				idx := (y - hdrH + tt.scrollY) / rowH
				if idx >= 0 && idx < len(tt.rows) {
					newHRow = idx
				}
			}
			if newHRow != tt.hoverRow || newHCol != tt.hoverCol {
				tt.hoverRow = newHRow
				tt.hoverCol = newHCol
				tt.cw.Invalidate()
			}
		},
		OnMouseDown: func(x, y int, button walk.MouseButton) {
			_ = tt.cw.SetFocus()
			w, h := clientSize(tt.cw.Handle())
			s := dpiScale(tt.cw)
			hdrH := sc(34, s)
			rowH := sc(40, s)
			bodyH := h - hdrH - sc(4, s)
			totalH := len(tt.rows) * rowH

			// 滚动条拖动
			if button == walk.LeftButton && totalH > bodyH && x >= w-sc(12, s) && y >= hdrH {
				tt.draggingSB = true
				tt.dragStartY = y
				tt.dragStartSY = tt.scrollY
				win.SetCapture(tt.cw.Handle())
				return
			}

			// 点击表头排序
			if button == walk.LeftButton && y >= 0 && y < hdrH {
				for _, cl := range tt.layouts {
					if x >= cl.x && x < cl.x+cl.w && cl.def.sortable {
						if tt.sortKey == cl.def.key {
							if tt.sortAsc {
								tt.sortAsc = false
							} else {
								tt.sortKey = ""
								tt.sortAsc = true
							}
						} else {
							tt.sortKey = cl.def.key
							tt.sortAsc = true
						}
						tt.cw.Invalidate()
						if tt.onSortChange != nil {
							tt.onSortChange(tt.sortKey, tt.sortAsc)
						}
						return
					}
				}
				return
			}

			// 点击数据行
			idx := (y - hdrH + tt.scrollY) / rowH
			if idx >= 0 && idx < len(tt.rows) {
				tt.selectedIdx = idx
				tt.cw.Invalidate()
				origIdx := tt.rows[idx].OrigIndex
				if tt.onSelect != nil {
					tt.onSelect(origIdx)
				}
				if button == walk.LeftButton {
					now := time.Now()
					if idx == tt.lastClickR && now.Sub(tt.lastClickT) < 420*time.Millisecond {
						tt.lastClickR = -1
						if tt.onDoubleClick != nil {
							tt.onDoubleClick(origIdx)
						}
					} else {
						tt.lastClickR = idx
						tt.lastClickT = now
					}
				} else if button == walk.RightButton && tt.onRightClick != nil {
					tt.onRightClick(x, y, origIdx)
				}
			}
		},
		OnMouseUp: func(x, y int, button walk.MouseButton) {
			if tt.draggingSB {
				tt.draggingSB = false
				win.ReleaseCapture()
			}
		},
		OnKeyDown: func(key walk.Key) {
			if len(tt.rows) == 0 {
				return
			}
			prev := tt.selectedIdx
			switch key {
			case walk.KeyUp:
				if tt.selectedIdx > 0 {
					tt.selectedIdx--
				} else if tt.selectedIdx < 0 {
					tt.selectedIdx = 0
				}
			case walk.KeyDown:
				if tt.selectedIdx < len(tt.rows)-1 {
					tt.selectedIdx++
				}
			case walk.KeyHome:
				tt.selectedIdx = 0
			case walk.KeyEnd:
				tt.selectedIdx = len(tt.rows) - 1
			case walk.Key(win.VK_PRIOR):
				tt.selectedIdx -= 8
				if tt.selectedIdx < 0 {
					tt.selectedIdx = 0
				}
			case walk.Key(win.VK_NEXT):
				tt.selectedIdx += 8
				if tt.selectedIdx >= len(tt.rows) {
					tt.selectedIdx = len(tt.rows) - 1
				}
			default:
				return
			}
			if tt.selectedIdx != prev {
				tt.ensureVisible(tt.selectedIdx)
				tt.cw.Invalidate()
				if tt.onSelect != nil && tt.selectedIdx >= 0 && tt.selectedIdx < len(tt.rows) {
					tt.onSelect(tt.rows[tt.selectedIdx].OrigIndex)
				}
			}
		},
	}
}

func (tt *TargetTable) SetRows(rows []pinger.TargetStatus, selectedOrigIdx int, thresholdMs float64) {
	tt.rows = rows
	tt.thresholdMs = thresholdMs
	tt.selectedIdx = -1
	for i, st := range rows {
		if st.OrigIndex == selectedOrigIdx {
			tt.selectedIdx = i
			break
		}
	}
	tt.clampScroll()
	if tt.cw != nil {
		tt.cw.Invalidate()
	}
}

func (tt *TargetTable) clampScroll() {
	if tt.cw == nil {
		return
	}
	_, h := clientSize(tt.cw.Handle())
	s := dpiScale(tt.cw)
	hdrH := sc(34, s)
	rowH := sc(40, s)
	bodyH := h - hdrH - sc(4, s)
	maxScroll := len(tt.rows)*rowH - bodyH
	if maxScroll < 0 {
		maxScroll = 0
	}
	if tt.scrollY > maxScroll {
		tt.scrollY = maxScroll
	}
	if tt.scrollY < 0 {
		tt.scrollY = 0
	}
}

func (tt *TargetTable) ensureVisible(rowIdx int) {
	if tt.cw == nil || rowIdx < 0 {
		return
	}
	_, h := clientSize(tt.cw.Handle())
	s := dpiScale(tt.cw)
	hdrH := sc(34, s)
	rowH := sc(40, s)
	bodyH := h - hdrH - sc(4, s)
	yTop := rowIdx * rowH
	yBot := yTop + rowH
	if yTop < tt.scrollY {
		tt.scrollY = yTop
	} else if yBot > tt.scrollY+bodyH {
		tt.scrollY = yBot - bodyH
	}
	tt.clampScroll()
}

func (tt *TargetTable) computeLayouts(w int, s float32, hasSB bool) []colLayout {
	padL := sc(12, s)
	padR := sc(10, s)
	if hasSB {
		padR += sc(10, s)
	}
	avail := w - padL - padR
	maxPrio := 2
	if float32(avail)/s < 620 {
		maxPrio = 0
	} else if float32(avail)/s < 755 {
		maxPrio = 1
	}
	var active []tableColDef
	fixedSum := 0
	for _, c := range targetCols {
		if c.prio <= maxPrio {
			active = append(active, c)
			if c.width > 0 {
				fixedSum += sc(c.width, s)
			}
		}
	}
	flexW := avail - fixedSum
	if flexW < sc(140, s) {
		flexW = sc(140, s)
	}
	out := make([]colLayout, len(active))
	x := padL
	for i, c := range active {
		cw := sc(c.width, s)
		if c.width == 0 {
			cw = flexW
		}
		out[i] = colLayout{def: c, x: x, w: cw}
		x += cw
	}
	return out
}

func (tt *TargetTable) paint(hdc win.HDC) {
	w, h := clientSize(tt.cw.Handle())
	s := dpiScale(tt.cw)
	gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
		g.FillRect(theme.CanvasBG, 0, 0, w, h)
		rad := sc(10, s)
		g.FillCard(0, 0, w, h, rad)

		hdrH := sc(34, s)
		rowH := sc(40, s)
		bodyH := h - hdrH - sc(4, s)
		totalH := len(tt.rows) * rowH
		hasSB := totalH > bodyH

		tt.layouts = tt.computeLayouts(w, s, hasSB)

		// 表头背景
		g.Clip(1, 1, w-2, hdrH)
		g.FillRoundRect(theme.SurfaceMuted, 1, 1, w-2, hdrH+rad, rad)
		g.ResetClip()
		g.DrawLine(theme.Border, 1, 1, hdrH, w-2, hdrH)

		// 表头文字与排序箭头
		for i, cl := range tt.layouts {
			fg := theme.TextSecondary
			if i == tt.hoverCol {
				fg = theme.TextPrimary
			}
			title := cl.def.title
			if tt.sortKey == cl.def.key {
				if tt.sortAsc {
					title += " ▲"
				} else {
					title += " ▼"
				}
				fg = theme.Accent
			}
			g.DrawText(title, theme.FontFamily, 11.2*s, tt.sortKey == cl.def.key, fg,
				float32(cl.x+sc(4, s)), 0, float32(cl.w-sc(8, s)), float32(hdrH), cl.def.align, gdi.AlignCenter)
		}

		// 空状态
		if len(tt.rows) == 0 {
			g.DrawText("暂无匹配的目标数据", theme.FontFamily, 14*s, true, theme.TextSecondary, 0, float32(hdrH+bodyH/2-sc(24, s)), float32(w), float32(sc(24, s)), gdi.AlignCenter, gdi.AlignCenter)
			g.DrawText("请在上方添加目标后点击“开始测试”，或切换筛选条件", theme.FontFamily, 11.5*s, false, theme.TextMuted, 0, float32(hdrH+bodyH/2+sc(2, s)), float32(w), float32(sc(20, s)), gdi.AlignCenter, gdi.AlignCenter)
			return
		}

		// 裁剪数据区域
		g.Clip(1, hdrH+1, w-2, bodyH)
		first := tt.scrollY / rowH
		if first < 0 {
			first = 0
		}
		last := (tt.scrollY+bodyH)/rowH + 1
		if last >= len(tt.rows) {
			last = len(tt.rows) - 1
		}

		for i := first; i <= last; i++ {
			st := tt.rows[i]
			ry := hdrH + i*rowH - tt.scrollY

			// 行背景
			if i == tt.selectedIdx {
				g.FillRect(theme.SurfaceSelect, 1, ry, w-2, rowH)
				g.FillRect(theme.Accent, 1, ry+sc(4, s), sc(3, s), rowH-sc(8, s))
			} else if i == tt.hoverRow {
				g.FillRect(theme.SurfaceHover, 1, ry, w-2, rowH)
			}
			g.DrawLine(theme.BorderLight, 1, sc(8, s), ry+rowH-1, w-sc(8, s), ry+rowH-1)

			for _, cl := range tt.layouts {
				tt.paintCell(g, cl, st, ry, rowH, s)
			}
		}
		g.ResetClip()

		// 极简圆角滚动条
		if hasSB && bodyH > sc(24, s) {
			sbW := sc(6, s)
			sbX := w - sbW - sc(4, s)
			trackH := bodyH - sc(8, s)
			thumbH := int(float64(trackH) * float64(bodyH) / float64(totalH))
			if thumbH < sc(28, s) {
				thumbH = sc(28, s)
			}
			maxScroll := totalH - bodyH
			thumbY := hdrH + sc(4, s)
			if maxScroll > 0 {
				thumbY += int(float64(trackH-thumbH) * float64(tt.scrollY) / float64(maxScroll))
			}
			col := theme.Scrollbar
			if tt.draggingSB {
				col = theme.ScrollbarHov
			}
			g.FillRoundRect(col, sbX, thumbY, sbW, thumbH, sbW/2)
		}
	})
}

func (tt *TargetTable) paintCell(g *gdi.Graphics, cl colLayout, st pinger.TargetStatus, ry, rowH int, s float32) {
	padX := sc(4, s)
	cx := float32(cl.x + padX)
	cw := float32(cl.w - padX*2)
	cy := float32(ry)
	ch := float32(rowH)

	switch cl.def.key {
	case "target":
		label := st.Target.Label()
		sub := st.Target.Alias
		if sub == "" && st.Resolved != nil && st.Resolved.String() != st.Target.Host {
			sub = st.Resolved.String()
		}
		if sub != "" {
			g.DrawText(label, theme.FontFamily, 12*s, true, theme.TextPrimary, cx, cy+float32(sc(4, s)), cw, float32(sc(18, s)), gdi.AlignNear, gdi.AlignCenter)
			g.DrawText(sub, theme.FontFamily, 10.2*s, false, theme.TextMuted, cx, cy+float32(sc(21, s)), cw, float32(sc(15, s)), gdi.AlignNear, gdi.AlignCenter)
		} else {
			g.DrawText(label, theme.FontFamily, 12*s, true, theme.TextPrimary, cx, cy, cw, ch, gdi.AlignNear, gdi.AlignCenter)
		}

	case "proto":
		bg, fg := theme.ICMPSoft, theme.ICMPText
		switch st.Target.Kind {
		case pinger.KindTCP:
			bg, fg = theme.TCPSoft, theme.TCPText
		case pinger.KindHTTP:
			bg, fg = theme.HTTPSoft, theme.HTTPText
		}
		txt := st.Target.Kind.String()
		ph := sc(20, s)
		pw := int(math.Ceil(float64(g.MeasureTextWidth(txt, theme.FontFamily, 10.2*s, true)))) + sc(12, s)
		px := cl.x + (cl.w-pw)/2
		py := ry + (rowH-ph)/2
		g.FillRoundRect(bg, px, py, pw, ph, ph/2)
		g.DrawText(txt, theme.FontFamily, 10.2*s, true, fg, float32(px), float32(py), float32(pw), float32(ph), gdi.AlignCenter, gdi.AlignCenter)

	case "sent":
		g.DrawText(fmt.Sprintf("%d", st.Sent), theme.MonoFamily, 11.5*s, false, theme.TextSecondary, cx, cy, cw, ch, gdi.AlignFar, gdi.AlignCenter)

	case "loss":
		loss := st.Loss()
		fg := theme.TextMuted
		barCol := theme.Green
		if st.Sent > 0 {
			if loss >= 20 {
				fg, barCol = theme.RedText, theme.Red
			} else if loss > 0 {
				fg, barCol = theme.AmberText, theme.Amber
			} else {
				fg = theme.GreenText
			}
		}
		g.DrawText(fmt.Sprintf("%.1f%%", loss), theme.MonoFamily, 11.5*s, loss > 0, fg, cx, cy+float32(sc(4, s)), cw, float32(sc(20, s)), gdi.AlignFar, gdi.AlignCenter)
		// 微型丢包进度条
		barW := cl.w - sc(14, s)
		barX := cl.x + sc(8, s)
		barY := ry + rowH - sc(11, s)
		barH := sc(3, s)
		g.FillRoundRect(theme.BorderLight, barX, barY, barW, barH, 2)
		if st.Sent > 0 && loss > 0 {
			fw := int(float64(barW) * math.Min(loss/100, 1))
			if fw < 3 {
				fw = 3
			}
			g.FillRoundRect(barCol, barX, barY, fw, barH, 2)
		}

	case "last":
		if st.Recv > 0 {
			fg := theme.GreenText
			if tt.thresholdMs > 0 && st.Last > tt.thresholdMs {
				fg = theme.AmberText
			}
			g.DrawText(fmt.Sprintf("%.1f", st.Last), theme.MonoFamily, 11.8*s, true, fg, cx, cy, cw, ch, gdi.AlignFar, gdi.AlignCenter)
		} else {
			g.DrawText("--", theme.MonoFamily, 11.5*s, false, theme.TextMuted, cx, cy, cw, ch, gdi.AlignFar, gdi.AlignCenter)
		}

	case "avg":
		if st.Recv > 0 {
			g.DrawText(fmt.Sprintf("%.1f", st.Avg()), theme.MonoFamily, 11.5*s, false, theme.TextPrimary, cx, cy, cw, ch, gdi.AlignFar, gdi.AlignCenter)
		} else {
			g.DrawText("--", theme.MonoFamily, 11.5*s, false, theme.TextMuted, cx, cy, cw, ch, gdi.AlignFar, gdi.AlignCenter)
		}

	case "jitter":
		if st.JitterCount > 0 {
			g.DrawText(fmt.Sprintf("%.1f", st.Jitter()), theme.MonoFamily, 11.2*s, false, theme.TextSecondary, cx, cy, cw, ch, gdi.AlignFar, gdi.AlignCenter)
		} else {
			g.DrawText("--", theme.MonoFamily, 11.2*s, false, theme.TextMuted, cx, cy, cw, ch, gdi.AlignFar, gdi.AlignCenter)
		}

	case "p95":
		if st.Recv > 0 {
			g.DrawText(fmt.Sprintf("%.1f", st.P95), theme.MonoFamily, 11.2*s, false, theme.TextSecondary, cx, cy, cw, ch, gdi.AlignFar, gdi.AlignCenter)
		} else {
			g.DrawText("--", theme.MonoFamily, 11.2*s, false, theme.TextMuted, cx, cy, cw, ch, gdi.AlignFar, gdi.AlignCenter)
		}

	case "meta":
		txt := "--"
		fg := theme.TextMuted
		if st.Target.Kind == pinger.KindHTTP && st.HTTPStatus > 0 {
			txt = fmt.Sprintf("%d", st.HTTPStatus)
			if st.HTTPStatus >= 400 {
				fg = theme.RedText
			} else if st.HTTPStatus >= 300 {
				fg = theme.AmberText
			} else {
				fg = theme.GreenText
			}
		} else if st.Target.Kind == pinger.KindICMP && st.LastTTL > 0 {
			txt = fmt.Sprintf("TTL %d", st.LastTTL)
			fg = theme.TextSecondary
		} else if st.Target.Kind == pinger.KindTCP && st.Recv > 0 {
			txt = fmt.Sprintf(":%d", st.Target.Port)
			fg = theme.TextSecondary
		}
		g.DrawText(txt, theme.MonoFamily, 10.8*s, false, fg, cx, cy, cw, ch, gdi.AlignCenter, gdi.AlignCenter)

	case "spark":
		paintMiniSparkline(g, st, cl.x+sc(6, s), ry+sc(8, s), cl.w-sc(12, s), rowH-sc(16, s), tt.thresholdMs)

	case "state":
		bg, fg, bord := stateColors(st, tt.thresholdMs)
		label := "● " + report.StateText(st, tt.thresholdMs)
		if st.Status == pinger.StatusWaiting {
			label = "○ 等待中"
		}
		ph := sc(22, s)
		pw := int(math.Ceil(float64(g.MeasureTextWidth(label, theme.FontFamily, 10.5*s, true)))) + sc(14, s)
		if pw > cl.w-sc(4, s) {
			pw = cl.w - sc(4, s)
		}
		px := cl.x + (cl.w-pw)/2
		py := ry + (rowH-ph)/2
		g.FillRoundRect(bg, px, py, pw, ph, ph/2)
		g.DrawRoundRect(bord, 1, px, py, pw-1, ph-1, ph/2)
		g.DrawText(label, theme.FontFamily, 10.5*s, true, fg, float32(px), float32(py), float32(pw), float32(ph), gdi.AlignCenter, gdi.AlignCenter)
	}
}

func stateColors(st pinger.TargetStatus, highMs float64) (bg, fg, bord theme.Color) {
	switch st.Status {
	case pinger.StatusWaiting:
		return theme.SurfaceHover, theme.TextSecondary, theme.Border
	case pinger.StatusError:
		return theme.RedSoft, theme.RedText, theme.RedBord
	case pinger.StatusTesting:
		if st.Sent > 0 && st.Recv == 0 {
			return theme.RedSoft, theme.RedText, theme.RedBord
		}
		if st.Loss() > 0 || (highMs > 0 && st.Recv > 0 && st.Last > highMs) {
			return theme.AmberSoft, theme.AmberText, theme.AmberBord
		}
		return theme.AccentSoft, theme.Accent, theme.AccentBord
	case pinger.StatusDone:
		if st.Sent > 0 && st.Recv == 0 {
			return theme.RedSoft, theme.RedText, theme.RedBord
		}
		if st.Loss() > 0 || (highMs > 0 && st.Recv > 0 && st.Last > highMs) {
			return theme.AmberSoft, theme.AmberText, theme.AmberBord
		}
		return theme.GreenSoft, theme.GreenText, theme.GreenBord
	}
	return theme.SurfaceHover, theme.TextSecondary, theme.Border
}

func paintMiniSparkline(g *gdi.Graphics, st pinger.TargetStatus, x, y, w, h int, highMs float64) {
	n := int(st.SparkLen)
	if n == 0 || w < 10 || h < 8 {
		g.DrawLine(theme.Border, 1, x+4, y+h/2, x+w-4, y+h/2)
		return
	}
	minV := float32(1e9)
	maxV := float32(-1e9)
	okAny := false
	for i := 0; i < n; i++ {
		if (st.SparkOK & (1 << uint(i))) != 0 {
			v := st.Spark[i]
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
			okAny = true
		}
	}
	if !okAny {
		minV, maxV = 0, 1
	} else {
		span := maxV - minV
		if span < 4 {
			mid := (minV + maxV) / 2
			minV = mid - 2
			maxV = mid + 2
			if minV < 0 {
				minV = 0
				maxV = 4
			}
		} else {
			minV -= span * 0.18
			maxV += span * 0.18
			if minV < 0 {
				minV = 0
			}
		}
	}
	span := maxV - minV
	if span <= 0 {
		span = 1
	}
	var seg []gdi.PointI
	lineCol := theme.Green
	if highMs > 0 && okAny && float64(st.Last) > highMs {
		lineCol = theme.Amber
	}
	flushSeg := func() {
		if len(seg) >= 2 {
			g.DrawLines(lineCol, 1.6, seg)
		} else if len(seg) == 1 {
			g.FillEllipse(lineCol, int(seg[0].X)-2, int(seg[0].Y)-2, 4, 4)
		}
		seg = seg[:0]
	}
	for i := 0; i < n; i++ {
		px := x + w/2
		if n > 1 {
			px = x + i*(w-4)/(n-1) + 2
		}
		if (st.SparkOK & (1 << uint(i))) == 0 {
			flushSeg()
			g.FillRoundRect(theme.Red, px-1, y+h-6, 3, 6, 1)
			continue
		}
		ratio := float64(st.Spark[i]-minV) / float64(span)
		if ratio > 1 {
			ratio = 1
		}
		if ratio < 0 {
			ratio = 0
		}
		py := y + h - 2 - int(ratio*float64(h-4))
		seg = append(seg, gdi.PointI{X: int32(px), Y: int32(py)})
	}
	flushSeg()
}

// ---------- StatusFooter ----------

type StatusFooter struct {
	cw    *walk.CustomWidget
	left  string
	right string
	dot   theme.Color
}

func (sf *StatusFooter) paint(hdc win.HDC) {
	w, h := clientSize(sf.cw.Handle())
	s := dpiScale(sf.cw)
	gdi.PaintBuffered(hdc, w, h, func(g *gdi.Graphics) {
		g.FillRect(theme.Surface, 0, 0, w, h)
		g.DrawLine(theme.Border, 1, 0, 0, w, 0)
		dot := sf.dot
		if (dot>>24)&0xFF == 0 {
			dot = theme.TextMuted
		}
		ds := sc(7, s)
		g.FillEllipse(dot, sc(14, s), (h-ds)/2, ds, ds)
		g.DrawText(sf.left, theme.FontFamily, 11*s, false, theme.TextSecondary, float32(sc(26, s)), 0, float32(w-sc(280, s)), float32(h), gdi.AlignNear, gdi.AlignCenter)
		g.DrawText(sf.right, theme.FontFamily, 10.5*s, false, theme.TextMuted, float32(w-sc(260, s)), 0, float32(sc(246, s)), float32(h), gdi.AlignFar, gdi.AlignCenter)
	})
}

// 保留 unsafe 引用检查占位
var _ = unsafe.Sizeof(uintptr(0))
