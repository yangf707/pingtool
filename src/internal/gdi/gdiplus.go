//go:build windows

package gdi

import (
	"math"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/lxn/win"

	"pingtool/internal/theme"
)

var (
	gdiplus                      = syscall.NewLazyDLL("gdiplus.dll")
	procGdiplusStartup           = gdiplus.NewProc("GdiplusStartup")
	procGdiplusShutdown          = gdiplus.NewProc("GdiplusShutdown")
	procGdipCreateFromHDC        = gdiplus.NewProc("GdipCreateFromHDC")
	procGdipDeleteGraphics       = gdiplus.NewProc("GdipDeleteGraphics")
	procGdipSetSmoothingMode     = gdiplus.NewProc("GdipSetSmoothingMode")
	procGdipSetTextRenderingHint = gdiplus.NewProc("GdipSetTextRenderingHint")
	procGdipSetPixelOffsetMode   = gdiplus.NewProc("GdipSetPixelOffsetMode")
	procGdipSetClipRectI         = gdiplus.NewProc("GdipSetClipRectI")
	procGdipResetClip            = gdiplus.NewProc("GdipResetClip")

	procGdipCreateSolidFill   = gdiplus.NewProc("GdipCreateSolidFill")
	procGdipDeleteBrush       = gdiplus.NewProc("GdipDeleteBrush")
	procGdipCreateLineBrushI  = gdiplus.NewProc("GdipCreateLineBrushI")
	procGdipCreatePen1        = gdiplus.NewProc("GdipCreatePen1")
	procGdipSetPenDashStyle   = gdiplus.NewProc("GdipSetPenDashStyle")
	procGdipSetPenLineJoin    = gdiplus.NewProc("GdipSetPenLineJoin")
	procGdipSetPenStartCap    = gdiplus.NewProc("GdipSetPenStartCap")
	procGdipSetPenEndCap      = gdiplus.NewProc("GdipSetPenEndCap")
	procGdipDeletePen         = gdiplus.NewProc("GdipDeletePen")

	procGdipCreatePath       = gdiplus.NewProc("GdipCreatePath")
	procGdipDeletePath       = gdiplus.NewProc("GdipDeletePath")
	procGdipStartPathFigure  = gdiplus.NewProc("GdipStartPathFigure")
	procGdipClosePathFigure  = gdiplus.NewProc("GdipClosePathFigure")
	procGdipAddPathLineI     = gdiplus.NewProc("GdipAddPathLineI")
	procGdipAddPathBezierI   = gdiplus.NewProc("GdipAddPathBezierI")
	procGdipFillPath         = gdiplus.NewProc("GdipFillPath")
	procGdipDrawPath         = gdiplus.NewProc("GdipDrawPath")

	procGdipFillRectangleI = gdiplus.NewProc("GdipFillRectangleI")
	procGdipDrawRectangleI = gdiplus.NewProc("GdipDrawRectangleI")
	procGdipFillEllipseI   = gdiplus.NewProc("GdipFillEllipseI")
	procGdipDrawEllipseI   = gdiplus.NewProc("GdipDrawEllipseI")
	procGdipDrawLineI      = gdiplus.NewProc("GdipDrawLineI")
	procGdipDrawLinesI     = gdiplus.NewProc("GdipDrawLinesI")
	procGdipFillPolygonI   = gdiplus.NewProc("GdipFillPolygonI")

	procGdipCreateFontFromLogfontW = gdiplus.NewProc("GdipCreateFontFromLogfontW")
	procGdipDeleteFont             = gdiplus.NewProc("GdipDeleteFont")
	procGdipCreateStringFormat     = gdiplus.NewProc("GdipCreateStringFormat")
	procGdipSetStringFormatAlign   = gdiplus.NewProc("GdipSetStringFormatAlign")
	procGdipSetStringFormatLAlign  = gdiplus.NewProc("GdipSetStringFormatLineAlign")
	procGdipSetStringFormatFlags   = gdiplus.NewProc("GdipSetStringFormatFlags")
	procGdipSetStringFormatTrim    = gdiplus.NewProc("GdipSetStringFormatTrimming")
	procGdipDeleteStringFormat     = gdiplus.NewProc("GdipDeleteStringFormat")
	procGdipDrawString             = gdiplus.NewProc("GdipDrawString")
	procGdipMeasureString          = gdiplus.NewProc("GdipMeasureString")

	oleaut32         = syscall.NewLazyDLL("oleaut32.dll")
	procDispCallFunc = oleaut32.NewProc("DispCallFunc")
)

const (
	SmoothingModeAntiAlias            = 4
	TextRenderingHintClearTypeGridFit = 5
	PixelOffsetModeHalf               = 4

	CombineModeReplace   = 0
	CombineModeIntersect = 1

	UnitPixel = 2

	DashSolid = 0
	DashDash  = 1
	DashDot   = 2

	LineCapRound  = 2
	LineJoinRound = 2

	AlignNear   = 0
	AlignCenter = 1
	AlignFar    = 2

	FormatNoWrap  = 0x1000
	FormatNoClip  = 0x4000
	TrimEllipsis  = 3
	TrimPath      = 5
	WrapTileFlipY = 3 // WrapModeTileFlipXY 避免边界采样回绕到顶部颜色

	FillModeAlternate = 0

	// VARIANT types for DispCallFunc
	vtUI4 = 19
	vtI4  = 3
	vtR4  = 4
	vtUI8 = 21
	ccStd = 4
)

type gdiplusStartupInput struct {
	GdiplusVersion           uint32
	_                        uint32
	DebugEventCallback       uintptr
	SuppressBackgroundThread int32
	SuppressExternalCodecs   int32
}

// PointI 表示 GDI+ 整数点。
type PointI struct {
	X, Y int32
}

// RectF 表示 GDI+ 浮点矩形。
type RectF struct {
	X, Y, W, H float32
}

type variant struct {
	vt   uint16
	r1   uint16
	r2   uint16
	r3   uint16
	data uint64
	_    uint64
}

var (
	initMu      sync.Mutex
	gdipToken   uintptr
	gdipStarted bool

	brushCacheMu sync.Mutex
	brushCache   = make(map[theme.Color]uintptr)

	penCacheMu sync.Mutex
	penCache   = make(map[penKey]uintptr)

	fontCacheMu sync.Mutex
	fontCache   = make(map[fontKey]uintptr)

	fmtCacheMu sync.Mutex
	fmtCache   = make(map[fmtKey]uintptr)
)

type penKey struct {
	color theme.Color
	w10   int
	dash  int32
}

type fontKey struct {
	family string
	px     int32
	bold   bool
}

type fmtKey struct {
	hAlign int32
	vAlign int32
	noWrap bool
	trim   int32
}

// Startup 初始化 GDI+（进程内幂等）。
func Startup() error {
	initMu.Lock()
	defer initMu.Unlock()
	if gdipStarted {
		return nil
	}
	in := gdiplusStartupInput{GdiplusVersion: 1}
	r, _, _ := procGdiplusStartup.Call(uintptr(unsafe.Pointer(&gdipToken)), uintptr(unsafe.Pointer(&in)), 0)
	if r != 0 {
		return syscall.Errno(r)
	}
	gdipStarted = true
	return nil
}

// Shutdown 释放缓存对象与 GDI+。
func Shutdown() {
	initMu.Lock()
	defer initMu.Unlock()
	if !gdipStarted {
		return
	}
	brushCacheMu.Lock()
	for _, b := range brushCache {
		procGdipDeleteBrush.Call(b)
	}
	brushCache = make(map[theme.Color]uintptr)
	brushCacheMu.Unlock()

	penCacheMu.Lock()
	for _, p := range penCache {
		procGdipDeletePen.Call(p)
	}
	penCache = make(map[penKey]uintptr)
	penCacheMu.Unlock()

	fontCacheMu.Lock()
	for _, f := range fontCache {
		procGdipDeleteFont.Call(f)
	}
	fontCache = make(map[fontKey]uintptr)
	fontCacheMu.Unlock()

	fmtCacheMu.Lock()
	for _, sf := range fmtCache {
		procGdipDeleteStringFormat.Call(sf)
	}
	fmtCache = make(map[fmtKey]uintptr)
	fmtCacheMu.Unlock()

	procGdiplusShutdown.Call(gdipToken)
	gdipToken = 0
	gdipStarted = false
}

// Graphics 封装单个绘图表面的 GDI+ 上下文。
type Graphics struct {
	handle uintptr
	hdc    win.HDC
}

// PaintBuffered 在独立离屏位图上完整绘制控件区域，杜绝闪烁与部分重绘偏移问题。
func PaintBuffered(dstHDC win.HDC, width, height int, fn func(g *Graphics)) {
	if dstHDC == 0 || width <= 0 || height <= 0 {
		return
	}
	memDC := win.CreateCompatibleDC(dstHDC)
	if memDC == 0 {
		return
	}
	defer win.DeleteDC(memDC)

	bmp := win.CreateCompatibleBitmap(dstHDC, int32(width), int32(height))
	if bmp == 0 {
		return
	}
	defer win.DeleteObject(win.HGDIOBJ(bmp))

	old := win.SelectObject(memDC, win.HGDIOBJ(bmp))
	defer win.SelectObject(memDC, old)

	var gp uintptr
	if r, _, _ := procGdipCreateFromHDC.Call(uintptr(memDC), uintptr(unsafe.Pointer(&gp))); r != 0 || gp == 0 {
		return
	}
	defer procGdipDeleteGraphics.Call(gp)

	procGdipSetSmoothingMode.Call(gp, SmoothingModeAntiAlias)
	procGdipSetTextRenderingHint.Call(gp, TextRenderingHintClearTypeGridFit)
	procGdipSetPixelOffsetMode.Call(gp, PixelOffsetModeHalf)

	g := &Graphics{handle: gp, hdc: memDC}
	fn(g)

	win.BitBlt(dstHDC, 0, 0, int32(width), int32(height), memDC, 0, 0, win.SRCCOPY)
}

func getBrush(c theme.Color) uintptr {
	brushCacheMu.Lock()
	defer brushCacheMu.Unlock()
	if b, ok := brushCache[c]; ok {
		return b
	}
	var b uintptr
	procGdipCreateSolidFill.Call(uintptr(c), uintptr(unsafe.Pointer(&b)))
	if b != 0 {
		brushCache[c] = b
	}
	return b
}

// getPen 使用 DispCallFunc 安全传递 float32 线宽到 Windows x64 XMM 寄存器。
func getPen(c theme.Color, width float32, dash int32) uintptr {
	w10 := int(math.Round(float64(width) * 10))
	if w10 < 5 {
		w10 = 5
	}
	key := penKey{color: c, w10: w10, dash: dash}
	penCacheMu.Lock()
	defer penCacheMu.Unlock()
	if p, ok := penCache[key]; ok {
		return p
	}
	var pen uintptr
	wFloat := float32(w10) / 10.0

	args := [4]variant{
		{vt: vtUI4, data: uint64(uint32(c))},
		{vt: vtR4, data: uint64(math.Float32bits(wFloat))},
		{vt: vtI4, data: uint64(uint32(UnitPixel))},
		{vt: vtUI8, data: uint64(uintptr(unsafe.Pointer(&pen)))},
	}
	vts := [4]uint16{vtUI4, vtR4, vtI4, vtUI8}
	ptrs := [4]uintptr{
		uintptr(unsafe.Pointer(&args[0])),
		uintptr(unsafe.Pointer(&args[1])),
		uintptr(unsafe.Pointer(&args[2])),
		uintptr(unsafe.Pointer(&args[3])),
	}
	var res variant
	procDispCallFunc.Call(
		0,
		procGdipCreatePen1.Addr(),
		ccStd,
		vtUI4,
		4,
		uintptr(unsafe.Pointer(&vts[0])),
		uintptr(unsafe.Pointer(&ptrs[0])),
		uintptr(unsafe.Pointer(&res)),
	)
	runtime.KeepAlive(args)
	runtime.KeepAlive(vts)
	runtime.KeepAlive(ptrs)
	runtime.KeepAlive(res)
	if pen != 0 {
		if dash != DashSolid {
			procGdipSetPenDashStyle.Call(pen, uintptr(dash))
		}
		procGdipSetPenLineJoin.Call(pen, LineJoinRound)
		procGdipSetPenStartCap.Call(pen, LineCapRound)
		procGdipSetPenEndCap.Call(pen, LineCapRound)
		penCache[key] = pen
	}
	return pen
}

func getFont(hdc win.HDC, family string, px float32, bold bool) uintptr {
	pxInt := int32(math.Round(float64(px)))
	if pxInt < 8 {
		pxInt = 8
	}
	key := fontKey{family: family, px: pxInt, bold: bold}
	fontCacheMu.Lock()
	defer fontCacheMu.Unlock()
	if f, ok := fontCache[key]; ok {
		return f
	}
	var lf win.LOGFONT
	lf.LfHeight = -pxInt
	lf.LfWeight = win.FW_NORMAL
	if bold {
		lf.LfWeight = win.FW_SEMIBOLD
	}
	lf.LfCharSet = win.DEFAULT_CHARSET
	lf.LfQuality = win.CLEARTYPE_QUALITY
	nameUTF16, _ := syscall.UTF16FromString(family)
	copy(lf.LfFaceName[:], nameUTF16)

	var f uintptr
	procGdipCreateFontFromLogfontW.Call(uintptr(hdc), uintptr(unsafe.Pointer(&lf)), uintptr(unsafe.Pointer(&f)))
	if f == 0 {
		// 回退：常规字重重试
		lf.LfWeight = win.FW_NORMAL
		procGdipCreateFontFromLogfontW.Call(uintptr(hdc), uintptr(unsafe.Pointer(&lf)), uintptr(unsafe.Pointer(&f)))
	}
	if f != 0 {
		fontCache[key] = f
	}
	return f
}

func getStringFormat(hAlign, vAlign int32, noWrap bool, trim int32) uintptr {
	key := fmtKey{hAlign: hAlign, vAlign: vAlign, noWrap: noWrap, trim: trim}
	fmtCacheMu.Lock()
	defer fmtCacheMu.Unlock()
	if sf, ok := fmtCache[key]; ok {
		return sf
	}
	var sf uintptr
	procGdipCreateStringFormat.Call(0, 0, uintptr(unsafe.Pointer(&sf)))
	if sf != 0 {
		procGdipSetStringFormatAlign.Call(sf, uintptr(hAlign))
		procGdipSetStringFormatLAlign.Call(sf, uintptr(vAlign))
		flags := int32(0)
		if noWrap {
			flags |= FormatNoWrap
		}
		procGdipSetStringFormatFlags.Call(sf, uintptr(flags))
		procGdipSetStringFormatTrim.Call(sf, uintptr(trim))
		fmtCache[key] = sf
	}
	return sf
}

// Clip 设置裁剪矩形（交集）。
func (g *Graphics) Clip(x, y, w, h int) {
	procGdipSetClipRectI.Call(g.handle, uintptr(int32(x)), uintptr(int32(y)), uintptr(int32(w)), uintptr(int32(h)), CombineModeIntersect)
}

func (g *Graphics) ResetClip() {
	procGdipResetClip.Call(g.handle)
}

func (g *Graphics) FillRect(c theme.Color, x, y, w, h int) {
	if w <= 0 || h <= 0 {
		return
	}
	procGdipFillRectangleI.Call(g.handle, getBrush(c), uintptr(int32(x)), uintptr(int32(y)), uintptr(int32(w)), uintptr(int32(h)))
}

func (g *Graphics) DrawRect(c theme.Color, stroke float32, x, y, w, h int) {
	if w <= 0 || h <= 0 {
		return
	}
	procGdipDrawRectangleI.Call(g.handle, getPen(c, stroke, DashSolid), uintptr(int32(x)), uintptr(int32(y)), uintptr(int32(w)), uintptr(int32(h)))
}

// FillLinearGradientVertical 垂直线性渐变填充矩形。
func (g *Graphics) FillLinearGradientVertical(cTop, cBot theme.Color, x, y, w, h int) {
	if w <= 0 || h <= 0 {
		return
	}
	pt1 := PointI{X: int32(x), Y: int32(y)}
	pt2 := PointI{X: int32(x), Y: int32(y + h)}
	var br uintptr
	procGdipCreateLineBrushI.Call(uintptr(unsafe.Pointer(&pt1)), uintptr(unsafe.Pointer(&pt2)), uintptr(cTop), uintptr(cBot), WrapTileFlipY, uintptr(unsafe.Pointer(&br)))
	if br == 0 {
		g.FillRect(cTop, x, y, w, h)
		return
	}
	defer procGdipDeleteBrush.Call(br)
	procGdipFillRectangleI.Call(g.handle, br, uintptr(int32(x)), uintptr(int32(y)), uintptr(int32(w)), uintptr(int32(h)))
}

// FillPolygonGradient 使用垂直线性渐变填充多边形（面积图）。
func (g *Graphics) FillPolygonGradient(pts []PointI, yTop, yBot int, cTop, cBot theme.Color) {
	if len(pts) < 3 || yBot <= yTop {
		return
	}
	pt1 := PointI{X: 0, Y: int32(yTop)}
	pt2 := PointI{X: 0, Y: int32(yBot)}
	var br uintptr
	procGdipCreateLineBrushI.Call(uintptr(unsafe.Pointer(&pt1)), uintptr(unsafe.Pointer(&pt2)), uintptr(cTop), uintptr(cBot), WrapTileFlipY, uintptr(unsafe.Pointer(&br)))
	if br == 0 {
		return
	}
	defer procGdipDeleteBrush.Call(br)
	procGdipFillPolygonI.Call(g.handle, br, uintptr(unsafe.Pointer(&pts[0])), uintptr(int32(len(pts))), FillModeAlternate)
}

func (g *Graphics) FillPolygon(c theme.Color, pts []PointI) {
	if len(pts) < 3 {
		return
	}
	procGdipFillPolygonI.Call(g.handle, getBrush(c), uintptr(unsafe.Pointer(&pts[0])), uintptr(int32(len(pts))), FillModeAlternate)
}

func buildRoundRectPath(x, y, w, h, r int) uintptr {
	if r <= 0 {
		var path uintptr
		procGdipCreatePath.Call(FillModeAlternate, uintptr(unsafe.Pointer(&path)))
		procGdipStartPathFigure.Call(path)
		procGdipAddPathLineI.Call(path, uintptr(int32(x)), uintptr(int32(y)), uintptr(int32(x+w)), uintptr(int32(y)))
		procGdipAddPathLineI.Call(path, uintptr(int32(x+w)), uintptr(int32(y)), uintptr(int32(x+w)), uintptr(int32(y+h)))
		procGdipAddPathLineI.Call(path, uintptr(int32(x+w)), uintptr(int32(y+h)), uintptr(int32(x)), uintptr(int32(y+h)))
		procGdipClosePathFigure.Call(path)
		return path
	}
	maxR := w / 2
	if h/2 < maxR {
		maxR = h / 2
	}
	if r > maxR {
		r = maxR
	}
	// 三次贝塞尔逼近四分之一圆弧，k = 0.55228475，全程纯整数零浮点传参。
	k := int32(math.Round(float64(r) * 0.55228475))
	xi, yi, wi, hi, ri := int32(x), int32(y), int32(w), int32(h), int32(r)
	xr, yb := xi+wi, yi+hi

	var path uintptr
	procGdipCreatePath.Call(FillModeAlternate, uintptr(unsafe.Pointer(&path)))
	procGdipStartPathFigure.Call(path)
	// Top edge + Top-right corner
	procGdipAddPathLineI.Call(path, uintptr(xi+ri), uintptr(yi), uintptr(xr-ri), uintptr(yi))
	procGdipAddPathBezierI.Call(path, uintptr(xr-ri), uintptr(yi), uintptr(xr-ri+k), uintptr(yi), uintptr(xr), uintptr(yi+ri-k), uintptr(xr), uintptr(yi+ri))
	// Right edge + Bottom-right corner
	procGdipAddPathLineI.Call(path, uintptr(xr), uintptr(yi+ri), uintptr(xr), uintptr(yb-ri))
	procGdipAddPathBezierI.Call(path, uintptr(xr), uintptr(yb-ri), uintptr(xr), uintptr(yb-ri+k), uintptr(xr-ri+k), uintptr(yb), uintptr(xr-ri), uintptr(yb))
	// Bottom edge + Bottom-left corner
	procGdipAddPathLineI.Call(path, uintptr(xr-ri), uintptr(yb), uintptr(xi+ri), uintptr(yb))
	procGdipAddPathBezierI.Call(path, uintptr(xi+ri), uintptr(yb), uintptr(xi+ri-k), uintptr(yb), uintptr(xi), uintptr(yb-ri+k), uintptr(xi), uintptr(yb-ri))
	// Left edge + Top-left corner
	procGdipAddPathLineI.Call(path, uintptr(xi), uintptr(yb-ri), uintptr(xi), uintptr(yi+ri))
	procGdipAddPathBezierI.Call(path, uintptr(xi), uintptr(yi+ri), uintptr(xi), uintptr(yi+ri-k), uintptr(xi+ri-k), uintptr(yi), uintptr(xi+ri), uintptr(yi))
	procGdipClosePathFigure.Call(path)
	return path
}

func (g *Graphics) FillRoundRect(c theme.Color, x, y, w, h, r int) {
	if w <= 0 || h <= 0 {
		return
	}
	path := buildRoundRectPath(x, y, w, h, r)
	if path == 0 {
		return
	}
	defer procGdipDeletePath.Call(path)
	procGdipFillPath.Call(g.handle, getBrush(c), path)
}

func (g *Graphics) DrawRoundRect(c theme.Color, stroke float32, x, y, w, h, r int) {
	if w <= 0 || h <= 0 {
		return
	}
	path := buildRoundRectPath(x, y, w, h, r)
	if path == 0 {
		return
	}
	defer procGdipDeletePath.Call(path)
	procGdipDrawPath.Call(g.handle, getPen(c, stroke, DashSolid), path)
}

// FillCard 绘制带极浅阴影与描边的现代圆角白底卡片。
func (g *Graphics) FillCard(x, y, w, h, r int) {
	if w <= 4 || h <= 4 {
		return
	}
	g.FillRoundRect(theme.Shadow, x, y+1, w, h, r)
	g.FillRoundRect(theme.Surface, x, y, w, h, r)
	g.DrawRoundRect(theme.Border, 1, x, y, w-1, h-1, r)
}

func (g *Graphics) FillEllipse(c theme.Color, x, y, w, h int) {
	if w <= 0 || h <= 0 {
		return
	}
	procGdipFillEllipseI.Call(g.handle, getBrush(c), uintptr(int32(x)), uintptr(int32(y)), uintptr(int32(w)), uintptr(int32(h)))
}

func (g *Graphics) DrawEllipse(c theme.Color, stroke float32, x, y, w, h int) {
	if w <= 0 || h <= 0 {
		return
	}
	procGdipDrawEllipseI.Call(g.handle, getPen(c, stroke, DashSolid), uintptr(int32(x)), uintptr(int32(y)), uintptr(int32(w)), uintptr(int32(h)))
}

func (g *Graphics) DrawLine(c theme.Color, stroke float32, x1, y1, x2, y2 int) {
	procGdipDrawLineI.Call(g.handle, getPen(c, stroke, DashSolid), uintptr(int32(x1)), uintptr(int32(y1)), uintptr(int32(x2)), uintptr(int32(y2)))
}

func (g *Graphics) DrawDashedLine(c theme.Color, stroke float32, x1, y1, x2, y2 int) {
	procGdipDrawLineI.Call(g.handle, getPen(c, stroke, DashDash), uintptr(int32(x1)), uintptr(int32(y1)), uintptr(int32(x2)), uintptr(int32(y2)))
}

func (g *Graphics) DrawLines(c theme.Color, stroke float32, pts []PointI) {
	if len(pts) < 2 {
		return
	}
	procGdipDrawLinesI.Call(g.handle, getPen(c, stroke, DashSolid), uintptr(unsafe.Pointer(&pts[0])), uintptr(int32(len(pts))))
}

// DrawText 使用 GDI+ ClearType 绘制抗锯齿文本。
func (g *Graphics) DrawText(text string, family string, px float32, bold bool, c theme.Color, x, y, w, h float32, hAlign, vAlign int32) {
	if text == "" || w <= 0 || h <= 0 {
		return
	}
	utf16, err := syscall.UTF16FromString(text)
	if err != nil || len(utf16) <= 1 {
		return
	}
	font := getFont(g.hdc, family, px, bold)
	if font == 0 {
		return
	}
	sf := getStringFormat(hAlign, vAlign, true, TrimEllipsis)
	rc := RectF{X: x, Y: y, W: w, H: h}
	procGdipDrawString.Call(
		g.handle,
		uintptr(unsafe.Pointer(&utf16[0])),
		uintptr(int32(len(utf16)-1)),
		font,
		uintptr(unsafe.Pointer(&rc)),
		sf,
		getBrush(c),
	)
	runtime.KeepAlive(utf16)
	runtime.KeepAlive(rc)
}

// DrawTextWrap 绘制支持自动换行的文本。
func (g *Graphics) DrawTextWrap(text string, family string, px float32, bold bool, c theme.Color, x, y, w, h float32, hAlign, vAlign int32) {
	if text == "" || w <= 0 || h <= 0 {
		return
	}
	utf16, err := syscall.UTF16FromString(text)
	if err != nil || len(utf16) <= 1 {
		return
	}
	font := getFont(g.hdc, family, px, bold)
	if font == 0 {
		return
	}
	sf := getStringFormat(hAlign, vAlign, false, TrimEllipsis)
	rc := RectF{X: x, Y: y, W: w, H: h}
	procGdipDrawString.Call(
		g.handle,
		uintptr(unsafe.Pointer(&utf16[0])),
		uintptr(int32(len(utf16)-1)),
		font,
		uintptr(unsafe.Pointer(&rc)),
		sf,
		getBrush(c),
	)
	runtime.KeepAlive(utf16)
	runtime.KeepAlive(rc)
}

// MeasureTextWidth 测量单行文本像素宽度。
func (g *Graphics) MeasureTextWidth(text string, family string, px float32, bold bool) float32 {
	if text == "" {
		return 0
	}
	utf16, err := syscall.UTF16FromString(text)
	if err != nil || len(utf16) <= 1 {
		return 0
	}
	font := getFont(g.hdc, family, px, bold)
	if font == 0 {
		return 0
	}
	sf := getStringFormat(AlignNear, AlignNear, true, TrimEllipsis)
	layout := RectF{X: 0, Y: 0, W: 4000, H: 200}
	var box RectF
	var fitted, lines int32
	procGdipMeasureString.Call(
		g.handle,
		uintptr(unsafe.Pointer(&utf16[0])),
		uintptr(int32(len(utf16)-1)),
		font,
		uintptr(unsafe.Pointer(&layout)),
		sf,
		uintptr(unsafe.Pointer(&box)),
		uintptr(unsafe.Pointer(&fitted)),
		uintptr(unsafe.Pointer(&lines)),
	)
	runtime.KeepAlive(utf16)
	runtime.KeepAlive(layout)
	runtime.KeepAlive(box)
	return box.W
}

// DrawPill 绘制圆角胶囊徽标并返回绘制宽度。
func (g *Graphics) DrawPill(text, family string, px float32, bold bool, bg, fg, border theme.Color, x, y, h, padX int) int {
	tw := int(math.Ceil(float64(g.MeasureTextWidth(text, family, px, bold))))
	w := tw + padX*2
	if w < h {
		w = h
	}
	r := h / 2
	g.FillRoundRect(bg, x, y, w, h, r)
	if (border>>24)&0xFF > 0 {
		g.DrawRoundRect(border, 1, x, y, w-1, h-1, r)
	}
	g.DrawText(text, family, px, bold, fg, float32(x), float32(y), float32(w), float32(h), AlignCenter, AlignCenter)
	return w
}

// DrawIconLogo 绘制 PingTool 现代化脉冲网络徽标。
func (g *Graphics) DrawIconLogo(x, y, size int) {
	r := size / 4
	g.FillRoundRect(theme.Accent, x, y, size, size, r)
	// 绘制脉冲波折线
	fx := float64(x)
	fy := float64(y)
	fs := float64(size)
	pts := []PointI{
		{X: int32(fx + fs*0.18), Y: int32(fy + fs*0.56)},
		{X: int32(fx + fs*0.33), Y: int32(fy + fs*0.56)},
		{X: int32(fx + fs*0.44), Y: int32(fy + fs*0.26)},
		{X: int32(fx + fs*0.56), Y: int32(fy + fs*0.76)},
		{X: int32(fx + fs*0.67), Y: int32(fy + fs*0.46)},
		{X: int32(fx + fs*0.82), Y: int32(fy + fs*0.46)},
	}
	stroke := float32(size) * 0.085
	if stroke < 1.5 {
		stroke = 1.5
	}
	g.DrawLines(theme.TextInverse, stroke, pts)
}
