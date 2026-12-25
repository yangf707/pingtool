//go:build windows

package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lxn/walk"
	d "github.com/lxn/walk/declarative"
	"github.com/lxn/win"

	"pingtool/internal/config"
	"pingtool/internal/gdi"
	"pingtool/internal/pinger"
	"pingtool/internal/report"
	"pingtool/internal/theme"
)

type App struct {
	mw  *walk.MainWindow
	cfg config.Settings

	// 顶栏与汇总
	headerWrap *walk.Composite
	headerBar  *HeaderBar
	kpiStrip   *KPIStrip
	footer     *StatusFooter

	// 顶栏工具按钮
	presetTopBtn *ModernButton
	lanTopBtn    *ModernButton
	dnsTopBtn    *ModernButton
	scanTopBtn   *ModernButton
	traceTopBtn  *ModernButton
	alertTopBtn  *ModernButton
	pinTopBtn    *ModernButton
	foldBtn      *ModernButton

	// 可折叠配置区
	configWrap   *walk.Composite
	targetsCard  *walk.Composite
	paramsCard   *walk.Composite
	configFolded bool

	// 目标输入与按钮
	targetsEdit *walk.TextEdit
	importBtn   *ModernButton
	expandBtn   *ModernButton
	savePreBtn  *ModernButton
	clearBtn    *ModernButton

	// 参数控件
	modeCombo       *walk.ComboBox
	countEdit       *walk.NumberEdit
	durationEdit    *walk.NumberEdit
	intervalEdit    *walk.NumberEdit
	timeoutEdit     *walk.NumberEdit
	concurrencyEdit *walk.NumberEdit
	highLatencyEdit *walk.NumberEdit
	pktSizeEdit     *walk.NumberEdit
	startBtn        *ModernButton
	pauseBtn        *ModernButton
	stopBtn         *ModernButton

	// 筛选与快捷工具栏
	searchEdit    *walk.LineEdit
	statusFilter  *FilterBar
	protoFilter   *FilterBar
	retestFailBtn *ModernButton
	exportBtn     *ModernButton

	// 主工作区
	table  *TargetTable
	detail *DetailPanel

	// 运行状态
	eng           *pinger.Engine
	allStatuses   []pinger.TargetStatus
	selectedOrig  int
	thresholdMs   float64
	stopped       bool
	searchText    string
	activeStatus  string
	activeProto   string
	sortKey       string
	sortAsc       bool
	lastRev       uint64
	lastProbeSel  int
	cachedProbes  []pinger.Probe
	refreshStop   chan struct{}
	tickCount     int
	alertCount    int
	closing       atomic.Bool
}

func main() {
	if err := gdi.Startup(); err != nil {
		walk.MsgBox(nil, "启动失败", "初始化 GDI+ 失败："+err.Error(), walk.MsgBoxIconError)
		return
	}
	defer gdi.Shutdown()

	app := &App{
		cfg:          config.Load(),
		selectedOrig: -1,
		lastProbeSel: -1,
		activeStatus: "all",
		activeProto:  "all",
		sortAsc:      true,
	}
	if err := app.build(); err != nil {
		walk.MsgBox(nil, "启动失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	app.mw.Run()
}

func (a *App) build() error {
	a.headerBar = &HeaderBar{}
	a.kpiStrip = &KPIStrip{}
	a.footer = &StatusFooter{left: "就绪。支持 ICMP / TCPing / HTTP(S) / CIDR / IP 段展开 / 行尾 # 备注。", right: "Ctrl+Enter 开始 · Ctrl+F 搜索 · v2.0", dot: theme.Green}
	a.table = newTargetTable()
	a.detail = newDetailPanel()

	// 顶栏工具按钮
	a.presetTopBtn = newModernButton("预设", "preset", btnGhost, a.onShowPresetMenu)
	a.lanTopBtn = newModernButton("内网识别", "lan", btnGhost, a.onOpenLANDiscover)
	a.dnsTopBtn = newModernButton("DNS检测", "dns", btnGhost, func() { a.openDNSFor(a.selectedHostOrDefault()) })
	a.scanTopBtn = newModernButton("端口扫描", "scan", btnGhost, func() { a.openScanFor(a.selectedHostOrDefault()) })
	a.traceTopBtn = newModernButton("路由追踪", "trace", btnGhost, func() { a.openTraceFor(a.selectedHostOrDefault()) })
	a.alertTopBtn = newModernButton("告警", "bell", btnGhost, a.onOpenAlerts)
	a.pinTopBtn = newModernButton("置顶", "pin", btnToggle, a.onTogglePin)
	a.foldBtn = newModernButton("收起配置", "fold", btnGhost, a.onToggleFold)
	for _, b := range []*ModernButton{a.presetTopBtn, a.lanTopBtn, a.dnsTopBtn, a.scanTopBtn, a.traceTopBtn, a.alertTopBtn, a.pinTopBtn, a.foldBtn} {
		b.parentBG = theme.Surface
		b.fontPx = 11.2
	}

	// 目标操作按钮
	a.importBtn = newModernButton("导入文件", "import", btnSecondary, a.onLoadFile)
	a.expandBtn = newModernButton("展开/校验", "expand", btnSecondary, a.onExpandValidate)
	a.savePreBtn = newModernButton("管理预设", "preset", btnSecondary, a.onOpenPresets)
	a.clearBtn = newModernButton("清空", "trash", btnDangerSoft, a.onClearTargets)
	for _, b := range []*ModernButton{a.importBtn, a.expandBtn, a.savePreBtn, a.clearBtn} {
		b.parentBG = theme.Surface
		b.fontPx = 11.2
	}

	// 执行控制按钮
	a.startBtn = newModernButton("开始测试", "play", btnPrimary, a.onStart)
	a.pauseBtn = newModernButton("暂停", "pause", btnWarnSoft, a.onTogglePause)
	a.stopBtn = newModernButton("停止", "stop", btnDangerSoft, a.onStop)
	a.pauseBtn.SetEnabled(false)
	a.stopBtn.SetEnabled(false)
	for _, b := range []*ModernButton{a.startBtn, a.pauseBtn, a.stopBtn} {
		b.parentBG = theme.Surface
		b.fontPx = 11.8
	}

	// 筛选条与工具按钮
	a.statusFilter = newFilterBar([]FilterTab{
		{Key: "all", Label: "全部", Color: theme.Accent, Soft: theme.AccentSoft},
		{Key: "ok", Label: "正常", Color: theme.GreenText, Soft: theme.GreenSoft},
		{Key: "high", Label: "高延迟", Color: theme.AmberText, Soft: theme.AmberSoft},
		{Key: "loss", Label: "丢包", Color: theme.AmberText, Soft: theme.AmberSoft},
		{Key: "down", Label: "不通", Color: theme.RedText, Soft: theme.RedSoft},
		{Key: "pending", Label: "等待/测", Color: theme.TextSecondary, Soft: theme.SurfaceHover},
	}, "all", true, func(key string) {
		a.activeStatus = key
		a.applyViewFilter()
	})

	a.protoFilter = newFilterBar([]FilterTab{
		{Key: "all", Label: "全部协议", Color: theme.Accent, Soft: theme.AccentSoft},
		{Key: "ICMP", Label: "ICMP", Color: theme.ICMPText, Soft: theme.ICMPSoft},
		{Key: "TCP", Label: "TCP", Color: theme.TCPText, Soft: theme.TCPSoft},
		{Key: "HTTP", Label: "HTTP", Color: theme.HTTPText, Soft: theme.HTTPSoft},
	}, "all", false, func(key string) {
		a.activeProto = key
		a.applyViewFilter()
	})

	a.retestFailBtn = newModernButton("重测失败", "retry", btnSecondary, a.onRetestFailed)
	a.retestFailBtn.parentBG = theme.CanvasBG
	a.retestFailBtn.fontPx = 11.2
	a.exportBtn = newModernButton("导出报告 ▾", "export", btnSecondary, a.onShowExportMenu)
	a.exportBtn.parentBG = theme.CanvasBG
	a.exportBtn.fontPx = 11.2

	// 回调绑定
	a.table.onSelect = func(origIdx int) {
		a.selectedOrig = origIdx
		a.lastProbeSel = -1
		a.updateDetail()
	}
	a.table.onDoubleClick = func(origIdx int) {
		if st, ok := a.statusByOrig(origIdx); ok {
			a.openTraceFor(st.Target.Host)
		}
	}
	a.table.onRightClick = func(x, y, origIdx int) {
		a.selectedOrig = origIdx
		a.updateDetail()
		a.showRowContextMenu(origIdx)
	}
	a.table.onSortChange = func(key string, asc bool) {
		a.sortKey = key
		a.sortAsc = asc
		a.applyViewFilter()
	}

	a.detail.onCopyIP = func(ip string) {
		_ = walk.Clipboard().SetText(ip)
		a.setFooter("已复制解析 IP："+ip, theme.Green)
	}
	a.detail.onTrace = a.openTraceFor
	a.detail.onScan = a.openScanFor
	a.detail.onRetest = a.onRetestSingle

	uiFont := d.Font{Family: theme.FontFamily, PointSize: 9}
	labelFont := d.Font{Family: theme.FontFamily, PointSize: 9}
	cardTitleFont := d.Font{Family: theme.FontFamily, PointSize: 9, Bold: true}
	whiteBG := d.SolidColorBrush{Color: theme.Surface.ToWalk()}
	canvasBG := d.SolidColorBrush{Color: theme.CanvasBG.ToWalk()}

	mw := d.MainWindow{
		AssignTo:   &a.mw,
		Title:      "PingTool Pro — 现代化网络连通性诊断工作台",
		Font:       uiFont,
		Background: canvasBG,
		MinSize:    d.Size{Width: 1120, Height: 640},
		Layout:     d.VBox{MarginsZero: true, SpacingZero: true},
		Children: []d.Widget{
			// 1. 顶部现代品牌导航栏
			d.Composite{
				AssignTo:   &a.headerWrap,
				Background: whiteBG,
				MinSize:    d.Size{Height: 54},
				MaxSize:    d.Size{Height: 54},
				Layout:     d.HBox{Margins: d.Margins{Left: 0, Top: 0, Right: 14, Bottom: 0}, Spacing: 4},
				Children: []d.Widget{
					d.CustomWidget{
						AssignTo:            &a.headerBar.cw,
						StretchFactor:       100,
						MinSize:             d.Size{Width: 420, Height: 54},
						MaxSize:             d.Size{Height: 54},
						PaintMode:           d.PaintNoErase,
						InvalidatesOnResize: true,
						PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
							a.headerBar.paint(canvas.HDC())
							return nil
						},
					},
					d.Composite{
						Background: whiteBG,
						Layout:     d.HBox{Margins: d.Margins{Top: 12, Bottom: 12}, Spacing: 3},
						Children: []d.Widget{
							a.presetTopBtn.Declarative(58, 30, 0),
							a.lanTopBtn.Declarative(82, 30, 0),
							a.dnsTopBtn.Declarative(78, 30, 0),
							a.scanTopBtn.Declarative(82, 30, 0),
							a.traceTopBtn.Declarative(82, 30, 0),
							a.alertTopBtn.Declarative(78, 30, 0),
							a.pinTopBtn.Declarative(58, 30, 0),
							a.foldBtn.Declarative(80, 30, 0),
						},
					},
				},
			},
			// 顶栏全宽底部分割线
			d.Composite{
				Background: d.SolidColorBrush{Color: theme.Border.ToWalk()},
				MinSize:    d.Size{Height: 1},
				MaxSize:    d.Size{Height: 1},
			},

			// 2. 主内容容器
			d.Composite{
				Background:    canvasBG,
				StretchFactor: 100,
				Layout:        d.VBox{Margins: d.Margins{Left: 12, Top: 9, Right: 12, Bottom: 8}, Spacing: 8},
				Children: []d.Widget{
					// 2a. KPI 摘要卡片条 + 进度条
					d.CustomWidget{
						AssignTo:            &a.kpiStrip.cw,
						MinSize:             d.Size{Height: 80},
						MaxSize:             d.Size{Height: 80},
						PaintMode:           d.PaintNoErase,
						InvalidatesOnResize: true,
						PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
							a.kpiStrip.paint(canvas.HDC())
							return nil
						},
					},

					// 2b. 可折叠配置区（圆角白卡）
					d.Composite{
						AssignTo:   &a.configWrap,
						Background: canvasBG,
						MinSize:    d.Size{Height: 154},
						MaxSize:    d.Size{Height: 162},
						Layout:     d.Grid{Columns: 2, MarginsZero: true, Spacing: 10},
						Children: []d.Widget{
							// 左侧：目标地址卡片
							d.Composite{
								AssignTo:      &a.targetsCard,
								Row:           0,
								Column:        0,
								StretchFactor: 100,
								Background:    whiteBG,
								MinSize:       d.Size{Width: 460, Height: 154},
								Layout:        d.VBox{Margins: d.Margins{Left: 12, Top: 8, Right: 12, Bottom: 8}, Spacing: 6},
								Children: []d.Widget{
									d.Composite{
										Background: whiteBG,
										MinSize:    d.Size{Height: 18},
										MaxSize:    d.Size{Height: 18},
										Layout:     d.HBox{MarginsZero: true, Spacing: 10},
										Children: []d.Widget{
											d.TextLabel{Text: "目标地址", Font: cardTitleFont, TextColor: theme.TextPrimary.ToWalk(), Background: whiteBG},
											d.TextLabel{
												Text:       "ICMP · host:port(TCP) · http(s):// · CIDR · IP段 · # 备注",
												NoPrefix:   true,
												Font:       d.Font{Family: theme.FontFamily, PointSize: 8},
												TextColor:  theme.TextMuted.ToWalk(),
												Background: whiteBG,
											},
											d.HSpacer{},
										},
									},
									d.TextEdit{
										AssignTo:      &a.targetsEdit,
										VScroll:       true,
										Font:          d.Font{Family: theme.MonoFamily, PointSize: 9},
										MinSize:       d.Size{Height: 82},
										StretchFactor: 100,
									},
									d.Composite{
										Background: whiteBG,
										MinSize:    d.Size{Height: 28},
										MaxSize:    d.Size{Height: 28},
										Layout:     d.HBox{MarginsZero: true, Spacing: 6},
										Children: []d.Widget{
											a.importBtn.Declarative(84, 28, 1),
											a.expandBtn.Declarative(88, 28, 1),
											a.savePreBtn.Declarative(84, 28, 1),
											a.clearBtn.Declarative(68, 28, 0),
										},
									},
								},
							},

							// 右侧：参数与控制卡片
							d.Composite{
								AssignTo:   &a.paramsCard,
								Row:        0,
								Column:     1,
								Background: whiteBG,
								MinSize:    d.Size{Width: 440, Height: 154},
								Layout:     d.VBox{Margins: d.Margins{Left: 12, Top: 8, Right: 12, Bottom: 8}, Spacing: 6},
								Children: []d.Widget{
									d.TextLabel{Text: "测试参数与控制", Font: cardTitleFont, TextColor: theme.TextPrimary.ToWalk(), Background: whiteBG, MaxSize: d.Size{Height: 18}},
									d.Composite{
										Background: whiteBG,
										Layout:     d.Grid{Columns: 4, MarginsZero: true, Spacing: 5},
										Children: []d.Widget{
											d.TextLabel{Text: "测试方式", Row: 0, Column: 0, Font: labelFont, TextColor: theme.TextSecondary.ToWalk(), Background: whiteBG},
											d.ComboBox{
												AssignTo:              &a.modeCombo,
												Row:                   0,
												Column:                1,
												Model:                 []string{"按包数", "按时长", "持续测试"},
												CurrentIndex:          0,
												MinSize:               d.Size{Width: 92},
												OnCurrentIndexChanged: a.onRunModeChanged,
											},
											d.TextLabel{Text: "包数", Row: 0, Column: 2, Font: labelFont, TextColor: theme.TextSecondary.ToWalk(), Background: whiteBG},
											d.NumberEdit{AssignTo: &a.countEdit, Row: 0, Column: 3, MinValue: 1, MaxValue: 100000, SpinButtonsVisible: true, MinSize: d.Size{Width: 78}},

											d.TextLabel{Text: "时长(秒)", Row: 1, Column: 0, Font: labelFont, TextColor: theme.TextSecondary.ToWalk(), Background: whiteBG},
											d.NumberEdit{AssignTo: &a.durationEdit, Row: 1, Column: 1, MinValue: 1, MaxValue: 86400, SpinButtonsVisible: true, MinSize: d.Size{Width: 78}},
											d.TextLabel{Text: "间隔(ms)", Row: 1, Column: 2, Font: labelFont, TextColor: theme.TextSecondary.ToWalk(), Background: whiteBG},
											d.NumberEdit{AssignTo: &a.intervalEdit, Row: 1, Column: 3, MinValue: 10, MaxValue: 600000, SpinButtonsVisible: true, MinSize: d.Size{Width: 78}},

											d.TextLabel{Text: "超时(ms)", Row: 2, Column: 0, Font: labelFont, TextColor: theme.TextSecondary.ToWalk(), Background: whiteBG},
											d.NumberEdit{AssignTo: &a.timeoutEdit, Row: 2, Column: 1, MinValue: 50, MaxValue: 600000, SpinButtonsVisible: true, MinSize: d.Size{Width: 78}},
											d.TextLabel{Text: "并发数", Row: 2, Column: 2, Font: labelFont, TextColor: theme.TextSecondary.ToWalk(), Background: whiteBG},
											d.NumberEdit{AssignTo: &a.concurrencyEdit, Row: 2, Column: 3, MinValue: 1, MaxValue: 1024, SpinButtonsVisible: true, MinSize: d.Size{Width: 78}},

											d.TextLabel{Text: "告警阈值(ms)", Row: 3, Column: 0, Font: labelFont, TextColor: theme.TextSecondary.ToWalk(), Background: whiteBG},
											d.NumberEdit{AssignTo: &a.highLatencyEdit, Row: 3, Column: 1, MinValue: 0, MaxValue: 600000, SpinButtonsVisible: true, MinSize: d.Size{Width: 78}},
											d.TextLabel{Text: "包大小(B)", Row: 3, Column: 2, Font: labelFont, TextColor: theme.TextSecondary.ToWalk(), Background: whiteBG},
											d.NumberEdit{AssignTo: &a.pktSizeEdit, Row: 3, Column: 3, MinValue: 8, MaxValue: 65500, SpinButtonsVisible: true, MinSize: d.Size{Width: 78}},
										},
									},
									d.Composite{
										Background: whiteBG,
										MinSize:    d.Size{Height: 32},
										MaxSize:    d.Size{Height: 32},
										Layout:     d.HBox{MarginsZero: true, Spacing: 8},
										Children: []d.Widget{
											a.startBtn.Declarative(116, 32, 2),
											a.pauseBtn.Declarative(82, 32, 1),
											a.stopBtn.Declarative(82, 32, 1),
										},
									},
								},
							},
						},
					},

					// 2c. 搜索与分段筛选条
					d.Composite{
						Background: canvasBG,
						MinSize:    d.Size{Height: 32},
						MaxSize:    d.Size{Height: 32},
						Layout:     d.HBox{MarginsZero: true, Spacing: 8},
						Children: []d.Widget{
							d.LineEdit{
								AssignTo:  &a.searchEdit,
								CueBanner: "搜索目标 / 备注 / IP…",
								MinSize:   d.Size{Width: 165},
								MaxSize:   d.Size{Width: 215},
								OnTextChanged: func() {
									a.searchText = strings.TrimSpace(strings.ToLower(a.searchEdit.Text()))
									a.applyViewFilter()
								},
							},
							a.statusFilter.Declarative(384, 30),
							a.protoFilter.Declarative(224, 30),
							d.HSpacer{},
							a.retestFailBtn.Declarative(84, 30, 0),
							a.exportBtn.Declarative(96, 30, 0),
						},
					},

					// 2d. 主工作区：自绘虚拟表格 + 详情分析仪表盘
					d.Composite{
						Background:    canvasBG,
						StretchFactor: 100,
						Layout:        d.HBox{MarginsZero: true, Spacing: 10},
						Children: []d.Widget{
							d.Composite{
								Background:    canvasBG,
								StretchFactor: 65,
								Layout:        d.VBox{MarginsZero: true, SpacingZero: true},
								Children:      []d.Widget{a.table.Declarative()},
							},
							d.Composite{
								Background:    canvasBG,
								StretchFactor: 35,
								MinSize:       d.Size{Width: 352},
								Layout:        d.VBox{MarginsZero: true, SpacingZero: true},
								Children:      []d.Widget{a.detail.Declarative()},
							},
						},
					},
				},
			},

			// 3. 底部状态栏
			d.CustomWidget{
				AssignTo:            &a.footer.cw,
				MinSize:             d.Size{Height: 26},
				MaxSize:             d.Size{Height: 26},
				PaintMode:           d.PaintNoErase,
				InvalidatesOnResize: true,
				PaintPixels: func(canvas *walk.Canvas, _ walk.Rectangle) error {
					a.footer.paint(canvas.HDC())
					return nil
				},
			},
		},
	}

	if err := mw.Create(); err != nil {
		return err
	}

	// 应用 Windows 11 现代化窗口外观与圆角卡片子类
	gdi.ApplyModernWindowStyle(a.mw.Handle())
	a.applyWindowIcon()
	installCardBackground(a.targetsCard.Handle())
	installCardBackground(a.paramsCard.Handle())
	gdi.SetExplorerTheme(a.targetsEdit.Handle())

	// 初始化所有自绘组件交互
	for _, b := range []*ModernButton{
		a.presetTopBtn, a.lanTopBtn, a.dnsTopBtn, a.scanTopBtn, a.traceTopBtn, a.alertTopBtn, a.pinTopBtn, a.foldBtn,
		a.importBtn, a.expandBtn, a.savePreBtn, a.clearBtn,
		a.startBtn, a.pauseBtn, a.stopBtn,
		a.retestFailBtn, a.exportBtn,
	} {
		b.Init()
	}
	a.statusFilter.Init()
	a.protoFilter.Init()
	a.table.Init()
	a.detail.Init()

	// 恢复自动保存的参数与目标
	a.setTargetsText(a.cfg.LastTargets)
	if a.cfg.Mode >= 0 && a.cfg.Mode <= 2 {
		_ = a.modeCombo.SetCurrentIndex(a.cfg.Mode)
	}
	a.countEdit.SetValue(float64(a.cfg.Count))
	a.durationEdit.SetValue(float64(a.cfg.DurationSec))
	a.intervalEdit.SetValue(float64(a.cfg.IntervalMs))
	a.timeoutEdit.SetValue(float64(a.cfg.TimeoutMs))
	a.concurrencyEdit.SetValue(float64(a.cfg.Concurrency))
	a.highLatencyEdit.SetValue(float64(a.cfg.HighLatencyMs))
	a.pktSizeEdit.SetValue(float64(a.cfg.PacketSize))
	a.thresholdMs = float64(a.cfg.HighLatencyMs)
	a.onRunModeChanged()

	if a.cfg.AlwaysOnTop {
		a.pinTopBtn.SetActive(true)
		gdi.SetAlwaysOnTop(a.mw.Handle(), true)
	}

	// 快捷键绑定
	a.mw.KeyDown().Attach(func(key walk.Key) {
		ctrl := gdi.CtrlPressed()
		switch {
		case ctrl && key == walk.KeyReturn:
			a.onStart()
		case ctrl && key == walk.KeyF:
			_ = a.searchEdit.SetFocus()
		case ctrl && key == walk.KeyE:
			a.onExportHTML()
		case key == walk.KeyEscape:
			if a.eng != nil && a.eng.Running() {
				a.onStop()
			}
		}
	})

	a.mw.Closing().Attach(func(_ *bool, _ walk.CloseReason) {
		a.closing.Store(true)
		a.saveSettings()
		if a.eng != nil {
			a.eng.SetOnAlert(nil)
			a.eng.Stop()
		}
		a.stopRefresh()
		uninstallSubclasses(a.targetsCard.Handle())
		uninstallSubclasses(a.paramsCard.Handle())
		uninstallSubclasses(a.table.cw.Handle())
		uninstallSubclasses(a.detail.cw.Handle())
		uninstallSubclasses(a.statusFilter.cw.Handle())
		uninstallSubclasses(a.protoFilter.cw.Handle())
		for _, b := range []*ModernButton{
			a.presetTopBtn, a.lanTopBtn, a.dnsTopBtn, a.scanTopBtn, a.traceTopBtn, a.alertTopBtn, a.pinTopBtn, a.foldBtn,
			a.importBtn, a.expandBtn, a.savePreBtn, a.clearBtn,
			a.startBtn, a.pauseBtn, a.stopBtn,
			a.retestFailBtn, a.exportBtn,
		} {
			uninstallSubclasses(b.cw.Handle())
		}
	})

	a.applyInitialWindowSize()
	a.updateKPIsAndHeader()
	return nil
}

func (a *App) applyWindowIcon() {
	for _, id := range []int{2, 1} {
		icon, err := walk.NewIconFromResourceId(id)
		if err != nil || icon == nil {
			continue
		}
		if err := a.mw.SetIcon(icon); err == nil {
			return
		}
	}
}

func (a *App) applyInitialWindowSize() {
	dpi := a.mw.DPI()
	if dpi <= 0 {
		dpi = 96
	}
	sw := int(win.GetSystemMetrics(win.SM_CXSCREEN)) * 96 / dpi
	sh := int(win.GetSystemMetrics(win.SM_CYSCREEN)) * 96 / dpi
	if sw <= 0 {
		sw = 1366
	}
	if sh <= 0 {
		sh = 768
	}
	w, h := 1380, 910
	if maxW := sw - 28; w > maxW {
		w = maxW
	}
	if maxH := sh - 52; h > maxH {
		h = maxH
	}
	if w < 1020 {
		w = sw
	}
	if h < 640 {
		h = sh - 40
	}
	x := (sw - w) / 2
	y := (sh - h) / 2
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	_ = a.mw.SetBounds(walk.Rectangle{X: x, Y: y, Width: w, Height: h})
}

func (a *App) setTargetsText(text string) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = strings.ReplaceAll(text, "\n", "\r\n")
	a.targetsEdit.SetText(text)
}

func (a *App) saveSettings() {
	a.cfg.LastTargets = strings.ReplaceAll(a.targetsEdit.Text(), "\r\n", "\n")
	a.cfg.Mode = a.modeCombo.CurrentIndex()
	a.cfg.Count = int(a.countEdit.Value())
	a.cfg.DurationSec = int(a.durationEdit.Value())
	a.cfg.IntervalMs = int(a.intervalEdit.Value())
	a.cfg.TimeoutMs = int(a.timeoutEdit.Value())
	a.cfg.Concurrency = int(a.concurrencyEdit.Value())
	a.cfg.HighLatencyMs = int(a.highLatencyEdit.Value())
	a.cfg.PacketSize = int(a.pktSizeEdit.Value())
	_ = config.Save(a.cfg)
}

func (a *App) onRunModeChanged() {
	switch a.modeCombo.CurrentIndex() {
	case 0: // 按包数
		a.countEdit.SetEnabled(true)
		a.durationEdit.SetEnabled(false)
	case 1: // 按时长
		a.countEdit.SetEnabled(false)
		a.durationEdit.SetEnabled(true)
	default: // 持续测试
		a.countEdit.SetEnabled(false)
		a.durationEdit.SetEnabled(false)
	}
}

func (a *App) readConfig() pinger.Config {
	mode := pinger.ModeCount
	switch a.modeCombo.CurrentIndex() {
	case 1:
		mode = pinger.ModeDuration
	case 2:
		mode = pinger.ModeContinuous
	}
	return pinger.Config{
		Mode:            mode,
		Count:           int(a.countEdit.Value()),
		Duration:        time.Duration(a.durationEdit.Value()) * time.Second,
		Interval:        time.Duration(a.intervalEdit.Value()) * time.Millisecond,
		Timeout:         time.Duration(a.timeoutEdit.Value()) * time.Millisecond,
		Concurrency:     int(a.concurrencyEdit.Value()),
		HighLatency:     time.Duration(a.highLatencyEdit.Value()) * time.Millisecond,
		PacketSize:      int(a.pktSizeEdit.Value()),
		InsecureHTTPS:   a.cfg.InsecureHTTPS,
		AlertEnabled:    a.cfg.AlertEnabled,
		AlertLossPct:    a.cfg.AlertLossPct,
		AlertConsecFail: a.cfg.AlertConsecFail,
		AlertCooldown:   time.Duration(a.cfg.AlertCooldownS) * time.Second,
	}
}

func (a *App) onTogglePin() {
	a.cfg.AlwaysOnTop = !a.cfg.AlwaysOnTop
	a.pinTopBtn.SetActive(a.cfg.AlwaysOnTop)
	gdi.SetAlwaysOnTop(a.mw.Handle(), a.cfg.AlwaysOnTop)
	_ = config.Save(a.cfg)
}

func (a *App) onToggleFold() {
	a.configFolded = !a.configFolded
	a.configWrap.SetVisible(!a.configFolded)
	if a.configFolded {
		a.foldBtn.SetText("展开配置")
		a.foldBtn.SetIcon("unfold")
	} else {
		a.foldBtn.SetText("收起配置")
		a.foldBtn.SetIcon("fold")
	}
	a.mw.Invalidate()
}

func (a *App) onClearTargets() {
	a.targetsEdit.SetText("")
	_ = a.targetsEdit.SetFocus()
}

func (a *App) onLoadFile() {
	dlg := new(walk.FileDialog)
	dlg.Title = "导入目标列表文件"
	dlg.Filter = "文本文件 (*.txt;*.log;*.csv)|*.txt;*.log;*.csv|所有文件 (*.*)|*.*"
	ok, err := dlg.ShowOpen(a.mw)
	if err != nil {
		walk.MsgBox(a.mw, "读取文件失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	if !ok {
		return
	}
	const maxImportBytes = 5 << 20 // 5 MB
	info, err := os.Stat(dlg.FilePath)
	if err != nil {
		walk.MsgBox(a.mw, "读取文件失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	if info.Size() > maxImportBytes {
		walk.MsgBox(a.mw, "文件过大", "为避免界面卡顿，目标文件大小上限为 5 MB。", walk.MsgBoxIconWarning)
		return
	}
	data, err := os.ReadFile(dlg.FilePath)
	if err != nil {
		walk.MsgBox(a.mw, "读取文件失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	text := strings.TrimPrefix(string(data), "\ufeff")
	a.setTargetsText(text)
	a.setFooter("已导入文件："+dlg.FilePath, theme.Green)
}

func (a *App) onExpandValidate() {
	expanded, res := pinger.ExpandTargetsText(a.targetsEdit.Text(), pinger.DefaultMaxExpandedTargets)
	if len(res.Targets) == 0 && len(res.Invalid) == 0 {
		walk.MsgBox(a.mw, "校验结果", "当前目标列表为空。", walk.MsgBoxIconInformation)
		return
	}
	if res.Expanded > 0 || res.Duplicates > 0 {
		a.setTargetsText(expanded)
	}
	var msg strings.Builder
	fmt.Fprintf(&msg, "有效目标：%d 个", len(res.Targets))
	if res.Expanded > 0 {
		fmt.Fprintf(&msg, "\n已展开网段/IP段生成：%d 个", res.Expanded)
	}
	if res.Duplicates > 0 {
		fmt.Fprintf(&msg, "\n已自动去重：%d 个", res.Duplicates)
	}
	if len(res.Warnings) > 0 {
		fmt.Fprintf(&msg, "\n提示：%s", strings.Join(res.Warnings, "；"))
	}
	if len(res.Invalid) > 0 {
		fmt.Fprintf(&msg, "\n无效行（%d）：%s", len(res.Invalid), strings.Join(res.Invalid, "；"))
	}
	walk.MsgBox(a.mw, "目标展开与校验", msg.String(), walk.MsgBoxIconInformation)
}

func (a *App) onStart() {
	if a.eng != nil && a.eng.Running() {
		return
	}
	res := pinger.ParseTargetsText(a.targetsEdit.Text(), pinger.DefaultMaxExpandedTargets, true)
	if len(res.Targets) == 0 {
		msg := "请先输入至少一个有效目标地址。"
		if len(res.Invalid) > 0 {
			msg = fmt.Sprintf("没有可测试的目标地址。已忽略 %d 行无效内容：%s", len(res.Invalid), strings.Join(res.Invalid, "；"))
		}
		walk.MsgBox(a.mw, "提示", msg, walk.MsgBoxIconWarning)
		return
	}

	a.saveSettings()
	cfg := a.readConfig()
	alertSound := a.cfg.AlertSound
	a.thresholdMs = float64(cfg.HighLatency) / float64(time.Millisecond)
	eng := pinger.New(cfg, res.Targets)
	eng.SetOnAlert(func(ev pinger.AlertEvent) {
		if alertSound && (ev.Level == "error" || ev.Level == "warn") {
			gdi.BeepAlert(ev.Level)
		}
		if a.closing.Load() || a.mw.IsDisposed() {
			return
		}
		a.mw.Synchronize(func() {
			if a.closing.Load() || a.mw.IsDisposed() || a.eng != eng {
				return
			}
			a.alertCount = len(eng.Alerts())
			a.alertTopBtn.SetText(fmt.Sprintf("告警(%d)", a.alertCount))
			if ev.Level == "error" {
				a.setFooter("告警："+ev.Target+" — "+ev.Message, theme.Red)
			} else if ev.Level == "warn" {
				a.setFooter("预警："+ev.Target+" — "+ev.Message, theme.Amber)
			} else {
				a.setFooter("恢复："+ev.Target+" — "+ev.Message, theme.Green)
			}
		})
	})

	if err := eng.Start(); err != nil {
		walk.MsgBox(a.mw, "提示", err.Error(), walk.MsgBoxIconWarning)
		return
	}
	if a.eng != nil {
		a.eng.SetOnAlert(nil)
	}
	a.stopRefresh()
	a.eng = eng
	a.stopped = false
	a.alertCount = 0
	a.alertTopBtn.SetText("告警")
	a.lastRev = 0
	a.lastProbeSel = -1
	a.cachedProbes = nil
	a.selectedOrig = 0
	a.tickCount = 0
	a.startBtn.SetEnabled(false)
	a.pauseBtn.SetEnabled(true)
	a.pauseBtn.SetText("暂停")
	a.pauseBtn.SetIcon("pause")
	a.stopBtn.SetEnabled(true)

	msg := fmt.Sprintf("开始测试 %d 个目标", len(res.Targets))
	if res.Duplicates > 0 || len(res.Invalid) > 0 {
		msg += fmt.Sprintf("（去重 %d，忽略无效 %d）", res.Duplicates, len(res.Invalid))
	}
	a.setFooter(msg, theme.Accent)
	a.refresh()
	a.startRefreshLoop(eng)
}

func (a *App) onTogglePause() {
	if a.eng == nil || !a.eng.Running() {
		return
	}
	if a.eng.Paused() {
		a.eng.Resume()
		a.pauseBtn.SetText("暂停")
		a.pauseBtn.SetIcon("pause")
		a.setFooter("已继续测试", theme.Accent)
	} else {
		a.eng.Pause()
		a.pauseBtn.SetText("继续")
		a.pauseBtn.SetIcon("play")
		a.setFooter("测试已暂停", theme.Amber)
	}
	a.updateKPIsAndHeader()
}

func (a *App) onStop() {
	if a.eng == nil || !a.eng.Running() {
		return
	}
	a.stopped = true
	a.eng.Stop()
	a.stopBtn.SetEnabled(false)
	a.pauseBtn.SetEnabled(false)
	a.setFooter("正在停止所有探测任务…", theme.Amber)
}

func (a *App) onRetestSingle(origIdx int) {
	if a.eng == nil {
		return
	}
	if err := a.eng.RetestTarget(origIdx); err != nil {
		walk.MsgBox(a.mw, "提示", err.Error(), walk.MsgBoxIconInformation)
		return
	}
	a.stopped = false
	a.startBtn.SetEnabled(false)
	a.pauseBtn.SetEnabled(true)
	a.stopBtn.SetEnabled(true)
	a.lastProbeSel = -1
	a.refresh()
	a.startRefreshLoop(a.eng)
}

func (a *App) onRetestFailed() {
	if a.eng == nil {
		walk.MsgBox(a.mw, "提示", "暂无测试记录", walk.MsgBoxIconInformation)
		return
	}
	if a.eng.Running() {
		walk.MsgBox(a.mw, "提示", "请等待当前测试完成或先停止后再重测失败项。", walk.MsgBoxIconInformation)
		return
	}
	cnt := 0
	for _, st := range a.allStatuses {
		if st.Status == pinger.StatusError || st.Loss() > 0 {
			if err := a.eng.RetestTarget(st.OrigIndex); err == nil {
				cnt++
			}
		}
	}
	if cnt == 0 {
		walk.MsgBox(a.mw, "提示", "当前没有失败或丢包的目标。", walk.MsgBoxIconInformation)
		return
	}
	a.stopped = false
	a.startBtn.SetEnabled(false)
	a.pauseBtn.SetEnabled(true)
	a.stopBtn.SetEnabled(true)
	a.setFooter(fmt.Sprintf("正在重测 %d 个异常目标…", cnt), theme.Accent)
	a.refresh()
	a.startRefreshLoop(a.eng)
}

func (a *App) startRefreshLoop(eng *pinger.Engine) {
	a.stopRefresh()
	stop := make(chan struct{})
	a.refreshStop = stop
	go func() {
		ticker := time.NewTicker(160 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				running := eng.Running()
				if a.closing.Load() || a.mw.IsDisposed() {
					return
				}
				a.mw.Synchronize(func() {
					if a.closing.Load() || a.mw.IsDisposed() || a.eng != eng {
						return
					}
					a.tickCount++
					a.refresh()
					if !running {
						a.onRunFinished()
					}
				})
				if !running {
					return
				}
			}
		}
	}()
}

func (a *App) stopRefresh() {
	if a.refreshStop != nil {
		close(a.refreshStop)
		a.refreshStop = nil
	}
}

func (a *App) onRunFinished() {
	a.stopBtn.SetEnabled(false)
	a.pauseBtn.SetEnabled(false)
	a.pauseBtn.SetText("暂停")
	a.pauseBtn.SetIcon("pause")
	a.startBtn.SetEnabled(true)
	a.refresh()
	if a.stopped {
		a.setFooter("测试已手动停止。可双击行执行路由追踪，或右键菜单进行更多操作。", theme.Amber)
	} else {
		a.setFooter("测试已完成。可导出 HTML 可视化报告、CSV (Excel 友好) 或详细日志。", theme.Green)
	}
}

func (a *App) refresh() {
	if a.eng == nil {
		return
	}
	a.allStatuses = a.eng.Snapshot()
	a.applyViewFilter()
	a.updateKPIsAndHeader()
	a.updateDetail()
}

func (a *App) statusCategory(st pinger.TargetStatus) string {
	switch {
	case st.Status == pinger.StatusWaiting:
		return "pending"
	case st.Status == pinger.StatusError || (st.Sent > 0 && st.Recv == 0 && st.Status == pinger.StatusDone):
		return "down"
	case st.Sent > 0 && st.Recv == 0:
		return "down"
	case st.Loss() > 0:
		return "loss"
	case a.thresholdMs > 0 && st.Recv > 0 && st.Last > a.thresholdMs:
		return "high"
	case st.Recv > 0:
		return "ok"
	default:
		return "pending"
	}
}

func (a *App) applyViewFilter() {
	counts := map[string]int{"all": len(a.allStatuses)}
	var view []pinger.TargetStatus
	for _, st := range a.allStatuses {
		cat := a.statusCategory(st)
		counts[cat]++
		if a.activeStatus != "all" && cat != a.activeStatus {
			continue
		}
		if a.activeProto != "all" && st.Target.Kind.String() != a.activeProto {
			continue
		}
		if a.searchText != "" {
			hay := strings.ToLower(st.Target.Label() + " " + st.Target.Alias)
			if st.Resolved != nil {
				hay += " " + st.Resolved.String()
			}
			if !strings.Contains(hay, a.searchText) {
				continue
			}
		}
		view = append(view, st)
	}
	a.statusFilter.SetCounts(counts)

	if a.sortKey != "" {
		sort.SliceStable(view, func(i, j int) bool {
			less := compareStatus(view[i], view[j], a.sortKey, a.thresholdMs)
			if a.sortAsc {
				return less
			}
			return !less
		})
	}
	a.table.SetRows(view, a.selectedOrig, a.thresholdMs)
}

func compareStatus(x, y pinger.TargetStatus, key string, th float64) bool {
	switch key {
	case "target":
		return strings.ToLower(x.Target.Label()) < strings.ToLower(y.Target.Label())
	case "proto":
		return x.Target.Kind < y.Target.Kind
	case "sent":
		return x.Sent < y.Sent
	case "loss":
		return x.Loss() < y.Loss()
	case "last":
		return x.Last < y.Last
	case "avg":
		return x.Avg() < y.Avg()
	case "jitter":
		return x.Jitter() < y.Jitter()
	case "p95":
		return x.P95 < y.P95
	case "state":
		return report.StateText(x, th) < report.StateText(y, th)
	default:
		return x.OrigIndex < y.OrigIndex
	}
}

func (a *App) updateKPIsAndHeader() {
	var kd KPIData
	kd.Total = len(a.allStatuses)
	kd.ThresholdMs = a.thresholdMs
	var avgSum, p95Sum float64
	avgCnt := 0
	for _, st := range a.allStatuses {
		switch st.Target.Kind {
		case pinger.KindTCP:
			kd.TCPCount++
		case pinger.KindHTTP:
			kd.HTTPCount++
		default:
			kd.ICMPCount++
		}
		kd.Sent += st.Sent
		kd.Recv += st.Recv
		if st.Recv > 0 {
			avgSum += st.Avg()
			p95Sum += st.P95
			avgCnt++
		}
		switch a.statusCategory(st) {
		case "ok":
			kd.Connected++
		case "high", "loss":
			kd.Warning++
		case "down":
			kd.Unreachable++
		}
	}
	if avgCnt > 0 {
		kd.HasAvg = true
		kd.AvgMs = avgSum / float64(avgCnt)
		kd.P95AvgMs = p95Sum / float64(avgCnt)
	}
	if kd.Sent > 0 {
		kd.LossPct = float64(kd.Sent-kd.Recv) / float64(kd.Sent) * 100
	}
	if a.eng != nil {
		kd.Running = a.eng.Running()
		kd.Progress = a.eng.Progress()
	}
	kd.Tick = a.tickCount
	a.kpiStrip.data = kd
	if a.kpiStrip.cw != nil {
		a.kpiStrip.cw.Invalidate()
	}

	// 更新顶栏状态徽标
	hs := HeaderState{AlertCnt: a.alertCount}
	switch {
	case a.eng == nil:
		hs.BadgeText = "● 就绪"
		hs.BadgeBG, hs.BadgeFG, hs.BadgeBord = theme.SurfaceHover, theme.TextSecondary, theme.Border
	case a.eng.Running() && a.eng.Paused():
		hs.BadgeText = "❚❚ 已暂停"
		hs.BadgeBG, hs.BadgeFG, hs.BadgeBord = theme.AmberSoft, theme.AmberText, theme.AmberBord
		hs.Elapsed = fmtElapsed(a.eng.Elapsed())
		hs.Paused = true
	case a.eng.Running():
		hs.BadgeText = "● 测试中"
		hs.BadgeBG, hs.BadgeFG, hs.BadgeBord = theme.AccentSoft, theme.Accent, theme.AccentBord
		hs.Elapsed = fmtElapsed(a.eng.Elapsed())
		hs.Running = true
	case a.stopped:
		hs.BadgeText = "■ 已停止"
		hs.BadgeBG, hs.BadgeFG, hs.BadgeBord = theme.AmberSoft, theme.AmberText, theme.AmberBord
		hs.Elapsed = fmtElapsed(a.eng.Elapsed())
	default:
		hs.BadgeText = "● 已完成"
		hs.BadgeBG, hs.BadgeFG, hs.BadgeBord = theme.GreenSoft, theme.GreenText, theme.GreenBord
		hs.Elapsed = fmtElapsed(a.eng.Elapsed())
	}
	a.headerBar.state = hs
	if a.headerBar.cw != nil {
		a.headerBar.cw.Invalidate()
	}
}

func (a *App) statusByOrig(origIdx int) (pinger.TargetStatus, bool) {
	for _, st := range a.allStatuses {
		if st.OrigIndex == origIdx {
			return st, true
		}
	}
	return pinger.TargetStatus{}, false
}

func (a *App) updateDetail() {
	if a.eng == nil || a.selectedOrig < 0 {
		a.detail.Update(false, pinger.TargetStatus{}, nil, a.thresholdMs)
		return
	}
	st, ok := a.statusByOrig(a.selectedOrig)
	if !ok {
		a.detail.Update(false, pinger.TargetStatus{}, nil, a.thresholdMs)
		return
	}
	rev := a.eng.Revision()
	if a.lastProbeSel != a.selectedOrig || rev != a.lastRev {
		a.cachedProbes = a.eng.Probes(a.selectedOrig)
		a.lastProbeSel = a.selectedOrig
		a.lastRev = rev
	}
	a.detail.Update(true, st, a.cachedProbes, a.thresholdMs)
}

func (a *App) setFooter(msg string, dot theme.Color) {
	a.footer.left = msg
	a.footer.dot = dot
	if a.footer.cw != nil {
		a.footer.cw.Invalidate()
	}
}

func (a *App) selectedHostOrDefault() string {
	if st, ok := a.statusByOrig(a.selectedOrig); ok {
		return st.Target.Host
	}
	res := pinger.ParseTargetsText(a.targetsEdit.Text(), 16, true)
	if len(res.Targets) > 0 {
		return res.Targets[0].Host
	}
	return "8.8.8.8"
}

func (a *App) openTraceFor(host string) {
	openTraceDialog(a.mw, host)
}

func (a *App) appendTargetLines(lines []string) {
	cur := strings.TrimSpace(a.targetsEdit.Text())
	add := strings.Join(lines, "\n")
	if cur == "" {
		a.setTargetsText(add)
	} else {
		a.setTargetsText(cur + "\n" + add)
	}
}

func (a *App) openScanFor(host string) {
	openPortScanDialog(a.mw, host, func(lines []string) {
		a.appendTargetLines(lines)
		a.setFooter(fmt.Sprintf("已导入 %d 个扫描开放端口到目标列表", len(lines)), theme.Green)
	})
}

func (a *App) openDNSFor(host string) {
	openDNSDialog(a.mw, host, func(lines []string) {
		a.appendTargetLines(lines)
		a.setFooter(fmt.Sprintf("已导入 %d 个 DNS 解析 IP 到目标列表", len(lines)), theme.Green)
	})
}

func (a *App) onOpenLANDiscover() {
	openLANDiscoverDialog(a.mw, func(lines []string) {
		a.appendTargetLines(lines)
		a.setFooter(fmt.Sprintf("已导入 %d 台内网设备到目标列表", len(lines)), theme.Green)
	}, a.openTraceFor, a.openScanFor)
}

func (a *App) onOpenPresets() {
	openPresetsDialog(a.mw, a.targetsEdit.Text(), &a.cfg, func(targets string) {
		a.setTargetsText(targets)
		a.setFooter("已载入目标分组预设", theme.Accent)
	}, func() {
		_ = config.Save(a.cfg)
	})
}

func (a *App) onOpenAlerts() {
	var events []pinger.AlertEvent
	if a.eng != nil {
		events = a.eng.Alerts()
	}
	openAlertsDialog(a.mw, &a.cfg, events, func() {
		if a.eng != nil {
			a.eng.ClearAlerts()
		}
		a.alertCount = 0
		a.alertTopBtn.SetText("告警")
	}, func() {
		_ = config.Save(a.cfg)
		a.setFooter("已保存告警与高级设置（下次测试生效）", theme.Green)
	})
}

func (a *App) showPopupAtWidget(cw *walk.CustomWidget, items []gdi.MenuItem) {
	var pt win.POINT
	win.GetCursorPos(&pt)
	if cw != nil {
		var rc win.RECT
		win.GetWindowRect(cw.Handle(), &rc)
		pt.X = rc.Left
		pt.Y = rc.Bottom + 2
	}
	gdi.ShowPopupMenu(a.mw.Handle(), pt.X, pt.Y, items)
}

func (a *App) onShowPresetMenu() {
	var items []gdi.MenuItem
	for _, p := range a.cfg.Presets {
		preset := p
		items = append(items, gdi.MenuItem{
			Title: preset.Name,
			Action: func() {
				a.setTargetsText(preset.Targets)
				a.setFooter("已载入预设："+preset.Name, theme.Accent)
			},
		})
	}
	items = append(items,
		gdi.MenuItem{Title: "-"},
		gdi.MenuItem{Title: "管理分组预设…", Action: a.onOpenPresets},
	)
	a.showPopupAtWidget(a.presetTopBtn.cw, items)
}

func (a *App) onShowExportMenu() {
	items := []gdi.MenuItem{
		{Title: "导出 HTML 可视化报告…", Action: a.onExportHTML},
		{Title: "导出结果 CSV (Excel UTF-8)…", Action: a.onExportCSV},
		{Title: "导出详细日志 (.txt)…", Action: a.onExportLog},
		{Title: "-"},
		{Title: "复制表格到剪贴板 (TSV)", Action: a.onCopyTSV},
		{Title: "复制异常 / 不通目标", Action: a.onCopyFailedTargets},
	}
	a.showPopupAtWidget(a.exportBtn.cw, items)
}

func (a *App) showRowContextMenu(origIdx int) {
	st, ok := a.statusByOrig(origIdx)
	if !ok {
		return
	}
	items := []gdi.MenuItem{
		{Title: "单独重测此目标", Action: func() { a.onRetestSingle(origIdx) }},
		{Title: "DNS 专项检测", Action: func() { a.openDNSFor(st.Target.Host) }},
		{Title: "路由追踪 (Traceroute)", Action: func() { a.openTraceFor(st.Target.Host) }},
		{Title: "快速端口扫描", Action: func() { a.openScanFor(st.Target.Host) }},
		{Title: "-"},
		{Title: "复制目标地址", Action: func() {
			_ = walk.Clipboard().SetText(st.Target.Label())
			a.setFooter("已复制："+st.Target.Label(), theme.Green)
		}},
	}
	if st.Resolved != nil {
		ip := st.Resolved.String()
		items = append(items, gdi.MenuItem{
			Title: "复制解析 IP (" + ip + ")",
			Action: func() {
				_ = walk.Clipboard().SetText(ip)
				a.setFooter("已复制 IP："+ip, theme.Green)
			},
		})
	}
	if st.Target.Kind == pinger.KindHTTP || st.Target.Port == 80 || st.Target.Port == 443 {
		urlStr := st.Target.URL
		if urlStr == "" {
			if st.Target.Port == 443 {
				urlStr = "https://" + st.Target.Host
			} else {
				urlStr = "http://" + st.Target.Host
			}
		}
		items = append(items, gdi.MenuItem{
			Title: "在浏览器中打开",
			Action: func() {
				if err := gdi.OpenHTTPURL(a.mw.Handle(), urlStr); err != nil {
					walk.MsgBox(a.mw, "打开失败", err.Error(), walk.MsgBoxIconWarning)
				}
			},
		})
	}
	items = append(items, gdi.MenuItem{
		Title: "调用系统 Ping 持续测试",
		Action: func() {
			safeHost, herr := pinger.ValidateHost(st.Target.Host)
			if herr != nil {
				walk.MsgBox(a.mw, "拒绝执行", herr.Error(), walk.MsgBoxIconWarning)
				return
			}
			if err := gdi.LaunchPingConsole(safeHost); err != nil {
				walk.MsgBox(a.mw, "启动失败", err.Error(), walk.MsgBoxIconError)
			}
		},
	})
	if a.eng != nil && !a.eng.Running() {
		items = append(items,
			gdi.MenuItem{Title: "-"},
			gdi.MenuItem{
				Title: "从列表移除",
				Action: func() {
					if a.eng.RemoveTarget(origIdx) {
						if a.selectedOrig == origIdx {
							a.selectedOrig = -1
						}
						a.lastProbeSel = -1
						a.refresh()
					}
				},
			},
		)
	}
	var pt win.POINT
	win.GetCursorPos(&pt)
	gdi.ShowPopupMenu(a.mw.Handle(), pt.X, pt.Y, items)
}

func (a *App) onExportCSV() {
	if a.eng == nil || len(a.allStatuses) == 0 {
		walk.MsgBox(a.mw, "提示", "暂无可导出的测试数据", walk.MsgBoxIconInformation)
		return
	}
	dlg := new(walk.FileDialog)
	dlg.Title = "导出测试结果 CSV（含 UTF-8 BOM）"
	dlg.Filter = "CSV 文件 (*.csv)|*.csv|所有文件 (*.*)|*.*"
	dlg.FilePath = fmt.Sprintf("ping-result-%s.csv", time.Now().Format("20060102-150405"))
	ok, err := dlg.ShowSave(a.mw)
	if err != nil || !ok {
		return
	}
	statuses := a.eng.Snapshot()
	if err := report.WriteCSV(dlg.FilePath, statuses, a.thresholdMs); err != nil {
		walk.MsgBox(a.mw, "写入失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	a.setFooter("已导出 CSV："+dlg.FilePath, theme.Green)
	walk.MsgBox(a.mw, "导出完成", "已导出到（Excel 可直接打开无乱码）：\n"+dlg.FilePath, walk.MsgBoxIconInformation)
}

func (a *App) onExportLog() {
	if a.eng == nil || len(a.allStatuses) == 0 {
		walk.MsgBox(a.mw, "提示", "暂无可导出的测试数据", walk.MsgBoxIconInformation)
		return
	}
	dlg := new(walk.FileDialog)
	dlg.Title = "导出详细测试日志"
	dlg.Filter = "文本日志 (*.txt;*.log)|*.txt;*.log|所有文件 (*.*)|*.*"
	dlg.FilePath = fmt.Sprintf("ping-log-%s.txt", time.Now().Format("20060102-150405"))
	ok, err := dlg.ShowSave(a.mw)
	if err != nil || !ok {
		return
	}
	statuses := a.eng.Snapshot()
	probes := make([][]pinger.Probe, len(statuses))
	for i, st := range statuses {
		probes[i] = a.eng.Probes(st.OrigIndex)
	}
	text := report.BuildLog(a.eng.Config(), statuses, probes, a.eng.Alerts())
	if err := os.WriteFile(dlg.FilePath, []byte(text), 0644); err != nil {
		walk.MsgBox(a.mw, "写入失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	a.setFooter("已导出详细日志："+dlg.FilePath, theme.Green)
	walk.MsgBox(a.mw, "导出完成", "已导出到：\n"+dlg.FilePath, walk.MsgBoxIconInformation)
}

func (a *App) onExportHTML() {
	if a.eng == nil || len(a.allStatuses) == 0 {
		walk.MsgBox(a.mw, "提示", "暂无可导出的测试数据", walk.MsgBoxIconInformation)
		return
	}
	dlg := new(walk.FileDialog)
	dlg.Title = "导出 HTML 可视化报告"
	dlg.Filter = "HTML 报告 (*.html)|*.html|所有文件 (*.*)|*.*"
	dlg.FilePath = fmt.Sprintf("ping-report-%s.html", time.Now().Format("20060102-150405"))
	ok, err := dlg.ShowSave(a.mw)
	if err != nil || !ok {
		return
	}
	statuses := a.eng.Snapshot()
	probes := make([][]pinger.Probe, len(statuses))
	for i, st := range statuses {
		probes[i] = a.eng.Probes(st.OrigIndex)
	}
	htmlDoc := report.BuildHTMLReport(a.eng.Config(), statuses, probes, a.eng.Alerts())
	if err := os.WriteFile(dlg.FilePath, []byte(htmlDoc), 0644); err != nil {
		walk.MsgBox(a.mw, "写入失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	a.setFooter("已导出 HTML 报告："+dlg.FilePath, theme.Green)
	ans := walk.MsgBox(a.mw, "导出完成", "已生成自包含 HTML 可视化报告：\n"+dlg.FilePath+"\n\n是否立即在浏览器中打开？", walk.MsgBoxYesNo|walk.MsgBoxIconQuestion)
	if ans == walk.DlgCmdYes {
		if err := gdi.OpenHTMLFile(a.mw.Handle(), dlg.FilePath); err != nil {
			walk.MsgBox(a.mw, "打开失败", err.Error(), walk.MsgBoxIconWarning)
		}
	}
}

func (a *App) onCopyTSV() {
	if len(a.allStatuses) == 0 {
		return
	}
	_ = walk.Clipboard().SetText(report.BuildTSV(a.allStatuses, a.thresholdMs))
	a.setFooter("已复制全部表格数据 (TSV 格式，可直接粘贴到 Excel)", theme.Green)
}

func (a *App) onCopyFailedTargets() {
	var lines []string
	for _, st := range a.allStatuses {
		if st.Status == pinger.StatusError || st.Loss() > 0 {
			lines = append(lines, st.Target.InputLine())
		}
	}
	if len(lines) == 0 {
		walk.MsgBox(a.mw, "提示", "当前没有异常或丢包目标。", walk.MsgBoxIconInformation)
		return
	}
	_ = walk.Clipboard().SetText(strings.Join(lines, "\n"))
	a.setFooter(fmt.Sprintf("已复制 %d 个异常/丢包目标", len(lines)), theme.Amber)
}
