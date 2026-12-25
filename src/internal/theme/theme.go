package theme

import "github.com/lxn/walk"

// ARGB 颜色（0xAARRGGBB），直接用于 GDI+。
type Color uint32

func RGB(r, g, b uint8) Color {
	return Color(0xFF000000 | uint32(r)<<16 | uint32(g)<<8 | uint32(b))
}

func RGBA(r, g, b, a uint8) Color {
	return Color(uint32(a)<<24 | uint32(r)<<16 | uint32(g)<<8 | uint32(b))
}

func (c Color) WithAlpha(a uint8) Color {
	return (c & 0x00FFFFFF) | Color(uint32(a)<<24)
}

func (c Color) ToWalk() walk.Color {
	r := byte((c >> 16) & 0xFF)
	g := byte((c >> 8) & 0xFF)
	b := byte(c & 0xFF)
	return walk.RGB(r, g, b)
}

// 现代化浅色极简风设计令牌（Fluent / Linear Light）。
var (
	// 画布与表面
	CanvasBG      = RGB(244, 246, 250) // #F4F6FA
	Surface       = RGB(255, 255, 255) // #FFFFFF
	SurfaceMuted  = RGB(248, 250, 252) // #F8FAFC
	SurfaceHover  = RGB(241, 245, 249) // #F1F5F9
	SurfaceSelect = RGB(239, 246, 255) // #EFF6FF
	SurfaceTint   = RGB(248, 250, 252) // #F8FAFC

	// 边框与分割线
	Border       = RGB(226, 232, 240) // #E2E8F0
	BorderLight  = RGB(237, 241, 246) // #EDF1F6
	BorderStrong = RGB(203, 213, 225) // #CBD5E1
	BorderFocus  = RGB(59, 130, 246)  // #3B82F6

	// 排版文字
	TextPrimary   = RGB(15, 23, 42)    // #0F172A
	TextSecondary = RGB(71, 85, 105)   // #475569
	TextMuted     = RGB(148, 163, 184) // #94A3B8
	TextInverse   = RGB(255, 255, 255)

	// 品牌主色（Indigo/Blue）
	Accent      = RGB(37, 99, 235)  // #2563EB
	AccentHover = RGB(29, 78, 216)  // #1D4ED8
	AccentPress = RGB(30, 64, 175)  // #1E40AF
	AccentSoft  = RGB(239, 246, 255) // #EFF6FF
	AccentBord  = RGB(191, 219, 254) // #BFDBFE

	// 语义色：正常（Emerald）
	Green      = RGB(16, 185, 129) // #10B981
	GreenText  = RGB(5, 150, 105)  // #059669
	GreenSoft  = RGB(236, 253, 245) // #ECFDF5
	GreenBord  = RGB(167, 243, 208) // #A7F3D0

	// 语义色：告警/高延迟（Amber）
	Amber      = RGB(245, 158, 11) // #F59E0B
	AmberText  = RGB(217, 119, 6)  // #D97706
	AmberSoft  = RGB(255, 251, 235) // #FFFBEB
	AmberBord  = RGB(253, 230, 138) // #FDE68A

	// 语义色：错误/丢包（Rose/Crimson）
	Red      = RGB(239, 68, 68)  // #EF4444
	RedText  = RGB(220, 38, 38)  // #DC2626
	RedSoft  = RGB(254, 242, 242) // #FEF2F2
	RedBord  = RGB(254, 202, 202) // #FECACA

	// 协议徽标色
	ICMPText = RGB(29, 78, 216)  // Blue
	ICMPSoft = RGB(239, 246, 255)
	TCPText  = RGB(109, 40, 217) // Violet
	TCPSoft  = RGB(245, 243, 255)
	HTTPText = RGB(15, 118, 110) // Teal
	HTTPSoft = RGB(240, 253, 250)

	// 其他
	Shadow       = RGBA(15, 23, 42, 16)
	TooltipBG    = RGBA(15, 23, 42, 238)
	TooltipText  = RGB(248, 250, 252)
	TooltipMuted = RGB(148, 163, 184)
	Scrollbar    = RGB(203, 213, 225)
	ScrollbarHov = RGB(148, 163, 184)
)

const FontFamily = "Microsoft YaHei UI"
const MonoFamily = "Consolas"
