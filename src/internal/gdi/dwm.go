//go:build windows

package gdi

import (
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/lxn/win"

	"pingtool/internal/theme"
)

var (
	dwmapi                 = syscall.NewLazyDLL("dwmapi.dll")
	procDwmSetWindowAttr   = dwmapi.NewProc("DwmSetWindowAttribute")
	uxtheme                = syscall.NewLazyDLL("uxtheme.dll")
	procSetWindowTheme     = uxtheme.NewProc("SetWindowTheme")
	user32                 = syscall.NewLazyDLL("user32.dll")
	procTrackMouseEvent    = user32.NewProc("TrackMouseEvent")
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procBeep               = kernel32.NewProc("Beep")
	procSetWindowPos       = user32.NewProc("SetWindowPos")
	procGetKeyState        = user32.NewProc("GetKeyState")
	procAppendMenuW        = user32.NewProc("AppendMenuW")
	shell32                = syscall.NewLazyDLL("shell32.dll")
	procShellExecuteW      = shell32.NewProc("ShellExecuteW")
	comctl32               = syscall.NewLazyDLL("comctl32.dll")
	procSetWindowSubclass  = comctl32.NewProc("SetWindowSubclass")
	procDefSubclassProc    = comctl32.NewProc("DefSubclassProc")
	procRemoveWindowSubcls = comctl32.NewProc("RemoveWindowSubclass")
)

const (
	dwmwaWindowCornerPref = 33
	dwmwaBorderColor      = 34
	dwmwaCaptionColor     = 35
	dwmwaTextColor        = 36
	dwmwcRound            = 2

	swpNoSize   = 0x0001
	swpNoMove   = 0x0002
	swpNoAct    = 0x0010
	hwndTopMost = ^uintptr(0)     // -1
	hwndNoTopM  = ^uintptr(0) - 1 // -2
)

func toCOLORREF(c theme.Color) uint32 {
	r := uint32((c >> 16) & 0xFF)
	g := uint32((c >> 8) & 0xFF)
	b := uint32(c & 0xFF)
	return r | (g << 8) | (b << 16)
}

// ApplyModernWindowStyle 为顶层窗口启用 Windows 11 现代圆角与浅色标题栏配色。
// 在 Windows 10 或更旧 Server 系统上，不支持的属性会静默忽略。
func ApplyModernWindowStyle(hwnd win.HWND) {
	if hwnd == 0 {
		return
	}
	corner := uint32(dwmwcRound)
	procDwmSetWindowAttr.Call(uintptr(hwnd), dwmwaWindowCornerPref, uintptr(unsafe.Pointer(&corner)), 4)

	caption := toCOLORREF(theme.Surface)
	procDwmSetWindowAttr.Call(uintptr(hwnd), dwmwaCaptionColor, uintptr(unsafe.Pointer(&caption)), 4)

	text := toCOLORREF(theme.TextPrimary)
	procDwmSetWindowAttr.Call(uintptr(hwnd), dwmwaTextColor, uintptr(unsafe.Pointer(&text)), 4)

	border := toCOLORREF(theme.Border)
	procDwmSetWindowAttr.Call(uintptr(hwnd), dwmwaBorderColor, uintptr(unsafe.Pointer(&border)), 4)
}

// SetAlwaysOnTop 切换窗口置顶状态。
func SetAlwaysOnTop(hwnd win.HWND, top bool) {
	if hwnd == 0 {
		return
	}
	after := hwndNoTopM
	if top {
		after = hwndTopMost
	}
	procSetWindowPos.Call(uintptr(hwnd), after, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoAct)
}

// SetExplorerTheme 应用现代 Explorer 主题（如平滑滚动条）。
func SetExplorerTheme(hwnd win.HWND) {
	if hwnd == 0 {
		return
	}
	p, _ := syscall.UTF16PtrFromString("Explorer")
	procSetWindowTheme.Call(uintptr(hwnd), uintptr(unsafe.Pointer(p)), 0)
}

type trackMouseEventStruct struct {
	cbSize      uint32
	dwFlags     uint32
	hwndTrack   win.HWND
	dwHoverTime uint32
}

// TrackMouseLeave 注册 WM_MOUSELEAVE 通知。
func TrackMouseLeave(hwnd win.HWND) {
	tme := trackMouseEventStruct{
		cbSize:    uint32(unsafe.Sizeof(trackMouseEventStruct{})),
		dwFlags:   0x00000002, // TME_LEAVE
		hwndTrack: hwnd,
	}
	procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
}

// BeepAlert 异步播放轻量级告警提示音。
func BeepAlert(level string) {
	go func() {
		if level == "error" {
			procBeep.Call(880, 110)
			procBeep.Call(660, 130)
		} else {
			procBeep.Call(784, 90)
		}
	}()
}

// CtrlPressed 检测当前是否按住 Ctrl 键。
func CtrlPressed() bool {
	r, _, _ := procGetKeyState.Call(uintptr(win.VK_CONTROL))
	return (uint16(r) & 0x8000) != 0
}

// SetSubclass 封装 Win32 SetWindowSubclass。
func SetSubclass(hwnd win.HWND, fn uintptr, id uintptr) {
	procSetWindowSubclass.Call(uintptr(hwnd), fn, id, 0)
}

// DefSubclassProc 封装 Win32 DefSubclassProc。
func DefSubclassProc(hwnd win.HWND, msg uint32, wParam, lParam uintptr) uintptr {
	r, _, _ := procDefSubclassProc.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return r
}

// RemoveSubclass 封装 Win32 RemoveWindowSubclass。
func RemoveSubclass(hwnd win.HWND, fn uintptr, id uintptr) {
	procRemoveWindowSubcls.Call(uintptr(hwnd), fn, id)
}

// MenuItem 定义原生弹出菜单项。Title 为 "-" 时表示分隔线。
type MenuItem struct {
	Title  string
	Action func()
}

// ShowPopupMenu 在指定屏幕坐标弹出原生 Unicode 菜单并同步执行选中项。
func ShowPopupMenu(owner win.HWND, x, y int32, items []MenuItem) {
	hMenu := win.CreatePopupMenu()
	if hMenu == 0 {
		return
	}
	defer win.DestroyMenu(hMenu)

	const (
		mfString    = 0x0000
		mfSeparator = 0x0800
		tpmReturn   = 0x0100
	)
	actions := make(map[int32]func())
	ptrs := make([]*uint16, 0, len(items))
	id := int32(1)
	for _, it := range items {
		if it.Title == "-" {
			procAppendMenuW.Call(uintptr(hMenu), mfSeparator, 0, 0)
			continue
		}
		p, err := syscall.UTF16PtrFromString(it.Title)
		if err != nil {
			continue
		}
		ptrs = append(ptrs, p)
		procAppendMenuW.Call(uintptr(hMenu), mfString, uintptr(id), uintptr(unsafe.Pointer(p)))
		actions[id] = it.Action
		id++
	}
	runtime.KeepAlive(ptrs)
	cmd := int32(win.TrackPopupMenuEx(hMenu, win.TPM_LEFTALIGN|win.TPM_TOPALIGN|tpmReturn, x, y, owner, nil))
	if cmd > 0 {
		if fn, ok := actions[cmd]; ok && fn != nil {
			fn()
		}
	}
}

// OpenHTTPURL 仅允许 http/https 协议，通过 ShellExecuteW 安全调用默认浏览器。
func OpenHTTPURL(owner win.HWND, rawURL string) error {
	if strings.ContainsAny(rawURL, "\r\n") {
		return errors.New("URL 包含非法换行符")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return errors.New("URL 格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("仅允许打开 http 或 https 链接")
	}
	verb, _ := syscall.UTF16PtrFromString("open")
	target, err := syscall.UTF16PtrFromString(u.String())
	if err != nil {
		return err
	}
	r, _, _ := procShellExecuteW.Call(uintptr(owner), uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(target)), 0, 0, 1)
	runtime.KeepAlive(verb)
	runtime.KeepAlive(target)
	if r <= 32 {
		return errors.New("无法打开默认浏览器")
	}
	return nil
}

// OpenHTMLFile 仅允许打开 .html/.htm 本地报告文件，避免触发可执行文件。
func OpenHTMLFile(owner win.HWND, path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	ext := strings.ToLower(filepath.Ext(abs))
	if ext != ".html" && ext != ".htm" {
		return errors.New("仅允许打开 HTML 报告文件")
	}
	verb, _ := syscall.UTF16PtrFromString("open")
	target, err := syscall.UTF16PtrFromString(abs)
	if err != nil {
		return err
	}
	r, _, _ := procShellExecuteW.Call(uintptr(owner), uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(target)), 0, 0, 1)
	runtime.KeepAlive(verb)
	runtime.KeepAlive(target)
	if r <= 32 {
		return errors.New("无法打开 HTML 报告")
	}
	return nil
}

// LaunchPingConsole 直接在独立控制台启动系统 ping.exe -t（完全绕过 cmd.exe，彻底杜绝命令注入）。
func LaunchPingConsole(host string) error {
	const createNewConsole = 0x00000010
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	pingExe := filepath.Join(sysRoot, "System32", "ping.exe")
	cmd := exec.Command(pingExe, "-t", host)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewConsole}
	return cmd.Start()
}
