package main

import (
	"log"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"github.com/wailsapp/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")

	pRegisterClass = user32.NewProc("RegisterClassExW")
	pCreateWindow  = user32.NewProc("CreateWindowExW")
	pDefProc       = user32.NewProc("DefWindowProcW")
	pGetMessage    = user32.NewProc("GetMessageW")
	pTranslate     = user32.NewProc("TranslateMessage")
	pDispatch      = user32.NewProc("DispatchMessageW")
	pPostMessage   = user32.NewProc("PostMessageW")
	pPostQuit      = user32.NewProc("PostQuitMessage")
	pShowWindow    = user32.NewProc("ShowWindow")
	pForeground    = user32.NewProc("SetForegroundWindow")
	pFindWindow    = user32.NewProc("FindWindowW")
	pLoadImage     = user32.NewProc("LoadImageW")
	pLoadCursor    = user32.NewProc("LoadCursorW")
	pDestroy       = user32.NewProc("DestroyWindow")
	pMessageBox    = user32.NewProc("MessageBoxW")
	pCreateMenu    = user32.NewProc("CreatePopupMenu")
	pAppendMenu    = user32.NewProc("AppendMenuW")
	pTrackMenu     = user32.NewProc("TrackPopupMenu")
	pDestroyMenu   = user32.NewProc("DestroyMenu")
	pCursorPos     = user32.NewProc("GetCursorPos")
	pRegMessage    = user32.NewProc("RegisterWindowMessageW")
	pSetPos        = user32.NewProc("SetWindowPos")
	pDpi           = user32.NewProc("GetDpiForSystem")
	pMetrics       = user32.NewProc("GetSystemMetrics")
	pFlash         = user32.NewProc("FlashWindow")
	pNotify        = shell32.NewProc("Shell_NotifyIconW")
	pModule        = kernel32.NewProc("GetModuleHandleW")
	pDwmSet        = dwmapi.NewProc("DwmSetWindowAttribute")
	pBrush         = gdi32.NewProc("CreateSolidBrush")
)

const (
	className = "TwinGuardWindow"
	wmTray    = 0x8000 + 1
	wmShow    = 0x8000 + 2
	wmBalloon = 0x8000 + 3
)

type wndClass struct {
	Size, Style                        uint32
	Proc                               uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	Menu, Class                        *uint16
	IconSm                             uintptr
}
type point struct{ X, Y int32 }
type msg struct {
	Hwnd    uintptr
	Message uint32
	W, L    uintptr
	Time    uint32
	Pt      point
	Private uint32
}
type notifyIcon struct {
	Size                uint32
	Hwnd                uintptr
	ID, Flags, Callback uint32
	Icon                uintptr
	Tip                 [128]uint16
	State, StateMask    uint32
	Info                [256]uint16
	Version             uint32
	InfoTitle           [64]uint16
	InfoFlags           uint32
	GUID                windows.GUID
	BalloonIcon         uintptr
}

func u16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

// put copies s into a fixed UTF-16 field, truncated and always terminated.
func put(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	n := copy(dst[:len(dst)-1], u)
	dst[n] = 0
}

func messageBox(s string) {
	pMessageBox.Call(0, uintptr(unsafe.Pointer(u16(s))), uintptr(unsafe.Pointer(u16("TwinGuard"))), 0x30)
}

func showExisting() {
	if h, _, _ := pFindWindow.Call(uintptr(unsafe.Pointer(u16(className))), 0); h != 0 {
		pForeground.Call(h)
		pPostMessage.Call(h, wmShow, 0, 0)
	}
}

func darkMode() bool {
	return regDword(`Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, "AppsUseLightTheme", 1) == 0
}

func runWindow(a *app, url string) {
	inst, _, _ := pModule.Call(0)
	icon := func(px uintptr) uintptr { h, _, _ := pLoadImage.Call(inst, 1, 1, px, px, 0); return h }
	big, small := icon(48), icon(16)
	cur, _, _ := pLoadCursor.Call(0, 32512)
	dark := darkMode()
	bg := uintptr(0xf0ede9) // matches the page, so there is no flash while it loads (BGR)
	if dark {
		bg = 0x1c160d
	}
	brush, _, _ := pBrush.Call(bg)
	taskbar, _, _ := pRegMessage.Call(uintptr(unsafe.Pointer(u16("TaskbarCreated"))))

	var hwnd uintptr
	var view *edge.Chromium
	ready := false
	type note struct{ title, body string }
	notes := make(chan note, 8)

	tray := func(op uintptr, n *note) {
		d := notifyIcon{Hwnd: hwnd, ID: 1, Flags: 1 | 2 | 4, Callback: wmTray, Icon: small}
		d.Size = uint32(unsafe.Sizeof(d))
		put(d.Tip[:], "TwinGuard")
		if n != nil {
			d.Flags |= 0x10
			d.InfoFlags = 2
			put(d.Info[:], n.body)
			put(d.InfoTitle[:], n.title)
		}
		pNotify.Call(op, uintptr(unsafe.Pointer(&d)))
	}
	show := func() {
		pShowWindow.Call(hwnd, 9)
		pForeground.Call(hwnd)
		if ready {
			view.Resize()
		}
	}
	proc := syscall.NewCallback(func(h, m, w, l uintptr) uintptr {
		switch uint32(m) {
		case 0x0005: // WM_SIZE
			if ready && w != 1 {
				view.Resize()
			}
		case 0x0003: // WM_MOVE
			if ready {
				view.NotifyParentWindowPositionChanged()
			}
		case 0x0007: // WM_SETFOCUS
			if ready {
				view.Focus()
			}
		case 0x0024: // WM_GETMINMAXINFO: smallest usable size
			dpi, _, _ := pDpi.Call()
			mm := (*[5]point)(unsafe.Pointer(l))
			mm[3] = point{int32(420 * dpi / 96), int32(520 * dpi / 96)}
			return 0
		case 0x02E0: // WM_DPICHANGED
			r := (*[4]int32)(unsafe.Pointer(l))
			pSetPos.Call(h, 0, uintptr(r[0]), uintptr(r[1]), uintptr(r[2]-r[0]), uintptr(r[3]-r[1]), 0x14)
			return 0
		case 0x0010: // WM_CLOSE
			if a.config().Tray {
				pShowWindow.Call(h, 0)
				return 0
			}
			pDestroy.Call(h)
			return 0
		case 0x0002: // WM_DESTROY
			tray(2, nil)
			pPostQuit.Call(0)
			return 0
		case wmShow:
			show()
			return 0
		case wmBalloon:
			select {
			case n := <-notes:
				tray(1, &n)
				pFlash.Call(h, 1)
			default:
			}
			return 0
		case wmTray:
			switch l & 0xffff {
			case 0x0202, 0x0405: // left click, or a click on the notification
				show()
			case 0x0205:
				menu, _, _ := pCreateMenu.Call()
				pAppendMenu.Call(menu, 0, 1, uintptr(unsafe.Pointer(u16("Open TwinGuard"))))
				pAppendMenu.Call(menu, 0, 2, uintptr(unsafe.Pointer(u16("Quit"))))
				var p point
				pCursorPos.Call(uintptr(unsafe.Pointer(&p)))
				pForeground.Call(h)
				c, _, _ := pTrackMenu.Call(menu, 0x100|0x20, uintptr(p.X), uintptr(p.Y), 0, h, 0)
				pDestroyMenu.Call(menu)
				if c == 1 {
					show()
				} else if c == 2 {
					pDestroy.Call(h)
				}
			}
			return 0
		}
		if m == taskbar && taskbar != 0 { // Explorer restarted
			tray(0, nil)
			return 0
		}
		r, _, _ := pDefProc.Call(h, m, w, l)
		return r
	})

	wc := wndClass{Proc: proc, Instance: inst, Icon: big, IconSm: small, Cursor: cur, Background: brush, Class: u16(className)}
	wc.Size = uint32(unsafe.Sizeof(wc))
	pRegisterClass.Call(uintptr(unsafe.Pointer(&wc)))
	dpi := uintptr(96)
	if pDpi.Find() == nil {
		dpi, _, _ = pDpi.Call()
	}
	sw, _, _ := pMetrics.Call(0)
	sh, _, _ := pMetrics.Call(1)
	w, h := min(1240*dpi/96, sw*94/100), min(840*dpi/96, sh*88/100)
	hwnd, _, _ = pCreateWindow.Call(0, uintptr(unsafe.Pointer(u16(className))), uintptr(unsafe.Pointer(u16("TwinGuard"))), 0x00CF0000,
		(sw-w)/2, (sh-h)*2/5, w, h, 0, 0, inst, 0)
	if hwnd == 0 {
		fallback()
	}
	if dark && dwmapi.Load() == nil {
		on := uint32(1)
		pDwmSet.Call(hwnd, 20, uintptr(unsafe.Pointer(&on)), 4)
	}
	tray(0, nil)
	a.notify = func(t, b string) {
		select {
		case notes <- note{t, b}:
			pPostMessage.Call(hwnd, wmBalloon, 0, 0)
		default:
		}
	}
	pShowWindow.Call(hwnd, 1)

	view = edge.NewChromium()
	view.DataPath = filepath.Join(a.dir, "webview")
	view.AdditionalBrowserArgs = []string{"--disable-background-timer-throttling", "--disable-renderer-backgrounding"}
	view.SetErrorCallback(func(err error) {
		log.Print(err)
		tray(2, nil)
		fallback()
	})
	embedded := make(chan struct{})
	go func() { // never leave the user with a blank window
		select {
		case <-embedded:
		case <-time.After(30 * time.Second):
			fallback()
		}
	}()
	view.Embed(hwnd)
	close(embedded)
	if c := view.GetController(); c != nil {
		if c3 := c.GetICoreWebView2Controller3(); c3 != nil {
			c3.PutShouldDetectMonitorScaleChanges(true)
		}
	}
	if s, err := view.GetSettings(); err == nil {
		s.PutAreDevToolsEnabled(false)
		s.PutAreDefaultContextMenusEnabled(false)
		s.PutIsStatusBarEnabled(false)
	}
	ready = true
	view.Resize()
	view.Navigate(url)
	view.Focus()

	var m msg
	for {
		r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		pTranslate.Call(uintptr(unsafe.Pointer(&m)))
		pDispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
}
