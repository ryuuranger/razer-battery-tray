// Razer Battery Tray: independent, read-only battery monitor for DeathAdder V4 Pro.
// Protocol reference: https://github.com/openrazer/openrazer and
// https://github.com/HeyOkay/HaloBattery/blob/main/docs/protocols.md
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	user       = syscall.NewLazyDLL("user32.dll")
	kernel     = syscall.NewLazyDLL("kernel32.dll")
	shell      = syscall.NewLazyDLL("shell32.dll")
	gdi        = syscall.NewLazyDLL("gdi32.dll")
	hid        = syscall.NewLazyDLL("hid.dll")
	setup      = syscall.NewLazyDLL("setupapi.dll")
	hwnd       uintptr
	icon       uintptr
	taskbarMsg uintptr
	scale      = 1.0
	mu         sync.Mutex
	latest     = reading{level: -1, status: "Searching for mouse..."}
	refresh    = make(chan struct{}, 1)
	lastAlert  = false
	added      = false
)

func p(d *syscall.LazyDLL, n string) *syscall.LazyProc { return d.NewProc(n) }
func ptr[T any](v *T) unsafe.Pointer                   { return unsafe.Pointer(v) }
func str(s string) *uint16                             { a, _ := syscall.UTF16PtrFromString(s); return a }
func w(s string) unsafe.Pointer                        { return ptr(str(s)) }
func call(d *syscall.LazyDLL, name string, a ...any) uintptr {
	var pins runtime.Pinner
	defer pins.Unpin()
	args := make([]uintptr, len(a))
	for i, v := range a {
		switch q := v.(type) {
		case unsafe.Pointer:
			if q != nil {
				pins.Pin(q)
			}
			args[i] = uintptr(q)
		case uintptr:
			args[i] = q
		case int:
			args[i] = uintptr(q)
		case uint32:
			args[i] = uintptr(q)
		default:
			panic("unsupported native argument")
		}
	}
	v, _, _ := p(d, name).Call(args...)
	runtime.KeepAlive(a)
	return v
}
func rgb(r, g, b byte) uintptr { return uintptr(r) | uintptr(g)<<8 | uintptr(b)<<16 }
func n(v int32) uintptr        { return uintptr(v) }
func sx(v int) int32           { return int32(float64(v)*scale + 0.5) }

const trayMsg = 0x8001
const updateMsg = 0x8002
const invalid = ^uintptr(0)

type reading struct {
	level    int
	charging int
	fresh    bool
	status   string
	at       time.Time
}

func current() reading { mu.Lock(); defer mu.Unlock(); return latest }
func trigger() {
	select {
	case refresh <- struct{}{}:
	default:
	}
}

type iface struct {
	Size     uint32
	Guid     syscall.GUID
	Flags    uint32
	Reserved uintptr
}

func query(h uintptr, length int, cmd byte) (byte, bool) {
	b := make([]byte, length)
	b[2] = 0x1f
	b[6] = 2
	b[7] = 7
	b[8] = cmd
	for i := 3; i <= 88; i++ {
		b[89] ^= b[i]
	}
	if call(hid, "HidD_SetFeature", h, ptr(&b[0]), uintptr(length)) == 0 {
		return 0, false
	}
	time.Sleep(65 * time.Millisecond)
	for attempt := 0; attempt < 5; attempt++ {
		r := make([]byte, length)
		if call(hid, "HidD_GetFeature", h, ptr(&r[0]), uintptr(length)) == 0 {
			return 0, false
		}
		if r[1] == 2 && r[2] == 0x1f && r[7] == 7 && r[8] == cmd && r[6] >= 2 {
			return r[10], true
		}
		if r[1] != 1 && r[1] != 2 {
			return 0, false
		}
		time.Sleep(45 * time.Millisecond)
	}
	return 0, false
}
func readMouse() (reading, bool) {
	var guid syscall.GUID
	call(hid, "HidD_GetHidGuid", ptr(&guid))
	set := call(setup, "SetupDiGetClassDevsW", ptr(&guid), 0, 0, 0x12)
	if set == invalid {
		return reading{}, false
	}
	defer call(setup, "SetupDiDestroyDeviceInfoList", set)
	type pathItem struct {
		path  string
		wired bool
	}
	var paths []pathItem
	for i := uintptr(0); ; i++ {
		var it iface
		it.Size = uint32(unsafe.Sizeof(it))
		if call(setup, "SetupDiEnumDeviceInterfaces", set, 0, ptr(&guid), i, ptr(&it)) == 0 {
			break
		}
		var need uint32
		call(setup, "SetupDiGetDeviceInterfaceDetailW", set, ptr(&it), 0, 0, ptr(&need), 0)
		if need < 8 || need > 65536 {
			continue
		}
		b := make([]byte, need)
		binary.LittleEndian.PutUint32(b, 8)
		if call(setup, "SetupDiGetDeviceInterfaceDetailW", set, ptr(&it), ptr(&b[0]), uintptr(need), 0, 0) == 0 {
			continue
		}
		a := unsafe.Slice((*uint16)(unsafe.Pointer(&b[4])), (len(b)-4)/2)
		path := syscall.UTF16ToString(a)
		low := strings.ToLower(path)
		if strings.Contains(low, "vid_1532") && (strings.Contains(low, "pid_00be") || strings.Contains(low, "pid_00bf")) {
			paths = append(paths, pathItem{path, strings.Contains(low, "pid_00be")})
		}
	}
	for _, wired := range []bool{true, false} {
		for _, item := range paths {
			if item.wired != wired {
				continue
			}
			for _, access := range []uintptr{0, 0xc0000000} {
				h := call(kernel, "CreateFileW", w(item.path), access, 3, 0, 3, 0, 0)
				if h == invalid {
					continue
				}
				var prep uintptr
				var caps [64]byte
				length := 0
				if call(hid, "HidD_GetPreparsedData", h, ptr(&prep)) != 0 {
					if call(hid, "HidP_GetCaps", prep, ptr(&caps[0])) == 0x110000 {
						length = int(binary.LittleEndian.Uint16(caps[8:10]))
					}
					call(hid, "HidD_FreePreparsedData", prep)
				}
				if length >= 91 && length <= 1024 {
					if raw, ok := query(h, length, 0x80); ok {
						charging := -1
						if v, ok := query(h, length, 0x84); ok && v <= 1 {
							charging = int(v)
						}
						call(kernel, "CloseHandle", h)
						status := "2.4 GHz receiver"
						if wired {
							status = "USB charging cable"
						}
						return reading{level: (int(raw)*100 + 127) / 255, charging: charging, fresh: true, status: status, at: time.Now()}, true
					}
				}
				call(kernel, "CloseHandle", h)
			}
		}
	}
	return reading{}, len(paths) > 0
}
func poll() {
	for {
		r, found := readMouse()
		mu.Lock()
		if !r.fresh {
			r = latest
			r.fresh = false
			if found {
				r.status = "Mouse asleep or unavailable"
			} else {
				r.status = "Connect your Razer mouse"
				r.level = -1
				r.at = time.Time{}
			}
		}
		latest = r
		mu.Unlock()
		call(user, "PostMessageW", hwnd, updateMsg, 0, 0)
		select {
		case <-refresh:
		case <-time.After(30 * time.Second):
		}
	}
}

// A 32px high-contrast number tile, rendered into an icon resource.
var digits = map[byte][]string{'0': {"111", "101", "101", "101", "111"}, '1': {"010", "110", "010", "010", "111"}, '2': {"111", "001", "111", "100", "111"}, '3': {"111", "001", "111", "001", "111"}, '4': {"101", "101", "111", "001", "001"}, '5': {"111", "100", "111", "001", "111"}, '6': {"111", "100", "111", "101", "111"}, '7': {"111", "001", "010", "010", "010"}, '8': {"111", "101", "111", "101", "111"}, '9': {"111", "101", "111", "001", "111"}, '-': {"000", "000", "111", "000", "000"}}

func accent(r reading) [3]byte {
	if !r.fresh {
		return [3]byte{155, 165, 180}
	}
	if r.level <= 20 {
		return [3]byte{255, 98, 110}
	}
	if r.level <= 49 {
		return [3]byte{255, 190, 75}
	}
	return [3]byte{112, 250, 70}
}
func makeIcon(r reading) uintptr {
	const z = 32
	b := make([]byte, 40+z*z*4+z*4)
	binary.LittleEndian.PutUint32(b, 40)
	binary.LittleEndian.PutUint32(b[4:], z)
	binary.LittleEndian.PutUint32(b[8:], z*2)
	binary.LittleEndian.PutUint16(b[12:], 1)
	binary.LittleEndian.PutUint16(b[14:], 32)
	dot := func(x, y int, c [3]byte) {
		if x < 0 || x >= z || y < 0 || y >= z {
			return
		}
		i := 40 + ((z-1-y)*z+x)*4
		b[i] = c[2]
		b[i+1] = c[1]
		b[i+2] = c[0]
		b[i+3] = 255
	}
	bg := [3]byte{18, 23, 29}
	fg := accent(r)
	for y := 1; y < 31; y++ {
		for x := 1; x < 31; x++ {
			if (x < 4 || x > 27) && (y < 4 || y > 27) {
				continue
			}
			dot(x, y, bg)
		}
	}
	s := "--"
	if r.level >= 0 {
		s = fmt.Sprint(r.level)
	}
	f := 3
	if len(s) == 3 {
		f = 2
	}
	width := len(s)*4*f - f
	start := (z - width) / 2
	for i, ch := range []byte(s) {
		for y, row := range digits[ch] {
			for x, v := range row {
				if v == '1' {
					for dy := 0; dy < f; dy++ {
						for dx := 0; dx < f; dx++ {
							dot(start+i*4*f+x*f+dx, 5+y*f+dy, fg)
						}
					}
				}
			}
		}
	}
	for y := 25; y < 28; y++ {
		for x := 4; x < 28; x++ {
			c := [3]byte{56, 65, 73}
			if r.level >= 0 && (x-4)*100 < 24*r.level {
				c = fg
			}
			if r.fresh && r.charging == 1 && x >= 24 {
				c = [3]byte{255, 230, 100}
			}
			dot(x, y, c)
		}
	}
	for y := 0; y < z; y++ {
		for x := 0; x < z; x++ {
			if b[40+(y*z+x)*4+3] == 0 {
				b[40+z*z*4+y*4+x/8] |= 1 << uint(7-x%8)
			}
		}
	}
	return call(user, "CreateIconFromResourceEx", ptr(&b[0]), uintptr(len(b)), 1, 0x30000, z, z, 0)
}

type notify struct {
	Size                uint32
	Hwnd                uintptr
	ID, Flags, Callback uint32
	Icon                uintptr
	Tip                 [128]uint16
	State, StateMask    uint32
	Info                [256]uint16
	Timeout             uint32
	Title               [64]uint16
	InfoFlags           uint32
	Guid                syscall.GUID
	BalloonIcon         uintptr
}

func copyText(dst []uint16, s string) { a, _ := syscall.UTF16FromString(s); copy(dst, a) }
func tray(op uintptr, alert bool) {
	r := current()
	ni := notify{Hwnd: hwnd, ID: 1, Flags: 7, Callback: trayMsg, Icon: icon}
	ni.Size = uint32(unsafe.Sizeof(ni))
	tip := "DeathAdder V4 Pro: " + r.status
	if r.level >= 0 {
		tip = fmt.Sprintf("DeathAdder V4 Pro: %d%%", r.level)
		if !r.fresh {
			tip += " (last seen)"
		} else if r.charging == 1 {
			tip += " (charging)"
		}
	}
	copyText(ni.Tip[:], tip)
	if alert {
		ni.Flags |= 0x10
		copyText(ni.Title[:], "Razer Battery | Low battery")
		copyText(ni.Info[:], fmt.Sprintf("Your mouse has %d%% remaining. Connect the charging cable.", r.level))
		ni.InfoFlags = 2
		ni.Timeout = 8000
	}
	v := call(shell, "Shell_NotifyIconW", op, ptr(&ni))
	if op == 0 {
		added = v != 0
	}
}
func update() {
	r := current()
	newIcon := makeIcon(r)
	old := icon
	if newIcon != 0 {
		icon = newIcon
	}
	if added {
		tray(1, false)
	} else {
		tray(0, false)
	}
	if old != 0 && newIcon != 0 {
		call(user, "DestroyIcon", old)
	}
	if r.fresh && r.level <= 15 && r.level >= 0 && r.charging == 0 && !lastAlert {
		tray(1, true)
		lastAlert = true
	}
	if r.fresh && (r.level > 20 || r.charging == 1) {
		lastAlert = false
	}
	call(user, "InvalidateRect", hwnd, 0, 1)
}

type rect struct{ L, T, R, B int32 }
type point struct{ X, Y int32 }
type paint struct {
	DC                 uintptr
	Erase              int32
	R                  rect
	Restore, IncUpdate int32
	Reserved           [32]byte
}
type msg struct {
	Hwnd           uintptr
	Message        uint32
	Wparam, Lparam uintptr
	Time           uint32
	Pt             point
	Private        uint32
}
type wc struct {
	Size, Style                        uint32
	Proc                               uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	Menu, Class                        *uint16
	SmallIcon                          uintptr
}

func fill(dc uintptr, x, y, width, height int, c uintptr) {
	r := rect{sx(x), sx(y), sx(x + width), sx(y + height)}
	brush := call(gdi, "CreateSolidBrush", c)
	call(user, "FillRect", dc, ptr(&r), brush)
	call(gdi, "DeleteObject", brush)
}
func text(dc uintptr, x, y, width, height, size, weight int, c uintptr, s string) {
	font := call(gdi, "CreateFontW", n(-sx(size)), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, w("Segoe UI"))
	old := call(gdi, "SelectObject", dc, font)
	call(gdi, "SetBkMode", dc, 1)
	call(gdi, "SetTextColor", dc, c)
	r := rect{sx(x), sx(y), sx(x + width), sx(y + height)}
	call(user, "DrawTextW", dc, w(s), invalid, ptr(&r), 0x20|0x4|0x800)
	call(gdi, "SelectObject", dc, old)
	call(gdi, "DeleteObject", font)
}
func render() {
	var ps paint
	dc := call(user, "BeginPaint", hwnd, ptr(&ps))
	defer call(user, "EndPaint", hwnd, ptr(&ps))
	r := current()
	a := accent(r)
	ac := rgb(a[0], a[1], a[2])
	bg := rgb(16, 20, 24)
	white := rgb(242, 245, 248)
	muted := rgb(153, 164, 176)
	panel := rgb(29, 35, 41)
	fill(dc, 0, 0, 344, 252, bg)
	fill(dc, 0, 0, 344, 3, ac)
	text(dc, 20, 15, 275, 23, 12, 700, rgb(112, 250, 70), "RAZER  /  BATTERY TRAY")
	text(dc, 308, 11, 28, 28, 19, 500, muted, "×")
	text(dc, 20, 47, 305, 30, 22, 650, white, "DeathAdder V4 Pro")
	text(dc, 20, 78, 304, 22, 12, 400, muted, r.status)
	fill(dc, 20, 112, 304, 84, panel)
	s := "--"
	if r.level >= 0 {
		s = fmt.Sprintf("%d%%", r.level)
	}
	text(dc, 32, 116, 150, 53, 40, 700, ac, s)
	state := "NO LIVE DATA"
	if r.fresh {
		state = "ON BATTERY"
		if r.charging == 1 {
			state = "CHARGING"
		} else if r.charging < 0 {
			state = "CONNECTED"
		}
	} else if r.level >= 0 {
		state = "LAST READING"
	}
	text(dc, 195, 132, 126, 23, 11, 600, muted, state)
	fill(dc, 33, 175, 278, 7, rgb(54, 63, 73))
	if r.level >= 0 {
		fill(dc, 33, 175, 278*r.level/100, 7, ac)
	}
	foot := "Auto refresh · 30 sec"
	if !r.at.IsZero() {
		foot = "Last read " + r.at.Format("15:04:05")
	}
	text(dc, 20, 216, 195, 22, 12, 400, muted, foot)
	fill(dc, 229, 211, 95, 30, panel)
	text(dc, 242, 214, 82, 23, 13, 600, white, "Refresh")
}
func hide() { call(user, "ShowWindow", hwnd, 0) }
func show() {
	if call(user, "IsWindowVisible", hwnd) != 0 {
		hide()
		return
	}
	var work rect
	call(user, "SystemParametersInfoW", 48, 0, ptr(&work), 0)
	call(user, "SetWindowPos", hwnd, invalid, n(work.R-sx(356)), n(work.B-sx(264)), n(sx(344)), n(sx(252)), 0x40)
	call(user, "SetForegroundWindow", hwnd)
	call(user, "InvalidateRect", hwnd, 0, 1)
}
func reg(args ...string) *exec.Cmd {
	c := exec.Command("reg.exe", args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

const regKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

func startup() bool { return reg("query", regKey, "/v", "RazerBatteryTray").Run() == nil }
func toggleStartup() {
	var e error
	if startup() {
		e = reg("delete", regKey, "/v", "RazerBatteryTray", "/f").Run()
	} else {
		exe, _ := os.Executable()
		e = reg("add", regKey, "/v", "RazerBatteryTray", "/t", "REG_SZ", "/d", `"`+exe+`"`, "/f").Run()
	}
	if e != nil {
		call(user, "MessageBoxW", hwnd, w("Could not change startup setting."), w("Razer Battery"), 0x30)
	}
}
func menu() {
	m := call(user, "CreatePopupMenu")
	defer call(user, "DestroyMenu", m)
	call(user, "AppendMenuW", m, 0, 1, w("Show battery"))
	call(user, "AppendMenuW", m, 0, 2, w("Refresh now"))
	f := uintptr(0)
	if startup() {
		f = 8
	}
	call(user, "AppendMenuW", m, f, 3, w("Start with Windows"))
	call(user, "AppendMenuW", m, 0x800, 0, 0)
	call(user, "AppendMenuW", m, 0, 4, w("Exit"))
	var pt point
	call(user, "GetCursorPos", ptr(&pt))
	call(user, "SetForegroundWindow", hwnd)
	id := call(user, "TrackPopupMenu", m, 0x100|2, n(pt.X), n(pt.Y), 0, hwnd, 0)
	call(user, "PostMessageW", hwnd, 0, 0, 0)
	switch id {
	case 1:
		show()
	case 2:
		trigger()
	case 3:
		toggleStartup()
	case 4:
		call(user, "DestroyWindow", hwnd)
	}
}
func wnd(h uintptr, m uint32, wp, lp uintptr) uintptr {
	if uintptr(m) == taskbarMsg && taskbarMsg != 0 {
		added = false
		tray(0, false)
		return 0
	}
	switch m {
	case trayMsg:
		switch lp & 0xffff {
		case 0x202:
			show()
		case 0x205:
			menu()
		}
		return 0
	case updateMsg:
		update()
		return 0
	case 0x000f:
		render()
		return 0
	case 0x0006:
		if wp&0xffff == 0 {
			hide()
		}
		return 0
	case 0x0202:
		x := int(int16(lp & 0xffff))
		y := int(int16((lp >> 16) & 0xffff))
		if x >= int(sx(300)) && y < int(sx(45)) {
			hide()
		} else if x >= int(sx(225)) && y >= int(sx(205)) {
			trigger()
		}
		return 0
	case 0x0010:
		hide()
		return 0
	case 0x0002:
		tray(2, false)
		if icon != 0 {
			call(user, "DestroyIcon", icon)
		}
		call(user, "PostQuitMessage", 0)
		return 0
	}
	return call(user, "DefWindowProcW", h, uintptr(m), wp, lp)
}
func main() {
	runtime.LockOSThread()
	m, _, e := p(kernel, "CreateMutexW").Call(0, 0, uintptr(unsafe.Pointer(str("Local\\RazerBatteryTray-DA4"))))
	if m == 0 {
		return
	}
	defer call(kernel, "CloseHandle", m)
	if e == syscall.Errno(183) {
		call(user, "MessageBoxW", 0, w("Razer Battery Tray is already running. Check the notification area."), w("Razer Battery"), 0x40)
		return
	}
	call(user, "SetProcessDPIAware")
	if q := p(user, "GetDpiForSystem"); q.Find() == nil {
		d, _, _ := q.Call()
		if d >= 96 && d <= 384 {
			scale = float64(d) / 96
		}
	}
	taskbarMsg = call(user, "RegisterWindowMessageW", w("TaskbarCreated"))
	inst := call(kernel, "GetModuleHandleW", 0)
	name := str("RazerBatteryTrayWindow")
	cl := wc{Proc: syscall.NewCallback(wnd), Instance: inst, Class: name, Cursor: call(user, "LoadCursorW", 0, 32512)}
	cl.Size = uint32(unsafe.Sizeof(cl))
	if call(user, "RegisterClassExW", ptr(&cl)) == 0 {
		return
	}
	hwnd = call(user, "CreateWindowExW", 0x80|8, ptr(name), w("Razer Battery Tray"), 0x80000000, 0, 0, n(sx(344)), n(sx(252)), 0, 0, inst, 0)
	if hwnd == 0 {
		return
	}
	icon = makeIcon(current())
	tray(0, false)
	go poll()
	var msg msg
	for {
		v := call(user, "GetMessageW", ptr(&msg), 0, 0, 0)
		if v == 0 || int32(v) == -1 {
			break
		}
		call(user, "TranslateMessage", ptr(&msg))
		call(user, "DispatchMessageW", ptr(&msg))
	}
}
