// TwinGuard for Windows: native Wi-Fi access, tray icon and window around the shared interface.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

//go:embed assets/index.html
var page []byte

type config struct {
	Interval int  `json:"interval"`
	Monitor  bool `json:"monitor"`
	Tray     bool `json:"tray"`
}

type app struct {
	dir      string
	token    string
	host     string
	mu       sync.Mutex
	cfg      config
	cfgCh    chan struct{}
	tick     chan struct{}
	lastPoll atomic.Int64
	notify   func(title, body string)
}

func (a *app) config() config { a.mu.Lock(); defer a.mu.Unlock(); return a.cfg }

func (a *app) monitor() {
	for {
		c := a.config()
		select {
		case <-a.cfgCh:
			continue
		case <-time.After(time.Duration(c.Interval) * time.Second):
		}
		if c.Monitor {
			select {
			case a.tick <- struct{}{}:
			default:
			}
		}
	}
}

func (a *app) statePath() string { return filepath.Join(a.dir, "state.json") }

func (a *app) save(b []byte) error {
	if !json.Valid(b) {
		return fmt.Errorf("invalid state")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	tmp := a.statePath() + ".tmp" // write then rename, so a crash cannot leave half a file
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.statePath())
}

var badName = regexp.MustCompile(`[^A-Za-z0-9._ -]`)

func export(name, text string) error {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0)
	if err != nil {
		return err
	}
	p := filepath.Join(dir, badName.ReplaceAllString(filepath.Base(name), "_"))
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		return err
	}
	return exec.Command("explorer.exe", "/select,", p).Start()
}

func open(uri string) {
	verb, _ := windows.UTF16PtrFromString("open")
	u, _ := windows.UTF16PtrFromString(uri)
	windows.ShellExecute(0, verb, u, nil, nil, windows.SW_SHOWNORMAL)
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	if r.Host != a.host { // blocks DNS rebinding from web pages
		http.Error(w, "forbidden", 403)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/" {
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
		return
	}
	if r.Method != "POST" || len(r.URL.Path) < 6 || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-TwinGuard")), []byte(a.token)) != 1 {
		http.Error(w, "forbidden", 403)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil {
		http.Error(w, "too large", 413)
		return
	}
	var out any = map[string]bool{"ok": true}
	switch r.URL.Path[5:] {
	case "wait":
		a.lastPoll.Store(time.Now().UnixNano())
		t := false
		select {
		case <-a.tick:
			t = true
		case <-time.After(20 * time.Second):
		case <-r.Context().Done():
			return
		}
		out = map[string]bool{"tick": t}
	case "scan":
		out = scanWifi()
	case "check":
		out = map[string]any{"items": connectionCheck()}
	case "load":
		b, err := os.ReadFile(a.statePath())
		if err != nil || !json.Valid(b) {
			b = []byte("null")
		}
		out = json.RawMessage(b)
	case "save":
		err = a.save(body)
	case "config":
		var c config
		if err = json.Unmarshal(body, &c); err == nil {
			c.Interval = min(max(c.Interval, 5), 3600)
			a.mu.Lock()
			a.cfg = c
			a.mu.Unlock()
			select {
			case a.cfgCh <- struct{}{}:
			default:
			}
		}
	case "notify":
		var n struct{ Title, Body string }
		if err = json.Unmarshal(body, &n); err == nil && a.notify != nil {
			a.notify(n.Title, n.Body)
		}
	case "fix":
		var k string
		json.Unmarshal(body, &k)
		switch k {
		case "location_denied":
			open("ms-settings:privacy-location")
		case "wifi_off":
			open("ms-settings:network-wifi")
		}
	case "export":
		var f struct{ Name, Text string }
		if err = json.Unmarshal(body, &f); err == nil {
			err = export(f.Name, f.Text)
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		out = map[string]any{"ok": false, "error": err.Error()}
	}
	h.Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (a *app) start() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0") // this computer only
	if err != nil {
		return "", err
	}
	a.host = l.Addr().String()
	go http.Serve(l, a)
	go a.monitor()
	return "http://" + a.host + "/?t=" + a.token, nil
}

// Used only if the embedded browser component is missing: Edge in app mode looks the same.
func (a *app) runInEdge(url string) {
	path := ""
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		if k, err := registry.OpenKey(root, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`, registry.QUERY_VALUE); err == nil {
			path, _, _ = k.GetStringValue("")
			k.Close()
		}
		if path != "" {
			break
		}
	}
	if path == "" || exec.Command(path, "--app="+url, "--user-data-dir="+filepath.Join(a.dir, "edge"), "--no-first-run", "--window-size=1240,840",
		"--disable-background-timer-throttling", "--disable-renderer-backgrounding").Start() != nil {
		open(url)
	}
	for { // quit shortly after the window goes away
		time.Sleep(3 * time.Second)
		if p := a.lastPoll.Load(); p != 0 && time.Since(time.Unix(0, p)) > 30*time.Second {
			return
		}
	}
}

func main() {
	runtime.LockOSThread()
	arg := ""
	if len(os.Args) > 1 {
		arg = os.Args[1]
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	tok := make([]byte, 24)
	rand.Read(tok)
	a := &app{dir: filepath.Join(base, "TwinGuard"), token: hex.EncodeToString(tok), cfg: config{Interval: 15, Monitor: true},
		cfgCh: make(chan struct{}, 1), tick: make(chan struct{}, 1)}
	os.MkdirAll(a.dir, 0o700)

	name, _ := windows.UTF16PtrFromString(`Local\TwinGuardSingleInstance`)
	for i := 0; ; i++ {
		m, err := windows.CreateMutex(nil, false, name)
		if err != windows.ERROR_ALREADY_EXISTS {
			break
		}
		windows.CloseHandle(m)
		if arg != "--browser" || i > 20 { // the fallback copy waits for its parent to finish
			showExisting()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	url, err := a.start()
	if err != nil {
		messageBox("TwinGuard could not start: " + err.Error())
		return
	}
	switch arg {
	case "--headless":
		fmt.Println(url)
		select {}
	case "--browser":
		a.runInEdge(url)
	default:
		windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED)
		runWindow(a, url)
	}
}

func fallback() {
	if exe, err := os.Executable(); err == nil {
		exec.Command(exe, "--browser").Start()
	}
	os.Exit(0)
}

func regDword(path, name string, def uint64) uint64 {
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if err != nil {
		return def
	}
	defer k.Close()
	if v, _, err := k.GetIntegerValue(name); err == nil {
		return v
	}
	return def
}
