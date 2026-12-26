package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// NewLazySystemDLL only looks in System32, so a planted DLL beside the .exe is never loaded.
var (
	wlanapi       = windows.NewLazySystemDLL("wlanapi.dll")
	pOpen         = wlanapi.NewProc("WlanOpenHandle")
	pEnum         = wlanapi.NewProc("WlanEnumInterfaces")
	pScan         = wlanapi.NewProc("WlanScan")
	pBss          = wlanapi.NewProc("WlanGetNetworkBssList")
	pQuery        = wlanapi.NewProc("WlanQueryInterface")
	pFree         = wlanapi.NewProc("WlanFreeMemory")
	iphlpapi      = windows.NewLazySystemDLL("iphlpapi.dll")
	pSendARP      = iphlpapi.NewProc("SendARP")
	pGetIPNet     = iphlpapi.NewProc("GetIpNetTable")
	scanSettle    = 3500 * time.Millisecond
	wlanMu        sync.Mutex
	wlanHandle    uintptr
	filetimeEpoch = int64(116444736000000000)
)

type dot11SSID struct {
	Len uint32
	B   [32]byte
}

func (s *dot11SSID) String() string {
	n := s.Len
	if n > 32 {
		n = 32
	}
	b := s.B[:n]
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder // keep undecodable bytes visible and distinct
	for len(b) > 0 {
		r, w := utf8.DecodeRune(b)
		if r == utf8.RuneError && w == 1 {
			fmt.Fprintf(&sb, "\\x%02x", b[0])
		} else {
			sb.WriteRune(r)
		}
		b = b[w:]
	}
	return sb.String()
}

// Field order and sizes follow WLAN_BSS_ENTRY in wlanapi.h.
type bssEntry struct {
	SSID       dot11SSID
	PhyID      uint32
	BSSID      [6]byte
	BssType    uint32
	PhyType    uint32
	RSSI       int32
	Quality    uint32
	InReg      byte
	Beacon     uint16
	Timestamp  uint64
	HostStamp  uint64
	Capability uint16
	FreqKHz    uint32
	RateLen    uint32
	Rates      [126]uint16
	IEOffset   uint32
	IESize     uint32
}

type ifaceInfo struct {
	GUID  windows.GUID
	Desc  [256]uint16
	State uint32
}

type connAttrs struct {
	State   uint32
	Mode    uint32
	Profile [256]uint16
	SSID    dot11SSID
	BssType uint32
	BSSID   [6]byte
	PhyType uint32
	PhyIdx  uint32
	Quality uint32
	Rx, Tx  uint32
}

type AP struct {
	SSID    string `json:"ssid"`
	BSSID   string `json:"bssid"`
	Freq    int    `json:"freq"`
	RSSI    int    `json:"rssi"`
	IEs     string `json:"ies"`
	Privacy bool   `json:"privacy"`
	Beacon  int    `json:"beacon"`
	TSF     uint64 `json:"tsf"`
	Host    uint64 `json:"host"`
}
type Link struct {
	SSID  string `json:"ssid"`
	BSSID string `json:"bssid"`
	IP    string `json:"ip,omitempty"`
	GW    string `json:"gw,omitempty"`
	GWMac string `json:"gwMac,omitempty"`
}
type ScanResult struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Detail string `json:"detail,omitempty"`
	Fresh  bool   `json:"fresh"`
	APs    []AP   `json:"aps"`
	Link   *Link  `json:"link"`
}

func mac(b []byte) string { return net.HardwareAddr(b).String() }

func fail(kind string, code uintptr) ScanResult {
	return ScanResult{Error: kind, Detail: fmt.Sprintf("0x%x", code), APs: []AP{}}
}

func openWlan() (string, uintptr) {
	if wlanapi.Load() != nil {
		return "no_adapter", 0
	}
	if wlanHandle != 0 {
		return "", 0
	}
	var ver uint32
	r, _, _ := pOpen.Call(2, 0, uintptr(unsafe.Pointer(&ver)), uintptr(unsafe.Pointer(&wlanHandle)))
	if r == uintptr(windows.ERROR_SERVICE_NOT_ACTIVE) {
		return "service", r
	}
	if r != 0 {
		return "failed", r
	}
	return "", 0
}

func interfaces() ([]ifaceInfo, uintptr) {
	var p unsafe.Pointer
	if r, _, _ := pEnum.Call(wlanHandle, 0, uintptr(unsafe.Pointer(&p))); r != 0 {
		return nil, r
	}
	if p == nil {
		return nil, 0
	}
	defer pFree.Call(uintptr(p))
	n := *(*uint32)(p)
	if n > 64 {
		n = 64
	}
	return append([]ifaceInfo(nil), unsafe.Slice((*ifaceInfo)(unsafe.Add(p, 8)), n)...), 0
}

func query(g *windows.GUID, op uintptr) (unsafe.Pointer, uint32, uintptr) {
	var size uint32
	var p unsafe.Pointer
	r, _, _ := pQuery.Call(wlanHandle, uintptr(unsafe.Pointer(g)), op, 0, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&p)), 0)
	return p, size, r
}

func radioOff(g *windows.GUID) bool {
	p, size, r := query(g, 4) // wlan_intf_opcode_radio_state
	if r != 0 || p == nil {
		return false
	}
	defer pFree.Call(uintptr(p))
	w := unsafe.Slice((*uint32)(p), size/4)
	if len(w) == 0 || w[0] == 0 || w[0] > 64 {
		return false
	}
	for i := 0; i < int(w[0]) && 3+i*3 < len(w); i++ {
		if w[2+i*3] != 2 && w[3+i*3] != 2 { // neither software nor hardware switch is off
			return false
		}
	}
	return true
}

func scanWifi() ScanResult {
	wlanMu.Lock()
	defer wlanMu.Unlock()
	if e, c := openWlan(); e != "" {
		return fail(e, c)
	}
	ifs, r := interfaces()
	if r != 0 { // the service was restarted: reopen once
		wlanHandle = 0
		if e, c := openWlan(); e != "" {
			return fail(e, c)
		}
		if ifs, r = interfaces(); r != 0 {
			return fail("failed", r)
		}
	}
	if len(ifs) == 0 {
		return fail("no_adapter", 0)
	}
	res := ScanResult{APs: []AP{}}
	off := 0
	for i := range ifs {
		if radioOff(&ifs[i].GUID) {
			off++
			continue
		}
		if r, _, _ := pScan.Call(wlanHandle, uintptr(unsafe.Pointer(&ifs[i].GUID)), 0, 0, 0); r == 0 {
			res.Fresh = true
		}
	}
	if off == len(ifs) {
		return fail("wifi_off", 0)
	}
	if res.Fresh {
		time.Sleep(scanSettle)
	}
	var last uintptr
	ok := false
	for i := range ifs {
		aps, r := bssList(&ifs[i].GUID)
		if r != 0 {
			last = r
			continue
		}
		ok = true
		res.APs = append(res.APs, aps...)
		if res.Link == nil {
			res.Link = currentLink(&ifs[i].GUID)
		}
	}
	if !ok {
		if last == uintptr(windows.ERROR_ACCESS_DENIED) {
			return fail("location_denied", last)
		}
		return fail("failed", last)
	}
	res.OK = true
	return res
}

func bssList(g *windows.GUID) ([]AP, uintptr) {
	var p unsafe.Pointer
	r, _, _ := pBss.Call(wlanHandle, uintptr(unsafe.Pointer(g)), 0, 3, 0, 0, uintptr(unsafe.Pointer(&p)))
	if r != 0 || p == nil {
		return nil, r
	}
	defer pFree.Call(uintptr(p))
	total, n := uintptr(*(*uint32)(p)), int(*(*uint32)(unsafe.Add(p, 4)))
	const sz = unsafe.Sizeof(bssEntry{})
	now := uint64(time.Now().UnixNano()/100 + filetimeEpoch)
	var out []AP
	for i := 0; i < n; i++ {
		off := 8 + uintptr(i)*sz
		if off+sz > total {
			break
		}
		e := (*bssEntry)(unsafe.Add(p, off))
		if e.BssType != 1 {
			continue
		}
		// Windows keeps networks for a while after they vanish. Drop stale ones when the stamp is usable.
		if e.HostStamp < now && now-e.HostStamp > 45e7 && now-e.HostStamp < 864e9 {
			continue
		}
		a := AP{SSID: e.SSID.String(), BSSID: mac(e.BSSID[:]), Freq: int(e.FreqKHz / 1000), RSSI: int(e.RSSI),
			Privacy: e.Capability&0x10 != 0, Beacon: int(e.Beacon), TSF: e.Timestamp, Host: e.HostStamp / 10}
		if s, l := off+uintptr(e.IEOffset), uintptr(e.IESize); l > 0 && l < 65536 && s+l <= total {
			a.IEs = hex.EncodeToString(unsafe.Slice((*byte)(unsafe.Add(p, s)), l))
		}
		if a.IEs == "" { // SSID element is mandatory; keep the JS side on the IE path
			a.IEs = "0000"
		}
		out = append(out, a)
	}
	return out, 0
}

func currentLink(g *windows.GUID) *Link {
	p, size, r := query(g, 7) // wlan_intf_opcode_current_connection
	if r != 0 || p == nil {
		return nil
	}
	defer pFree.Call(uintptr(p))
	if uintptr(size) < unsafe.Sizeof(connAttrs{}) {
		return nil
	}
	c := (*connAttrs)(p)
	if c.State != 1 {
		return nil
	}
	l := &Link{SSID: c.SSID.String(), BSSID: mac(c.BSSID[:])}
	if ip, gw := addresses(g); ip != nil {
		l.IP = ip.String()
		if gw != nil {
			l.GW = gw.String()
			l.GWMac = arp(gw)
		}
	}
	return l
}

func addresses(g *windows.GUID) (ip, gw net.IP) {
	size := uint32(16384)
	for try := 0; try < 4; try++ {
		buf := make([]byte, size)
		a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, 0x80, 0, a, &size) // include gateways
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil, nil
		}
		for ; a != nil; a = a.Next {
			if !strings.EqualFold(windows.BytePtrToString(a.AdapterName), g.String()) {
				continue
			}
			if a.FirstUnicastAddress != nil {
				ip = a.FirstUnicastAddress.Address.IP().To4()
			}
			if a.FirstGatewayAddress != nil {
				gw = a.FirstGatewayAddress.Address.IP().To4()
			}
			return
		}
		return nil, nil
	}
	return nil, nil
}

func arp(ip net.IP) string {
	v := ip.To4()
	if v == nil {
		return ""
	}
	var m [8]byte
	l := uint32(6)
	r, _, _ := pSendARP.Call(uintptr(*(*uint32)(unsafe.Pointer(&v[0]))), 0, uintptr(unsafe.Pointer(&m[0])), uintptr(unsafe.Pointer(&l)))
	if r != 0 || l != 6 {
		return ""
	}
	return mac(m[:6])
}

type ipNetRow struct {
	Index, PhysLen uint32
	Phys           [8]byte
	Addr, Type     uint32
}

// arpTwins lists other local addresses that answer with the router's hardware address.
func arpTwins(gw net.IP, gwMac string) []string {
	size := uint32(0)
	pGetIPNet.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size < 4 {
		return nil
	}
	size += 1024
	buf := make([]uint32, size/4+1)
	if r, _, _ := pGetIPNet.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0); r != 0 {
		return nil
	}
	n := int(buf[0])
	if max := (len(buf)*4 - 4) / int(unsafe.Sizeof(ipNetRow{})); n > max {
		n = max
	}
	var out []string
	if n == 0 {
		return nil
	}
	for _, r := range unsafe.Slice((*ipNetRow)(unsafe.Pointer(&buf[1])), n) {
		b := (*[4]byte)(unsafe.Pointer(&r.Addr))
		ip := net.IPv4(b[0], b[1], b[2], b[3])
		if r.PhysLen == 6 && r.Type != 2 && mac(r.Phys[:6]) == gwMac && !ip.Equal(gw) {
			out = append(out, ip.String())
		}
	}
	return out
}
