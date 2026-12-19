//go:build windows

package agent

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// DefaultStateDir is the agent state directory on Windows (ACL: SYSTEM and Administrators only, set by install-agent.ps1).
var DefaultStateDir = filepath.Join(programData(), "contix-agent")

// ServiceHint tells the administrator how to start the agent after enrollment (install-agent.ps1 does it).
const ServiceHint = "Start-Service contix-agent"

// newPlatformCollector: on Windows only system APIs are used – Exec stays nil, so no program can ever run.
func newPlatformCollector() *Collector { return &Collector{Win: winAPI{}} }

func programData() string {
	if v := os.Getenv("ProgramData"); v != "" {
		return v
	}
	return `C:\ProgramData`
}

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	netapi32 = syscall.NewLazyDLL("netapi32.dll")
	iphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procRegEnumValueW           = advapi32.NewProc("RegEnumValueW")
	procOpenSCManagerW          = advapi32.NewProc("OpenSCManagerW")
	procEnumServicesStatusExW   = advapi32.NewProc("EnumServicesStatusExW")
	procCloseServiceHandle      = advapi32.NewProc("CloseServiceHandle")
	procAuditQuerySystemPolicy  = advapi32.NewProc("AuditQuerySystemPolicy")
	procAuditFree               = advapi32.NewProc("AuditFree")
	procLookupPrivilegeValueW   = advapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTokenPrivileges   = advapi32.NewProc("AdjustTokenPrivileges")
	procNetUserEnum             = netapi32.NewProc("NetUserEnum")
	procNetUserModalsGet        = netapi32.NewProc("NetUserModalsGet")
	procNetApiBufferFree        = netapi32.NewProc("NetApiBufferFree")
	procGetExtendedTcpTable     = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable     = iphlpapi.NewProc("GetExtendedUdpTable")
	procGetTickCount64          = kernel32.NewProc("GetTickCount64")
	enableSecurityPrivilegeOnce sync.Once
)

const (
	keyWow6464Key     = 0x0100
	errorMoreData     = 234
	errorNoMoreItems  = 259
	errorInsufficient = 122
)

// winAPI implements WinSource with read-only system calls.
type winAPI struct{}

/* ---------------- registry ---------------- */

func openKey(key string) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, p, 0, syscall.KEY_READ|keyWow6464Key, &h); err != nil {
		return 0, err
	}
	return h, nil
}

func (winAPI) RegKeyExists(key string) bool {
	h, err := openKey(key)
	if err != nil {
		return false
	}
	syscall.RegCloseKey(h)
	return true
}

func (winAPI) RegValue(key, name string) (string, bool) {
	h, err := openKey(key)
	if err != nil {
		return "", false
	}
	defer syscall.RegCloseKey(h)
	np, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false
	}
	var typ, n uint32
	if err := syscall.RegQueryValueEx(h, np, nil, &typ, nil, &n); err != nil {
		return "", false
	}
	if n == 0 {
		return "", true
	}
	buf := make([]byte, n)
	if err := syscall.RegQueryValueEx(h, np, nil, &typ, &buf[0], &n); err != nil {
		return "", false
	}
	buf = buf[:n]
	return regText(typ, buf), true
}

func utf16Bytes(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return syscall.UTF16ToString(u)
}

func regText(typ uint32, b []byte) string {
	switch typ {
	case syscall.REG_DWORD:
		if len(b) >= 4 {
			return strconv.FormatUint(uint64(uint32(b[0])|uint32(b[1])<<8|uint32(b[2])<<16|uint32(b[3])<<24), 10)
		}
	case syscall.REG_QWORD:
		if len(b) >= 8 {
			var v uint64
			for i := 7; i >= 0; i-- {
				v = v<<8 | uint64(b[i])
			}
			return strconv.FormatUint(v, 10)
		}
	case syscall.REG_SZ, syscall.REG_EXPAND_SZ:
		return utf16Bytes(b)
	case syscall.REG_MULTI_SZ:
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		var parts []string
		start := 0
		for i, c := range u {
			if c == 0 {
				if i > start {
					parts = append(parts, syscall.UTF16ToString(u[start:i]))
				}
				start = i + 1
			}
		}
		return strings.Join(parts, "|")
	}
	return hex.EncodeToString(b)
}

func (winAPI) RegSubkeys(key string) ([]string, error) {
	h, err := openKey(key)
	if err != nil {
		return nil, err
	}
	defer syscall.RegCloseKey(h)
	var out []string
	buf := make([]uint16, 256)
	for i := uint32(0); i < 100000; i++ {
		n := uint32(len(buf))
		err := syscall.RegEnumKeyEx(h, i, &buf[0], &n, nil, nil, nil, nil)
		if err == syscall.Errno(errorNoMoreItems) {
			break
		}
		if err != nil {
			return out, err
		}
		out = append(out, syscall.UTF16ToString(buf[:n]))
	}
	return out, nil
}

func (winAPI) RegValueNames(key string) ([]string, error) {
	h, err := openKey(key)
	if err != nil {
		return nil, err
	}
	defer syscall.RegCloseKey(h)
	var out []string
	buf := make([]uint16, 16384) // maximum value name length
	for i := uint32(0); i < 100000; i++ {
		n := uint32(len(buf))
		r, _, _ := procRegEnumValueW.Call(uintptr(h), uintptr(i), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0, 0, 0)
		if r == errorNoMoreItems {
			break
		}
		if r != 0 {
			return out, syscall.Errno(r)
		}
		out = append(out, syscall.UTF16ToString(buf[:n]))
	}
	return out, nil
}

/* ---------------- host ---------------- */

func (winAPI) Hostname() string {
	h, _ := os.Hostname()
	return h
}

func (winAPI) UptimeSeconds() int64 {
	if procGetTickCount64.Find() != nil {
		return 0
	}
	r, _, _ := procGetTickCount64.Call()
	return int64(r / 1000)
}

func (winAPI) IPs() []string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
			out = append(out, ipn.IP.String())
		}
	}
	return out
}

// MACs: interfaces that are up with a 6-byte hardware address (Ethernet, Wi-Fi); the loopback and
// tunnel pseudo-interfaces have none. Hyper-V virtual switches are kept – CONTIX ignores locally administered addresses.
func (winAPI) MACs() []string {
	ifs, _ := net.Interfaces()
	var up []net.Interface
	for _, i := range ifs {
		if i.Flags&net.FlagUp != 0 {
			up = append(up, i)
		}
	}
	return physicalMACs(up, nil)
}

func (winAPI) Dir(name string) string {
	switch name {
	case "tasks":
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return filepath.Join(root, "System32", "Tasks")
	case "programdata":
		return programData()
	}
	return ""
}

/* ---------------- accounts and policy (netapi32) ---------------- */

type userInfo1 struct {
	Name, Password *uint16
	PasswordAge    uint32
	Priv           uint32
	HomeDir        *uint16
	Comment        *uint16
	Flags          uint32
	ScriptPath     *uint16
}

type userInfo20 struct {
	Name, FullName, Comment *uint16
	Flags                   uint32
	UserID                  uint32
}

const (
	filterNormalAccount = 2
	maxPreferredLength  = 0xFFFFFFFF
	userPrivAdmin       = 2
)

// netUserEnum calls NetUserEnum for one level and passes every entry to fn.
func netUserEnum(level uint32, size uintptr, fn func(p unsafe.Pointer)) error {
	var resume uint32
	for {
		var buf unsafe.Pointer
		var read, total uint32
		r, _, _ := procNetUserEnum.Call(0, uintptr(level), filterNormalAccount, uintptr(unsafe.Pointer(&buf)), maxPreferredLength,
			uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if r != 0 && r != errorMoreData {
			return fmt.Errorf("NetUserEnum: %w", syscall.Errno(r))
		}
		for i := uint32(0); i < read; i++ {
			fn(unsafe.Add(buf, uintptr(i)*size))
		}
		if buf != nil {
			procNetApiBufferFree.Call(uintptr(buf))
		}
		if r != errorMoreData {
			return nil
		}
	}
}

func ptrString(p *uint16) string {
	if p == nil {
		return ""
	}
	n := 0
	for ptr := unsafe.Pointer(p); *(*uint16)(ptr) != 0 && n < 4096; n++ {
		ptr = unsafe.Add(ptr, 2)
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}

func (winAPI) Users() ([]WinUser, error) {
	byName := map[string]*WinUser{}
	var order []string
	if err := netUserEnum(20, unsafe.Sizeof(userInfo20{}), func(p unsafe.Pointer) {
		u := (*userInfo20)(p)
		n := ptrString(u.Name)
		byName[n] = &WinUser{Name: n, RID: u.UserID, Flags: u.Flags}
		order = append(order, n)
	}); err != nil {
		return nil, err
	}
	if err := netUserEnum(1, unsafe.Sizeof(userInfo1{}), func(p unsafe.Pointer) {
		u := (*userInfo1)(p)
		if w := byName[ptrString(u.Name)]; w != nil {
			w.Admin = u.Priv == userPrivAdmin
		}
	}); err != nil {
		return nil, err
	}
	out := make([]WinUser, 0, len(order))
	for _, n := range order {
		out = append(out, *byName[n])
	}
	return out, nil
}

type userModals0 struct{ MinLen, MaxAge, MinAge, ForceLogoff, History uint32 }
type userModals3 struct{ Duration, Window, Threshold uint32 }

func (winAPI) PasswordPolicy() (*WinPolicy, error) {
	get := func(level uint32, fn func(p unsafe.Pointer)) error {
		var buf unsafe.Pointer
		r, _, _ := procNetUserModalsGet.Call(0, uintptr(level), uintptr(unsafe.Pointer(&buf)))
		if r != 0 || buf == nil {
			return fmt.Errorf("NetUserModalsGet(%d): %w", level, syscall.Errno(r))
		}
		defer procNetApiBufferFree.Call(uintptr(buf))
		fn(buf)
		return nil
	}
	p := &WinPolicy{}
	if err := get(0, func(ptr unsafe.Pointer) {
		m := (*userModals0)(ptr)
		p.MinLen, p.MaxAge, p.MinAge, p.History = m.MinLen, m.MaxAge, m.MinAge, m.History
	}); err != nil {
		return nil, err
	}
	if err := get(3, func(ptr unsafe.Pointer) {
		m := (*userModals3)(ptr)
		p.LockDuration, p.LockWindow, p.LockThreshold = m.Duration, m.Window, m.Threshold
	}); err != nil {
		return nil, err
	}
	return p, nil
}

/* ---------------- services ---------------- */

type enumServiceStatusProcess struct {
	ServiceName, DisplayName *uint16
	ServiceType              uint32
	CurrentState             uint32
	ControlsAccepted         uint32
	Win32ExitCode            uint32
	ServiceSpecificExitCode  uint32
	CheckPoint               uint32
	WaitHint                 uint32
	ProcessID                uint32
	ServiceFlags             uint32
}

const (
	scManagerEnumerateService = 0x0004
	serviceWin32              = 0x30
	serviceStateAll           = 3
)

func (winAPI) Services() ([]WinService, error) {
	h, _, e := procOpenSCManagerW.Call(0, 0, scManagerEnumerateService)
	if h == 0 {
		return nil, fmt.Errorf("OpenSCManager: %w", e)
	}
	defer procCloseServiceHandle.Call(h)
	var out []WinService
	var resume uint32
	buf := make([]byte, 64*1024)
	for {
		var needed, count uint32
		r, _, e := procEnumServicesStatusExW.Call(h, 0, serviceWin32, serviceStateAll, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
			uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&resume)), 0)
		more := r == 0 && e == syscall.Errno(errorMoreData)
		if r == 0 && !more {
			return nil, fmt.Errorf("EnumServicesStatusEx: %w", e)
		}
		size := unsafe.Sizeof(enumServiceStatusProcess{})
		for i := uint32(0); i < count; i++ {
			s := (*enumServiceStatusProcess)(unsafe.Pointer(&buf[uintptr(i)*size]))
			out = append(out, WinService{Name: ptrString(s.ServiceName), State: s.CurrentState})
		}
		if !more {
			break
		}
		if count == 0 && int(needed) > len(buf) {
			buf = make([]byte, needed)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

/* ---------------- listening sockets ---------------- */

const (
	afInet                 = 2
	afInet6                = 23
	tcpTableOwnerPIDListen = 3
	udpTableOwnerPID       = 1
)

func ipTable(proc *syscall.LazyProc, af, class uint32) ([]byte, error) {
	size := uint32(16 * 1024)
	for i := 0; i < 5; i++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(class), 0)
		if r == 0 {
			return buf[:size], nil
		}
		if r != errorInsufficient {
			return nil, syscall.Errno(r)
		}
	}
	return nil, errors.New("socket table keeps growing")
}

// processNames maps PID → executable name (Toolhelp snapshot).
func processNames() map[uint32]string {
	out := map[uint32]string{}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer syscall.CloseHandle(snap)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		out[e.ProcessID] = syscall.UTF16ToString(e.ExeFile[:])
	}
	return out
}

func (winAPI) Listeners() ([]Port, error) {
	names := processNames()
	var out []Port
	var firstErr error
	for _, t := range []struct {
		proc  *syscall.LazyProc
		af    uint32
		class uint32
		tcp   bool
	}{
		{procGetExtendedTcpTable, afInet, tcpTableOwnerPIDListen, true},
		{procGetExtendedTcpTable, afInet6, tcpTableOwnerPIDListen, true},
		{procGetExtendedUdpTable, afInet, udpTableOwnerPID, false},
		{procGetExtendedUdpTable, afInet6, udpTableOwnerPID, false},
	} {
		b, err := ipTable(t.proc, t.af, t.class)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		proto := "udp"
		if t.tcp {
			proto = "tcp"
		}
		if t.af == afInet6 {
			proto += "6"
		}
		for _, r := range parseIPTable(b, t.tcp, t.af == afInet6) {
			out = append(out, Port{Proto: proto, Address: net.IP(r.IP).String(), Port: r.Port, Process: names[r.PID]})
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

/* ---------------- audit policy ---------------- */

type luid struct{ Low, High uint32 }
type tokenPrivileges struct {
	Count uint32
	Luid  luid
	Attr  uint32
}

// enableSecurityPrivilege enables SeSecurityPrivilege (held by LocalSystem) so the audit policy can be read.
func enableSecurityPrivilege() {
	var tok syscall.Token
	if err := syscall.OpenProcessToken(syscall.Handle(^uintptr(0)), syscall.TOKEN_ADJUST_PRIVILEGES|syscall.TOKEN_QUERY, &tok); err != nil {
		return
	}
	defer tok.Close()
	name, _ := syscall.UTF16PtrFromString("SeSecurityPrivilege")
	var l luid
	if r, _, _ := procLookupPrivilegeValueW.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&l))); r == 0 {
		return
	}
	tp := tokenPrivileges{Count: 1, Luid: l, Attr: 2} // SE_PRIVILEGE_ENABLED
	procAdjustTokenPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
}

func (winAPI) AuditPolicy(guids []string) (map[string]uint32, error) {
	enableSecurityPrivilegeOnce.Do(enableSecurityPrivilege)
	if len(guids) == 0 {
		return map[string]uint32{}, nil
	}
	in := make([]byte, 16*len(guids))
	for i, g := range guids {
		b, ok := guidBytes(g)
		if !ok {
			return nil, fmt.Errorf("bad GUID %s", g)
		}
		copy(in[16*i:], b[:])
	}
	var out unsafe.Pointer
	r, _, e := procAuditQuerySystemPolicy.Call(uintptr(unsafe.Pointer(&in[0])), uintptr(len(guids)), uintptr(unsafe.Pointer(&out)))
	if r&0xFF == 0 || out == nil {
		return nil, fmt.Errorf("AuditQuerySystemPolicy: %w", e)
	}
	defer procAuditFree.Call(uintptr(out))
	raw := unsafe.Slice((*byte)(out), auditInfoSize*len(guids))
	return parseAuditPolicy(append([]byte(nil), raw...), len(guids)), nil
}
