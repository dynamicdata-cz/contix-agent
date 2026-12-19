package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// fakeWin is an in-memory Windows host (registry keys under HKLM, values as WinSource text).
type fakeWin struct {
	reg      map[string]map[string]string
	users    []WinUser
	policy   *WinPolicy
	services []WinService
	ports    []Port
	audit    map[string]uint32
	dirs     map[string]string
}

func (f *fakeWin) RegValue(key, name string) (string, bool) {
	k, ok := f.reg[strings.ToLower(key)]
	if !ok {
		return "", false
	}
	v, ok := k[name]
	return v, ok
}
func (f *fakeWin) RegKeyExists(key string) bool { _, ok := f.reg[strings.ToLower(key)]; return ok }
func (f *fakeWin) RegValueNames(key string) ([]string, error) {
	k, ok := f.reg[strings.ToLower(key)]
	if !ok {
		return nil, errors.New("no key")
	}
	var out []string
	for n := range k {
		out = append(out, n)
	}
	return out, nil
}
func (f *fakeWin) RegSubkeys(key string) ([]string, error) {
	pre := strings.ToLower(key) + `\`
	seen := map[string]bool{}
	var out []string
	for k := range f.reg {
		if rest, ok := strings.CutPrefix(k, pre); ok {
			first, _, _ := strings.Cut(rest, `\`)
			if !seen[first] {
				seen[first] = true
				out = append(out, first)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no key")
	}
	return out, nil
}
func (f *fakeWin) Hostname() string                    { return "WIN-SRV01" }
func (f *fakeWin) UptimeSeconds() int64                { return 7200 }
func (f *fakeWin) IPs() []string                       { return []string{"192.0.2.10"} }
func (f *fakeWin) MACs() []string                      { return []string{"00:15:5d:01:02:03"} }
func (f *fakeWin) Users() ([]WinUser, error)           { return f.users, nil }
func (f *fakeWin) PasswordPolicy() (*WinPolicy, error) { return f.policy, nil }
func (f *fakeWin) Services() ([]WinService, error)     { return f.services, nil }
func (f *fakeWin) Listeners() ([]Port, error)          { return f.ports, nil }
func (f *fakeWin) Dir(n string) string                 { return f.dirs[n] }
func (f *fakeWin) AuditPolicy(g []string) (map[string]uint32, error) {
	if f.audit == nil {
		return nil, errors.New("access denied")
	}
	return f.audit, nil
}

func (f *fakeWin) set(key, name, v string) {
	if f.reg == nil {
		f.reg = map[string]map[string]string{}
	}
	k := strings.ToLower(key)
	if f.reg[k] == nil {
		f.reg[k] = map[string]string{}
	}
	if name != "" {
		f.reg[k][name] = v
	}
}

func utf16File(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := []byte{0xFF, 0xFE}
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

const sampleTask = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><CalendarTrigger><Enabled>true</Enabled></CalendarTrigger><BootTrigger/></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>"C:\Program Files\Backup\backup.exe"</Command><Arguments>--password=secret</Arguments></Exec></Actions>
</Task>`

func newFakeWin(t *testing.T) *fakeWin {
	tasks := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(tasks, "Microsoft", "Windows"), 0o755))
	must(os.WriteFile(filepath.Join(tasks, "Microsoft", "Windows", "Noise"), utf16File(sampleTask), 0o644))
	must(os.MkdirAll(filepath.Join(tasks, "Vendor"), 0o755))
	must(os.WriteFile(filepath.Join(tasks, "Vendor", "Nightly backup"), utf16File(sampleTask), 0o644))
	must(os.WriteFile(filepath.Join(tasks, "Broken"), []byte("<not xml"), 0o644))
	pd := t.TempDir()
	must(os.MkdirAll(filepath.Join(pd, "ssh"), 0o755))
	must(os.WriteFile(filepath.Join(pd, "ssh", "administrators_authorized_keys"),
		[]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@example\r\n"), 0o644))
	w := &fakeWin{
		users: []WinUser{
			{Name: "Administrator", RID: 500, Flags: ufAccountDisable},
			{Name: "Guest", RID: 501, Flags: ufAccountDisable | ufPasswdNotReqd},
			{Name: "spravce", RID: 1001, Admin: true},
			{Name: "svc_backup", RID: 1002, Flags: ufPasswdNotReqd | ufDontExpirePasswd},
		},
		policy:   &WinPolicy{MinLen: 14, MaxAge: 60 * 86400, MinAge: 86400, History: 24, LockThreshold: 5, LockDuration: 15 * 60, LockWindow: timeqForever},
		services: []WinService{{Name: "WinDefend", State: 4}, {Name: "Spooler", State: 1}, {Name: "sshd", State: 4}},
		ports: []Port{{Proto: "tcp", Address: "0.0.0.0", Port: 3389, Process: "svchost.exe"}, {Proto: "tcp", Address: "0.0.0.0", Port: 49664, Process: "lsass.exe"},
			{Proto: "udp", Address: "0.0.0.0", Port: 53, Process: "dns.exe"}, {Proto: "udp6", Address: "::", Port: 60474, Process: "dns.exe"}},
		audit: map[string]uint32{"0cce9215-69ae-11d9-bed3-505054503030": 3, "0cce922b-69ae-11d9-bed3-505054503030": 0},
		dirs:  map[string]string{"tasks": tasks, "programdata": pd},
	}
	w.set(regCurrentVersion, "ProductName", "Windows 10 Pro")
	w.set(regCurrentVersion, "DisplayVersion", "23H2")
	w.set(regCurrentVersion, "CurrentBuildNumber", "22631")
	w.set(regCurrentVersion, "UBR", "4602")
	w.set(`SOFTWARE\Microsoft\Cryptography`, "MachineGuid", "6F1B2C3D-0000-4000-8000-ABCDEF012345")
	w.set(regServices+`\WinDefend`, "Start", "2")
	w.set(regServices+`\Spooler`, "Start", "4")
	w.set(regServices+`\sshd`, "Start", "2")
	w.set(regServices+`\sshd`, "DelayedAutostart", "1")
	un := `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	w.set(un+`\{7-Zip}`, "DisplayName", "7-Zip 23.01 (x64)")
	w.set(un+`\{7-Zip}`, "DisplayVersion", "23.01")
	w.set(un+`\Component`, "DisplayName", "Hidden runtime")
	w.set(un+`\Component`, "SystemComponent", "1")
	w.set(un+`\KB5034441`, "DisplayName", "Security Update")
	w.set(un+`\KB5034441`, "ParentKeyName", "Office")
	w.set(un+`\NoName`, "DisplayVersion", "1.0")
	w.set(`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{Reader}`, "DisplayName", "Adobe Acrobat Reader")
	w.set(`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{Reader}`, "DisplayVersion", "24.1")
	// firewall: public profile disabled locally, domain profile set by policy
	w.set(regFirewallLocal+`\DomainProfile`, "EnableFirewall", "0")
	w.set(regFirewallPolicy+`\DomainProfile`, "EnableFirewall", "1")
	w.set(regFirewallLocal+`\StandardProfile`, "EnableFirewall", "1")
	w.set(regFirewallLocal+`\PublicProfile`, "EnableFirewall", "0")
	w.set(regFirewallLocal+`\FirewallRules`, "RDP-In", "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|")
	w.set(regFirewallLocal+`\FirewallRules`, "Old", "v2.30|Action=Allow|Active=FALSE|Dir=In|")
	w.set(`SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL", "1")
	w.set(`SYSTEM\CurrentControlSet\Control\Lsa`, "LmCompatibilityLevel", "5")
	w.set(regDefender+`\Signature Updates`, "SignaturesLastUpdated", "00e0b6c8f63bdb01")
	w.set(regDefender+`\Exclusions\Paths`, `C:\Temp`, "0")
	w.set(regDefenderPolicy+`\Exclusions\Processes`, "app.exe", "0")
	w.set(regWUPolicy, "NoAutoUpdate", "0")
	w.set(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`, "", "")
	w.set(`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-1001`, "ProfileImagePath", filepath.Join(pd, "Users", "spravce"))
	return w
}

func TestWindowsCollect(t *testing.T) {
	w := newFakeWin(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	c := &Collector{Win: w, Now: func() time.Time { return now }}
	s := c.Collect(context.Background(), append(AllModules, "bogus"))

	if s.Host.OS != "Windows 11 Pro 23H2" || s.Host.Kernel != "10.0.22631.4602" || s.Host.HostID != "6f1b2c3d-0000-4000-8000-abcdef012345" || s.Host.Hostname != "WIN-SRV01" {
		t.Fatalf("host: %+v", s.Host)
	}
	if s.Errors["bogus"] == "" || len(s.Errors) != 1 {
		t.Fatalf("errors: %v", s.Errors)
	}
	for _, m := range []string{ModContainers, ModImages, ModEngine, ModSSHD} {
		if got, ok := s.Modules[m]; !ok || len(got) != 0 {
			t.Fatalf("%s should be an empty module on Windows: %v", m, got)
		}
	}
	if sv := item[Service](t, s, ModServices, "WinDefend"); sv.Active != "active" || sv.Sub != "running" || sv.Enabled != "enabled" {
		t.Fatalf("WinDefend: %+v", sv)
	}
	if sv := item[Service](t, s, ModServices, "Spooler"); sv.Active != "inactive" || sv.Enabled != "disabled" {
		t.Fatalf("Spooler: %+v", sv)
	}
	if sv := item[Service](t, s, ModServices, "sshd"); sv.Enabled != "enabled-delayed" {
		t.Fatalf("sshd: %+v", sv)
	}
	if got := keysOf(s.Modules[ModPorts]); len(got) != 3 {
		t.Fatalf("ports (dynamic-range UDP skipped, TCP kept): %v", got)
	}
	if len(s.Modules[ModPackages]) != 2 {
		t.Fatalf("packages (no system components, updates or nameless): %v", keysOf(s.Modules[ModPackages]))
	}
	if p := item[Package](t, s, ModPackages, "Adobe Acrobat Reader/x86"); p.Version != "24.1" {
		t.Fatalf("reader: %+v", p)
	}
	if a := item[Account](t, s, ModAccounts, "spravce"); !a.Admin || !a.Login || a.UID != 1001 || *a.Locked {
		t.Fatalf("spravce: %+v", a)
	}
	if a := item[Account](t, s, ModAccounts, "Administrator"); a.Login || !*a.Locked {
		t.Fatalf("disabled Administrator: %+v", a)
	}
	if a := item[Account](t, s, ModAccounts, "svc_backup"); !a.NoPassword {
		t.Fatalf("svc_backup: %+v", a)
	}
	fw := item[Firewall](t, s, ModFirewall, "firewall")
	if fw.Tool != "windows" || fw.InputPolicy != "accept" || fw.RuleCount != 1 || len(fw.RulesHash) != 64 {
		t.Fatalf("firewall: %+v", fw)
	}
	if len(s.Modules[ModScheduled]) != 1 {
		t.Fatalf("scheduled (Microsoft tasks skipped, broken XML ignored): %v", keysOf(s.Modules[ModScheduled]))
	}
	task := item[Scheduled](t, s, ModScheduled, `task:\Vendor\Nightly backup`)
	if task.Program != `C:\Program Files\Backup\backup.exe` || task.User != "S-1-5-18" || task.Schedule != "Calendar,Boot" || task.State != "enabled" || task.LineHash == "" {
		t.Fatalf("task: %+v", task)
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "secret") {
		t.Fatal("task arguments leaked")
	}
	if k := item[SSHKey](t, s, ModSSHKeys, "administrators/SHA256:"+strings.Split(string(s.Modules[ModSSHKeys][firstKey(s.Modules[ModSSHKeys])]), "SHA256:")[1][:43]); k.Comment != "admin@example" {
		t.Fatalf("ssh key: %+v", k)
	}
	sys := item[SystemState](t, s, ModSystem, "system")
	if sys.RebootRequired == nil || !*sys.RebootRequired || sys.AutoUpdates == nil || !*sys.AutoUpdates || sys.UpdatesPending != nil || sys.BootedAt != "2026-12-14T10:00:00Z" {
		t.Fatalf("system: %+v", sys)
	}
	f := func(k string) string {
		t.Helper()
		v, ok := s.Modules[ModHardening][k]
		if !ok {
			return "<absent>"
		}
		var x Fact
		_ = json.Unmarshal(v, &x)
		return x.V
	}
	want := map[string]string{
		"os.family": "windows", "lsa.run_as_ppl": "1", "lsa.lm_compat": "5", "smb.server.smb1": "-",
		"fw.domain.enabled": "1", "fw.public.enabled": "0", "fw.private.inbound": "block",
		"pw.min_len": "14", "pw.max_age_days": "60", "pw.history": "24", "lockout.threshold": "5", "lockout.duration_min": "15", "lockout.window_min": "forever",
		"account.admin.enabled": "no", "account.guest.enabled": "no", "account.admins_enabled": "1", "account.no_password_required": "svc_backup",
		"svc.windefend": "running", "svc.spooler": "stopped",
		"audit.logon": "success,failure", "audit.process_creation": "none", "audit.credential_validation": "<absent>",
		"defender.exclusions": "2", "defender.signature_updated": "2024-11-21T09:21:45Z", "reboot.pending": "yes",
	}
	for k, v := range want {
		if got := f(k); got != v {
			t.Errorf("fact %s = %q, want %q", k, got, v)
		}
	}
}

func firstKey(m map[string]json.RawMessage) string {
	for k := range m {
		return k
	}
	return ""
}

func TestWindowsDomainControllerAccounts(t *testing.T) {
	w := newFakeWin(t)
	w.set(`SYSTEM\CurrentControlSet\Control\ProductOptions`, "ProductType", "LanmanNT")
	w.users = append(w.users, WinUser{Name: "krbtgt", RID: 502, Flags: ufAccountDisable}, WinUser{Name: "jan.novak", RID: 1115})
	s := (&Collector{Win: w}).Collect(context.Background(), []string{ModAccounts, ModHardening})
	got := keysOf(s.Modules[ModAccounts])
	if len(got) != 4 || s.Modules[ModAccounts]["jan.novak"] != nil || s.Modules[ModAccounts]["svc_backup"] != nil {
		t.Fatalf("DC accounts (built-in and admins only): %v", got)
	}
	var role Fact
	_ = json.Unmarshal(s.Modules[ModHardening]["os.role"], &role)
	if role.V != "domain_controller" {
		t.Fatalf("role: %+v", role)
	}
	// facts still see all accounts
	var np Fact
	_ = json.Unmarshal(s.Modules[ModHardening]["account.no_password_required"], &np)
	if np.V != "svc_backup" {
		t.Fatalf("no password: %+v", np)
	}
}

func TestWindowsAuditPolicyUnavailable(t *testing.T) {
	w := newFakeWin(t)
	w.audit = nil
	w.policy = nil
	s := (&Collector{Win: w}).Collect(context.Background(), []string{ModHardening})
	for k := range s.Modules[ModHardening] {
		if strings.HasPrefix(k, "audit.") || strings.HasPrefix(k, "pw.") {
			t.Fatalf("unreadable policy must not be reported as a value: %s", k)
		}
	}
	if s.Errors != nil {
		t.Fatalf("errors: %v", s.Errors)
	}
}

// Enrollment needs a stable identity: on Windows the MachineGuid (found in the lab – enroll looked for /etc/machine-id).
func TestWindowsHostIdentity(t *testing.T) {
	c := &Collector{Win: newFakeWin(t)}
	if h := c.HostInfo(); h.HostID != "6f1b2c3d-0000-4000-8000-abcdef012345" || h.Hostname != "WIN-SRV01" {
		t.Fatalf("host: %+v", h)
	}
}

func TestWindowsNoProgramsRun(t *testing.T) {
	ran := false
	c := &Collector{Win: newFakeWin(t), Exec: func(context.Context, string, ...string) ([]byte, error) { ran = true; return nil, nil }}
	c.Collect(context.Background(), AllModules)
	if ran {
		t.Fatal("the Windows collector ran a program")
	}
}

func TestParseIPTable(t *testing.T) {
	le := binary.LittleEndian
	// TCP IPv4: one listener 0.0.0.0:3389 (pid 900), one established row that must be skipped
	b := le.AppendUint32(nil, 2)
	row := func(state uint32, ip [4]byte, port uint16, pid uint32) {
		b = le.AppendUint32(b, state)
		b = append(b, ip[:]...)
		b = le.AppendUint32(b, uint32(port>>8|port<<8))
		b = append(b, 0, 0, 0, 0)
		b = le.AppendUint32(b, 0)
		b = le.AppendUint32(b, pid)
	}
	row(2, [4]byte{0, 0, 0, 0}, 3389, 900)
	row(5, [4]byte{192, 0, 2, 1}, 50000, 901)
	rows := parseIPTable(b, true, false)
	if len(rows) != 1 || rows[0].Port != 3389 || rows[0].PID != 900 {
		t.Fatalf("tcp4: %+v", rows)
	}
	// UDP IPv6: [::1]:53 pid 7
	u := le.AppendUint32(nil, 1)
	ip6 := make([]byte, 16)
	ip6[15] = 1
	u = append(u, ip6...)
	u = le.AppendUint32(u, 0)
	u = le.AppendUint32(u, uint32(uint16(53)>>8|uint16(53)<<8))
	u = le.AppendUint32(u, 7)
	r6 := parseIPTable(u, false, true)
	if len(r6) != 1 || r6[0].Port != 53 || r6[0].PID != 7 || r6[0].IP[15] != 1 {
		t.Fatalf("udp6: %+v", r6)
	}
	// truncated buffer: no panic, no rows beyond the data
	if got := parseIPTable(b[:30], true, false); len(got) != 1 {
		t.Fatalf("truncated: %+v", got)
	}
}

func TestGUIDAndAuditPolicy(t *testing.T) {
	const g = "0cce923f-69ae-11d9-bed3-505054503030"
	gb, ok := guidBytes("{" + strings.ToUpper(g) + "}")
	if !ok || gb[0] != 0x3f || gb[3] != 0x0c || guidString(gb[:]) != g {
		t.Fatalf("guid: % x %v", gb, ok)
	}
	rec := append(gb[:], 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(rec[16:], 2)
	rec = append(rec, make([]byte, 16)...)
	if m := parseAuditPolicy(rec, 1); m[g] != 2 || auditFlags(m[g]) != "failure" || auditFlags(0) != "none" || auditFlags(3) != "success,failure" {
		t.Fatalf("audit: %v", m)
	}
	if _, ok := guidBytes("nonsense"); ok {
		t.Fatal("bad guid accepted")
	}
}

func TestTaskXMLVariants(t *testing.T) {
	// UTF-8 with BOM, disabled, group principal, COM handler only
	b := []byte("\xEF\xBB\xBF" + strings.Replace(strings.Replace(sampleTask, "<Enabled>true</Enabled></CalendarTrigger>", "</CalendarTrigger>", 1), "<Settings><Enabled>true</Enabled>", "<Settings><Enabled>false</Enabled>", 1))
	tk, err := decodeTaskXML(b)
	if err != nil {
		t.Fatal(err)
	}
	it, ok := taskItem(`\X`, tk)
	if !ok || it.State != "disabled" {
		t.Fatalf("task: %+v", it)
	}
	com, _ := decodeTaskXML([]byte(`<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><ComHandler><ClassId>{x}</ClassId></ComHandler></Actions></Task>`))
	if _, ok := taskItem(`\Y`, com); ok {
		t.Fatal("COM handler task reported as a program")
	}
}

func TestWinOSNameAndFiletime(t *testing.T) {
	if got := winOSName("Windows Server 2022 Standard", "21H2", 20348); got != "Windows Server 2022 Standard 21H2" {
		t.Fatal(got)
	}
	if got := winOSName("Windows 10 Enterprise", "", 19045); got != "Windows 10 Enterprise" {
		t.Fatal(got)
	}
	if _, ok := filetimeHex("00"); ok {
		t.Fatal("short filetime accepted")
	}
	if winBase(`C:\Users\jan.novak\`) != "jan.novak" {
		t.Fatal("winBase")
	}
}
