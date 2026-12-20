package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

/* ---------------- Windows (CONTIX ADR-182 phase B) ----------------
 * The Windows agent reads state only through system APIs and the registry – no PowerShell, no external
 * programs, nothing received from the network. This file maps raw Windows state to the same modules as on
 * Linux; the system calls live in win_windows.go behind WinSource, so the mapping is tested on any OS.
 * Facts are raw values (registry values, policy numbers); CONTIX evaluates them (hardening.ts, os = windows).
 */

// WinSource reads raw Windows state. All registry keys are under HKLM (64-bit view).
type WinSource interface {
	// RegValue returns a value as text: DWORD/QWORD decimal, strings as is, MULTI_SZ joined by "|",
	// binary as hex. ok = false when the key or value does not exist.
	RegValue(key, name string) (string, bool)
	RegValueNames(key string) ([]string, error)
	RegSubkeys(key string) ([]string, error)
	RegKeyExists(key string) bool
	Hostname() string
	UptimeSeconds() int64
	IPs() []string
	MACs() []string
	Users() ([]WinUser, error)
	PasswordPolicy() (*WinPolicy, error)
	Services() ([]WinService, error)
	Listeners() ([]Port, error)
	// AuditPolicy returns POLICY_AUDIT_EVENT_* flags per subcategory GUID (lower case, no braces).
	AuditPolicy(guids []string) (map[string]uint32, error)
	// Dir returns a system directory: "tasks" (C:\Windows\System32\Tasks), "programdata".
	Dir(name string) string
}

// WinUser is a local account (NetUserEnum); no password data is ever read.
type WinUser struct {
	Name  string
	RID   uint32
	Flags uint32
	Admin bool
}

// User account flags (lmaccess.h).
const (
	ufAccountDisable   = 0x0002
	ufLockout          = 0x0010
	ufPasswdNotReqd    = 0x0020
	ufDontExpirePasswd = 0x10000
)

// WinPolicy is the local password and lockout policy (NetUserModalsGet levels 0 and 3), seconds.
type WinPolicy struct {
	MinLen, MaxAge, MinAge, History         uint32
	LockThreshold, LockDuration, LockWindow uint32
}

// timeqForever is TIMEQ_FOREVER (no maximum password age / lockout until an admin unlocks).
const timeqForever = 0xFFFFFFFF

// WinService is one service from the service control manager.
type WinService struct {
	Name  string
	State uint32 // SERVICE_STOPPED 1 … SERVICE_RUNNING 4 … SERVICE_PAUSED 7
}

var winServiceStates = map[uint32]string{1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running", 5: "continue_pending", 6: "pause_pending", 7: "paused"}

const (
	regCurrentVersion = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	regServices       = `SYSTEM\CurrentControlSet\Services`
	regFirewallLocal  = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	regFirewallPolicy = `SOFTWARE\Policies\Microsoft\WindowsFirewall`
	regDefender       = `SOFTWARE\Microsoft\Windows Defender`
	regDefenderPolicy = `SOFTWARE\Policies\Microsoft\Windows Defender`
	regWUPolicy       = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
)

// collectWindows gathers the requested modules on Windows.
func (c *Collector) collectWindows(ctx context.Context, modules []string) *Snapshot {
	w := c.Win
	s := &Snapshot{Host: winHost(w), Modules: map[string]map[string]json.RawMessage{}, Errors: map[string]string{}}
	var users []WinUser
	var usersErr error
	usersOnce := false
	getUsers := func() ([]WinUser, error) {
		if !usersOnce {
			users, usersErr = w.Users()
			usersOnce = true
		}
		return users, usersErr
	}
	var services []WinService
	var servicesErr error
	servicesOnce := false
	getServices := func() ([]WinService, error) {
		if !servicesOnce {
			services, servicesErr = w.Services()
			servicesOnce = true
		}
		return services, servicesErr
	}
	for _, m := range modules {
		var err error
		switch m {
		case ModPorts:
			var ps []Port
			if ps, err = w.Listeners(); err == nil {
				for _, p := range ps {
					if winEphemeralUDP(p) {
						continue
					}
					s.put(ModPorts, fmt.Sprintf("%s/%s:%d", p.Proto, p.Address, p.Port), p)
				}
			}
		case ModServices:
			var svcs []WinService
			if svcs, err = getServices(); err == nil {
				for _, sv := range svcs {
					s.put(ModServices, sv.Name, winServiceItem(w, sv))
				}
			}
		case ModPackages:
			for _, p := range winPrograms(w) {
				s.put(ModPackages, p.Name+"/"+p.Arch, p)
			}
		case ModAccounts:
			var us []WinUser
			if us, err = getUsers(); err == nil {
				dc := winRole(w) == "domain_controller"
				for _, u := range us {
					// on a domain controller NetUserEnum returns the whole domain: only built-in and admin accounts
					// (domain users belong to the AD connector, not to the server inventory)
					if dc && !u.Admin && u.RID > 502 {
						continue
					}
					s.put(ModAccounts, u.Name, winAccount(u))
				}
			}
		case ModSSHKeys:
			c.winSSHKeys(w, s)
		case ModFirewall:
			fw, _ := winFirewall(w)
			s.put(ModFirewall, "firewall", fw)
		case ModScheduled:
			err = c.winScheduled(w, s)
		case ModSystem:
			s.put(ModSystem, "system", winSystem(w, c.now()))
		case ModHardening:
			us, _ := getUsers()
			svcs, _ := getServices()
			for k, v := range winFacts(w, us, svcs) {
				s.put(ModHardening, k, Fact{V: v})
			}
		case ModContainers, ModImages, ModEngine, ModSSHD, ModKVM:
			// no container engine / sshd -T / libvirt on Windows: an empty module, not an error
		default:
			err = errors.New("unknown module")
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			s.Errors[m] = err.Error()
			delete(s.Modules, m)
		} else if s.Modules[m] == nil {
			s.Modules[m] = map[string]json.RawMessage{}
		}
	}
	if len(s.Errors) == 0 {
		s.Errors = nil
	}
	return s
}

/* ---------------- host ---------------- */

// winOSName fixes ProductName on Windows 11 (still "Windows 10 …" in the registry) and adds the release.
func winOSName(product, display string, build int) string {
	if build >= 22000 && strings.HasPrefix(product, "Windows 10") {
		product = "Windows 11" + strings.TrimPrefix(product, "Windows 10")
	}
	if display != "" {
		return product + " " + display
	}
	return product
}

func winHost(w WinSource) HostInfo {
	h := HostInfo{Hostname: w.Hostname(), Uptime: w.UptimeSeconds(), IPs: w.IPs(), MACs: w.MACs()}
	if g, ok := w.RegValue(`SOFTWARE\Microsoft\Cryptography`, "MachineGuid"); ok {
		h.HostID = strings.ToLower(strings.Trim(g, "{}"))
	}
	product, _ := w.RegValue(regCurrentVersion, "ProductName")
	display, ok := w.RegValue(regCurrentVersion, "DisplayVersion")
	if !ok {
		display, _ = w.RegValue(regCurrentVersion, "ReleaseId")
	}
	buildS, _ := w.RegValue(regCurrentVersion, "CurrentBuildNumber")
	build, _ := strconv.Atoi(buildS)
	h.OS = winOSName(product, display, build)
	if buildS != "" {
		h.Kernel = "10.0." + buildS
		if ubr, ok := w.RegValue(regCurrentVersion, "UBR"); ok {
			h.Kernel += "." + ubr
		}
	}
	return h
}

// winEphemeralUDP: UDP sockets in the Windows dynamic port range are client sockets (e.g. the DNS server's
// socket pool – thousands of them), not services.
func winEphemeralUDP(p Port) bool { return strings.HasPrefix(p.Proto, "udp") && p.Port >= 49152 }

// winRole: workstation, server or domain_controller (ProductOptions\ProductType).
func winRole(w WinSource) string {
	switch v, _ := w.RegValue(`SYSTEM\CurrentControlSet\Control\ProductOptions`, "ProductType"); strings.ToLower(v) {
	case "winnt":
		return "workstation"
	case "lanmannt":
		return "domain_controller"
	case "servernt":
		return "server"
	}
	return ""
}

/* ---------------- services, programs, accounts ---------------- */

func winServiceItem(w WinSource, sv WinService) Service {
	st := winServiceStates[sv.State]
	if st == "" {
		st = "unknown"
	}
	it := Service{Name: sv.Name, Active: "inactive", Sub: st}
	if sv.State == 4 {
		it.Active = "active"
	}
	start, _ := w.RegValue(regServices+`\`+sv.Name, "Start")
	switch start {
	case "0", "1", "2":
		it.Enabled = "enabled"
		if d, _ := w.RegValue(regServices+`\`+sv.Name, "DelayedAutostart"); d == "1" && start == "2" {
			it.Enabled = "enabled-delayed"
		}
	case "3":
		it.Enabled = "manual"
	case "4":
		it.Enabled = "disabled"
	}
	return it
}

// winPrograms reads installed programs from the Uninstall keys (64- and 32-bit), without system components and updates.
func winPrograms(w WinSource) []Package {
	seen := map[string]Package{}
	for _, root := range []struct{ key, arch string }{
		{`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "x64"},
		{`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "x86"},
	} {
		subs, err := w.RegSubkeys(root.key)
		if err != nil {
			continue
		}
		for _, sk := range subs {
			k := root.key + `\` + sk
			name, ok := w.RegValue(k, "DisplayName")
			if !ok || strings.TrimSpace(name) == "" {
				continue
			}
			if v, _ := w.RegValue(k, "SystemComponent"); v == "1" {
				continue
			}
			if _, isUpdate := w.RegValue(k, "ParentKeyName"); isUpdate {
				continue
			}
			ver, _ := w.RegValue(k, "DisplayVersion")
			p := Package{Name: trunc(strings.TrimSpace(name), 200), Version: trunc(strings.TrimSpace(ver), 200), Arch: root.arch}
			seen[p.Name+"/"+p.Arch] = p
		}
	}
	out := make([]Package, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].Arch < out[j].Name+out[j].Arch })
	return out
}

// winAccount maps a local account; UID is the relative ID (500 = built-in Administrator, 501 = Guest).
func winAccount(u WinUser) Account {
	disabled := u.Flags&ufAccountDisable != 0
	a := Account{Name: u.Name, UID: int(u.RID), Login: !disabled, Admin: u.Admin, Locked: boolp(disabled || u.Flags&ufLockout != 0)}
	if u.Flags&ufPasswdNotReqd != 0 {
		a.NoPassword = true
	}
	return a
}

/* ---------------- OpenSSH keys ---------------- */

func (c *Collector) winSSHKeys(w WinSource, s *Snapshot) {
	read := func(user, file string) {
		b, err := os.ReadFile(file)
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(b), "\n") {
			k, ok := ParseAuthorizedKey(strings.TrimSuffix(line, "\r"))
			if !ok {
				continue
			}
			k.User, k.File = user, file
			s.put(ModSSHKeys, user+"/"+k.Fingerprint, k)
		}
	}
	read("administrators", filepath.Join(w.Dir("programdata"), "ssh", "administrators_authorized_keys"))
	const profiles = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	sids, _ := w.RegSubkeys(profiles)
	for _, sid := range sids {
		if !strings.HasPrefix(sid, "S-1-5-21-") {
			continue
		}
		dir, ok := w.RegValue(profiles+`\`+sid, "ProfileImagePath")
		if !ok || dir == "" {
			continue
		}
		read(winBase(dir), filepath.Join(dir, ".ssh", "authorized_keys"))
	}
}

// winBase is the last element of a Windows path on any OS.
func winBase(p string) string {
	p = strings.TrimRight(p, `\/`)
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

/* ---------------- firewall ---------------- */

// winProfiles: registry names of the local and the policy profile.
var winProfiles = []struct{ name, local, policy string }{
	{"domain", "DomainProfile", "DomainProfile"},
	{"private", "StandardProfile", "PrivateProfile"},
	{"public", "PublicProfile", "PublicProfile"},
}

// winProfileValue returns the effective profile setting: group policy wins over the local setting.
func winProfileValue(w WinSource, i int, name string) (string, bool) {
	p := winProfiles[i]
	if v, ok := w.RegValue(regFirewallPolicy+`\`+p.policy, name); ok {
		return v, true
	}
	return w.RegValue(regFirewallLocal+`\`+p.local, name)
}

// winFirewall summarises Windows Defender Firewall: profiles, inbound default, rule count and hash (rules are not sent).
func winFirewall(w WinSource) (Firewall, map[string]string) {
	fw := Firewall{Tool: "windows"}
	facts := map[string]string{}
	accept := false
	for i, p := range winProfiles {
		en, ok := winProfileValue(w, i, "EnableFirewall")
		if !ok {
			en = "1" // default: enabled
		}
		in, ok := winProfileValue(w, i, "DefaultInboundAction")
		if !ok {
			in = "1" // default: block
		}
		facts["fw."+p.name+".enabled"] = en
		facts["fw."+p.name+".inbound"] = map[string]string{"0": "allow", "1": "block"}[in]
		if en != "1" || in != "1" {
			accept = true
		}
	}
	fw.InputPolicy = "drop"
	if accept {
		fw.InputPolicy = "accept"
	}
	var rules []string
	for _, key := range []string{regFirewallLocal + `\FirewallRules`, regFirewallPolicy + `\FirewallRules`} {
		names, err := w.RegValueNames(key)
		if err != nil {
			continue
		}
		for _, n := range names {
			v, _ := w.RegValue(key, n)
			if strings.Contains(v, "|Active=TRUE|") {
				fw.RuleCount++
			}
			rules = append(rules, key+"\x00"+n+"\x00"+v)
		}
	}
	if len(rules) > 0 {
		sort.Strings(rules)
		fw.RulesHash = hashText(strings.Join(rules, "\n"))
	}
	return fw, facts
}

/* ---------------- scheduled tasks ---------------- */

type taskXML struct {
	Settings struct {
		Enabled string `xml:"Enabled"`
	} `xml:"Settings"`
	Principals struct {
		Principal []struct {
			UserID  string `xml:"UserId"`
			GroupID string `xml:"GroupId"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Triggers struct {
		Any []struct {
			XMLName xml.Name
			Enabled string `xml:"Enabled"`
		} `xml:",any"`
	} `xml:"Triggers"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

// decodeTaskXML reads a task definition (usually UTF-16 LE with a BOM).
func decodeTaskXML(b []byte) (*taskXML, error) {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2+2*i:])
		}
		b = []byte(string(utf16.Decode(u)))
	}
	b = bytes.TrimPrefix(b, []byte("\xEF\xBB\xBF"))
	var t taskXML
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // already UTF-8
	if err := d.Decode(&t); err != nil {
		return nil, err
	}
	return &t, nil
}

// taskItem maps a task: program only (environment variables kept), arguments never sent (hash only).
func taskItem(path string, t *taskXML) (Scheduled, bool) {
	if len(t.Actions.Exec) == 0 {
		return Scheduled{}, false // COM handler / e-mail actions: no program to report
	}
	ex := t.Actions.Exec[0]
	it := Scheduled{Source: "task:" + trunc(path, 280), Program: trunc(strings.Trim(ex.Command, `" `), 300), LineHash: hashText(ex.Command + " " + ex.Arguments), State: "enabled"}
	if strings.EqualFold(strings.TrimSpace(t.Settings.Enabled), "false") {
		it.State = "disabled"
	}
	if len(t.Principals.Principal) > 0 {
		pr := t.Principals.Principal[0]
		it.User = trunc(firstNonEmpty(pr.UserID, pr.GroupID), 100)
	}
	var trig []string
	for _, tr := range t.Triggers.Any {
		trig = append(trig, strings.TrimSuffix(tr.XMLName.Local, "Trigger"))
	}
	it.Schedule = trunc(strings.Join(trig, ","), 200)
	return it, true
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// winScheduled reads task definitions; Microsoft's own tasks (\Microsoft\…) are skipped as noise.
func (c *Collector) winScheduled(w WinSource, s *Snapshot) error {
	root := w.Dir("tasks")
	if root == "" {
		return errors.New("tasks directory unknown")
	}
	if _, err := os.Stat(root); err != nil {
		return err
	}
	n := 0
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable folder: skip
		}
		rel, _ := filepath.Rel(root, p)
		rel = `\` + strings.ReplaceAll(rel, string(filepath.Separator), `\`)
		if d.IsDir() {
			if strings.EqualFold(rel, `\Microsoft`) {
				return filepath.SkipDir
			}
			return nil
		}
		if n >= 2000 {
			return filepath.SkipAll
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 {
			return nil
		}
		t, err := decodeTaskXML(b)
		if err != nil {
			return nil
		}
		if it, ok := taskItem(rel, t); ok {
			s.put(ModScheduled, it.Source, it)
			n++
		}
		return nil
	})
}

/* ---------------- updates ---------------- */

// winSystem: reboot pending and automatic updates from the registry. Pending updates need the Windows Update
// Agent (COM) and are not read yet – unknown (null), not zero.
func winSystem(w WinSource, now time.Time) SystemState {
	st := SystemState{PackageManager: "windows-update"}
	if up := w.UptimeSeconds(); up > 0 {
		st.BootedAt = now.Add(-time.Duration(up) * time.Second).UTC().Truncate(time.Minute).Format(time.RFC3339)
	}
	st.RebootRequired = boolp(winRebootPending(w))
	auto := true
	if v, _ := w.RegValue(regWUPolicy, "NoAutoUpdate"); v == "1" {
		auto = false
	}
	if v, ok := w.RegValue(regWUPolicy, "AUOptions"); ok && (v == "1" || v == "2") {
		auto = false // 2 = notify only
	}
	st.AutoUpdates = boolp(auto)
	return st
}

func winRebootPending(w WinSource) bool {
	return w.RegKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`) ||
		w.RegKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`)
}

/* ---------------- hardening facts ---------------- */

// winRegFacts: fact key → registry value (HKLM). A missing value is reported as "-" (CONTIX applies the
// Windows default), an unreadable key is not reported (cannot be verified).
var winRegFacts = []struct{ fact, key, name string }{
	{"smb.server.smb1", regServices + `\LanmanServer\Parameters`, "SMB1"},
	{"smb.client.smb1.start", regServices + `\mrxsmb10`, "Start"},
	{"smb.server.signing", regServices + `\LanmanServer\Parameters`, "RequireSecuritySignature"},
	{"smb.client.signing", regServices + `\LanmanWorkstation\Parameters`, "RequireSecuritySignature"},
	{"lsa.run_as_ppl", `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL"},
	{"lsa.no_lm_hash", `SYSTEM\CurrentControlSet\Control\Lsa`, "NoLMHash"},
	{"lsa.lm_compat", `SYSTEM\CurrentControlSet\Control\Lsa`, "LmCompatibilityLevel"},
	{"lsa.restrict_anonymous", `SYSTEM\CurrentControlSet\Control\Lsa`, "RestrictAnonymous"},
	{"lsa.restrict_anonymous_sam", `SYSTEM\CurrentControlSet\Control\Lsa`, "RestrictAnonymousSAM"},
	{"lsa.everyone_anonymous", `SYSTEM\CurrentControlSet\Control\Lsa`, "EveryoneIncludesAnonymous"},
	{"wdigest.logon_credential", `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential"},
	{"rdp.deny", `SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections"},
	{"rdp.deny.policy", `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`, "fDenyTSConnections"},
	{"rdp.nla", `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication"},
	{"rdp.nla.policy", `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`, "UserAuthentication"},
	{"rdp.security_layer", `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "SecurityLayer"},
	{"rdp.min_encryption", `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "MinEncryptionLevel"},
	{"uac.enable_lua", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "EnableLUA"},
	{"uac.consent_admin", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "ConsentPromptBehaviorAdmin"},
	{"uac.token_filter", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "LocalAccountTokenFilterPolicy"},
	{"autorun.no_drive_type", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun"},
	{"llmnr.multicast", `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast"},
	{"eventlog.security.max_kb.policy", `SOFTWARE\Policies\Microsoft\Windows\EventLog\Security`, "MaxSize"},
	{"eventlog.security.max_bytes", regServices + `\EventLog\Security`, "MaxSize"},
	{"ps.scriptblock_logging", `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging"},
	{"defender.disable.policy", regDefenderPolicy, "DisableAntiSpyware"},
	{"defender.realtime_off.policy", regDefenderPolicy + `\Real-Time Protection`, "DisableRealtimeMonitoring"},
	{"defender.realtime_off", regDefender + `\Real-Time Protection`, "DisableRealtimeMonitoring"},
	{"defender.signature_version", regDefender + `\Signature Updates`, "AVSignatureVersion"},
	{"secureboot.enabled", `SYSTEM\CurrentControlSet\Control\SecureBoot\State`, "UEFISecureBootEnabled"},
	{"wu.no_auto_update", regWUPolicy, "NoAutoUpdate"},
	{"wu.au_options", regWUPolicy, "AUOptions"},
}

// winAuditSubcategories: fact name → subcategory GUID (ntsecapi.h, auditpol /list /subcategory:* /v).
var winAuditSubcategories = []struct{ fact, guid string }{
	{"credential_validation", "0cce923f-69ae-11d9-bed3-505054503030"},
	{"security_group_management", "0cce9237-69ae-11d9-bed3-505054503030"},
	{"user_account_management", "0cce9235-69ae-11d9-bed3-505054503030"},
	{"process_creation", "0cce922b-69ae-11d9-bed3-505054503030"},
	{"account_lockout", "0cce9217-69ae-11d9-bed3-505054503030"},
	{"logon", "0cce9215-69ae-11d9-bed3-505054503030"},
	{"logoff", "0cce9216-69ae-11d9-bed3-505054503030"},
	{"special_logon", "0cce921b-69ae-11d9-bed3-505054503030"},
	{"audit_policy_change", "0cce922f-69ae-11d9-bed3-505054503030"},
	{"authentication_policy_change", "0cce9230-69ae-11d9-bed3-505054503030"},
	{"sensitive_privilege_use", "0cce9228-69ae-11d9-bed3-505054503030"},
	{"security_system_extension", "0cce9211-69ae-11d9-bed3-505054503030"},
	{"system_integrity", "0cce9212-69ae-11d9-bed3-505054503030"},
	{"security_state_change", "0cce9210-69ae-11d9-bed3-505054503030"},
}

// auditFlags renders POLICY_AUDIT_EVENT_SUCCESS (1) / FAILURE (2) as "success,failure" / "none".
func auditFlags(f uint32) string {
	var p []string
	if f&1 != 0 {
		p = append(p, "success")
	}
	if f&2 != 0 {
		p = append(p, "failure")
	}
	if len(p) == 0 {
		return "none"
	}
	return strings.Join(p, ",")
}

// filetimeHex converts a REG_BINARY FILETIME (hex, little endian) to RFC 3339.
func filetimeHex(h string) (string, bool) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 8 {
		return "", false
	}
	ft := int64(binary.LittleEndian.Uint64(b))
	if ft <= 0 {
		return "", false
	}
	const epochDiff = 116444736000000000 // 1601-01-01 → 1970-01-01 in 100 ns
	t := time.Unix(0, (ft-epochDiff)*100).UTC()
	if t.Year() < 2000 || t.Year() > 2200 {
		return "", false
	}
	return t.Format(time.RFC3339), true
}

func secondsToMinutes(v uint32) string {
	if v == timeqForever {
		return "forever"
	}
	return strconv.FormatUint(uint64(v)/60, 10)
}

func secondsToDays(v uint32) string {
	if v == timeqForever {
		return "never"
	}
	return strconv.FormatUint(uint64(v)/86400, 10)
}

// winFacts collects the hardening facts (CONTIX evaluates them; os.family = windows selects the Windows checks).
func winFacts(w WinSource, users []WinUser, services []WinService) map[string]string {
	f := map[string]string{"os.family": "windows"}
	if r := winRole(w); r != "" {
		f["os.role"] = r // domain controller: password and lockout policy are the domain policy
	}
	for _, r := range winRegFacts {
		if v, ok := w.RegValue(r.key, r.name); ok {
			f[r.fact] = trunc(v, 200)
		} else {
			f[r.fact] = "-"
		}
	}
	_, fwFacts := winFirewall(w)
	for k, v := range fwFacts {
		f[k] = v
	}
	if v, ok := w.RegValue(regDefender+`\Signature Updates`, "SignaturesLastUpdated"); ok {
		if t, ok := filetimeHex(v); ok {
			f["defender.signature_updated"] = t
		}
	}
	excl := 0
	for _, base := range []string{regDefender + `\Exclusions`, regDefenderPolicy + `\Exclusions`} {
		for _, kind := range []string{"Paths", "Extensions", "Processes"} {
			if names, err := w.RegValueNames(base + `\` + kind); err == nil {
				excl += len(names)
			}
		}
	}
	f["defender.exclusions"] = strconv.Itoa(excl)
	if p, err := w.PasswordPolicy(); err == nil && p != nil {
		f["pw.min_len"] = strconv.FormatUint(uint64(p.MinLen), 10)
		f["pw.max_age_days"] = secondsToDays(p.MaxAge)
		f["pw.min_age_days"] = secondsToDays(p.MinAge)
		f["pw.history"] = strconv.FormatUint(uint64(p.History), 10)
		f["lockout.threshold"] = strconv.FormatUint(uint64(p.LockThreshold), 10)
		f["lockout.duration_min"] = secondsToMinutes(p.LockDuration)
		f["lockout.window_min"] = secondsToMinutes(p.LockWindow)
	}
	if users != nil {
		admins := 0
		for _, u := range users {
			disabled := u.Flags&ufAccountDisable != 0
			switch u.RID {
			case 500:
				f["account.admin.name"] = u.Name
				f["account.admin.enabled"] = boolText(!disabled)
			case 501:
				f["account.guest.enabled"] = boolText(!disabled)
			}
			if u.Admin && !disabled {
				admins++
			}
			if !disabled && u.Flags&ufPasswdNotReqd != 0 {
				f["account.no_password_required"] = appendList(f["account.no_password_required"], u.Name)
			}
		}
		f["account.admins_enabled"] = strconv.Itoa(admins)
	}
	if services != nil {
		for _, sv := range services {
			switch strings.ToLower(sv.Name) {
			case "windefend", "sense", "spooler", "remoteregistry", "winrm", "termservice", "sshd", "w3svc", "ftpsvc", "snmp", "telnet", "tlntsvr", "simptcp", "upnphost", "ssdpsrv", "browser", "wazuhsvc", "osqueryd", "csfalconservice", "sentinelagent", "sysmon", "sysmon64":
				f["svc."+strings.ToLower(sv.Name)] = winServiceStates[sv.State]
			}
		}
	}
	guids := make([]string, len(winAuditSubcategories))
	for i, a := range winAuditSubcategories {
		guids[i] = a.guid
	}
	if pol, err := w.AuditPolicy(guids); err == nil {
		for _, a := range winAuditSubcategories {
			if v, ok := pol[a.guid]; ok {
				f["audit."+a.fact] = auditFlags(v)
			}
		}
	}
	f["reboot.pending"] = boolText(winRebootPending(w))
	return f
}

func boolText(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func appendList(list, v string) string {
	if list == "" {
		return v
	}
	if len(list) > 900 {
		return list
	}
	return list + "," + v
}

/* ---------------- IP Helper tables (GetExtendedTcpTable / GetExtendedUdpTable) ----------------
 * Parsed from the raw buffer so the layout is tested on any OS. Ports are in network byte order
 * in the low 16 bits; IPv4 addresses are stored in network byte order.
 */

// ipRow is one listening socket with its owning process.
type ipRow struct {
	IP   []byte
	Port int
	PID  uint32
}

const (
	mibTCPStateListen = 2
	tcp4RowSize       = 24 // MIB_TCPROW_OWNER_PID
	tcp6RowSize       = 56 // MIB_TCP6ROW_OWNER_PID
	udp4RowSize       = 12 // MIB_UDPROW_OWNER_PID
	udp6RowSize       = 28 // MIB_UDP6ROW_OWNER_PID
)

func netPort(v uint32) int { return int(uint16(v)>>8 | uint16(v)<<8) }

// parseIPTable reads dwNumEntries and the rows of a TCP/UDP owner-PID table.
func parseIPTable(b []byte, tcp, v6 bool) []ipRow {
	if len(b) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(b))
	size := map[[2]bool]int{{true, false}: tcp4RowSize, {true, true}: tcp6RowSize, {false, false}: udp4RowSize, {false, true}: udp6RowSize}[[2]bool{tcp, v6}]
	var out []ipRow
	for i := 0; i < n && 4+(i+1)*size <= len(b); i++ {
		r := b[4+i*size : 4+(i+1)*size]
		u := func(off int) uint32 { return binary.LittleEndian.Uint32(r[off:]) }
		var row ipRow
		switch {
		case tcp && !v6:
			if u(0) != mibTCPStateListen {
				continue
			}
			row = ipRow{IP: append([]byte(nil), r[4:8]...), Port: netPort(u(8)), PID: u(20)}
		case tcp && v6:
			if u(48) != mibTCPStateListen {
				continue
			}
			row = ipRow{IP: append([]byte(nil), r[0:16]...), Port: netPort(u(20)), PID: u(52)}
		case !tcp && !v6:
			row = ipRow{IP: append([]byte(nil), r[0:4]...), Port: netPort(u(4)), PID: u(8)}
		default:
			row = ipRow{IP: append([]byte(nil), r[0:16]...), Port: netPort(u(20)), PID: u(24)}
		}
		out = append(out, row)
	}
	return out
}

// auditInfoSize is sizeof(AUDIT_POLICY_INFORMATION): GUID, ULONG, GUID.
const auditInfoSize = 36

// guidBytes encodes "0cce923f-69ae-11d9-bed3-505054503030" in the in-memory GUID layout.
func guidBytes(s string) ([16]byte, bool) {
	var g [16]byte
	h, err := hex.DecodeString(strings.ReplaceAll(strings.Trim(s, "{}"), "-", ""))
	if err != nil || len(h) != 16 {
		return g, false
	}
	binary.LittleEndian.PutUint32(g[0:], binary.BigEndian.Uint32(h[0:]))
	binary.LittleEndian.PutUint16(g[4:], binary.BigEndian.Uint16(h[4:]))
	binary.LittleEndian.PutUint16(g[6:], binary.BigEndian.Uint16(h[6:]))
	copy(g[8:], h[8:])
	return g, true
}

// guidString is the inverse of guidBytes (lower case, no braces).
func guidString(g []byte) string {
	h := make([]byte, 16)
	binary.BigEndian.PutUint32(h[0:], binary.LittleEndian.Uint32(g[0:]))
	binary.BigEndian.PutUint16(h[4:], binary.LittleEndian.Uint16(g[4:]))
	binary.BigEndian.PutUint16(h[6:], binary.LittleEndian.Uint16(g[6:]))
	copy(h[8:], g[8:16])
	x := hex.EncodeToString(h)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// parseAuditPolicy reads n AUDIT_POLICY_INFORMATION records.
func parseAuditPolicy(b []byte, n int) map[string]uint32 {
	out := map[string]uint32{}
	for i := 0; i < n && (i+1)*auditInfoSize <= len(b); i++ {
		r := b[i*auditInfoSize:]
		out[guidString(r[0:16])] = binary.LittleEndian.Uint32(r[16:])
	}
	return out
}
