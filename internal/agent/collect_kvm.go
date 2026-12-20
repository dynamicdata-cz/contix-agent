package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

/* ---------------- KVM / libvirt (0.7.0, CONTIX ADR-286) ----------------
 * Read-only: only `virsh -r` (read-only libvirt connection) and /proc. The agent never starts, stops or
 * changes a domain. Inventory (module "kvm") holds the stable configuration and is diffed like other modules;
 * the fast-changing capacity metrics are sent in the hello message (KVMMetrics) and never diffed.
 * 0.8.0: snapshot list per domain (`virsh -r snapshot-list`), disk image files of directory pools (name, format,
 * virtual/allocated size, qcow2 backing file – only the image header, never guest data) and the real filesystem
 * usage of directory pools (statfs – libvirt's pool-info is a cached value from the last pool refresh).
 * 0.9.0: checkpoints per domain (`virsh -r checkpoint-list` – virtnbdbackup creates one per backup, CONTIX derives
 * the last backup from them), file mode of disk images; libvirt configuration facts are in the hardening module. */

// ModKVM is the libvirt inventory module (host, domains, storage pools).
const ModKVM = "kvm"

// libvirtROSocket is the read-only libvirt socket; without it the host is not a KVM host (module stays empty).
var libvirtROSockets = []string{"/var/run/libvirt/libvirt-sock-ro", "/run/libvirt/libvirt-sock-ro"}

var virshBase = []string{"-r", "-c", "qemu:///system"}

func (c *Collector) virsh(ctx context.Context, args ...string) ([]byte, error) {
	return c.run(ctx, "virsh", append(append([]string{}, virshBase...), args...)...)
}

// IsKVMHost reports whether a local libvirt daemon offers its read-only socket.
func (c *Collector) IsKVMHost() bool {
	for _, p := range libvirtROSockets {
		if fi, err := os.Stat(c.path(p)); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return true
		}
	}
	return false
}

// KVMHost is the hypervisor hardware as seen by libvirt.
type KVMHost struct {
	CPUs      int    `json:"cpus"`
	Sockets   int    `json:"sockets"`
	Cores     int    `json:"coresPerSocket"`
	Threads   int    `json:"threadsPerCore"`
	MemoryKiB int64  `json:"memoryKiB"`
	Model     string `json:"model"`
}

// KVMDisk is one disk of a domain (path only, never contents).
type KVMDisk struct {
	Target string `json:"target"`
	Device string `json:"device"`
	Source string `json:"source"`
}

// KVMGraphics is a console of a domain (VNC/SPICE) – where it listens, never its password.
type KVMGraphics struct {
	Type   string `json:"type"`
	Listen string `json:"listen"`
}

// KVMDomain is the stable configuration of one virtual machine.
type KVMDomain struct {
	Name         string        `json:"name"`
	UUID         string        `json:"uuid"`
	State        string        `json:"state"`
	Autostart    bool          `json:"autostart"`
	Persistent   bool          `json:"persistent"`
	VCPUs        int           `json:"vcpus"`
	MaxMemoryKiB int64         `json:"maxMemoryKiB"`
	MACs         []string      `json:"macs"`
	Disks        []KVMDisk     `json:"disks"`
	Graphics     []KVMGraphics `json:"graphics"`
	GuestAgent   bool          `json:"guestAgent"`
	Security     string        `json:"security"`
	Snapshots    []KVMSnapshot `json:"snapshots,omitempty"`
	Checkpoints  []KVMSnapshot `json:"checkpoints,omitempty"`
}

// KVMSnapshot is one libvirt snapshot of a domain (name, creation time, domain state when taken).
type KVMSnapshot struct {
	Name      string `json:"name"`
	CreatedAt string `json:"createdAt"`
	State     string `json:"state"`
}

// KVMPool is a libvirt storage pool (capacity only; usage is a metric).
type KVMPool struct {
	Name          string `json:"name"`
	State         string `json:"state"`
	Autostart     bool   `json:"autostart"`
	Type          string `json:"type"`
	Target        string `json:"target"`
	CapacityBytes int64  `json:"capacityBytes"`
}

/* ---------- parsers ---------- */

func atoi(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }

func atoi64(s string) int64 { n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64); return n }

// parseNodeinfo parses `virsh nodeinfo` ("Memory size:  32836968 KiB").
func parseNodeinfo(out string) KVMHost {
	var h KVMHost
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "CPU model":
			h.Model = trunc(v, 100)
		case "CPU(s)":
			h.CPUs = atoi(v)
		case "CPU socket(s)":
			h.Sockets = atoi(v)
		case "Core(s) per socket":
			h.Cores = atoi(v)
		case "Thread(s) per core":
			h.Threads = atoi(v)
		case "Memory size":
			h.MemoryKiB = atoi64(strings.Fields(v + " 0")[0])
		}
	}
	return h
}

// lines returns the non-empty trimmed lines of a command output.
func lines(out string) []string {
	var r []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			r = append(r, l)
		}
	}
	return r
}

type domXML struct {
	Name   string `xml:"name"`
	UUID   string `xml:"uuid"`
	Memory struct {
		Unit  string `xml:"unit,attr"`
		Value int64  `xml:",chardata"`
	} `xml:"memory"`
	VCPU    int `xml:"vcpu"`
	Devices struct {
		Interfaces []struct {
			MAC struct {
				Address string `xml:"address,attr"`
			} `xml:"mac"`
		} `xml:"interface"`
		Disks []struct {
			Device string `xml:"device,attr"`
			Source struct {
				File string `xml:"file,attr"`
				Dev  string `xml:"dev,attr"`
				Vol  string `xml:"volume,attr"`
				Name string `xml:"name,attr"`
			} `xml:"source"`
			Target struct {
				Dev string `xml:"dev,attr"`
			} `xml:"target"`
		} `xml:"disk"`
		Graphics []struct {
			Type    string `xml:"type,attr"`
			Listen  string `xml:"listen,attr"`
			Listens []struct {
				Type    string `xml:"type,attr"`
				Address string `xml:"address,attr"`
			} `xml:"listen"`
		} `xml:"graphics"`
		Channels []struct {
			Target struct {
				Name string `xml:"name,attr"`
			} `xml:"target"`
		} `xml:"channel"`
	} `xml:"devices"`
	SecLabels []struct {
		Type  string `xml:"type,attr"`
		Model string `xml:"model,attr"`
	} `xml:"seclabel"`
}

// memKiB converts a libvirt memory value to KiB.
func memKiB(v int64, unit string) int64 {
	switch strings.ToLower(unit) {
	case "b", "bytes":
		return v / 1024
	case "mib", "m":
		return v * 1024
	case "gib", "g":
		return v * 1024 * 1024
	default: // KiB is the libvirt default
		return v
	}
}

// parseDomainXML extracts the configuration from `virsh dumpxml` (without security info: no passwords).
func parseDomainXML(b []byte) (KVMDomain, error) {
	var x domXML
	if err := xml.Unmarshal(b, &x); err != nil {
		return KVMDomain{}, err
	}
	d := KVMDomain{Name: trunc(x.Name, 200), UUID: trunc(strings.ToLower(x.UUID), 64), VCPUs: x.VCPU, MaxMemoryKiB: memKiB(x.Memory.Value, x.Memory.Unit)}
	for _, i := range x.Devices.Interfaces {
		if m := strings.ToLower(strings.TrimSpace(i.MAC.Address)); m != "" {
			d.MACs = append(d.MACs, m)
		}
	}
	for _, k := range x.Devices.Disks {
		src := k.Source.File
		if src == "" {
			src = k.Source.Dev
		}
		if src == "" && k.Source.Vol != "" {
			src = k.Source.Vol
		}
		if src == "" {
			src = k.Source.Name
		}
		d.Disks = append(d.Disks, KVMDisk{Target: trunc(k.Target.Dev, 40), Device: trunc(k.Device, 20), Source: trunc(src, 500)})
	}
	for _, g := range x.Devices.Graphics {
		listen := g.Listen
		if listen == "" {
			for _, l := range g.Listens {
				if l.Address != "" {
					listen = l.Address
					break
				}
				if l.Type == "none" || l.Type == "socket" {
					listen = l.Type
				}
			}
		}
		d.Graphics = append(d.Graphics, KVMGraphics{Type: trunc(g.Type, 20), Listen: trunc(listen, 100)})
	}
	for _, ch := range x.Devices.Channels {
		if ch.Target.Name == "org.qemu.guest_agent.0" {
			d.GuestAgent = true
		}
	}
	for _, s := range x.SecLabels {
		if s.Model != "" && s.Type != "none" {
			d.Security = trunc(s.Model, 40)
			break
		}
		if s.Type == "none" && d.Security == "" {
			d.Security = "none"
		}
	}
	sort.Strings(d.MACs)
	return d, nil
}

// domStateName maps the libvirt numeric state (domstats state.state).
func domStateName(n int) string {
	switch n {
	case 1:
		return "running"
	case 2:
		return "blocked"
	case 3:
		return "paused"
	case 4:
		return "shutdown"
	case 5:
		return "shutoff"
	case 6:
		return "crashed"
	case 7:
		return "pmsuspended"
	default:
		return "unknown"
	}
}

// parseDomstats parses `virsh domstats --raw` into domain name → key → value.
func parseDomstats(out string) map[string]map[string]string {
	r := map[string]map[string]string{}
	var cur map[string]string
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "Domain:") {
			name := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "Domain:")), "'")
			cur = map[string]string{}
			r[name] = cur
			continue
		}
		if cur == nil {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			cur[k] = v
		}
	}
	return r
}

// parsePoolInfo parses `virsh pool-info --bytes`.
func parsePoolInfo(out string) map[string]string {
	r := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			r[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return r
}

var snapLineRE = regexp.MustCompile(`^\s*(.+?)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4})\s+(\S+)\s*$`)

var checkpointLineRE = regexp.MustCompile(`^\s*(.+?)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4})\s*$`)

// maxCheckpoints keeps the newest checkpoints of a domain (a daily backup chain can be long).
const maxCheckpoints = 30

// parseCheckpointList parses the table of `virsh checkpoint-list <domain>` (name, creation time), newest kept.
func parseCheckpointList(out string) []KVMSnapshot {
	var r []KVMSnapshot
	for _, line := range strings.Split(out, "\n") {
		m := checkpointLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		created := ""
		if t, err := time.Parse("2006-01-02 15:04:05 -0700", m[2]); err == nil {
			created = t.UTC().Format(time.RFC3339)
		}
		r = append(r, KVMSnapshot{Name: trunc(strings.TrimSpace(m[1]), 200), CreatedAt: created})
	}
	sort.SliceStable(r, func(i, j int) bool { return r[i].CreatedAt < r[j].CreatedAt })
	if len(r) > maxCheckpoints {
		r = r[len(r)-maxCheckpoints:]
	}
	return r
}

// parseSnapshotList parses the table of `virsh snapshot-list <domain>` (name, creation time, state).
func parseSnapshotList(out string) []KVMSnapshot {
	var r []KVMSnapshot
	for _, line := range strings.Split(out, "\n") {
		m := snapLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		created := ""
		if t, err := time.Parse("2006-01-02 15:04:05 -0700", m[2]); err == nil {
			created = t.UTC().Format(time.RFC3339)
		}
		r = append(r, KVMSnapshot{Name: trunc(strings.TrimSpace(m[1]), 200), CreatedAt: created, State: trunc(m[3], 20)})
		if len(r) >= 100 {
			break
		}
	}
	return r
}

type poolXML struct {
	Type   string `xml:"type,attr"`
	Target struct {
		Path string `xml:"path"`
	} `xml:"target"`
}

/* ---------- inventory ---------- */

// kvmDomains reads all domains (configuration + state) keyed by name.
func (c *Collector) kvmDomains(ctx context.Context) ([]KVMDomain, error) {
	out, err := c.virsh(ctx, "list", "--all", "--name")
	if err != nil {
		return nil, err
	}
	auto := map[string]bool{}
	if o, err := c.virsh(ctx, "list", "--all", "--autostart", "--name"); err == nil {
		for _, n := range lines(string(o)) {
			auto[n] = true
		}
	}
	pers := map[string]bool{}
	if o, err := c.virsh(ctx, "list", "--all", "--persistent", "--name"); err == nil {
		for _, n := range lines(string(o)) {
			pers[n] = true
		}
	}
	states := map[string]map[string]string{}
	if o, err := c.virsh(ctx, "domstats", "--raw", "--state"); err == nil {
		states = parseDomstats(string(o))
	}
	var doms []KVMDomain
	for _, name := range lines(string(out)) {
		if len(doms) >= 500 {
			break
		}
		x, err := c.virsh(ctx, "dumpxml", name)
		if err != nil {
			continue
		}
		d, err := parseDomainXML(x)
		if err != nil {
			continue
		}
		d.Autostart, d.Persistent = auto[name], pers[name]
		d.State = "unknown"
		if st, ok := states[name]; ok {
			d.State = domStateName(atoi(st["state.state"]))
		}
		if o, err := c.virsh(ctx, "snapshot-list", name); err == nil {
			d.Snapshots = parseSnapshotList(string(o))
		}
		if o, err := c.virsh(ctx, "checkpoint-list", name); err == nil {
			d.Checkpoints = parseCheckpointList(string(o))
		}
		doms = append(doms, d)
	}
	return doms, nil
}

func (c *Collector) kvmPools(ctx context.Context) ([]KVMPool, map[string]map[string]string) {
	out, err := c.virsh(ctx, "pool-list", "--all", "--name")
	if err != nil {
		return nil, nil
	}
	var pools []KVMPool
	infos := map[string]map[string]string{}
	for _, name := range lines(string(out)) {
		if len(pools) >= 100 {
			break
		}
		o, err := c.virsh(ctx, "pool-info", "--bytes", name)
		if err != nil {
			continue
		}
		info := parsePoolInfo(string(o))
		infos[name] = info
		p := KVMPool{Name: trunc(name, 200), State: trunc(info["State"], 20), Autostart: info["Autostart"] == "yes", CapacityBytes: atoi64(info["Capacity"])}
		if x, err := c.virsh(ctx, "pool-dumpxml", name); err == nil {
			var px poolXML
			if xml.Unmarshal(x, &px) == nil {
				p.Type, p.Target = trunc(px.Type, 20), trunc(px.Target.Path, 500)
			}
		}
		pools = append(pools, p)
	}
	return pools, infos
}

// kvm collects the libvirt inventory; a host without libvirt yields an empty module (no error).
func (c *Collector) kvm(ctx context.Context, s *Snapshot) error {
	if !c.IsKVMHost() {
		return nil
	}
	ni, err := c.virsh(ctx, "nodeinfo")
	if err != nil {
		return err
	}
	s.put(ModKVM, "host", parseNodeinfo(string(ni)))
	doms, err := c.kvmDomains(ctx)
	if err != nil {
		return err
	}
	for _, d := range doms {
		key := d.UUID
		if key == "" {
			key = d.Name
		}
		s.put(ModKVM, "vm:"+key, d)
	}
	pools, _ := c.kvmPools(ctx)
	for _, p := range pools {
		s.put(ModKVM, "pool:"+p.Name, p)
	}
	return nil
}

/* ---------- metrics (hello) ---------- */

// KVMHostMetrics is the host memory and load (from /proc).
type KVMHostMetrics struct {
	MemTotalKiB     int64   `json:"memTotalKiB"`
	MemAvailableKiB int64   `json:"memAvailableKiB"`
	SwapTotalKiB    int64   `json:"swapTotalKiB"`
	SwapFreeKiB     int64   `json:"swapFreeKiB"`
	KSMSharedPages  int64   `json:"ksmSharedPages"`
	Load1           float64 `json:"load1"`
	Load5           float64 `json:"load5"`
	CPUs            int     `json:"cpus"`
}

// KVMDomainMetrics is the usage of one domain at sample time (counters are cumulative).
type KVMDomainMetrics struct {
	Name                string `json:"name"`
	State               string `json:"state"`
	CPUTimeNs           int64  `json:"cpuTimeNs"`
	VCPUs               int    `json:"vcpus"`
	BalloonCurrentKiB   int64  `json:"balloonCurrentKiB"`
	BalloonMaxKiB       int64  `json:"balloonMaxKiB"`
	RSSKiB              int64  `json:"rssKiB"`
	GuestAvailableKiB   int64  `json:"guestAvailableKiB"`
	GuestUnusedKiB      int64  `json:"guestUnusedKiB"`
	GuestUsableKiB      int64  `json:"guestUsableKiB"`
	SwapInKiB           int64  `json:"swapInKiB"`
	SwapOutKiB          int64  `json:"swapOutKiB"`
	MajorFaults         int64  `json:"majorFaults"`
	DiskAllocationBytes int64  `json:"diskAllocationBytes"`
	DiskCapacityBytes   int64  `json:"diskCapacityBytes"`
}

// KVMPoolMetrics is the usage of one storage pool.
type KVMPoolMetrics struct {
	Name            string `json:"name"`
	Target          string `json:"target"`
	CapacityBytes   int64  `json:"capacityBytes"`
	AllocationBytes int64  `json:"allocationBytes"`
	AvailableBytes  int64  `json:"availableBytes"`
}

// KVMVolume is a disk image file in a directory pool: metadata only (never guest data).
type KVMVolume struct {
	Pool           string `json:"pool"`
	Path           string `json:"path"`
	Format         string `json:"format"` // qcow2, raw, iso
	VirtualBytes   int64  `json:"virtualBytes"`
	AllocatedBytes int64  `json:"allocatedBytes"`
	Backing        string `json:"backing,omitempty"`
	ModifiedAt     string `json:"modifiedAt"`
	Mode           string `json:"mode"` // permission bits, e.g. 0600
}

// KVMMetrics is one capacity sample of a KVM host.
type KVMMetrics struct {
	Host    KVMHostMetrics     `json:"host"`
	Domains []KVMDomainMetrics `json:"domains"`
	Pools   []KVMPoolMetrics   `json:"pools"`
	Volumes []KVMVolume        `json:"volumes"`
}

const maxVolumes = 1000

// qcow2Header reads the virtual size and backing file name from a qcow2 image header (first bytes of the file).
func qcow2Header(f io.ReaderAt) (virtual int64, backing string, ok bool) {
	var h [32]byte
	if _, err := f.ReadAt(h[:], 0); err != nil {
		return 0, "", false
	}
	if binary.BigEndian.Uint32(h[0:4]) != 0x514649fb { // "QFI\xfb"
		return 0, "", false
	}
	virtual = int64(binary.BigEndian.Uint64(h[24:32]))
	off, n := binary.BigEndian.Uint64(h[8:16]), binary.BigEndian.Uint32(h[16:20])
	if off > 0 && n > 0 && n < 1024 {
		b := make([]byte, n)
		if _, err := f.ReadAt(b, int64(off)); err == nil {
			backing = trunc(string(b), 500)
		}
	}
	return virtual, backing, true
}

// dirPool reports whether a pool keeps its volumes as plain files in its target directory.
func dirPool(t string) bool { return t == "dir" || t == "fs" || t == "netfs" }

// kvmVolumes lists the image files of directory pools (each target directory once, non-recursive).
func (c *Collector) kvmVolumes(pools []KVMPool) []KVMVolume {
	vols := []KVMVolume{}
	seen := map[string]bool{}
	for _, p := range pools {
		if !dirPool(p.Type) || p.Target == "" || seen[p.Target] {
			continue
		}
		seen[p.Target] = true
		ents, err := os.ReadDir(c.path(p.Target))
		if err != nil {
			continue
		}
		for _, e := range ents {
			if len(vols) >= maxVolumes {
				return vols
			}
			if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			full := filepath.Join(p.Target, e.Name())
			fi, err := os.Stat(c.path(full))
			if err != nil {
				continue
			}
			v := KVMVolume{Pool: p.Name, Path: trunc(full, 500), Format: "raw", VirtualBytes: fi.Size(), AllocatedBytes: fileBlocksBytes(fi), ModifiedAt: fi.ModTime().UTC().Format(time.RFC3339), Mode: fmt.Sprintf("%04o", fi.Mode().Perm())}
			if v.AllocatedBytes < 0 {
				v.AllocatedBytes = fi.Size()
			}
			if strings.EqualFold(filepath.Ext(e.Name()), ".iso") {
				v.Format = "iso"
			} else if f, err := os.Open(c.path(full)); err == nil {
				if vs, b, ok := qcow2Header(f); ok {
					v.Format, v.VirtualBytes, v.Backing = "qcow2", vs, b
				}
				f.Close()
			}
			vols = append(vols, v)
		}
	}
	return vols
}

func (c *Collector) procMeminfo() map[string]int64 {
	r := map[string]int64{}
	b, err := c.read("/proc/meminfo")
	if err != nil {
		return r
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) > 0 {
			r[strings.TrimSpace(k)] = atoi64(f[0])
		}
	}
	return r
}

// CollectKVMMetrics returns a capacity sample, or nil when the host is not a KVM host or libvirt does not answer.
func (c *Collector) CollectKVMMetrics(ctx context.Context) (*KVMMetrics, error) {
	if !c.IsKVMHost() {
		return nil, nil
	}
	out, err := c.virsh(ctx, "domstats", "--raw", "--state", "--cpu-total", "--balloon", "--vcpu", "--block")
	if err != nil {
		return nil, err
	}
	m := &KVMMetrics{Domains: []KVMDomainMetrics{}, Pools: []KVMPoolMetrics{}}
	mi := c.procMeminfo()
	m.Host = KVMHostMetrics{MemTotalKiB: mi["MemTotal"], MemAvailableKiB: mi["MemAvailable"], SwapTotalKiB: mi["SwapTotal"], SwapFreeKiB: mi["SwapFree"]}
	if b, err := c.read("/sys/kernel/mm/ksm/pages_sharing"); err == nil {
		m.Host.KSMSharedPages = atoi64(string(b))
	}
	if b, err := c.read("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 2 {
			m.Host.Load1, _ = strconv.ParseFloat(f[0], 64)
			m.Host.Load5, _ = strconv.ParseFloat(f[1], 64)
		}
	}
	if ni, err := c.virsh(ctx, "nodeinfo"); err == nil {
		m.Host.CPUs = parseNodeinfo(string(ni)).CPUs
	}
	stats := parseDomstats(string(out))
	names := make([]string, 0, len(stats))
	for n := range stats {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if len(m.Domains) >= 500 {
			break
		}
		st := stats[n]
		d := KVMDomainMetrics{
			Name: trunc(n, 200), State: domStateName(atoi(st["state.state"])), CPUTimeNs: atoi64(st["cpu.time"]),
			VCPUs: atoi(st["vcpu.current"]), BalloonCurrentKiB: atoi64(st["balloon.current"]), BalloonMaxKiB: atoi64(st["balloon.maximum"]),
			RSSKiB: atoi64(st["balloon.rss"]), GuestAvailableKiB: atoi64(st["balloon.available"]), GuestUnusedKiB: atoi64(st["balloon.unused"]),
			GuestUsableKiB: atoi64(st["balloon.usable"]), SwapInKiB: atoi64(st["balloon.swap_in"]), SwapOutKiB: atoi64(st["balloon.swap_out"]),
			MajorFaults: atoi64(st["balloon.major_fault"]),
		}
		for i := 0; i < atoi(st["block.count"]) && i < 64; i++ {
			p := "block." + strconv.Itoa(i) + "."
			d.DiskAllocationBytes += atoi64(st[p+"allocation"])
			d.DiskCapacityBytes += atoi64(st[p+"capacity"])
		}
		m.Domains = append(m.Domains, d)
	}
	pools, infos := c.kvmPools(ctx)
	for _, p := range pools {
		i := infos[p.Name]
		pm := KVMPoolMetrics{Name: p.Name, Target: p.Target, CapacityBytes: atoi64(i["Capacity"]), AllocationBytes: atoi64(i["Allocation"]), AvailableBytes: atoi64(i["Available"])}
		// a directory pool: the real filesystem usage instead of libvirt's value cached at the last pool refresh
		if dirPool(p.Type) && p.Target != "" {
			if tot, av, used, ok := fsUsage(c.path(p.Target)); ok {
				pm.CapacityBytes, pm.AvailableBytes, pm.AllocationBytes = tot, av, used
			}
		}
		m.Pools = append(m.Pools, pm)
	}
	m.Volumes = c.kvmVolumes(pools)
	return m, nil
}
