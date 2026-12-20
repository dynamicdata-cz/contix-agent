package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const kvmNodeinfo = `CPU model:           x86_64
CPU(s):              4
CPU frequency:       2586 MHz
CPU socket(s):       1
Core(s) per socket:  4
Thread(s) per core:  1
NUMA cell(s):        1
Memory size:         32836968 KiB
`

const kvmDomXML = `<domain type='kvm' id='1'>
  <name>vm-a</name>
  <uuid>007BB643-2590-4997-A66A-4936C56E3226</uuid>
  <memory unit='KiB'>8388608</memory>
  <currentMemory unit='KiB'>4194304</currentMemory>
  <vcpu placement='static'>2</vcpu>
  <devices>
    <disk type='file' device='disk'><source file='/var/lib/libvirt/images/vm-a.qcow2' index='2'/><target dev='vda' bus='virtio'/></disk>
    <disk type='file' device='cdrom'><target dev='sda' bus='sata'/></disk>
    <interface type='bridge'><mac address='52:54:00:2B:DD:2C'/></interface>
    <channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0'/></channel>
    <graphics type='vnc' port='5900' autoport='yes' listen='127.0.0.1'><listen type='address' address='127.0.0.1'/></graphics>
  </devices>
  <seclabel type='dynamic' model='apparmor' relabel='yes'/>
</domain>`

const kvmDomXMLB = `<domain type='kvm'>
  <name>vm-b</name>
  <uuid>11111111-2222-3333-4444-555555555555</uuid>
  <memory unit='GiB'>16</memory>
  <vcpu>4</vcpu>
  <devices>
    <interface type='network'><mac address='52:54:00:aa:bb:cc'/></interface>
    <graphics type='spice' autoport='yes'><listen type='address' address='0.0.0.0'/></graphics>
  </devices>
</domain>`

const kvmDomstats = `Domain: 'vm-a'
  state.state=1
  state.reason=1
  cpu.time=3537204330000
  balloon.current=4194304
  balloon.maximum=8388608
  balloon.swap_in=268
  balloon.swap_out=8132
  balloon.major_fault=3344
  balloon.unused=2325820
  balloon.available=3938144
  balloon.usable=3343024
  balloon.rss=1960692
  vcpu.current=2
  vcpu.maximum=2
  block.count=2
  block.0.name=vda
  block.0.allocation=21474836480
  block.0.capacity=53687091200
  block.1.name=sda

Domain: 'vm-b'
  state.state=5
  state.reason=0
`

const kvmPoolInfo = `Name:           default
UUID:           6b8e1f0c-0000-0000-0000-000000000000
State:          running
Persistent:     yes
Autostart:      yes
Capacity:       981758361600
Allocation:     223270264832
Available:      758488096768
`

func kvmExec(t *testing.T) func(context.Context, string, ...string) ([]byte, error) {
	t.Helper()
	out := map[string]string{
		"virsh -r -c qemu:///system nodeinfo":                                                    kvmNodeinfo,
		"virsh -r -c qemu:///system list --all --name":                                           "vm-a\nvm-b\n\n",
		"virsh -r -c qemu:///system list --all --autostart --name":                               "vm-a\n",
		"virsh -r -c qemu:///system list --all --persistent --name":                              "vm-a\nvm-b\n",
		"virsh -r -c qemu:///system domstats --raw --state":                                      kvmDomstats,
		"virsh -r -c qemu:///system dumpxml vm-a":                                                kvmDomXML,
		"virsh -r -c qemu:///system dumpxml vm-b":                                                kvmDomXMLB,
		"virsh -r -c qemu:///system pool-list --all --name":                                      "default\n",
		"virsh -r -c qemu:///system pool-info --bytes default":                                   kvmPoolInfo,
		"virsh -r -c qemu:///system pool-dumpxml default":                                        "<pool type='dir'><name>default</name><target><path>/var/lib/libvirt/images</path></target></pool>",
		"virsh -r -c qemu:///system domstats --raw --state --cpu-total --balloon --vcpu --block": kvmDomstats,
	}
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		key := strings.Join(append([]string{name}, args...), " ")
		if v, ok := out[key]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("unexpected command: " + key)
	}
}

// kvmRoot creates a fixture root with the read-only libvirt socket and /proc files.
func kvmRoot(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp("", "kvm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	dir := filepath.Join(root, "run", "libvirt")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(dir, "libvirt-sock-ro"))
	if err != nil {
		t.Skip("unix socket not available: ", err)
	}
	t.Cleanup(func() { l.Close() })
	writeFiles(t, root, map[string]string{
		"proc/meminfo": "MemTotal:       32836968 kB\nMemFree:         1000000 kB\nMemAvailable:    6000000 kB\nSwapTotal:       4194300 kB\nSwapFree:        4000000 kB\n",
		"proc/loadavg": "1.25 0.98 0.80 2/900 12345\n",
	})
	return root
}

func TestKVMInventory(t *testing.T) {
	c := &Collector{Root: kvmRoot(t), Exec: kvmExec(t)}
	s := c.Collect(context.Background(), []string{ModKVM})
	if len(s.Errors) != 0 {
		t.Fatalf("errors: %v", s.Errors)
	}
	mod := s.Modules[ModKVM]
	var h KVMHost
	if err := json.Unmarshal(mod["host"], &h); err != nil || h.CPUs != 4 || h.MemoryKiB != 32836968 || h.Cores != 4 {
		t.Fatalf("host: %+v %v", h, err)
	}
	var a KVMDomain
	if err := json.Unmarshal(mod["vm:007bb643-2590-4997-a66a-4936c56e3226"], &a); err != nil {
		t.Fatalf("vm-a: %v (%v)", err, keys(mod))
	}
	if a.Name != "vm-a" || a.State != "running" || !a.Autostart || !a.Persistent || a.VCPUs != 2 || a.MaxMemoryKiB != 8388608 {
		t.Fatalf("vm-a: %+v", a)
	}
	if len(a.MACs) != 1 || a.MACs[0] != "52:54:00:2b:dd:2c" || !a.GuestAgent || a.Security != "apparmor" {
		t.Fatalf("vm-a details: %+v", a)
	}
	if len(a.Disks) != 2 || a.Disks[0].Source != "/var/lib/libvirt/images/vm-a.qcow2" || a.Graphics[0].Listen != "127.0.0.1" {
		t.Fatalf("vm-a devices: %+v", a)
	}
	var b KVMDomain
	if err := json.Unmarshal(mod["vm:11111111-2222-3333-4444-555555555555"], &b); err != nil {
		t.Fatal(err)
	}
	if b.State != "shutoff" || b.Autostart || b.MaxMemoryKiB != 16*1024*1024 || b.Graphics[0].Listen != "0.0.0.0" || b.GuestAgent {
		t.Fatalf("vm-b: %+v", b)
	}
	var p KVMPool
	if err := json.Unmarshal(mod["pool:default"], &p); err != nil || p.CapacityBytes != 981758361600 || p.Target != "/var/lib/libvirt/images" || !p.Autostart {
		t.Fatalf("pool: %+v %v", p, err)
	}
}

func keys(m map[string]json.RawMessage) []string {
	var r []string
	for k := range m {
		r = append(r, k)
	}
	return r
}

func TestKVMMetrics(t *testing.T) {
	c := &Collector{Root: kvmRoot(t), Exec: kvmExec(t)}
	m, err := c.CollectKVMMetrics(context.Background())
	if err != nil || m == nil {
		t.Fatalf("metrics: %v", err)
	}
	if m.Host.MemTotalKiB != 32836968 || m.Host.MemAvailableKiB != 6000000 || m.Host.CPUs != 4 || m.Host.Load1 != 1.25 {
		t.Fatalf("host: %+v", m.Host)
	}
	if len(m.Domains) != 2 || m.Domains[0].Name != "vm-a" || m.Domains[0].RSSKiB != 1960692 || m.Domains[0].DiskAllocationBytes != 21474836480 || m.Domains[1].State != "shutoff" {
		t.Fatalf("domains: %+v", m.Domains)
	}
	if len(m.Pools) != 1 || m.Pools[0].AllocationBytes != 223270264832 || m.Pools[0].Target != "/var/lib/libvirt/images" {
		t.Fatalf("pools: %+v", m.Pools)
	}
}

func TestKVMAbsentIsEmpty(t *testing.T) {
	c := &Collector{Root: t.TempDir(), Exec: kvmExec(t)}
	s := c.Collect(context.Background(), []string{ModKVM})
	if len(s.Errors) != 0 || len(s.Modules[ModKVM]) != 0 {
		t.Fatalf("expected empty module: %+v", s)
	}
	if m, err := c.CollectKVMMetrics(context.Background()); m != nil || err != nil {
		t.Fatalf("expected no metrics: %v %v", m, err)
	}
}

const kvmSnapshotList = ` Name             Creation Time               State
------------------------------------------------------------
 before upgrade   2026-11-02 09:15:00 +0100   running
 clean            2026-12-01 18:00:41 +0100   shutoff
`

func TestParseSnapshotList(t *testing.T) {
	s := parseSnapshotList(kvmSnapshotList)
	if len(s) != 2 || s[0].Name != "before upgrade" || s[0].CreatedAt != "2026-11-02T08:15:00Z" || s[0].State != "running" || s[1].Name != "clean" {
		t.Fatalf("snapshots: %+v", s)
	}
	if len(parseSnapshotList(" Name   Creation Time   State\n-----------\n\n")) != 0 {
		t.Fatal("empty table")
	}
}

// qcow2Fixture is a minimal qcow2 header: magic, version 3, backing file name, virtual size.
func qcow2Fixture(virtual uint64, backing string) []byte {
	b := make([]byte, 512)
	copy(b[0:4], []byte{0x51, 0x46, 0x49, 0xfb})
	b[7] = 3
	if backing != "" {
		binary.BigEndian.PutUint64(b[8:16], 104)
		binary.BigEndian.PutUint32(b[16:20], uint32(len(backing)))
		copy(b[104:], backing)
	}
	binary.BigEndian.PutUint64(b[24:32], virtual)
	return b
}

func TestKVMVolumesSnapshotsAndFsUsage(t *testing.T) {
	root := kvmRoot(t)
	img := filepath.Join(root, "var", "lib", "libvirt", "images")
	if err := os.MkdirAll(img, 0o755); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(img, "vm-a.qcow2"), qcow2Fixture(50<<30, "/var/lib/libvirt/images/base.qcow2"), 0o600))
	must(os.WriteFile(filepath.Join(img, "old-disk.img"), make([]byte, 4096), 0o600))
	must(os.WriteFile(filepath.Join(img, "ubuntu-24.04.iso"), []byte("iso"), 0o644))
	must(os.WriteFile(filepath.Join(img, ".lock"), nil, 0o600))
	must(os.Mkdir(filepath.Join(img, "subdir"), 0o755))
	base := kvmExec(t)
	exec := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "-r -c qemu:///system snapshot-list vm-a" {
			return []byte(kvmSnapshotList), nil
		}
		return base(ctx, name, args...)
	}
	c := &Collector{Root: root, Exec: exec}

	s := c.Collect(context.Background(), []string{ModKVM})
	var a, b KVMDomain
	must(json.Unmarshal(s.Modules[ModKVM]["vm:007bb643-2590-4997-a66a-4936c56e3226"], &a))
	must(json.Unmarshal(s.Modules[ModKVM]["vm:11111111-2222-3333-4444-555555555555"], &b))
	if len(a.Snapshots) != 2 || a.Snapshots[1].CreatedAt != "2026-12-01T17:00:41Z" || len(b.Snapshots) != 0 {
		t.Fatalf("snapshots: %+v / %+v", a.Snapshots, b.Snapshots)
	}

	m, err := c.CollectKVMMetrics(context.Background())
	if err != nil || m == nil {
		t.Fatalf("metrics: %v", err)
	}
	if len(m.Volumes) != 3 {
		t.Fatalf("volumes: %+v", m.Volumes)
	}
	by := map[string]KVMVolume{}
	for _, v := range m.Volumes {
		by[filepath.Base(v.Path)] = v
	}
	q := by["vm-a.qcow2"]
	if q.Format != "qcow2" || q.VirtualBytes != 50<<30 || q.Backing != "/var/lib/libvirt/images/base.qcow2" || q.Path != "/var/lib/libvirt/images/vm-a.qcow2" || q.Pool != "default" {
		t.Fatalf("qcow2: %+v", q)
	}
	if r := by["old-disk.img"]; r.Format != "raw" || r.VirtualBytes != 4096 || r.ModifiedAt == "" {
		t.Fatalf("raw: %+v", r)
	}
	if by["ubuntu-24.04.iso"].Format != "iso" {
		t.Fatalf("iso: %+v", by["ubuntu-24.04.iso"])
	}
	// the pool directory exists: real filesystem usage replaces libvirt's cached pool-info
	if p := m.Pools[0]; p.CapacityBytes <= 0 || p.CapacityBytes == 981758361600 || p.AvailableBytes > p.CapacityBytes {
		t.Fatalf("pool usage: %+v", p)
	}
}

func TestParseCheckpointList(t *testing.T) {
	out := ` Name              Creation Time
-----------------------------------------------
 virtnbdbackup.1   2026-12-19 02:00:03 +0100
 virtnbdbackup.0   2026-12-18 02:00:01 +0100
`
	cp := parseCheckpointList(out)
	if len(cp) != 2 || cp[0].Name != "virtnbdbackup.0" || cp[1].CreatedAt != "2026-12-19T01:00:03Z" {
		t.Fatalf("checkpoints: %+v", cp)
	}
}

func TestLibvirtHardeningFacts(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"/etc/libvirt/qemu.conf":     "# security_driver = \"selinux\"\nsecurity_driver = [ \"none\" ]\nuser = \"root\"\nvnc_listen = \"0.0.0.0\" # all\n",
		"/etc/libvirt/libvirtd.conf": "listen_tcp = 1\nauth_tcp = \"none\"\nunix_sock_rw_perms = \"0777\"\n",
		"/etc/group":                 "root:x:0:\nlibvirt:x:120:admin,backup\n",
		"/etc/systemd/system/sockets.target.wants/libvirtd-tcp.socket": "",
		"/var/lib/libvirt/images/ubuntu.iso":                           "iso",
		"/var/lib/libvirt/images/vm.qcow2":                             "x",
	})
	if err := os.Chmod(filepath.Join(root, "var/lib/libvirt/images/vm.qcow2"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &Collector{Root: root, Exec: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no") }}
	s := c.Collect(context.Background(), []string{ModHardening})
	f := func(k string) string {
		var x Fact
		if err := json.Unmarshal(s.Modules[ModHardening][k], &x); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		return x.V
	}
	want := map[string]string{
		"libvirt.present": "true", "libvirt.qemu.security_driver": "none", "libvirt.qemu.user": "root", "libvirt.qemu.vnc_listen": "0.0.0.0",
		"libvirt.qemu.spice_listen": "-", "libvirt.daemon.listen_tcp": "1", "libvirt.daemon.auth_tcp": "none", "libvirt.daemon.unix_sock_rw_perms": "0777",
		"libvirt.socket.tcp": "true", "libvirt.socket.tls": "false", "libvirt.images.worldReadable": "1", "libvirt.group.members": "admin,backup",
	}
	for k, v := range want {
		if got := f(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	// without /etc/libvirt no libvirt facts
	c2 := &Collector{Root: t.TempDir(), Exec: c.Exec}
	if _, ok := c2.Collect(context.Background(), []string{ModHardening}).Modules[ModHardening]["libvirt.present"]; ok {
		t.Fatal("libvirt facts on a host without libvirt")
	}
}
