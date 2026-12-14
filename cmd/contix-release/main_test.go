package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// release prepares a signed release directory with a fake program and returns (dir, public key file).
func release(t *testing.T) (string, string) {
	t.Helper()
	tmp := t.TempDir()
	key, pub, dir := filepath.Join(tmp, "k", "release.key"), filepath.Join(tmp, "release.pub"), filepath.Join(tmp, "dist")
	must(t, os.MkdirAll(dir, 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "contix-agent-linux-amd64"), []byte("program"), 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "contix-agent-linux-amd64.cdx.json"), []byte("{}"), 0o644))
	for _, a := range [][]string{{"keygen", "--key", key, "--pub", pub}, {"sums", dir}, {"sign", "--key", key, dir}, {"verify", "--pub", pub, dir}} {
		if code, out := runOut(a...); code != 0 {
			t.Fatalf("%v: %s", a, out)
		}
	}
	return dir, pub
}

func runOut(args ...string) (int, string) {
	var o, e bytes.Buffer
	code := run(args, &o, &e)
	return code, o.String() + e.String()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSignAndVerify(t *testing.T) {
	dir, pub := release(t)
	fi, err := os.Stat(filepath.Join(filepath.Dir(pub), "k", "release.key"))
	must(t, err)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode %v", fi.Mode().Perm())
	}
	// the key is never overwritten
	if code, out := runOut("keygen", "--key", filepath.Join(filepath.Dir(pub), "k", "release.key"), "--pub", pub+".2"); code == 0 || !strings.Contains(out, "never overwritten") {
		t.Fatalf("keygen overwrote the key: %s", out)
	}
	// changed program → verification fails
	must(t, os.WriteFile(filepath.Join(dir, "contix-agent-linux-amd64"), []byte("program!"), 0o755))
	if code, out := runOut("verify", "--pub", pub, dir); code == 0 || !strings.Contains(out, "mismatch") {
		t.Fatalf("tampered program verified: %s", out)
	}
	// signing refuses sums that do not match the files
	if code, _ := runOut("sign", "--key", filepath.Join(filepath.Dir(pub), "k", "release.key"), dir); code == 0 {
		t.Fatal("signed stale SHA256SUMS")
	}
}

func TestVerifyRejectsOtherKeyAndExtraFile(t *testing.T) {
	dir, _ := release(t)
	_, otherPub := release(t)
	if code, out := runOut("verify", "--pub", otherPub, dir); code == 0 || !strings.Contains(out, "signature is not valid") {
		t.Fatalf("foreign key accepted: %s", out)
	}
	dir2, pub2 := release(t)
	must(t, os.WriteFile(filepath.Join(dir2, "extra"), []byte("x"), 0o644))
	if code, out := runOut("verify", "--pub", pub2, dir2); code == 0 || !strings.Contains(out, "lists 2 files") {
		t.Fatalf("unlisted file accepted: %s", out)
	}
	// sums replaces a stale signature
	must(t, os.Remove(filepath.Join(dir2, "extra")))
	if code, _ := runOut("sums", dir2); code != 0 {
		t.Fatal("sums failed")
	}
	if _, err := os.Stat(filepath.Join(dir2, sigFile)); !os.IsNotExist(err) {
		t.Fatal("stale signature kept after sums")
	}
}

func TestOpenSSLCompatibility(t *testing.T) {
	if out, err := exec.Command("openssl", "version").Output(); err != nil || !strings.HasPrefix(string(out), "OpenSSL 3") {
		t.Skip("OpenSSL 3 not available")
	}
	dir, pub := release(t)
	out, err := exec.Command("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin",
		"-in", filepath.Join(dir, sumsFile), "-sigfile", filepath.Join(dir, sigFile)).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Signature Verified Successfully") {
		t.Fatalf("openssl: %v %s", err, out)
	}
}

// The installers' verify_release must accept a genuine release and refuse changes, a missing signature
// and a foreign key, before the program is ever executed.
func TestInstallerVerification(t *testing.T) {
	if out, err := exec.Command("openssl", "version").Output(); err != nil || !strings.HasPrefix(string(out), "OpenSSL 3") {
		t.Skip("OpenSSL 3 not available")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "packaging", "verify-release.sh"))
	must(t, err)
	check := func(dir, pub, bin string, env ...string) (bool, string) {
		pk := t.TempDir()
		if pub != "" {
			b, err := os.ReadFile(pub)
			must(t, err)
			must(t, os.WriteFile(filepath.Join(pk, "release.pub"), b, 0o644))
		}
		cmd := exec.Command("sh", "-c", `set -eu; DIR="$1"; die() { echo "✖ $*"; exit 1; }; . "$2"; verify_release "$3"`, "sh", pk, script, bin)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		return err == nil, string(out)
	}
	dir, pub := release(t)
	bin := filepath.Join(dir, "contix-agent-linux-amd64")
	if ok, out := check(dir, pub, bin); !ok || !strings.Contains(out, "podpis vydání ověřen") {
		t.Fatalf("genuine release refused: %s", out)
	}
	// renamed copy next to the sums is still the same program
	must(t, os.Link(bin, filepath.Join(dir, "contix-agent")))
	if ok, out := check(dir, pub, filepath.Join(dir, "contix-agent")); !ok {
		t.Fatalf("renamed program refused: %s", out)
	}
	must(t, os.Remove(filepath.Join(dir, "contix-agent")))
	// the SBOM is signed too but is not a program
	if ok, out := check(dir, pub, filepath.Join(dir, "contix-agent-linux-amd64.cdx.json")); ok || !strings.Contains(out, "neodpovídá") {
		t.Fatalf("non-program accepted: %s", out)
	}
	_, other := release(t)
	if ok, out := check(dir, other, bin); ok || !strings.Contains(out, "neplatný podpis") {
		t.Fatalf("foreign key accepted: %s", out)
	}
	if ok, out := check(dir, "", bin); ok || !strings.Contains(out, "release.pub") {
		t.Fatalf("missing public key accepted: %s", out)
	}
	must(t, os.WriteFile(bin, []byte("changed"), 0o755))
	if ok, out := check(dir, pub, bin); ok || !strings.Contains(out, "neodpovídá") {
		t.Fatalf("changed program accepted: %s", out)
	}
	if ok, out := check(dir, "", bin, "NO_VERIFY=1"); !ok || !strings.Contains(out, "přeskočeno") {
		t.Fatalf("--no-verify: %s", out)
	}
	must(t, os.Remove(filepath.Join(dir, sigFile)))
	if ok, out := check(dir, pub, bin); ok || !strings.Contains(out, "SHA256SUMS.sig") {
		t.Fatalf("missing signature accepted: %s", out)
	}
}

func TestSBOMFromBuildInfo(t *testing.T) {
	exe, err := os.Executable()
	must(t, err)
	a, err := BuildSBOM(exe, "v9.9.9", "2026-12-14T10:00:00Z")
	must(t, err)
	b, err := BuildSBOM(exe, "v9.9.9", "2026-12-14T10:00:00Z")
	must(t, err)
	if !bytes.Equal(a, b) {
		t.Fatal("SBOM is not deterministic")
	}
	var bom map[string]any
	must(t, json.Unmarshal(a, &bom))
	if bom["bomFormat"] != "CycloneDX" || bom["specVersion"] != "1.5" || !strings.HasPrefix(bom["serialNumber"].(string), "urn:uuid:") {
		t.Fatalf("header: %v", bom)
	}
	meta := bom["metadata"].(map[string]any)
	comp := meta["component"].(map[string]any)
	sum, _ := fileSHA256(exe)
	if comp["version"] != "v9.9.9" || comp["hashes"].([]any)[0].(map[string]any)["content"] != sum {
		t.Fatalf("component: %v", comp)
	}
	if !strings.Contains(string(a), `"pkg:golang/std@`) {
		t.Fatal("Go standard library missing")
	}
	if _, err := BuildSBOM(exe, "v1", "yesterday"); err == nil {
		t.Fatal("bad timestamp accepted")
	}
}
