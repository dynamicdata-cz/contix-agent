// Command contix-release prepares a signed release of contix-agent (CRA, CONTIX ADR-182):
// a publisher key pair, CycloneDX SBOMs, SHA256SUMS and an Ed25519 signature of SHA256SUMS.
//
// The signature is plain Ed25519 over the bytes of SHA256SUMS, so it can be verified with
// OpenSSL 3 without this tool:
//
//	openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
//
// The private key never belongs in a repository; keep it outside (default ~/.config/contix-release).
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	sumsFile = "SHA256SUMS"
	sigFile  = "SHA256SUMS.sig"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	var err error
	switch args[0] {
	case "keygen":
		err = keygenCmd(args[1:], stdout)
	case "sbom":
		err = sbomCmd(args[1:], stdout)
	case "sums":
		err = sumsCmd(args[1:], stdout)
	case "sign":
		err = signCmd(args[1:], stdout)
	case "verify":
		err = verifyCmd(args[1:], stdout)
	case "fingerprint":
		err = fingerprintCmd(args[1:], stdout)
	default:
		usage(stderr)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "contix-release:", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `usage:
  contix-release keygen [--key ~/.config/contix-release/release.key] [--pub packaging/release.pub]
  contix-release sbom --version v0.4.0 [--timestamp 2026-12-14T10:00:00Z] BINARY...   (writes BINARY.cdx.json)
  contix-release sums DIR                                                            (writes DIR/SHA256SUMS)
  contix-release sign [--key ~/.config/contix-release/release.key] DIR               (writes DIR/SHA256SUMS.sig)
  contix-release verify [--pub packaging/release.pub] DIR
  contix-release fingerprint [--pub packaging/release.pub]`)
}

// defaultKeyPath is ~/.config/contix-release/release.key on every system (also macOS).
func defaultKeyPath() string {
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".config", "contix-release", "release.key")
	}
	return "release.key"
}

// ---------- keys ----------

func keygenCmd(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	keyPath := fs.String("key", defaultKeyPath(), "private key file (PKCS#8 PEM, 0600)")
	pubPath := fs.String("pub", filepath.Join("packaging", "release.pub"), "public key file (PKIX PEM)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*keyPath); err == nil {
		return fmt.Errorf("%s already exists – the publisher key is never overwritten", *keyPath)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*keyPath), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(*keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: privDER}); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	pubPEM, err := encodePublic(pub)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*pubPath, pubPEM, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "private key: %s (keep it outside every repository, back it up offline)\npublic key:  %s\nfingerprint: %s\n", *keyPath, *pubPath, Fingerprint(pub))
	return nil
}

func encodePublic(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// Fingerprint returns SHA256:<hex> of the DER public key (same as `openssl pkey -pubin -outform DER | sha256sum`).
func Fingerprint(pub ed25519.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	s := sha256.Sum256(der)
	return "SHA256:" + hex.EncodeToString(s[:])
}

func readPrivate(path string) (ed25519.PrivateKey, error) {
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by others (chmod 600)", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: not a PKCS#8 PEM private key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 key", path)
	}
	return priv, nil
}

func readPublic(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("%s: not a PEM public key", path)
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 key", path)
	}
	return pub, nil
}

// ---------- SHA256SUMS ----------

// releaseFiles lists the files of a release directory that SHA256SUMS covers (everything except the sums and signature).
func releaseFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || n == sumsFile || n == sigFile || strings.HasPrefix(n, ".") {
			continue
		}
		out = append(out, n)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no release files", dir)
	}
	return out, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sumsCmd(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: contix-release sums DIR")
	}
	dir := args[0]
	files, err := releaseFiles(dir)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	for _, n := range files {
		s, err := fileSHA256(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		fmt.Fprintf(&buf, "%s  %s\n", s, n)
	}
	// stale signature of older sums must not survive
	_ = os.Remove(filepath.Join(dir, sigFile))
	if err := os.WriteFile(filepath.Join(dir, sumsFile), buf.Bytes(), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s: %d files\n", filepath.Join(dir, sumsFile), len(files))
	return nil
}

func signCmd(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", defaultKeyPath(), "private key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: contix-release sign [--key FILE] DIR")
	}
	dir := fs.Arg(0)
	priv, err := readPrivate(*keyPath)
	if err != nil {
		return err
	}
	// sign only sums that still match the files
	if err := checkSums(dir); err != nil {
		return err
	}
	sums, err := os.ReadFile(filepath.Join(dir, sumsFile))
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, sums)
	if err := os.WriteFile(filepath.Join(dir, sigFile), sig, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s signed with %s\n", filepath.Join(dir, sumsFile), Fingerprint(priv.Public().(ed25519.PublicKey)))
	return nil
}

// checkSums verifies that SHA256SUMS lists exactly the release files with matching hashes.
func checkSums(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, sumsFile))
	if err != nil {
		return err
	}
	want := map[string]string{}
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		h, n, ok := strings.Cut(line, "  ")
		if !ok || len(h) != 64 || n == "" {
			return fmt.Errorf("%s: bad line %q", sumsFile, line)
		}
		want[n] = h
	}
	files, err := releaseFiles(dir)
	if err != nil {
		return err
	}
	if len(files) != len(want) {
		return fmt.Errorf("%s lists %d files, directory has %d (run sums again)", sumsFile, len(want), len(files))
	}
	for _, n := range files {
		h, ok := want[n]
		if !ok {
			return fmt.Errorf("%s is not in %s", n, sumsFile)
		}
		got, err := fileSHA256(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		if got != h {
			return fmt.Errorf("%s: SHA-256 mismatch", n)
		}
	}
	return nil
}

func verifyCmd(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubPath := fs.String("pub", filepath.Join("packaging", "release.pub"), "public key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: contix-release verify [--pub FILE] DIR")
	}
	dir := fs.Arg(0)
	pub, err := readPublic(*pubPath)
	if err != nil {
		return err
	}
	sums, err := os.ReadFile(filepath.Join(dir, sumsFile))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(dir, sigFile))
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, sums, sig) {
		return fmt.Errorf("%s: signature is not valid for %s", sigFile, Fingerprint(pub))
	}
	if err := checkSums(dir); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "OK: %s signed by %s, all files match\n", dir, Fingerprint(pub))
	return nil
}

func fingerprintCmd(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	pubPath := fs.String("pub", filepath.Join("packaging", "release.pub"), "public key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, err := readPublic(*pubPath)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, Fingerprint(pub))
	return nil
}

// ---------- SBOM (CycloneDX 1.5) ----------

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}
type cdxLicense struct {
	License struct {
		ID string `json:"id"`
	} `json:"license"`
}
type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type cdxComponent struct {
	Type       string        `json:"type"`
	BomRef     string        `json:"bom-ref"`
	Supplier   *cdxOrg       `json:"supplier,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version"`
	Purl       string        `json:"purl,omitempty"`
	Hashes     []cdxHash     `json:"hashes,omitempty"`
	Licenses   []cdxLicense  `json:"licenses,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}
type cdxOrg struct {
	Name string   `json:"name"`
	URL  []string `json:"url,omitempty"`
}
type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}
type cdxBOM struct {
	BomFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Version      int    `json:"version"`
	Metadata     struct {
		Timestamp string `json:"timestamp"`
		Tools     struct {
			Components []cdxComponent `json:"components"`
		} `json:"tools"`
		Component cdxComponent `json:"component"`
		Supplier  cdxOrg       `json:"supplier"`
	} `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

var publisher = cdxOrg{Name: "DynamicData, s.r.o.", URL: []string{"https://dynamicdata.cz"}}

// BuildSBOM describes one built binary from its embedded Go build information.
// The output is deterministic for the same binary, version and timestamp (reproducible releases).
func BuildSBOM(binary, version, timestamp string) ([]byte, error) {
	bi, err := buildinfo.ReadFile(binary)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", binary, err)
	}
	sum, err := fileSHA256(binary)
	if err != nil {
		return nil, err
	}
	settings := map[string]string{}
	for _, s := range bi.Settings {
		settings[s.Key] = s.Value
	}
	if timestamp == "" {
		timestamp = settings["vcs.time"]
	}
	if timestamp == "" {
		return nil, errors.New("no timestamp: pass --timestamp (build has no vcs.time)")
	}
	if _, err := time.Parse(time.RFC3339, timestamp); err != nil {
		return nil, fmt.Errorf("timestamp %q is not RFC 3339", timestamp)
	}
	name := filepath.Base(binary)
	mainPath := bi.Main.Path
	if mainPath == "" {
		mainPath = bi.Path
	}
	var b cdxBOM
	b.BomFormat, b.SpecVersion, b.Version = "CycloneDX", "1.5", 1
	// deterministic serial number from the binary hash (UUID layout, version 5 bits)
	u := sha256.Sum256([]byte("contix-release:" + sum))
	u[6], u[8] = (u[6]&0x0f)|0x50, (u[8]&0x3f)|0x80
	b.SerialNumber = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	b.Metadata.Timestamp = timestamp
	b.Metadata.Tools.Components = []cdxComponent{{Type: "application", BomRef: "tool:contix-release", Name: "contix-release", Version: version}}
	b.Metadata.Supplier = publisher
	props := []cdxProperty{{Name: "contix:binary", Value: name}}
	for _, k := range []string{"GOOS", "GOARCH", "CGO_ENABLED", "-trimpath", "vcs.revision", "vcs.modified"} {
		if v, ok := settings[k]; ok {
			props = append(props, cdxProperty{Name: "go:build:" + k, Value: v})
		}
	}
	lic := cdxLicense{}
	lic.License.ID = "AGPL-3.0-only"
	mainRef := "pkg:golang/" + mainPath + "@" + version
	b.Metadata.Component = cdxComponent{
		Type: "application", BomRef: mainRef, Supplier: &publisher, Name: "contix-agent", Version: version,
		Purl: mainRef, Hashes: []cdxHash{{Alg: "SHA-256", Content: sum}}, Licenses: []cdxLicense{lic}, Properties: props,
	}
	goVer := strings.TrimPrefix(bi.GoVersion, "go")
	stdRef := "pkg:golang/std@" + goVer
	b.Components = []cdxComponent{{Type: "library", BomRef: stdRef, Name: "std", Version: goVer, Purl: stdRef,
		Properties: []cdxProperty{{Name: "go:toolchain", Value: bi.GoVersion}}}}
	deps := []string{stdRef}
	for _, d := range bi.Deps {
		m := d
		if d.Replace != nil {
			m = d.Replace
		}
		ref := "pkg:golang/" + m.Path + "@" + m.Version
		c := cdxComponent{Type: "library", BomRef: ref, Name: m.Path, Version: m.Version, Purl: ref}
		if m.Sum != "" {
			c.Properties = []cdxProperty{{Name: "go:module:sum", Value: m.Sum}}
		}
		b.Components = append(b.Components, c)
		deps = append(deps, ref)
	}
	sort.Slice(b.Components[1:], func(i, j int) bool { return b.Components[1+i].Name < b.Components[1+j].Name })
	sort.Strings(deps)
	b.Dependencies = []cdxDependency{{Ref: mainRef, DependsOn: deps}}
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func sbomCmd(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	version := fs.String("version", "", "release version (e.g. v0.4.0)")
	ts := fs.String("timestamp", "", "RFC 3339 timestamp (default: commit time embedded in the binary)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version == "" || fs.NArg() == 0 {
		return errors.New("usage: contix-release sbom --version vX.Y.Z BINARY...")
	}
	for _, bin := range fs.Args() {
		out, err := BuildSBOM(bin, *version, *ts)
		if err != nil {
			return err
		}
		if err := os.WriteFile(bin+".cdx.json", out, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s.cdx.json\n", bin)
	}
	return nil
}
