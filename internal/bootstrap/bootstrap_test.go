package bootstrap

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aead.dev/minisign"

	"ilzam.dev/kardus/internal/hostfacts"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/testhost"
	"ilzam.dev/kardus/internal/xdg"
)

func keyPair(t *testing.T) (string, minisign.PrivateKey) {
	t.Helper()
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	text, err := pub.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	return string(text), priv
}

func TestVerifyAcceptsOnlyMatchingSignatures(t *testing.T) {
	pub, priv := keyPair(t)
	otherPub, _ := keyPair(t)
	bin := []byte("static linux host agent")
	sig := minisign.Sign(priv, bin)

	if err := Verify(pub, bin, sig); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	for name, tc := range map[string]struct {
		key      string
		bin, sig []byte
	}{
		"tampered binary": {pub, []byte("static linux host agenT"), sig},
		"wrong key":       {otherPub, bin, sig},
		"garbage sig":     {pub, bin, []byte("not a signature")},
		"no key":          {"", bin, sig},
	} {
		if err := Verify(tc.key, tc.bin, tc.sig); spec.ExitCode(err) != spec.ExitPolicyTrust {
			t.Fatalf("%s: err=%v, want policy error", name, err)
		}
	}
}

func TestAgentSourceLoad(t *testing.T) {
	pub, priv := keyPair(t)
	dir := t.TempDir()
	paths := xdg.Paths{CacheHome: dir}
	bin := []byte("agent bytes")

	cache := paths.AgentCacheDir("0.2.0")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cache, AssetName("arm64")), bin, 0o600)
	_ = os.WriteFile(filepath.Join(cache, AssetName("arm64")+".minisig"), minisign.Sign(priv, bin), 0o600)

	src := AgentSource{Paths: paths, Version: "0.2.0", PublicKey: pub}
	if got, err := src.Load(context.Background(), "arm64"); err != nil || string(got) != "agent bytes" {
		t.Fatalf("cached load = %q, %v", got, err)
	}
	if _, err := src.Load(context.Background(), "amd64"); spec.ExitCode(err) != spec.ExitPrerequisite {
		t.Fatalf("missing cache without download URL: %v", err)
	}
	if _, err := src.Load(context.Background(), "riscv64"); spec.ExitCode(err) != spec.ExitPrerequisite {
		t.Fatalf("unsupported arch: %v", err)
	}

	local := filepath.Join(dir, "local-agent-bin")
	_ = os.WriteFile(local, bin, 0o700)
	if _, err := (AgentSource{LocalBinary: local, PublicKey: pub}).Load(context.Background(), "amd64"); spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("unsigned local binary on release build: %v", err)
	}
	var warn strings.Builder
	if _, err := (AgentSource{LocalBinary: local, AllowUnsigned: true, Warn: &warn}).Load(context.Background(), "amd64"); err != nil || !strings.Contains(warn.String(), "UNSIGNED") {
		t.Fatalf("unsigned dev upload: err=%v warn=%q", err, warn.String())
	}
	_ = os.WriteFile(local+".minisig", minisign.Sign(priv, []byte("other")), 0o600)
	if _, err := (AgentSource{LocalBinary: local, PublicKey: pub, AllowUnsigned: true}).Load(context.Background(), "amd64"); spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("bad signature must fail even on dev builds: %v", err)
	}
}

func TestPushVerifiesHashAndNeverOverwrites(t *testing.T) {
	h := testhost.New(t.TempDir())
	h.Noise = "noisy bashrc without newline"
	tr := &testhost.Transport{Hosts: map[string]*testhost.Host{"dev@vps": h}}
	ctx := context.Background()

	h.CorruptUpload = true
	if err := Push(ctx, tr, "dev@vps", "/home/dev", "0.2.0", []byte("agent")); spec.ExitCode(err) != spec.ExitTransport {
		t.Fatalf("corrupted upload: %v", err)
	}
	if h.Installed["0.2.0"] {
		t.Fatal("corrupted binary installed")
	}
	for p := range h.Files {
		if strings.Contains(p, "kardus.tmp-") {
			t.Fatalf("temp file left behind: %s", p)
		}
	}

	h.CorruptUpload = false
	if err := Push(ctx, tr, "dev@vps", "/home/dev", "0.2.0", []byte("agent")); err != nil {
		t.Fatalf("push: %v", err)
	}
	final := "/home/dev/.local/share/kardus/agent/0.2.0/kardus"
	if !h.Installed["0.2.0"] || string(h.Files[final]) != "agent" {
		t.Fatalf("installed=%v file=%q", h.Installed, h.Files[final])
	}

	// A second push of the same version leaves the installed binary untouched.
	if err := Push(ctx, tr, "dev@vps", "/home/dev", "0.2.0", []byte("different")); err != nil {
		t.Fatal(err)
	}
	if string(h.Files[final]) != "agent" {
		t.Fatal("existing host agent version was overwritten")
	}
	if err := Push(ctx, tr, "dev@vps", "/home/dev; rm -rf /", "0.2.0", nil); err == nil {
		t.Fatal("Push accepted an unsafe home path")
	}
}

// Boxes bind-mount the agent binary, and under --userns=auto box root gets only the
// "other" permission bits, so the binary must be 0755 inside a 0700 version directory.
func TestPushInstallsExecutableBinaryInPrivateDirectory(t *testing.T) {
	h := testhost.New(t.TempDir())
	tr := &testhost.Transport{Hosts: map[string]*testhost.Host{"dev@vps": h}}
	ctx := context.Background()
	dir := "/home/dev/.local/share/kardus/agent/0.2.0"
	final := dir + "/kardus"

	if err := Push(ctx, tr, "dev@vps", "/home/dev", "0.2.0", []byte("agent")); err != nil {
		t.Fatal(err)
	}
	var mkdir, chmod []string
	for _, c := range h.Calls() {
		switch c[0] {
		case "mkdir":
			mkdir = c
		case "chmod":
			chmod = c
		}
	}
	if !slices.Equal(mkdir, []string{"mkdir", "-p", "-m", "0700", dir}) {
		t.Fatalf("version directory: %v", mkdir)
	}
	if len(chmod) != 3 || chmod[1] != "0755" || !strings.HasPrefix(chmod[2], dir+"/kardus.tmp-") {
		t.Fatalf("binary mode: %v", chmod)
	}

	// A version pushed before the 0755 rule is fixed in place on the next push.
	h.Commands = nil
	if err := Push(ctx, tr, "dev@vps", "/home/dev", "0.2.0", []byte("agent")); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(h.Calls(), func(c []string) bool { return slices.Equal(c, []string{"chmod", "0755", final}) }) {
		t.Fatalf("existing binary was not made executable: %v", h.Calls())
	}
}

func TestRunProbeIgnoresLoginNoise(t *testing.T) {
	h := testhost.New(t.TempDir())
	h.Noise = "Last login: today from 10.0.0.1 (no newline)"
	h.Uname = "aarch64"
	tr := &testhost.Transport{Hosts: map[string]*testhost.Host{"dev@vps": h}}
	p, err := RunProbe(context.Background(), tr, "dev@vps")
	if err != nil {
		t.Fatal(err)
	}
	if p.Home != "/home/dev" || p.User != "dev" || p.UID != "1000" || p.Arch != "arm64" || p.OS.ID != "ubuntu" ||
		p.PodmanVersion != "5.2.1" || !p.Linger || !p.CgroupV2 || len(p.SubUID) != 1 {
		t.Fatalf("probe = %+v", p)
	}
	if problems := Assess(p); len(problems) != 0 {
		t.Fatalf("ready host has problems: %+v", problems)
	}
	if home, arch, err := HomeAndArch(context.Background(), tr, "dev@vps"); err != nil || home != "/home/dev" || arch != "arm64" {
		t.Fatalf("HomeAndArch = %q %q %v", home, arch, err)
	}
}

func TestPlanPerDistro(t *testing.T) {
	base := Probe{User: "dev", UID: "1000", Arch: "amd64", Systemd: true, CgroupV2: true,
		SubUID: []hostfacts.SubIDRange{{Owner: "bob", Start: 100000, Count: 65536}}}
	cases := []struct {
		id, ver  string
		first    string
		noteWant string
	}{
		{"ubuntu", "24.04", "sudo apt-get update", ""},
		{"ubuntu", "22.04", "sudo usermod", "Podman below 4.9"},
		{"debian", "13", "sudo apt-get update", ""},
		{"debian", "12", "sudo usermod", "Podman below 4.9"},
		{"rocky", "9.4", "sudo dnf install -y podman passt", ""},
		{"fedora", "41", "sudo dnf install -y podman passt", ""},
		{"arch", "", "sudo pacman -S --noconfirm podman passt", ""},
		{"alpine", "3.20", "sudo apk add podman shadow-uidmap", "Layer 1 only"},
	}
	for _, c := range cases {
		p := base
		p.OS = hostfacts.OSRelease{ID: c.id, VersionID: c.ver}
		cmds, note := Plan(p)
		if len(cmds) == 0 || !strings.HasPrefix(strings.Join(cmds[0], " "), c.first) {
			t.Fatalf("%s %s: first command = %v", c.id, c.ver, cmds)
		}
		if c.noteWant != "" && !strings.Contains(note, c.noteWant) {
			t.Fatalf("%s %s: note = %q", c.id, c.ver, note)
		}
		var usermod []string
		for _, cmd := range cmds {
			if cmd[1] == "usermod" {
				usermod = cmd
			}
		}
		// New ranges start after every existing range so they never overlap.
		if !slices.Equal(usermod, []string{"sudo", "usermod", "--add-subuids", "165536-820895", "--add-subgids", "165536-820895", "dev"}) {
			t.Fatalf("%s: usermod = %v", c.id, usermod)
		}
		if !slices.ContainsFunc(cmds, func(c []string) bool { return strings.Join(c, " ") == "sudo loginctl enable-linger dev" }) {
			t.Fatalf("%s: missing linger command in %v", c.id, cmds)
		}
	}

	ready := base
	ready.PodmanFound, ready.PodmanVersion, ready.Linger = true, "4.9.3", true
	ready.SubUID = []hostfacts.SubIDRange{{Owner: "dev", Start: 100000, Count: 655360}}
	if cmds, _ := Plan(ready); len(cmds) != 0 {
		t.Fatalf("ready host plan = %v", cmds)
	}
}

func TestLastLineAndFileSection(t *testing.T) {
	if got := LastLine([]byte("noise\n/home/dev\n")); got != "/home/dev" {
		t.Fatalf("LastLine = %q", got)
	}
	out := []byte("motd==> /dev/null <==\n\n==> /etc/subuid <==\ndev:100000:65536\n")
	data, ok := FileSection(out, "/etc/subuid")
	if !ok || string(data) != "dev:100000:65536\n" {
		t.Fatalf("FileSection = %q %v", data, ok)
	}
	if _, ok := FileSection([]byte("==> /dev/null <==\n"), "/etc/subuid"); ok {
		t.Fatal("FileSection found a missing file")
	}
}
