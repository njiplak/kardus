package tarstream

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type ent struct {
	name string
	tf   byte
	link string
	body string
	mode int64
}

func mkTar(tb testing.TB, ents ...ent) []byte {
	tb.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range ents {
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{Name: e.name, Typeflag: e.tf, Linkname: e.link, Mode: mode}
		if e.tf == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			tb.Fatal(err)
		}
		if e.tf == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				tb.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

// resolveOS follows target from the real directory base the way the kernel does. Missing
// parts resolve lexically, so a dangling link reports where it would point. ok is false for
// a symlink loop, which never resolves.
func resolveOS(base, target string, hops int) (resolved string, ok bool) {
	cur := base
	if filepath.IsAbs(target) {
		cur = string(filepath.Separator)
	}
	for _, part := range strings.Split(target, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		info, err := os.Lstat(next)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		if hops >= 255 {
			return "", false
		}
		link, err := os.Readlink(next)
		if err != nil {
			return "", false
		}
		if cur, ok = resolveOS(cur, link, hops+1); !ok {
			return "", false
		}
	}
	return cur, true
}

// assertLinksConfined fails when any symlink under dest resolves outside dest, following
// chains of links (docs/02-security-and-os-portability.md section 7.2, rule 3).
func assertLinksConfined(t *testing.T, dest string) {
	t.Helper()
	realDest, err := filepath.EvalSymlinks(dest)
	if err != nil {
		return
	}
	_ = filepath.WalkDir(realDest, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		link, err := os.Readlink(p)
		if err != nil {
			return nil
		}
		resolved, ok := resolveOS(filepath.Dir(p), link, 0)
		if ok && resolved != realDest && !strings.HasPrefix(resolved, realDest+string(filepath.Separator)) {
			t.Fatalf("symlink %s -> %q resolves outside dest to %s", p, link, resolved)
		}
		return nil
	})
}

// assertNoProtectedPaths fails when extraction created a workstation control path in dest.
func assertNoProtectedPaths(t *testing.T, dest string) {
	t.Helper()
	_ = filepath.WalkDir(dest, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || p == dest {
			return nil
		}
		rel, err := filepath.Rel(dest, p)
		if err != nil {
			return nil
		}
		if prefix, ok := protectedPath(filepath.ToSlash(rel)); ok {
			t.Fatalf("extraction created protected path %q", prefix)
		}
		return nil
	})
}

func TestExtractSkipsProtectedWorkstationPaths(t *testing.T) {
	dest := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dest, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	origConfig := "[core]\n\tbare = false\n"
	if err := os.WriteFile(filepath.Join(dest, ".git", "config"), []byte(origConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	evil := "[core]\n\tfsmonitor = touch pwned\n"
	data := mkTar(t,
		ent{name: ".git/", tf: tar.TypeDir, mode: 0o755},
		ent{name: ".git/config", tf: tar.TypeReg, body: evil},
		ent{name: ".git/hooks/pre-commit", tf: tar.TypeReg, body: "#!/bin/sh\ntouch pwned\n", mode: 0o755},
		ent{name: ".GIT/config", tf: tar.TypeReg, body: evil},
		ent{name: ".g\u200cit/config", tf: tar.TypeReg, body: evil},
		ent{name: ".git./config", tf: tar.TypeReg, body: evil},
		ent{name: "sub/.git", tf: tar.TypeReg, body: "gitdir: ../evil\n"},
		ent{name: ".hg/hgrc", tf: tar.TypeReg, body: "[hooks]\npre-status = touch pwned\n"},
		ent{name: "kardus.yml", tf: tar.TypeReg, body: "version: 1\n"},
		ent{name: "Kardus.Local.yml", tf: tar.TypeReg, body: "version: 1\n"},
		ent{name: "sub/kardus.local.yml", tf: tar.TypeReg, body: "version: 1\n"},
		// A hard link to a protected file would let the next entry write through it.
		ent{name: "alias", tf: tar.TypeLink, link: ".git/config"},
		ent{name: "alias", tf: tar.TypeReg, body: evil},
		ent{name: "sub/kardus.yml", tf: tar.TypeReg, body: "nested manifests are ordinary files\n"},
		ent{name: "out/result.txt", tf: tar.TypeReg, body: "ok"},
	)
	stats, err := Extract(bytes.NewReader(data), dest, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(dest, ".git", "config"))
	if err != nil || string(got) != origConfig {
		t.Fatalf(".git/config = (%q, %v), want it untouched", got, err)
	}
	if _, err := os.Lstat(filepath.Join(dest, ".git", "hooks", "pre-commit")); !os.IsNotExist(err) {
		t.Fatalf("hook was written: %v", err)
	}
	for _, name := range []string{".hg", "kardus.yml", "sub/.git", "sub/kardus.local.yml"} {
		if _, err := os.Lstat(filepath.Join(dest, name)); !os.IsNotExist(err) {
			t.Fatalf("protected path %q was created: %v", name, err)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "alias")); string(got) != evil {
		t.Fatalf("alias = %q, want a fresh regular file", got)
	}
	for _, name := range []string{"sub/kardus.yml", "out/result.txt"} {
		if _, err := os.Stat(filepath.Join(dest, name)); err != nil {
			t.Fatalf("ordinary file %q was not extracted: %v", name, err)
		}
	}
	// Each protected prefix is reported once, so a whole .git tree yields one warning.
	want := []string{".git", ".GIT", ".g\u200cit", ".git.", "sub/.git", ".hg", "kardus.yml", "Kardus.Local.yml", "sub/kardus.local.yml", "alias"}
	if !slices.Equal(stats.SkippedPaths, want) {
		t.Fatalf("SkippedPaths = %q, want %q", stats.SkippedPaths, want)
	}
}

func TestProtectedPath(t *testing.T) {
	for rel, want := range map[string]string{
		".git":                     ".git",
		".git/objects/ab/cdef":     ".git",
		"a/b/.Git/config":          "a/b/.Git",
		"\ufeff.git/config":        "\ufeff.git",
		".git \u200d/config":       ".git \u200d",
		"kardus.local.yml":         "kardus.local.yml",
		"deep/KARDUS.LOCAL.YML ":   "deep/KARDUS.LOCAL.YML ",
		"kardus.yml":               "kardus.yml",
		"\u212aardus.yml":          "\u212aardus.yml", // KELVIN SIGN folds to k
		"sub/kardus.yml":           "",
		".gitignore":               "",
		".github/workflows/ci.yml": "",
		"git/config":               "",
		"src/.gitkeep":             "",
	} {
		got, ok := protectedPath(rel)
		if ok != (want != "") || got != want {
			t.Errorf("protectedPath(%q) = (%q, %v), want %q", rel, got, ok, want)
		}
	}
}

func TestExtractSkipsSymlinkChainEscapes(t *testing.T) {
	t.Run("through a link to dot", func(t *testing.T) {
		parent := t.TempDir()
		if err := os.WriteFile(filepath.Join(parent, "secret.txt"), []byte("workstation secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(parent, "dest")
		stats, err := Extract(bytes.NewReader(mkTar(t,
			ent{name: "y", tf: tar.TypeSymlink, link: "."},
			ent{name: "z", tf: tar.TypeSymlink, link: "y/../secret.txt"},
		)), dest, ExtractOptions{})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if !slices.Equal(stats.SkippedSymlinks, []string{"z"}) || stats.Symlinks != 1 {
			t.Fatalf("stats = %+v, want only z skipped", stats)
		}
		if _, err := os.Lstat(filepath.Join(dest, "z")); !os.IsNotExist(err) {
			t.Fatalf("escaping chain link z was created: %v", err)
		}
		assertLinksConfined(t, dest)
	})

	t.Run("multi level", func(t *testing.T) {
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519"), []byte("PRIVATE KEY"), 0o600); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(home, "src", "proj")
		stats, err := Extract(bytes.NewReader(mkTar(t,
			ent{name: "a/b/", tf: tar.TypeDir, mode: 0o755},
			ent{name: "a/b/y", tf: tar.TypeSymlink, link: "../.."},
			ent{name: "key", tf: tar.TypeSymlink, link: "a/b/y/../../.ssh/id_ed25519"},
		)), dest, ExtractOptions{})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if !slices.Equal(stats.SkippedSymlinks, []string{"key"}) {
			t.Fatalf("SkippedSymlinks = %q, want [key]", stats.SkippedSymlinks)
		}
		if _, err := os.ReadFile(filepath.Join(dest, "key")); err == nil {
			t.Fatal("dest/key reads a file outside dest")
		}
		assertLinksConfined(t, dest)
	})

	t.Run("link created before the link it climbs through", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "dest")
		stats, err := Extract(bytes.NewReader(mkTar(t,
			ent{name: "z", tf: tar.TypeSymlink, link: "y/secret"},
			ent{name: "y", tf: tar.TypeSymlink, link: ".."},
		)), dest, ExtractOptions{})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if !slices.Equal(stats.SkippedSymlinks, []string{"y"}) {
			t.Fatalf("SkippedSymlinks = %q, want [y]", stats.SkippedSymlinks)
		}
		assertLinksConfined(t, dest)
	})

	t.Run("through a workstation link that escapes", func(t *testing.T) {
		parent := t.TempDir()
		dest := filepath.Join(parent, "dest")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(parent, filepath.Join(dest, "userlink")); err != nil {
			t.Fatal(err)
		}
		stats, err := Extract(bytes.NewReader(mkTar(t,
			ent{name: "z", tf: tar.TypeSymlink, link: "userlink/secret"},
		)), dest, ExtractOptions{})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if !slices.Equal(stats.SkippedSymlinks, []string{"z"}) {
			t.Fatalf("SkippedSymlinks = %q, want [z]", stats.SkippedSymlinks)
		}
	})
}

func TestExtractKeepsCleanRelativeSymlinks(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "dest")
	stats, err := Extract(bytes.NewReader(mkTar(t,
		ent{name: "node_modules/tool/bin/tool.js", tf: tar.TypeReg, body: "x"},
		ent{name: "node_modules/.bin/tool", tf: tar.TypeSymlink, link: "../tool/bin/tool.js"},
		ent{name: "lib/libfoo.so", tf: tar.TypeSymlink, link: "./libfoo.so.1"},
		ent{name: "self", tf: tar.TypeSymlink, link: "."},
		ent{name: "via-self", tf: tar.TypeSymlink, link: "self/self/node_modules"},
		ent{name: "a/up", tf: tar.TypeSymlink, link: ".."},
		ent{name: "dangling", tf: tar.TypeSymlink, link: "not/yet/built"},
	)), dest, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if len(stats.SkippedSymlinks) != 0 || stats.Symlinks != 6 {
		t.Fatalf("stats = %+v, want 6 symlinks and none skipped", stats)
	}
	got, err := os.ReadFile(filepath.Join(dest, "node_modules", ".bin", "tool"))
	if err != nil || string(got) != "x" {
		t.Fatalf("node_modules/.bin/tool = (%q, %v)", got, err)
	}
	assertLinksConfined(t, dest)
}

func TestArchiveNeverSendsSkipFiles(t *testing.T) {
	src := t.TempDir()
	for name, body := range map[string]string{
		".env.local":       "API_TOKEN=s3cr3t\n",
		"kardus.local.yml": "version: 1\n",
		"main.go":          "package main\n",
	} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A hard link is the same file under another name, so it stays on the workstation too.
	if err := os.Link(filepath.Join(src, ".env.local"), filepath.Join(src, "copy.txt")); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	skip := []string{filepath.Join(src, ".env.local"), filepath.Join(src, "kardus.local.yml"), filepath.Join(src, "missing.env")}
	stats, err := Archive(src, nil, skip, &buf)
	if err != nil {
		t.Fatalf("Archive: %v", err)
	}
	if stats.Files != 1 || !slices.Equal(stats.Skipped, []string{".env.local", "copy.txt", "kardus.local.yml"}) {
		t.Fatalf("stats = %+v, want only main.go archived", stats)
	}
	tr := tar.NewReader(&buf)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name != "main.go" {
			t.Fatalf("archive contains %q", hdr.Name)
		}
	}
}

// FuzzExtractSymlinkChains builds valid tar streams from fuzzed link names and targets, so
// the fuzzer explores symlink chains instead of fighting tar header checksums.
func FuzzExtractSymlinkChains(f *testing.F) {
	f.Add("y", ".", "z", "y/../canary.txt", "w", "z")
	f.Add("a/b/y", "../..", "key", "a/b/y/../../canary.txt", "", "")
	f.Add("z", "y/canary.txt", "y", "..", "x", "z/../..")
	f.Add("node_modules/.bin/t", "../t/bin/t.js", "s", ".", "u", "s/s/s/..")
	f.Fuzz(func(t *testing.T, n1, l1, n2, l2, n3, l3 string) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, e := range [][2]string{{n1, l1}, {n2, l2}, {n3, l3}} {
			_ = tw.WriteHeader(&tar.Header{Name: e[0], Typeflag: tar.TypeSymlink, Linkname: e[1], Mode: 0o777})
		}
		_ = tw.Close()

		parent := t.TempDir()
		if err := os.WriteFile(filepath.Join(parent, "canary.txt"), []byte("untouched"), 0o600); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(parent, "dest")
		_, _ = Extract(&buf, dest, ExtractOptions{MaxEntries: 10})
		assertLinksConfined(t, dest)
		assertNoProtectedPaths(t, dest)
	})
}
