package tarstream

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/spec"
)

func buildTar(t *testing.T, fn func(*tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	fn(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestArchiveExcludesAndExtractRoundTrip(t *testing.T) {
	src := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(src, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("main.go", "package main\n")
	mustWrite("sub/data.txt", "hello")
	mustWrite(".git/HEAD", "ref: refs/heads/main\n")
	mustWrite("node_modules/pkg/index.js", "ignored")
	mustWrite("nested/debug.log", "ignored-glob")
	if err := os.Symlink("data.txt", filepath.Join(src, "sub", "link.txt")); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	stats, err := Archive(src, []string{".git", "node_modules", "**/*.log"}, &buf)
	if err != nil {
		t.Fatalf("Archive: %v", err)
	}
	if stats.Files != 2 {
		t.Fatalf("archived files = %d, want 2", stats.Files)
	}

	dst := t.TempDir()
	estats, err := Extract(&buf, dst, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if estats.Files != 2 || estats.Symlinks != 1 || len(estats.SkippedSymlinks) != 0 {
		t.Fatalf("Extract stats = %+v", estats)
	}

	got, err := os.ReadFile(filepath.Join(dst, "main.go"))
	if err != nil || string(got) != "package main\n" {
		t.Fatalf("main.go = (%q, %v)", got, err)
	}
	linkTarget, err := os.Readlink(filepath.Join(dst, "sub", "link.txt"))
	if err != nil || linkTarget != "data.txt" {
		t.Fatalf("symlink = (%q, %v)", linkTarget, err)
	}
	for _, excluded := range []string{".git", "node_modules", "nested/debug.log"} {
		if _, err := os.Lstat(filepath.Join(dst, excluded)); !os.IsNotExist(err) {
			t.Fatalf("excluded path %q was extracted", excluded)
		}
	}
}

func TestExtractRejectsAbsoluteAndTraversalPaths(t *testing.T) {
	badPaths := []string{
		"/etc/passwd",
		"../escape.txt",
		"sub/../../escape.txt",
		"a/b/../c",
		`sub\..\escape.txt`,
	}
	for _, name := range badPaths {
		t.Run(name, func(t *testing.T) {
			raw := buildTar(t, func(tw *tar.Writer) {
				if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: 1}); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
			})
			_, err := Extract(bytes.NewReader(raw), t.TempDir(), ExtractOptions{})
			if err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
				t.Fatalf("path %q: err=%v (code=%d), want ExitPolicyTrust", name, err, spec.ExitCode(err))
			}
		})
	}
	if _, _, err := cleanEntryPath("bad\x00name"); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("cleanEntryPath NUL: err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}
}

func TestExtractSkipsEscapingSymlinksAndNeverFollowsSymlinks(t *testing.T) {
	// Escaping symlinks (absolute or ..) must be skipped cleanly without touching outside files.
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(victim, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}

	raw := buildTar(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "abs-link", Typeflag: tar.TypeSymlink, Linkname: victim})
		_ = tw.WriteHeader(&tar.Header{Name: "sub/rel-escape", Typeflag: tar.TypeSymlink, Linkname: "../../outside"})
		_ = tw.WriteHeader(&tar.Header{Name: "safe.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2})
		_, _ = tw.Write([]byte("ok"))
	})
	dst := t.TempDir()
	stats, err := Extract(bytes.NewReader(raw), dst, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if len(stats.SkippedSymlinks) != 2 || stats.Files != 1 {
		t.Fatalf("stats = %+v, want 2 skipped symlinks and 1 file", stats)
	}

	// Archive creating an internal dir symlink and then writing through it must be REJECTED (never follow symlinks).
	symlinkPivot := buildTar(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "realdir/", Typeflag: tar.TypeDir, Mode: 0o755})
		_ = tw.WriteHeader(&tar.Header{Name: "linkdir", Typeflag: tar.TypeSymlink, Linkname: "realdir"})
		_ = tw.WriteHeader(&tar.Header{Name: "linkdir/payload.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
		_, _ = tw.Write([]byte("bad"))
	})
	if _, err := Extract(bytes.NewReader(symlinkPivot), t.TempDir(), ExtractOptions{}); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("symlink pivot: err=%v (code=%d), want ExitPolicyTrust", err, spec.ExitCode(err))
	}

	// Pre-existing symlink at target file path inside destDir must be replaced, never followed.
	preDst := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(preDst, "target.txt")); err != nil {
		t.Fatal(err)
	}
	overwrite := buildTar(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "target.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
		_, _ = tw.Write([]byte("new"))
	})
	if _, err := Extract(bytes.NewReader(overwrite), preDst, ExtractOptions{}); err != nil {
		t.Fatalf("overwrite existing symlink: %v", err)
	}
	gotVictim, _ := os.ReadFile(victim)
	if string(gotVictim) != "original" {
		t.Fatalf("victim outside destDir was modified: %q", gotVictim)
	}
	gotTarget, _ := os.ReadFile(filepath.Join(preDst, "target.txt"))
	if string(gotTarget) != "new" {
		t.Fatalf("target.txt = %q, want new", gotTarget)
	}
}

func TestExtractRejectsUnsafeHardlinksAndDeviceNodes(t *testing.T) {
	badHardlink := buildTar(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "hl", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"})
	})
	if _, err := Extract(bytes.NewReader(badHardlink), t.TempDir(), ExtractOptions{}); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("bad hardlink: err=%v", err)
	}

	devNode := buildTar(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "devnull", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3})
	})
	if _, err := Extract(bytes.NewReader(devNode), t.TempDir(), ExtractOptions{}); err == nil || spec.ExitCode(err) != spec.ExitPolicyTrust {
		t.Fatalf("device node: err=%v", err)
	}
}

func TestValidateSubpath(t *testing.T) {
	for _, ok := range []string{"", ".", "dist", "build/out"} {
		if _, err := ValidateSubpath(ok); err != nil {
			t.Fatalf("ValidateSubpath(%q) error: %v", ok, err)
		}
	}
	for _, bad := range []string{"/etc", "../foo", "a/../b", `a\b`, "a\x00b"} {
		if _, err := ValidateSubpath(bad); err == nil {
			t.Fatalf("ValidateSubpath(%q) succeeded, want error", bad)
		}
	}
}

// FuzzExtractTar ensures no arbitrary tar bytes can ever escape destDir, write a sibling
// file, or panic Extract (docs/02-security-and-os-portability.md section 7.2).
func FuzzExtractTar(f *testing.F) {
	seed := func(name string, tf byte, link, body string) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tf, Linkname: link, Mode: 0o644, Size: int64(len(body))})
		if tf == tar.TypeReg {
			_, _ = tw.Write([]byte(body))
		}
		_ = tw.Close()
		f.Add(buf.Bytes())
	}
	seed("ok.txt", tar.TypeReg, "", "hello")
	seed("../escape.txt", tar.TypeReg, "", "bad")
	seed("/etc/passwd", tar.TypeReg, "", "bad")
	seed("sub/link", tar.TypeSymlink, "../../outside", "")
	seed("sub/oklink", tar.TypeSymlink, "../ok.txt", "")

	f.Fuzz(func(t *testing.T, data []byte) {
		parent := t.TempDir()
		canary := filepath.Join(parent, "canary.txt")
		if err := os.WriteFile(canary, []byte("untouched"), 0o600); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(parent, "dest")
		_, _ = Extract(bytes.NewReader(data), dest, ExtractOptions{
			MaxFileBytes:  64 << 10,
			MaxTotalBytes: 256 << 10,
			MaxEntries:    100,
		})
		// Canary outside dest must never be modified or deleted.
		got, err := os.ReadFile(canary)
		if err != nil || string(got) != "untouched" {
			t.Fatalf("canary corrupted: (%q, %v)", got, err)
		}
		// Nothing besides canary.txt and dest may exist in parent.
		entries, err := os.ReadDir(parent)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Name() != "canary.txt" && e.Name() != "dest" {
				t.Fatalf("tar extraction escaped destDir and created %q in parent", e.Name())
			}
		}
		// Any created symlink inside dest must resolve inside dest.
		_ = filepath.WalkDir(dest, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil || d.Type()&os.ModeSymlink == 0 {
				return nil
			}
			link, err := os.Readlink(p)
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(dest, p)
			if !symlinkTargetSafe(filepath.ToSlash(rel), link) {
				t.Fatalf("escaping symlink created at %q -> %q", rel, link)
			}
			return nil
		})
	})
}

func TestExtractStripsSetuidBits(t *testing.T) {
	raw := buildTar(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "bin", Typeflag: tar.TypeReg, Mode: 0o4755, Size: 2})
		_, _ = tw.Write([]byte("hi"))
	})
	dst := t.TempDir()
	if _, err := Extract(bytes.NewReader(raw), dst, ExtractOptions{}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(dst, "bin"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Fatalf("special mode bits were preserved: %v", info.Mode())
	}
	_ = strings.TrimSpace("")
}
