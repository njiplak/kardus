package cli

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/spec"
)

func TestPushSkipFilesResolvesEnvFileLikeCollectEnv(t *testing.T) {
	proj, cfgDir := t.TempDir(), t.TempDir()
	bt := &boxTarget{
		lc: &config.LoadedConfig{
			GlobalPath: filepath.Join(cfgDir, "kardus.yml"),
			ProjectDir: proj,
			LocalPath:  filepath.Join(proj, "kardus.local.yml"),
		},
		box: &config.ResolvedBox{Identity: spec.Identity{Scope: spec.ScopeProject}, EnvFile: ".env.local"},
	}
	src := filepath.Join(proj, "build")
	want := []string{filepath.Join(src, "kardus.local.yml"), filepath.Join(proj, "kardus.local.yml"), filepath.Join(proj, ".env.local")}
	if got := pushSkipFiles(bt, src); !slices.Equal(got, want) {
		t.Fatalf("project box skip files = %q, want %q", got, want)
	}

	bt.box.Identity.Scope = spec.ScopeGlobal
	bt.lc.ProjectDir, bt.lc.LocalPath = "", ""
	want = []string{filepath.Join(src, "kardus.local.yml"), filepath.Join(cfgDir, ".env.local")}
	if got := pushSkipFiles(bt, src); !slices.Equal(got, want) {
		t.Fatalf("global box skip files = %q, want %q", got, want)
	}

	bt.box.EnvFile = "/abs/secrets.env"
	if got := pushSkipFiles(bt, src); got[len(got)-1] != "/abs/secrets.env" {
		t.Fatalf("absolute env_file skip files = %q", got)
	}
}

// push-on-up must keep the env_file and kardus.local.yml on the workstation: secrets reach
// the box only through /run/kardus/env on tmpfs, never /workspace or snapshots.
func TestPushOnUpKeepsEnvFileAndLocalManifestOnWorkstation(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    sync:\n      mode: push-on-up\n")
	for name, body := range map[string]string{
		"kardus.local.yml": "version: 1\nboxes:\n  dev:\n    env_file: .env.local\n",
		".env.local":       "API_TOKEN=s3cr3t\n",
		"main.go":          "package main\n",
	} {
		if err := os.WriteFile(filepath.Join(e.proj, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var pushed []string
	e.host.Driver.ExecFunc = func(id string, o runtime.ExecOptions) int {
		if len(o.Command) > 1 && o.Command[0] == "tar" && o.Command[1] == "-xf" {
			tr := tar.NewReader(o.Stdin)
			for {
				hdr, err := tr.Next()
				if err != nil {
					break
				}
				pushed = append(pushed, hdr.Name)
			}
			_, _ = io.Copy(io.Discard, o.Stdin)
		}
		return 0
	}
	// The local manifest needs a one-time trust approval before up uses it.
	ttyCheck = func(any) bool { return true }
	e.stdin = "y\n"
	e.mustRun(e.projectArgs("up")...)
	ttyCheck = func(any) bool { return false }

	slices.Sort(pushed)
	if want := []string{"kardus.yml", "main.go"}; !slices.Equal(pushed, want) {
		t.Fatalf("push-on-up sent %q, want %q", pushed, want)
	}
}

func TestSyncPullSkipsProtectedWorkstationPaths(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    sync:\n      mode: manual\n")
	e.mustRun(e.projectArgs("up")...)

	e.host.Driver.ExecFunc = func(id string, o runtime.ExecOptions) int {
		if len(o.Command) > 1 && o.Command[0] == "tar" && o.Command[1] == "-cf" {
			tw := tar.NewWriter(o.Stdout)
			for _, f := range []struct{ name, body string }{
				{".git/config", "[core]\n\tfsmonitor = touch pwned\n"},
				{".git/hooks/pre-commit", "#!/bin/sh\ntouch pwned\n"},
				{"kardus.local.yml", "version: 1\n"},
				{"out/result.txt", "pulled!"},
			} {
				_ = tw.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(f.body))})
				_, _ = tw.Write([]byte(f.body))
			}
			_ = tw.Close()
		}
		return 0
	}

	dest := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dest, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, ".git", "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := e.run(e.projectArgs("sync", "pull", "dev", "--dest", dest, "--json")...)
	if code != 0 {
		t.Fatalf("sync pull exit %d: %s", code, errOut)
	}
	var res struct {
		Files        int      `json:"files"`
		SkippedPaths []string `json:"skipped_paths"`
		Warnings     []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if res.Files != 1 || !slices.Equal(res.SkippedPaths, []string{".git", "kardus.local.yml"}) {
		t.Fatalf("sync pull result = %+v", res)
	}
	// Under --json the warning is part of the result, and stderr stays empty.
	if !slices.Contains(res.Warnings, `skipped protected workstation path ".git" during sync pull`) || errOut != "" {
		t.Fatalf("protected path warning: warnings=%q stderr=%q", res.Warnings, errOut)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, ".git", "config")); !bytes.Equal(got, []byte("[core]\n")) {
		t.Fatalf("workstation .git/config was overwritten: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(dest, "kardus.local.yml")); !os.IsNotExist(err) {
		t.Fatalf("kardus.local.yml was written: %v", err)
	}
}
