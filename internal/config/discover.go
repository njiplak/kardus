package config

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"ilzam.dev/kardus/internal/spec"
)

// Discovery holds resolved paths for a project manifest lookup.
type Discovery struct {
	ProjectFile string
	LocalFile   string
	ProjectDir  string
	GitRoot     string
	ProjectID   string
}

// DiscoverProject walks upward from startDir looking for ./kardus.yml,
// stopping after checking the first directory containing .git or homeDir.
func DiscoverProject(startDir, homeDir string) (Discovery, error) {
	absStart, err := filepath.Abs(startDir)
	if err != nil {
		return Discovery{}, err
	}
	var absHome string
	if homeDir != "" {
		absHome, _ = filepath.Abs(homeDir)
	}

	dir := absStart
	for {
		candidate := filepath.Join(dir, "kardus.yml")
		hasGit := pathExists(filepath.Join(dir, ".git"))

		if fileExists(candidate) {
			gitRoot := ""
			if hasGit {
				gitRoot = dir
			} else {
				gitRoot = findGitRoot(dir, absHome)
			}
			d := Discovery{
				ProjectFile: candidate,
				ProjectDir:  dir,
				GitRoot:     gitRoot,
			}
			localCandidate := filepath.Join(dir, "kardus.local.yml")
			if fileExists(localCandidate) {
				d.LocalFile = localCandidate
			}
			d.ProjectID = ResolveProjectID(dir, gitRoot)
			return d, nil
		}

		if hasGit || (absHome != "" && dir == absHome) {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}

	return Discovery{}, nil
}

// ResolveProjectID derives project_id from the normalized git "origin" remote URL,
// falling back to the canonical repository root path when no origin remote exists.
func ResolveProjectID(projectDir, gitRoot string) string {
	root := gitRoot
	if root == "" {
		root = projectDir
	}
	if root != "" {
		if rawURL, ok := ReadGitOriginURL(root); ok {
			if norm, err := spec.NormalizeGitRemoteURL(rawURL); err == nil {
				return norm
			}
		}
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			return filepath.Clean(resolved)
		}
		if abs, err := filepath.Abs(root); err == nil {
			return filepath.Clean(abs)
		}
	}
	return ""
}

// ReadGitOriginURL reads [remote "origin"] url from .git/config (supporting gitdir worktree files).
func ReadGitOriginURL(repoDir string) (string, bool) {
	gitPath := filepath.Join(repoDir, ".git")
	info, err := os.Stat(gitPath)
	if err != nil {
		return "", false
	}

	gitDir := gitPath
	if !info.IsDir() {
		raw, err := os.ReadFile(gitPath)
		if err != nil {
			return "", false
		}
		line := strings.TrimSpace(string(raw))
		const prefix = "gitdir:"
		if !strings.HasPrefix(strings.ToLower(line), prefix) {
			return "", false
		}
		target := strings.TrimSpace(line[len(prefix):])
		if !filepath.IsAbs(target) {
			target = filepath.Join(repoDir, target)
		}
		gitDir = filepath.Clean(target)
	}

	cfgPath := filepath.Join(gitDir, "config")
	if !fileExists(cfgPath) {
		// Linked worktrees store config in commondir.
		if commonRaw, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
			common := strings.TrimSpace(string(commonRaw))
			if !filepath.IsAbs(common) {
				common = filepath.Join(gitDir, common)
			}
			cfgPath = filepath.Join(filepath.Clean(common), "config")
		}
	}

	f, err := os.Open(cfgPath)
	if err != nil {
		return "", false
	}
	defer f.Close()

	inOrigin := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section := strings.TrimSpace(line[1 : len(line)-1])
			inOrigin = strings.EqualFold(section, `remote "origin"`)
			continue
		}
		if inOrigin {
			k, v, ok := strings.Cut(line, "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "url") {
				val := strings.TrimSpace(v)
				if val != "" {
					return val, true
				}
			}
		}
	}
	// A read error leaves the origin URL unknown, so the caller falls back to the repository path.
	_ = sc.Err()
	return "", false
}

func findGitRoot(startDir, absHome string) string {
	dir := startDir
	for {
		if pathExists(filepath.Join(dir, ".git")) {
			return dir
		}
		if absHome != "" && dir == absHome {
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// gitTracks reports whether git tracks file. Without git or outside a work tree it
// reports false, and the trust approval in the CLI still covers the file.
func gitTracks(file string) bool {
	cmd := exec.Command("git", "-C", filepath.Dir(file), "ls-files", "--error-unmatch", "--", filepath.Base(file))
	return cmd.Run() == nil
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// isNotExist reports whether err is os.ErrNotExist.
func isNotExist(err error) bool {
	return errors.Is(err, os.ErrNotExist)
}
