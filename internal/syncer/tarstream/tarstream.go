// Package tarstream implements safe tar archiving and extraction for build artifact
// sync (docs/02-security-and-os-portability.md section 7.2).
package tarstream

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	"ilzam.dev/kardus/internal/spec"
)

// Default limits protect the workstation from maliciously crafted tar bombs during pull.
const (
	DefaultMaxFileBytes  int64 = 512 << 20 // 512 MiB per file
	DefaultMaxTotalBytes int64 = 2 << 30   // 2 GiB total
	DefaultMaxEntries          = 100_000
)

// ArchiveStats summarizes files streamed during Archive.
type ArchiveStats struct {
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
}

// ExtractOptions bounds extraction resource usage. Zero fields use defaults.
type ExtractOptions struct {
	MaxFileBytes  int64
	MaxTotalBytes int64
	MaxEntries    int
}

// ExtractStats summarizes entries extracted or skipped during Extract.
type ExtractStats struct {
	Files           int      `json:"files"`
	Dirs            int      `json:"dirs"`
	Symlinks        int      `json:"symlinks"`
	Bytes           int64    `json:"bytes"`
	SkippedSymlinks []string `json:"skipped_symlinks,omitempty"`
}

// ValidateSubpath validates an optional relative subpath inside /workspace for "sync pull".
func ValidateSubpath(raw string) (string, error) {
	if raw == "" || raw == "." {
		return ".", nil
	}
	if strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", spec.UsageError(fmt.Sprintf("invalid workspace path %q", raw), nil)
	}
	if strings.HasPrefix(raw, "/") || filepath.IsAbs(raw) {
		return "", spec.UsageError(fmt.Sprintf("workspace path %q must be relative", raw), nil)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", spec.UsageError(fmt.Sprintf("workspace path %q must not contain '..'", raw), nil)
		}
	}
	cleaned := path.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", spec.UsageError(fmt.Sprintf("invalid workspace path %q", raw), nil)
	}
	return cleaned, nil
}

// Archive streams srcDir as a POSIX tar archive to w, skipping entries matching excludes.
func Archive(srcDir string, excludes []string, w io.Writer) (ArchiveStats, error) {
	var stats ArchiveStats
	tw := tar.NewWriter(w)

	err := filepath.WalkDir(srcDir, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if fullPath == srcDir {
			return nil
		}
		relFS, err := filepath.Rel(srcDir, fullPath)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relFS)
		if isExcluded(rel, d.IsDir(), excludes) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode()
		switch {
		case mode.IsDir():
			hdr := &tar.Header{
				Name:     rel + "/",
				Typeflag: tar.TypeDir,
				Mode:     int64(mode.Perm()),
				ModTime:  info.ModTime(),
			}
			return tw.WriteHeader(hdr)

		case mode&os.ModeSymlink != 0:
			target, err := os.Readlink(fullPath)
			if err != nil {
				return err
			}
			hdr := &tar.Header{
				Name:     rel,
				Typeflag: tar.TypeSymlink,
				Linkname: target,
				Mode:     int64(mode.Perm()),
				ModTime:  info.ModTime(),
			}
			return tw.WriteHeader(hdr)

		case mode.IsRegular():
			hdr := &tar.Header{
				Name:     rel,
				Typeflag: tar.TypeReg,
				Size:     info.Size(),
				Mode:     int64(mode.Perm()),
				ModTime:  info.ModTime(),
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			f, err := os.Open(fullPath)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(tw, io.LimitReader(f, info.Size()))
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if n != info.Size() {
				return fmt.Errorf("file %s changed size while archiving", rel)
			}
			stats.Files++
			stats.Bytes += n
			return nil
		default:
			// Skip special files (sockets, FIFOs, devices).
			return nil
		}
	})
	if err != nil {
		_ = tw.Close()
		return stats, err
	}
	if err := tw.Close(); err != nil {
		return stats, err
	}
	return stats, nil
}

func isExcluded(rel string, isDir bool, patterns []string) bool {
	base := path.Base(rel)
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		p = strings.TrimPrefix(p, "./")
		p = strings.TrimSuffix(p, "/")
		if p == "" {
			continue
		}
		if ok, _ := doublestar.Match(p, rel); ok {
			return true
		}
		// Match plain directory/file names anywhere in the tree (e.g. ".git", "node_modules", "*.log").
		if !strings.Contains(p, "/") {
			if ok, _ := doublestar.Match(p, base); ok {
				return true
			}
		}
		if ok, _ := doublestar.Match(p+"/**", rel); ok {
			return true
		}
		_ = isDir
	}
	return false
}

// Extract safely unpacks a tar stream from a semi-trusted box into destDir using os.Root.
// It enforces every rule in docs/02-security-and-os-portability.md section 7.2:
//  1. Reject any entry with an absolute path or any ".." path component.
//  2. Never follow symlinks during extraction.
//  3. Skip any symlink whose resolved target escapes destDir.
//  4. Confine all filesystem writes inside os.Root.
func Extract(r io.Reader, destDir string, opts ExtractOptions) (ExtractStats, error) {
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = DefaultMaxFileBytes
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultMaxEntries
	}

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return ExtractStats{}, fmt.Errorf("create destination directory %s: %w", destDir, err)
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return ExtractStats{}, fmt.Errorf("open destination root %s: %w", destDir, err)
	}
	defer root.Close()

	var stats ExtractStats
	tr := tar.NewReader(r)
	entries := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return stats, spec.PolicyError("read tar stream", err)
		}
		entries++
		if entries > opts.MaxEntries {
			return stats, spec.PolicyError(fmt.Sprintf("tar stream exceeds maximum entry limit (%d)", opts.MaxEntries), nil)
		}

		// Ignore PAX metadata headers already handled by archive/tar.
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeGNULongName || hdr.Typeflag == tar.TypeGNULongLink {
			continue
		}

		rel, skipRoot, err := cleanEntryPath(hdr.Name)
		if err != nil {
			return stats, err
		}
		if skipRoot {
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := ensureNoSymlinkPath(root, rel, true); err != nil {
				return stats, err
			}
			if err := root.MkdirAll(rel, safeDirMode(hdr.Mode)); err != nil {
				return stats, fmt.Errorf("create directory %s: %w", rel, err)
			}
			stats.Dirs++

		case tar.TypeReg:
			if hdr.Size < 0 || hdr.Size > opts.MaxFileBytes {
				return stats, spec.PolicyError(fmt.Sprintf("tar entry %q size %d exceeds limit", rel, hdr.Size), nil)
			}
			if stats.Bytes+hdr.Size > opts.MaxTotalBytes {
				return stats, spec.PolicyError("tar stream exceeds total extraction size limit", nil)
			}
			if err := ensureNoSymlinkPath(root, rel, false); err != nil {
				return stats, err
			}
			if parent := path.Dir(rel); parent != "." {
				if err := root.MkdirAll(parent, 0o755); err != nil {
					return stats, fmt.Errorf("create parent directory %s: %w", parent, err)
				}
			}
			// Never follow an existing symlink at the target path: replace it.
			if err := removeExistingSymlinkOrDir(root, rel); err != nil {
				return stats, err
			}
			f, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, safeFileMode(hdr.Mode))
			if err != nil {
				return stats, fmt.Errorf("open %s: %w", rel, err)
			}
			n, copyErr := io.Copy(f, io.LimitReader(tr, hdr.Size+1))
			closeErr := f.Close()
			if copyErr != nil {
				return stats, fmt.Errorf("write %s: %w", rel, copyErr)
			}
			if closeErr != nil {
				return stats, fmt.Errorf("close %s: %w", rel, closeErr)
			}
			if n != hdr.Size {
				return stats, spec.PolicyError(fmt.Sprintf("tar entry %q truncated (%d != %d)", rel, n, hdr.Size), nil)
			}
			stats.Files++
			stats.Bytes += n

		case tar.TypeSymlink:
			if !symlinkTargetSafe(rel, hdr.Linkname) {
				stats.SkippedSymlinks = append(stats.SkippedSymlinks, rel)
				continue
			}
			if err := ensureNoSymlinkPath(root, rel, false); err != nil {
				return stats, err
			}
			if parent := path.Dir(rel); parent != "." {
				if err := root.MkdirAll(parent, 0o755); err != nil {
					return stats, fmt.Errorf("create parent directory %s: %w", parent, err)
				}
			}
			if err := removeExistingSymlinkOrDir(root, rel); err != nil {
				return stats, err
			}
			if err := root.Symlink(hdr.Linkname, rel); err != nil {
				return stats, fmt.Errorf("create symlink %s: %w", rel, err)
			}
			stats.Symlinks++

		case tar.TypeLink:
			// Hard links must stay inside destDir and point to an existing non-symlink file.
			targetRel, skipTarget, err := cleanEntryPath(hdr.Linkname)
			if err != nil || skipTarget {
				return stats, spec.PolicyError(fmt.Sprintf("unsafe hardlink target %q for %q", hdr.Linkname, rel), err)
			}
			if err := ensureNoSymlinkPath(root, rel, false); err != nil {
				return stats, err
			}
			if err := ensureNoSymlinkPath(root, targetRel, true); err != nil {
				return stats, err
			}
			if parent := path.Dir(rel); parent != "." {
				if err := root.MkdirAll(parent, 0o755); err != nil {
					return stats, fmt.Errorf("create parent directory %s: %w", parent, err)
				}
			}
			if err := removeExistingSymlinkOrDir(root, rel); err != nil {
				return stats, err
			}
			if err := root.Link(targetRel, rel); err != nil {
				return stats, fmt.Errorf("create hardlink %s -> %s: %w", rel, targetRel, err)
			}
			stats.Files++

		default:
			return stats, spec.PolicyError(fmt.Sprintf("tar entry %q uses forbidden file type %q", rel, hdr.Typeflag), nil)
		}
	}
	return stats, nil
}

// cleanEntryPath rejects absolute paths, backslashes, NUL bytes, drive letters, and any ".."
// segment BEFORE path cleaning so traversal tricks cannot sneak past.
func cleanEntryPath(raw string) (cleaned string, isRoot bool, err error) {
	if raw == "" {
		return "", false, spec.PolicyError("tar entry has empty path", nil)
	}
	if strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", false, spec.PolicyError(fmt.Sprintf("tar entry %q contains forbidden characters", raw), nil)
	}
	if strings.HasPrefix(raw, "/") || filepath.IsAbs(raw) {
		return "", false, spec.PolicyError(fmt.Sprintf("tar entry %q has an absolute path", raw), nil)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", false, spec.PolicyError(fmt.Sprintf("tar entry %q contains '..' path traversal", raw), nil)
		}
	}
	trimmed := strings.TrimSuffix(raw, "/")
	c := path.Clean(trimmed)
	if c == "." {
		return ".", true, nil
	}
	if c == ".." || strings.HasPrefix(c, "../") || strings.HasPrefix(c, "/") {
		return "", false, spec.PolicyError(fmt.Sprintf("tar entry %q escapes destination directory", raw), nil)
	}
	return c, false, nil
}

// symlinkTargetSafe reports whether a symlink at rel pointing to linkname stays strictly
// inside the destination root directory.
func symlinkTargetSafe(rel, linkname string) bool {
	if linkname == "" || strings.ContainsRune(linkname, '\x00') || strings.ContainsRune(linkname, '\\') {
		return false
	}
	if strings.HasPrefix(linkname, "/") || filepath.IsAbs(linkname) {
		return false
	}
	resolved := path.Clean(path.Join(path.Dir(rel), linkname))
	if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return false
	}
	return true
}

// ensureNoSymlinkPath checks every ancestor directory component (and optionally the leaf)
// inside root via Lstat so extraction never traverses through a symlink.
func ensureNoSymlinkPath(root *os.Root, rel string, checkLeaf bool) error {
	parts := strings.Split(rel, "/")
	limit := len(parts) - 1
	if checkLeaf {
		limit = len(parts)
	}
	cur := ""
	for i := range limit {
		if i == 0 {
			cur = parts[i]
		} else {
			cur += "/" + parts[i]
		}
		info, err := root.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lstat %s: %w", cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return spec.PolicyError(fmt.Sprintf("refusing to extract through symlink %q", cur), nil)
		}
	}
	return nil
}

func removeExistingSymlinkOrDir(root *os.Root, rel string) error {
	info, err := root.Lstat(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return root.Remove(rel)
	}
	if info.IsDir() {
		return spec.PolicyError(fmt.Sprintf("cannot overwrite existing directory %q with non-directory", rel), nil)
	}
	return nil
}

func safeDirMode(mode int64) os.FileMode {
	p := os.FileMode(mode) & 0o777
	return p | 0o700
}

func safeFileMode(mode int64) os.FileMode {
	p := os.FileMode(mode) & 0o777
	return p | 0o600
}
