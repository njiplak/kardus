package bootstrap

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"aead.dev/minisign"

	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/xdg"
)

// maxAgentBytes bounds a downloaded or local host agent binary.
const maxAgentBytes = 256 << 20

// Verify checks a minisign signature of bin with the embedded release public key.
func Verify(publicKey string, bin, sig []byte) error {
	if strings.TrimSpace(publicKey) == "" {
		return spec.PolicyError("this kardus build has no embedded minisign public key, so it cannot check host agent binaries", nil)
	}
	var pk minisign.PublicKey
	if err := pk.UnmarshalText([]byte(strings.TrimSpace(publicKey))); err != nil {
		return spec.PolicyError("embedded minisign public key is invalid", err)
	}
	if !minisign.Verify(pk, bin, sig) {
		return spec.PolicyError("host agent binary failed minisign signature verification", nil)
	}
	return nil
}

// AgentSource finds the static Linux host agent binary for one architecture and checks
// its minisign signature locally before any upload (docs/04 section 3.1).
type AgentSource struct {
	Paths     xdg.Paths
	Version   string
	PublicKey string
	BaseURL   string
	// LocalBinary is the --agent-binary path. Its signature is read from <path>.minisig.
	LocalBinary string
	// AllowUnsigned permits an unsigned LocalBinary (development builds only).
	AllowUnsigned bool
	HTTP          *http.Client
	Warn          io.Writer
}

// AssetName is the release asset name for arch.
func AssetName(arch string) string { return "kardus-linux-" + arch }

// Load returns the verified binary for arch.
func (s AgentSource) Load(ctx context.Context, arch string) ([]byte, error) {
	if arch != "amd64" && arch != "arm64" {
		return nil, spec.PrerequisiteError(fmt.Sprintf("no host agent build for architecture %q", arch), nil)
	}
	if s.LocalBinary != "" {
		return s.loadLocal()
	}

	dir := s.Paths.AgentCacheDir(s.Version)
	binPath := filepath.Join(dir, AssetName(arch))
	sigPath := binPath + ".minisig"
	if !fileExists(binPath) || !fileExists(sigPath) {
		if s.BaseURL == "" {
			return nil, spec.PrerequisiteError(fmt.Sprintf(
				"host agent %s for linux/%s is not cached at %s and this build has no release download URL; "+
					"place %s and %s.minisig there, or pass --agent-binary on a development build",
				s.Version, arch, dir, AssetName(arch), AssetName(arch)), nil)
		}
		if err := s.download(ctx, dir, AssetName(arch)); err != nil {
			return nil, err
		}
	}
	bin, err := readLimited(binPath)
	if err != nil {
		return nil, spec.PrerequisiteError("read cached host agent", err)
	}
	sig, err := readLimited(sigPath)
	if err != nil {
		return nil, spec.PrerequisiteError("read cached host agent signature", err)
	}
	if err := Verify(s.PublicKey, bin, sig); err != nil {
		return nil, err
	}
	return bin, nil
}

func (s AgentSource) loadLocal() ([]byte, error) {
	bin, err := readLimited(s.LocalBinary)
	if err != nil {
		return nil, spec.UsageError(fmt.Sprintf("read --agent-binary %s", s.LocalBinary), err)
	}
	sig, sigErr := readLimited(s.LocalBinary + ".minisig")
	if sigErr == nil && strings.TrimSpace(s.PublicKey) != "" {
		if err := Verify(s.PublicKey, bin, sig); err != nil {
			return nil, err
		}
		return bin, nil
	}
	if !s.AllowUnsigned {
		return nil, spec.PolicyError(fmt.Sprintf("refusing to upload unsigned host agent %s: release builds need %s.minisig signed by the embedded key", s.LocalBinary, s.LocalBinary), nil)
	}
	if s.Warn != nil {
		fmt.Fprintf(s.Warn, "WARNING: UPLOADING AN UNSIGNED HOST AGENT BINARY (%s). KARDUS CANNOT PROVE ITS ORIGIN. USE THIS ONLY FOR LOCAL DEVELOPMENT.\n", s.LocalBinary)
	}
	return bin, nil
}

func (s AgentSource) download(ctx context.Context, dir, asset string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return spec.PrerequisiteError("create host agent cache", err)
	}
	client := s.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	base := strings.TrimRight(s.BaseURL, "/") + "/v" + s.Version + "/"
	for _, name := range []string{asset, asset + ".minisig"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+name, nil)
		if err != nil {
			return spec.PrerequisiteError("build download request", err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return spec.TransportError("download "+base+name, err)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxAgentBytes+1))
		_ = resp.Body.Close()
		if err != nil {
			return spec.TransportError("download "+base+name, err)
		}
		if resp.StatusCode != http.StatusOK {
			return spec.PrerequisiteError(fmt.Sprintf("download %s: HTTP %d", base+name, resp.StatusCode), nil)
		}
		if len(data) > maxAgentBytes {
			return spec.PrerequisiteError("download "+base+name+": file too large", nil)
		}
		if err := writeAtomic(filepath.Join(dir, name), data, 0o600); err != nil {
			return spec.PrerequisiteError("cache "+name, err)
		}
	}
	return nil
}

// Push streams bin to <home>/.local/share/kardus/agent/<ver>/kardus. It checks the
// remote SHA-256, sets mode 0755, and links the file into place atomically. It never
// replaces an existing version (docs/01-architecture.md section 5.1).
//
// The version directory stays 0700, so other host users cannot reach the binary. The
// binary itself is 0755 because boxes bind-mount it at /run/kardus-bin/kardus: under
// --userns=auto box root is an unmapped subordinate UID that gets only the "other" bits.
func Push(ctx context.Context, tr transport.Transport, target, home, ver string, bin []byte) error {
	if !homePattern.MatchString(home) {
		return spec.PrerequisiteError(fmt.Sprintf("invalid remote home %q", home), nil)
	}
	if err := hostclient.ValidateAgentVersion(ver); err != nil {
		return err
	}
	dir := strings.TrimRight(home, "/") + "/" + hostclient.AgentDir + "/" + ver
	final := dir + "/kardus"
	var nonce [6]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := dir + "/kardus.tmp-" + hex.EncodeToString(nonce[:])

	run := func(stdin io.Reader, args ...string) (transport.Result, error) {
		res, err := transport.Output(ctx, tr, target, args, stdin)
		if err != nil {
			return res, err
		}
		if res.ExitCode == 255 {
			return res, spec.TransportError(fmt.Sprintf("ssh to %s failed: %s", target, strings.TrimSpace(res.Stderr)), nil)
		}
		return res, nil
	}
	fail := func(step string, res transport.Result) error {
		_, _ = run(nil, "rm", "-f", tmp)
		return spec.TransportError(fmt.Sprintf("push host agent: %s failed on %s (exit %d): %s", step, target, res.ExitCode, strings.TrimSpace(res.Stderr)), nil)
	}

	if res, err := run(nil, "ls", "-d", final); err != nil {
		return err
	} else if res.ExitCode == 0 {
		return EnsureAgentExecutable(ctx, tr, target, home, ver)
	}
	if res, err := run(nil, "mkdir", "-p", "-m", "0700", dir); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fail("mkdir", res)
	}
	if res, err := run(bytes.NewReader(bin), "dd", "of="+tmp, "bs=65536"); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fail("upload", res)
	}
	// Hashing /dev/null first keeps the upload hash on its own last line even when
	// login shell noise precedes the output.
	res, err := run(nil, "sha256sum", "/dev/null", tmp)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fail("sha256sum", res)
	}
	want := sha256.Sum256(bin)
	if got := strings.Fields(LastLine(res.Stdout)); len(got) == 0 || got[0] != hex.EncodeToString(want[:]) {
		_, _ = run(nil, "rm", "-f", tmp)
		return spec.TransportError(fmt.Sprintf("push host agent: SHA-256 mismatch on %s after upload", target), nil)
	}
	if res, err := run(nil, "chmod", "0755", tmp); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fail("chmod", res)
	}
	if res, err := run(nil, "ln", tmp, final); err != nil {
		return err
	} else if res.ExitCode != 0 {
		// Another workstation may have installed the same version first.
		if chk, err := run(nil, "ls", "-d", final); err != nil || chk.ExitCode != 0 {
			return fail("install", res)
		}
	}
	_, _ = run(nil, "rm", "-f", tmp)
	return nil
}

// EnsureAgentExecutable sets mode 0755 on the installed host agent binary of version ver.
// Versions pushed before the 0755 rule are 0700, which box root cannot execute (see Push).
func EnsureAgentExecutable(ctx context.Context, tr transport.Transport, target, home, ver string) error {
	if !homePattern.MatchString(home) {
		return spec.PrerequisiteError(fmt.Sprintf("invalid remote home %q", home), nil)
	}
	if err := hostclient.ValidateAgentVersion(ver); err != nil {
		return err
	}
	final := strings.TrimRight(home, "/") + "/" + hostclient.AgentDir + "/" + ver + "/kardus"
	res, err := transport.Output(ctx, tr, target, []string{"chmod", "0755", final}, nil)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return spec.TransportError(fmt.Sprintf("chmod host agent on %s failed (exit %d): %s", target, res.ExitCode, strings.TrimSpace(res.Stderr)), nil)
	}
	return nil
}

func readLimited(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxAgentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxAgentBytes {
		return nil, errors.New("file too large")
	}
	return data, nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func writeAtomic(p string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(p), filepath.Base(p)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}
