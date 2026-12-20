package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"ilzam.dev/kardus/internal/bootstrap"
	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/transport"
	"ilzam.dev/kardus/internal/version"
	"ilzam.dev/kardus/internal/xdg"
)

// newTransport builds the SSH transport. Tests replace it with an in-process fake host.
// KARDUS_SSH_CONFIG selects an alternate ssh_config file (ssh -F), which the
// integration test host uses.
var newTransport = func(paths xdg.Paths, flags *GlobalFlags, log io.Writer) transport.Transport {
	s := &transport.SSH{ControlPath: paths.SSHControlPath(), Verbose: flags.Verbose, Log: log}
	if cfg := os.Getenv("KARDUS_SSH_CONFIG"); cfg != "" {
		s.ExtraArgs = []string{"-F", cfg}
	}
	return s
}

// app carries per-invocation state shared by the Layer 1 commands.
type app struct {
	flags *GlobalFlags
	io    IO

	paths  xdg.Paths
	tr     transport.Transport
	reader *bufio.Reader
}

func newApp(flags *GlobalFlags, ioStreams IO) (*app, error) {
	paths, err := xdg.Default()
	if err != nil {
		return nil, err
	}
	return &app{flags: flags, io: ioStreams, paths: paths, tr: newTransport(paths, flags, ioStreams.Err)}, nil
}

// globalPath resolves the global manifest path (--config, KARDUS_CONFIG, XDG default).
func (a *app) globalPath() string {
	if a.flags.ConfigPath != "" {
		return a.flags.ConfigPath
	}
	if p := os.Getenv("KARDUS_CONFIG"); p != "" {
		return p
	}
	return a.paths.GlobalConfigFile()
}

// loadConfig loads global, project, and local manifests.
func (a *app) loadConfig() (*config.LoadedConfig, error) {
	return config.FileLoader{}.Load(config.LoadOptions{
		GlobalFile:  a.flags.ConfigPath,
		ProjectFile: a.flags.ProjectFile,
		Paths:       a.paths,
	})
}

// loadGlobal reads only the global manifest (host commands must not fail on a broken
// project manifest in the current directory).
func (a *app) loadGlobal() (*config.GlobalManifest, error) {
	path := a.globalPath()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &config.GlobalManifest{Version: 1}, nil
	}
	if err != nil {
		return nil, spec.UsageError(fmt.Sprintf("read global manifest %s", path), err)
	}
	return config.ParseGlobalManifest(raw)
}

// interactive reports whether prompts are allowed: never under --json or
// KARDUS_NON_INTERACTIVE=1, and only when stdin is a terminal.
func (a *app) interactive() bool {
	return !a.flags.JSON && !a.flags.NonInteractive && ttyCheck(a.io.In)
}

func (a *app) readLine(prompt string) (string, error) {
	fmt.Fprint(a.io.Err, prompt)
	if a.reader == nil {
		a.reader = bufio.NewReader(a.io.In)
	}
	line, err := a.reader.ReadString('\n')
	if err != nil && line == "" {
		return "", spec.UsageError("read answer from stdin", err)
	}
	return strings.TrimSpace(line), nil
}

func (a *app) confirm(prompt string) (bool, error) {
	ans, err := a.readLine(prompt + " [y/N]: ")
	if err != nil {
		return false, err
	}
	ans = strings.ToLower(ans)
	return ans == "y" || ans == "yes", nil
}

// warnf prints a warning on stderr. Under --json it collects the warning instead, so
// stderr stays clean: printJSON adds it to the result and Execute adds it to an error.
func (a *app) warnf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if a.flags.JSON {
		a.flags.warnings = append(a.flags.warnings, msg)
		return
	}
	fmt.Fprintf(a.io.Err, "warning: %s\n", msg)
}

// warnWriter turns lines written by other packages into warnf calls.
type warnWriter struct{ a *app }

func (w warnWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimSpace(string(p)), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			w.a.warnf("%s", line)
		}
	}
	return len(p), nil
}

func (a *app) infof(format string, args ...any) {
	if a.flags.JSON {
		return
	}
	fmt.Fprintf(a.io.Err, format+"\n", args...)
}

// printJSON writes v as indented JSON. When v is an object without a "warnings" field,
// it adds the warnings collected by warnf.
func (a *app) printJSON(v any) error {
	raw, err := marshalJSON(v)
	if err != nil {
		return err
	}
	if w := a.flags.warnings; len(w) > 0 && len(raw) >= 2 && raw[0] == '{' {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) == nil {
			if _, ok := fields["warnings"]; !ok {
				list, _ := marshalJSON(w)
				sep := ","
				if len(fields) == 0 {
					sep = ""
				}
				raw = append(append(append(raw[:len(raw)-1:len(raw)-1], sep+`"warnings":`...), list...), '}')
			}
		}
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return err
	}
	buf.WriteByte('\n')
	_, err = a.io.Out.Write(buf.Bytes())
	return err
}

// marshalJSON is json.Marshal that keeps <, >, and & readable for people.
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// warnings returns the warnings collected under --json.
func (a *app) warnings() []string { return a.flags.warnings }

// ensureOwner prompts once for the global owner when it is unset (kardus host add).
func (a *app) ensureOwner(global *config.GlobalManifest, ownerFlag string) error {
	if global.Owner != "" {
		return nil
	}
	owner := strings.TrimSpace(ownerFlag)
	if owner == "" {
		if !a.interactive() {
			return spec.UsageError("global owner is unset; pass --owner", nil)
		}
		var err error
		if owner, err = a.readLine("Enter your Kardus owner name (lowercase letters, digits, hyphens): "); err != nil {
			return err
		}
	}
	if err := spec.ValidateName("owner", owner); err != nil {
		return err
	}
	if err := config.SetGlobalOwner(a.globalPath(), owner); err != nil {
		return err
	}
	global.Owner = owner
	a.infof("Saved owner %q to %s", owner, a.globalPath())
	return nil
}

// agentOptions controls how a missing host agent binary is found.
type agentOptions struct {
	// LocalBinary is --agent-binary (or KARDUS_AGENT_BINARY) for development builds.
	LocalBinary string
}

func (a *app) agentSource(opts agentOptions) bootstrap.AgentSource {
	local := opts.LocalBinary
	if local == "" {
		local = os.Getenv("KARDUS_AGENT_BINARY")
	}
	return bootstrap.AgentSource{
		Paths:         a.paths,
		Version:       version.Version,
		PublicKey:     version.MinisignPublicKey,
		BaseURL:       version.ReleaseBaseURL,
		LocalBinary:   local,
		AllowUnsigned: local != "" && version.IsDev(),
		Warn:          warnWriter{a},
	}
}

// installAgent runs the versioned push-bootstrap (docs/04-cli-and-host-protocol.md section 3).
func (a *app) installAgent(ctx context.Context, target string, opts agentOptions) error {
	home, arch, err := bootstrap.HomeAndArch(ctx, a.tr, target)
	if err != nil {
		return err
	}
	bin, err := a.agentSource(opts).Load(ctx, arch)
	if err != nil {
		return err
	}
	a.infof("Installing host agent %s (linux/%s) on %s", version.Version, arch, target)
	return bootstrap.Push(ctx, a.tr, target, home, version.Version, bin)
}

// connect opens an agent stdio session, pushing the host agent first when this
// version is not installed on the host.
func (a *app) connect(ctx context.Context, target string, opts agentOptions) (*hostclient.RPC, error) {
	c, err := hostclient.Dial(ctx, a.tr, target, version.Version)
	if !hostclient.IsAgentMissing(err) {
		return c, err
	}
	if err := a.installAgent(ctx, target, opts); err != nil {
		return nil, err
	}
	return hostclient.Dial(ctx, a.tr, target, version.Version)
}

// pool reuses one agent session per host during a command.
type pool struct {
	app   *app
	hosts map[string]config.HostConfig
	conns map[string]*hostclient.RPC
	// readOnly never installs a missing host agent (kardus inspect, kardus up --dry-run).
	readOnly bool
}

func (a *app) newPool(hosts map[string]config.HostConfig) *pool {
	return &pool{app: a, hosts: hosts, conns: map[string]*hostclient.RPC{}}
}

func (p *pool) get(ctx context.Context, host string) (*hostclient.RPC, error) {
	if c, ok := p.conns[host]; ok {
		return c, nil
	}
	hc, ok := p.hosts[host]
	if !ok {
		return nil, spec.UsageError(fmt.Sprintf("unknown host %q", host), nil)
	}
	var c *hostclient.RPC
	var err error
	if p.readOnly {
		c, err = hostclient.Dial(ctx, p.app.tr, hc.SSH, version.Version)
		if hostclient.IsAgentMissing(err) {
			return nil, spec.PrerequisiteError(fmt.Sprintf("host agent %s is not installed on host %s, and this read-only command does not install it", version.Version, host), nil).
				WithReason(spec.ReasonAgentNotInstalled, "run: kardus host check "+host)
		}
	} else {
		c, err = p.app.connect(ctx, hc.SSH, agentOptions{})
	}
	if err != nil {
		return nil, err
	}
	p.conns[host] = c
	return c, nil
}

func (p *pool) close() {
	for _, c := range p.conns {
		_ = c.Close()
	}
}
