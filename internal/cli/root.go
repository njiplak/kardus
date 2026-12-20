package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v4"
	"golang.org/x/term"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/version"
	"ilzam.dev/kardus/internal/xdg"
)

// GlobalFlags holds common flags defined in docs/04-cli-and-host-protocol.md section 1.3.
type GlobalFlags struct {
	ConfigPath  string
	ProjectFile string
	GlobalOnly  bool
	Host        string
	JSON        bool
	Verbose     bool
}

// IO binds standard streams so CLI commands remain testable without process globals.
type IO struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
}

func defaultIO() IO {
	return IO{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
}

// NewRootCmd constructs the full Layer 1 Kardus Cobra command tree.
func NewRootCmd(ioStreams IO) (*cobra.Command, *GlobalFlags) {
	if ioStreams.In == nil {
		ioStreams = defaultIO()
	}
	flags := &GlobalFlags{}

	root := &cobra.Command{
		Use:           "kardus",
		Short:         "Manage isolated remote Linux container boxes over SSH",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetIn(ioStreams.In)
	root.SetOut(ioStreams.Out)
	root.SetErr(ioStreams.Err)

	pf := root.PersistentFlags()
	pf.StringVar(&flags.ConfigPath, "config", "", "Path to global kardus.yml")
	pf.StringVar(&flags.ProjectFile, "file", "", "Path to project kardus.yml")
	pf.BoolVarP(&flags.GlobalOnly, "global", "g", false, "Resolve box names strictly from global boxes")
	pf.StringVar(&flags.Host, "host", "", "Override host placement for one command")
	pf.BoolVar(&flags.JSON, "json", false, "Print machine-readable JSON output without interactive prompts")
	pf.BoolVarP(&flags.Verbose, "verbose", "v", false, "Print diagnostic logs and SSH transport details")

	root.AddCommand(
		newVersionCmd(flags, ioStreams),
		newInitCmd(flags, ioStreams),
		newHostCmd(flags),
		newStubCmd("up [box]", "Create or start a box and sidecars"),
		newStubCmd("sh [box]", "Attach an interactive terminal session to a box"),
		newStubCmd("run [box] -- <cmd...>", "Run a single command inside a box"),
		newSyncCmd(),
		newStubCmd("expose [box] <port>", "Forward a box port to 127.0.0.1"),
		newStubCmd("ls", "List boxes across configured hosts"),
		newStubCmd("stop [box]", "Stop a running box while keeping /workspace"),
		newStubCmd("rm [box]", "Remove a box, its network, and sidecars"),
		newStubCmd("doctor", "Check local SSH config, manifests, helpers, and hosts"),
		newAgentCmd(),
	)

	return root, flags
}

// Execute runs the Kardus CLI and renders structured errors on stderr.
func Execute(ctx context.Context, args []string, ioStreams IO) int {
	if ioStreams.In == nil {
		ioStreams = defaultIO()
	}
	root, flags := NewRootCmd(ioStreams)
	root.SetArgs(args)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return spec.ExitOK
	}

	// Map Cobra flag/argument parse failures to ExitUsageConfig (2) unless already typed.
	var se *spec.Error
	if !errors.As(err, &se) {
		err = spec.UsageError(err.Error(), nil)
		errors.As(err, &se)
	}

	if flags.JSON {
		payload := map[string]any{"error": se}
		_ = json.NewEncoder(ioStreams.Err).Encode(payload)
	} else {
		fmt.Fprintf(ioStreams.Err, "error: %s\n", err.Error())
	}
	return spec.ExitCode(err)
}

func newVersionCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print CLI version and protocol metadata",
		RunE: func(cmd *cobra.Command, args []string) error {
			info := struct {
				Version     string `json:"version"`
				Commit      string `json:"commit"`
				ProtocolMin int    `json:"protocol_min"`
				ProtocolMax int    `json:"protocol_max"`
				LabelSchema int    `json:"label_schema"`
			}{
				Version:     version.Version,
				Commit:      version.Commit,
				ProtocolMin: version.ProtocolMin,
				ProtocolMax: version.ProtocolMax,
				LabelSchema: version.LabelSchema,
			}
			if flags.JSON {
				return json.NewEncoder(ioStreams.Out).Encode(info)
			}
			_, err := fmt.Fprintf(ioStreams.Out, "kardus %s (commit %s, protocol %d-%d, label_schema %d)\n",
				info.Version, info.Commit, info.ProtocolMin, info.ProtocolMax, info.LabelSchema)
			return err
		},
	}
}

func newInitCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	var ownerFlag string
	var force bool

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Ensure global owner is configured and create a starter ./kardus.yml",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			workDir, err := os.Getwd()
			if err != nil {
				return err
			}
			return runInit(workDir, ownerFlag, force, flags, ioStreams)
		},
	}
	cmd.Flags().StringVar(&ownerFlag, "owner", "", "Owner name to write to global config if unset")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite an existing ./kardus.yml")
	return cmd
}

func runInit(workDir, ownerFlag string, force bool, flags *GlobalFlags, ioStreams IO) error {
	paths, err := xdg.Default()
	if err != nil {
		return err
	}
	globalPath := flags.ConfigPath
	if globalPath == "" {
		globalPath = os.Getenv("KARDUS_CONFIG")
	}
	if globalPath == "" {
		globalPath = paths.GlobalConfigFile()
	}

	global := &config.GlobalManifest{Version: 1}
	if raw, err := os.ReadFile(globalPath); err == nil {
		global, err = config.ParseGlobalManifest(raw)
		if err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return spec.UsageError(fmt.Sprintf("read global manifest %s", globalPath), err)
	}

	ownerUpdated := false
	if global.Owner == "" {
		owner := strings.TrimSpace(ownerFlag)
		if owner == "" {
			if flags.JSON {
				return spec.UsageError("global owner is unset; pass --owner in --json mode", nil)
			}
			if f, ok := ioStreams.In.(*os.File); ok && !term.IsTerminal(int(f.Fd())) {
				return spec.UsageError("global owner is unset and stdin is not a terminal; pass --owner", nil)
			}
			fmt.Fprint(ioStreams.Err, "Enter your Kardus owner name (lowercase letters, digits, hyphens): ")
			line, readErr := bufio.NewReader(ioStreams.In).ReadString('\n')
			if readErr != nil && len(line) == 0 {
				return spec.UsageError("read owner name", readErr)
			}
			owner = strings.TrimSpace(line)
		}
		if err := spec.ValidateName("owner", owner); err != nil {
			return err
		}
		global.Owner = owner
		if global.Version == 0 {
			global.Version = 1
		}
		if err := writeYAMLAtomic(globalPath, global); err != nil {
			return err
		}
		ownerUpdated = true
	}

	projectPath := flags.ProjectFile
	if projectPath == "" {
		projectPath = filepath.Join(workDir, "kardus.yml")
	}
	if !force {
		if _, err := os.Stat(projectPath); err == nil {
			return spec.UsageError(fmt.Sprintf("%s already exists (use --force to overwrite)", projectPath), nil)
		}
	}

	projectName := sanitizeProjectName(filepath.Base(workDir))
	starter := fmt.Sprintf(`version: 1

project: %s

boxes:
  dev:
    image: ghcr.io/ilzam/kardus-base:latest
    cpus: 2
    memory: 4g
    sync:
      mode: git
`, projectName)

	if err := os.WriteFile(projectPath, []byte(starter), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", projectPath, err)
	}

	if flags.JSON {
		return json.NewEncoder(ioStreams.Out).Encode(map[string]any{
			"owner":         global.Owner,
			"owner_updated": ownerUpdated,
			"global_config": globalPath,
			"project_file":  projectPath,
		})
	}
	if ownerUpdated {
		fmt.Fprintf(ioStreams.Out, "Saved owner %q to %s\n", global.Owner, globalPath)
	}
	fmt.Fprintf(ioStreams.Out, "Created %s\n", projectPath)
	return nil
}

func writeYAMLAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create dir for %s: %w", path, err)
	}
	raw, err := yaml.Dump(v, yaml.WithIndent(2))
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func sanitizeProjectName(name string) string {
	lower := strings.ToLower(name)
	var b strings.Builder
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "workspace"
	}
	if len(s) > 63 {
		s = s[:63]
	}
	return s
}

func newHostCmd(flags *GlobalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "host",
		Short: "Register, inspect, check, and remove Linux hosts",
	}
	cmd.AddCommand(
		newStubCmd("add <name> <ssh>", "Probe a Linux host over SSH, push the host agent, and register it"),
		newStubCmd("ls", "List registered hosts with arch, Podman version, tags, and reachability"),
		newStubCmd("check [name]", "Verify SSH, Podman >= 4.9, subuid, cgroups v2, linger, and firewalls"),
		newStubCmd("rm <name>", "Remove a host from global config"),
	)
	_ = flags
	return cmd
}

func newSyncCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Stream build artifacts between workstation and box /workspace",
	}
	cmd.AddCommand(
		newStubCmd("push [box]", "Stream local artifacts into /workspace (tar mode)"),
		newStubCmd("pull [box] [path]", "Safely copy artifacts from /workspace using os.Root"),
	)
	return cmd
}

func newAgentCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "agent",
		Short:  "Internal remote Linux host agent commands",
		Hidden: true,
	}
	cmd.AddCommand(
		newStubCmd("stdio", "Serve newline-delimited JSON-RPC 2.0 over stdin/stdout"),
		newStubCmd("exec", "Execute a base64url-encoded box command directly without a remote shell"),
		newStubCmd("daemon", "Run the Layer 2 user-level systemd Unix socket daemon"),
	)
	return cmd
}

func newStubCmd(use, short string) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		RunE: func(cmd *cobra.Command, args []string) error {
			return &spec.Error{
				Code:     spec.ExitGeneral,
				Category: "not_implemented",
				Message:  fmt.Sprintf("command %q is not implemented yet", cmd.CommandPath()),
			}
		},
	}
}
