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
	// NonInteractive (KARDUS_NON_INTERACTIVE=1) disables every prompt, as --json does,
	// while keeping text output.
	NonInteractive bool

	// warnings collects warning lines under --json; Execute and printJSON emit them.
	warnings []string
}

// envBool reports whether environment variable name is set to 1, true, or yes.
func envBool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes":
		return true
	}
	return false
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
	flags := &GlobalFlags{NonInteractive: envBool("KARDUS_NON_INTERACTIVE")}

	root := &cobra.Command{
		Use:   "kardus",
		Short: "Manage isolated remote Linux container boxes over SSH",
		Long: `Kardus manages isolated remote Linux container boxes over SSH.

Scripts and AI agents should pass --json (or set KARDUS_JSON=1). Under --json every
command prints one JSON object on stdout, keeps warnings in its "warnings" field,
never prompts, and on failure prints {"error": {...}} on stderr with a stable
"reason", a "hint", and "needs_human". KARDUS_NON_INTERACTIVE=1 disables prompts
but keeps text output.

Exit codes: 0 ok, 1 error, 2 usage or config, 3 policy or trust (needs the user),
4 transport, 5 missing prerequisite. kardus run returns the command's own exit code,
124 on --timeout, 125 when the command cannot start, and 255 when the connection drops.`,
		Example: `  kardus up dev --json
  kardus inspect dev --json
  kardus run dev --timeout 5m -- npm test
  kardus snap create dev pre-edit`,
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
	pf.BoolVar(&flags.JSON, "json", envBool("KARDUS_JSON"), "Print machine-readable JSON output without interactive prompts (default from KARDUS_JSON=1)")
	pf.BoolVarP(&flags.Verbose, "verbose", "v", false, "Print diagnostic logs and SSH transport details")

	root.AddCommand(
		newVersionCmd(flags, ioStreams),
		newInitCmd(flags, ioStreams),
		newHostCmd(flags, ioStreams),
		newUpCmd(flags, ioStreams),
		newShCmd(flags, ioStreams),
		newRunCmd(flags, ioStreams),
		newInspectCmd(flags, ioStreams),
		newSyncCmd(flags, ioStreams),
		newExposeCmd(flags, ioStreams),
		newLsCmd(flags, ioStreams),
		newStopCmd(flags, ioStreams),
		newRmCmd(flags, ioStreams),
		newSnapCmd(flags, ioStreams),
		newCloneCmd(flags, ioStreams),
		newDoctorCmd(flags, ioStreams),
		newConfigCmd(flags, ioStreams),
		newAgentCmd(ioStreams),
	)

	return root, flags
}

// Execute runs the Kardus CLI and renders structured errors on stderr.
func Execute(ctx context.Context, args []string, ioStreams IO) int {
	if ioStreams.In == nil {
		ioStreams = defaultIO()
	}
	root, flags := NewRootCmd(ioStreams)
	markCommandErrors(root)
	root.SetArgs(args)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return spec.ExitOK
	}

	var se *spec.Error
	var cmdErr *commandError
	switch {
	case errors.As(err, &se):
		// Typed errors carry their own exit code.
	case errors.As(err, &cmdErr):
		// An untyped error from a command body is an unexpected runtime failure (exit 1).
		se = &spec.Error{Code: spec.ExitGeneral, Category: "general", Message: cmdErr.Err.Error(), Err: cmdErr.Err}
	default:
		// Everything else comes from Cobra itself: unknown commands, bad flags, or bad arguments.
		se = spec.UsageError(err.Error(), nil)
	}

	if se.Silent {
		return spec.ExitCode(se)
	}
	if flags.JSON {
		payload := map[string]any{"error": se}
		if len(flags.warnings) > 0 {
			payload["warnings"] = flags.warnings
		}
		enc := json.NewEncoder(ioStreams.Err)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(payload)
	} else {
		fmt.Fprintf(ioStreams.Err, "error: %s\n", se.Error())
		if se.Hint != "" {
			fmt.Fprintf(ioStreams.Err, "hint: %s\n", se.Hint)
		}
	}
	return spec.ExitCode(se)
}

// commandError marks an error returned by a command's RunE so Execute can tell it apart
// from Cobra's own flag, argument, and unknown-command errors.
type commandError struct{ Err error }

func (e *commandError) Error() string { return e.Err.Error() }
func (e *commandError) Unwrap() error { return e.Err }

func markCommandErrors(cmd *cobra.Command) {
	if run := cmd.RunE; run != nil {
		cmd.RunE = func(c *cobra.Command, args []string) error {
			if err := run(c, args); err != nil {
				return &commandError{Err: err}
			}
			return nil
		}
	}
	for _, sub := range cmd.Commands() {
		markCommandErrors(sub)
	}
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
	projectPath := flags.ProjectFile
	if projectPath == "" {
		projectPath = filepath.Join(workDir, "kardus.yml")
	}

	// Check everything before writing anything, so a failed init changes no file.
	global := &config.GlobalManifest{Version: 1}
	if raw, err := os.ReadFile(globalPath); err == nil {
		global, err = config.ParseGlobalManifest(raw)
		if err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return spec.UsageError(fmt.Sprintf("read global manifest %s", globalPath), err)
	}
	if !force {
		if _, err := os.Stat(projectPath); err == nil {
			return spec.UsageError(fmt.Sprintf("%s already exists (use --force to overwrite)", projectPath), nil)
		}
	}

	owner := global.Owner
	ownerUpdated := owner == ""
	if ownerUpdated {
		owner, err = promptOwner(ownerFlag, flags, ioStreams)
		if err != nil {
			return err
		}
	}

	starter := fmt.Sprintf(`version: 1

project: %s

boxes:
  dev:
    image: ghcr.io/ilzam/kardus-base:latest
    cpus: 2
    memory: 4g
    sync:
      mode: git
`, spec.SanitizeName(filepath.Base(workDir), "workspace"))

	created, err := writeStarterManifest(projectPath, []byte(starter), force)
	if err != nil {
		return err
	}
	if ownerUpdated {
		// SetGlobalOwner edits the YAML node tree, so existing comments and keys survive.
		if err := config.SetGlobalOwner(globalPath, owner); err != nil {
			if created {
				_ = os.Remove(projectPath)
			}
			return err
		}
	}

	if flags.JSON {
		return json.NewEncoder(ioStreams.Out).Encode(map[string]any{
			"owner":         owner,
			"owner_updated": ownerUpdated,
			"global_config": globalPath,
			"project_file":  projectPath,
		})
	}
	if ownerUpdated {
		fmt.Fprintf(ioStreams.Out, "Saved owner %q to %s\n", owner, globalPath)
	}
	fmt.Fprintf(ioStreams.Out, "Created %s\n", projectPath)
	return nil
}

// promptOwner returns the --owner flag value or asks for an owner name on a terminal.
func promptOwner(ownerFlag string, flags *GlobalFlags, ioStreams IO) (string, error) {
	owner := strings.TrimSpace(ownerFlag)
	if owner == "" {
		if flags.JSON || flags.NonInteractive {
			return "", spec.UsageError("global owner is unset; pass --owner in --json or KARDUS_NON_INTERACTIVE mode", nil)
		}
		if f, ok := ioStreams.In.(*os.File); ok && !term.IsTerminal(int(f.Fd())) {
			return "", spec.UsageError("global owner is unset and stdin is not a terminal; pass --owner", nil)
		}
		fmt.Fprint(ioStreams.Err, "Enter your Kardus owner name (lowercase letters, digits, hyphens): ")
		line, readErr := bufio.NewReader(ioStreams.In).ReadString('\n')
		if readErr != nil && len(line) == 0 {
			return "", spec.UsageError("read owner name", readErr)
		}
		owner = strings.TrimSpace(line)
	}
	if err := spec.ValidateName("owner", owner); err != nil {
		return "", err
	}
	return owner, nil
}

// writeStarterManifest writes the starter ./kardus.yml. Without --force it uses O_EXCL,
// so a file created after the existence check is never overwritten. It reports whether
// it created a new file, which init removes again if the owner update fails.
func writeStarterManifest(path string, data []byte, force bool) (bool, error) {
	flag := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flag = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flag, 0o644)
	if errors.Is(err, os.ErrExist) {
		return false, spec.UsageError(fmt.Sprintf("%s already exists (use --force to overwrite)", path), nil)
	}
	if err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return !force, fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return !force, fmt.Errorf("write %s: %w", path, err)
	}
	return !force, nil
}

func newHostCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "host",
		Short: "Register, inspect, check, and remove Linux hosts",
	}
	cmd.AddCommand(
		newHostAddCmd(flags, ioStreams),
		newHostLsCmd(flags, ioStreams),
		newHostCheckCmd(flags, ioStreams),
		newHostRmCmd(flags, ioStreams),
		newHostDaemonCmd(flags, ioStreams),
	)
	return cmd
}

func newAgentCmd(ioStreams IO) *cobra.Command {
	cmd := &cobra.Command{
		Use:    "agent",
		Short:  "Internal remote Linux host agent commands",
		Hidden: true,
	}
	cmd.AddCommand(
		newAgentStdioCmd(ioStreams),
		newAgentExecCmd(ioStreams),
		newAgentFirewallCmd(),
		newAgentProxyCmd(),
		newAgentSSHRelayCmd(ioStreams),
		newAgentExecStopCmd(),
		newAgentDaemonCmd(ioStreams),
	)
	return cmd
}
