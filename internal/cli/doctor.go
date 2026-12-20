package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/version"
)

func newDoctorCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check local SSH config, manifest syntax, git-remote-kardus helper, and all hosts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := newApp(flags, ioStreams)
			if err != nil {
				return err
			}
			return a.runDoctor(cmd.Context())
		},
	}
}

type doctorResult struct {
	Local []Check           `json:"local"`
	Hosts []hostCheckResult `json:"hosts"`
}

// lookPath allows tests to stub executable lookups.
var lookPath = exec.LookPath

func (a *app) runDoctor(ctx context.Context) error {
	var res doctorResult
	failed := false

	addLocal := func(name, status, detail string) {
		if status == "fail" {
			failed = true
		}
		res.Local = append(res.Local, Check{Name: name, Status: status, Detail: detail})
	}

	if sshPath, err := lookPath("ssh"); err != nil {
		addLocal("ssh", "fail", "OpenSSH client 'ssh' not found on PATH")
	} else {
		addLocal("ssh", "pass", sshPath)
	}

	if gitPath, err := lookPath("git"); err != nil {
		addLocal("git", "warn", "git not found on PATH (needed for sync.mode: git)")
	} else {
		addLocal("git", "pass", gitPath)
	}

	if helperPath, err := lookPath("git-remote-kardus"); err != nil {
		exe, _ := os.Executable()
		hint := "git-remote-kardus not found on PATH; symlink it to kardus (for example: ln -s " + dash(exe) + " /usr/local/bin/git-remote-kardus)"
		addLocal("git-remote-kardus", "warn", hint)
	} else {
		addLocal("git-remote-kardus", "pass", helperPath)
	}

	globalPath := a.globalPath()
	var global *config.GlobalManifest
	if _, err := os.Stat(globalPath); os.IsNotExist(err) {
		addLocal("global-manifest", "warn", globalPath+" does not exist yet (run kardus init or kardus host add)")
		global = &config.GlobalManifest{Version: 1}
	} else {
		g, err := a.loadGlobal()
		if err != nil {
			addLocal("global-manifest", "fail", err.Error())
		} else {
			global = g
			if g.Owner == "" {
				addLocal("global-manifest", "warn", globalPath+" has no owner set")
			} else {
				addLocal("global-manifest", "pass", fmt.Sprintf("%s (owner %s, %d host(s))", globalPath, g.Owner, len(g.Hosts)))
			}
		}
	}

	// Validate project and local manifests if present.
	lc, projErr := a.loadConfig()
	if projErr != nil {
		addLocal("project-manifest", "fail", projErr.Error())
	} else if lc.ProjectPath != "" {
		detail := lc.ProjectPath
		if lc.LocalPath != "" {
			detail += " + " + filepath.Base(lc.LocalPath)
		}
		addLocal("project-manifest", "pass", detail)
	} else {
		addLocal("project-manifest", "pass", "no project kardus.yml in current directory tree")
	}

	if global != nil {
		for _, h := range sortedHosts(global.Hosts) {
			r := hostCheckResult{Host: h}
			rpc, err := a.connect(ctx, global.Hosts[h].SSH, agentOptions{})
			if err != nil {
				r.Checks = []Check{{Name: "ssh", Status: "fail", Detail: err.Error()}}
			} else {
				var info protocol.HostInfo
				err = rpc.Call(ctx, protocol.MethodHostInfo, nil, &info)
				_ = rpc.Close()
				if err != nil {
					r.Checks = []Check{{Name: "ssh", Status: "pass"}, {Name: "host-info", Status: "fail", Detail: err.Error()}}
				} else {
					r.Checks = append([]Check{{Name: "ssh", Status: "pass", Detail: "host agent " + version.Version}}, evaluateHost(info)...)
				}
			}
			for _, c := range r.Checks {
				if c.Status == "fail" {
					failed = true
				}
			}
			res.Hosts = append(res.Hosts, r)
		}
	}

	if a.flags.JSON {
		if err := a.printJSON(res); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(a.io.Out, "local:")
		tw := tabwriter.NewWriter(a.io.Out, 0, 4, 2, ' ', 0)
		for _, c := range res.Local {
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
		}
		_ = tw.Flush()
		for _, h := range res.Hosts {
			fmt.Fprintf(a.io.Out, "%s:\n", h.Host)
			tw := tabwriter.NewWriter(a.io.Out, 0, 4, 2, ' ', 0)
			for _, c := range h.Checks {
				fmt.Fprintf(tw, "  %s\t%s\t%s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
			}
			_ = tw.Flush()
		}
	}
	if failed {
		return spec.PrerequisiteError("one or more doctor checks failed", nil)
	}
	return nil
}
