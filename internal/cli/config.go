package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/xdg"
)

func newConfigCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect merged box configuration and manifest schemas",
	}
	cmd.AddCommand(newConfigExplainCmd(flags, ioStreams), newConfigSchemaCmd(ioStreams))
	return cmd
}

// loadManifests loads the global, project, and local manifests named by the global flags.
func loadManifests(flags *GlobalFlags) (*config.LoadedConfig, error) {
	return config.FileLoader{}.Load(config.LoadOptions{
		GlobalFile:  flags.ConfigPath,
		ProjectFile: flags.ProjectFile,
	})
}

type explainOutput struct {
	Box      string                  `json:"box"`
	Scope    string                  `json:"scope"`
	Project  string                  `json:"project,omitempty"`
	ID       string                  `json:"id"`
	SpecHash string                  `json:"spec_hash"`
	Files    map[string]string       `json:"files"`
	Fields   []config.ExplainedField `json:"fields"`
	Trust    explainTrust            `json:"trust"`
	Warnings []string                `json:"warnings"`
}

type explainTrust struct {
	EnvNames             []string `json:"env_names"`
	NetworkAllow         []string `json:"network_allow"`
	UnapprovedEnvNames   []string `json:"unapproved_env_names"`
	UnapprovedAllowRules []string `json:"unapproved_network_allow"`
	LocalManifest        string   `json:"local_manifest,omitempty"`
	UnapprovedLocal      bool     `json:"unapproved_local_manifest"`
}

func newConfigExplainCmd(flags *GlobalFlags, ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:   "explain [box]",
		Short: "Show the merged box configuration and which file set each field",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := ""
			if len(args) == 1 {
				name = args[0]
			}
			loaded, err := loadManifests(flags)
			if err != nil {
				return err
			}
			box, err := loaded.ResolveBox(name, flags.GlobalOnly, config.CLIOverrides{Host: flags.Host})
			if err != nil {
				return err
			}

			out := explainOutput{
				Box:      box.Identity.Box,
				Scope:    box.Identity.Scope,
				Project:  box.Identity.Project,
				ID:       box.Identity.ContainerName(),
				SpecHash: box.SpecHash,
				Files:    map[string]string{"global": loaded.GlobalPath},
				Fields:   box.Explain(),
				Trust: explainTrust{
					EnvNames:      box.Trust.EnvNames,
					NetworkAllow:  box.Trust.NetworkAllow,
					LocalManifest: box.Trust.LocalPath,
				},
				Warnings: config.Layer1Warnings(box, loaded.Global),
			}
			if out.Warnings == nil {
				out.Warnings = []string{}
			}
			if loaded.ProjectPath != "" {
				out.Files["project"] = loaded.ProjectPath
			}
			if loaded.LocalPath != "" {
				out.Files["local"] = loaded.LocalPath
			}
			if len(box.Trust.EnvNames) > 0 || len(box.Trust.NetworkAllow) > 0 || box.Trust.LocalSHA256 != "" {
				paths, err := xdg.Default()
				if err != nil {
					return err
				}
				store, err := config.LoadTrustStore(paths.TrustStoreFile())
				if err != nil {
					return err
				}
				out.Trust.UnapprovedEnvNames, out.Trust.UnapprovedAllowRules = store.Check(box.Trust)
				out.Trust.UnapprovedLocal = store.LocalPending(box.Trust)
			}

			if flags.JSON {
				return json.NewEncoder(ioStreams.Out).Encode(out)
			}
			return printExplain(ioStreams, out)
		},
	}
}

func printExplain(ioStreams IO, out explainOutput) error {
	w := ioStreams.Out
	scope := out.Scope
	if out.Project != "" {
		scope += " " + out.Project
	}
	fmt.Fprintf(w, "box %s (%s, id %s, spec_hash %s)\n", out.Box, scope, out.ID, out.SpecHash)
	for _, kind := range []string{"global", "project", "local"} {
		if p, ok := out.Files[kind]; ok {
			fmt.Fprintf(w, "%-8s %s\n", kind+":", p)
		}
	}
	fmt.Fprintln(w)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FIELD\tVALUE\tSOURCE\tRECREATES")
	for _, f := range out.Fields {
		source := f.Source
		if f.Via != "" {
			source += " (" + f.Via + ")"
		}
		recreates := ""
		if f.RecreatesContainer {
			recreates = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.Field, f.Value, source, recreates)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	var pending []string
	if len(out.Trust.UnapprovedEnvNames) > 0 {
		pending = append(pending, "env "+strings.Join(out.Trust.UnapprovedEnvNames, ", "))
	}
	if len(out.Trust.UnapprovedAllowRules) > 0 {
		pending = append(pending, "network.allow "+strings.Join(out.Trust.UnapprovedAllowRules, ", "))
	}
	if out.Trust.UnapprovedLocal {
		pending = append(pending, "the local manifest "+out.Trust.LocalManifest)
	}
	if len(pending) > 0 {
		fmt.Fprintf(w, "\ntrust: kardus up will ask to approve %s\n", strings.Join(pending, "; "))
	} else if len(out.Trust.EnvNames) > 0 || len(out.Trust.NetworkAllow) > 0 {
		fmt.Fprintln(w, "\ntrust: all project env names and network.allow entries are approved")
	}
	for _, warn := range out.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warn)
	}
	return nil
}

func newConfigSchemaCmd(ioStreams IO) *cobra.Command {
	return &cobra.Command{
		Use:       "schema [global|project|local]",
		Short:     "Print the JSON Schema of a manifest for editor validation (default project)",
		Args:      cobra.MatchAll(cobra.MaximumNArgs(1), cobra.OnlyValidArgs),
		ValidArgs: []string{string(config.KindGlobal), string(config.KindProject), string(config.KindLocal)},
		RunE: func(cmd *cobra.Command, args []string) error {
			kind := config.KindProject
			if len(args) == 1 {
				kind = config.ManifestKind(args[0])
			}
			out, err := config.JSONSchema(kind)
			if err != nil {
				return err
			}
			_, err = ioStreams.Out.Write(out)
			return err
		},
	}
}
