package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	mcpserver "ilzam.dev/kardus/internal/mcp"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/version"
)

func main() {
	os.Exit(run())
}

// run holds every deferred cleanup so main can exit with the returned code.
func run() int {
	var (
		cfgPath     string
		projectFile string
		verbose     bool
		showVersion bool
	)

	fs := flag.NewFlagSet("kardus-mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&cfgPath, "config", "", "Path to global kardus.yml")
	fs.StringVar(&projectFile, "file", "", "Path to project kardus.yml")
	fs.BoolVar(&verbose, "verbose", false, "Enable debug logging to stderr")
	fs.BoolVar(&showVersion, "version", false, "Print kardus-mcp version to stderr and exit")

	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return spec.ExitOK
		}
		return spec.ExitUsageConfig
	}
	if showVersion {
		fmt.Fprintf(os.Stderr, "kardus-mcp %s (commit %s)\n", version.Version, version.Commit)
		return spec.ExitOK
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := mcpserver.RunStdio(ctx, mcpserver.Options{
		ConfigPath:  cfgPath,
		ProjectFile: projectFile,
		Verbose:     verbose,
		Stderr:      os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return spec.ExitCode(err)
	}
	return spec.ExitOK
}
