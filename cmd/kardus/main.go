package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"ilzam.dev/kardus/internal/cli"
	"ilzam.dev/kardus/internal/spec"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if filepath.Base(os.Args[0]) == "git-remote-kardus" {
		fmt.Fprintln(os.Stderr, "error: git-remote-kardus helper is not implemented yet")
		os.Exit(spec.ExitGeneral)
	}

	code := cli.Execute(ctx, os.Args[1:], cli.IO{
		In:  os.Stdin,
		Out: os.Stdout,
		Err: os.Stderr,
	})
	os.Exit(code)
}
