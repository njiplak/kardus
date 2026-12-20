package main

import (
	"context"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"ilzam.dev/kardus/internal/cli"
)

func main() {
	os.Exit(run())
}

// run holds every deferred cleanup so main can exit with the returned code.
func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ioStreams := cli.IO{
		In:  os.Stdin,
		Out: os.Stdout,
		Err: os.Stderr,
	}
	if filepath.Base(os.Args[0]) == "git-remote-kardus" {
		return cli.RunGitRemoteHelper(ctx, os.Args[1:], ioStreams)
	}

	return cli.Execute(ctx, os.Args[1:], ioStreams)
}
