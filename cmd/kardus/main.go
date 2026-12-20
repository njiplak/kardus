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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	// Restore default signal handling after the first interrupt so a second Ctrl-C exits immediately.
	go func() {
		<-ctx.Done()
		stop()
	}()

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
