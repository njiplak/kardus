package mcpserver

import (
	"context"
	"io"
	"log/slog"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"ilzam.dev/kardus/internal/config"
	"ilzam.dev/kardus/internal/version"
)

// Options configures the standalone kardus-mcp stdio server.
type Options struct {
	ConfigPath  string
	ProjectFile string
	Verbose     bool
	Stderr      io.Writer
}

// RunStdio validates global MCP policy guardrails and starts the MCP server on stdio.
// All diagnostic logs go strictly to stderr so stdout remains reserved for MCP JSON-RPC.
func RunStdio(ctx context.Context, opts Options) error {
	level := slog.LevelInfo
	if opts.Verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(opts.Stderr, &slog.HandlerOptions{Level: level}))

	loaded, err := config.FileLoader{}.Load(config.LoadOptions{
		GlobalFile:  opts.ConfigPath,
		ProjectFile: opts.ProjectFile,
	})
	if err != nil {
		return err
	}

	server := sdkmcp.NewServer(
		&sdkmcp.Implementation{
			Name:    "kardus-mcp",
			Version: version.Version,
		},
		&sdkmcp.ServerOptions{
			Logger:       logger,
			Instructions: "Kardus remote workspace MCP server. Subject to global mcp.allowed_hosts and mcp.allowed_actions policies.",
		},
	)

	logger.Debug("starting kardus-mcp stdio server",
		"version", version.Version,
		"allowed_hosts", loaded.Global.MCP.AllowedHosts,
		"allowed_actions", loaded.Global.MCP.AllowedActions,
	)

	// Layer 4 tool handlers will register here against internal/app under
	// loaded.Global.MCP.AllowedHosts and loaded.Global.MCP.AllowedActions.
	return server.Run(ctx, &sdkmcp.StdioTransport{})
}
