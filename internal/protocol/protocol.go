package protocol

import (
	"encoding/base64"
	"encoding/json"
	"fmt"

	"ilzam.dev/kardus/internal/spec"
)

// BannerLine is written immediately to stdout by both "kardus agent stdio" and
// "kardus agent exec" so the CLI discards noisy login shell output before it.
const BannerLine = "KARDUS-AGENT 1"

// JSON-RPC 2.0 wire method names (docs/04-cli-and-host-protocol.md section 4.2).
const (
	MethodAgentHello  = "agent.hello"
	MethodHostInfo    = "host.info"
	MethodHostStats   = "host.stats"
	MethodBoxList     = "box.list"
	MethodBoxCreate   = "box.create"
	MethodBoxEnvWrite = "box.env.write"
	MethodBoxStart    = "box.start"
	MethodBoxStop     = "box.stop"
	MethodBoxRemove   = "box.remove"
	MethodBoxInspect  = "box.inspect"
	MethodBoxSnapshot = "box.snapshot"
	MethodBoxRollback = "box.rollback"
	MethodBoxClone    = "box.clone"
)

// ExecKind identifies the sub-operation executed by "kardus agent exec --req <base64url>".
const (
	ExecKindShell = "sh"
	ExecKindRun   = "run"
	ExecKindGit   = "git"
	ExecKindTar   = "tar"
)

// ExecRequest is encoded as JSON then base64url so remote login shells see zero metacharacters.
type ExecRequest struct {
	Kind         string   `json:"kind"`
	BoxID        string   `json:"box_id"`
	TTY          bool     `json:"tty,omitempty"`
	Shell        string   `json:"shell,omitempty"`
	Workdir      string   `json:"workdir,omitempty"`
	Command      []string `json:"command,omitempty"`
	LoadSecrets  bool     `json:"load_secrets"`
	ForwardAgent bool     `json:"forward_agent,omitempty"`
}

// EncodeExecRequest encodes req as unpadded base64url JSON.
func EncodeExecRequest(req ExecRequest) (string, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeExecRequest decodes an unpadded base64url JSON ExecRequest.
func DecodeExecRequest(encoded string) (ExecRequest, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return ExecRequest{}, spec.UsageError("invalid base64url exec request", err)
	}
	var req ExecRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return ExecRequest{}, spec.UsageError("invalid JSON exec request", err)
	}
	if req.Kind == "" || req.BoxID == "" {
		return ExecRequest{}, spec.UsageError(fmt.Sprintf("incomplete exec request: kind=%q box_id=%q", req.Kind, req.BoxID), nil)
	}
	return req, nil
}
