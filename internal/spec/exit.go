package spec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Standard Kardus process exit codes (docs/04-cli-and-host-protocol.md section 6).
const (
	ExitOK            = 0
	ExitGeneral       = 1
	ExitUsageConfig   = 2
	ExitPolicyTrust   = 3
	ExitTransport     = 4
	ExitPrerequisite  = 5
	ExitRunSetup      = 125
	ExitRunDisconnect = 255
)

// Stable machine reasons for Error.Reason (docs/04-cli-and-host-protocol.md section 6).
// Agents branch on these strings, so a reason never changes its meaning.
const (
	ReasonBoxNotFound       = "box_not_found"
	ReasonBoxStopped        = "box_stopped"
	ReasonBoxExists         = "box_exists"
	ReasonSnapshotNotFound  = "snapshot_not_found"
	ReasonSnapshotExists    = "snapshot_exists"
	ReasonHostUnreachable   = "host_unreachable"
	ReasonTrustRequired     = "trust_approval_required"
	ReasonPolicyDenied      = "policy_denied"
	ReasonCommandTimedOut   = "command_timed_out"
	ReasonInteractiveNeeded = "interactive_terminal_required"
	ReasonHostNotReady      = "host_not_ready"
	ReasonAgentNotInstalled = "agent_not_installed"
	ReasonPortInUse         = "port_in_use"
)

// Error carries a deterministic Kardus exit code and machine-readable category.
type Error struct {
	Code     int    `json:"code"`
	Category string `json:"category"`
	Message  string `json:"message"`
	// Reason is a stable machine string such as ReasonBoxNotFound. It is finer than
	// Category and empty when no specific reason applies.
	Reason string `json:"reason,omitempty"`
	// Hint is one next step for the caller, such as "run: kardus up dev".
	Hint string `json:"hint,omitempty"`
	// NeedsHuman tells an automated caller to stop and ask the user instead of retrying,
	// because only the user can approve or change what failed. Every exit code 3 sets it.
	NeedsHuman bool  `json:"needs_human,omitempty"`
	Err        error `json:"-"`
	// Silent suppresses the CLI error line, for example when kardus run passes
	// through the exact exit code of a remote command that already printed its output.
	Silent bool `json:"-"`
}

// WithReason sets the machine reason and the hint, and returns e.
func (e *Error) WithReason(reason, hint string) *Error {
	e.Reason, e.Hint = reason, hint
	return e
}

// MarshalJSON writes the full message, including the wrapped cause. It keeps <, >, and &
// readable, because hints such as "--host <name>" are shown to people.
func (e *Error) MarshalJSON() ([]byte, error) {
	type plain Error
	out := plain(*e)
	out.Message = e.Error()
	out.NeedsHuman = e.NeedsHuman || e.Code == ExitPolicyTrust
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}

func (e *Error) Unwrap() error {
	return e.Err
}

func UsageError(msg string, err error) *Error {
	return &Error{Code: ExitUsageConfig, Category: "usage_or_config", Message: msg, Err: err}
}

func PolicyError(msg string, err error) *Error {
	return &Error{Code: ExitPolicyTrust, Category: "policy_or_trust", Message: msg, Err: err}
}

func TransportError(msg string, err error) *Error {
	return &Error{Code: ExitTransport, Category: "transport", Message: msg, Err: err}
}

func PrerequisiteError(msg string, err error) *Error {
	return &Error{Code: ExitPrerequisite, Category: "prerequisite", Message: msg, Err: err}
}

// ExitCode extracts the Kardus exit code from err, defaulting to ExitGeneral for untyped errors.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var se *Error
	if errors.As(err, &se) && se.Code != 0 {
		return se.Code
	}
	return ExitGeneral
}
