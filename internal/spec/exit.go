package spec

import (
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

// Error carries a deterministic Kardus exit code and machine-readable category.
type Error struct {
	Code     int    `json:"code"`
	Category string `json:"category"`
	Message  string `json:"message"`
	Err      error  `json:"-"`
	// Silent suppresses the CLI error line, for example when kardus run passes
	// through the exact exit code of a remote command that already printed its output.
	Silent bool `json:"-"`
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
