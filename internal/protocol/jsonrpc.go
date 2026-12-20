package protocol

import (
	"encoding/json"
	"errors"

	"ilzam.dev/kardus/internal/spec"
)

// JSON-RPC 2.0 error codes used on the host agent wire.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
	// CodeKardusError carries a typed spec.Error in RPCError.Data.
	CodeKardusError = -32000
)

// Request is one newline-delimited JSON-RPC 2.0 request.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is one newline-delimited JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int        `json:"code"`
	Message string     `json:"message"`
	Data    *ErrorData `json:"data,omitempty"`
}

// ErrorData carries the Kardus exit code, category, reason, and hint across the wire.
type ErrorData struct {
	ExitCode int    `json:"exit_code"`
	Category string `json:"category"`
	Reason   string `json:"reason,omitempty"`
	Hint     string `json:"hint,omitempty"`
}

func (e *RPCError) Error() string { return e.Message }

// ErrorFromSpec converts an agent-side error into a JSON-RPC error object
// that keeps the deterministic Kardus exit code and category.
func ErrorFromSpec(err error) *RPCError {
	var se *spec.Error
	if errors.As(err, &se) {
		return &RPCError{
			Code:    CodeKardusError,
			Message: se.Error(),
			Data:    &ErrorData{ExitCode: se.Code, Category: se.Category, Reason: se.Reason, Hint: se.Hint},
		}
	}
	return &RPCError{
		Code:    CodeKardusError,
		Message: err.Error(),
		Data:    &ErrorData{ExitCode: spec.ExitGeneral, Category: "general"},
	}
}

// ToSpecError converts a JSON-RPC error object received by the CLI back into a spec.Error.
func (e *RPCError) ToSpecError() *spec.Error {
	if e.Data != nil && e.Data.ExitCode != 0 {
		return &spec.Error{Code: e.Data.ExitCode, Category: e.Data.Category, Message: e.Message, Reason: e.Data.Reason, Hint: e.Data.Hint}
	}
	switch e.Code {
	case CodeInvalidParams, CodeInvalidRequest, CodeMethodNotFound, CodeParseError:
		return &spec.Error{Code: spec.ExitUsageConfig, Category: "usage_or_config", Message: "host agent: " + e.Message}
	default:
		return &spec.Error{Code: spec.ExitGeneral, Category: "general", Message: "host agent: " + e.Message}
	}
}
