package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"

	"ilzam.dev/kardus/internal/protocol"
)

// maxRequestBytes bounds one JSON-RPC request line.
const maxRequestBytes = 16 << 20

// ServeStdio implements "kardus agent stdio": it prints the banner, then answers
// newline-delimited JSON-RPC 2.0 requests until stdin closes (docs/04 section 4.1).
func ServeStdio(ctx context.Context, in io.Reader, out io.Writer, h *Handler) error {
	w := bufio.NewWriter(out)
	if _, err := io.WriteString(w, protocol.BannerLine+"\n"); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), maxRequestBytes)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		resp := handleLine(ctx, h, line)
		if err := enc.Encode(resp); err != nil {
			return err
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return sc.Err()
}

func handleLine(ctx context.Context, h *Handler, line []byte) protocol.Response {
	var req protocol.Request
	if err := json.Unmarshal(line, &req); err != nil {
		return protocol.Response{JSONRPC: "2.0", Error: &protocol.RPCError{Code: protocol.CodeParseError, Message: "parse error: " + err.Error()}}
	}
	resp := protocol.Response{JSONRPC: "2.0", ID: req.ID}
	if req.JSONRPC != "2.0" || req.Method == "" {
		resp.Error = &protocol.RPCError{Code: protocol.CodeInvalidRequest, Message: "invalid JSON-RPC 2.0 request"}
		return resp
	}
	result, err := h.Handle(ctx, req.Method, req.Params)
	if err != nil {
		var re *rpcError
		if errors.As(err, &re) {
			resp.Error = &protocol.RPCError{Code: re.code, Message: re.msg}
		} else {
			resp.Error = protocol.ErrorFromSpec(err)
		}
		return resp
	}
	raw, err := json.Marshal(result)
	if err != nil {
		resp.Error = &protocol.RPCError{Code: protocol.CodeInternalError, Message: err.Error()}
		return resp
	}
	resp.Result = raw
	return resp
}
