package protocol

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"ilzam.dev/kardus/internal/spec"
)

func TestExecRequestRoundTripZeroMetachars(t *testing.T) {
	in := ExecRequest{
		Kind:        ExecKindRun,
		BoxID:       "kardus-9f8e7d6c5b4a",
		Workdir:     "/workspace",
		Command:     []string{"sh", "-c", "echo '$HOME' && rm -rf /tmp/foo; true"},
		LoadSecrets: true,
	}
	encoded, err := EncodeExecRequest(in)
	if err != nil {
		t.Fatalf("EncodeExecRequest: %v", err)
	}
	if strings.ContainsAny(encoded, ";|&$`()<>\\'\" \n\r\t=") {
		t.Fatalf("encoded request %q contains shell metacharacters or padding", encoded)
	}
	got, err := DecodeExecRequest(encoded)
	if err != nil {
		t.Fatalf("DecodeExecRequest: %v", err)
	}
	if diff := cmp.Diff(in, got); diff != "" {
		t.Fatalf("round-trip mismatch (-want +got):\n%s", diff)
	}

	if _, err := DecodeExecRequest("!!!not-base64!!!"); err == nil || spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("bad base64: err=%v (code=%d), want ExitUsageConfig", err, spec.ExitCode(err))
	}
}
