package protocol

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/spec"
)

func TestReadBannerDiscardsNoisyLoginOutput(t *testing.T) {
	cases := map[string]string{
		"clean":           "KARDUS-AGENT 1\n",
		"noise lines":     "Welcome to Ubuntu\nlast login: today\nKARDUS-AGENT 1\n",
		"no newline":      "fortune cookie without newline KARDUS-AGENT 1\n",
		"crlf":            "motd\r\nKARDUS-AGENT 1\r\n",
		"long noise line": strings.Repeat("x", 10000) + "\nKARDUS-AGENT 1\n",
	}
	for name, prefix := range cases {
		t.Run(name, func(t *testing.T) {
			r := bufio.NewReaderSize(strings.NewReader(prefix+`{"jsonrpc":"2.0"}`+"\n"), 16)
			if _, err := ReadBanner(r); err != nil {
				t.Fatalf("ReadBanner: %v", err)
			}
			rest, _ := io.ReadAll(r)
			if string(rest) != `{"jsonrpc":"2.0"}`+"\n" {
				t.Fatalf("bytes after banner = %q", rest)
			}
		})
	}
}

func TestReadBannerMissingOrTooMuchNoise(t *testing.T) {
	noise, err := ReadBanner(bufio.NewReader(strings.NewReader("bash: kardus: command not found\n")))
	if !errors.Is(err, ErrNoBanner) || !strings.Contains(string(noise), "command not found") {
		t.Fatalf("missing banner: noise=%q err=%v", noise, err)
	}
	huge := strings.Repeat("noise\n", MaxPreBannerBytes/6+10) + BannerLine + "\n"
	if _, err := ReadBanner(bufio.NewReader(strings.NewReader(huge))); err == nil {
		t.Fatal("ReadBanner accepted more than MaxPreBannerBytes of noise")
	}
}

func TestBannerStripWriterHandlesSplitWrites(t *testing.T) {
	stream := "motd line\r\nKARDUS-AGENT 1\r\nroot@box:/workspace# ls\r\n"
	for _, chunk := range []int{1, 3, 7, len(stream)} {
		var out bytes.Buffer
		w := &BannerStripWriter{W: &out}
		for i := 0; i < len(stream); i += chunk {
			end := min(i+chunk, len(stream))
			if _, err := w.Write([]byte(stream[i:end])); err != nil {
				t.Fatal(err)
			}
		}
		if !w.SawBanner() || out.String() != "root@box:/workspace# ls\r\n" {
			t.Fatalf("chunk %d: saw=%v out=%q", chunk, w.SawBanner(), out.String())
		}
	}
}

func TestNegotiateAndRPCErrorMapping(t *testing.T) {
	if v, ok := Negotiate(ProtocolRange{1, 3}, ProtocolRange{2, 5}); !ok || v != 3 {
		t.Fatalf("Negotiate overlap = %d, %v", v, ok)
	}
	if _, ok := Negotiate(ProtocolRange{1, 1}, ProtocolRange{2, 2}); ok {
		t.Fatal("Negotiate accepted disjoint ranges")
	}

	rpcErr := ErrorFromSpec(spec.PolicyError("schema too new", nil))
	if got := rpcErr.ToSpecError(); got.Code != spec.ExitPolicyTrust || got.Category != "policy_or_trust" {
		t.Fatalf("round trip = %+v", got)
	}
	if got := (&RPCError{Code: CodeMethodNotFound, Message: "nope"}).ToSpecError(); got.Code != spec.ExitUsageConfig {
		t.Fatalf("method not found maps to %d", got.Code)
	}
	if got := ErrorFromSpec(errors.New("boom")).ToSpecError(); got.Code != spec.ExitGeneral {
		t.Fatalf("untyped error maps to %d", got.Code)
	}
}

func TestValidateBoxID(t *testing.T) {
	if err := ValidateBoxID("kardus-0123456789ab"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "kardus-", "kardus-0123456789AB", "kardus-0123456789ab;rm", "docker-0123456789ab"} {
		if ValidateBoxID(bad) == nil {
			t.Fatalf("ValidateBoxID(%q) accepted", bad)
		}
	}
}
