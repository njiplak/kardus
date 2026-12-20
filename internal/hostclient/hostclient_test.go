package hostclient_test

import (
	"context"
	"testing"

	"ilzam.dev/kardus/internal/hostclient"
	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/testhost"
	"ilzam.dev/kardus/internal/version"
)

const target = "dev@vps.example"

func newHost(t *testing.T) (*testhost.Host, *testhost.Transport) {
	h := testhost.New(t.TempDir())
	return h, &testhost.Transport{Hosts: map[string]*testhost.Host{target: h}}
}

func TestDialDiscardsNoiseAndNegotiates(t *testing.T) {
	h, tr := newHost(t)
	h.InstallAgent(version.Version)
	h.Noise = "Welcome!\nYou have mail.\nno newline here "

	c, err := hostclient.Dial(context.Background(), tr, target, version.Version)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	if c.Hello.Protocol != version.ProtocolMax || c.Hello.AgentVersion != version.Version || c.Hello.LabelSchema != version.LabelSchema {
		t.Fatalf("hello = %+v", c.Hello)
	}
	var info protocol.HostInfo
	if err := c.Call(context.Background(), protocol.MethodHostInfo, nil, &info); err != nil {
		t.Fatal(err)
	}
	if info.PodmanVersion != "5.2.1" {
		t.Fatalf("host.info = %+v", info)
	}

	// Typed agent errors keep their exit code across the wire.
	err = c.Call(context.Background(), protocol.MethodBoxStart, protocol.BoxStartParams{ID: "kardus-0123456789ab"}, nil)
	if spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("box.start unknown box: err=%v code=%d", err, spec.ExitCode(err))
	}
	err = c.Call(context.Background(), "box.snapshot", map[string]string{"id": "kardus-0123456789ab"}, nil)
	if spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("unknown method: err=%v code=%d", err, spec.ExitCode(err))
	}
	// Unknown params are rejected, never silently ignored.
	err = c.Call(context.Background(), protocol.MethodBoxInspect, map[string]any{"id": "kardus-0123456789ab", "privileged": true}, nil)
	if spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("unknown param: err=%v", err)
	}
}

func TestDialReportsMissingAgentAndUnreachableHost(t *testing.T) {
	h, tr := newHost(t)
	_, err := hostclient.Dial(context.Background(), tr, target, version.Version)
	if !hostclient.IsAgentMissing(err) {
		t.Fatalf("missing agent: err=%v", err)
	}

	h.Unreachable = true
	_, err = hostclient.Dial(context.Background(), tr, target, version.Version)
	if spec.ExitCode(err) != spec.ExitTransport {
		t.Fatalf("unreachable: err=%v code=%d", err, spec.ExitCode(err))
	}
}

func TestAgentArgsRejectsUnsafeVersions(t *testing.T) {
	args, err := hostclient.AgentArgs("0.3.0", "agent", "stdio")
	if err != nil || args[0] != "~/.local/share/kardus/agent/0.3.0/kardus" {
		t.Fatalf("AgentArgs = %v, %v", args, err)
	}
	for _, bad := range []string{"", "../../bin", "1.0;rm -rf ~", "-v", "1 2"} {
		if _, err := hostclient.AgentArgs(bad); err == nil {
			t.Fatalf("AgentArgs(%q) accepted", bad)
		}
	}
}
