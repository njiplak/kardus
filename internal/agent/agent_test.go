package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/runtime/runtimetest"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/version"
	"ilzam.dev/kardus/internal/xdg"
)

func newHandler(t *testing.T) (*Handler, *runtimetest.Driver) {
	d := runtimetest.New()
	return &Handler{Driver: d, State: &StateStore{Paths: xdg.Paths{StateHome: t.TempDir()}}}, d
}

func call(t *testing.T, h *Handler, method string, params any) (any, error) {
	t.Helper()
	raw, _ := json.Marshal(params)
	return h.Handle(context.Background(), method, raw)
}

func createParams() protocol.BoxCreateParams {
	in := spec.SpecHashInput{Network: spec.NetworkHashInput{Mode: spec.NetworkNone, BlockMetadata: true, BlockPrivate: false}}
	raw, _ := json.Marshal(in)
	return protocol.BoxCreateParams{
		Scope: spec.ScopeGlobal, Owner: "ilzam", Box: "scratch", Image: "alpine:3.20",
		CPUs: 1, Memory: "1g", PIDsLimit: 128, ShmSize: "64m", Spec: raw,
		Network: protocol.NetworkParams{Mode: spec.NetworkNone, BlockMetadata: true},
	}
}

func TestHandlerHelloNegotiation(t *testing.T) {
	h, _ := newHandler(t)
	res, err := call(t, h, protocol.MethodAgentHello, protocol.HelloParams{CLIVersion: "x", Protocol: protocol.ProtocolRange{Min: 1, Max: 9}})
	if err != nil || res.(protocol.HelloResult).Protocol != version.ProtocolMax {
		t.Fatalf("hello = %+v, %v", res, err)
	}
	_, err = call(t, h, protocol.MethodAgentHello, protocol.HelloParams{Protocol: protocol.ProtocolRange{Min: 7, Max: 9}})
	if spec.ExitCode(err) != spec.ExitPrerequisite {
		t.Fatalf("disjoint protocol: %v", err)
	}
}

func TestHandlerStartUsesStoredNetworkPolicy(t *testing.T) {
	h, d := newHandler(t)
	res, err := call(t, h, protocol.MethodBoxCreate, createParams())
	if err != nil {
		t.Fatal(err)
	}
	id := res.(protocol.BoxCreateResult).ID
	if _, err := call(t, h, protocol.MethodBoxStart, protocol.BoxStartParams{ID: id, IdleTimeout: "45m"}); err != nil {
		t.Fatal(err)
	}
	if got := d.Boxes[id].Network; got.Mode != spec.NetworkNone || !got.BlockMetadata || got.BlockPrivate {
		t.Fatalf("start network = %+v, want the stored policy", got)
	}
	st, _ := h.State.Load(id)
	if st == nil || st.IdleTimeout != "45m" || st.LastActivity == "" {
		t.Fatalf("state after start = %+v", st)
	}

	// Without a state file, start falls back to the strictest egress blocks.
	if err := h.State.Delete(id); err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, h, protocol.MethodBoxStart, protocol.BoxStartParams{ID: id}); err != nil {
		t.Fatal(err)
	}
	if got := d.Boxes[id].Network; !got.BlockMetadata || !got.BlockPrivate {
		t.Fatalf("start without state = %+v, want both blocks", got)
	}
}

func TestHandlerRefusesNewerLabelSchemaAndUnknownBoxes(t *testing.T) {
	h, d := newHandler(t)
	res, _ := call(t, h, protocol.MethodBoxCreate, createParams())
	id := res.(protocol.BoxCreateResult).ID
	d.Boxes[id].Record.Schema = version.LabelSchema + 1
	for _, m := range []string{protocol.MethodBoxStop, protocol.MethodBoxRemove} {
		if _, err := call(t, h, m, protocol.BoxIDParams{ID: id}); spec.ExitCode(err) != spec.ExitPolicyTrust {
			t.Fatalf("%s on newer schema: %v", m, err)
		}
	}
	if _, err := call(t, h, protocol.MethodBoxStop, protocol.BoxIDParams{ID: "kardus-ffffffffffff"}); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("stop unknown box: %v", err)
	}
	if _, err := call(t, h, protocol.MethodBoxInspect, protocol.BoxIDParams{ID: "../etc/passwd"}); spec.ExitCode(err) != spec.ExitUsageConfig {
		t.Fatalf("inspect invalid id: %v", err)
	}
}

func TestServeStdioWritesBannerFirstAndAnswersRequests(t *testing.T) {
	h, _ := newHandler(t)
	in := strings.NewReader(`{"jsonrpc":"2.0","id":0,"method":"agent.hello","params":{"cli_version":"0.1.0","protocol":{"min":1,"max":1}}}` + "\n" +
		"not json\n" +
		`{"jsonrpc":"2.0","id":2,"method":"box.unknown","params":{}}` + "\n")
	var out bytes.Buffer
	if err := ServeStdio(context.Background(), in, &out, h); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if lines[0] != protocol.BannerLine || len(lines) != 4 {
		t.Fatalf("output = %q", out.String())
	}
	var hello, parse, missing protocol.Response
	_ = json.Unmarshal([]byte(lines[1]), &hello)
	_ = json.Unmarshal([]byte(lines[2]), &parse)
	_ = json.Unmarshal([]byte(lines[3]), &missing)
	if hello.Error != nil || parse.Error.Code != protocol.CodeParseError || missing.Error.Code != protocol.CodeMethodNotFound {
		t.Fatalf("responses = %+v %+v %+v", hello, parse.Error, missing.Error)
	}
}

func runningBox(t *testing.T) (*runtimetest.Driver, string) {
	t.Helper()
	h, d := newHandler(t)
	res, err := call(t, h, protocol.MethodBoxCreate, createParams())
	if err != nil {
		t.Fatal(err)
	}
	id := res.(protocol.BoxCreateResult).ID
	if _, err := call(t, h, protocol.MethodBoxStart, protocol.BoxStartParams{ID: id}); err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, h, protocol.MethodBoxEnvWrite, protocol.BoxEnvWriteParams{ID: id, Env: []string{"TOKEN=abc"}}); err != nil {
		t.Fatal(err)
	}
	return d, id
}

func TestExecRunLoadsSecretsAndReturnsExitCode(t *testing.T) {
	d, id := runningBox(t)
	var out, errb bytes.Buffer
	code := Exec(context.Background(), d, protocol.ExecRequest{Kind: protocol.ExecKindRun, BoxID: id, Command: []string{"exit", "3"}, LoadSecrets: true}, nil, &out, &errb)
	if code != 3 || out.String() != protocol.BannerLine+"\n" {
		t.Fatalf("exec run: code=%d out=%q err=%q", code, out.String(), errb.String())
	}
	calls := d.ExecCalls()
	if !slices.Equal(calls[0].Opts.Env, []runtime.EnvVar{{Key: "TOKEN", Value: "abc"}}) {
		t.Fatalf("env = %+v", calls[0].Opts.Env)
	}

	// Tar and git streams never load secrets and are not implemented yet.
	code = Exec(context.Background(), d, protocol.ExecRequest{Kind: protocol.ExecKindTar, BoxID: id}, nil, &out, &errb)
	if code != spec.ExitRunSetup {
		t.Fatalf("tar exec code = %d", code)
	}
}

func TestExecShellFallbacks(t *testing.T) {
	d, id := runningBox(t)
	d.ExecFunc = func(_ string, o runtime.ExecOptions) int {
		switch strings.Join(o.Command, " ") {
		case "test -x /bin/bash", "tmux -V":
			return 1
		}
		return 0
	}
	var out, errb bytes.Buffer
	code := Exec(context.Background(), d, protocol.ExecRequest{Kind: protocol.ExecKindShell, BoxID: id, TTY: true, LoadSecrets: true}, nil, &out, &errb)
	calls := d.ExecCalls()
	last := calls[len(calls)-1].Opts
	if code != 0 || !slices.Equal(last.Command, []string{"/bin/sh"}) || !last.TTY {
		t.Fatalf("shell fallback: code=%d last=%+v", code, last)
	}
	if !strings.Contains(errb.String(), "tmux is not installed") || !strings.Contains(errb.String(), "using /bin/sh") {
		t.Fatalf("fallback notices = %q", errb.String())
	}

	code = Exec(context.Background(), d, protocol.ExecRequest{Kind: protocol.ExecKindShell, BoxID: id, ForwardAgent: true}, nil, &out, &errb)
	if code != spec.ExitRunSetup {
		t.Fatalf("forward agent code = %d", code)
	}
}

func TestExecRefusesStoppedBox(t *testing.T) {
	d, id := runningBox(t)
	d.Boxes[id].Record.Status = "exited"
	var out, errb bytes.Buffer
	code := Exec(context.Background(), d, protocol.ExecRequest{Kind: protocol.ExecKindRun, BoxID: id, Command: []string{"true"}}, nil, &out, &errb)
	if code != spec.ExitRunSetup || !strings.Contains(errb.String(), "run kardus up") {
		t.Fatalf("stopped box: code=%d err=%q", code, errb.String())
	}
}

type fakePodmanFacts struct{}

func (fakePodmanFacts) PodmanVersion(context.Context) (string, bool, []string, int, bool, error) {
	return "5.2.1", true, []string{"pids", "cpu", "memory"}, 2, false, nil
}

func TestHostFactsCollect(t *testing.T) {
	root := t.TempDir()
	write := func(p, data string) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("/etc/os-release", "ID=fedora\nVERSION_ID=41\n")
	write("/proc/sys/kernel/osrelease", "6.11.4\n")
	write("/etc/subuid", "dev:100000:655360\nbob:600000:65536\n")
	write("/etc/subgid", "dev:100000:655360\n")
	write("/var/lib/systemd/linger/dev", "")
	write("/run/systemd/system/.keep", "")
	write("/sys/fs/selinux/enforce", "1\n")
	write("/proc/sys/fs/inotify/max_user_watches", "524288\n")
	write("/etc/cdi/nvidia.yaml", "kind: nvidia.com/gpu\n")

	d := runtimetest.New()
	d.MissingFirewall = []string{"kardus-0123456789ab"}
	info, err := HostFacts{
		Root: root, Podman: fakePodmanFacts{}, Driver: d, Arch: "arm64",
		User: func() (*user.User, error) { return &user.User{Username: "dev", Uid: "1000"}, nil },
	}.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.OSID != "fedora" || info.Kernel != "6.11.4" || info.SubUIDCount != 655360 || !info.SubIDOverlap ||
		!info.Linger || !info.Systemd || info.SELinux != "enforcing" || info.CgroupVersion != 2 ||
		!slices.Equal(info.CgroupControllers, []string{"cpu", "memory", "pids"}) || len(info.CDIGPUs) != 1 ||
		len(info.MissingFirewall) != 1 || info.Arch != "arm64" {
		t.Fatalf("host info = %+v", info)
	}
}
