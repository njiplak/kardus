package runtime

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/spec"
)

// recordingRunner fakes podman: it records every call and answers from small rules.
type recordingRunner struct {
	calls       [][]string
	stdin       []string
	containers  map[string]string // name -> status
	controllers []string
	firewallErr error
	images      map[string]bool // answers "image exists" when set
	exportTar   []byte          // written by "volume export"; an empty archive when nil
}

func newRunner() *recordingRunner {
	return &recordingRunner{containers: map[string]string{}, controllers: []string{"cpu", "memory", "pids"}}
}

func (r *recordingRunner) Run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	r.calls = append(r.calls, args)
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		r.stdin = append(r.stdin, string(b))
	}
	notFound := &CommandError{Args: args, ExitCode: 1}
	switch {
	case args[0] == "info":
		info := map[string]any{
			"host":    map[string]any{"cgroupVersion": "v2", "cgroupControllers": r.controllers, "security": map[string]any{"rootless": true}},
			"version": map[string]any{"Version": "5.2.1"},
		}
		return json.Marshal(info)
	case args[0] == "container" && args[1] == "exists":
		if _, ok := r.containers[args[2]]; ok {
			return nil, nil
		}
		return nil, notFound
	case (args[0] == "network" || args[0] == "volume") && args[1] == "exists":
		return nil, notFound
	case args[0] == "image" && args[1] == "exists" && r.images != nil:
		if r.images[args[2]] {
			return nil, nil
		}
		return nil, notFound
	case args[0] == "volume" && args[1] == "export":
		data := r.exportTar
		if data == nil {
			data = tarOf(nil)
		}
		return nil, os.WriteFile(args[len(args)-1], data, 0o600)
	case args[0] == "image" && args[1] == "inspect":
		return []byte("sha256:" + strings.Repeat("ab", 32) + "\n"), nil
	case args[0] == "create":
		for _, a := range args {
			if name, ok := strings.CutPrefix(a, "--name="); ok {
				r.containers[name] = "created"
			}
		}
		return nil, nil
	case args[0] == "container" && args[1] == "inspect" && args[2] == "--format":
		return []byte("/run/user/1000/netns/netns-1\n"), nil
	case args[0] == "container" && args[1] == "inspect":
		return json.Marshal([]map[string]any{{"Name": args[2], "State": map[string]any{"Status": r.containers[args[2]]}, "Config": map[string]any{"Labels": map[string]string{}}}})
	case args[0] == "network" && args[1] == "inspect":
		return []byte(`[{"subnets":[{"subnet":"10.89.3.0/24","gateway":"10.89.3.1"}]}]`), nil
	case args[0] == "ps":
		var out []map[string]any
		for name := range r.containers {
			if _, svc, ok := strings.Cut(name, "-svc-"); ok {
				out = append(out, map[string]any{"Names": []string{name}, "State": r.containers[name], "Labels": map[string]string{LabelService: svc}})
			}
		}
		return json.Marshal(out)
	case args[0] == "unshare":
		return nil, r.firewallErr
	case args[0] == "start":
		r.containers[args[1]] = "running"
		return nil, nil
	}
	return nil, nil
}

// tarOf builds a tar archive from headers; regular files get no content.
func tarOf(hdrs []*tar.Header) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range hdrs {
		_ = tw.WriteHeader(h)
	}
	_ = tw.Close()
	return buf.Bytes()
}

func (r *recordingRunner) find(prefix ...string) [][]string {
	var out [][]string
	for _, c := range r.calls {
		if len(c) >= len(prefix) && slices.Equal(c[:len(prefix)], prefix) {
			out = append(out, c)
		}
	}
	return out
}

func baseParams() protocol.BoxCreateParams {
	return protocol.BoxCreateParams{
		Scope: spec.ScopeProject, Owner: "ilzam", Project: "payments", ProjectID: "github.com/ilzam/payments",
		Box: "dev", Template: "base", Image: "ghcr.io/ilzam/kardus-base:latest", SpecHash: "e3b0c44298fc",
		CPUs: 2, Memory: "4g", PIDsLimit: 512, ShmSize: "64m", Ports: []int{8080},
		Network: protocol.NetworkParams{Mode: spec.NetworkBridge, BlockMetadata: true, BlockPrivate: true},
		Services: map[string]protocol.ServiceParams{
			"db": {Image: "docker.io/library/postgres:17", Env: []string{"POSTGRES_PASSWORD=dev"}},
		},
	}
}

func newDriver(r *recordingRunner) *Podman {
	return &Podman{Runner: r, SelfPath: "/home/dev/.local/share/kardus/agent/0.1.0/kardus", Now: func() time.Time { return time.Unix(0, 0) }}
}

func assertHardened(t *testing.T, what string, args []string) {
	t.Helper()
	for _, flag := range hardeningArgs() {
		if !slices.Contains(args, flag) {
			t.Fatalf("%s is missing hardening flag %s:\n%v", what, flag, args)
		}
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--privileged") || strings.HasPrefix(a, "--cap-add=ALL") || strings.Contains(a, "host") && strings.HasPrefix(a, "--network=") {
			t.Fatalf("%s has forbidden flag %s", what, a)
		}
	}
	for _, prefix := range []string{"--cpus=", "--memory=", "--pids-limit="} {
		if !slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, prefix) }) {
			t.Fatalf("%s is missing mandatory limit %s", what, prefix)
		}
	}
}

func TestCreateHardensBoxAndEverySidecar(t *testing.T) {
	r := newRunner()
	res, err := newDriver(r).Create(context.Background(), baseParams())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if res.ID != "kardus-"+spec.DeriveHash(spec.ScopeProject, "ilzam", "github.com/ilzam/payments", "dev") || !res.Rootless {
		t.Fatalf("result = %+v", res)
	}

	creates := r.find("create")
	if len(creates) != 2 {
		t.Fatalf("podman create calls = %d, want sidecar + box", len(creates))
	}
	sidecar, box := creates[0], creates[1]

	assertHardened(t, "sidecar", sidecar)
	digest := "@sha256:" + strings.Repeat("ab", 32)
	for _, want := range []string{
		"--network-alias=db", "--env=POSTGRES_PASSWORD=dev", "--cpus=2", "--memory=4294967296", "--pids-limit=512",
		"--label=" + LabelService + "=db", "docker.io/library/postgres" + digest,
	} {
		if !slices.Contains(sidecar, want) {
			t.Fatalf("sidecar create missing %q:\n%v", want, sidecar)
		}
	}

	assertHardened(t, "box", box)
	for _, want := range []string{
		"--user=0:0", "--publish=127.0.0.1::8080/tcp", "--shm-size=67108864",
		"--tmpfs=/run/kardus:rw,noexec,nosuid,nodev,mode=0700,size=1m",
		"--volume=" + res.Volume + ":/workspace:U", "--network=" + res.Network,
		"--init", "--entrypoint=sleep", "ghcr.io/ilzam/kardus-base" + digest,
		"--label=" + spec.LabelSpecHash + "=e3b0c44298fc", "--label=" + spec.LabelManaged + "=true",
		"--label=" + spec.LabelImageDigest + "=sha256:" + strings.Repeat("ab", 32),
	} {
		if !slices.Contains(box, want) {
			t.Fatalf("box create missing %q:\n%v", want, box)
		}
	}
	for _, a := range box {
		if strings.HasPrefix(a, "--publish=") && !strings.HasPrefix(a, "--publish=127.0.0.1:") {
			t.Fatalf("port not bound to 127.0.0.1: %s", a)
		}
	}

	if nets := r.find("network", "create"); len(nets) != 1 || slices.Contains(nets[0], "--internal") {
		t.Fatalf("bridge network create = %v", nets)
	}
	if len(r.find("pull", "--quiet")) != 2 {
		t.Fatalf("expected both images pulled and pinned, calls: %v", r.calls)
	}
}

func TestCreateNetworkNoneIsInternal(t *testing.T) {
	r := newRunner()
	p := baseParams()
	p.Network.Mode = spec.NetworkNone
	if _, err := newDriver(r).Create(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if nets := r.find("network", "create"); len(nets) != 1 || !slices.Contains(nets[0], "--internal") {
		t.Fatalf("network none create = %v", nets)
	}
}

func TestCreateFailsClosed(t *testing.T) {
	t.Run("restricted without agent binary fails closed", func(t *testing.T) {
		r := newRunner()
		p := baseParams()
		p.Network.Mode = spec.NetworkRestricted
		drv := newDriver(r)
		drv.SelfPath = ""
		_, err := drv.Create(context.Background(), p)
		if spec.ExitCode(err) != spec.ExitPrerequisite || len(r.calls) != 0 {
			t.Fatalf("restricted without SelfPath: err=%v calls=%v", err, r.calls)
		}
	})
	t.Run("restricted creates hardened proxy and default-drop firewall", func(t *testing.T) {
		r := newRunner()
		p := baseParams()
		p.Network.Mode = spec.NetworkRestricted
		p.Network.Allow = []string{"api.anthropic.com:443"}
		drv := newDriver(r)
		res, err := drv.Create(context.Background(), p)
		if err != nil {
			t.Fatalf("restricted Create: %v", err)
		}
		creates := r.find("create")
		if len(creates) != 3 {
			t.Fatalf("restricted podman create calls = %d, want proxy + sidecar + box", len(creates))
		}
		proxy, box := creates[0], creates[2]
		for _, want := range []string{
			"--read-only", "--cap-drop=all", "--userns=auto", "--security-opt=no-new-privileges:true",
			"--restart=no", "--network-alias=" + ProxyAlias, "--label=" + LabelRole + "=" + RoleProxy,
			"agent", "proxy", "--listen", ProxyListenAddr,
		} {
			if !slices.Contains(proxy, want) {
				t.Fatalf("proxy create missing %q:\n%v", want, proxy)
			}
		}
		for _, want := range []string{
			"--env=HTTP_PROXY=" + ProxyURL, "--env=HTTPS_PROXY=" + ProxyURL,
		} {
			if !slices.Contains(box, want) {
				t.Fatalf("restricted box create missing %q:\n%v", want, box)
			}
		}

		// Start installs standard firewall on proxy first, then default-drop firewall on sidecar + box.
		if _, err := drv.Start(context.Background(), res.ID, p.Network); err != nil {
			t.Fatalf("restricted Start: %v", err)
		}
		fwCalls := r.find("unshare")
		if len(fwCalls) != 3 {
			t.Fatalf("restricted firewall calls = %d, want 3 (proxy + sidecar + box)", len(fwCalls))
		}
		decodeFW := func(call []string) FirewallSpec {
			t.Helper()
			idx := slices.Index(call, "--spec")
			fs, err := DecodeFirewallSpec(call[idx+1])
			if err != nil {
				t.Fatalf("DecodeFirewallSpec: %v", err)
			}
			return fs
		}
		proxyFS := decodeFW(fwCalls[0])
		if proxyFS.DefaultDrop || len(proxyFS.Drop) == 0 {
			t.Fatalf("proxy firewall should block metadata/private without default-drop: %+v", proxyFS)
		}
		for i, c := range fwCalls[1:] {
			fs := decodeFW(c)
			if !fs.DefaultDrop {
				t.Fatalf("container %d firewall must use DefaultDrop in restricted mode: %+v", i, fs)
			}
		}
	})
	t.Run("missing cgroup controller", func(t *testing.T) {
		r := newRunner()
		r.controllers = []string{"memory", "pids"}
		_, err := newDriver(r).Create(context.Background(), baseParams())
		if spec.ExitCode(err) != spec.ExitPrerequisite || len(r.find("create")) != 0 {
			t.Fatalf("missing cpu controller: err=%v", err)
		}
	})
	t.Run("allow unlimited", func(t *testing.T) {
		r := newRunner()
		r.controllers = []string{"memory", "pids"}
		p := baseParams()
		p.AllowUnlimited = true
		res, err := newDriver(r).Create(context.Background(), p)
		if err != nil || len(res.Warnings) == 0 {
			t.Fatalf("allow unlimited: res=%+v err=%v", res, err)
		}
		for _, c := range r.find("create") {
			if slices.ContainsFunc(c, func(a string) bool { return strings.HasPrefix(a, "--cpus=") }) {
				t.Fatalf("--cpus passed although the cpu controller is missing: %v", c)
			}
		}
	})
}

func TestValidateCreateRejectsBadLimits(t *testing.T) {
	mutate := map[string]func(*protocol.BoxCreateParams){
		"negative sidecar cpus": func(p *protocol.BoxCreateParams) {
			p.Services["db"] = protocol.ServiceParams{Image: "postgres:17", CPUs: -100}
		},
		"negative sidecar pids": func(p *protocol.BoxCreateParams) {
			p.Services["db"] = protocol.ServiceParams{Image: "postgres:17", PIDsLimit: -1}
		},
		"NaN box cpus": func(p *protocol.BoxCreateParams) { p.CPUs = math.NaN() },
		"zero pids":    func(p *protocol.BoxCreateParams) { p.PIDsLimit = 0 },
		"bare sidecar env": func(p *protocol.BoxCreateParams) {
			p.Services["db"] = protocol.ServiceParams{Image: "postgres:17", Env: []string{"AWS_SECRET"}}
		},
		"bad owner":              func(p *protocol.BoxCreateParams) { p.Owner = "Bad Owner" },
		"relative workdir":       func(p *protocol.BoxCreateParams) { p.Workdir = "workspace" },
		"image with metachar":    func(p *protocol.BoxCreateParams) { p.Image = "alpine;rm" },
		"allow entry with space": func(p *protocol.BoxCreateParams) { p.Network.Allow = []string{"a b:443"} },
	}
	for name, m := range mutate {
		t.Run(name, func(t *testing.T) {
			p := baseParams()
			m(&p)
			if err := ValidateCreate(p); err == nil {
				t.Fatal("ValidateCreate accepted invalid params")
			}
		})
	}
}

func TestStartInstallsFirewallBetweenInitAndStart(t *testing.T) {
	r := newRunner()
	d := newDriver(r)
	res, err := d.Create(context.Background(), baseParams())
	if err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	if _, err := d.Start(context.Background(), res.ID, baseParams().Network); err != nil {
		t.Fatalf("Start: %v", err)
	}
	var steps []string
	for _, c := range r.calls {
		switch c[0] {
		case "init", "start":
			steps = append(steps, c[0]+" "+c[1])
		case "unshare":
			steps = append(steps, "firewall")
			if !slices.Contains(c, "--netns") || c[1] != d.SelfPath || c[2] != "agent" || c[3] != "firewall" {
				t.Fatalf("firewall re-exec = %v", c)
			}
			fs, err := DecodeFirewallSpec(c[len(c)-1])
			if err != nil || !slices.Contains(fs.Allow, "10.89.3.0/24") || !slices.Contains(fs.Drop, "169.254.169.254/32") || !slices.Contains(fs.Drop, "10.0.0.0/8") {
				t.Fatalf("firewall spec = %+v err=%v", fs, err)
			}
		}
	}
	sidecar := res.ID + "-svc-db"
	want := []string{"init " + sidecar, "firewall", "start " + sidecar, "init " + res.ID, "firewall", "start " + res.ID}
	if !slices.Equal(steps, want) {
		t.Fatalf("start steps = %q, want %q", steps, want)
	}
}

func TestStartRefusesWhenFirewallFails(t *testing.T) {
	r := newRunner()
	d := newDriver(r)
	res, err := d.Create(context.Background(), baseParams())
	if err != nil {
		t.Fatal(err)
	}
	r.firewallErr = errors.New("netlink: operation not permitted")
	r.calls = nil
	_, err = d.Start(context.Background(), res.ID, baseParams().Network)
	if spec.ExitCode(err) != spec.ExitPrerequisite {
		t.Fatalf("Start with failing firewall: err=%v", err)
	}
	if len(r.find("start")) != 0 {
		t.Fatalf("container started without firewall rules: %v", r.calls)
	}
}

func TestWriteEnvAndExecArgsKeepSecretsOutOfArguments(t *testing.T) {
	r := newRunner()
	d := newDriver(r)
	if err := d.WriteEnv(context.Background(), "kardus-0123456789ab", []string{"TOKEN=abc", "A=1"}); err != nil {
		t.Fatal(err)
	}
	if len(r.stdin) != 1 || r.stdin[0] != "TOKEN=abc\nA=1\n" {
		t.Fatalf("env stdin = %q", r.stdin)
	}
	for _, c := range r.calls {
		if strings.Contains(strings.Join(c, " "), "abc") {
			t.Fatalf("secret value appears in podman arguments: %v", c)
		}
	}
	install := r.find("exec", "--interactive", "--user", "0")
	if len(install) != 1 || !slices.Contains(install[0], "0400") {
		t.Fatalf("env install call = %v", install)
	}
	if err := d.WriteEnv(context.Background(), "kardus-0123456789ab", []string{"BAD=line\nINJECT=1"}); err == nil {
		t.Fatal("WriteEnv accepted a newline in a value")
	}

	args := ExecArgs("kardus-0123456789ab", ExecOptions{
		Command: []string{"make", "test"}, TTY: true, Workdir: "/workspace",
		Env: []EnvVar{{Key: "TOKEN", Value: "abc"}},
	})
	want := []string{"exec", "--interactive", "--tty", "--workdir", "/workspace", "--env", "TOKEN", "kardus-0123456789ab", "make", "test"}
	if !slices.Equal(args, want) {
		t.Fatalf("ExecArgs = %v, want %v", args, want)
	}
}

func TestBuildFirewallSpec(t *testing.T) {
	fs, err := BuildFirewallSpec(protocol.NetworkParams{BlockMetadata: true, BlockPrivate: true}, []string{"10.89.3.7/24"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fs.Allow, []string{"10.89.3.0/24"}) || !slices.Contains(fs.Drop, "fc00::/7") || !slices.Contains(fs.Drop, "172.16.0.0/12") {
		t.Fatalf("spec = %+v", fs)
	}
	fs, _ = BuildFirewallSpec(protocol.NetworkParams{}, nil)
	if len(fs.Drop) != 0 {
		t.Fatalf("no blocks requested but drop = %v", fs.Drop)
	}
	enc, _ := fs.Encode()
	if _, err := DecodeFirewallSpec(enc); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeFirewallSpec("e30"); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildFirewallSpec(protocol.NetworkParams{}, []string{"not-a-cidr"}); spec.ExitCode(err) != spec.ExitPrerequisite {
		t.Fatalf("bad subnet err = %v", err)
	}
}

func TestParseEnvFileSkipsMalformedLines(t *testing.T) {
	long := strings.Repeat("x", 2<<20)
	got := ParseEnvFile([]byte("A=1\nnot a pair\n1BAD=x\nB=two=parts\nCR=v\r\nLONG=" + long + "\nAFTER=kept\n"))
	want := []EnvVar{{Key: "A", Value: "1"}, {Key: "B", Value: "two=parts"}, {Key: "CR", Value: "v\r"}, {Key: "LONG", Value: long}, {Key: "AFTER", Value: "kept"}}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseEnvFile = %+v", got)
	}
}

func TestExecNeverForwardsHostReservedEnv(t *testing.T) {
	env := []EnvVar{
		{Key: "API_TOKEN", Value: "secret"},
		{Key: "LD_PRELOAD", Value: "/tmp/evil.so"},
		{Key: "CONTAINERS_CONF", Value: "/tmp/evil.conf"},
		{Key: "GODEBUG", Value: "x509ignoreCN=1"},
		{Key: "https_proxy", Value: "http://evil:3128"},
		{Key: "SSH_AUTH_SOCK", Value: "/tmp/agent"},
		{Key: "GOFLAGS", Value: "-mod=mod"},
		{Key: "_CONTAINERS_USERNS_CONFIGURED", Value: "1"},
	}
	safe, skipped := SplitHostSafeEnv(env, []string{"PATH=/usr/bin", "SSH_AUTH_SOCK=/run/user/1000/agent"})
	var safeKeys []string
	for _, e := range safe {
		safeKeys = append(safeKeys, e.Key)
	}
	if !slices.Equal(safeKeys, []string{"API_TOKEN", "GOFLAGS"}) {
		t.Fatalf("safe keys = %v, want [API_TOKEN GOFLAGS]", safeKeys)
	}
	if !slices.Equal(skipped, []string{"LD_PRELOAD", "CONTAINERS_CONF", "GODEBUG", "https_proxy", "SSH_AUTH_SOCK", "_CONTAINERS_USERNS_CONFIGURED"}) {
		t.Fatalf("skipped = %v", skipped)
	}
}

func TestMetadataAndSharedRangesAreBlocked(t *testing.T) {
	fs, err := BuildFirewallSpec(protocol.NetworkParams{BlockMetadata: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"169.254.169.254/32", "fd00:ec2::254/128", "100.100.100.200/32"} {
		if !slices.Contains(fs.Drop, want) {
			t.Errorf("block_metadata does not drop %s", want)
		}
	}
	fs, err = BuildFirewallSpec(protocol.NetworkParams{BlockPrivate: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(fs.Drop, "100.64.0.0/10") {
		t.Errorf("block_private does not drop the RFC 6598 shared range used by Tailscale")
	}
}

// podman exec leaves the exec'd process running when its client dies, so a cancelled
// StopOnCancel exec must stop the tagged box processes (bug_findings R2).
func TestExecStopsTaggedProcessesOnlyWhenCancelled(t *testing.T) {
	r := newRunner()
	drv := newDriver(r)
	var execArgs []string
	drv.ExecCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		execArgs = args
		return exec.CommandContext(ctx, "sleep", "5")
	}
	id := "kardus-0123456789ab"

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := drv.Exec(ctx, id, ExecOptions{Command: []string{"npm", "run", "dev"}, StopOnCancel: true}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if !slices.Contains(execArgs, ExecTokenEnv) {
		t.Fatalf("podman exec args %v do not pass %s", execArgs, ExecTokenEnv)
	}
	stops := r.find("unshare", drv.SelfPath, "agent", "exec-stop", "--token")
	if len(stops) != 1 || stops[0][len(stops[0])-1] == "" {
		t.Fatalf("exec-stop calls = %v, want one with a token", r.calls)
	}

	r.calls = nil
	drv.ExecCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "true")
	}
	if _, err := drv.Exec(context.Background(), id, ExecOptions{Command: []string{"true"}, StopOnCancel: true}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("a finished exec ran podman calls %v", r.calls)
	}
}
