package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/version"
)

const agentCLIProject = "version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    workdir: /workspace\n    sync:\n      mode: manual\n"

func TestRunJSONCapturesOutputAndExitCode(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject(agentCLIProject)
	e.mustRun(e.projectArgs("up")...)
	e.host.Driver.ExecFunc = func(id string, o runtime.ExecOptions) int {
		_, _ = o.Stdout.Write([]byte(strings.Repeat("o", 100) + "END"))
		_, _ = o.Stderr.Write([]byte("boom\n"))
		return 3
	}

	code, out, errOut := e.run(e.projectArgs("run", "dev", "--json", "--max-output", "20", "-w", "pkg/api", "--", "make", "test")...)
	if code != 3 {
		t.Fatalf("run --json exit = %d, want the command's 3\n%s", code, errOut)
	}
	var res runResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if res.ExitCode != 3 || res.TimedOut || res.Box != "dev" || res.Host != "vps" || res.Workdir != "/workspace/pkg/api" {
		t.Fatalf("run result = %+v", res)
	}
	// The first and last 10 bytes survive a 20-byte cap.
	if !res.Truncated || !strings.HasPrefix(res.Stdout, "oooooooooo\n[... kardus:") || !strings.HasSuffix(res.Stdout, "oooooooEND") {
		t.Fatalf("stdout = %q truncated=%v", res.Stdout, res.Truncated)
	}
	if res.Stderr != "boom\n" {
		t.Fatalf("stderr = %q", res.Stderr)
	}
	calls := e.host.Driver.ExecCalls()
	if last := calls[len(calls)-1]; last.Opts.Workdir != "/workspace/pkg/api" {
		t.Fatalf("workdir sent to the host = %q", last.Opts.Workdir)
	}

	// An absolute --workdir is used as is.
	e.host.Driver.ExecFunc = nil
	e.mustRun(e.projectArgs("run", "dev", "--workdir", "/tmp", "--", "true")...)
	calls = e.host.Driver.ExecCalls()
	if last := calls[len(calls)-1]; last.Opts.Workdir != "/tmp" {
		t.Fatalf("absolute workdir = %q", last.Opts.Workdir)
	}
	if code, _, _ := e.run(e.projectArgs("run", "dev", "--max-output", "10", "--", "true")...); code != spec.ExitRunSetup {
		t.Fatalf("--max-output without --json exit = %d, want 125", code)
	}
}

func TestRunTimeoutStopsCommandAndExits124(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject(agentCLIProject)
	e.mustRun(e.projectArgs("up")...)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	e.host.Driver.ExecFunc = func(id string, o runtime.ExecOptions) int {
		_, _ = o.Stdout.Write([]byte("started\n"))
		<-release
		return 0
	}

	code, out, errOut := e.run(e.projectArgs("run", "dev", "--json", "--timeout", "200ms", "--", "sleep", "600")...)
	if code != ExitRunTimeout || errOut != "" {
		t.Fatalf("run --timeout: code=%d stderr=%q", code, errOut)
	}
	var res runResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if !res.TimedOut || res.ExitCode != ExitRunTimeout || res.Stdout != "started\n" {
		t.Fatalf("timeout result = %+v", res)
	}
	calls := e.host.Driver.ExecCalls()
	if !calls[len(calls)-1].Opts.StopOnCancel {
		t.Fatal("kardus run does not ask the host to stop the command on disconnect")
	}

	code, _, errOut = e.run(e.projectArgs("run", "dev", "--timeout", "100ms", "--", "sleep", "600")...)
	if code != ExitRunTimeout || !strings.Contains(errOut, "timed out") || !strings.Contains(errOut, "hint: ") {
		t.Fatalf("text run --timeout: code=%d stderr=%q", code, errOut)
	}
}

// Agents branch on reason and stop on needs_human instead of retrying.
func TestJSONErrorsCarryReasonHintAndNeedsHuman(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject(agentCLIProject)

	decode := func(errOut string) (out struct {
		Error    spec.Error `json:"error"`
		Warnings []string   `json:"warnings"`
	}) {
		t.Helper()
		var raw struct {
			Error struct {
				Code       int    `json:"code"`
				Message    string `json:"message"`
				Reason     string `json:"reason"`
				Hint       string `json:"hint"`
				NeedsHuman bool   `json:"needs_human"`
			} `json:"error"`
			Warnings []string `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(errOut), &raw); err != nil {
			t.Fatalf("decode stderr %q: %v", errOut, err)
		}
		out.Error = spec.Error{Code: raw.Error.Code, Message: raw.Error.Message, Reason: raw.Error.Reason, Hint: raw.Error.Hint, NeedsHuman: raw.Error.NeedsHuman}
		out.Warnings = raw.Warnings
		return out
	}

	_, _, errOut := e.run(e.projectArgs("snap", "ls", "dev", "--json")...)
	if got := decode(errOut).Error; got.Reason != spec.ReasonBoxNotFound || got.Hint != "run: kardus up dev" || got.NeedsHuman {
		t.Fatalf("missing box error = %+v", got)
	}

	e.mustRun(e.projectArgs("up")...)
	e.mustRun(e.projectArgs("snap", "create", "dev", "pre-edit")...)
	_, _, errOut = e.run(e.projectArgs("snap", "create", "dev", "pre-edit", "--json")...)
	if got := decode(errOut).Error; got.Reason != spec.ReasonSnapshotExists || got.Hint == "" {
		t.Fatalf("duplicate snapshot error = %+v", got)
	}
	e.mustRun(e.projectArgs("stop", "dev")...)
	code, _, errOut := e.run(e.projectArgs("run", "dev", "--json", "--", "true")...)
	if got := decode(errOut).Error; code != spec.ExitRunSetup || got.Reason != spec.ReasonBoxStopped {
		t.Fatalf("stopped box: code=%d error=%+v", code, got)
	}

	// A trust refusal needs the user, even when kardus run maps it to exit code 125.
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    env:\n      - SECRET_TOKEN\n    sync:\n      mode: manual\n")
	code, _, errOut = e.run(e.projectArgs("up", "--json")...)
	if got := decode(errOut).Error; code != spec.ExitPolicyTrust || got.Reason != spec.ReasonTrustRequired || !got.NeedsHuman {
		t.Fatalf("trust error: code=%d error=%+v", code, got)
	}
	code, _, errOut = e.run(e.projectArgs("snap", "rollback", "dev", "pre-edit", "--json")...)
	if got := decode(errOut).Error; code != spec.ExitPolicyTrust || !got.NeedsHuman {
		t.Fatalf("rollback trust error: code=%d error=%+v", code, got)
	}

	// Text mode prints the hint on its own line.
	e.writeProject(agentCLIProject)
	_, _, errOut = e.run(e.projectArgs("run", "dev", "--", "true")...)
	if !strings.Contains(errOut, "error: box dev is exited") || !strings.Contains(errOut, "hint: run: kardus up dev") {
		t.Fatalf("text error = %q", errOut)
	}
}

func TestJSONEnvironmentSwitches(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject(agentCLIProject)

	// KARDUS_JSON=1 turns --json on; --json=false turns it off again.
	t.Setenv("KARDUS_JSON", "1")
	out := e.mustRun(e.projectArgs("up")...)
	if !strings.Contains(out, `"status": "running"`) {
		t.Fatalf("up under KARDUS_JSON = %q", out)
	}
	if out := e.mustRun(e.projectArgs("stop", "dev", "--json=false")...); strings.HasPrefix(out, "{") {
		t.Fatalf("--json=false still printed JSON: %q", out)
	}
	t.Setenv("KARDUS_JSON", "")

	// KARDUS_NON_INTERACTIVE=1 refuses a trust prompt even on a terminal.
	ttyCheck = func(any) bool { return true }
	t.Setenv("KARDUS_NON_INTERACTIVE", "1")
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    env:\n      - SECRET_TOKEN\n    sync:\n      mode: manual\n")
	if code, out, errOut := e.run(e.projectArgs("up")...); code != spec.ExitPolicyTrust || strings.Contains(errOut, "Approve") {
		t.Fatalf("non-interactive trust: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestInspectReportsManifestStateDriftAndSnapshots(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    cpus: 1\n    memory: 1g\n    ports: [3000]\n    env:\n      - APP_ENV=dev\n    sync:\n      mode: manual\n")

	// A declared box that does not exist yet is not an error.
	var res inspectResult
	if err := json.Unmarshal([]byte(e.mustRun(e.projectArgs("inspect", "dev", "--json")...)), &res); err != nil {
		t.Fatal(err)
	}
	if res.Exists || res.Status != "not_created" || !res.Declared || res.Workdir != "/workspace" {
		t.Fatalf("inspect before up = %+v", res)
	}

	e.mustRun(e.projectArgs("up")...)
	e.mustRun(e.projectArgs("snap", "create", "dev", "pre-edit")...)
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    cpus: 2\n    memory: 1g\n    ports: [3000]\n    env:\n      - APP_ENV=dev\n    sync:\n      mode: manual\n")
	if err := json.Unmarshal([]byte(e.mustRun(e.projectArgs("inspect", "dev", "--json")...)), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Exists || res.Host != "vps" || res.Status != "running" || res.Ports["3000"] == "" ||
		res.Network.Mode != "bridge" || len(res.EnvNames) != 1 || res.EnvNames[0] != "APP_ENV" {
		t.Fatalf("inspect after up = %+v", res)
	}
	if !res.Drift.Detected || len(res.Drift.ChangedFields) != 1 || res.Drift.ChangedFields[0] != "cpus" {
		t.Fatalf("drift = %+v", res.Drift)
	}
	if len(res.Snapshots) != 1 || res.Snapshots[0].Name != "pre-edit" {
		t.Fatalf("snapshots = %+v", res.Snapshots)
	}
	if out := e.mustRun(e.projectArgs("inspect", "dev")...); !strings.Contains(out, "drift:") || !strings.Contains(out, "pre-edit") {
		t.Fatalf("text inspect = %s", out)
	}
	if code, _, errOut := e.run(e.projectArgs("inspect", "nope", "--json")...); code != spec.ExitUsageConfig || !strings.Contains(errOut, spec.ReasonBoxNotFound) {
		t.Fatalf("inspect unknown box: code=%d err=%s", code, errOut)
	}
}

func TestUpDryRunChangesNothing(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject("version: 1\nboxes:\n  dev:\n    image: docker.io/library/alpine:3.20\n    env:\n      - UNSET_FOR_DRY_RUN\n    on_create:\n      - echo hi\n    sync:\n      mode: manual\n")

	var plan upPlan
	if err := json.Unmarshal([]byte(e.mustRun(e.projectArgs("up", "--dry-run", "--json")...)), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Action != "create" || plan.Host != "vps" || plan.Exists || !plan.TrustApprovalRequired || !plan.WouldRunHooks ||
		len(plan.MissingEnv) != 1 || plan.MissingEnv[0] != "UNSET_FOR_DRY_RUN" {
		t.Fatalf("dry-run plan = %+v", plan)
	}
	if len(e.host.Driver.Boxes) != 0 {
		t.Fatal("dry-run created a box")
	}

	// A host without this agent version is reported, not changed.
	delete(e.host.Installed, version.Version)
	if code, _, errOut := e.run(e.projectArgs("up", "--dry-run", "--json")...); code != spec.ExitPrerequisite || !strings.Contains(errOut, spec.ReasonAgentNotInstalled) {
		t.Fatalf("dry-run without agent: code=%d err=%s", code, errOut)
	}
	if e.host.Installed[version.Version] {
		t.Fatal("dry-run installed the host agent")
	}
}

// A missing workdir makes the OCI runtime fail like a missing command (127). kardus run
// reports it as a setup failure (125); a missing command in an existing workdir stays 127.
func TestRunMissingWorkdirIsSetupFailure(t *testing.T) {
	e := newSliceEnv(t)
	e.addHost()
	e.writeProject(agentCLIProject)
	e.mustRun(e.projectArgs("up")...)
	e.host.Driver.ExecFunc = func(id string, o runtime.ExecOptions) int {
		switch {
		case len(o.Command) == 3 && o.Command[0] == "test":
			if o.Command[2] == "/workspace/missing" {
				return 1
			}
			return 0
		case o.Workdir == "/workspace/missing", o.Command[0] == "nosuchcmd":
			return 127
		}
		return 0
	}
	code, _, errOut := e.run(e.projectArgs("run", "dev", "-w", "missing", "--", "true")...)
	if code != spec.ExitRunSetup || !strings.Contains(errOut, "workdir /workspace/missing does not exist") {
		t.Fatalf("missing workdir: code=%d err=%q", code, errOut)
	}
	if code, _, _ := e.run(e.projectArgs("run", "dev", "--", "nosuchcmd")...); code != 127 {
		t.Fatalf("missing command exit = %d, want 127", code)
	}
}
