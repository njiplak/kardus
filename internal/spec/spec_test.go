package spec

import (
	"errors"
	"strings"
	"testing"
)

func TestExitCodes(t *testing.T) {
	if got := ExitCode(nil); got != ExitOK {
		t.Fatalf("ExitCode(nil) = %d, want %d", got, ExitOK)
	}
	if got := ExitCode(errors.New("plain")); got != ExitGeneral {
		t.Fatalf("ExitCode(plain) = %d, want %d", got, ExitGeneral)
	}
	cases := []struct {
		err  error
		want int
	}{
		{UsageError("bad", nil), ExitUsageConfig},
		{PolicyError("denied", nil), ExitPolicyTrust},
		{TransportError("ssh", nil), ExitTransport},
		{PrerequisiteError("podman", nil), ExitPrerequisite},
	}
	for _, tc := range cases {
		if got := ExitCode(tc.err); got != tc.want {
			t.Fatalf("ExitCode(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}
}

func TestValidateName(t *testing.T) {
	valid := []string{"a", "dev", "hetzner-eu", "box-01", strings.Repeat("a", 63)}
	for _, v := range valid {
		if err := ValidateName("box", v); err != nil {
			t.Fatalf("ValidateName(%q) unexpected error: %v", v, err)
		}
	}

	invalid := []string{"", "-abc", "Dev", "foo_bar", "foo.bar", "foo;rm", strings.Repeat("a", 64)}
	for _, v := range invalid {
		err := ValidateName("box", v)
		if err == nil {
			t.Fatalf("ValidateName(%q) succeeded, want error", v)
		}
		if ExitCode(err) != ExitUsageConfig {
			t.Fatalf("ValidateName(%q) exit code = %d, want %d", v, ExitCode(err), ExitUsageConfig)
		}
	}
}

func TestEnvValidation(t *testing.T) {
	k, v, hasVal, err := ParseEnvEntry("API_KEY=abc=123")
	if err != nil || k != "API_KEY" || v != "abc=123" || !hasVal {
		t.Fatalf("ParseEnvEntry literal = (%q, %q, %v, %v)", k, v, hasVal, err)
	}

	k, v, hasVal, err = ParseEnvEntry("_OPENAI_KEY_2")
	if err != nil || k != "_OPENAI_KEY_2" || v != "" || hasVal {
		t.Fatalf("ParseEnvEntry bare = (%q, %q, %v, %v)", k, v, hasVal, err)
	}

	for _, bad := range []string{"", "1ABC", "BAD-KEY", "A=b\nc", "A=b\x00c", "FOO BAR=1"} {
		if _, _, _, err := ParseEnvEntry(bad); err == nil {
			t.Fatalf("ParseEnvEntry(%q) succeeded, want error", bad)
		}
	}
}

func TestValidateImageRef(t *testing.T) {
	domain, norm, err := ValidateImageRef("ghcr.io/ilzam/kardus-go126:latest")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if domain != "ghcr.io" || norm != "ghcr.io/ilzam/kardus-go126:latest" {
		t.Fatalf("got (%q, %q)", domain, norm)
	}

	domain, _, err = ValidateImageRef("postgres:17")
	if err != nil || domain != "docker.io" {
		t.Fatalf("postgres:17 -> (%q, %v), want docker.io", domain, err)
	}

	for _, bad := range []string{"", "alpine;rm -rf /", "alpine$(id)", "alpine `id`", "bad image"} {
		if _, _, err := ValidateImageRef(bad); err == nil {
			t.Fatalf("ValidateImageRef(%q) succeeded, want error", bad)
		}
	}
}

func TestValidateNetworkAllowEntry(t *testing.T) {
	for _, ok := range []string{"api.anthropic.com:443", "proxy.golang.org:443", "1.1.1.1:443"} {
		if err := ValidateNetworkAllowEntry(ok); err != nil {
			t.Fatalf("ValidateNetworkAllowEntry(%q) error: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "api.anthropic.com", ":443", "api.anthropic.com:0", "api.anthropic.com:70000", "api.com:443;id"} {
		if err := ValidateNetworkAllowEntry(bad); err == nil {
			t.Fatalf("ValidateNetworkAllowEntry(%q) succeeded, want error", bad)
		}
	}
}

func TestNormalizeGitRemoteURL(t *testing.T) {
	cases := []string{
		"git@github.com:ilzam/payments-api.git",
		"ssh://git@GitHub.com/ilzam/payments-api.git",
		"https://github.com/ilzam/payments-api",
		"https://GitHub.com/ilzam/payments-api/",
		"https://user@github.com/ilzam/payments-api.git/",
	}
	const want = "github.com/ilzam/payments-api"
	for _, raw := range cases {
		got, err := NormalizeGitRemoteURL(raw)
		if err != nil {
			t.Fatalf("NormalizeGitRemoteURL(%q) error: %v", raw, err)
		}
		if got != want {
			t.Fatalf("NormalizeGitRemoteURL(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestIdentityDeriveHash(t *testing.T) {
	id := Identity{
		Scope:     ScopeProject,
		Owner:     "ilzam",
		Project:   "payments-api",
		ProjectID: "github.com/ilzam/payments-api",
		Box:       "dev",
	}
	h := id.Hash()
	if len(h) != 12 {
		t.Fatalf("Hash() len = %d, want 12 (%q)", len(h), h)
	}
	if id.ContainerName() != "kardus-"+h {
		t.Fatalf("ContainerName() = %q", id.ContainerName())
	}
	if id.VolumeName() != "kardus-vol-"+h {
		t.Fatalf("VolumeName() = %q", id.VolumeName())
	}
	if id.NetworkName() != "kardus-net-"+h {
		t.Fatalf("NetworkName() = %q", id.NetworkName())
	}

	// Global scope ignores project_id.
	g1 := DeriveHash(ScopeGlobal, "ilzam", "ignored", "scratch")
	g2 := DeriveHash(ScopeGlobal, "ilzam", "", "scratch")
	if g1 != g2 {
		t.Fatalf("global scope hash differed with project_id: %q vs %q", g1, g2)
	}

	// Different project_id with same box name must not collide.
	other := DeriveHash(ScopeProject, "ilzam", "github.com/ilzam/other-api", "dev")
	if h == other {
		t.Fatalf("different project_id collided: %q", h)
	}
}

func TestComputeSpecHashCanonical(t *testing.T) {
	a := SpecHashInput{
		Image:        "ghcr.io/ilzam/kardus-go126:latest",
		CPUs:         2,
		MemoryBytes:  4 * 1024 * 1024 * 1024,
		PIDsLimit:    512,
		GPUs:         "0",
		ShmSizeBytes: 64 * 1024 * 1024,
		Ports:        []int{5173, 3000, 3000},
		Network: NetworkHashInput{
			Mode:          NetworkRestricted,
			Allow:         []string{"proxy.golang.org:443", "api.anthropic.com:443"},
			BlockMetadata: true,
			BlockPrivate:  true,
		},
		Services: map[string]ServiceHashInput{
			"db": {
				Image: "docker.io/library/postgres:17",
				Env:   []string{"B=2", "A=1"},
			},
		},
	}
	b := a
	b.Ports = []int{3000, 5173}
	b.Network.Allow = []string{"api.anthropic.com:443", "proxy.golang.org:443", "api.anthropic.com:443"}
	b.Services = map[string]ServiceHashInput{
		"db": {
			Image: "docker.io/library/postgres:17",
			Env:   []string{"A=1", "B=2"},
		},
	}

	ha, err := ComputeSpecHash(a)
	if err != nil {
		t.Fatalf("ComputeSpecHash(a) error: %v", err)
	}
	hb, err := ComputeSpecHash(b)
	if err != nil {
		t.Fatalf("ComputeSpecHash(b) error: %v", err)
	}
	if len(ha) != 12 || ha != hb {
		t.Fatalf("canonical spec hash mismatch: %q vs %q", ha, hb)
	}

	b.CPUs = 4
	hc, _ := ComputeSpecHash(b)
	if ha == hc {
		t.Fatalf("spec hash did not change when CPUs changed")
	}
}

func TestMCPActions(t *testing.T) {
	for _, act := range []string{
		MCPActionBoxList,
		MCPActionBoxCreate,
		MCPActionBoxStart,
		MCPActionBoxStop,
		MCPActionBoxRun,
		MCPActionBoxRemove,
		MCPActionBoxRemoveWithVolumes,
	} {
		if !IsValidMCPAction(act) {
			t.Fatalf("expected valid MCP action %q", act)
		}
	}
	if IsValidMCPAction("box.exec") || IsValidMCPAction("host.bootstrap") {
		t.Fatalf("unexpectedly accepted unknown MCP action")
	}
}
