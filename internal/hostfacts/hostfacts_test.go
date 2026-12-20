package hostfacts

import "testing"

func TestParseVersionAndAtLeast(t *testing.T) {
	for in, want := range map[string]bool{"4.9.0": true, "4.9.3": true, "5.0.0-dev": true, "4.8.9": false, "3.4.4": false, "4.10": true} {
		v, ok := ParseVersion(in)
		if !ok || AtLeast(v, MinPodman) != want {
			t.Fatalf("%s: v=%v ok=%v", in, v, ok)
		}
	}
	if _, ok := ParseVersion("podman"); ok {
		t.Fatal("ParseVersion accepted text")
	}
}

func TestSubIDs(t *testing.T) {
	ranges := ParseSubIDs([]byte("# comment\ndev:100000:65536\n1000:200000:65536\nbob:150000:65536\nbroken\n"))
	count, overlap := SubIDSummary(ranges, "dev", "1000")
	if count != 131072 || !overlap {
		t.Fatalf("count=%d overlap=%v", count, overlap)
	}
	if next := NextFreeSubIDStart(ranges); next != 265536 {
		t.Fatalf("next = %d", next)
	}
	if NextFreeSubIDStart(nil) != 100000 {
		t.Fatal("empty start")
	}
}

func TestOSReleaseAndArch(t *testing.T) {
	r := ParseOSRelease([]byte("NAME=\"Rocky Linux\"\nID=\"rocky\"\nVERSION_ID=\"9.4\"\n"))
	if r.ID != "rocky" || r.VersionID != "9.4" {
		t.Fatalf("os-release = %+v", r)
	}
	if NormalizeArch("x86_64") != "amd64" || NormalizeArch("aarch64") != "arm64" || NormalizeArch("riscv64") != "" {
		t.Fatal("NormalizeArch")
	}
}
