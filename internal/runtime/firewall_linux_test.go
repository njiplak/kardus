//go:build linux

package runtime

import (
	"bytes"
	"net"
	"testing"

	"github.com/google/nftables/expr"
)

func TestFirewallRulesOrderAndMasks(t *testing.T) {
	fs := FirewallSpec{Allow: []string{"10.89.3.0/24"}, Drop: []string{"169.254.169.254/32", "172.16.0.0/12", "fc00::/7"}}
	rules, err := firewallRules(fs)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2+1+3 {
		t.Fatalf("rule count = %d", len(rules))
	}
	verdict := func(r []expr.Any) expr.VerdictKind { return r[len(r)-1].(*expr.Verdict).Kind }
	if verdict(rules[0]) != expr.VerdictAccept || verdict(rules[1]) != expr.VerdictAccept || verdict(rules[2]) != expr.VerdictAccept {
		t.Fatal("established, loopback, and box subnet rules must accept first")
	}
	for _, r := range rules[3:] {
		if verdict(r) != expr.VerdictDrop {
			t.Fatal("blocked ranges must drop")
		}
	}
	// 172.16.0.0/12 -> mask 255.240.0.0 and network 172.16.0.0.
	bw := rules[4][3].(*expr.Bitwise)
	if !bytes.Equal(bw.Mask, net.CIDRMask(12, 32)) {
		t.Fatalf("mask = %v", bw.Mask)
	}
	if cmp := rules[4][4].(*expr.Cmp); !bytes.Equal(cmp.Data, []byte{172, 16, 0, 0}) {
		t.Fatalf("network = %v", cmp.Data)
	}
	if p := rules[5][2].(*expr.Payload); p.Len != 16 || p.Offset != 24 {
		t.Fatalf("IPv6 payload = %+v", p)
	}
}
