//go:build linux

package runtime

import (
	"fmt"
	"net"
	"net/netip"
	goruntime "runtime"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// withNetNSConn enters netnsPath on a dedicated OS thread without attempting to restore
// back to the host's init_net afterward. Inside "podman unshare" (a rootless userns),
// switching into the container's netns succeeds, whereas mdlayher/socket's restore back
// to init_net fails with EPERM because the unprivileged userns does not own init_net.
// Returning from the goroutine while still locked lets the Go runtime terminate that
// single OS thread cleanly.
func withNetNSConn(netnsPath string, fn func(*nftables.Conn) error) error {
	fd, err := unix.Open(netnsPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open network namespace %s: %w", netnsPath, err)
	}
	defer unix.Close(fd)

	errCh := make(chan error, 1)
	go func() {
		goruntime.LockOSThread()
		if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
			errCh <- fmt.Errorf("enter network namespace %s: %w", netnsPath, err)
			return
		}
		conn, err := nftables.New(nftables.AsLasting())
		if err != nil {
			errCh <- fmt.Errorf("open nftables connection: %w", err)
			return
		}
		defer conn.CloseLasting()
		errCh <- fn(conn)
	}()
	return <-errCh
}

// InstallFirewall installs the Kardus egress table in the network namespace at netnsPath.
// The caller must hold CAP_NET_ADMIN over that namespace (the agent re-executes itself
// under "podman unshare" for rootless containers). It replaces any older Kardus table.
func InstallFirewall(netnsPath string, fs FirewallSpec) error {
	rules, err := firewallRules(fs)
	if err != nil {
		return err
	}
	return withNetNSConn(netnsPath, func(conn *nftables.Conn) error {
		if present, err := tablePresent(conn); err != nil {
			return err
		} else if present {
			conn.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: FirewallTable})
		}

		table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: FirewallTable})
		policy := nftables.ChainPolicyAccept
		if fs.DefaultDrop {
			policy = nftables.ChainPolicyDrop
		}
		chain := conn.AddChain(&nftables.Chain{
			Name:     "egress",
			Table:    table,
			Type:     nftables.ChainTypeFilter,
			Hooknum:  nftables.ChainHookOutput,
			Priority: nftables.ChainPriorityFilter,
			Policy:   &policy,
		})
		for _, exprs := range rules {
			conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: exprs})
		}
		if err := conn.Flush(); err != nil {
			return fmt.Errorf("install nftables rules: %w", err)
		}
		return nil
	})
}

// FirewallInstalled reports whether the Kardus table exists in the namespace at netnsPath.
func FirewallInstalled(netnsPath string) (bool, error) {
	var present bool
	err := withNetNSConn(netnsPath, func(conn *nftables.Conn) error {
		var err error
		present, err = tablePresent(conn)
		return err
	})
	return present, err
}

func tablePresent(conn *nftables.Conn) (bool, error) {
	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return false, fmt.Errorf("list nftables tables: %w", err)
	}
	for _, t := range tables {
		if t.Name == FirewallTable {
			return true, nil
		}
	}
	return false, nil
}

// firewallRules builds the egress chain rules in evaluation order:
// established/related accept, loopback accept, box subnet accept, blocked ranges drop.
func firewallRules(fs FirewallSpec) ([][]expr.Any, error) {
	allow, drop, err := fs.Prefixes()
	if err != nil {
		return nil, err
	}
	rules := [][]expr.Any{
		{
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
				Xor:            binaryutil.NativeEndian.PutUint32(0),
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
		{
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname("lo")},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
	for _, p := range allow {
		rules = append(rules, append(prefixMatch(p), &expr.Verdict{Kind: expr.VerdictAccept}))
	}
	for _, p := range drop {
		rules = append(rules, append(prefixMatch(p), &expr.Verdict{Kind: expr.VerdictDrop}))
	}
	return rules, nil
}

// prefixMatch matches packets whose destination address falls inside p.
func prefixMatch(p netip.Prefix) []expr.Any {
	proto, offset, length := byte(unix.NFPROTO_IPV4), uint32(16), uint32(4)
	if p.Addr().Is6() {
		proto, offset, length = byte(unix.NFPROTO_IPV6), 24, 16
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            length,
			Mask:           net.CIDRMask(p.Bits(), int(length)*8),
			Xor:            make([]byte, length),
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p.Masked().Addr().AsSlice()},
	}
}

func ifname(n string) []byte {
	b := make([]byte, 16)
	copy(b, n)
	return b
}
