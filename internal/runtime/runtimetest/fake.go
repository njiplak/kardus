// Package runtimetest provides an in-memory runtime.Driver for tests.
package runtimetest

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/spec"
)

// Box is the fake state of one box.
type Box struct {
	Record      protocol.BoxRecord
	Params      protocol.BoxCreateParams
	Env         []string
	Network     protocol.NetworkParams
	Starts      int
	Snapshots   map[string]protocol.SnapshotRecord
	Processes   []string
	TmuxClients int
	// RolledBackTo is the snapshot whose image the container runs from after a rollback.
	RolledBackTo string
}

// ExecCall records one Exec invocation.
type ExecCall struct {
	ID   string
	Opts runtime.ExecOptions
}

// Driver is an in-memory runtime.Driver.
type Driver struct {
	mu    sync.Mutex
	Boxes map[string]*Box
	Execs []ExecCall
	// ExecFunc handles Exec; the default writes "ran: <cmd>" and returns 0, or returns
	// N for the command "exit N".
	ExecFunc func(id string, o runtime.ExecOptions) int
	// MissingFirewall is returned by FirewallMissing.
	MissingFirewall []string
	// PulledImages records PullImage calls.
	PulledImages []string
	// Removed keeps the snapshots of removed boxes, which outlive the box like on a host.
	Removed map[string]map[string]protocol.SnapshotRecord
}

// New returns an empty fake driver.
func New() *Driver { return &Driver{Boxes: map[string]*Box{}} }

func (d *Driver) Name() string { return "fake" }

func (d *Driver) Create(ctx context.Context, p protocol.BoxCreateParams) (protocol.BoxCreateResult, error) {
	if err := runtime.ValidateCreate(p); err != nil {
		return protocol.BoxCreateResult{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	hash := spec.DeriveHash(p.Scope, p.Owner, p.ProjectID, p.Box)
	id := spec.ContainerName(hash)
	if _, ok := d.Boxes[id]; ok {
		return protocol.BoxCreateResult{}, spec.UsageError("box already exists", nil)
	}
	ports := map[string]string{}
	for i, port := range p.Ports {
		ports[strconv.Itoa(port)] = "127.0.0.1:" + strconv.Itoa(41000+i)
	}
	var svcs []string
	for n := range p.Services {
		svcs = append(svcs, n)
	}
	slices.Sort(svcs)
	digest := "sha256:" + strings.Repeat("ab", 32)
	d.Boxes[id] = &Box{
		Params: p,
		Record: protocol.BoxRecord{
			ID: id, Scope: p.Scope, Owner: p.Owner, Project: p.Project, ProjectID: p.ProjectID,
			Box: p.Box, Template: p.Template, Status: "created", ImageDigest: digest,
			SpecHash: p.SpecHash, CreatedAt: "2026-12-20T09:00:00Z", Schema: 1, Ports: ports,
			Volume: spec.VolumeName(hash), Network: spec.NetworkName(hash), Services: svcs,
		},
		Snapshots: map[string]protocol.SnapshotRecord{},
		Processes: []string{"catatonit", "sleep"},
	}
	if snaps, ok := d.Removed[id]; ok {
		d.Boxes[id].Snapshots = snaps
		delete(d.Removed, id)
	}
	return protocol.BoxCreateResult{
		ID: id, Runtime: "podman", Rootless: true, ImageDigest: digest, Status: "created",
		Volume: spec.VolumeName(hash), Network: spec.NetworkName(hash),
	}, nil
}

func (d *Driver) box(id string) (*Box, error) {
	b, ok := d.Boxes[id]
	if !ok {
		return nil, spec.UsageError(fmt.Sprintf("box %s does not exist", id), nil)
	}
	return b, nil
}

func (d *Driver) Start(ctx context.Context, id string, n protocol.NetworkParams) (protocol.StatusResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := d.box(id)
	if err != nil {
		return protocol.StatusResult{}, err
	}
	b.Network = n
	b.Starts++
	b.Record.Status = "running"
	return protocol.StatusResult{ID: id, Status: "running", Ports: b.Record.Ports}, nil
}

func (d *Driver) Stop(ctx context.Context, id string, timeoutSec int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := d.box(id)
	if err != nil {
		return err
	}
	b.Record.Status = "exited"
	return nil
}

func (d *Driver) Remove(ctx context.Context, id string, removeVolume bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if b, ok := d.Boxes[id]; ok && len(b.Snapshots) > 0 {
		if d.Removed == nil {
			d.Removed = map[string]map[string]protocol.SnapshotRecord{}
		}
		d.Removed[id] = b.Snapshots
	}
	delete(d.Boxes, id)
	return nil
}

func (d *Driver) List(ctx context.Context, owner, projectID string) ([]protocol.BoxRecord, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []protocol.BoxRecord
	for _, b := range d.Boxes {
		if (owner != "" && b.Record.Owner != owner) || (projectID != "" && b.Record.ProjectID != projectID) {
			continue
		}
		out = append(out, b.Record)
	}
	slices.SortFunc(out, func(a, b protocol.BoxRecord) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (d *Driver) Inspect(ctx context.Context, id string) (protocol.BoxRecord, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, ok := d.Boxes[id]
	if !ok {
		return protocol.BoxRecord{}, false, nil
	}
	return b.Record, true, nil
}

func (d *Driver) WriteEnv(ctx context.Context, id string, lines []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := d.box(id)
	if err != nil {
		return err
	}
	b.Env = slices.Clone(lines)
	return nil
}

func (d *Driver) ReadEnv(ctx context.Context, id string) ([]runtime.EnvVar, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := d.box(id)
	if err != nil {
		return nil, err
	}
	return runtime.ParseEnvFile([]byte(strings.Join(b.Env, "\n"))), nil
}

func (d *Driver) Exec(ctx context.Context, id string, o runtime.ExecOptions) (int, error) {
	d.mu.Lock()
	d.Execs = append(d.Execs, ExecCall{ID: id, Opts: o})
	fn := d.ExecFunc
	d.mu.Unlock()
	if fn != nil {
		return fn(id, o), nil
	}
	if len(o.Command) == 2 && o.Command[0] == "exit" {
		n, _ := strconv.Atoi(o.Command[1])
		return n, nil
	}
	if o.Stdout != nil {
		_, _ = io.WriteString(o.Stdout, "ran: "+strings.Join(o.Command, " ")+"\n")
	}
	return 0, nil
}

func (d *Driver) FirewallMissing(ctx context.Context) ([]string, error) {
	return d.MissingFirewall, nil
}

func (d *Driver) Snapshot(ctx context.Context, id, snapName, snapDir string, force bool) (protocol.SnapshotRecord, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := d.box(id)
	if err != nil {
		return protocol.SnapshotRecord{}, err
	}
	if b.Snapshots == nil {
		b.Snapshots = map[string]protocol.SnapshotRecord{}
	}
	if _, ok := b.Snapshots[snapName]; ok && !force {
		return protocol.SnapshotRecord{}, spec.UsageError(fmt.Sprintf("snapshot %q already exists for box %s; pass --force to replace it", snapName, id), nil).
			WithReason(spec.ReasonSnapshotExists, "pass --force to replace it, or choose another name")
	}
	rec := protocol.SnapshotRecord{
		SnapshotID: "localhost/kardus-snap-" + strings.TrimPrefix(id, "kardus-") + ":" + snapName,
		Name:       snapName,
		CreatedAt:  "2026-12-20T10:00:00Z",
		Driver:     "commit",
	}
	b.Snapshots[snapName] = rec
	return rec, nil
}

func (d *Driver) ListSnapshots(ctx context.Context, id, snapDir string) ([]protocol.SnapshotRecord, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	snaps := d.Removed[id]
	if b, ok := d.Boxes[id]; ok {
		snaps = b.Snapshots
	}
	out := make([]protocol.SnapshotRecord, 0, len(snaps))
	for _, s := range snaps {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b protocol.SnapshotRecord) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (d *Driver) RemoveSnapshot(ctx context.Context, id, snapName, snapDir string) (protocol.BoxSnapshotRemoveResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := d.box(id)
	if err != nil {
		return protocol.BoxSnapshotRemoveResult{}, err
	}
	if _, ok := b.Snapshots[snapName]; !ok {
		return protocol.BoxSnapshotRemoveResult{}, snapshotNotFound(snapName, id)
	}
	delete(b.Snapshots, snapName)
	return protocol.BoxSnapshotRemoveResult{Name: snapName, ImageInUse: b.RolledBackTo == snapName}, nil
}

// RemoveSnapshots deletes the snapshots that Remove kept for a removed box.
func (d *Driver) RemoveSnapshots(ctx context.Context, id, snapDir string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	snaps := d.Removed[id]
	delete(d.Removed, id)
	var names []string
	for n := range snaps {
		names = append(names, n)
	}
	slices.Sort(names)
	return names, nil
}

func (d *Driver) Rollback(ctx context.Context, id, snapName, snapDir string, createReq protocol.BoxCreateParams) (protocol.StatusResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := d.box(id)
	if err != nil {
		return protocol.StatusResult{}, err
	}
	if _, ok := b.Snapshots[snapName]; !ok {
		return protocol.StatusResult{}, snapshotNotFound(snapName, id)
	}
	// The recreated container starts with an empty /run/kardus tmpfs.
	b.Env = nil
	b.RolledBackTo = snapName
	b.Record.Status = "running"
	b.Starts++
	return protocol.StatusResult{ID: id, Status: "running", Ports: b.Record.Ports}, nil
}

func (d *Driver) Clone(ctx context.Context, sourceID, snapName, targetBox, snapDir string, sourceCreate protocol.BoxCreateParams) (protocol.BoxCloneResult, error) {
	d.mu.Lock()
	src, err := d.box(sourceID)
	if err != nil {
		d.mu.Unlock()
		return protocol.BoxCloneResult{}, err
	}
	if snapName != "" {
		if _, ok := src.Snapshots[snapName]; !ok {
			d.mu.Unlock()
			return protocol.BoxCloneResult{}, snapshotNotFound(snapName, sourceID)
		}
	}
	targetParams := src.Params
	targetParams.Box = targetBox
	d.mu.Unlock()

	created, err := d.Create(ctx, targetParams)
	if err != nil {
		return protocol.BoxCloneResult{}, err
	}
	started, err := d.Start(ctx, created.ID, targetParams.Network)
	if err != nil {
		return protocol.BoxCloneResult{}, err
	}
	return protocol.BoxCloneResult(started), nil
}

func (d *Driver) ListProcesses(ctx context.Context, id string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := d.box(id)
	if err != nil {
		return nil, err
	}
	return slices.Clone(b.Processes), nil
}

func (d *Driver) TmuxClientCount(ctx context.Context, id string) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := d.box(id)
	if err != nil {
		return 0, err
	}
	return b.TmuxClients, nil
}

func (d *Driver) PullImage(ctx context.Context, ref string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.PulledImages = append(d.PulledImages, ref)
	return nil
}

func snapshotNotFound(snapName, id string) error {
	return spec.UsageError(fmt.Sprintf("snapshot %q not found for box %s", snapName, id), nil).
		WithReason(spec.ReasonSnapshotNotFound, "list snapshots with: kardus snap ls <box>")
}

// ExecCalls returns a copy of the recorded Exec calls.
func (d *Driver) ExecCalls() []ExecCall {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.Execs)
}
