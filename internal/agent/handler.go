// Package agent implements the host agent side of Kardus: "kardus agent stdio"
// (JSON-RPC 2.0 over stdin and stdout) and "kardus agent exec" (docs/04 section 4).
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/runtime"
	"ilzam.dev/kardus/internal/spec"
	"ilzam.dev/kardus/internal/version"
)

// Handler dispatches Layer 1 and Layer 2 JSON-RPC methods to a runtime.Driver.
type Handler struct {
	Driver    runtime.Driver
	State     *StateStore
	HostInfo  func(ctx context.Context) (protocol.HostInfo, error)
	HostStats func(ctx context.Context) (protocol.HostStats, error)
	Prewarmer *Prewarmer
	Daemon    bool
	Now       func() time.Time
}

// rpcError carries a JSON-RPC protocol error code (method not found, invalid params).
type rpcError struct {
	code int
	msg  string
}

func (e *rpcError) Error() string { return e.msg }

func decode(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &rpcError{code: protocol.CodeInvalidParams, msg: "invalid params: " + err.Error()}
	}
	return nil
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// Handle runs one JSON-RPC method and returns its result.
func (h *Handler) Handle(ctx context.Context, method string, raw json.RawMessage) (any, error) {
	switch method {
	case protocol.MethodAgentHello:
		var p protocol.HelloParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		mine := protocol.ProtocolRange{Min: version.ProtocolMin, Max: version.ProtocolMax}
		proto, ok := protocol.Negotiate(p.Protocol, mine)
		if !ok {
			return nil, spec.PrerequisiteError(fmt.Sprintf("no common protocol: CLI %d-%d, host agent %d-%d", p.Protocol.Min, p.Protocol.Max, mine.Min, mine.Max), nil)
		}
		return protocol.HelloResult{AgentVersion: version.Version, Protocol: proto, LabelSchema: version.LabelSchema, Daemon: h.Daemon}, nil

	case protocol.MethodHostInfo:
		if h.HostInfo == nil {
			return nil, spec.PrerequisiteError("host.info is not available on this host", nil)
		}
		return h.HostInfo(ctx)

	case protocol.MethodHostStats:
		if h.HostStats == nil {
			return nil, spec.PrerequisiteError("host.stats is not available on this host", nil)
		}
		return h.HostStats(ctx)

	case protocol.MethodHostPrewarm:
		var p protocol.HostPrewarmParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		if h.Prewarmer == nil {
			return nil, spec.PrerequisiteError("template pre-warming requires the Layer 2 host daemon", nil)
		}
		queued, err := h.Prewarmer.Register(p.Images, p.Replace)
		if err != nil {
			return nil, err
		}
		return protocol.HostPrewarmResult{Queued: queued}, nil

	case protocol.MethodBoxList:
		var p protocol.BoxListParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		if err := spec.ValidateName("owner", p.Owner); err != nil {
			return nil, err
		}
		recs, err := h.Driver.List(ctx, p.Owner, p.ProjectID)
		if err != nil {
			return nil, err
		}
		for i := range recs {
			recs[i].State, _ = h.State.Load(recs[i].ID)
		}
		if recs == nil {
			recs = []protocol.BoxRecord{}
		}
		return protocol.BoxListResult{Boxes: recs}, nil

	case protocol.MethodBoxCreate:
		var p protocol.BoxCreateParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		res, err := h.Driver.Create(ctx, p)
		if err != nil {
			return nil, err
		}
		idle := p.IdleTimeout
		if idle == "" {
			idle = "0"
		}
		createRaw, _ := json.Marshal(p)
		if err := h.State.Save(res.ID, protocol.BoxState{IdleTimeout: idle, Spec: p.Spec, CreateParams: createRaw, UpdatedAt: h.stamp()}); err != nil {
			return nil, err
		}
		return res, nil

	case protocol.MethodBoxStart:
		var p protocol.BoxStartParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		if _, err := h.mutable(ctx, p.ID); err != nil {
			return nil, err
		}
		st, err := h.State.Load(p.ID)
		if err != nil {
			return nil, err
		}
		res, err := h.Driver.Start(ctx, p.ID, networkFromState(st))
		if err != nil {
			return nil, err
		}
		if st == nil {
			st = &protocol.BoxState{}
		}
		if p.IdleTimeout != "" {
			st.IdleTimeout = p.IdleTimeout
		}
		st.LastActivity = h.stamp()
		st.UpdatedAt = st.LastActivity
		if err := h.State.Save(p.ID, *st); err != nil {
			return nil, err
		}
		return res, nil

	case protocol.MethodBoxStop:
		var p protocol.BoxStopParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		if _, err := h.mutable(ctx, p.ID); err != nil {
			return nil, err
		}
		if err := h.Driver.Stop(ctx, p.ID, p.TimeoutSec); err != nil {
			return nil, err
		}
		return protocol.StatusResult{ID: p.ID, Status: "stopped"}, nil

	case protocol.MethodBoxRemove:
		var p protocol.BoxRemoveParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		if _, err := h.mutable(ctx, p.ID); err != nil {
			// A crash or a failed rollback can leave the network, volume, and state file of a
			// box without its container. The state file proves the box existed, so remove
			// those leftovers instead of refusing.
			st, serr := h.State.Load(p.ID)
			if serr != nil || st == nil || spec.ExitCode(err) != spec.ExitUsageConfig {
				return nil, err
			}
		}
		if err := h.Driver.Remove(ctx, p.ID, p.RemoveVolume); err != nil {
			return nil, err
		}
		if err := h.State.Delete(p.ID); err != nil {
			return nil, err
		}
		res := protocol.BoxRemoveResult{StatusResult: protocol.StatusResult{ID: p.ID, Status: "removed"}}
		if p.RemoveSnapshots {
			// After the container is gone, so podman can delete the image it ran from.
			removed, err := h.Driver.RemoveSnapshots(ctx, p.ID, h.State.SnapshotsDir())
			if err != nil {
				return nil, err
			}
			res.RemovedSnapshots = removed
		}
		return res, nil

	case protocol.MethodBoxEnvWrite:
		var p protocol.BoxEnvWriteParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		if _, err := h.mutable(ctx, p.ID); err != nil {
			return nil, err
		}
		if err := h.Driver.WriteEnv(ctx, p.ID, p.Env); err != nil {
			return nil, err
		}
		return protocol.StatusResult{ID: p.ID, Status: "env_written"}, nil

	case protocol.MethodBoxInspect:
		var p protocol.BoxIDParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		if err := protocol.ValidateBoxID(p.ID); err != nil {
			return nil, err
		}
		rec, found, err := h.Driver.Inspect(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		if found {
			if rec.State, err = h.State.Load(p.ID); err != nil {
				return nil, err
			}
		}
		return protocol.BoxInspectResult{Found: found, Box: rec}, nil

	case protocol.MethodBoxStateUpdate:
		var p protocol.BoxStateUpdateParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		if _, err := h.mutable(ctx, p.ID); err != nil {
			return nil, err
		}
		st, err := h.State.Load(p.ID)
		if err != nil {
			return nil, err
		}
		if st == nil {
			st = &protocol.BoxState{IdleTimeout: "0"}
		}
		if p.OnCreateDone != nil {
			st.OnCreateDone = *p.OnCreateDone
		}
		if p.InitialSyncDone != nil {
			st.InitialSyncDone = *p.InitialSyncDone
		}
		if p.IdleTimeout != nil {
			st.IdleTimeout = *p.IdleTimeout
		}
		st.UpdatedAt = h.stamp()
		if err := h.State.Save(p.ID, *st); err != nil {
			return nil, err
		}
		return st, nil

	case protocol.MethodBoxSnapshot:
		var p protocol.BoxSnapshotParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		if _, err := h.mutable(ctx, p.ID); err != nil {
			return nil, err
		}
		if err := spec.ValidateName("snapshot", p.Name); err != nil {
			return nil, err
		}
		return h.Driver.Snapshot(ctx, p.ID, p.Name, h.State.SnapshotsDir(), p.Force)

	case protocol.MethodBoxSnapshotList:
		var p protocol.BoxIDParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		if err := protocol.ValidateBoxID(p.ID); err != nil {
			return nil, err
		}
		snaps, err := h.Driver.ListSnapshots(ctx, p.ID, h.State.SnapshotsDir())
		if err != nil {
			return nil, err
		}
		if snaps == nil {
			snaps = []protocol.SnapshotRecord{}
		}
		return protocol.BoxSnapshotListResult{Snapshots: snaps}, nil

	case protocol.MethodBoxSnapshotRm:
		var p protocol.BoxSnapshotRemoveParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		// Like box.snapshot.list, this needs no container: snapshots outlive kardus rm.
		if err := protocol.ValidateBoxID(p.ID); err != nil {
			return nil, err
		}
		if err := spec.ValidateName("snapshot", p.Name); err != nil {
			return nil, err
		}
		return h.Driver.RemoveSnapshot(ctx, p.ID, p.Name, h.State.SnapshotsDir())

	case protocol.MethodBoxRollback:
		var p protocol.BoxRollbackParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		rec, err := h.mutable(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		if err := spec.ValidateName("snapshot", p.Name); err != nil {
			return nil, err
		}
		st, err := h.State.Load(p.ID)
		if err != nil {
			return nil, err
		}
		createReq := createParamsFromState(rec, st)
		res, err := h.Driver.Rollback(ctx, p.ID, p.Name, h.State.SnapshotsDir(), createReq)
		if err != nil {
			return nil, err
		}
		if st != nil {
			st.LastActivity = h.stamp()
			st.UpdatedAt = st.LastActivity
			_ = h.State.Save(p.ID, *st)
		}
		return res, nil

	case protocol.MethodBoxClone:
		var p protocol.BoxCloneParams
		if err := decode(raw, &p); err != nil {
			return nil, err
		}
		rec, err := h.mutable(ctx, p.Source)
		if err != nil {
			return nil, err
		}
		if err := spec.ValidateName("box", p.TargetBox); err != nil {
			return nil, err
		}
		if p.Snapshot != "" {
			if err := spec.ValidateName("snapshot", p.Snapshot); err != nil {
				return nil, err
			}
		}
		st, err := h.State.Load(p.Source)
		if err != nil {
			return nil, err
		}
		sourceCreate := createParamsFromState(rec, st)
		res, err := h.Driver.Clone(ctx, p.Source, p.Snapshot, p.TargetBox, h.State.SnapshotsDir(), sourceCreate)
		if err != nil {
			return nil, err
		}
		targetCreate := sourceCreate
		targetCreate.Box = p.TargetBox
		targetRaw, _ := json.Marshal(targetCreate)
		var specRaw json.RawMessage
		idle := "0"
		if st != nil {
			specRaw = st.Spec
			if st.IdleTimeout != "" {
				idle = st.IdleTimeout
			}
		}
		_ = h.State.Save(res.ID, protocol.BoxState{
			IdleTimeout:  idle,
			OnCreateDone: true,
			LastActivity: h.stamp(),
			UpdatedAt:    h.stamp(),
			Spec:         specRaw,
			CreateParams: targetRaw,
		})
		return res, nil
	}
	return nil, &rpcError{code: protocol.CodeMethodNotFound, msg: fmt.Sprintf("method %q is not supported by host agent %s", method, version.Version)}
}

func createParamsFromState(rec protocol.BoxRecord, st *protocol.BoxState) protocol.BoxCreateParams {
	if st != nil && len(st.CreateParams) > 0 {
		var p protocol.BoxCreateParams
		if json.Unmarshal(st.CreateParams, &p) == nil && p.Box != "" {
			return p
		}
	}
	return protocol.BoxCreateParams{
		Scope:     rec.Scope,
		Owner:     rec.Owner,
		Project:   rec.Project,
		ProjectID: rec.ProjectID,
		Box:       rec.Box,
		Template:  rec.Template,
		Image:     rec.ImageDigest,
		SpecHash:  rec.SpecHash,
		CPUs:      2,
		Memory:    "4g",
		PIDsLimit: 512,
		ShmSize:   "64m",
		Workdir:   "/workspace",
		Network:   networkFromState(st),
	}
}

func (h *Handler) stamp() string { return h.now().UTC().Format(time.RFC3339) }

// mutable checks that box id exists and that its label schema is not newer than this
// agent supports before any mutating call (docs/04 section 5.1).
func (h *Handler) mutable(ctx context.Context, id string) (protocol.BoxRecord, error) {
	if err := protocol.ValidateBoxID(id); err != nil {
		return protocol.BoxRecord{}, err
	}
	rec, found, err := h.Driver.Inspect(ctx, id)
	if err != nil {
		return protocol.BoxRecord{}, err
	}
	if !found {
		return protocol.BoxRecord{}, spec.UsageError(fmt.Sprintf("box %s does not exist on this host", id), nil)
	}
	if rec.Schema > version.LabelSchema {
		return protocol.BoxRecord{}, spec.PolicyError(fmt.Sprintf("box %s uses label schema %d, newer than this host agent supports (%d); upgrade kardus", id, rec.Schema, version.LabelSchema), nil)
	}
	return rec, nil
}

// networkFromState reads the stored network policy. Without a state file it uses the
// strictest Layer 1 defaults so a lost file never loosens egress rules.
func networkFromState(st *protocol.BoxState) protocol.NetworkParams {
	strict := protocol.NetworkParams{Mode: spec.NetworkBridge, BlockMetadata: true, BlockPrivate: true}
	if st == nil || len(st.Spec) == 0 {
		return strict
	}
	var in spec.SpecHashInput
	if err := json.Unmarshal(st.Spec, &in); err != nil || in.Network.Mode == "" {
		return strict
	}
	return protocol.NetworkParams{
		Mode:          in.Network.Mode,
		Allow:         in.Network.Allow,
		BlockMetadata: in.Network.BlockMetadata,
		BlockPrivate:  in.Network.BlockPrivate,
	}
}
