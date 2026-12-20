// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package firecracker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/inclusionAI/sandboxd/internal/firecrackerproto"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	runtimecommon "github.com/inclusionAI/sandboxd/pkg/runtime/internal/common"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// Checkpoint writes a v2 checkpoint directory owned by the caller and keeps
// the incremental lineage alive across generations:
//
//   - tier 1: a base from a previous checkpoint in the same Firecracker
//     process — reflink-clone it and let a SoftDirty snapshot patch the pages
//     of the current window into the clone;
//   - tier 2: a base from the last restore — clone it and use the pagemap
//     (Incremental) ledger, which is the baseline a restored process tracks;
//   - tier 3: no usable base — preallocate a zero memory file and take a
//     first SoftDirty window.
//
// The recorded base only advances to a memory image the running Firecracker
// actually produced (mirroring the fork's ack semantics), so a failed
// generation never leaves a stale base that a later window could be patched
// into incorrectly.
func (handler *Handler) Checkpoint(
	ctx context.Context,
	config runtimecore.CheckpointConfig,
) (retErr error) {
	sandboxID := config.ID
	tStarted := time.Now()
	instance, err := handler.lookupInstance(ctx, sandboxID)
	if err != nil {
		return err
	}
	instance.operationMu.Lock()
	defer instance.operationMu.Unlock()
	state := instance.snapshot()
	vmm := state.vmm(handler.binary)
	running, err := vmm.running()
	if err != nil {
		return err
	}
	if state.Exited || !state.Configured || !running {
		return fmt.Errorf("Firecracker sandbox %s is not running", sandboxID)
	}
	if state.VirtioFS != nil {
		alive, err := state.VirtioFS.process(handler.virtiofsdPath).running()
		if err != nil {
			return err
		}
		if !alive {
			return fmt.Errorf("Firecracker sandbox %s virtiofsd is not running", sandboxID)
		}
	}
	hasVirtioFS := state.VirtioFS != nil

	api := newFirecrackerAPI(state.APIPath)
	if state.Sealed {
		return handler.checkpointSealed(ctx, config, instance, state, api)
	}
	requestedType, err := resolveRequestedSnapshotType(
		handler.checkpointMode, config.SnapshotType,
	)
	if err != nil {
		return fmt.Errorf("Firecracker sandbox %s: %w", sandboxID, err)
	}
	snapshotType, base, _, layoutMemorySize, err := selectFirecrackerSnapshotTier(
		int64(state.MemoryMiB)<<20,
		state.BaseMemoryPath,
		state.BaseMemoryIncremental,
		state.BaseMemoryLineageLost,
		requestedType,
	)
	if err != nil {
		return err
	}
	// Hashing the VMM binary and the guest kernel happens before the pause:
	// the first checkpoint after a daemon start pays it once, later ones
	// read the cache.
	compat, err := handler.buildCheckpointCompat(state.Vcpus, hasVirtioFS)
	if err != nil {
		return err
	}

	// Layout happens before the pause: cloning the base is pure host-side
	// work the guest should not wait for. A tier-1/2 layout failure degrades
	// to a Full snapshot; anything else is unrecoverable.
	files, err := prepareFirecrackerCheckpointV2(config.Directory, base, layoutMemorySize)
	if hasVirtioFS {
		files.VirtioFSState = filepath.Join(
			config.Directory,
			firecrackerCheckpointVirtioFSName,
		)
	}
	if err != nil {
		if base == "" || layoutMemorySize <= 0 {
			return fmt.Errorf("lay out Firecracker checkpoint for %s: %w", sandboxID, err)
		}
		logrus.Warnf(
			"firecracker: incremental layout for %s failed, rebuilding from Full: %v",
			sandboxID, err,
		)
		// The base cannot be laid out, but the VMM soft-dirty ledger may
		// still be armed against it: mark the lineage lost and fall back to
		// a Full snapshot, which writes the complete memory image without
		// consulting the ledger. A SoftDirty first window is NOT a safe
		// fallback here — armed, it writes only the window delta.
		instance.markBaseMemoryLineageLost()
		base = ""
		snapshotType = firecrackerSnapshotTypeFull
		if files, err = prepareFirecrackerCheckpointV2(config.Directory, "", 0); err != nil {
			return fmt.Errorf("lay out Firecracker checkpoint for %s: %w", sandboxID, err)
		}
		if hasVirtioFS {
			files.VirtioFSState = filepath.Join(
				config.Directory,
				firecrackerCheckpointVirtioFSName,
			)
		}
	}
	tPrepared := time.Now()

	handler.prepareGuestCheckpoint(ctx, state)
	tFlushed := time.Now()

	if err := api.pause(ctx); err != nil {
		discardUnsealedFirecrackerCheckpoint(files)
		return fmt.Errorf("pause Firecracker sandbox %s: %w", sandboxID, err)
	}
	// Once a release is attempted, a transport error cannot prove the guest
	// did not consume it. Replaying an unversioned outcome could release the
	// next FIFO reader, so cleanup is only safe before that first attempt.
	handoffReleaseAttempted := false
	defer func() {
		if retErr == nil || handoffReleaseAttempted || errors.Is(retErr, runtimecore.ErrCheckpointSourceStopPending) {
			return
		}
		if running, err := vmm.running(); err != nil || !running {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx),
			firecrackerAgentTimeout,
		)
		defer cancel()
		if err := api.resume(cleanupCtx); err != nil {
			retErr = errors.Join(
				retErr,
				fmt.Errorf("resume Firecracker sandbox %s after checkpoint failure: %w", sandboxID, err),
			)
			return
		}
		handoffReleaseAttempted = true
		if err := requestFirecrackerAgent(
			cleanupCtx,
			state.VsockPath,
			firecrackerproto.MessageCheckpoint,
			firecrackerproto.CheckpointRequest{Outcome: "error", HostTimeUnixNano: time.Now().UnixNano()},
		); err != nil {
			retErr = errors.Join(
				retErr,
				fmt.Errorf("release Firecracker sandbox %s after checkpoint failure: %w", sandboxID, err),
			)
			return
		}
	}()
	tPaused := time.Now()
	// Clone the writable layer BEFORE the memory snapshot: the snapshot writes
	// the whole guest memory into the page cache inside the window, and an
	// overlay FICLONE after it can stall for seconds on the same filesystem's
	// writeback of that fresh dirty data (measured 12.8s at a 2GiB layer after
	// a 4GiB snapshot). Cloning first runs with a cache that does not yet hold
	// the snapshot, removing the interaction. No in-clone fsync is needed because
	// checkpoint artifacts deliberately remain in the page cache.
	if _, err := cloneFileNoSync(state.OverlayPath, files.Overlay); err != nil {
		discardUnsealedFirecrackerCheckpoint(files)
		// The deferred handoff cleanup above resumes the guest and sends
		// the error outcome; an explicit resume here would race with it.
		return fmt.Errorf("snapshot Firecracker writable layer for %s: %w", sandboxID, err)
	}
	tOverlay := time.Now()
	snapshotAttempted := false
	snapshotErr := handler.withCheckpointSnapshotMemoryCharge(
		config.CgroupPath,
		instance,
		state,
		func() error {
			snapshotAttempted = true
			return api.createSnapshot(
				ctx, files.State, files.Memory, files.VirtioFSState, snapshotType,
			)
		},
	)
	if snapshotErr != nil {
		// The VMM disarms its ledger on write failures, but not on every
		// failure shape (a request can fail after the memory write already
		// acked and re-armed, e.g. in the state write). The lineage must be
		// treated as lost either way: the previous base is no longer
		// provably the one the ledger tracks. No in-pause retry — the next
		// checkpoint takes a Full snapshot through the normal path.
		if snapshotAttempted {
			instance.markBaseMemoryLineageLost()
		}
		discardUnsealedFirecrackerCheckpoint(files)
		// The deferred handoff cleanup above resumes the guest and sends
		// the error outcome if the VMM survived; an explicit resume here
		// would race with it.
		return fmt.Errorf("create Firecracker %s snapshot for %s: %w",
			snapshotType, sandboxID, snapshotErr)
	}
	// The snapshot succeeded: files.Memory is now the complete guest memory
	// image and the baseline the Firecracker ledger tracks.
	tSnapshotted := time.Now()

	resumeErr := error(nil)
	if config.LeaveRunning {
		if err := api.resume(ctx); err != nil {
			resumeErr = fmt.Errorf("resume Firecracker sandbox %s: %w", sandboxID, err)
		}
		if resumeErr == nil {
			handoffReleaseAttempted = true
			if err := requestFirecrackerAgent(
				ctx,
				state.VsockPath,
				firecrackerproto.MessageCheckpoint,
				firecrackerproto.CheckpointRequest{Outcome: "resume", HostTimeUnixNano: time.Now().UnixNano()},
			); err != nil {
				resumeErr = fmt.Errorf("release checkpointed Firecracker sandbox %s: %w", sandboxID, err)
			}
		}
	}
	tResumed := time.Now()

	// Post-resume tail: seal the logical generation and adopt its base without
	// forcing dirty checkpoint pages to stable storage. Hashing and manifest
	// publication remain outside the pause window.
	//
	// Failure handling past this point: the VMM already wrote the delta and
	// re-armed its window, so discarding the artifact invalidates the
	// lineage — record it as lost (the next checkpoint takes a Full
	// snapshot). Adopting the doomed memory file would leave a dangling
	// base that degrades to the same armed-delta corruption.
	memoryInfo, err := os.Lstat(files.Memory)
	if err != nil {
		instance.markBaseMemoryLineageLost()
		discardUnsealedFirecrackerCheckpoint(files)
		return errors.Join(resumeErr, fmt.Errorf(
			"inspect Firecracker checkpoint memory for %s: %w", sandboxID, err,
		))
	}
	manifest := &firecrackerCheckpointManifest{
		DAXRoot:      state.DAXRoot,
		SnapshotType: snapshotType,
		MemorySize:   memoryInfo.Size(),
		VirtioFS:     hasVirtioFS,
		Compat:       compat,
	}
	if base != "" {
		manifest.BaseMemory = filepath.Base(filepath.Dir(base))
	}
	if err := finalizeFirecrackerCheckpointV2(ctx, files, manifest); err != nil {
		instance.markBaseMemoryLineageLost()
		discardUnsealedFirecrackerCheckpoint(files)
		return errors.Join(resumeErr, fmt.Errorf(
			"seal Firecracker checkpoint for %s: %w", sandboxID, err,
		))
	}
	tManifest := time.Now()
	adoptCheckpointMemory(instance, files.Memory, false)
	tAdopted := time.Now()
	// Persist the adopted base. A persist failure does not fail the sealed
	// artifact, and it cannot corrupt a later generation: recovery never
	// trusts a pre-restart lineage (recoverState marks it lost and forces
	// the next checkpoint to Full), so a stale durable state only costs one
	// Full snapshot after the eventual restart.
	if err := handler.persistInstance(instance); err != nil {
		logrus.Warnf(
			"firecracker: persist adopted base for %s failed (recovery forces a Full snapshot after the next daemon restart): %v",
			sandboxID, err,
		)
	}
	tPersisted := time.Now()
	if !handler.checkpointWriteback.schedule(files.Memory) {
		logrus.Warnf(
			"firecracker: checkpoint memory writeback queue is full; skip %s",
			files.Memory,
		)
	}

	// Pause window = pause..resume (snapshot + overlay clone); layout and
	// sealing are host-side work outside it by design.
	phaseMS := func(from, to time.Time) int64 { return to.Sub(from).Milliseconds() }
	tEnd := time.Now()
	logrus.Infof(
		"firecracker: checkpointed sandbox %s type=%s memory=%dMiB dir=%s "+
			"phases: layout=%dms flush=%dms pause=%dms snapshot=%dms overlay=%dms "+
			"resume=%dms seal=%dms total=%dms "+
			"manifest=%dms adopt=%dms persist=%dms writeback_queue=%dms",
		sandboxID, snapshotType, memoryInfo.Size()>>20, config.Directory,
		phaseMS(tStarted, tPrepared), phaseMS(tPrepared, tFlushed),
		phaseMS(tFlushed, tPaused), phaseMS(tOverlay, tSnapshotted),
		phaseMS(tPaused, tOverlay),
		phaseMS(tSnapshotted, tResumed), phaseMS(tResumed, tEnd),
		phaseMS(tStarted, tEnd),
		phaseMS(tResumed, tManifest), phaseMS(tManifest, tAdopted),
		phaseMS(tAdopted, tPersisted), phaseMS(tPersisted, tEnd),
	)

	if !config.LeaveRunning {
		return handler.finishCheckpointedSandbox(ctx, instance)
	}
	if resumeErr != nil {
		// The artifact is sealed and the base adopted; only the guest is
		// still paused, which the caller must see as a failure.
		return resumeErr
	}
	logrus.Infof(
		"firecracker: checkpointed sandbox %s type=%s memory=%dMiB dir=%s",
		sandboxID, snapshotType, memoryInfo.Size()>>20, config.Directory,
	)
	return nil
}

func (handler *Handler) prepareGuestCheckpoint(ctx context.Context, state firecrackerPersistedState) {
	// Best-effort guest flush (U4): sync the writable layer while the guest is
	// still running, so the overlay cloned below captures quiesced data. A
	// miss (old guest agent, slow sync, dead vsock) never fails the checkpoint
	// — the overlay clone is crash-consistent either way.
	flushCtx, flushCancel := context.WithTimeout(ctx, firecrackerFlushTimeout)
	flushErr := requestFirecrackerAgentWaiting(
		flushCtx,
		state.VsockPath,
		firecrackerproto.MessageFlush,
		nil,
		firecrackerFlushTimeout,
	)
	flushCancel()
	if flushErr != nil {
		logrus.Debugf(
			"firecracker: guest flush before checkpointing %s skipped: %v",
			state.ID, flushErr,
		)
	}

	// Best-effort guest shrink (E2B absorption), config-gated because it is
	// net-negative for read-hot workloads: dropping the caches makes the next
	// re-read re-materialize pages through block DMA, which re-dirties the
	// next window (measured: snapshot phase 23-72ms without vs 130-143ms with
	// on a continuous 512MiB re-read loop). It helps long parks of
	// cold-cache sandboxes, which is why it stays available.
	if handler.shrinkBeforeCheckpoint {
		shrinkCtx, shrinkCancel := context.WithTimeout(ctx, firecrackerFlushTimeout)
		shrinkErr := requestFirecrackerAgentWaiting(
			shrinkCtx,
			state.VsockPath,
			firecrackerproto.MessageShrink,
			nil,
			firecrackerFlushTimeout,
		)
		shrinkCancel()
		if shrinkErr != nil {
			logrus.Debugf(
				"firecracker: guest shrink before checkpointing %s skipped: %v",
				state.ID, shrinkErr,
			)
		}
	}
}

func (handler *Handler) finishCheckpointedSandbox(ctx context.Context, instance *firecrackerInstance) error {
	state := instance.snapshot()
	// The checkpoint is sealed. Confirm the VMM has stopped. Its exit
	// observer and the source's Delete own virtio-fs teardown.
	if err := state.vmm(handler.binary).stop(ctx, 0); err != nil {
		return fmt.Errorf("%w: stop Firecracker sandbox %s: %w", runtimecore.ErrCheckpointSourceStopPending, state.ID, err)
	}
	// If another observer saw the exit first, keep its result on disk too.
	instance.finish(runtimecore.Exit{ExitedAt: time.Now(), ExitCode: 0, Source: runtimecore.ExitFromRuntimeStop})
	if err := handler.persistInstance(instance); err != nil {
		logrus.Warnf("firecracker: persist checkpoint exit state for %s: %v", state.ID, err)
	}
	return nil
}

// resolveRequestedSnapshotType applies the checkpoint_mode gate to a
// checkpoint request. Outside the incremental mode every generation is a
// Full snapshot; the incremental types stay available only to deployments
// that opted in, so an explicit request for them is a configuration error
// rather than something to silently reinterpret.
func resolveRequestedSnapshotType(mode, requested string) (string, error) {
	if mode != firecrackerCheckpointModeIncremental {
		switch requested {
		case "", firecrackerSnapshotTypeFull:
			return firecrackerSnapshotTypeFull, nil
		default:
			return "", fmt.Errorf(
				"snapshot type %q requires checkpoint_mode = %q (currently %q)",
				requested, firecrackerCheckpointModeIncremental, mode,
			)
		}
	}
	return requested, nil
}

// selectFirecrackerSnapshotTier resolves how the next generation is taken.
// An empty request leaves the automatic three-tier choice to the recorded
// lineage: Full establishes the first baseline, Incremental follows a restore,
// and SoftDirty windows follow a successful checkpoint. An explicit
// request pins the snapshot type: Full drops the lineage for one generation
// (Firecracker writes the whole memory file itself, so the layout
// preallocates nothing), Incremental demands the pagemap base only a
// restore establishes, and SoftDirty demands a usable base. A drifted base
// or a lost lineage cannot fall back to SoftDirty: with the VMM soft-dirty
// ledger armed a SoftDirty request writes only the window delta, so the
// artifact would silently miss every page written before the window opened.
// Those cases force (or, for explicit incremental requests, demand) Full,
// which ignores the ledger and writes the complete memory image.
func selectFirecrackerSnapshotTier(
	memorySize int64,
	basePath string,
	baseIncremental bool,
	lineageLost bool,
	requested string,
) (snapshotType, base string, incremental bool, layoutMemorySize int64, err error) {
	base, incremental = basePath, baseIncremental
	if memorySize > 0 && base != "" && !firecrackerBaseMemoryUsable(base, memorySize) {
		// The base drifted (crash cleanup, operator interference): the VMM
		// ledger may still be armed against it, so this is a lost lineage,
		// not a first-window opportunity.
		base = ""
		lineageLost = true
	}
	if lineageLost && base != "" {
		base = ""
		incremental = false
	}
	switch requested {
	case "":
		// Automatic tier selection.
		snapshotType = firecrackerSnapshotTypeSoftDirty
		layoutMemorySize = memorySize
		if memorySize <= 0 || base == "" || lineageLost {
			snapshotType = firecrackerSnapshotTypeFull
			if memorySize > 0 {
				layoutMemorySize = 0
			}
		} else if base != "" && incremental {
			snapshotType = firecrackerSnapshotTypeIncremental
		}
		return snapshotType, base, incremental, layoutMemorySize, nil
	case firecrackerSnapshotTypeFull:
		// Firecracker writes the whole memory file itself: no clone, no
		// preallocation, and the lineage restarts at this artifact.
		return requested, "", false, 0, nil
	case firecrackerSnapshotTypeIncremental:
		if base == "" || !incremental {
			return "", "", false, 0, fmt.Errorf(
				"Firecracker Incremental checkpoint needs the pagemap base a restore establishes",
			)
		}
		return requested, base, incremental, memorySize, nil
	case firecrackerSnapshotTypeSoftDirty:
		if lineageLost {
			return "", "", false, 0, fmt.Errorf(
				"Firecracker SoftDirty checkpoint has no usable base (lineage lost by a failed checkpoint or a daemon restart); take a Full checkpoint first",
			)
		}
		return requested, base, incremental, memorySize, nil
	}
	return "", "", false, 0, fmt.Errorf(
		"unsupported Firecracker snapshot type %q", requested,
	)
}

// buildCheckpointCompat assembles the compatibility tuple for a guest with
// the given vCPU count, digesting the VMM binary, guest kernel, and initrd
// once per handler and caching the results.
func (handler *Handler) buildCheckpointCompat(
	vcpus uint32,
	withVirtioFS bool,
) (*firecrackerCheckpointCompat, error) {
	handler.compatMu.Lock()
	defer handler.compatMu.Unlock()
	if handler.compatDigests == nil {
		compat := &firecrackerCheckpointCompat{Arch: runtime.GOARCH}
		var err error
		if compat.Firecracker, err = digestFirecrackerStackFile(handler.binary); err != nil {
			return nil, fmt.Errorf("digest Firecracker binary: %w", err)
		}
		if compat.Kernel, err = digestFirecrackerStackFile(handler.kernelPath); err != nil {
			return nil, fmt.Errorf("digest Firecracker guest kernel: %w", err)
		}
		if handler.initrdPath != "" {
			if compat.Initrd, err = digestFirecrackerStackFile(handler.initrdPath); err != nil {
				return nil, fmt.Errorf("digest Firecracker initrd: %w", err)
			}
		}
		// Record the probed KVM backend identity. NewHandler hard-fails
		// when the probe cannot determine the backend, so this is always
		// a verified identity in production. Tests that construct a
		// Handler directly must set kvmBackend explicitly.
		compat.Backend = handler.kvmBackend
		compat.TSCFrequencyKHz = handler.tscFrequencyKHz
		handler.compatDigests = compat
	}
	if withVirtioFS && handler.compatDigests.VirtioFSD == "" {
		digest, err := digestFirecrackerStackFile(handler.virtiofsdPath)
		if err != nil {
			return nil, fmt.Errorf("digest virtiofsd binary: %w", err)
		}
		handler.compatDigests.VirtioFSD = digest
	}
	compat := *handler.compatDigests
	if !withVirtioFS {
		compat.VirtioFSD = ""
	}
	compat.Vcpus = vcpus
	compat.KernelArgs = handler.kernelArgs
	return &compat, nil
}

// verifyCheckpointCompat refuses to restore an artifact whose recorded
// software stack differs from this handler's. The backend identity gate
// runs FIRST and applies to every artifact — including legacy v1 archives
// (no manifest) and v2 manifests without a compat tuple. Untagged artifacts
// have unknown provenance, including old experimental PVM snapshots:
//
//   - Recorded backend == local backend: allow (proceed to digest check).
//   - Recorded backend != local backend: refuse. A PVM vmstate carries MSRs
//     (0x4b564df0–0x4b564df5) that hardware KVM rejects at KVM_SET_MSRS
//     time, and a KVM vmstate lacks the PVM event-switching MSRs; restoring
//     either direction fails late with a cryptic partial-write error.
//   - No recorded backend (legacy manifest or v1 archive) + local ==
//     "kvm": allow. This is backward compatibility for existing hardware-
//     KVM deployments; the operator is responsible for confirming the
//     artifact's provenance. A legacy artifact produced on PVM (from
//     pre-tagging experimental builds) will still fail at MSR write time
//     on a hardware-KVM node — the gate cannot distinguish it, which is
//     documented as a known limitation of untagged artifacts.
//   - No recorded backend + local == "pvm": refuse. The artifact's backend
//     cannot be verified; it may be an old experimental PVM artifact or a
//     hardware-KVM artifact. Require a tagged checkpoint instead of guessing.
//   - Local backend == "" (probe failed): refuse all restores. The handler
//     cannot verify which backend is loaded and cannot make a safe
//     compatibility decision. The runtime must not advertise PVM (or
//     accept a PVM profile) in this state.
//
// After the backend gate, fields the manifest did not record are skipped,
// and a manifest without a tuple at all (pre-M3 artifacts) restores without
// digest verification.
func (handler *Handler) verifyCheckpointCompat(
	artifact *firecrackerCheckpointArtifact,
) error {
	// The backend and TSC gates run unconditionally — even for artifacts
	// with no manifest — because they depend on the local node's identity.
	// A legacy artifact has no recorded values, which the PVM policy
	// rejects (it cannot verify safety without them) and the hardware-KVM
	// policy accepts for backward compatibility.
	recordedBackend := ""
	recordedTSC := uint32(0)
	if artifact.Manifest != nil && artifact.Manifest.Compat != nil {
		recordedBackend = artifact.Manifest.Compat.Backend
		recordedTSC = artifact.Manifest.Compat.TSCFrequencyKHz
	}
	if err := handler.verifyCheckpointBackend(recordedBackend, artifact); err != nil {
		return err
	}
	if err := handler.verifyCheckpointTSC(recordedTSC, artifact); err != nil {
		return err
	}

	// Legacy v1 archives have no manifest at all; only v2 artifacts carry
	// the digest tuple.
	if artifact.Manifest == nil {
		return nil
	}
	recorded := artifact.Manifest.Compat
	if recorded == nil {
		return nil
	}
	local, err := handler.buildCheckpointCompat(
		recorded.Vcpus,
		artifact.Manifest.VirtioFS || recorded.VirtioFSD != "",
	)
	if err != nil {
		return err
	}
	var mismatches []string
	for _, field := range []struct{ name, recorded, local string }{
		{"arch", recorded.Arch, local.Arch},
		{"firecracker", recorded.Firecracker, local.Firecracker},
		{"virtiofsd", recorded.VirtioFSD, local.VirtioFSD},
		{"kernel", recorded.Kernel, local.Kernel},
		{"initrd", recorded.Initrd, local.Initrd},
		{"kernel_args", recorded.KernelArgs, local.KernelArgs},
	} {
		if field.recorded != "" && field.recorded != field.local {
			mismatches = append(mismatches, field.name)
		}
	}
	if len(mismatches) > 0 {
		return fmt.Errorf(
			"Firecracker checkpoint %s was built on an incompatible stack (mismatched: %s)",
			artifact.Files.State, strings.Join(mismatches, ", "),
		)
	}
	return nil
}

// verifyCheckpointBackend enforces the backend identity policy described on
// verifyCheckpointCompat. It runs for every artifact, including those with
// no manifest, because the decision is driven by the local node's probed
// identity and the artifact's recorded (or absent) backend tag.
func (handler *Handler) verifyCheckpointBackend(
	recordedBackend string,
	artifact *firecrackerCheckpointArtifact,
) error {
	localBackend := handler.kvmBackend
	if localBackend == "" {
		return fmt.Errorf(
			"Firecracker checkpoint %s: this node's KVM backend identity is unknown "+
				"(probe failed at daemon startup); refusing to restore because "+
				"the artifact's backend (%q) cannot be verified against it. "+
				"Check /dev/kvm availability and the loaded kvm module.",
			artifact.Files.State, recordedBackend,
		)
	}
	switch {
	case recordedBackend == "":
		// Legacy artifact: produced before backend tagging existed. On
		// hardware KVM this is the pre-existing behavior (allow); on PVM
		// its backend cannot be verified, so refuse.
		if localBackend == KvmBackendPVM {
			return fmt.Errorf(
				"Firecracker checkpoint %s has no recorded backend (legacy artifact) "+
					"and cannot be restored on the PVM backend: its backend "+
					"identity cannot be verified. "+
					"Re-checkpoint the sandbox on a PVM node to produce a tagged "+
					"artifact, or restore this artifact on a hardware-KVM node.",
				artifact.Files.State,
			)
		}
		return nil // legacy on hardware KVM: allow (backward compatible)
	case recordedBackend == localBackend:
		return nil // same backend: allow
	default:
		return fmt.Errorf(
			"Firecracker checkpoint %s was produced on backend %q but this node "+
				"runs backend %q; cross-backend restore is not supported "+
				"(the vmstate carries backend-specific MSRs that the other "+
				"backend rejects at KVM_SET_MSRS time)",
			artifact.Files.State, recordedBackend, localBackend,
		)
	}
}

// verifyCheckpointTSC refuses a restore when the recorded TSC frequency
// differs from this node's and the backend cannot scale (PVM:
// KVM_CAP_TSC_CONTROL=0). The policy is asymmetric:
//
//   - Hardware KVM with scaling: allow any recorded frequency; Firecracker
//     calls KVM_SET_TSC_KHZ.
//   - PVM (no scaling): the recorded frequency must be present, non-zero,
//     and match this node's exactly. A zero or missing recorded frequency
//     is a hard rejection: the artifact predates frequency recording or was
//     produced on a node where the probe failed, and restoring it without
//     verification is unsafe on a backend that cannot correct the drift.
//   - Hardware KVM without scaling: same-frequency required when both are
//     known; a zero on either side is a warning-level skip because the
//     legacy behavior must remain backward compatible.
func (handler *Handler) verifyCheckpointTSC(
	recordedKHz uint32,
	artifact *firecrackerCheckpointArtifact,
) error {
	isPVM := handler.kvmBackend == KvmBackendPVM
	if isPVM {
		if handler.tscFrequencyKHz == 0 {
			// NewHandler hard-fails for PVM when the local probe fails,
			// so this means the handler was constructed outside the
			// normal path (tests). Refuse rather than skip.
			return fmt.Errorf(
				"Firecracker checkpoint %s: local TSC frequency is unknown "+
					"on the PVM backend; refusing to restore without verification",
				artifact.Files.State,
			)
		}
		if recordedKHz == 0 {
			return fmt.Errorf(
				"Firecracker checkpoint %s has no recorded TSC frequency "+
					"(legacy or failed-probe artifact); the PVM backend does "+
					"not support TSC scaling and cannot safely restore it. "+
					"Re-checkpoint on a PVM node that records the frequency.",
				artifact.Files.State,
			)
		}
		if recordedKHz != handler.tscFrequencyKHz {
			return fmt.Errorf(
				"Firecracker checkpoint %s was produced on a node with TSC "+
					"frequency %d kHz but this PVM node reports %d kHz, and "+
					"the PVM backend does not support TSC scaling "+
					"(KVM_CAP_TSC_CONTROL=0). Restore on a node with the "+
					"same TSC frequency.",
				artifact.Files.State, recordedKHz, handler.tscFrequencyKHz,
			)
		}
		return nil
	}
	// Hardware KVM path.
	if handler.tscScalingSupported {
		return nil // Firecracker will call KVM_SET_TSC_KHZ
	}
	if recordedKHz == 0 || handler.tscFrequencyKHz == 0 {
		// Legacy-compatible skip: hardware KVM without scaling but one
		// side has no frequency. Existing deployments rely on this.
		return nil
	}
	if recordedKHz == handler.tscFrequencyKHz {
		return nil
	}
	return fmt.Errorf(
		"Firecracker checkpoint %s was produced on a node with TSC "+
			"frequency %d kHz but this node reports %d kHz, and this "+
			"backend does not support TSC scaling (KVM_CAP_TSC_CONTROL=0). "+
			"Restore on a node with the same TSC frequency.",
		artifact.Files.State, recordedKHz, handler.tscFrequencyKHz,
	)
}

func digestFirecrackerStackFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// firecrackerBaseMemoryUsable reports whether the recorded base can still be
// patched by an incremental snapshot of a guest with the given memory size.
func firecrackerBaseMemoryUsable(path string, memorySize int64) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() &&
		info.Mode()&os.ModeSymlink == 0 && info.Size() == memorySize
}

// discardUnsealedFirecrackerCheckpoint removes the components of a checkpoint
// directory that never reached a manifest; sealed artifacts are left alone.
func discardUnsealedFirecrackerCheckpoint(files firecrackerCheckpointFiles) {
	for _, path := range []string{
		files.State,
		files.Memory,
		files.Overlay,
		files.VirtioFSState,
	} {
		if path != "" {
			_ = os.Remove(path)
		}
	}
}

// adoptCheckpointMemory records the memory image a Firecracker process
// produced (the artifact a checkpoint just wrote, or the file a restore just
// loaded) as the incremental base, keeping the lineage consistent with the
// in-process ledger. Except for sealed restores, the base stays caller-owned: it is the previous
// artifact's own memory file, so consecutive generations reflink-share when
// they live on one filesystem and no hidden per-sandbox copy exists.
func adoptCheckpointMemory(
	instance *firecrackerInstance,
	memoryPath string,
	incremental bool,
) {
	info, err := os.Lstat(memoryPath)
	if err != nil || !info.Mode().IsRegular() ||
		info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 {
		logrus.Warnf(
			"firecracker: checkpoint base %s is not a usable regular file: %v",
			memoryPath, err,
		)
		// The base sandboxd recorded cannot be patched anymore; whether the
		// VMM ledger is armed is unknown, so force the safe Full path.
		instance.markBaseMemoryLineageLost()
		return
	}
	instance.setBaseMemory(memoryPath, incremental)
}

// instantiateFirecrackerCheckpoint materializes the runtime-side pieces of an
// opened checkpoint for a restore and reports the guest memory size it
// carries. v1 archives are unpacked into the sandbox state directory; v2
// directories keep their committed components in place. A conventional VM
// maps the artifact memory privately; a virtio-fs VM asks Firecracker to clone
// it into a sandbox-owned shared live file. The writable layer is always
// cloned into sandbox-owned storage.
func instantiateFirecrackerCheckpoint(
	ctx context.Context,
	artifact *firecrackerCheckpointArtifact,
	digests *checkpointDigestCache,
	checkpointDir, stateDir, overlayPath string,
	diskLimit uint64,
) (firecrackerCheckpointFiles, int64, error) {
	files := firecrackerCheckpointFiles{Overlay: overlayPath}
	switch artifact.Layout {
	case firecrackerCheckpointLayoutV1Archive:
		files.State = filepath.Join(stateDir, firecrackerCheckpointStateName)
		files.Memory = filepath.Join(stateDir, firecrackerCheckpointMemoryName)
		if err := extractFirecrackerCheckpointArchive(
			ctx,
			filepath.Join(checkpointDir, checkpointImageName),
			files,
		); err != nil {
			return files, 0, err
		}
		info, err := os.Lstat(files.Memory)
		if err != nil {
			return files, 0, fmt.Errorf("inspect restored Firecracker memory: %w", err)
		}
		if err := checkRestoredMemorySize(info.Size()); err != nil {
			return files, 0, err
		}
		return files, info.Size(), nil
	case firecrackerCheckpointLayoutV2Directory:
		if err := digests.verifyFirecrackerCheckpointDigests(ctx, artifact); err != nil {
			return files, 0, fmt.Errorf(
				"verify Firecracker checkpoint %s: %w",
				checkpointDir, err,
			)
		}
		files.State = artifact.Files.State
		files.Memory = artifact.Files.Memory
		files.VirtioFSState = artifact.Files.VirtioFSState
		// The cloned overlay is a live runtime file, not a durable artifact.
		// FICLONE makes it immediately usable by Firecracker; syncing here can
		// force unrelated deferred checkpoint writeback onto restore latency.
		if err := cloneRestoreOverlay(ctx, artifact.Files.Overlay, files.Overlay, diskLimit); err != nil {
			return files, 0, fmt.Errorf("instantiate Firecracker writable layer: %w", err)
		}
		if err := checkRestoredMemorySize(artifact.Manifest.MemorySize); err != nil {
			return files, 0, err
		}
		return files, artifact.Manifest.MemorySize, nil
	}
	return files, 0, fmt.Errorf(
		"unsupported Firecracker checkpoint layout %d", artifact.Layout,
	)
}

func checkRestoredMemorySize(memorySize int64) error {
	if memorySize <= 0 || memorySize%(1<<20) != 0 {
		return fmt.Errorf(
			"Firecracker checkpoint memory size %d is not MiB-aligned", memorySize,
		)
	}
	return nil
}

func (handler *Handler) Restore(ctx context.Context, startConfig runtimecore.StartConfig) error {
	return handler.RestoreWithMemoryAdmission(ctx, startConfig, nil)
}

// RestoreWithMemoryAdmission classifies one bounded, immutable manifest
// snapshot. Admission and overlay copy permits precede recovery(ID). Never
// re-open the manifest or switch memory backends after admission.
func (handler *Handler) RestoreWithMemoryAdmission(
	ctx context.Context,
	startConfig runtimecore.StartConfig,
	admit func(fallbackReason string, restore func() error) error,
) error {
	artifact, err := openFirecrackerCheckpoint(ctx, startConfig.CheckpointDir)
	if err != nil {
		return fmt.Errorf("open Firecracker restore input %s: %w", startConfig.CheckpointDir, err)
	}
	restore := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return handler.restoreArtifact(ctx, startConfig, artifact, time.Now())
	}
	if admit != nil {
		return admit(handler.privateFileFallback(artifact, startConfig), restore)
	}
	return restore()
}

// Both hardware KVM and PVM use the same File backend and compatibility gates.
func (handler *Handler) privateFileFallback(a *firecrackerCheckpointArtifact, cfg runtimecore.StartConfig) string {
	switch {
	case a.Layout != firecrackerCheckpointLayoutV2Directory || a.Manifest == nil:
		return "archive"
	case a.Manifest.Compat == nil || a.Manifest.Compat.Backend != handler.kvmBackend ||
		(handler.kvmBackend != KvmBackendHardware && handler.kvmBackend != KvmBackendPVM):
		return "unverified_backend"
	case snapshotMemoryBackend(a.Manifest.VirtioFS) != privateFileBackend:
		return "shared_memory_backend"
	case cfg.DisableCgroup || cfg.CgroupPath == "":
		return "unmanaged_cgroup"
	case cfg.Resources == nil || checkRestoredMemorySize(a.Manifest.MemorySize) != nil || a.Manifest.MemorySize != cfg.Resources.MemoryLimitInBytes:
		return "guest_size"
	default:
		return ""
	}
}

func (handler *Handler) restoreArtifact(
	ctx context.Context,
	startConfig runtimecore.StartConfig,
	artifact *firecrackerCheckpointArtifact,
	tStarted time.Time,
) (retErr error) {
	if artifact.Manifest != nil && artifact.Manifest.VirtioFS &&
		!handler.virtioFSEnabled {
		return errors.New(
			"Firecracker checkpoint contains virtio-fs but virtiofs_enabled is false",
		)
	}
	if err := handler.verifyCheckpointCompat(artifact); err != nil {
		return fmt.Errorf(
			"refuse Firecracker restore from %s: %w",
			startConfig.CheckpointDir, err,
		)
	}
	if startConfig.DisableCgroup || startConfig.CgroupPath == "" {
		return errors.New("Firecracker requires a managed cgroup")
	}
	if startConfig.EnableKVM {
		return errors.New("Firecracker does not expose nested KVM to the guest")
	}
	if startConfig.SpecUpdates != nil {
		return errors.New("Firecracker does not support host device-provider OCI updates")
	}
	if startConfig.Network == nil || startConfig.Network.Interface == nil {
		return errors.New("Firecracker requires a cached TAP network")
	}
	diskLimit := startConfig.WritableLayerLimitBytes
	if diskLimit == 0 {
		diskLimit = handler.defaultDisk
	}
	v2 := artifact.Layout == firecrackerCheckpointLayoutV2Directory
	sealed := handler.sealedHelper != "" && v2 && !artifact.Manifest.VirtioFS
	if artifact.Manifest != nil && artifact.Manifest.DAXRoot != nil && !sealed {
		return errors.New("restore of a read-only pmem snapshot requires sealed incremental storage")
	}
	var checkpointFiles firecrackerCheckpointFiles
	var memorySize int64
	if v2 && !sealed {
		// A private sibling lets us try FICLONE and, only if necessary, wait
		// for the copy permit without publishing any state under the target ID.
		staging, err := os.MkdirTemp(handler.storageRoot, ".restore-")
		if err != nil {
			return err
		}
		defer func() {
			if err := os.RemoveAll(staging); err != nil {
				logrus.WithError(err).Warn("clean restore overlay staging")
			}
		}()
		checkpointFiles, memorySize, err = instantiateFirecrackerCheckpoint(ctx, artifact, &handler.digestCache, startConfig.CheckpointDir, "", filepath.Join(staging, "overlay.ext4"), diskLimit)
		if err != nil {
			return err
		}
	}
	unlock, err := handler.recovery.Acquire(ctx, startConfig.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	handler.mu.RLock()
	_, alreadyRunning := handler.instances[startConfig.ID]
	handler.mu.RUnlock()
	if alreadyRunning {
		return fmt.Errorf("Firecracker sandbox %s already exists", startConfig.ID)
	}
	tOpened := time.Now()

	bundlePath, spec, err := handler.ociLoader.GenerateOci(runtimecore.OciLoadOptions{
		SandboxID:  startConfig.ID,
		Config:     startConfig,
		CgroupPath: startConfig.CgroupPath,
	})
	if err != nil {
		return fmt.Errorf("generate Firecracker restore OCI metadata: %w", err)
	}
	plan, err := prepareFirecrackerStorage(spec, startConfig, handler.virtioFSEnabled)
	if err != nil {
		return err
	}
	var daxFile *os.File
	if artifact.Manifest != nil && artifact.Manifest.DAXRoot != nil {
		file, contract, err := openWarmDAXRoot(plan.rootDrive.Path, handler.daxImages)
		if err != nil {
			return fmt.Errorf("restore requires qualified resident read-only pmem root: %w", err)
		}
		defer file.Close()
		if *contract != *artifact.Manifest.DAXRoot {
			return errors.New("restore read-only pmem root identity mismatch")
		}
		daxFile = file
		plan.useDAX(contract)
	}
	checkpointHasVirtioFS := artifact.Manifest != nil && artifact.Manifest.VirtioFS
	requestedVirtioFS := len(plan.virtioFSExports) > 0
	if checkpointHasVirtioFS != requestedVirtioFS {
		return fmt.Errorf(
			"Firecracker checkpoint virtio-fs layout does not match the restore rootfs and mounts",
		)
	}
	storageDir, err := createFirecrackerStorageDirectory(handler.storageRoot, startConfig.ID)
	if err != nil {
		return err
	}
	keepStorage := false
	defer func() {
		if !keepStorage {
			retErr = errors.Join(
				retErr,
				cleanupFirecrackerOverlay(handler.storageRoot, startConfig.ID),
			)
		}
	}()

	stateDir := filepath.Join(bundlePath, firecrackerArtifactsDir)
	if err := os.Mkdir(stateDir, 0700); err != nil {
		return fmt.Errorf("create Firecracker restore state directory: %w", err)
	}
	runtimeDir := handler.runtimeDirectory(startConfig.ID)
	runtimeCreated := false
	keepRuntimeArtifacts := false
	defer func() {
		if keepRuntimeArtifacts {
			return
		}
		retErr = errors.Join(retErr, os.RemoveAll(stateDir))
		if runtimeCreated {
			retErr = errors.Join(
				retErr,
				handler.cleanupRuntimeDirectory(startConfig.ID, filepath.Join(
					runtimeDir, firecrackerAPISocket,
				)),
			)
		}
	}()
	if err := os.Mkdir(runtimeDir, 0700); err != nil {
		return fmt.Errorf("create Firecracker socket directory %s: %w", runtimeDir, err)
	}
	runtimeCreated = true
	apiPath := filepath.Join(runtimeDir, firecrackerAPISocket)
	vsockPath := filepath.Join(runtimeDir, firecrackerVsock)
	virtioFSSocketPath := filepath.Join(runtimeDir, firecrackerVirtioFSSocket)
	if len(apiPath) >= 100 || len(vsockPath) >= 100 ||
		len(virtioFSSocketPath) >= 100 {
		return fmt.Errorf("Firecracker Unix socket path is too long under %s", runtimeDir)
	}
	if err := removeFirecrackerSocket(apiPath); err != nil {
		return err
	}
	if err := removeFirecrackerSocket(vsockPath); err != nil {
		return err
	}
	var virtioFSState *firecrackerVirtioFSState
	var virtioFSProcess *firecrackerVirtioFSProcess
	virtioFSOwned := false
	if requestedVirtioFS {
		virtioFSState = &firecrackerVirtioFSState{
			SocketPath: virtioFSSocketPath,
			SharedDir:  filepath.Join(storageDir, firecrackerVirtioFSSharedDir),
		}
		if err := prepareFirecrackerVirtioFSShared(
			virtioFSState.SharedDir,
			plan.virtioFSExports,
		); err != nil {
			return err
		}
		defer func() {
			if virtioFSOwned {
				return
			}
			retErr = errors.Join(
				retErr,
				cleanupFirecrackerVirtioFS(virtioFSState, handler.virtiofsdPath),
			)
			if virtioFSProcess != nil {
				_ = virtioFSProcess.wait()
			}
		}()
	}

	// v1 archives are unpacked into the sandbox state directory. v2 committed
	// components stay in the caller-owned directory; virtio-fs restore clones
	// memory into sandbox-owned shared live storage, while other restores map
	// it privately. The writable layer is always sandbox-owned.
	tPrepared := time.Now()
	var readonlyMemory *os.File
	if sealed {
		defer func() {
			if !keepStorage {
				if err := handler.cleanSealedScratch(storageDir); err != nil {
					// Retain the ownership receipt so cleanup can be retried.
					keepStorage = true
					retErr = errors.Join(retErr, err)
				}
			}
		}()
		var source *os.File
		if handler.sealedReadonlyScratch != "" {
			source, err = openSealedSource(artifact.Files.Memory)
			if err != nil {
				return err
			}
			defer source.Close()
		}
		checkpointFiles, memorySize, err = handler.instantiateSealed(ctx, artifact, storageDir, stateDir, diskLimit)
		if err == nil && source != nil {
			private, err := handler.sealedPrivateDir(storageDir)
			if err != nil {
				return err
			}
			root, err := openReadonlyScratch(handler.sealedReadonlyScratch, handler.sealedScratch)
			if err != nil {
				return err
			}
			defer root.Close()
			readonlyMemory, err = openSealedMemoryView(source, private, root, memorySize)
			if err != nil {
				return err
			}
			defer readonlyMemory.Close()
			if err := verifySealedReadOnlyAccess(root, readonlyMemory); err != nil {
				return err
			}
		}
	} else if v2 {
		destination := filepath.Join(storageDir, "overlay.ext4")
		if err := os.Rename(checkpointFiles.Overlay, destination); err != nil {
			return err
		}
		checkpointFiles.Overlay = destination
	} else {
		checkpointFiles, memorySize, err = instantiateFirecrackerCheckpoint(
			ctx,
			artifact,
			&handler.digestCache,
			startConfig.CheckpointDir,
			stateDir,
			filepath.Join(storageDir, "overlay.ext4"), diskLimit,
		)
	}
	if err != nil {
		return err
	}
	if err := os.Symlink(checkpointFiles.Overlay, filepath.Join(
		stateDir, firecrackerCheckpointOverlayName,
	)); err != nil {
		return fmt.Errorf("link restored Firecracker writable layer: %w", err)
	}
	tInstantiated := time.Now()

	stdout, err := openFirecrackerOutput(startConfig.Stdout)
	if err != nil {
		return err
	}
	defer stdout.Close()
	stderr, err := openFirecrackerOutput(startConfig.Stderr)
	if err != nil {
		return err
	}
	defer stderr.Close()
	if virtioFSState != nil {
		virtioFSState, virtioFSProcess, err = startFirecrackerVirtioFS(
			ctx,
			handler.virtiofsdPath,
			virtioFSState.SharedDir,
			virtioFSState.SocketPath,
			plan.configure.VirtioFSWritable,
			stdout,
			stderr,
		)
		if err != nil {
			return err
		}
		if err := attachFirecrackerVirtioFSProcessGroup(
			startConfig.CgroupPath,
			virtioFSState.PID,
		); err != nil {
			return fmt.Errorf("attach restored virtiofsd to cgroup: %w", err)
		}
	}
	command := exec.Command(
		handler.binary,
		"--api-sock", apiPath,
		"--id", startConfig.ID,
	)
	if daxFile != nil {
		command.ExtraFiles = []*os.File{daxFile}
	}
	command.Env = sealedVMMEnv(sealed)
	command.Dir = stateDir
	command.Stdout = stdout
	command.Stderr = stderr
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	tSpawnBegin := time.Now()
	if err := command.Start(); err != nil {
		return fmt.Errorf("start Firecracker restore VMM: %w", err)
	}
	tSpawned := time.Now()
	restoredVcpus := uint32(0)
	if artifact.Manifest != nil && artifact.Manifest.Compat != nil {
		compat := artifact.Manifest.Compat
		// Informational only: the vmstate pins the real count.
		restoredVcpus = compat.Vcpus
	}
	instance := &firecrackerInstance{
		state: firecrackerPersistedState{
			DAXRoot:     plan.daxRoot,
			ID:          startConfig.ID,
			PID:         command.Process.Pid,
			BundlePath:  bundlePath,
			APIPath:     apiPath,
			VsockPath:   vsockPath,
			OverlayPath: checkpointFiles.Overlay,
			Sealed:      sealed,
			VirtioFS:    virtioFSState,
			MemoryMiB:   uint32(memorySize >> 20),
			Vcpus:       restoredVcpus,
			CreatedAt:   time.Now().Format(time.RFC3339Nano),
		},
		done:    make(chan struct{}),
		vmmExit: make(chan error, 1),
	}
	handler.mu.Lock()
	handler.instances[startConfig.ID] = instance
	handler.mu.Unlock()
	go handler.waitCommand(instance, command)
	if virtioFSProcess != nil {
		virtioFSOwned = true
		go handler.waitVirtioFS(instance, virtioFSProcess)
	}

	restoreSucceeded := false
	defer func() {
		if restoreSucceeded {
			return
		}
		instance.markDeleting()
		retErr = errors.Join(retErr, handler.stopInstance(instance))
		handler.mu.Lock()
		delete(handler.instances, startConfig.ID)
		handler.mu.Unlock()
	}()
	if err := attachFirecrackerProcess(startConfig.CgroupPath, command.Process.Pid); err != nil {
		return fmt.Errorf("attach restored Firecracker to cgroup: %w", err)
	}
	tAttached := time.Now()
	if err := handler.persistInstance(instance); err != nil {
		return err
	}
	tPersistedBeforeAPI := time.Now()

	startupCtx, stopWatching := firecrackerStartupContext(ctx, instance.vmmExit)
	defer stopWatching()
	readyCtx, readyCancel := context.WithTimeout(startupCtx, firecrackerAgentTimeout)
	api := newFirecrackerAPI(apiPath)
	if err := api.waitReady(readyCtx); err != nil {
		readyCancel()
		return err
	}
	readyCancel()
	tReady := time.Now()
	vmmMemory := checkpointFiles.Memory
	if readonlyMemory != nil {
		vmmMemory = readonlyMemory.Name()
	}
	if err := api.loadSnapshotRunning(
		startupCtx,
		checkpointFiles.State,
		vmmMemory,
		filepath.Join(storageDir, firecrackerVirtioFSMemory),
		startConfig.Network.Interface.Name,
		vsockPath,
		virtioFSSocketPathIfConfigured(virtioFSState),
		checkpointFiles.VirtioFSState,
		!sealed,
	); err != nil {
		return fmt.Errorf("load Firecracker checkpoint for %s: %w", startConfig.ID, err)
	}
	if sealed {
		if err := verifySealedMapping(command.Process.Pid, filepath.Join(storageDir, "sealed", "epochs")); err != nil {
			return err
		}
		if readonlyMemory != nil {
			var expected unix.Stat_t
			if err := unix.Fstat(int(readonlyMemory.Fd()), &expected); err != nil {
				return err
			}
			if err := verifySealedFileMapping(command.Process.Pid, &expected, "rw-p", "read-only RAM pin"); err != nil {
				return err
			}
		}
		if err := api.resume(startupCtx); err != nil {
			return err
		}
	}
	tLoaded := time.Now()
	agentCtx, agentCancel := context.WithTimeout(startupCtx, firecrackerAgentTimeout)
	defer agentCancel()
	if err := waitForFirecrackerAgent(agentCtx, vsockPath); err != nil {
		return err
	}
	tAgentReady := time.Now()
	if err := requestFirecrackerAgent(
		agentCtx,
		vsockPath,
		firecrackerproto.MessageSetNetwork,
		plan.configure.Network,
	); err != nil {
		return fmt.Errorf("configure restored Firecracker network: %w", err)
	}
	tNetworkReady := time.Now()
	if err := requestFirecrackerAgent(
		agentCtx,
		vsockPath,
		firecrackerproto.MessageCheckpoint,
		firecrackerproto.CheckpointRequest{
			Outcome:          "restore",
			HostTimeUnixNano: time.Now().UnixNano(),
			Environment:      plan.configure.Process.Env,
		},
	); err != nil {
		return fmt.Errorf("release restored Firecracker sandbox: %w", err)
	}
	tReleased := time.Now()
	instance.markConfigured()
	// A restored Firecracker diffs against the memory file it loaded, so the
	// sandbox-owned base adopts that image and the next checkpoint runs as a
	// pagemap (Incremental) generation.
	adoptCheckpointMemory(instance, checkpointFiles.Memory, true)
	if err := handler.persistInstance(instance); err != nil {
		return err
	}
	go handler.waitGuest(instance)
	if err := runtimecommon.WriteSandboxRuntimeMarker(bundlePath, handler.runtimeName); err != nil {
		return fmt.Errorf("persist Firecracker restore runtime marker: %w", err)
	}
	restoreSucceeded = true
	keepStorage = true
	keepRuntimeArtifacts = true
	phaseMS := func(from, to time.Time) int64 { return to.Sub(from).Milliseconds() }
	tEnd := time.Now()
	logrus.WithFields(logrus.Fields{
		"restore_started_unix_ns": tStarted.UnixNano(),
		"spawn_us":                tSpawned.Sub(tSpawnBegin).Microseconds(),
		"register_attach_us":      tAttached.Sub(tSpawned).Microseconds(),
		"persist_before_api_us":   tPersistedBeforeAPI.Sub(tAttached).Microseconds(),
		"api_wait_us":             tReady.Sub(tPersistedBeforeAPI).Microseconds(),
		"snapshot_load_us":        tLoaded.Sub(tReady).Microseconds(),
		"agent_wait_us":           tAgentReady.Sub(tLoaded).Microseconds(),
		"guest_network_us":        tNetworkReady.Sub(tAgentReady).Microseconds(),
		"guest_release_us":        tReleased.Sub(tNetworkReady).Microseconds(),
		"finalize_us":             tEnd.Sub(tReleased).Microseconds(),
	}).Infof(
		"firecracker: restored sandbox %s pid=%d "+
			"phases: open=%dms prepare=%dms instantiate=%dms vmm_ready=%dms "+
			"load=%dms agent=%dms total=%dms",
		startConfig.ID, command.Process.Pid,
		phaseMS(tStarted, tOpened), phaseMS(tOpened, tPrepared),
		phaseMS(tPrepared, tInstantiated), phaseMS(tInstantiated, tReady),
		phaseMS(tReady, tLoaded), phaseMS(tLoaded, tEnd),
		phaseMS(tStarted, tEnd),
	)
	return nil
}
