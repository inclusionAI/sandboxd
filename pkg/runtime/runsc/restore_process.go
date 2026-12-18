// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"golang.org/x/sys/unix"
)

// The restored root sentry is normally orphaned when runsc create exits.
// Adopt it in a dedicated process, as in runsc's attached root-container
// Wait. This preserves the kernel wait status even when restore shuts down
// its control listener before the guest's Wait can be accepted.
const RestoreObserverCommand = "observe-runsc-create"
const restoreExitFile = "runsc.restore-exit"

func createObserved(ctx context.Context, create *exec.Cmd, statePath, bundle string) error {
	if create.Err != nil {
		return create.Err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	statePath, err := filepath.Abs(statePath)
	if err != nil {
		return err
	}
	ready, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	defer ready.Close()
	defer writer.Close()
	record, err := os.CreateTemp(bundle, ".runsc-exit-*")
	if err != nil {
		return err
	}
	defer record.Close()
	defer os.Remove(record.Name())
	// Publish a new inode per attempt. A late reaper only ever writes its
	// inherited descriptor, even if the directory or sandbox ID is reused.
	if err := os.Rename(record.Name(), filepath.Join(bundle, restoreExitFile)); err != nil {
		return err
	}
	args := append([]string{RestoreObserverCommand, statePath, create.Path}, create.Args[1:]...)
	observer := exec.Command("/proc/self/exe", args...)
	observer.Dir, observer.Env = create.Dir, create.Env
	observer.Stdin, observer.Stdout, observer.Stderr = create.Stdin, create.Stdout, create.Stderr
	observer.ExtraFiles = []*os.File{writer, record}
	observer.SysProcAttr = &unix.SysProcAttr{Setpgid: true}
	if err := observer.Start(); err != nil {
		return err
	}
	writer.Close()
	go observer.Wait()
	// Cancellation applies to creation only. Once acknowledged, the observer
	// outlives this RPC and can record the exit across a sandboxd restart.
	interrupt := context.AfterFunc(ctx, func() { ready.Close() })
	defer interrupt()
	var message string
	if err := json.NewDecoder(ready).Decode(&message); err != nil {
		// Target only the observer. Its create command has a parent-death
		// signal. The regular rollback deletes any detached sentry.
		_ = observer.Process.Kill()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("read runsc create acknowledgement: %w", err)
	}
	if message != "" {
		return errors.New(message)
	}
	// Success transfers rollback to the caller even if cancellation raced
	// the acknowledgement. Start or Restore will observe the canceled RPC.
	return nil
}

// ObserveRestoreCreate is the internal child entry point. Only this process
// becomes a subreaper, so it cannot consume any of sandboxd's other children.
func ObserveRestoreCreate(args []string, ready, record *os.File) error {
	return observeRestoreCreate(args, ready, record, protectRestoreObserver)
}

func observeRestoreCreate(args []string, ready, record *os.File, protect func() error) error {
	if len(args) < 2 || ready == nil || record == nil {
		return errors.New("runsc create observation requires a state path, command and two descriptors")
	}
	// Only the observer owns these inherited descriptors. A detached sentry
	// must never hold the acknowledgement pipe or the writable exit record.
	unix.CloseOnExec(int(ready.Fd()))
	unix.CloseOnExec(int(record.Fd()))
	defer record.Close()
	pid, err := createSentryChild(args[0], args[1:])
	if err == nil {
		if scopeErr := protect(); scopeErr != nil {
			err = fmt.Errorf("protect runsc exit observer across service restart: %w", scopeErr)
		}
	}
	message := ""
	if err != nil {
		message = err.Error()
	}
	ackErr := json.NewEncoder(ready).Encode(message)
	ready.Close()
	// The caller can begin rollback as soon as it receives the error. Keep
	// collecting adopted helpers even if create or the exit record failed.
	result := errors.Join(err, ackErr)
	if result != nil {
		pid = 0
	}
	for {
		var status unix.WaitStatus
		child, err := unix.Wait4(-1, &status, 0, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ECHILD) && pid == 0 {
			return result
		}
		if err != nil {
			return errors.Join(result, fmt.Errorf("wait for restored runsc sentry: %w", err))
		}
		if child == pid {
			// Publish immediately, but stay the subreaper until the gofer,
			// fd-parking and any other descendants have also exited.
			pid = 0
			result = binary.Write(record, binary.LittleEndian, uint32(status))
			if result == nil {
				result = record.Sync()
			}
		}
	}
}

func createSentryChild(statePath string, args []string) (int, error) {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return 0, err
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &unix.SysProcAttr{Pdeathsig: unix.SIGKILL}
	if err := cmd.Run(); err != nil {
		return 0, fmt.Errorf("runsc create: %w", err)
	}
	data, err := os.ReadFile(statePath)
	if err != nil {
		return 0, err
	}
	var state containerState
	if err := json.Unmarshal(data, &state); err != nil {
		return 0, err
	}
	pid := state.Sandbox.Pid
	if pid <= 0 {
		return 0, fmt.Errorf("runsc create returned invalid sentry PID %d", pid)
	}
	// WNOWAIT verifies parentage without consuming a fast terminal status.
	var info unix.Siginfo
	if err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil); err != nil {
		return 0, fmt.Errorf("identify restored runsc sentry child: %w", err)
	}
	return pid, nil
}

// Only a guest Wait can attribute a code to the workload. With no guest
// reply the root sentry's kernel status is evidence of a runtime stop.
func restoredSentryExit(bundle string) (runtimecore.Exit, error) {
	f, err := os.Open(filepath.Join(bundle, restoreExitFile))
	if err != nil {
		return runtimecore.Exit{}, err
	}
	defer f.Close()
	var raw uint32
	if err := binary.Read(f, binary.LittleEndian, &raw); err != nil {
		return runtimecore.Exit{}, err
	}
	info, err := f.Stat()
	if err != nil {
		return runtimecore.Exit{}, err
	}
	if info.Size() != 4 {
		return runtimecore.Exit{}, fmt.Errorf("invalid runsc sentry exit record length %d", info.Size())
	}
	code, err := decodeWaitStatus(&raw)
	if err != nil {
		return runtimecore.Exit{}, err
	}
	return runtimecore.Exit{ExitedAt: info.ModTime().UTC(), ExitCode: code, Source: runtimecore.ExitFromRuntimeStop}, nil
}
