// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/coreos/go-systemd/v22/dbus"
	"github.com/coreos/go-systemd/v22/util"
	"github.com/google/uuid"
)

// Move only the observer, after native create has placed the sentry and before
// acknowledging the restore. The service and the scope share the owning slice.
func protectRestoreObserver() error {
	if !util.IsRunningSystemd() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dbus.NewWithContext(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// PID zero means the D-Bus sender as seen by the manager. Never use a
	// numeric PID from a potentially different PID namespace to move a task.
	unit, err := conn.GetUnitNameByPID(ctx, 0)
	if err != nil || !strings.HasSuffix(unit, ".service") {
		return err
	}
	prop, err := conn.GetUnitTypePropertyContext(ctx, unit, "Service", "Slice")
	if err != nil {
		return err
	}
	slice, ok := prop.Value.Value().(string)
	if !ok || slice == "" {
		return fmt.Errorf("systemd service %s has no slice", unit)
	}
	scope := "sandboxd-restore-" + uuid.NewString() + ".scope"
	done := make(chan string, 1)
	_, err = conn.StartTransientUnitContext(ctx, scope, "fail", []dbus.Property{
		dbus.PropDescription("Restored runsc sentry exit observer for " + unit),
		dbus.PropSlice(slice),
		dbus.PropPids(0),
	}, done)
	if err != nil {
		return err
	}
	select {
	case result := <-done:
		if result != "done" {
			return fmt.Errorf("start systemd scope %s: %s", scope, result)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
