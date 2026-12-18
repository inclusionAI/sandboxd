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

package cgroupmanager

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/sirupsen/logrus"
)

var errWatchUnavailable = errors.New("cgroup OOM monitoring unavailable")

// Public operations hold life for reading. Close obtains it exclusively
// before joining the event loop. The loop never acquires life.
type watchLifetime struct {
	life     sync.RWMutex
	closed   atomic.Bool
	failed   atomic.Bool
	closeErr error
}

func (w *watchLifetime) healthy() bool {
	return !w.closed.Load() && !w.failed.Load()
}
func (w *watchLifetime) fail(err error) {
	if !w.failed.Swap(true) {
		logrus.WithError(err).Error("cgroup OOM monitoring failed, blocking checkout")
	}
}

// oomWatcher owns the kernel subscriptions for every cgroup managed by one
// CgroupManager. Add and Remove follow the physical cgroup lifetime, while
// Reset clears the observation when a cgroup is returned to the idle cache.
type oomWatcher interface {
	Add(name string) error
	AddFresh(name string) error
	healthy() bool
	Remove(name string)
	Reset(name string) error
	OOMKilled(name string) (bool, error)
	Close() error
}
