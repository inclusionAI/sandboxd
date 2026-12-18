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

package networkmanager

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEphemeralNetNSPath(t *testing.T) {
	path := ephemeralNetNSPath("sbox-example")
	assert.Equal(t, "/var/run/netns/runc-sbox-example", path)
	require.NoError(t, ValidateEphemeralNetNSPath(path))
}

func TestValidateEphemeralNetNSPathRejectsUnownedPath(t *testing.T) {
	for _, path := range []string{
		"/tmp/runc-sbox-example",
		"/var/run/netns/sbox-example",
		"/var/run/netns/runc-invalid",
		"/var/run/netns/runc-sbox-../escape",
	} {
		t.Run(path, func(t *testing.T) {
			assert.Error(t, ValidateEphemeralNetNSPath(path))
		})
	}
}

// One pair and one injected failure per attempt.
type pairOps struct {
	fakeLinkOperations
	fail string
	host *netlink.Veth
	peer *netlink.Veth
}

func (o *pairOps) LinkAdd(l netlink.Link) error {
	if o.fail == "exists" {
		return unix.EEXIST
	}
	if o.fail == "before" {
		return unix.EIO
	}
	h := *l.(*netlink.Veth)
	h.Index = 42
	o.host = &h
	o.peer = &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: h.PeerName, Index: 43}}
	if o.fail == "ack" {
		return unix.EIO
	}
	l.Attrs().Index = h.Index
	return nil
}

func (o *pairOps) LinkByName(name string) (netlink.Link, error) {
	if o.host == nil {
		return nil, netlink.LinkNotFoundError{}
	}
	if o.fail == "unknown" {
		return nil, unix.EIO
	}
	if name == o.host.Name {
		return o.host, nil
	}
	if o.fail == "peer" {
		return nil, unix.EIO
	}
	return o.peer, nil
}

func (o *pairOps) LinkSetUp(l netlink.Link) error {
	if o.fail == "up" || o.fail == "peer-up" && l == o.peer {
		return unix.EIO
	}
	return nil
}

func fakeVethManager(t *testing.T, fail string) (*InterfaceManager, *pairOps) {
	t.Helper()
	o := &pairOps{fail: fail}
	if fail == "master" {
		o.setMasterErr = unix.EIO
	}
	m := &InterfaceManager{bridgeLink: &netlink.Bridge{}, sysctlRoot: t.TempDir(), linkOps: o}
	_, peer := util.IpToVeth("10.88.0.2")
	if fail != "sysctl" {
		require.NoError(t, os.Mkdir(filepath.Join(m.sysctlRoot, peer), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(m.sysctlRoot, peer, "forwarding"), nil, 0600))
	}
	return m, o
}

func TestCreateRollbackVeth(t *testing.T) {
	for _, step := range []string{"exists", "before", "ack", "up", "master", "peer", "peer-up", "sysctl", "unknown"} {
		t.Run(step, func(t *testing.T) {
			m, ops := fakeVethManager(t, step)
			v, err := m.createVeth("10.88.0.2")
			require.Error(t, err)
			require.Nil(t, v)
			require.Equal(t, step == "unknown", errors.Is(err, errStranded))
			if step == "exists" || step == "before" || step == "unknown" {
				require.Nil(t, ops.deleted)
			} else {
				require.Same(t, ops.host, ops.deleted)
			}
		})
	}
}

func TestCreateRollbackVethHostProof(t *testing.T) {
	m, ops := fakeVethManager(t, "")
	v, err := m.createVeth("10.88.0.2")
	require.NoError(t, err)
	require.Equal(t, byte(2), v.host.HardwareAddr[0]&3)
	require.False(t, v.owns(&netlink.Dummy{LinkAttrs: v.host}))
	ops.host.Index++
	require.NoError(t, m.rollbackVeth(v))
	require.Nil(t, ops.deleted)
	ops.host.Index--
	ops.host.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 1}
	require.NoError(t, m.rollbackVeth(v))
	require.Nil(t, ops.deleted)
	next, err := m.createVeth("10.88.0.2")
	require.NoError(t, err)
	require.NotEqual(t, v.host.HardwareAddr, next.host.HardwareAddr)
	ops.deleteErr = unix.EIO
	require.ErrorIs(t, m.rollbackVeth(next), unix.EIO)
	ops.deleteErr = nil
	require.NoError(t, m.rollbackVeth(next))
	require.Same(t, ops.host, ops.deleted)
}

// Keep the process-wide FD limit local to a child of this test.
func TestNamespaceRouteFD(t *testing.T) {
	if os.Getenv("SANDBOXD_ROUTE_FD_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestNamespaceRouteFD$")
		cmd.Env = append(os.Environ(), "SANDBOXD_ROUTE_FD_CHILD=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return
	}
	var old unix.Rlimit
	require.NoError(t, unix.Getrlimit(unix.RLIMIT_NOFILE, &old))
	before, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: uint64(fd + 1), Max: old.Max}))
	h, err := openNamespaceRoute(netns.None())
	require.NoError(t, err)
	_, full := openNamespaceRoute(netns.None())
	h.Close()
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &old))
	require.ErrorIs(t, full, unix.EMFILE)
	after, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	require.Len(t, after, len(before))
}
