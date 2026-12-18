//go:build linux && network_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkmanager

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Run only in a disposable network and mount namespace with private /run.
func TestNetworkKernel(t *testing.T) {
	var fs unix.Statfs_t
	require.NoError(t, unix.Statfs("/run", &fs))
	require.EqualValues(t, unix.TMPFS_MAGIC, fs.Type)
	inventory := func() []net.Interface {
		links, err := net.Interfaces()
		require.NoError(t, err)
		return links
	}
	before := inventory()
	require.Len(t, before, 1, "requires an empty network namespace")
	require.Equal(t, "lo", before[0].Name)
	entries := func(path string) int {
		e, err := os.ReadDir(path)
		require.NoError(t, err)
		return len(e)
	}
	require.NoError(t, os.MkdirAll(ephemeralNetNSRoot, 0755))
	require.Zero(t, entries(ephemeralNetNSRoot))
	const backend = "kernel-test"
	NetworkManagers[backend] = &cleanupNetworkManager{}
	defer delete(NetworkManagers, backend)
	open := func(path string) (*InterfaceManager, *store.BboltStoreImp) {
		db, err := store.Open(path)
		require.NoError(t, err)
		m, err := NewInterfaceManager(db, "10.88.0.1/16", 4, 0, backend)
		require.NoError(t, err)
		return m, db
	}
	if path := os.Getenv("SANDBOXD_KERNEL_TEST_DB"); path != "" {
		m, _ := open(path)
		key, err := m.AllocateFor("sbox-kernel")
		require.NoError(t, err)
		require.NotEmpty(t, key)
		// Exit with an active lease and a persistent TAP.
		return
	}
	dbPath := filepath.Join(t.TempDir(), "network.db")
	fdCount := entries("/proc/self/fd")
	cmd := exec.Command(os.Args[0], "-test.run=^TestNetworkKernel$")
	cmd.Env = append(os.Environ(), "SANDBOXD_KERNEL_TEST_DB="+dbPath)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	m, db := open(dbPath)
	active, _ := m.Status()
	require.Len(t, active, 1)
	r, err := NewNetResource(active[0])
	require.NoError(t, err)
	require.Equal(t, "sbox-kernel", r.OwnerID)
	lookup := func(name string) netlink.Link {
		link, err := netlink.LinkByName(name)
		require.NoError(t, err)
		return link
	}
	require.Equal(t, r.Interface.Index, lookup(r.Interface.Name).Attrs().Index)
	_, err = m.createTapDevice(r.Ip.String())
	require.Error(t, err)
	require.Equal(t, r.Interface.Index, lookup(r.Interface.Name).Attrs().Index)
	require.NoError(t, m.Discard(active[0]))

	const extra = "10.88.0.200"
	invalid := &InterfaceManager{bridgeLink: &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: 999999}}}
	_, err = invalid.createTapDevice(extra)
	require.Error(t, err)
	require.Len(t, inventory(), 2)
	const id = "sbox-kernel"
	// Fail after both ends are up, then collide with a host we do not own.
	m.sysctlRoot = t.TempDir()
	_, err = m.AllocateEphemeral(id)
	require.ErrorContains(t, err, "forwarding")
	m.sysctlRoot = ""
	require.Len(t, inventory(), 2)
	host, peer := util.IpToVeth(m.idleIp.List()[0])
	other := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: host}, PeerName: peer}
	require.NoError(t, netlink.LinkAdd(other))
	beforeCollision := lookup(host)
	_, err = m.AllocateEphemeral(id)
	require.ErrorIs(t, err, unix.EEXIST)
	require.Equal(t, beforeCollision.Attrs().Index, lookup(host).Attrs().Index)
	require.NoError(t, netlink.LinkDel(other))
	require.Len(t, inventory(), 2)
	key, err := m.AllocateEphemeral(id)
	require.NoError(t, err)
	leased, err := NewNetResource(key)
	require.NoError(t, err)
	host, _ = util.IpToVeth(leased.Ip.String())
	require.Equal(t, byte(2), lookup(host).Attrs().HardwareAddr[0]&3)
	path := ephemeralNetNSPath(id)
	inode, err := m.namespaceInode(path)
	require.NoError(t, err)
	_, err = m.AllocateEphemeral(id)
	require.Error(t, err)
	current, err := m.namespaceInode(path)
	require.NoError(t, err)
	require.Equal(t, inode, current)
	require.Len(t, inventory(), 3)
	require.NoError(t, m.Release(key))
	require.Empty(t, readLeaseSnapshot(t, db).Items)
	require.NoError(t, m.ShutDown())
	require.NoError(t, db.Close())
	require.Zero(t, entries(ephemeralNetNSRoot))
	require.Equal(t, before, inventory())
	require.Equal(t, fdCount, entries("/proc/self/fd"))
}
