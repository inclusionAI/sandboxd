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
	"fmt"
	"net"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	// InterfaceLifecycleEphemeral identifies a link which must be destroyed on
	// release instead of being returned to InterfaceManager's idle cache.
	InterfaceLifecycleEphemeral = "ephemeral"

	ephemeralNetNSRoot   = "/var/run/netns"
	ephemeralNetNSPrefix = "runc-"
	ephemeralPeerName    = "eth0"
)

func ephemeralNetNSName(sandboxID string) string {
	return ephemeralNetNSPrefix + sandboxID
}

func ephemeralNetNSPath(sandboxID string) string {
	return filepath.Join(ephemeralNetNSRoot, ephemeralNetNSName(sandboxID))
}

func sandboxIDFromEphemeralNetNSPath(path string) (string, error) {
	if err := ValidateEphemeralNetNSPath(path); err != nil {
		return "", err
	}
	return strings.TrimPrefix(filepath.Base(filepath.Clean(path)), ephemeralNetNSPrefix), nil
}

// ValidateEphemeralNetNSPath prevents a persisted resource from turning
// namespace cleanup into an arbitrary path operation.
func ValidateEphemeralNetNSPath(path string) error {
	clean := filepath.Clean(path)
	if filepath.Dir(clean) != ephemeralNetNSRoot {
		return fmt.Errorf("network namespace %q is outside %s", path, ephemeralNetNSRoot)
	}
	name := filepath.Base(clean)
	if !strings.HasPrefix(name, ephemeralNetNSPrefix) {
		return fmt.Errorf("network namespace %q is not owned by runc", path)
	}
	if !config.IsValidSandboxID(strings.TrimPrefix(name, ephemeralNetNSPrefix)) {
		return fmt.Errorf("network namespace %q has an invalid sandbox ID", path)
	}
	return nil
}

// setupEphemeralNetwork creates the namespace after the veth pair has been
// created on the host, moves the peer in once, and configures it for runc.
// Teardown deletes the pair; the peer is intentionally never moved back.
func (m *InterfaceManager) setupEphemeralNetwork(sandboxID string, resource *NetResource) (_ string, retErr error) {
	if !config.IsValidSandboxID(sandboxID) {
		return "", fmt.Errorf("invalid sandbox ID %q", sandboxID)
	}
	if resource == nil || resource.Interface == nil || resource.Interface.Name == "" {
		return "", fmt.Errorf("ephemeral network interface is missing")
	}
	if resource.Ip.To4() == nil || resource.Gateway.To4() == nil {
		return "", fmt.Errorf("ephemeral network requires IPv4 address and gateway")
	}
	ones, bits := resource.Mask.Size()
	if bits != 32 || ones < 0 {
		return "", fmt.Errorf("ephemeral network requires an IPv4 mask")
	}

	name := ephemeralNetNSName(sandboxID)
	path := ephemeralNetNSPath(sandboxID)
	if _, err := os.Lstat(path); err == nil {
		return "", fmt.Errorf("network namespace %s already exists", path)
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect network namespace %s: %w", path, err)
	}

	host, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return "", err
	}
	defer host.Close()
	peer, err := host.LinkByName(resource.Interface.Name)
	if err != nil {
		return "", fmt.Errorf("find ephemeral peer veth %s: %w", resource.Interface.Name, err)
	}
	peerIndex := peer.Attrs().Index

	namespace, err := createNamedNetNS(name)
	if err != nil {
		return "", err
	}
	defer namespace.Close()
	keepNamespace := false
	defer func() {
		if !keepNamespace {
			retErr = rollbackError(retErr, m.deleteLeasedNamespace(&NetResource{NetNSPath: path, NetNSInode: resource.NetNSInode}))
		}
	}()

	var stat unix.Stat_t
	if err := unix.Fstat(int(namespace), &stat); err != nil {
		return "", fmt.Errorf("identify created network namespace: %w", err)
	}
	resource.NetNSInode = stat.Ino
	if err := host.LinkSetDown(peer); err != nil {
		return "", fmt.Errorf("set ephemeral peer veth down: %w", err)
	}
	if err := host.LinkSetNsFd(peer, int(namespace)); err != nil {
		return "", fmt.Errorf("move ephemeral peer veth into netns: %w", err)
	}

	handle, err := openNamespaceRoute(namespace)
	if err != nil {
		return "", fmt.Errorf("open ephemeral netns netlink handle: %w", err)
	}
	defer handle.Close()
	peer, err = handle.LinkByIndex(peerIndex)
	if err != nil {
		return "", fmt.Errorf("find ephemeral peer veth in netns: %w", err)
	}
	if peer.Attrs().Name != ephemeralPeerName {
		if err := handle.LinkSetName(peer, ephemeralPeerName); err != nil {
			return "", fmt.Errorf("rename ephemeral peer veth: %w", err)
		}
		peer, err = handle.LinkByName(ephemeralPeerName)
		if err != nil {
			return "", fmt.Errorf("find renamed ephemeral peer veth: %w", err)
		}
	}
	address := &netlink.Addr{IPNet: &net.IPNet{IP: resource.Ip, Mask: resource.Mask}}
	if err := handle.AddrReplace(peer, address); err != nil {
		return "", fmt.Errorf("configure ephemeral sandbox address: %w", err)
	}
	if err := handle.LinkSetUp(peer); err != nil {
		return "", fmt.Errorf("set ephemeral sandbox interface up: %w", err)
	}
	loopback, err := handle.LinkByName("lo")
	if err != nil {
		return "", fmt.Errorf("find ephemeral loopback: %w", err)
	}
	if err := handle.LinkSetUp(loopback); err != nil {
		return "", fmt.Errorf("set ephemeral loopback up: %w", err)
	}
	if err := handle.RouteReplace(&netlink.Route{
		LinkIndex: peer.Attrs().Index,
		Gw:        resource.Gateway,
	}); err != nil {
		return "", fmt.Errorf("configure ephemeral default route: %w", err)
	}

	keepNamespace = true
	return path, nil
}

func createNamedNetNS(name string) (netns.NsHandle, error) {
	// NewNamed can fail after unshare. A goroutine that cannot restore
	// its namespace exits still locked, retiring the contaminated thread.
	done := make(chan struct{})
	ns := netns.None()
	var createErr, restoreErr error
	go func() {
		defer close(done)
		goruntime.LockOSThread()
		original, err := netns.Get()
		if err != nil {
			goruntime.UnlockOSThread()
			createErr = err
			return
		}
		defer original.Close()
		ns, createErr = netns.NewNamed(name)
		restoreErr = netns.Set(original)
		if restoreErr == nil {
			goruntime.UnlockOSThread()
		}
	}()
	<-done
	if createErr != nil {
		return netns.None(), fmt.Errorf("create named network namespace %s: %w", name, errors.Join(createErr, restoreErr))
	}
	if restoreErr != nil {
		_ = ns.Close()
		return netns.None(), rollbackError(fmt.Errorf("restore current network namespace: %w", restoreErr), netns.DeleteNamed(name))
	}
	return ns, nil
}

func (m *InterfaceManager) namespaceInode(path string) (uint64, error) {
	if m.statNetNS != nil {
		return m.statNetNS(path)
	}
	var stat unix.Stat_t
	err := unix.Stat(path, &stat)
	return stat.Ino, err
}

// A successful setup transfers ownership of this exact mount to the lease.
// Older records have no inode and need the startup ownership index.
func (m *InterfaceManager) deleteLeasedNamespace(r *NetResource) error {
	if r.NetNSPath == "" {
		return nil
	}
	if r.NetNSInode != 0 {
		inode, err := m.namespaceInode(r.NetNSPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if inode != r.NetNSInode {
			return fmt.Errorf("refuse to unmount replaced network namespace %s", r.NetNSPath)
		}
	}
	return m.deleteEphemeral(r.NetNSPath)
}

func deleteEphemeralNetNS(path string) error {
	if path == "" {
		return nil
	}
	if err := ValidateEphemeralNetNSPath(path); err != nil {
		return err
	}
	name := filepath.Base(filepath.Clean(path))
	if err := netns.DeleteNamed(name); err != nil &&
		!os.IsNotExist(err) &&
		!strings.Contains(strings.ToLower(err.Error()), "no such") {
		return fmt.Errorf("delete network namespace %s: %w", path, err)
	}
	return nil
}

func openNamespaceRoute(namespace netns.NsHandle) (*netlink.Handle, error) {
	return netlink.NewHandleAt(namespace, unix.NETLINK_ROUTE)
}
