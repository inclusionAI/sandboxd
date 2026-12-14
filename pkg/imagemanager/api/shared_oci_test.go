package api

import (
	"context"
	"errors"
	"testing"
)

type fakeSharedService struct {
	Service
	mounts, unmounts int
	failRelease      bool
}

func (f *fakeSharedService) MountOCI(context.Context, *OCIMountRequest) (*OCIMountResponse, error) {
	f.mounts++
	return &OCIMountResponse{MountPath: "/existing/rofs"}, nil
}
func (f *fakeSharedService) UmountOCI(*OCIUmountRequest) error {
	f.unmounts++
	if f.failRelease {
		return errors.New("busy")
	}
	return nil
}
func TestManagedAndRootfsOwnersShareDaemonLifetime(t *testing.T) {
	backend := &fakeSharedService{}
	service := NewSharedOCIService(backend)
	for range 2 {
		if _, err := service.MountOCI(context.Background(), &OCIMountRequest{ImageURL: "immutable"}); err != nil {
			t.Fatal(err)
		}
	}
	if backend.mounts != 1 {
		t.Fatal("shared lower was mounted twice")
	}
	if err := ReleaseRootfs(service, &OCIUmountRequest{ImageURL: "immutable"}); err != nil {
		t.Fatal(err)
	}
	if backend.unmounts != 0 {
		t.Fatal("deleting rootfs stopped another owner's lower")
	}
	backend.failRelease = true
	if err := service.UmountOCI(&OCIUmountRequest{ImageURL: "immutable"}); err == nil {
		t.Fatal("release failure was lost")
	}
	if service.images["immutable"].refs != 1 {
		t.Fatal("failed release lost ownership")
	}
	if response, err := service.MountOCI(t.Context(), &OCIMountRequest{ImageURL: "immutable"}); err == nil || response != nil {
		t.Fatal("failed managed release leaked a potentially detached path")
	}
	backend.failRelease = false
	if err := service.UmountOCI(&OCIUmountRequest{ImageURL: "immutable"}); err != nil {
		t.Fatal(err)
	}
	if len(service.images) != 0 {
		t.Fatal("last release retained ownership")
	}
}

func TestRootfsReleaseFailureRequiresCleanupBeforeReuse(t *testing.T) {
	backend := &fakeSharedService{}
	service := NewSharedOCIService(backend)
	mount := &OCIMountRequest{ImageURL: "immutable"}
	release := &OCIUmountRequest{ImageURL: mount.ImageURL}
	if _, err := service.MountOCI(t.Context(), mount); err != nil {
		t.Fatal(err)
	}
	backend.failRelease = true
	if err := ReleaseRootfs(service, release); err == nil {
		t.Fatal("failed rootfs release was lost")
	}
	if got, err := service.MountOCI(t.Context(), mount); err == nil || got != nil {
		t.Fatalf("acquired stale mount while cleanup failed: response=%v err=%v", got, err)
	}
	backend.failRelease = false
	if _, err := service.MountOCI(t.Context(), mount); err != nil {
		t.Fatal(err)
	}
	if backend.unmounts != 3 || backend.mounts != 2 {
		t.Fatalf("expected cleanup retries followed by remount, unmounts=%d mounts=%d", backend.unmounts, backend.mounts)
	}
	if err := ReleaseRootfs(service, release); err != nil {
		t.Fatal(err)
	}
	if backend.unmounts != 4 || len(service.images) != 0 {
		t.Fatal("a failed final release leaked an owner")
	}
}
