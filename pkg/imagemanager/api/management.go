package api

import (
	"context"
	"fmt"
	"sync"
)

// ManagedImageMounter shares the node's in-process ROFS provider.
type ManagedImageMounter interface {
	MountOCI(context.Context, *OCIMountRequest) (*OCIMountResponse, error)
	UmountOCI(*OCIUmountRequest) error
}

type ManagementServer struct {
	cancel  context.CancelFunc
	active  sync.WaitGroup
	closing sync.Mutex
	closed  bool
	once    sync.Once
	mounts  *managedMounts
	ctx     context.Context
}

func (s *ManagementServer) beginOperation(ctx context.Context) (context.Context, func(), error) {
	s.closing.Lock()
	defer s.closing.Unlock()
	if s.closed {
		return nil, nil, fmt.Errorf("image service closing")
	}
	operation, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	s.active.Add(1)
	return operation, func() { stop(); cancel(); s.active.Done() }, nil
}

// AcquireOwner and ReleaseOwner are node-runtime operations, not guest APIs.
// The collection lease must fence/drain guest preparations before release.
func (s *ManagementServer) AcquireOwner(ctx context.Context, owner, image string) (*OCIMountResponse, error) {
	ctx, done, err := s.beginOperation(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	return s.mounts.acquire(ctx, owner, &OCIMountRequest{ImageURL: image})
}

func (s *ManagementServer) ReleaseOwner(ctx context.Context, owner string) error {
	ctx, done, err := s.beginOperation(ctx)
	if err != nil {
		return err
	}
	defer done()
	if err := s.mounts.releaseOwner(ctx, owner); err != nil {
		return err
	}
	// The caller holds the collection lease until retirement finishes.
	s.mounts.mu.Lock()
	delete(s.mounts.retired, owner)
	s.mounts.mu.Unlock()
	return nil
}

// NewManagement tracks in-process DinD collection ownership.
func NewManagement(service ManagedImageMounter) *ManagementServer {
	ctx, cancel := context.WithCancel(context.Background())
	return &ManagementServer{ctx: ctx, cancel: cancel, mounts: newManagedMounts(service)}
}

func (s *ManagementServer) Close() {
	s.once.Do(func() {
		s.closing.Lock()
		s.closed = true
		s.closing.Unlock()
		s.cancel()
		// Join acquisition and rollback before releasing image leases.
		s.active.Wait()
		s.mounts.close()
	})
}
