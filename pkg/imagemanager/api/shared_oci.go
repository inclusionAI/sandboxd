package api

import (
	"context"
	"errors"
	"sync"

	"github.com/inclusionAI/sandboxd/internal/keyedlock"
)

// SharedOCIService keeps rootfs, image mounts and managed Docker consumers in
// one ownership domain. The underlying worker's unmount stops the ROFS daemon.
type SharedOCIService struct {
	Service
	mu         sync.Mutex
	images     map[string]*sharedOCI
	operations keyedlock.Locks
}

type sharedOCI struct {
	response  OCIMountResponse
	refs      int
	releasing bool // last managed owner must finish a failed release before reuse
}

func NewSharedOCIService(service Service) *SharedOCIService {
	return &SharedOCIService{Service: service, images: make(map[string]*sharedOCI)}
}

func (s *SharedOCIService) MountOCI(ctx context.Context, request *OCIMountRequest) (*OCIMountResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	unlock, err := s.operations.Acquire(ctx, request.ImageURL)
	if err != nil {
		return nil, err
	}
	defer unlock()
	s.mu.Lock()
	image := s.images[request.ImageURL]
	if image != nil && image.refs > 0 {
		if image.releasing {
			s.mu.Unlock()
			return nil, errors.New("previous image release is incomplete")
		}
		// Check the actual provider while this image's operation lock still
		// protects it. A direct digest mount may have raced the tag probe.
		s.mu.Unlock()
		if err := CheckMountPolicy(ctx, s.Service, request.ImageURL, image.response.MountPath); err != nil {
			return nil, err
		}
		s.mu.Lock()
		image.refs++
		copy := image.response
		s.mu.Unlock()
		return &copy, nil
	}
	s.mu.Unlock()
	if image != nil {
		// A canceled acquire or a final rootfs release left cleanup pending.
		// The old mount may already be detached. Never hand out its path.
		if err := s.Service.UmountOCI(&OCIUmountRequest{ImageURL: request.ImageURL}); err != nil {
			return nil, err
		}
		s.mu.Lock()
		delete(s.images, request.ImageURL)
		s.mu.Unlock()
	}
	response, err := s.Service.MountOCI(ctx, request)
	if err != nil {
		return nil, err
	}
	// A backend that completed concurrently with cancellation must not publish
	// an unowned mount. Preserve cleanup failure together with cancellation.
	if err := ctx.Err(); err != nil {
		if IsMountRecovery(ctx) {
			return nil, err
		}
		cleanupErr := s.Service.UmountOCI(&OCIUmountRequest{ImageURL: request.ImageURL})
		if cleanupErr != nil {
			s.mu.Lock()
			s.images[request.ImageURL] = &sharedOCI{response: *response}
			s.mu.Unlock()
		}
		return nil, errors.Join(err, cleanupErr)
	}
	s.mu.Lock()
	s.images[request.ImageURL] = &sharedOCI{response: *response, refs: 1}
	s.mu.Unlock()
	copy := *response
	return &copy, nil
}

func (s *SharedOCIService) UmountOCI(request *OCIUmountRequest) error {
	return s.releaseOCI(request, true)
}

// ReleaseRootfs drops an ordinary root or volume owner's final reference on
// error. Managed owners retain their reference until they retry UmountOCI.
func ReleaseRootfs(service Service, request *OCIUmountRequest) error {
	if shared, ok := service.(*SharedOCIService); ok {
		return shared.releaseOCI(request, false)
	}
	return service.UmountOCI(request)
}

func (s *SharedOCIService) releaseOCI(request *OCIUmountRequest, ownerWillRetry bool) error {
	unlock, _ := s.operations.Acquire(context.Background(), request.ImageURL)
	defer unlock()
	s.mu.Lock()
	image := s.images[request.ImageURL]
	if image != nil && image.refs > 1 {
		image.refs--
		s.mu.Unlock()
		return nil
	}
	if image != nil {
		image.releasing = true
		if !ownerWillRetry {
			image.refs = 0
		}
	}
	s.mu.Unlock()
	if err := s.Service.UmountOCI(request); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.images, request.ImageURL)
	s.mu.Unlock()
	return nil
}

// CleanupUnowned retries only pending cleanup without a live owner. A new
// ordinary rootfs/collection reference must never be decremented by this path.
func (s *SharedOCIService) CleanupUnowned(ctx context.Context, image string) error {
	unlock, err := s.operations.Acquire(ctx, image)
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	entry := s.images[image]
	s.mu.Unlock()
	if entry == nil || entry.refs > 0 {
		return nil
	}
	if err := s.Service.UmountOCI(&OCIUmountRequest{ImageURL: image}); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.images, image)
	s.mu.Unlock()
	return nil
}

// RetryUnowned covers failed rollback before a sandbox has committed its
// filesystem state. Recheck each entry under its operation lock, as another
// owner may have acquired a replacement since this snapshot.
func (s *SharedOCIService) RetryUnowned(ctx context.Context) error {
	s.mu.Lock()
	var pending []string
	for image, entry := range s.images {
		if entry.refs == 0 {
			pending = append(pending, image)
		}
	}
	s.mu.Unlock()
	var failures []error
	for _, image := range pending {
		if err := s.CleanupUnowned(ctx, image); err != nil {
			failures = append(failures, err)
			if ctx.Err() != nil {
				break
			}
		}
	}
	return errors.Join(failures...)
}
