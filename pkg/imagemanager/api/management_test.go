package api

import (
	"context"
	"strings"
	"testing"
	"time"
)

type managementMounter struct{ calls int }

func TestManagementCloseCancelsAndJoinsNativeRecoveryAcquire(t *testing.T) {
	entered := make(chan struct{})
	service := &blockingImageService{mount: func(ctx context.Context, _ *OCIMountRequest) (*OCIMountResponse, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	server := NewManagement(service)
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		_, err := server.AcquireOwner(context.Background(), strings.Repeat("a", 32), "image")
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("native acquire did not enter backend")
	}
	server.Close()
	if err := <-done; err == nil {
		t.Fatal("native acquire survived shutdown")
	}
	if _, err := server.AcquireOwner(context.Background(), strings.Repeat("a", 32), "image"); err == nil {
		t.Fatal("closed image service admitted native recovery")
	}
}

func (m *managementMounter) UmountOCI(*OCIUmountRequest) error { return nil }

func (m *managementMounter) MountOCI(ctx context.Context, request *OCIMountRequest) (*OCIMountResponse, error) {
	m.calls++
	return &OCIMountResponse{MountPath: "/owned/shared/lower"}, nil
}
