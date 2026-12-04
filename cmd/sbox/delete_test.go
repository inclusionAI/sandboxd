// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
)

type batchDeleteServer struct {
	runtime.UnimplementedSandboxServiceServer
	calls chan string
}

func (s *batchDeleteServer) Delete(_ context.Context, req *runtime.DeleteRequest) (*runtime.DeleteResponse, error) {
	s.calls <- req.ID
	switch req.ID {
	case "sbox-blocked":
		return nil, status.Error(codes.FailedPrecondition, "socket directory is read-only")
	case "sbox-absent":
		return nil, status.Error(codes.NotFound, "already gone")
	default:
		return &runtime.DeleteResponse{}, nil
	}
}

func TestDeleteCommandReportsAllFailuresAndContinues(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := grpc.NewServer()
	fixture := &batchDeleteServer{calls: make(chan string, 4)}
	runtime.RegisterSandboxServiceServer(server, fixture)
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	args := []string{"sbox", "--address", socket, "delete"}
	err = newApp().Run(append(args, "invalid", "sbox-blocked", "sbox-absent", "sbox-healthy"))
	require.ErrorContains(t, err, "invalid")
	require.ErrorContains(t, err, "sbox-blocked")
	require.ErrorContains(t, err, "socket directory is read-only")
	require.NotContains(t, err.Error(), "sbox-absent")
	require.Equal(t, 1, commandExitCode(err))
	require.NoError(t, newApp().Run(append(args, "sbox-absent")))
	require.Len(t, fixture.calls, 4)
	for _, id := range []string{"sbox-blocked", "sbox-absent", "sbox-healthy", "sbox-absent"} {
		require.Equal(t, id, <-fixture.calls)
	}
}
