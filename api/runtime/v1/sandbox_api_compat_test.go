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

package v1

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// TestV010WireContract pins the public protobuf descriptor while allowing
// comments and generated-code details to change.
func TestV010WireContract(t *testing.T) {
	descriptor := protodesc.ToFileDescriptorProto(File_api_runtime_v1_sandbox_api_proto)
	descriptor.SourceCodeInfo = nil
	wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(wire)
	// SandboxMetadata field 9 stores the private DinD collection ID.
	// RuntimeInfo field 5 remains reserved. Field 8 advertises capture input ownership.
	// Recompute after any proto change: run this test, copy the got hash.
	const want = "ea93a8c62f48a569acadeba4e62f99560dfb3a37994fe3410ee93fcc647ed004"
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("sandbox API descriptor hash = %s, want %s", got, want)
	}
}

// Older clients must continue to decode the original fields when the server
// supplies the sandbox network endpoint required by newer YuanRong releases.
func TestStartResponseLegacyWireCompatibility(t *testing.T) {
	response := &StartResponse{Code: 0, Message: "Succeed", ID: "sandbox-compat", SandboxIp: "10.88.0.2"}
	message := protodesc.ToDescriptorProto(response.ProtoReflect().Descriptor())
	if got := message.Field[3].GetNumber(); got != 4 {
		t.Fatalf("sandbox_ip field number = %d, want 4", got)
	}
	message.Field = message.Field[:3]
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:        proto.String("legacy-start-response.proto"),
		Package:     proto.String("legacy"),
		Syntax:      proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{message},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := proto.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	legacy := dynamicpb.NewMessage(file.Messages().Get(0))
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(wire, legacy); err != nil {
		t.Fatal(err)
	}
	fields := legacy.Descriptor().Fields()
	if legacy.Get(fields.ByNumber(1)).Int() != 0 || legacy.Get(fields.ByNumber(2)).String() != "Succeed" || legacy.Get(fields.ByNumber(3)).String() != response.ID {
		t.Fatalf("legacy response fields changed: %s", legacy)
	}
	legacyWire, err := proto.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var decoded StartResponse
	if err := proto.Unmarshal(legacyWire, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ID != response.ID || decoded.Message != response.Message || decoded.SandboxIp != "" {
		t.Fatalf("legacy server response did not retain its original fields: %s", &decoded)
	}
}

func TestProcessUserWirePresenceAndLegacyRequests(t *testing.T) {
	for _, user := range []*ProcessUser{nil, {}, {Uid: 1000, Gid: 1001}} {
		original := &StartRequest{SandboxID: "sbox-wire-user", ProcessUser: user}
		wire, err := proto.Marshal(original)
		if err != nil {
			t.Fatal(err)
		}
		var decoded StartRequest
		if err := proto.Unmarshal(wire, &decoded); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(original, &decoded) {
			t.Fatalf("presence or identity changed: %v", &decoded)
		}
	}
	descriptor := protodesc.ToFileDescriptorProto(File_api_runtime_v1_sandbox_api_proto)
	var legacyMessages []*descriptorpb.DescriptorProto
	for _, message := range descriptor.MessageType {
		if message.GetName() == "ProcessUser" {
			continue
		}
		if message.GetName() == "StartRequest" || message.GetName() == "SandboxStatus" {
			var fields []*descriptorpb.FieldDescriptorProto
			for _, field := range message.Field {
				if field.GetName() != "process_user" {
					fields = append(fields, field)
				}
			}
			message.Field = fields
		}
		legacyMessages = append(legacyMessages, message)
	}
	descriptor.MessageType = legacyMessages
	legacyFile, err := protodesc.NewFile(descriptor, nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy := dynamicpb.NewMessage(legacyFile.Messages().ByName("StartRequest"))
	fields := legacy.Descriptor().Fields()
	legacy.Set(fields.ByName("sandbox_id"), protoreflect.ValueOfString("sbox-old-client"))
	wire, err := proto.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var current StartRequest
	if err := proto.Unmarshal(wire, &current); err != nil {
		t.Fatal(err)
	}
	if current.ProcessUser != nil || current.SandboxID != "sbox-old-client" {
		t.Fatalf("legacy request changed: %v", &current)
	}
	wire, err = proto.Marshal(&StartRequest{SandboxID: "sbox-new-client", ProcessUser: &ProcessUser{Uid: 1000, Gid: 1001}})
	if err != nil {
		t.Fatal(err)
	}
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(wire, legacy); err != nil {
		t.Fatal(err)
	}
	if got := legacy.Get(fields.ByName("sandbox_id")).String(); got != "sbox-new-client" {
		t.Fatalf("legacy decoding changed: %s", got)
	}
}

func TestExitReasonLegacyWireCompatibility(t *testing.T) {
	file := protodesc.ToFileDescriptorProto(File_api_runtime_v1_sandbox_api_proto)
	for _, msg := range file.MessageType {
		msg.Field = slices.DeleteFunc(msg.Field, func(f *descriptorpb.FieldDescriptorProto) bool {
			return f.GetName() == "exit_reason"
		})
	}
	file.EnumType = slices.DeleteFunc(file.EnumType, func(e *descriptorpb.EnumDescriptorProto) bool {
		return e.GetName() == "SandboxExitReason"
	})
	legacyFile, err := protodesc.NewFile(file, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range []proto.Message{
		&WaitResponse{ExitCode: 137, Message: "legacy detail", ExitReason: SandboxExitReason_SANDBOX_EXIT_REASON_OOM_KILLED},
		&SandboxStatus{ID: "sbox-wire", State: SandboxState_SANDBOX_STATE_EXITED, ExitCode: 137, ExitReason: SandboxExitReason_SANDBOX_EXIT_REASON_OOM_KILLED},
	} {
		desc := current.ProtoReflect().Descriptor()
		t.Run(string(desc.Name()), func(t *testing.T) {
			wire, err := proto.Marshal(current)
			if err != nil {
				t.Fatal(err)
			}
			legacy := dynamicpb.NewMessage(legacyFile.Messages().ByName(desc.Name()))
			if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(wire, legacy); err != nil {
				t.Fatal(err)
			}
			wire, err = proto.Marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			got := current.ProtoReflect().New().Interface()
			if err := proto.Unmarshal(wire, got); err != nil {
				t.Fatal(err)
			}
			want := proto.Clone(current)
			want.ProtoReflect().Clear(desc.Fields().ByName("exit_reason"))
			if !proto.Equal(want, got) {
				t.Fatalf("legacy round trip changed existing fields: got %v, want %v", got, want)
			}
		})
	}
}

func TestHostPathAndCapturePolicyLegacyWireCompatibility(t *testing.T) {
	file := protodesc.ToFileDescriptorProto(File_api_runtime_v1_sandbox_api_proto)
	for _, msg := range file.MessageType {
		msg.Field = slices.DeleteFunc(msg.Field, func(f *descriptorpb.FieldDescriptorProto) bool {
			return (msg.GetName() == "Mount" && (f.GetNumber() == 4 || f.GetNumber() == 5)) ||
				(msg.GetName() == "RuntimeInfo" && (f.GetNumber() == 7 || f.GetNumber() == 8))
		})
	}
	legacyFile, err := protodesc.NewFile(file, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, original := range []proto.Message{
		&Mount{Type: "bind", Target: "/logs", Source: &Mount_HostPath{HostPath: "/data/logs"}},
		&RuntimeInfo{RuntimeClass: "runsc", SupportsCheckpointRestore: true},
	} {
		current := proto.Clone(original)
		switch m := current.(type) {
		case *Mount:
			m.CreateIfMissing = true
			m.CreateOptions = &HostPathCreateOptions{Mode: 0750}
		case *RuntimeInfo:
			m.SupportsHostPathCreation = true
			m.CheckpointInputPolicy = CheckpointInputPolicy_CHECKPOINT_INPUT_POLICY_DECLARED_V1
		}
		wire, err := proto.Marshal(current)
		if err != nil {
			t.Fatal(err)
		}
		legacy := dynamicpb.NewMessage(legacyFile.Messages().ByName(current.ProtoReflect().Descriptor().Name()))
		if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(wire, legacy); err != nil {
			t.Fatal(err)
		}
		wire, err = proto.Marshal(legacy)
		if err != nil {
			t.Fatal(err)
		}
		if err := proto.Unmarshal(wire, current); err != nil || !proto.Equal(current, original) {
			t.Fatalf("legacy round trip: got %v, want %v: %v", current, original, err)
		}
	}
}

func TestCheckpointResponseLegacyWireCompatibility(t *testing.T) {
	var reply CheckpointResponse
	if err := proto.Unmarshal(nil, &reply); err != nil || reply.InventoryV1 != nil {
		t.Fatal("legacy checkpoint response must not authorize inventory reuse")
	}
	wire, err := proto.Marshal(&CheckpointResponse{InventoryV1: &CheckpointInventoryV1{TreeSynced: true}})
	if err != nil {
		t.Fatal(err)
	}
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:        proto.String("legacy-checkpoint-response.proto"),
		Syntax:      proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{Name: proto.String("CheckpointResponse")}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy := dynamicpb.NewMessage(file.Messages().Get(0))
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(wire, legacy); err != nil || proto.Size(legacy) != 0 {
		t.Fatal("legacy client must ignore the optional inventory")
	}
}
