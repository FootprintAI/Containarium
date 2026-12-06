package server

import (
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The file-policy contract (#4003, design in #4002) is typed end to end: the
// mode and the operation are enums, never strings, and UNSPECIFIED is the zero
// value so an unset field cannot silently mean ENFORCE.
func TestFilePolicyEnumsAreTypedWithSafeZeroValue(t *testing.T) {
	cases := []struct {
		name string
		got  int32
		want int32
	}{
		{"mode unspecified is zero", int32(pb.FilePolicyMode_FILE_POLICY_MODE_UNSPECIFIED), 0},
		{"mode log_only", int32(pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY), 1},
		{"mode enforce", int32(pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE), 2},
		{"op unspecified is zero", int32(pb.FilePolicyOp_FILE_POLICY_OP_UNSPECIFIED), 0},
		{"op open", int32(pb.FilePolicyOp_FILE_POLICY_OP_OPEN), 1},
		{"op exec", int32(pb.FilePolicyOp_FILE_POLICY_OP_EXEC), 2},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestFilePolicyRoundTripsThroughProtoAndJSON(t *testing.T) {
	in := &pb.FilePolicy{
		Mode: pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE,
		Entries: []*pb.FilePolicyEntry{
			{Path: "/home/user/.ssh/id_ed25519", Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN, AllowedExes: []string{"/usr/bin/ssh"}},
			{Path: "/usr/bin/nc", Op: pb.FilePolicyOp_FILE_POLICY_OP_EXEC},
		},
	}
	wire, err := proto.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out pb.FilePolicy
	if err := proto.Unmarshal(wire, &out); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(in, &out) {
		t.Errorf("binary round trip changed the policy: %v vs %v", in, &out)
	}
	js, err := protojson.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var viaJSON pb.FilePolicy
	if err := protojson.Unmarshal(js, &viaJSON); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(in, &viaJSON) {
		t.Errorf("JSON round trip changed the policy: %s", js)
	}
}

// An unknown mode name must be rejected at the wire, not coerced.
func TestFilePolicyJSONRejectsUnknownMode(t *testing.T) {
	var p pb.FilePolicy
	if err := protojson.Unmarshal([]byte(`{"mode":"FILE_POLICY_MODE_BLOCK_EVERYTHING"}`), &p); err == nil {
		t.Fatal("an unknown mode name was accepted")
	}
}

// The three RPCs exist on the threat-detection service with a REST mapping, and
// the full-key-map condition is a typed enum value, not a free string.
func TestFilePolicyRPCsAreDeclared(t *testing.T) {
	svc := pb.File_containarium_v1_threatdetection_proto.Services().ByName("ThreatDetectionService")
	if svc == nil {
		t.Fatal("ThreatDetectionService not found")
	}
	for _, name := range []protoreflect.Name{"GetFilePolicy", "SetFilePolicy", "StreamFilePolicyEvents"} {
		if svc.Methods().ByName(name) == nil {
			t.Errorf("rpc %s is missing", name)
		}
	}
	if m := svc.Methods().ByName("StreamFilePolicyEvents"); m != nil && !m.IsStreamingServer() {
		t.Error("StreamFilePolicyEvents must be server-streaming")
	}
	if int32(pb.FilePolicyError_FILE_POLICY_ERROR_KEY_MAP_FULL) == 0 {
		t.Error("FILE_POLICY_ERROR_KEY_MAP_FULL must not be the zero value")
	}
}
