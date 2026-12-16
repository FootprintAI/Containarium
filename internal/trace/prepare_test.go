package trace

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func validEvent(box, id string) *pb.TraceEvent {
	return &pb.TraceEvent{
		EventId: id, ContainerName: box, TenantId: "alice",
		SessionId: "s1", PromptId: "p1",
		Source: pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF, Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC,
		Attribution:    pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED,
		IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED,
		OccurredAt:     timestamppb.New(t0),
	}
}

func TestPrepare_MasksCommandArguments(t *testing.T) {
	// Fake values only.
	for name, argv := range map[string][]string{
		"assignment":    {"env", "PASSWORD=hunter2fake"},
		"split flag":    {"mysql", "--password", "hunter2fake"},
		"short header":  {"curl", "-H", "Authorization: Bearer hunter2fake"},
		"url userinfo":  {"git", "clone", "https://bob:hunter2fake@example.com/r.git"},
		"provider key":  {"tool", "sk-ant-hunter2fake0000000000"},
		"token in flag": {"gh", "--token=hunter2fake"},
		"one string":    {"bash", "-c", "mysql --password hunter2fake -h db"},
		"quoted value":  {"bash", "-c", "tool --api-key 'hunter2fake' run"},
	} {
		t.Run(name, func(t *testing.T) {
			ev := validEvent("alice-container", "e1")
			ev.Argv = argv
			got, err := Prepare(ev, t0)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			if joined := strings.Join(got.GetArgv(), " "); strings.Contains(joined, "hunter2fake") {
				t.Fatalf("secret survived: %q", joined)
			}
			if len(got.GetArgv()) != len(argv) || got.GetArgv()[0] != argv[0] {
				t.Fatalf("argv shape changed: %q", got.GetArgv())
			}
			if ev.Argv[len(ev.Argv)-1] != argv[len(argv)-1] {
				t.Fatal("Prepare modified its input")
			}
		})
	}
}

func TestPrepare_Rejects(t *testing.T) {
	for name, mutate := range map[string]func(*pb.TraceEvent){
		"no box":                  func(e *pb.TraceEvent) { e.ContainerName = "" },
		"no event id":             func(e *pb.TraceEvent) { e.EventId = "" },
		"no tenant":               func(e *pb.TraceEvent) { e.TenantId = "" },
		"no source":               func(e *pb.TraceEvent) { e.Source = 0 },
		"no type":                 func(e *pb.TraceEvent) { e.Type = 0 },
		"no time":                 func(e *pb.TraceEvent) { e.OccurredAt = nil },
		"session, no attribution": func(e *pb.TraceEvent) { e.Attribution = 0 },
		"session, no identity":    func(e *pb.TraceEvent) { e.IdentitySource = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			ev := validEvent("alice-container", "e1")
			mutate(ev)
			if _, err := Prepare(ev, t0); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestPrepare_FillsObservedAtOnlyWhenUnset(t *testing.T) {
	now := t0.Add(time.Minute)
	got, err := Prepare(validEvent("b", "e"), now)
	if err != nil || !got.GetObservedAt().AsTime().Equal(now) {
		t.Fatalf("observed_at = %v, err %v", got.GetObservedAt(), err)
	}
}
