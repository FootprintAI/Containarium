//go:build !containarium_client

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/agentengine"
	"github.com/footprintai/containarium/internal/runlease"
	"github.com/footprintai/containarium/internal/threatdetect"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/network"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3984 (#3787 slice 2a): the agent and box-run errors built from a box name,
// skill or crew id, username, or text produced inside a tenant's box must stay
// one clean log line. evilValue and requireCleanLine come from
// error_quoting_container_actuator_test.go.

// jsonString encodes s as a JSON string literal.
func jsonString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// --- a2a_client.go ---

func TestSendA2ATask_QuotesThePeerBody(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		want   string
	}{
		{"refused", http.StatusUnauthorized, "refused the daemon's A2A credential"},
		{"failed", http.StatusBadGateway, "a2a peer returned 502"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, evilValue)
			}))
			defer srv.Close()

			_, err := sendA2ATask(context.Background(), srv.URL, &pb.AgentTask{}, "bearer")

			requireCleanLine(t, err, c.want)
		})
	}
}

// --- agent_run_usage.go, agent_server.go ---

func TestParseArtifact_QuotesTheReportedError(t *testing.T) {
	_, err := parseArtifact([]byte(`{"error":` + jsonString(t, evilValue) + `}`))

	requireCleanLine(t, err, "FORGED")
}

func TestRunInBoxAgent_QuotesTheReportedError(t *testing.T) {
	// A credential split from its label by a line break: it must still be
	// redacted, so the scrub has to run before the quoting.
	const secret = "c2VjcmV0LWJlYXJlci12YWx1ZS0xMjM0NTY3ODkw"
	art := []byte(`{"error":` + jsonString(t, evilValue+" Authorization: Bearer\n"+secret) + `}`)

	for _, c := range []struct {
		name string
		box  *fakeInBox
		want string
	}{
		{"non-zero exit", &fakeInBox{exitCode: 1, artifact: art}, "exited 1"},
		{"exit 0 with an error", &fakeInBox{artifact: art}, "reported an error"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := runInBoxWith(t, c.box)

			requireCleanLine(t, err, c.want)
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaks the credential: %q", err)
			}
		})
	}
}

// --- box_run_checkout_sweep.go ---

func TestSweepHome_QuotesTheUser(t *testing.T) {
	boom := errors.New("exec failed")
	now := time.Unix(2_000_000_000, 0)

	for _, c := range []struct {
		name string
		want string
		exec boxScriptFunc
	}{
		{"list fails", "list ", func(string, string) (string, error) { return "", boom }},
		{"remove fails", "remove from ", func() boxScriptFunc {
			calls := 0
			return func(string, string) (string, error) {
				calls++
				if calls == 1 {
					return "C repo-run-0123abcd d 1000 4 0\n", nil
				}
				return "", boom
			}
		}()},
	} {
		t.Run(c.name, func(t *testing.T) {
			sw := runCheckoutSweep{exec: c.exec, box: "alice-container", now: now, maxAge: time.Hour, logf: func(string, ...any) {}}

			_, err := sw.sweepHome(evilValue, "/home/alice")

			requireCleanLine(t, err, c.want)
		})
	}
}

// --- box_run_start.go ---

func TestSetUpBoxRunAuditOrRestore_QuotesTheRestoreOutput(t *testing.T) {
	calls := 0
	listExec := func(string, string) (string, error) {
		calls++
		if calls == 1 {
			return "", errors.New("setup refused")
		}
		return "restore failed: " + evilValue, nil
	}

	err := setUpBoxRunAuditOrRestore(listExec, nil, "alice-container", "/run/new", "/run/old", "fix-1",
		"/home/alice", "alice", boxRunPolicy{}, &pb.StartBoxRunRequest{Command: "true"}, true, 77, true)

	requireCleanLine(t, err, "restore failed")
}

// --- crew_proof_pack.go ---

type failingPackBox struct {
	packBoxOps
	execErr  error
	writeErr error
}

func (b failingPackBox) Exec(string, []string) error                    { return b.execErr }
func (b failingPackBox) WriteFile(string, string, []byte, string) error { return b.writeErr }

func TestProduceProofPack_QuotesThePathAndBox(t *testing.T) {
	artifact := `{"files":[{"path":` + jsonString(t, evilValue+"/main.go") + `,"content":"x"}]}`
	boom := errors.New("box unavailable")

	for _, c := range []struct {
		name string
		want string
		ops  failingPackBox
	}{
		{"mkdir fails", "create ", failingPackBox{execErr: boom}},
		{"write fails", "write ", failingPackBox{writeErr: boom}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := produceProofPack(context.Background(), c.ops, evilValue, "/work/repo", artifact)

			requireCleanLine(t, err, c.want)
		})
	}
}

// --- crew_run_store.go ---

// The Postgres store's errors, reached without a database: the pool connects
// lazily and a cancelled context fails each call before it dials. The decode
// error in Get needs a stored row and is in
// error_quoting_agent_boxrun_integration_test.go.
func TestPostgresCrewRunStore_ErrorsQuoteTheRunID(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s := &PostgresCrewRunStore{pool: pool}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// protojson refuses a string that is not UTF-8.
	requireCleanLine(t, s.Put(ctx, &pb.CrewRun{Id: evilValue, Error: "\xff"}), "marshal crew run")
	requireCleanLine(t, s.Put(ctx, &pb.CrewRun{Id: evilValue}), "put crew run")
	_, _, err = s.Get(ctx, evilValue)
	requireCleanLine(t, err, "get crew run")
	requireCleanLine(t, s.DeleteSkillRun(ctx, evilValue), "delete skill run")
}

// --- crew_server.go ---

func TestServeMember_QuotesTheBoxName(t *testing.T) {
	s := &CrewServer{agents: serveServer(&serveBox{launchExit: 3})}

	err := s.serveMember(context.Background(), &pb.AgentSkill{Id: evilValue}, evilValue, runlease.Lease{}, agentengine.Resolved{}, nil)

	requireCleanLine(t, err, "did not start serving")
}

func TestDriveCrew_QuotesTheArtifactError(t *testing.T) {
	send := func(context.Context, *pb.SendAgentTaskRequest) (*pb.SendAgentTaskResponse, error) {
		return &pb.SendAgentTaskResponse{Artifact: &pb.AgentArtifact{
			State: pb.AgentTaskState_AGENT_TASK_STATE_FAILED, Error: evilValue,
		}}, nil
	}
	crew := &pb.Crew{Id: "c", Topology: pb.CrewTopology_CREW_TOPOLOGY_PIPELINE, SkillIds: []string{"a", "b"}}

	_, err := driveCrew(context.Background(), crew, "trace", "x", send)

	requireCleanLine(t, err, "failed")
}

func TestValidateCrewTopology_QuotesTheSkillIDs(t *testing.T) {
	get := func(id string) (*pb.AgentSkill, bool) { return &pb.AgentSkill{Id: id}, true }
	pipeline := pb.CrewTopology_CREW_TOPOLOGY_PIPELINE

	t.Run("missing edge", func(t *testing.T) {
		err := validateCrewTopology(&pb.Crew{Id: "c", Topology: pipeline, SkillIds: []string{evilValue, evilValue + "2"}}, get)

		requireCleanLine(t, err, "topology requires edge")
	})
	t.Run("producer shares the coder's box", func(t *testing.T) {
		err := validateCrewTopology(&pb.Crew{Id: "c", Topology: pipeline, SkillIds: []string{evilValue, evilValue},
			Roles: []pb.CrewRole{pb.CrewRole_CREW_ROLE_CODER, pb.CrewRole_CREW_ROLE_PACK_PRODUCER}}, get)

		requireCleanLine(t, err, "same box")
	})
}

// --- notify_server.go ---

func TestRemoveTokenSecret_QuotesTheSecretName(t *testing.T) {
	s := &NotifyServer{secrets: &fakeNotifySecrets{failDelete: 1}}

	err := s.removeTokenSecret(context.Background(), "alice", evilValue)

	requireCleanLine(t, err, "delete ")
}

// --- process_kill.go ---

func TestHostProcessKiller_ErrorsQuoteTheBoxName(t *testing.T) {
	const initPID, pid = 100, 4242
	payload := "/lxc.payload.box-a/init.scope"
	running := func(string) (int64, error) { return initPID, nil }

	for _, c := range []struct {
		name    string
		want    string
		initPID func(string) (int64, error)
		cgroups map[int]string
	}{
		{"init pid unreadable", "read init pid of", func(string) (int64, error) { return 0, errors.New("incus unavailable") }, nil},
		{"not running", "is not running", func(string) (int64, error) { return 0, nil }, nil},
		{"no init cgroup", "resolve cgroup of", running, nil},
		{"unsupported runtime", "init cgroup", running, map[int]string{initPID: "/system.slice/other.service"}},
		{"pid in another cgroup", "in ", running, map[int]string{initPID: payload, pid: "/system.slice/ssh.service"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var killed []int
			k := &hostProcessKiller{
				procRoot: fakeProc(t, c.cgroups),
				initPID:  c.initPID,
				open:     func(p int) (pidHandle, error) { return fakePIDHandle{killed: &killed, pid: p}, nil },
			}

			err := k.KillInContainer(evilValue, pid, fakeStart(pid))

			requireCleanLine(t, err, c.want)
		})
	}
}

// --- process_responder.go ---

type unreadableActuator struct{ *fakeActuator }

func (unreadableActuator) InstanceID(string) (string, error) {
	return "", errors.New("incus unavailable")
}

func TestBoxGone_QuotesTheBoxName(t *testing.T) {
	r := &ProcessResponder{act: unreadableActuator{newFakeActuator()}}

	_, err := r.boxGone(&threatdetect.SecurityAction{Container: evilValue})

	requireCleanLine(t, err, "read instance")
}

func TestProcessResponderRelease_QuotesTheBoxName(t *testing.T) {
	for _, c := range []struct {
		name  string
		want  string
		after func(a *fakeActuator)
	}{
		{"undo fails", "release ", func(a *fakeActuator) { a.fail = errors.New("incus unavailable") }},
		{"box is gone", "earlier box with this name", func(a *fakeActuator) { a.missing[evilValue] = true }},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx := newResponderFixture(t, false)
			fx.setDefault(t, pb.ProcessAction_PROCESS_ACTION_FREEZE, "", 0)
			fx.fire(t, evilValue, ruleMiningBehavior, pb.ThreatSeverity_THREAT_SEVERITY_HIGH)
			c.after(fx.act)

			_, _, err := fx.r.Release(context.Background(), evilValue)

			requireCleanLine(t, err, c.want)
		})
	}
}

// --- recipe_server.go ---

func TestExposePassthroughPort_QuotesTheClaimingBox(t *testing.T) {
	srv, store := newExposePortsTestServer("10.0.3.5")
	if err := store.Save(context.Background(), &network.PassthroughRecord{
		ExternalPort: 4566, TargetIP: "10.0.3.9", TargetPort: 4566,
		Protocol: "tcp", ContainerName: evilValue, Active: true,
	}); err != nil {
		t.Fatal(err)
	}

	_, err := srv.exposePassthroughPort(adminCtx(), &pb.Recipe{},
		&incus.ContainerInfo{Name: "alice-container", IPAddress: "10.0.3.5"},
		&pb.RecipePort{ContainerPort: 4566, Protocol: pb.RouteProtocol_ROUTE_PROTOCOL_TCP})

	requireCleanLine(t, err, "already claimed by")
}
