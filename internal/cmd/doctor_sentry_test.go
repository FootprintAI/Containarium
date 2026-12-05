//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestSentryDoctor_EnabledWithoutObject(t *testing.T) {
	var buf bytes.Buffer
	printSentryDoctor(&buf, sentryDoctorInput{SentryEnabled: true})
	out := buf.String()
	for _, want := range []string{"!", "CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT is not", "CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT=embedded"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestSentryDoctor_WatcherUnavailable(t *testing.T) {
	p := sentryDoctorProblems(sentryDoctorInput{
		SentryEnabled: true, BPFObject: "embedded",
		Status: &sentryStatusEnvelope{State: "SENTRY_STATE_OK", ExecTelemetry: "ok",
			FileOpenTelemetry: "unavailable (netbpf: openwatch: load)"},
	})
	if len(p) != 1 || !strings.Contains(p[0], "file-open-telemetry unavailable") || !strings.Contains(p[0], "=embedded") {
		t.Fatalf("problems = %q", p)
	}
}

func TestSentryDoctor_QuietCases(t *testing.T) {
	if p := sentryDoctorProblems(sentryDoctorInput{SentryEnabled: false}); len(p) != 0 {
		t.Errorf("disabled sentry produced problems: %q", p)
	}
	var buf bytes.Buffer
	printSentryDoctor(&buf, sentryDoctorInput{SentryEnabled: false})
	if buf.Len() != 0 {
		t.Errorf("disabled sentry printed %q", buf.String())
	}
	p := sentryDoctorProblems(sentryDoctorInput{SentryEnabled: true, BPFObject: "embedded",
		Status: &sentryStatusEnvelope{State: "SENTRY_STATE_OK", ExecTelemetry: "ok", FileOpenTelemetry: "ok", CPUSampler: "standalone (30s)"}})
	if len(p) != 0 {
		t.Errorf("healthy sentry produced problems: %q", p)
	}
}

// A binary that bundles the eBPF objects implies them for an armed sentry, so
// an unset setting is not a problem there (#3940).
func TestSentryDoctor_UnsetObjectFineWhenBundled(t *testing.T) {
	if p := sentryDoctorProblems(sentryDoctorInput{SentryEnabled: true, BundlesObject: true}); len(p) != 0 {
		t.Fatalf("bundled binary, unset object: problems = %q", p)
	}
	if p := sentryDoctorProblems(sentryDoctorInput{SentryEnabled: true, BundlesObject: false}); len(p) != 1 {
		t.Fatalf("unbundled binary, unset object: problems = %q", p)
	}
}
