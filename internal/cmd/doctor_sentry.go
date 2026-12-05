//go:build !windows && !containarium_client

package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/footprintai/containarium/internal/netbpf"
)

// sentryDoctorInput is what the sentry check reads: this shell's environment
// (the daemon reads the same variables) and, when an admin token let doctor ask
// the running daemon, its sentry status.
type sentryDoctorInput struct {
	SentryEnabled bool   // CONTAINARIUM_THREAT_SENTRY is truthy
	BPFObject     string // CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT, raw
	BundlesObject bool   // this binary embeds the eBPF objects, so an unset setting is implied
	Status        *sentryStatusEnvelope
}

// sentryDoctorFixHint is the remedy every eBPF-object finding names.
const sentryDoctorFixHint = "Set CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT=embedded on the daemon (release binaries bundle the objects) or to a netpolicy.bpf.o path, and restart it."

// sentryDoctorProblems returns one line per way an enabled sentry is not
// running; empty when the sentry is off or every watcher is up. The sentry
// being enabled with no eBPF object is the silent misconfiguration #3940 hit:
// nothing starts and nothing says so.
func sentryDoctorProblems(in sentryDoctorInput) []string {
	if !in.SentryEnabled {
		return nil
	}
	var out []string
	if strings.TrimSpace(in.BPFObject) == "" && !in.BundlesObject {
		out = append(out, "CONTAINARIUM_THREAT_SENTRY is set but CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT is not and this binary bundles no eBPF object, so none is loaded and the sentry, exec telemetry and file-open telemetry cannot run. "+sentryDoctorFixHint)
	}
	if st := in.Status; st != nil {
		if s := strings.TrimPrefix(st.State, "SENTRY_STATE_"); s == "UNAVAILABLE" {
			out = append(out, "daemon reports the sentry UNAVAILABLE: "+st.Reason)
		}
		for _, w := range []struct{ name, status string }{
			{"exec-telemetry", st.ExecTelemetry},
			{"file-open-telemetry", st.FileOpenTelemetry},
			{"cpu-sampler", st.CPUSampler},
		} {
			if strings.HasPrefix(w.status, "unavailable") {
				out = append(out, fmt.Sprintf("daemon reports %s %s. %s", w.name, w.status, sentryDoctorFixHint))
			}
		}
	}
	return out
}

// printSentryDoctor renders the sentry section. Advisory like its siblings: it
// never changes the exit code, because doctor sees this shell's environment,
// not necessarily the daemon's. Silent when the sentry is not enabled.
func printSentryDoctor(w io.Writer, in sentryDoctorInput) {
	if !in.SentryEnabled {
		return
	}
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Threat-detection sentry (advisory — does not affect the exit code):")
	problems := sentryDoctorProblems(in)
	if len(problems) == 0 {
		_, _ = fmt.Fprintln(w, "  ✓ sentry enabled and no watcher reported unavailable")
		return
	}
	for _, p := range problems {
		_, _ = fmt.Fprintf(w, "  ! %s\n", p)
	}
	_, _ = fmt.Fprintln(w, "    (Read from this shell's environment; run doctor under the daemon's unit to see its settings.)")
}

// printDoctorSentryAdvisory gathers the input the way the daemon would see it
// and prints the section. The live status is best-effort: it needs an admin
// token, and without one the environment check still runs.
func printDoctorSentryAdvisory(w io.Writer, daemonURL string) {
	in := sentryDoctorInput{
		SentryEnabled: envTruthyDoctor(os.Getenv("CONTAINARIUM_THREAT_SENTRY")),
		BPFObject:     os.Getenv("CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT"),
		BundlesObject: len(netbpf.EmbeddedObject()) > 0,
	}
	if in.SentryEnabled && authToken != "" {
		var st sentryStatusEnvelope
		if err := getJSON(strings.TrimSuffix(daemonURL, "/")+"/v1/security/sentry/status", &st); err == nil {
			in.Status = &st
		}
	}
	printSentryDoctor(w, in)
}

func envTruthyDoctor(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
