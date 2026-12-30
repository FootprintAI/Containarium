// A bad release for scripts/ci/upgrade-watchdog-systemd.sh. It passes the
// checks before the swap and runs the watchdog, but its daemon does not work.
// Compiled, because the watchdog looks at the executable of the service's main
// process, and that of a script is its interpreter.
package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

var (
	// mode is set at build time (-ldflags "-X main.mode=..."):
	//   hangs    the daemon runs and never answers /health
	//   crashes  it exits at once and leaves a child that ignores SIGTERM, so
	//            systemd takes until the stop timeout to clear the service
	//   early    it answers /health while it is starting, as the real daemon
	//            does, and its startup fails after 20 s
	mode = "hangs"
	// working is the binary that does everything except the daemon.
	working = "/run/upgrade-watchdog-test-good"
)

func main() {
	arg := ""
	if len(os.Args) > 1 {
		arg = os.Args[1]
	}
	switch {
	case arg == "linger":
		signal.Ignore(syscall.SIGTERM)
		time.Sleep(time.Hour)
	case arg == "daemon" && mode == "crashes":
		if err := exec.Command("/proc/self/exe", "linger").Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		time.Sleep(200 * time.Millisecond) // until the child ignores SIGTERM
		os.Exit(1)
	case arg == "daemon" && mode == "early":
		go func() {
			fmt.Fprintln(os.Stderr, http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { // #nosec G114 -- test program
				fmt.Fprintln(w, `{"status":"degraded","reason":"waiting for postgres","starting":true}`)
			})))
		}()
		time.Sleep(20 * time.Second)
		os.Exit(1)
	case arg == "daemon":
		time.Sleep(time.Hour)
	default:
		fmt.Fprintln(os.Stderr, syscall.Exec(working, os.Args, os.Environ()))
		os.Exit(1)
	}
}
