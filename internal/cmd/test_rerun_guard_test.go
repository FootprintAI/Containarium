package cmd

import (
	"fmt"
	"os"
	"strings"
)

// stopRerunsAndFlushers keeps the suite from starting copies of itself
// (#4291). Code under test can run os.Executable() with a CLI subcommand, and
// under `go test` that is this binary, which would ignore the arguments and
// run every test again. So the hook's flusher is not started at all, and any
// other run as a CLI exits before a test runs.
func stopRerunsAndFlushers() {
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		fmt.Fprintf(os.Stderr, "test binary re-run as a CLI (%q); not running the tests\n", os.Args[1:])
		os.Exit(2)
	}
	startFlusher = func(string) {}
}
