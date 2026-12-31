package server

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// daemonHealthURL is where a daemon with these settings serves /health, "" if
// it does not. The gateway listens on every address (--address is only for
// gRPC) and answers plain HTTP also where the port serves TLS to peers, so
// localhost always reaches it.
func daemonHealthURL(enableREST bool, httpPort int) string {
	if !enableREST || httpPort <= 0 {
		return ""
	}
	return localHealthURL(httpPort)
}

func localHealthURL(port int) string {
	return fmt.Sprintf("http://localhost:%d/health", port)
}

// getDaemonHealth asks healthURL, and if that is not the daemon with this main
// process, the ports it listens on. It returns the URL that answered.
//
// The daemon started by the upgrade can serve another port than the one it
// replaces (#4768): its unit was edited since, or the port comes from the saved
// config, and this start serves the default one until it has read that, or for
// good if it cannot. What the process really listens on covers all of these.
//
// It also tells an answer of the daemon from one of another program that holds
// the port. Where the process is not known (pid 0) or its ports cannot be read,
// healthURL alone decides.
func getDaemonHealth(client *http.Client, healthURL string, pid int) (watchdogHealth, string) {
	health := getWatchdogHealth(client, healthURL)
	ports, known := listeningPorts("/proc", pid)
	if !known {
		return health, healthURL
	}
	if !listensAt(ports, healthURL) {
		health = watchdogHealth{}
	}
	if health.ok {
		return health, healthURL
	}
	type answer struct {
		watchdogHealth
		url string
	}
	answers := make(chan answer, len(ports))
	for _, port := range ports {
		go func() {
			u := localHealthURL(port)
			answers <- answer{getWatchdogHealth(client, u), u}
		}()
	}
	for range ports {
		// The daemon has other listeners. Only its /health gives a version.
		if a := <-answers; a.ok && a.version != "" {
			return a.watchdogHealth, a.url
		}
	}
	return health, healthURL
}

func listensAt(ports []int, rawURL string) bool {
	port, err := strconv.Atoi(portOf(rawURL))
	return err == nil && slices.Contains(ports, port)
}

// listeningPorts returns the TCP ports that process pid listens on, and false
// if that cannot be read. proc is /proc, except in tests.
func listeningPorts(proc string, pid int) ([]int, bool) {
	if pid == 0 {
		return nil, false
	}
	dir := filepath.Join(proc, strconv.Itoa(pid))
	fds, err := os.ReadDir(filepath.Join(dir, "fd"))
	if err != nil {
		return nil, false
	}
	own := map[string]bool{}
	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
		if err != nil && !os.IsNotExist(err) { // closed since is fine
			return nil, false
		}
		if inode, ok := strings.CutPrefix(target, "socket:["); ok {
			own[strings.TrimSuffix(inode, "]")] = true
		}
	}
	var ports []int
	for _, table := range []string{"tcp", "tcp6"} {
		raw, err := os.ReadFile(filepath.Join(dir, "net", table))  // #nosec G304 -- fixed names below /proc
		if err != nil && (table == "tcp" || !os.IsNotExist(err)) { // no tcp6 without IPv6
			return nil, false
		}
		for _, line := range strings.Split(string(raw), "\n") {
			// sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" || !own[f[9]] { // 0A is LISTEN
				continue
			}
			_, hexPort, _ := strings.Cut(f[1], ":")
			if port, err := strconv.ParseUint(hexPort, 16, 16); err == nil && !slices.Contains(ports, int(port)) {
				ports = append(ports, int(port))
			}
		}
	}
	return ports, true
}

// restSwitchedOff reports whether process pid was started with --rest=false.
// It then serves no /health, and the lack of an answer says nothing about it.
func restSwitchedOff(proc string, pid int) bool {
	raw, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "cmdline")) // #nosec G304 -- fixed name below /proc
	if err != nil {
		return false
	}
	off := false
	for _, arg := range strings.Split(string(raw), "\x00") {
		if arg == "--rest" {
			off = false
		} else if v, ok := strings.CutPrefix(arg, "--rest="); ok {
			on, err := strconv.ParseBool(v)
			off = err == nil && !on
		}
	}
	return off
}

// replacedDaemonPID is the daemon that started this watchdog, 0 if the parent
// process is something else. A var so tests can stand in for it.
var replacedDaemonPID = func(binaryPath string) int {
	pid := os.Getppid()
	if !sameFile("/proc/"+strconv.Itoa(pid)+"/exe", binaryPath+".old") {
		return 0
	}
	return pid
}

// runningHealthURL returns healthURL if the daemon being replaced answers
// there, and otherwise where it does: a daemon from before #4768 always passes
// port 8080, which another program may hold.
func runningHealthURL(binaryPath, healthURL string) (string, error) {
	err := watchdogBaseline(healthURL)
	pid := replacedDaemonPID(binaryPath)
	ports, known := listeningPorts("/proc", pid)
	if !known {
		return healthURL, err
	}
	if !listensAt(ports, healthURL) {
		err = fmt.Errorf("process %d, the daemon, does not listen on that port", pid)
	}
	if err == nil {
		return healthURL, nil
	}
	client := &http.Client{Timeout: watchdogBaselineTimeout}
	if health, found := getDaemonHealth(client, healthURL, pid); health.ok {
		log.Printf("[upgrade-watchdog] the daemon serves /health on port %s, not at %s", portOf(found), healthURL)
		return found, nil
	}
	return healthURL, err
}

func portOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Port()
}
