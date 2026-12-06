//go:build !containarium_client

package server

import (
	"log"
	"sync"
)

// integrityFailureLogger de-duplicates the heartbeat's "cannot measure" line
// (#3970): a measurement that fails for the same reason on every heartbeat is
// logged once, loudly; a changed reason is logged again; the first success
// after a failure is announced once.
type integrityFailureLogger struct {
	mu      sync.Mutex
	lastErr string
}

func (l *integrityFailureLogger) failed(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err.Error() == l.lastErr {
		return
	}
	l.lastErr = err.Error()
	log.Printf("[integrity] cannot measure: %v (logged once; repeats of this reason are suppressed until it changes or recovers)", err)
}

func (l *integrityFailureLogger) succeeded() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastErr == "" {
		return
	}
	l.lastErr = ""
	log.Printf("[integrity] self-measurement recovered")
}
