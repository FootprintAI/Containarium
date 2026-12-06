package threatdetect

import (
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// sensitiveFileOpenQuiet is how long a repeat of the same open (same box, file,
// program and access mode) stays unreported after the first, so a program
// looping on a key cannot turn each open into a finding-store write.
const sensitiveFileOpenQuiet = 5 * time.Minute

// sensitiveFileOpenMaxSeen bounds the suppression table. When it is full of
// unexpired entries it is cleared, which at worst reports a few opens again.
const sensitiveFileOpenMaxSeen = 1024

// sensitiveFileOpenBaseline is, for each sensitive file the kernel program
// watches by default (netbpf.DefaultSensitiveNames, keyed "<parent>/<name>"),
// the task names of the programs that normally open it. A trailing "*" is a
// prefix match (a task name is cut at 15 bytes, so a long helper name such as
// docker-credential-* arrives truncated). An opener that is not listed raises a
// finding; an allowlist is per file, so a tool expected on one file is not
// excused on another. A name with no entry here has an empty list, so every
// opener of it is reported: the kernel only emits sensitive names, and "nobody
// is expected" is the safe reading.
//
// This is a built-in list with no operator additions yet (the same state as the
// abuse-tool baseline). TestSensitiveFileOpenRule_EveryDefaultNameHasABaseline
// fails when a default name is added without an entry.
var sensitiveFileOpenBaseline = map[string][]string{
	".ssh/id_rsa":     sshClients,
	".ssh/id_ed25519": sshClients,
	".ssh/id_ecdsa":   sshClients,
	".ssh/authorized_keys": {
		"sshd", "sshd-session", "ssh-copy-id", "ssh-import-id", "cloud-init",
	},
	".aws/credentials": {
		"aws", "terraform", "tofu", "terragrunt", "packer", "eksctl",
	},
	".docker/config.json": {
		"docker", "dockerd", "docker-compose", "docker-buildx", "docker-credent*",
		"podman", "buildah", "skopeo", "crane", "buildkitd",
	},
	".kube/config": {
		"kubectl", "helm", "k9s", "kubectx", "kubens", "kubeadm", "minikube", "kind",
		"k3s", "skaffold", "flux", "argocd", "stern", "tilt", "kustomize", "oc",
	},
	".gnupg/secring.gpg": {
		"gpg", "gpg2", "gpg-agent", "gpgconf", "gpgsm", "gpgv", "gpg-connect-age",
	},
	"etc/shadow": {
		"sshd", "sshd-session", "login", "su", "sudo", "sudo-rs", "passwd", "chpasswd",
		"chage", "useradd", "usermod", "userdel", "adduser", "deluser", "newusers",
		"vipw", "vigr", "pwck", "pwconv", "pwunconv", "unix_chkpwd", "unix_update",
		"cron", "crond", "agetty", "systemd", "systemd-user*",
	},
}

// sshClients are the programs that read a private key under ~/.ssh.
var sshClients = []string{
	"ssh", "ssh-add", "ssh-agent", "ssh-keygen", "scp", "sftp", "git", "rsync", "sshd", "autossh",
}

// SensitiveFileOpenRule implements Rule and FileOpenConsumer for
// THREAT_RULE_ID_SENSITIVE_FILE_OPEN (#3914): a process in a tenant container
// opened a well-known credential or key file and its task name is not one of
// the programs that normally do. MEDIUM and record-only (never on the process
// responder's list): a script that reads a credentials file is often
// legitimate, so a hit is a prompt to look, not a verdict.
//
// What it does not catch, by construction: the match is by the opener's task
// name, which a process can set for itself, so a program that renames itself to
// an allowed name is not reported; and the kernel side matches by file NAME, so
// a hardlink, a rename or a descriptor opened before the box started evades it.
// It is detection of casual access, not a control.
//
// Findings are persisted; the raw events are not (the live stream is
// StreamFileOpenEvents). Safe for concurrent use.
type SensitiveFileOpenRule struct {
	mu   sync.Mutex
	seen map[sensitiveFileOpenKey]time.Time
}

type sensitiveFileOpenKey struct {
	container, parent, name, comm, access string
}

// NewSensitiveFileOpenRule builds the rule with the built-in baseline.
func NewSensitiveFileOpenRule() *SensitiveFileOpenRule {
	return &SensitiveFileOpenRule{seen: map[sensitiveFileOpenKey]time.Time{}}
}

func (r *SensitiveFileOpenRule) ID() pb.ThreatRuleId {
	return pb.ThreatRuleId_THREAT_RULE_ID_SENSITIVE_FILE_OPEN
}

// OnFlows, OnDeny and Sweep: this rule judges file opens only.
func (r *SensitiveFileOpenRule) OnFlows(RuleContext, []netbpf.FlowRecord) []RawFinding { return nil }
func (r *SensitiveFileOpenRule) OnDeny(RuleContext, netbpf.DenyEvent) []RawFinding     { return nil }
func (r *SensitiveFileOpenRule) Sweep(RuleContext, time.Time) []RawFinding             { return nil }

// expected reports whether comm is one of the programs that normally open the
// file.
func sensitiveFileOpenExpected(parent, name, comm string) bool {
	for _, p := range sensitiveFileOpenBaseline[parent+"/"+name] {
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(comm, prefix) {
				return true
			}
		} else if comm == p {
			return true
		}
	}
	return false
}

// OnFileOpen judges one open. An expected opener is quiet; an unexpected one is
// reported unless the same open was reported inside the quiet window.
func (r *SensitiveFileOpenRule) OnFileOpen(_ RuleContext, ev FileOpenEvent) []RawFinding {
	if sensitiveFileOpenExpected(ev.Parent, ev.Name, ev.Comm) {
		return nil
	}
	// comm is the opening process's own choice and the file names come from the
	// kernel record: neither may carry a control byte, a non-ASCII rune or the
	// subject's separator into a finding.
	comm, name, parent := printableASCII(ev.Comm), printableASCII(ev.Name), printableASCII(ev.Parent)
	if !r.firstInWindow(sensitiveFileOpenKey{ev.Container, parent, name, comm, ev.Access}, ev.At) {
		return nil
	}
	return []RawFinding{{
		Rule:      pb.ThreatRuleId_THREAT_RULE_ID_SENSITIVE_FILE_OPEN,
		Severity:  pb.ThreatSeverity_THREAT_SEVERITY_MEDIUM,
		TenantID:  ev.TenantID,
		Container: ev.Container,
		Subject:   "container:" + ev.Container + ":" + parent + "/" + name + ":" + comm,
		Evidence: Evidence{FileOpens: []FileOpenEvidence{{
			PID: ev.PID, UID: ev.UID, Comm: comm, Name: name, Parent: parent, Access: ev.Access,
		}}},
	}}
}

// firstInWindow records the open and reports whether it is the first of its
// kind inside the quiet window.
func (r *SensitiveFileOpenRule) firstInWindow(k sensitiveFileOpenKey, at time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if last, ok := r.seen[k]; ok && at.Sub(last) < sensitiveFileOpenQuiet {
		return false
	}
	if len(r.seen) >= sensitiveFileOpenMaxSeen {
		for old, t := range r.seen {
			if at.Sub(t) >= sensitiveFileOpenQuiet {
				delete(r.seen, old)
			}
		}
		if len(r.seen) >= sensitiveFileOpenMaxSeen {
			clear(r.seen)
		}
	}
	r.seen[k] = at
	return true
}

// seenLen is the suppression table's size, for the bound test.
func (r *SensitiveFileOpenRule) seenLen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.seen)
}

// printableASCII keeps the printable ASCII of s and turns everything else, and
// the ':' that separates a subject's parts, into '?'.
func printableASCII(s string) string {
	return strings.Map(func(c rune) rune {
		if c < 0x20 || c > 0x7e || c == ':' {
			return '?'
		}
		return c
	}, s)
}
