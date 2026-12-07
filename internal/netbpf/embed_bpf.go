//go:build embed_bpf

package netbpf

import _ "embed"

// bpfObject is the compiled netpolicy BPF object, baked into the binary at build
// time. It is populated only when building with `-tags embed_bpf`, which the
// release pipeline enables after `make build-bpf` has compiled the object into
// internal/netbpf/netpolicy.bpf.o (the file is gitignored — built, never
// committed). A normal `go build` (no tag) compiles embed_stub.go instead, so
// developers don't need a BPF toolchain.
//
//go:embed netpolicy.bpf.o
var bpfObject []byte

// execObject is the compiled execwatch BPF object (#2637): the second object
// `make build-bpf` produces, embedded under the same tag. Kept separate from
// bpfObject so a verifier rejection or missing BTF for the exec program
// cannot take the network-policy program down with it.
//
//go:embed execwatch.bpf.o
var execObject []byte

// openObject is the compiled openwatch BPF object (#3906): the third object
// `make build-bpf` produces, embedded under the same tag and kept separate so a
// missing symbol or verifier rejection for it cannot take the other two down.
//
//go:embed openwatch.bpf.o
var openObject []byte

// filePolicyObject is the compiled fmod_ret file-policy object (#4013): the
// fourth object, embedded under the same tag and kept separate so a verifier
// rejection or missing BTF for it cannot take the others down.
//
//go:embed fmodret.bpf.o
var filePolicyObject []byte

// EmbeddedFilePolicyObject returns the fmod_ret file-policy object compiled
// into this binary, or nil if this build did not embed one.
func EmbeddedFilePolicyObject() []byte { return filePolicyObject }

// EmbeddedObject returns the BPF object compiled into this binary, or nil if
// this build did not embed one.
func EmbeddedObject() []byte { return bpfObject }

// EmbeddedExecObject returns the execwatch BPF object compiled into this
// binary, or nil if this build did not embed one.
func EmbeddedExecObject() []byte { return execObject }

// EmbeddedOpenObject returns the openwatch BPF object compiled into this
// binary, or nil if this build did not embed one.
func EmbeddedOpenObject() []byte { return openObject }
