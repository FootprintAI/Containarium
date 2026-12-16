.PHONY: help proto build build-bpf build-macos11 clean clean-ui clean-all install install-client test lint fmt run-local web-ui swagger-ui build-mcp build-mcp-linux install-mcp build-agent-box build-agent-box-linux build-agent-box-all install-agent-box build-agent-runtime bundle-agent-runtime bundle-sdlc-skills build-release sidecar-build-otel bundle-download-deps build-bundle build-bundle-all build-model-gateway build-model-gateway-linux

.PHONY: proto-lint proto-breaking docs-gates

# Variables
# BINARY_NAME is the containarium CLIENT (cmd/containarium, always built with
# -tags containarium_client — see build/build-fast). DAEMON_BINARY_NAME is
# the full superset build (cmd/containariumd, today's binary unchanged).
# Release artifacts (build-all/build-release) ship each under its own name
# since Rollout Phase 2 (#1784); build-linux builds the same daemon but under
# $(DAEMON_BINARY_NAME)-linux-amd64 (#2094 — it used to reuse the
# $(BINARY_NAME)-linux-amd64 name, which build-all/build-release now fill
# with the client build) for scripts/deploy-binary.sh — see
# docs/architecture/cli-client-server-split.md, #1773.
BINARY_NAME=containarium
DAEMON_BINARY_NAME=containariumd
MCP_BINARY_NAME=mcp-server
AGENTBOX_BINARY_NAME=agent-box
GATEWAY_BINARY_NAME=model-gateway
GIT_COMMIT?=$(shell git rev-parse HEAD 2>/dev/null || echo "unknown")
BUILD_TIME?=$(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
BUILD_DIR=bin
PROTO_DIR=proto
PKG_DIR=pkg/pb

# Go build flags
# Note: Version is statically defined in pkg/version/version.go (manually updated)
# You can override at build time with: make build VERSION=1.2.3
#
# #1732: a value that arrives via `make ... VAR=value` (or an inherited env
# var) is a recursively-expanded macro to Make, not inert data — a recipe
# that dereferences it with $(VAR) lets Make itself evaluate a $(shell ...)
# hidden inside it, and Make auto-exports every such variable into every
# recipe's shell environment even when that recipe never references it. The
# freeze below (guarded by $(origin ...) so the Makefile's own trusted
# defaults above are unaffected) captures the raw text once via $(value ...)
# so it can never be re-expanded, then every recipe reads it back through
# the shell's own ${VAR} (real environment, escaped past Make with $$) rather
# than Make's $(VAR) — parameter expansion never re-interprets its result as
# a further command, closing the shell-injection half of the class too.
$(foreach v,VERSION GIT_COMMIT BUILD_TIME BUF PROTO_AGAINST,$(if $(filter command\ line environment environment\ override,$(origin $v)),$(eval override $v := $$(value $v))))
export VERSION GIT_COMMIT BUILD_TIME BUF PROTO_AGAINST

LDFLAGS=-ldflags "-X github.com/footprintai/containarium/pkg/version.GitCommit=$${GIT_COMMIT} \
	-X github.com/footprintai/containarium/pkg/version.BuildTime=$${BUILD_TIME}"

# Allow optional version override
ifdef VERSION
	LDFLAGS=-ldflags "-X github.com/footprintai/containarium/pkg/version.Version=$${VERSION} \
		-X github.com/footprintai/containarium/pkg/version.GitCommit=$${GIT_COMMIT} \
		-X github.com/footprintai/containarium/pkg/version.BuildTime=$${BUILD_TIME}"
endif

GOFLAGS=-v

# eBPF network-policy object (#627 follow-up). `make build-bpf` compiles it into
# BPF_OBJ; it is gitignored — built in CI / on a backend, never committed. When
# the object is present, GO_TAGS auto-enables the `embed_bpf` build tag so the
# containarium binary bakes it in (internal/netbpf/embed_bpf.go). A normal dev
# build (no object, no clang) leaves GO_TAGS empty and uses the stub. Because
# $(wildcard) is evaluated at parse time, CI runs `make build-bpf` as a separate
# invocation before `make build-release`.
BPF_SRC := experimental/ebpf-phaseA/netpolicy.bpf.c
BPF_OBJ := internal/netbpf/netpolicy.bpf.o
# Second object (#2637): the exec-telemetry tracepoint program. Built by the
# same target and embedded under the same tag, but from vmlinux.h (CO-RE),
# which `build-bpf` generates from the build host's kernel BTF with bpftool —
# gitignored, never checked in (#2711 Q1). Override BPFTOOL / BTF_VMLINUX
# when the wrapper on PATH does not match the running kernel.
EXEC_BPF_SRC := experimental/ebpf-phaseA/execwatch.bpf.c
EXEC_BPF_OBJ := internal/netbpf/execwatch.bpf.o
# Third object (#3906): sensitive-file-open telemetry (fentry/security_file_open).
# Built by build-bpf, loaded from a path for now (not embedded yet).
OPEN_BPF_SRC := experimental/ebpf-phaseA/openwatch.bpf.c
OPEN_BPF_OBJ := internal/netbpf/openwatch.bpf.o
# Fourth object (#4013): the fmod_ret file policy (security_file_open and
# security_bprm_check). No vmlinux.h: it CO-RE-relocates its few kernel structs
# by name, so it builds from libbpf's headers alone.
FILEPOLICY_BPF_SRC := experimental/ebpf-fmodret/fmodret.bpf.c
FILEPOLICY_BPF_OBJ := internal/netbpf/fmodret.bpf.o
BPF_VMLINUX_H := internal/netbpf/vmlinux.h
BPFTOOL ?= bpftool
# libbpf's bpf_tracing.h picks its pt_regs accessors by this macro.
BPF_ARCH ?= $(if $(filter aarch64 arm64,$(shell uname -m)),arm64,x86)
BTF_VMLINUX ?= /sys/kernel/btf/vmlinux
GO_TAGS :=
# embed_bpf.go embeds ALL FOUR objects, so the tag is only usable when all exist.
ifneq ($(and $(wildcard $(BPF_OBJ)),$(wildcard $(EXEC_BPF_OBJ)),$(wildcard $(OPEN_BPF_OBJ)),$(wildcard $(FILEPOLICY_BPF_OBJ))),)
	GO_TAGS := -tags embed_bpf
endif

# Default target
help: ## Show this help message
	@echo "Containarium - SSH Jump Server + LXC Container Platform"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

proto: ## Generate Go code from protobuf definitions
	@echo "==> Generating protobuf code..."
	@./scripts/buf-command.sh generate
	@echo "==> Generating vendored externalgrpc stubs (#1415)..."
	@cd third_party/proto && ../../scripts/buf-command.sh generate
	@echo "==> Protobuf code generated successfully"

swagger-ui: ## Download and install Swagger UI static files
	@echo "==> Downloading Swagger UI..."
	@chmod +x scripts/download-swagger-ui.sh
	@./scripts/download-swagger-ui.sh

web-ui: ## Build Web UI static files for embedding
	@echo "==> Building Web UI..."
	@chmod +x scripts/build-webui.sh
	@./scripts/build-webui.sh

proto-lint: ## Lint protobuf definitions
	@echo "==> Linting protobuf definitions..."
	@./scripts/buf-command.sh lint

proto-breaking: ## Check for breaking changes in protobuf definitions
	@echo "==> Checking for breaking changes..."
	@./scripts/buf-command.sh breaking --against "$${PROTO_AGAINST:-.git#branch=main}"

build-bpf: ## Compile both eBPF objects for embedding (Linux; needs clang, kernel UAPI headers, bpftool + kernel BTF)
	@echo "==> Compiling eBPF object $(BPF_OBJ)..."
	@clang -O2 -g -target bpfel -mcpu=v3 \
		-I/usr/include/$(shell uname -m)-linux-gnu \
		-c $(BPF_SRC) -o $(BPF_OBJ)
	@echo "==> eBPF object built: $(BPF_OBJ) ($$(wc -c < $(BPF_OBJ)) bytes)."
	@echo "==> Generating $(BPF_VMLINUX_H) from kernel BTF (#2637)..."
	@command -v $(BPFTOOL) >/dev/null 2>&1 || { \
		echo "error: build-bpf: bpftool not found (looked for '$(BPFTOOL)')." >&2; \
		echo "       execwatch.bpf.c needs vmlinux.h generated from kernel BTF. Install bpftool" >&2; \
		echo "       (Ubuntu: apt-get install linux-tools-common linux-tools-\$$(uname -r)) or pass BPFTOOL=<path>." >&2; \
		exit 1; }
	@$(BPFTOOL) version >/dev/null 2>&1 || { \
		echo "error: build-bpf: '$(BPFTOOL)' is present but cannot run (an Ubuntu wrapper without linux-tools-\$$(uname -r)?)." >&2; \
		echo "       Install linux-tools-\$$(uname -r) or pass BPFTOOL=/usr/lib/linux-tools/<version>/bpftool." >&2; \
		exit 1; }
	@test -r $(BTF_VMLINUX) || { \
		echo "error: build-bpf: kernel BTF not found at $(BTF_VMLINUX)." >&2; \
		echo "       execwatch.bpf.c needs CONFIG_DEBUG_INFO_BTF; build on a BTF kernel or pass BTF_VMLINUX=<vmlinux-btf-file>." >&2; \
		exit 1; }
	@$(BPFTOOL) btf dump file $(BTF_VMLINUX) format c > $(BPF_VMLINUX_H).tmp && mv $(BPF_VMLINUX_H).tmp $(BPF_VMLINUX_H)
	@echo "==> Compiling eBPF object $(EXEC_BPF_OBJ)..."
	@clang -O2 -g -target bpfel \
		-I$(dir $(BPF_VMLINUX_H)) \
		-c $(EXEC_BPF_SRC) -o $(EXEC_BPF_OBJ)
	@echo "==> eBPF object built: $(EXEC_BPF_OBJ) ($$(wc -c < $(EXEC_BPF_OBJ)) bytes). Re-run make to pick up -tags embed_bpf."
	@echo "==> Compiling eBPF object $(OPEN_BPF_OBJ)..."
	@clang -O2 -g -target bpfel \
		-I$(dir $(BPF_VMLINUX_H)) \
		-c $(OPEN_BPF_SRC) -o $(OPEN_BPF_OBJ)
	@echo "==> eBPF object built: $(OPEN_BPF_OBJ) ($$(wc -c < $(OPEN_BPF_OBJ)) bytes)."
	@echo "==> Compiling eBPF object $(FILEPOLICY_BPF_OBJ)..."
	@clang -O2 -g -target bpf -D__TARGET_ARCH_$(BPF_ARCH) \
		-I/usr/include/$(shell uname -m)-linux-gnu \
		-c $(FILEPOLICY_BPF_SRC) -o $(FILEPOLICY_BPF_OBJ)
	@echo "==> eBPF object built: $(FILEPOLICY_BPF_OBJ) ($$(wc -c < $(FILEPOLICY_BPF_OBJ)) bytes)."

build: proto web-ui swagger-ui ## Build both containariumd (server, today's binary) and containarium (client) (includes Swagger UI)
	@echo "==> Building containariumd..."
	@mkdir -p $(BUILD_DIR)
	@CGO_ENABLED=0 go build $(GOFLAGS) $(GO_TAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(DAEMON_BINARY_NAME) cmd/containariumd/main.go
	@echo "==> Binary built: $(BUILD_DIR)/$(DAEMON_BINARY_NAME)"
	@echo "==> Building containarium (client)..."
	@CGO_ENABLED=0 go build $(GOFLAGS) -tags containarium_client $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) cmd/containarium/main.go
	@echo "==> Binary built: $(BUILD_DIR)/$(BINARY_NAME)"

build-fast: proto ## Build both containariumd and containarium (skip Swagger UI download, uses CDN)
	@echo "==> Building containariumd (fast mode - CDN fallback)..."
	@mkdir -p $(BUILD_DIR)
	@CGO_ENABLED=0 go build $(GOFLAGS) $(GO_TAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(DAEMON_BINARY_NAME) cmd/containariumd/main.go
	@echo "==> Binary built: $(BUILD_DIR)/$(DAEMON_BINARY_NAME)"
	@echo "==> Building containarium (client, fast mode)..."
	@CGO_ENABLED=0 go build $(GOFLAGS) -tags containarium_client $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) cmd/containarium/main.go
	@echo "==> Binary built: $(BUILD_DIR)/$(BINARY_NAME)"

build-linux: proto web-ui swagger-ui ## Build for Linux (for deployment to GCE, includes Swagger UI)
	@echo "==> Building containariumd for Linux..."
	@mkdir -p $(BUILD_DIR)
	@CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) $(GO_TAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(DAEMON_BINARY_NAME)-linux-amd64 cmd/containariumd/main.go
	@echo "==> Binary built: $(BUILD_DIR)/$(DAEMON_BINARY_NAME)-linux-amd64"

# The seven binaries below are independent of each other, and with a warm
# build cache each `go build` is mostly its link step, which uses one core.
# Run one after another they were the longest part of this target (~85s of
# the release build, most of the PR-time release-artifact gate), so the
# recipe starts them together and waits for all of them. Any failure fails
# the target. BUILD_ALL_SERIAL=1 restores one-at-a-time builds, for a machine
# short on memory or to read one build's errors without the others'.
#
# containariumd-*: the server build (cmd/containariumd, $(GO_TAGS) so the
# eBPF object is embedded when present). What hosts install and the
# fleet's self-update chain fetches by name (#1779's releaseBinaryName).
# The daemon never ships for windows. CGO_ENABLED=0, so it is static like
# the client (#3823): the daemon pins its own executable into a box as the
# guardrail hook binary and refuses a dynamically linked one, and a native
# linux build would otherwise link glibc dynamically.
#
# containarium-*: the CLIENT build (#1784, design doc Rollout Phase 2) —
# cmd/containarium with a fixed -tags containarium_client (never
# $(GO_TAGS): repeated -tags flags don't merge, and the eBPF object is
# daemon-side) and CGO_ENABLED=0, so every platform is static. Replaces
# Phase 1's byte-identical mirror of the daemon build (#1782). Windows
# gets the same client build: the client inherits none of the server
# commands' !windows exclusions.
build-all: proto web-ui swagger-ui ## Build for all platforms (includes Swagger UI)
	@echo "==> Building for all platforms..."
	@mkdir -p $(BUILD_DIR)
	@set -e; pids=""; \
	start() { \
	  if [ -n "$${BUILD_ALL_SERIAL:-}" ]; then "$$@"; else "$$@" & pids="$$pids $$!"; fi; \
	}; \
	start env CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GO_TAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(DAEMON_BINARY_NAME)-linux-amd64 cmd/containariumd/main.go; \
	start env CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(GO_TAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(DAEMON_BINARY_NAME)-darwin-amd64 cmd/containariumd/main.go; \
	start env CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(GO_TAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(DAEMON_BINARY_NAME)-darwin-arm64 cmd/containariumd/main.go; \
	start env CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags containarium_client $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 cmd/containarium/main.go; \
	start env CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -tags containarium_client $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 cmd/containarium/main.go; \
	start env CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -tags containarium_client $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 cmd/containarium/main.go; \
	start env CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags containarium_client $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-windows-amd64.exe cmd/containarium/main.go; \
	failed=0; for pid in $$pids; do wait "$$pid" || failed=1; done; \
	if [ "$$failed" -ne 0 ]; then echo "==> build-all: at least one binary failed to build (see above)" >&2; exit 1; fi
	@echo "==> Binaries built in $(BUILD_DIR)/"

# NOTE: mcp-server is a pure-Go REST/gRPC client and is dropped into arbitrary
# containers (e.g. LibreChat's Alpine/musl image as a stdio MCP). A native
# linux/amd64 build leaves CGO enabled → a glibc-dynamic binary that fails with
# "exec: No such file or directory" on musl (no /lib64/ld-linux-x86-64.so.2).
# Force CGO_ENABLED=0 so the binary is fully static and runs on any libc.
build-mcp: ## Build the MCP server binary
	@echo "==> Building MCP server..."
	@mkdir -p $(BUILD_DIR)
	@CGO_ENABLED=0 go build $(GOFLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(MCP_BINARY_NAME) cmd/mcp-server/main.go
	@echo "==> MCP server built: $(BUILD_DIR)/$(MCP_BINARY_NAME)"

build-mcp-linux: ## Build MCP server for Linux (for deployment)
	@echo "==> Building MCP server for Linux..."
	@mkdir -p $(BUILD_DIR)
	@CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(MCP_BINARY_NAME)-linux-amd64 cmd/mcp-server/main.go
	@echo "==> MCP server built: $(BUILD_DIR)/$(MCP_BINARY_NAME)-linux-amd64"

build-mcp-all: ## Build MCP server for all platforms
	@echo "==> Building MCP server for all platforms..."
	@mkdir -p $(BUILD_DIR)
	@CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(MCP_BINARY_NAME)-linux-amd64 cmd/mcp-server/main.go
	@CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(MCP_BINARY_NAME)-darwin-amd64 cmd/mcp-server/main.go
	@CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(MCP_BINARY_NAME)-darwin-arm64 cmd/mcp-server/main.go
	@echo "==> MCP server binaries built in $(BUILD_DIR)/"

install-mcp: build-mcp ## Install the MCP server binary to /usr/local/bin (requires sudo)
	@echo "==> Installing $(MCP_BINARY_NAME) to /usr/local/bin..."
	@sudo cp $(BUILD_DIR)/$(MCP_BINARY_NAME) /usr/local/bin/
	@echo "==> Installed successfully. Configure in Claude Desktop to use it"

build-agent-box: ## Build the in-the-box agent-box MCP binary
	@echo "==> Building agent-box..."
	@mkdir -p $(BUILD_DIR)
	@go build $(GOFLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(AGENTBOX_BINARY_NAME) cmd/agent-box/main.go
	@echo "==> agent-box built: $(BUILD_DIR)/$(AGENTBOX_BINARY_NAME)"

build-agent-runtime: ## Build the in-box agent-runtime loop (Node/TS sibling package; its own lane, not a Go binary)
	@echo "==> Building agent-runtime (npm ci + tsc)..."
	@cd agent-runtime && npm ci && npm run build
	@echo "==> agent-runtime built: agent-runtime/dist/"

bundle-agent-runtime: build-agent-runtime ## Package agent-runtime as a release tarball (dist + box helpers + manifests; `npm ci --omit=dev` runs in-box)
	@echo "==> Packaging agent-runtime bundle..."
	@mkdir -p $(BUILD_DIR)
	@tar -czf $(BUILD_DIR)/agent-runtime-bundle.tar.gz -C agent-runtime dist helpers package.json package-lock.json
	@scripts/verify-agent-runtime-bundle.sh $(BUILD_DIR)/agent-runtime-bundle.tar.gz
	@echo "==> agent-runtime bundle: $(BUILD_DIR)/agent-runtime-bundle.tar.gz (publish alongside agent-box-linux-amd64; scripts/install-agent-runtime.sh consumes both)"

bundle-sdlc-skills: ## Package the pinned SDLC role skills (pkg/core/sdlcskills/sdlc-skills.lock) as a release asset; fails if the lock's sha256 does not match a rebuild (#2065)
	@echo "==> Packaging SDLC skills..."
	@scripts/build-sdlc-skills-bundle.sh $(BUILD_DIR)

build-agent-box-linux: ## Build agent-box for Linux (the typical install target — agent-box runs INSIDE LXC containers)
	@echo "==> Building agent-box for Linux..."
	@mkdir -p $(BUILD_DIR)
	@CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(AGENTBOX_BINARY_NAME)-linux-amd64 cmd/agent-box/main.go
	@./scripts/test-agent-box-static.sh $(BUILD_DIR)/$(AGENTBOX_BINARY_NAME)-linux-amd64
	@echo "==> agent-box built: $(BUILD_DIR)/$(AGENTBOX_BINARY_NAME)-linux-amd64"

build-agent-box-all: ## Build agent-box for all platforms
	@echo "==> Building agent-box for all platforms..."
	@mkdir -p $(BUILD_DIR)
	@CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(AGENTBOX_BINARY_NAME)-linux-amd64 cmd/agent-box/main.go
	@./scripts/test-agent-box-static.sh $(BUILD_DIR)/$(AGENTBOX_BINARY_NAME)-linux-amd64
	@GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(AGENTBOX_BINARY_NAME)-darwin-amd64 cmd/agent-box/main.go
	@GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(AGENTBOX_BINARY_NAME)-darwin-arm64 cmd/agent-box/main.go
	@echo "==> agent-box binaries built in $(BUILD_DIR)/"

install-agent-box: build-agent-box ## Install agent-box to /usr/local/bin (requires sudo)
	@echo "==> Installing $(AGENTBOX_BINARY_NAME) to /usr/local/bin..."
	@sudo cp $(BUILD_DIR)/$(AGENTBOX_BINARY_NAME) /usr/local/bin/
	@echo "==> Installed. Wire it into Claude Code/Cursor with: ssh user@box agent-box"

build-model-gateway-linux: ## Build model-gateway for Linux (the typical deploy target — runs on the platform host)
	@echo "==> Building model-gateway for Linux..."
	@mkdir -p $(BUILD_DIR)
	@GOOS=linux GOARCH=amd64 go build $(GOFLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(GATEWAY_BINARY_NAME)-linux-amd64 cmd/model-gateway/main.go
	@echo "==> model-gateway built: $(BUILD_DIR)/$(GATEWAY_BINARY_NAME)-linux-amd64"

build-model-gateway: ## Build model-gateway for the current platform
	@echo "==> Building model-gateway..."
	@mkdir -p $(BUILD_DIR)
	@go build $(GOFLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(GATEWAY_BINARY_NAME) cmd/model-gateway/main.go
	@echo "==> model-gateway built: $(BUILD_DIR)/$(GATEWAY_BINARY_NAME)"

# Sidecar image build. Per docs/PLATFORM-SIDECAR-DESIGN.md, sidecar
# images live at ghcr.io/footprintai/containarium-*-sidecar; on
# FootprintAI's GitHub org public-package visibility is admin-locked,
# so for now operators build the image themselves from the bundled
# source. The tag tracks pkg/version.Version (decision P4).
sidecar-build-otel: ## Build the otel-sidecar Docker image locally (tag = pkg/version)
	$(eval SIDECAR_VERSION := $(shell grep '^[[:space:]]*Version = ' pkg/version/version.go | head -1 | sed -E 's/.*"([^"]+)".*/\1/'))
	@echo "==> Building containarium-otel-sidecar:v$(SIDECAR_VERSION) from sidecars/otel-sidecar/..."
	@docker build \
		--tag containarium-otel-sidecar:v$(SIDECAR_VERSION) \
		--tag containarium-otel-sidecar:latest \
		sidecars/otel-sidecar/
	@echo "==> Built. The compose snippet from \`containarium sidecar otel compose <user>\` references this tag."

# build-release produces every release artifact for every supported
# platform: containarium (client) + containariumd (server) + mcp-server +
# agent-box, each for linux/amd64, darwin/amd64, darwin/arm64, plus the
# containarium client for windows/amd64. Used by the release.yml workflow
# on v* tag pushes; safe to run locally to dry-run a release.
build-release: build-all build-mcp-all build-agent-box-all ## Build all 13 release artifacts (containarium client ×4 incl. windows, containariumd ×3, mcp/agent-box ×3) + checksums
	@echo "==> Generating SHA256SUMS..."
	@cd $(BUILD_DIR) && \
	  shasum -a 256 \
	    $(BINARY_NAME)-linux-amd64 \
	    $(BINARY_NAME)-darwin-amd64 \
	    $(BINARY_NAME)-darwin-arm64 \
	    $(BINARY_NAME)-windows-amd64.exe \
	    $(DAEMON_BINARY_NAME)-linux-amd64 \
	    $(DAEMON_BINARY_NAME)-darwin-amd64 \
	    $(DAEMON_BINARY_NAME)-darwin-arm64 \
	    $(MCP_BINARY_NAME)-linux-amd64 \
	    $(MCP_BINARY_NAME)-darwin-amd64 \
	    $(MCP_BINARY_NAME)-darwin-arm64 \
	    $(AGENTBOX_BINARY_NAME)-linux-amd64 \
	    $(AGENTBOX_BINARY_NAME)-darwin-amd64 \
	    $(AGENTBOX_BINARY_NAME)-darwin-arm64 \
	    > SHA256SUMS.txt
	@echo "==> Verifying containarium-* is the client build and containariumd-* the server build (#1784)..."
	@./scripts/test-release-artifacts.sh $(BUILD_DIR)
	@echo "==> Release artifacts ready in $(BUILD_DIR)/:"
	@ls -1 $(BUILD_DIR)/

# ---- macOS 11 client (best effort) -----------------------------------------
# Stock Go >= 1.25 only targets macOS 12+ (13+ from Go 1.27).
# scripts/build-macos11.sh builds the CLIENT with a privately patched toolchain
# (Go 1.24's way of reading the verified certificate chain + minimum macOS 11.0
# in the binary) so Big Sur machines get a working binary. Published as a
# separate containarium-darwin-<arch>-macos11 asset, never in place of the
# normal one. Checksums are appended (>>) to the SHA256SUMS.txt build-release
# wrote, same as build-caddy.
build-macos11: ## Build containarium client for macOS 11 (amd64 + arm64), append to SHA256SUMS.txt
	@mkdir -p $(BUILD_DIR)
	@./scripts/build-macos11.sh $(BUILD_DIR) "$${VERSION:-dev}"
	@cd $(BUILD_DIR) && shasum -a 256 $(BINARY_NAME)-darwin-amd64-macos11 $(BINARY_NAME)-darwin-arm64-macos11 >> SHA256SUMS.txt

# ---- Pre-built Caddy release asset (#1617) ---------------------------------
# One Caddy binary with caddy-l4 (SNI passthrough) + EVERY supported DNS-01
# provider baked in, published alongside the binaries above so setupCaddy
# (internal/server/core_services.go) can download+verify it instead of
# running xcaddy from source on every host at provisioning time — no
# compiler, no proxy.golang.org egress, no drift between differently-timed
# provisions, and enabling DNS-01 later becomes a config change instead of a
# rebuild.
#
# Baking in every provider (not just the one xcaddy's PRE-#1617 build cared
# about) means a host can switch providers without a Caddy rebuild; the cost
# is a few MB per unused module, not a new host round-trip.
#
# CADDY_VERSION is a deliberate pin, not `xcaddy build` with no version arg
# (which tracks Caddy's latest tag at BUILD time — the same per-provision
# drift this asset exists to remove, just moved to CI cadence). Bump it
# deliberately, in its own reviewable commit.
#
# The --with list below MUST list every entry in dnsProviderModules
# (internal/app/caddy_types.go) — TestCaddyModulesInSyncWithMakefile
# (internal/app/caddy_types_makefile_test.go) fails CI if this drifts from
# that map, in either direction.
CADDY_VERSION=v2.11.4
# CADDY_L4_VERSION is pinned for the same reason: an unpinned plugin floats to
# its newest release, and a release that needs a newer Caddy than CADDY_VERSION
# fails the whole release build (#3714; caddy-l4 v0.1.3 needs Caddy v2.11.7).
# Keep it at the newest caddy-l4 whose go.mod requires CADDY_VERSION or older,
# and bump the two together, deliberately.
CADDY_L4_VERSION=v0.1.2
# CORAZA_CADDY_VERSION is the ingress WAF module (#4053), with the OWASP CRS it
# embeds; inert unless a route carries the waf handler. v2.6.2 requires Caddy
# v2.11.4. Keep app.CorazaCaddyVersion in step.
CORAZA_CADDY_VERSION=v2.6.2
# The caddy-dns/* providers in build-caddy are pinned for the same reason, each
# to the version the v0.141.0 release asset was built with (read back from that
# binary with `go version -m`): v0.141.1's release build failed when
# caddy-dns/azure v0.7.0 started requiring Caddy v2.11.9. Bump a provider only
# to a release whose go.mod requires CADDY_VERSION or older, and run
# `make build-caddy` before tagging. TestCaddyModulesInSyncWithMakefile fails on
# an unpinned one.
# CADDY_XNET_VERSION replaces golang.org/x/net in the Caddy build, matching the
# image builds (sshpiper, slides-agent): the module graph Caddy and its plugins
# resolve brings an older x/net (v0.60.0 in the v0.154.0 asset, v0.63.0 in a
# later build), below the golang.org/x/net/html fix (v0.62.0) or the
# GO-2026-7051/7052 fixes (v0.64.0) (#3579, #4214, #4234). Move it with the
# images' pins; TestCaddyModulesInSyncWithMakefile fails when they differ. The
# release build scans the asset, so drop this only once the scan passes
# without it.
CADDY_XNET_VERSION=v0.64.0
# The release build's Trivy scan of the Caddy asset fails on HIGH findings in
# modules Caddy's own go.mod resolves too old (v0.140.0 failed on these). Each
# is replaced with its first fixed version; drop one only once the scan passes
# without it.
CADDY_JOSE_VERSION=v4.1.6
CADDY_COMPRESS_VERSION=v1.20.2
CADDY_GRPC_VERSION=v1.83.2
build-caddy: ## Build the pre-configured Caddy release binary (caddy-l4, coraza-caddy + every DNS-01 provider)
	@echo "==> Installing xcaddy..."
	@scripts/install-xcaddy.sh $$(go env GOPATH)/bin/xcaddy
	@echo "==> Building Caddy $(CADDY_VERSION) with caddy-l4, coraza-caddy + every DNS-01 provider (this takes a few minutes)..."
	@$$(go env GOPATH)/bin/xcaddy build $(CADDY_VERSION) \
	    --replace golang.org/x/net=golang.org/x/net@$(CADDY_XNET_VERSION) \
	    --replace github.com/go-jose/go-jose/v4=github.com/go-jose/go-jose/v4@$(CADDY_JOSE_VERSION) \
	    --replace github.com/klauspost/compress=github.com/klauspost/compress@$(CADDY_COMPRESS_VERSION) \
	    --replace google.golang.org/grpc=google.golang.org/grpc@$(CADDY_GRPC_VERSION) \
	    --with github.com/mholt/caddy-l4@$(CADDY_L4_VERSION) \
	    --with github.com/corazawaf/coraza-caddy/v2@$(CORAZA_CADDY_VERSION) \
	    --with github.com/caddy-dns/azure@v0.6.0 \
	    --with github.com/caddy-dns/cloudflare@v0.2.4 \
	    --with github.com/caddy-dns/digitalocean@v0.0.0-20250606074528-04bde2867106 \
	    --with github.com/caddy-dns/duckdns@v0.5.0 \
	    --with github.com/caddy-dns/godaddy@v1.2.0 \
	    --with github.com/caddy-dns/googleclouddns@v1.1.0 \
	    --with github.com/caddy-dns/namecheap@v1.0.0 \
	    --with github.com/caddy-dns/route53@v1.6.3 \
	    --with github.com/caddy-dns/vultr@v0.0.0-20250723121531-55bf3e9768be \
	    --output $(BUILD_DIR)/caddy-linux-amd64
	@cd $(BUILD_DIR) && shasum -a 256 caddy-linux-amd64 >> SHA256SUMS.txt
	@echo "==> caddy-linux-amd64 built: $$(du -h $(BUILD_DIR)/caddy-linux-amd64 | cut -f1)"

# ---- Air-gapped install bundle (E3a/E3b) ----
# Per prd/cloud/air-gapped-install-bundle.md, ship a `.tar.gz` bundle
# that bakes in every binary, toolchain, .deb, and sidecar image needed
# to install Containarium on a host with zero internet egress. The
# bundle wraps `make build-release` output + a download-cache populated
# by scripts/bundle/download-deps.sh.
BUNDLE_OS?=linux
BUNDLE_ARCH?=amd64
BUNDLE_VERSION?=$(shell grep '^[[:space:]]*Version = ' pkg/version/version.go | head -1 | sed -E 's/.*"([^"]+)".*/v\1/')

# #1732: same freeze as VERSION/GIT_COMMIT/BUILD_TIME above.
$(foreach v,BUNDLE_OS BUNDLE_ARCH BUNDLE_VERSION,$(if $(filter command\ line environment environment\ override,$(origin $v)),$(eval override $v := $$(value $v))))
export BUNDLE_OS BUNDLE_ARCH BUNDLE_VERSION

bundle-download-deps: ## Pull toolchains + apt packages into dist/bundle-cache/ (run once per OS/ARCH)
	@echo "==> Downloading bundle dependencies for $${BUNDLE_OS}/$${BUNDLE_ARCH}..."
	@chmod +x scripts/bundle/download-deps.sh
	@OS=$${BUNDLE_OS} ARCH=$${BUNDLE_ARCH} ./scripts/bundle/download-deps.sh

build-bundle: build-release ## Assemble the air-gapped install bundle tarball
	@echo "==> Building air-gapped bundle $${BUNDLE_VERSION} for $${BUNDLE_OS}/$${BUNDLE_ARCH}..."
	@chmod +x scripts/bundle/build-bundle.sh
	@VERSION=$${BUNDLE_VERSION} OS=$${BUNDLE_OS} ARCH=$${BUNDLE_ARCH} \
		./scripts/bundle/build-bundle.sh

build-bundle-all: ## Build bundles for linux/amd64 and linux/arm64
	@$(MAKE) build-bundle BUNDLE_OS=linux BUNDLE_ARCH=amd64
	@$(MAKE) build-bundle BUNDLE_OS=linux BUNDLE_ARCH=arm64

install: build ## Install both containarium and containariumd to /usr/local/bin (requires sudo)
	@echo "==> Installing $(BINARY_NAME) and $(DAEMON_BINARY_NAME) to /usr/local/bin..."
	@sudo install -m 0755 $(BUILD_DIR)/$(BINARY_NAME) /usr/local/bin/
	@sudo install -m 0755 $(BUILD_DIR)/$(DAEMON_BINARY_NAME) /usr/local/bin/
	@echo "==> Installed successfully. Run '$(BINARY_NAME) --help' or '$(DAEMON_BINARY_NAME) --help' to get started"

install-client: proto ## Install only the containarium client binary to /usr/local/bin (requires sudo; what a laptop wants)
	@echo "==> Building containarium (client)..."
	@mkdir -p $(BUILD_DIR)
	@CGO_ENABLED=0 go build $(GOFLAGS) -tags containarium_client $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) cmd/containarium/main.go
	@echo "==> Installing $(BINARY_NAME) to /usr/local/bin..."
	@sudo cp $(BUILD_DIR)/$(BINARY_NAME) /usr/local/bin/
	@echo "==> Installed successfully. Run '$(BINARY_NAME) --help' to get started"

clean: ## Clean build artifacts
	@echo "==> Cleaning build artifacts..."
	@rm -rf $(BUILD_DIR)
	@rm -rf $(PKG_DIR)
	@echo "==> Clean complete"

clean-ui: ## Clean embedded UI files (swagger-ui and webui)
	@echo "==> Cleaning UI files..."
	@rm -rf internal/gateway/swagger-ui/*
	@rm -rf internal/gateway/webui/*
	@touch internal/gateway/swagger-ui/.gitkeep
	@touch internal/gateway/webui/.gitkeep
	@echo "==> UI files cleaned (swagger-ui and webui)"

clean-all: clean clean-ui ## Clean all artifacts including UI files
	@echo "==> All artifacts cleaned"

test: ## Run unit tests
	@echo "==> Running unit tests..."
	@go test -v -race -coverprofile=coverage.out ./...

test-mcp: ## Run MCP server tests
	@echo "==> Running MCP server tests..."
	@go test -v -race -coverprofile=mcp-coverage.out ./internal/mcp

test-mcp-verbose: ## Run MCP tests with verbose output
	@echo "==> Running MCP tests (verbose)..."
	@go test -v -count=1 ./internal/mcp

test-mcp-coverage: ## Run MCP tests and show coverage
	@echo "==> Running MCP tests with coverage..."
	@go test -v -coverprofile=mcp-coverage.out ./internal/mcp
	@go tool cover -html=mcp-coverage.out -o mcp-coverage.html
	@echo "==> Coverage report: mcp-coverage.html"

test-short: ## Run tests in short mode (skip integration tests)
	@echo "==> Running unit tests (short mode)..."
	@go test -v -short -race ./...

test-integration: ## Run integration tests (requires running instance)
	@echo "==> Running integration tests..."
	@if [ -z "$$CONTAINARIUM_SERVER" ]; then \
		echo "Warning: CONTAINARIUM_SERVER not set, using localhost:50051"; \
		echo "Set CONTAINARIUM_SERVER environment variable to test against remote server"; \
	fi
	@cd test/integration && go test -v -timeout 15m

test-e2e: ## Run end-to-end reboot persistence test using Terraform (RECOMMENDED)
	@echo "==> Running E2E reboot persistence test with Terraform..."
	@if [ -z "$$GCP_PROJECT" ]; then \
		echo "Error: GCP_PROJECT environment variable not set"; \
		echo "Set it to your GCP project ID: export GCP_PROJECT=your-project-id"; \
		exit 1; \
	fi
	@cd test/integration && go test -v -run TestE2ERebootPersistenceTerraform -timeout 45m

test-e2e-gcloud: ## Run end-to-end test using gcloud (alternative method)
	@echo "==> Running E2E reboot persistence test with gcloud..."
	@if [ -z "$$GCP_PROJECT" ]; then \
		echo "Error: GCP_PROJECT environment variable not set"; \
		echo "Set it to your GCP project ID: export GCP_PROJECT=your-project-id"; \
		exit 1; \
	fi
	@cd test/integration && go test -v -run TestE2ERebootPersistence -timeout 45m

test-e2e-installer: ## Run installer quickstart E2E on a bare GCE VM (install.sh --quickstart)
	@echo "==> Running installer --quickstart E2E on a fresh Ubuntu VM..."
	@if [ -z "$$GCP_PROJECT" ]; then \
		echo "Error: GCP_PROJECT environment variable not set"; \
		echo "Set it to your GCP project ID: export GCP_PROJECT=your-project-id"; \
		exit 1; \
	fi
	@cd test/integration && go test -v -run TestE2EInstallerQuickstart -timeout 40m

test-all: test-short test-integration ## Run all tests

test-coverage: test ## Run tests and show coverage report
	@echo "==> Generating coverage report..."
	@go tool cover -html=coverage.out

lint: ## Run linters
	@echo "==> Running linters..."
	@if command -v golangci-lint > /dev/null; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not installed. Install with: brew install golangci-lint"; \
		go vet ./...; \
	fi

fmt: ## Format Go code
	@echo "==> Formatting Go code..."
	@go fmt ./...
	@gofmt -s -w .

tidy: ## Tidy Go modules
	@echo "==> Tidying Go modules..."
	@go mod tidy

deps: ## Download Go dependencies
	@echo "==> Downloading dependencies..."
	@go mod download

run-local: build ## Run containarium locally (for testing)
	@echo "==> Running containarium..."
	@$(BUILD_DIR)/$(BINARY_NAME)

terraform-init: ## Initialize Terraform
	@echo "==> Initializing Terraform..."
	@cd terraform/gce && terraform init

terraform-plan: ## Run Terraform plan
	@echo "==> Running Terraform plan..."
	@cd terraform/gce && terraform plan

terraform-apply: ## Apply Terraform configuration
	@echo "==> Applying Terraform configuration..."
	@cd terraform/gce && terraform apply

terraform-destroy: ## Destroy Terraform resources
	@echo "==> Destroying Terraform resources..."
	@cd terraform/gce && terraform destroy

setup-dev: deps proto ## Set up development environment
	@echo "==> Setting up development environment..."
	@echo "==> Installing pre-commit hooks..."
	@echo "#!/bin/sh\nmake fmt lint test" > .git/hooks/pre-commit
	@chmod +x .git/hooks/pre-commit
	@echo "==> Development environment ready!"

version: ## Show version information
	@echo "Containarium version: $${VERSION}"
	@echo "Go version: $(shell go version)"
	@echo "Build platform: $(shell go env GOOS)/$(shell go env GOARCH)"

.DEFAULT_GOAL := help

docs-gates: ## Docs claims hygiene (#2558): README claims vs CLAIMS.md, deployment names, design Status lines
	@scripts/ci/check-claims.sh --self-test && scripts/ci/check-doc-names.sh --self-test && scripts/ci/check-design-status.sh --self-test
	@scripts/ci/check-claims.sh && scripts/ci/check-doc-names.sh && scripts/ci/check-design-status.sh
