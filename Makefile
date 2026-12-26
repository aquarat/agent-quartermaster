# agent-quartermaster build. Pure Go (CGO_ENABLED=0); the web UI is built with Bun into web/dist
# and embedded into aqmasd via internal/webui/dist (placeholder page when web/dist is absent).

GO      ?= $(shell command -v go 2>/dev/null || echo $(HOME)/.local/toolchains/go/bin/go)
BUN     ?= bun
VERSION ?= $(shell cat VERSION)
COMMIT  := $(shell git rev-parse --verify HEAD)
SUMS    ?= SHA256SUMS
MODULE  := github.com/aquarat/agent-quartermaster
# aqmasd reads main.version; the aqmas CLI reads internal/client.Version (an -X for a symbol a
# binary doesn't link is ignored, so both binaries get both).
LDFLAGS := -s -w -X main.version=$(VERSION) -X $(MODULE)/internal/client.Version=$(VERSION) -X $(MODULE)/internal/release.Version=$(VERSION) -X $(MODULE)/internal/release.Commit=$(COMMIT)
GOBUILD := CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0 GOTOOLCHAIN=local $(GO) build -mod=readonly -buildvcs=false -trimpath -ldflags "$(LDFLAGS)"

.PHONY: all build aqmasd aqmas web webui test vet clean interop interop-cf check-private

all: build

.PHONY: release verify-release pins
pins:
	@test "$$($(GO) env GOVERSION)" = go1.27.5 && test "$$($(BUN) --version)" = 1.4.4 || { echo 'need Go 1.27.5 and Bun 1.4.4'; exit 1; }
	@test '$(VERSION)' = "$$(cat VERSION)" && grep -Exq '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' VERSION
	@test $$(wc -l < VERSION) -eq 1 && test $$(printf %s '$(COMMIT)' | wc -c) -eq 40

release: pins
	$(MAKE) build WEB_INSTALL='--production --offline --ignore-scripts'
	mkdir -p dist
	cp bin/aqmasd-linux-arm64 bin/aqmas-linux-arm64 bin/aqmas-linux-amd64 bin/aqmas-darwin-arm64 bin/aqmas-darwin-amd64 bin/aqmas-linux-arm dist/
	# SHA256SUMS keeps exactly its four names: brokers 0.9.0-0.9.2 refuse any other line.
	# SHA256SUMS.extra keeps exactly its one (internal/release ExtraSums): brokers to 0.17.1
	# refuse any other line there. Builds added from 0.18.0 on are listed in SHA256SUMS.more
	# (internal/release MoreSums), whose readers skip names they do not know.
	cd dist && sha256sum aqmas-darwin-arm64 aqmas-linux-amd64 aqmas-linux-arm64 aqmasd-linux-arm64 > SHA256SUMS
	cd dist && sha256sum aqmas-darwin-amd64 > SHA256SUMS.extra
	cd dist && sha256sum aqmas-linux-arm > SHA256SUMS.more

verify-release:
	@set -e; expected=$$(mktemp); trap 'rm -f "$$expected"' EXIT; cp '$(SUMS)' "$$expected"; $(MAKE) release; cmp "$$expected" dist/SHA256SUMS
	@if [ -f '$(SUMS).extra' ]; then cmp '$(SUMS).extra' dist/SHA256SUMS.extra; fi
	@if [ -f '$(SUMS).more' ]; then cmp '$(SUMS).more' dist/SHA256SUMS.more; fi

build: aqmasd aqmas

aqmasd: webui
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o bin/aqmasd-linux-arm64 ./cmd/aqmasd

aqmas:
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o bin/aqmas-linux-arm64 ./cmd/aqmas
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/aqmas-linux-amd64 ./cmd/aqmas
	GOOS=darwin GOARCH=arm64 $(GOBUILD) -o bin/aqmas-darwin-arm64 ./cmd/aqmas
	GOOS=darwin GOARCH=amd64 $(GOBUILD) -o bin/aqmas-darwin-amd64 ./cmd/aqmas
	# 32-bit ARM Linux for older SSH targets: GOARM=6 (hard-float) runs on ARMv6 and later.
	GOOS=linux GOARCH=arm GOARM=6 $(GOBUILD) -o bin/aqmas-linux-arm ./cmd/aqmas

# Build the TypeScript UI into web/dist (embedded into aqmasd by the webui target). No
# package script runs at install: nothing here needs one (make release passes its own flags).
WEB_INSTALL ?= --ignore-scripts
web:
	cd web && $(BUN) install --frozen-lockfile $(WEB_INSTALL) && $(BUN) run build

# Copy web/dist into the embed directory (or leave it empty, which selects the placeholder).
webui: web
	@find internal/webui/dist -mindepth 1 ! -name .gitignore -exec rm -rf {} +
	@if [ -f web/dist/index.html ]; then cp -R web/dist/. internal/webui/dist/; echo "webui: embedding web/dist"; \
	else echo "webui: web/dist not built, embedding the placeholder page"; fi

# Keeps names that must not be published (an installation's own hosts, domains, projects)
# out of the tree. The patterns themselves are private, so they are not in the repository:
# put one extended regex per line in the untracked file .private-patterns, or in the
# environment variable AQMAS_PRIVATE_PATTERNS (newline-separated). With neither, this is a
# no-op that says so. internal/release has the same check as a test (it also sees untracked files).
# Blank lines and the space around a pattern are dropped, as that test does. A pattern git
# cannot use is an error, not a clean result. With AQMAS_PRIVATE_QUIET set (the release
# workflows, whose logs can be public) only the names of matching files are printed, and
# nothing of git's own messages, which would quote a pattern.
check-private:
	@set -e; tmp=$$(mktemp); trap 'rm -f "$$tmp"' EXIT; \
	{ if [ -n "$$AQMAS_PRIVATE_PATTERNS" ]; then printf '%s\n' "$$AQMAS_PRIVATE_PATTERNS"; elif [ -f .private-patterns ]; then cat .private-patterns; fi; } \
	  | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$$//' -e '/^$$/d' > "$$tmp"; \
	if [ ! -s "$$tmp" ]; then echo 'check-private: no patterns (.private-patterns or AQMAS_PRIVATE_PATTERNS); nothing checked'; exit 0; fi; \
	rc=0; if [ -n "$$AQMAS_PRIVATE_QUIET" ]; then git grep -lE -f "$$tmp" -- . 2>/dev/null || rc=$$?; else git grep -nE -f "$$tmp" -- . || rc=$$?; fi; \
	case $$rc in \
	  0) echo 'check-private: names that must stay private are in the tree (see above)'; exit 1 ;; \
	  1) echo 'check-private: clean' ;; \
	  *) echo "check-private: git grep failed with status $$rc (a line that is not an extended regex, or git cannot read this tree); nothing checked"; exit 1 ;; \
	esac

vet: check-private
	$(GO) vet ./...
	# The 32-bit ARM CLI (aqmas-linux-arm): int sizes and 64-bit atomics differ there.
	GOOS=linux GOARCH=arm GOARM=6 $(GO) vet ./cmd/aqmas ./internal/client/... ./internal/release ./internal/execspec ./internal/api
	@test -z "$$(gofmt -l cmd internal deploy test)" || { gofmt -l cmd internal deploy test; echo "gofmt needed"; exit 1; }

# TestUIFlows* (internal/server) run the page's own code from web/src against the Go broker
# under Bun, and are skipped without AQMAS_WEB_DIR. They need the web dependencies, so the
# variable is set once those are installed (cd web && bun install --frozen-lockfile).
test: vet
	@[ -d web/node_modules ] || echo 'test: web/node_modules is missing (cd web && bun install --frozen-lockfile); the UI flow tests are skipped'
	$(if $(wildcard web/node_modules),AQMAS_WEB_DIR='$(CURDIR)/web' )$(GO) test ./...

# Real binaries end to end: aqmasd + aqmas + a throwaway sshd on 127.0.0.1 (test/interop/run.sh),
# the Setup runner (run-setup.sh) and the move of a store sealed by the real v0.4.1 (built from its
# tag in a temporary git worktree) to per-credential buckets (run-migrate.sh).
interop:
	test/interop/run.sh
	test/interop/run-setup.sh
	test/interop/run-migrate.sh

# Milestone 2: real aqmasd + aqmas against the fake Cloudflare API (test/interop/run-cf.sh);
# WRANGLER=1 also deploys with wrangler through `aqmas cf env` (installs wrangler with bun).
interop-cf: webui
	test/interop/run-cf.sh

clean:
	rm -rf bin
	@find internal/webui/dist -mindepth 1 ! -name .gitignore -exec rm -rf {} +
