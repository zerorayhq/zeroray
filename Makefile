# ZeroRay build entry points (specification section 9 and WS0).
#
#   make generate   regenerate Go and TypeScript code from the contracts in api/
#   make lint       formatting, vet, golangci-lint, buf lint, contract validation, tsc
#   make test       unit and contract tests
#   make build      the binaries into ./bin
#   make images     container images for the host platform
#   make dev        local development environment (make dev-check, dev-logs, dev-down)
#
# All container calls go through CONTAINER_CLI (docker or container).

SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

GO            ?= go
CONTAINER_CLI ?= docker
BIN           := $(CURDIR)/bin
SPEC          := docs/spec/zeroray-specification.md

# Pinned tool versions. buf and oapi-codegen are pinned as Go tools in go.mod
# (run with `go tool <name>`); golangci-lint is installed into ./bin because
# its maintainers advise against tracking it as a module dependency.
GOLANGCI_LINT_VERSION := v2.15.0
GOLANGCI_LINT         := $(BIN)/golangci-lint-$(GOLANGCI_LINT_VERSION)

# TypeScript types and clients from the OpenAPI contracts (issue #9), with
# versions pinned in api/gen/ts/package-lock.json.
TS_DIR  := api/gen/ts
TS_DEPS := $(TS_DIR)/node_modules/.package-lock.json

# Binaries (section 9). The control plane links the PKCS#11 binding with cgo;
# the data plane, the ray and the Kubernetes operator (ADR-0085) are pure Go
# and must build with CGO_ENABLED=0.
BINARIES      := controlplane dataplane ray operator
PURE_BINARIES := dataplane ray operator
VERSION       ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
REVISION      ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
LDFLAGS       := -s -w -X main.version=$(VERSION) -X main.revision=$(REVISION)

# Container images. PLATFORMS and BUILDX_FLAGS apply to images-multiarch
# (docker buildx); the release workflow sets IMAGE_PREFIX to ghcr.io/zerorayhq/zeroray
# and BUILDX_FLAGS=--push (ci/README.md).
IMAGE_PREFIX ?= zeroray
PLATFORMS    ?= linux/amd64,linux/arm64
BUILDX_FLAGS ?=
# The release ray image runs guacd next to the ray
# (deploy/ray/Dockerfile, ADR-0035). It is built on top of the static
# image of cmd/ray/Dockerfile, which keeps the name ray-static.
RAY_GUACD := $(wildcard deploy/ray/Dockerfile)
# The chart's private ACME CA (step-ca with SoftHSM2, ADR-0056) is built from
# deploy/acme-ca with that directory as the context and published next to the
# three component images as acme-ca.
ACME_CA         := $(wildcard deploy/acme-ca/Dockerfile)
# The images images-multiarch builds and the release publishes; the release's
# vulnerability scan reads them with "make print-images" (ADR-0078).
RELEASE_IMAGES  := $(BINARIES) $(if $(ACME_CA),acme-ca)
OCI_DIR         := $(BIN)/oci

# Web builds that the Go binaries embed (web/<app>/dist/app, ADR-0011,
# ADR-0031); web-build runs npm for each one that exists.
WEB_APPS := $(patsubst web/%/package.json,%,$(wildcard web/portal/package.json web/admin/package.json))

# Tests that write go test -json events (make test TEST_JSON=..., make
# test-pkcs11 PKCS11_TEST_JSON=...) for the traceability report.
TEST_JSON        ?=
PKCS11_TEST_JSON ?=
# Per-package timeout of make test and make test-pkcs11 (go test -timeout);
# the 10 minute default is too close for the slowest packages.
TEST_TIMEOUT     ?= 20m

# PKCS#11 tests against SoftHSM2 (apt package softhsm2).
SOFTHSM2_MODULE ?= $(firstword $(wildcard /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so /usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so /opt/homebrew/lib/softhsm/libsofthsm2.so))

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: tools
tools: $(GOLANGCI_LINT) ## Install pinned tools into ./bin and download Go tools
	$(GO) mod download

$(GOLANGCI_LINT):
	@mkdir -p $(BIN)
	GOBIN=$(BIN) $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	mv $(BIN)/golangci-lint $@

$(TS_DEPS): $(TS_DIR)/package.json $(TS_DIR)/package-lock.json
	cd $(TS_DIR) && npm ci --no-audit --no-fund

.PHONY: generate
generate: $(TS_DEPS) ## Generate Go and TypeScript code from the contracts
	rm -rf api/gen/go/zeroray
	cd api && $(GO) tool buf generate
	$(GO) generate ./...
	cd $(TS_DIR) && node generate.mjs
	# The operator chart cannot read files outside its directory: it carries a
	# copy of the CRDs (ADR-0085 decision 10, TestOperatorChartCRDs_FR_ADM_08).
	rm -f deploy/helm/zeroray-operator/files/crds/*.yaml
	cp api/crd/zeroray.io_*.yaml deploy/helm/zeroray-operator/files/crds/

.PHONY: check-generated
check-generated: generate ## Fail when generated files are not committed
	@if [ -n "$$(git status --porcelain)" ]; then \
		echo "make generate changed the working tree; commit the generated files:"; \
		git status --porcelain; git --no-pager diff --stat; exit 1; \
	fi

.PHONY: lint
lint: $(GOLANGCI_LINT) $(TS_DEPS) ## Run all linters, contract validation and the TypeScript type check
	python3 ci/scripts/check_action_pins.py
	@unformatted="$$(gofmt -l $$(git ls-files --cached --others --exclude-standard '*.go'))"; \
		if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi
	$(GO) vet ./...
	$(GOLANGCI_LINT) run ./...
	$(GOLANGCI_LINT) run --build-tags pkcs11 ./internal/platform/envelope/... ./internal/controlplane/pki/... ./cmd/controlplane/...
	cd api && $(GO) tool buf lint
	cd api && $(GO) tool buf build
	cd $(TS_DIR) && npx --no-install tsc --noEmit -p tsconfig.json
	$(GO) test ./api/ -run 'TestOpenAPIDocumentsAreValid31|TestJSONSchemasAreValid2020|TestValidatorsRejectBrokenContracts|TestProtoExamplesParseAndCoverContracts|TestProtoExampleParserRejectsBrokenExamples'
	$(GO) test -count=1 ./internal/contracts/apicompat/ -run 'TestPublicContractsCompatibleWithBaseline|TestBaselineMatchesReleaseTag'
	@if git rev-parse --verify --quiet "$(API_BASELINE_TAG)^{commit}" >/dev/null; then \
		echo "cd api && $(GO) tool buf breaking --against '../.git#tag=$(API_BASELINE_TAG),subdir=api'"; \
		cd api && $(GO) tool buf breaking --against '../.git#tag=$(API_BASELINE_TAG),subdir=api'; \
	elif [ -n "$${ZERORAY_REQUIRE_BASELINE_TAG:-}" ]; then \
		echo "tag $(API_BASELINE_TAG) missing: git fetch origin tag $(API_BASELINE_TAG)"; exit 1; \
	else \
		echo "skipping buf breaking: tag $(API_BASELINE_TAG) missing (git fetch origin tag $(API_BASELINE_TAG))"; \
	fi

# Breaking-change checks against the last release (ADR-0083): make lint runs
# the OpenAPI check against the release copies in api/compat/baseline and
# buf breaking against the Protobuf contracts of the same tag (CI fetches the
# tag). The two targets below help with release notes and with moving the
# baseline after a release.
API_BASELINE     := api/compat/baseline
API_BASELINE_TAG  = $(shell sed -n 's/^release: *//p' $(API_BASELINE)/baseline.yaml)
API_DOCS          = $(shell sed -n 's/^documents: *\[\(.*\)\]/\1/p' $(API_BASELINE)/baseline.yaml | tr ',' ' ')

.PHONY: api-changelog
api-changelog: ## List the changes of the public OpenAPI contracts since the baseline release (ADR-0083)
	@for doc in $(API_DOCS); do \
		echo "== $$doc"; $(GO) tool oasdiff changelog $(API_BASELINE)/$$doc.yaml api/openapi/$$doc.yaml; \
	done

.PHONY: api-baseline
api-baseline: ## Move the compatibility baseline to RELEASE=<tag> and clear the accepted breaking changes (ADR-0083)
	@if [ -z "$(RELEASE)" ]; then echo "usage: make api-baseline RELEASE=vX.Y.Z"; exit 1; fi
	@git rev-parse --verify --quiet "$(RELEASE)^{commit}" >/dev/null || { echo "tag $(RELEASE) not found (git fetch --tags)"; exit 1; }
	@for doc in $(API_DOCS); do git show "$(RELEASE):api/openapi/$$doc.yaml" > $(API_BASELINE)/$$doc.yaml; done
	@released="$$(git log -1 --format=%cs "$(RELEASE)")"; \
		python3 -c 'import re,sys; p=sys.argv[1]; s=open(p).read(); s=re.sub(r"(?m)^release: .*$$", "release: "+sys.argv[2], s); s=re.sub(r"(?m)^released: .*$$", "released: "+sys.argv[3], s); open(p,"w").write(s)' \
			$(API_BASELINE)/baseline.yaml "$(RELEASE)" "$$released"; \
		python3 -c 'import sys; p=sys.argv[1]; s=open(p).read(); i=s.index("\naccepted:"); open(p,"w").write(s[:i]+"\naccepted: []\n")' \
			api/compat/accepted-breaking-changes.yaml; \
		echo "baseline is now $(RELEASE) ($$released): $(API_DOCS)"

.PHONY: test
test: ## Run unit and contract tests (TEST_JSON=file also keeps the go test -json events)
ifeq ($(TEST_JSON),)
	$(GO) test -race -count=1 -timeout $(TEST_TIMEOUT) ./...
else
	@mkdir -p $(dir $(TEST_JSON))
	python3 ci/scripts/go_test_json.py $(TEST_JSON) -- $(GO) test -race -count=1 -timeout $(TEST_TIMEOUT) ./...
endif
	python3 -m unittest discover -s ci/scripts -p 'test_*.py'

# Each run initializes a fresh token directory under ./bin (removed by
# make clean) with a random PIN, so no PIN is stored anywhere.
.PHONY: test-pkcs11
test-pkcs11: ## Run the PKCS#11 tests against a throwaway SoftHSM2 token
	@if [ -z "$(SOFTHSM2_MODULE)" ]; then echo "SoftHSM2 not found; install the softhsm2 package or set SOFTHSM2_MODULE"; exit 1; fi
	@mkdir -p $(BIN)
	@dir="$$(mktemp -d $(BIN)/softhsm2.XXXXXX)"; \
		mkdir "$$dir/tokens"; \
		printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' "$$dir" > "$$dir/softhsm2.conf"; \
		export SOFTHSM2_CONF="$$dir/softhsm2.conf"; \
		pin="$$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"; \
		softhsm2-util --init-token --free --label zeroray-test --pin "$$pin" --so-pin "$$pin" >/dev/null; \
		ZERORAY_TEST_PKCS11_MODULE="$(SOFTHSM2_MODULE)" ZERORAY_TEST_PKCS11_TOKEN_LABEL=zeroray-test \
		ZERORAY_TEST_PKCS11_PIN="$$pin" CGO_ENABLED=1 \
		$(if $(PKCS11_TEST_JSON),python3 ci/scripts/go_test_json.py $(PKCS11_TEST_JSON) --) \
		$(GO) test -count=1 -timeout $(TEST_TIMEOUT) -tags pkcs11 ./internal/platform/... ./internal/controlplane/pki/... ./cmd/controlplane/...

.PHONY: build
build: ## Build the binaries into ./bin (data plane, ray and operator without cgo)
	@mkdir -p $(BIN)
	CGO_ENABLED=1 $(GO) build -trimpath -tags pkcs11 -ldflags '$(LDFLAGS)' -o $(BIN)/controlplane ./cmd/controlplane
	$(foreach b,$(PURE_BINARIES),CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN)/$(b) ./cmd/$(b) &&) true
	@for b in $(PURE_BINARIES); do \
		$(GO) version -m $(BIN)/$$b | grep -q 'build.*CGO_ENABLED=0' || { echo "$$b was built with cgo"; exit 1; }; \
	done

.PHONY: web-build
web-build: ## Build the web applications the binaries embed (portal, admin UI) with npm
	$(foreach a,$(WEB_APPS),( cd web/$(a) && npm ci --prefix ../../$(TS_DIR) --no-audit --no-fund \
		&& npm ci --no-audit --no-fund && npm run build ) && test -s web/$(a)/dist/app/index.html &&) true

# The images embed the web builds, so both image targets run web-build first
# (without it they would serve 503 instead of the portal and the admin UI).
# SKIP_WEB_BUILD=1 skips it when the builds are already in place.
IMAGE_DEPS := $(if $(SKIP_WEB_BUILD),,web-build)

.PHONY: images
images: $(IMAGE_DEPS) ## Build container images for the host platform with CONTAINER_CLI (runs web-build)
	$(foreach b,$(BINARIES),$(CONTAINER_CLI) build -f cmd/$(b)/Dockerfile \
		--build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) \
		-t $(IMAGE_PREFIX)/$(if $(and $(RAY_GUACD),$(filter ray,$(b))),ray-static,$(b)):$(VERSION) . &&) true
ifneq ($(RAY_GUACD),)
	$(CONTAINER_CLI) build -f deploy/ray/Dockerfile \
		--build-arg RAY_BASE=$(IMAGE_PREFIX)/ray-static:$(VERSION) \
		-t $(IMAGE_PREFIX)/ray:$(VERSION) deploy/ray
endif
ifneq ($(ACME_CA),)
	$(CONTAINER_CLI) build -f deploy/acme-ca/Dockerfile -t $(IMAGE_PREFIX)/acme-ca:$(VERSION) deploy/acme-ca
endif

# The static ray image is exported as an OCI layout and handed to the
# guacd build as the named context ray-static, so no registry round
# trip is needed and every platform finds its own variant.
.PHONY: images-multiarch
images-multiarch: $(IMAGE_DEPS) ## Build images for PLATFORMS with docker buildx (runs web-build; BUILDX_FLAGS=--push pushes them)
	$(foreach b,$(filter-out $(if $(RAY_GUACD),ray),$(BINARIES)),docker buildx build -f cmd/$(b)/Dockerfile --platform $(PLATFORMS) $(BUILDX_FLAGS) \
		--build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) \
		-t $(IMAGE_PREFIX)/$(b):$(VERSION) . &&) true
ifneq ($(RAY_GUACD),)
	rm -rf $(OCI_DIR)/ray-static && mkdir -p $(OCI_DIR)
	docker buildx build -f cmd/ray/Dockerfile --platform $(PLATFORMS) \
		--build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) \
		--output type=oci,dest=$(OCI_DIR)/ray-static,tar=false,name=ray-static:$(VERSION) .
	docker buildx build -f deploy/ray/Dockerfile --platform $(PLATFORMS) $(BUILDX_FLAGS) \
		--build-arg RAY_BASE=ray-static \
		--build-context ray-static=oci-layout://$(OCI_DIR)/ray-static:$(VERSION) \
		-t $(IMAGE_PREFIX)/ray:$(VERSION) deploy/ray
endif
ifneq ($(ACME_CA),)
	docker buildx build -f deploy/acme-ca/Dockerfile --platform $(PLATFORMS) $(BUILDX_FLAGS) \
		-t $(IMAGE_PREFIX)/acme-ca:$(VERSION) deploy/acme-ca
endif

.PHONY: print-images
print-images: ## Print the names of the images the release publishes (images-multiarch)
	@echo $(RELEASE_IMAGES)

.PHONY: trace
trace: ## Show which tests name which requirement IDs (NFR-QA-01)
	$(GO) run ./internal/platform/reqtrace/cmd/reqtrace -spec $(SPEC)

# Local development environment (issue #10): plain containers through
# CONTAINER_CLI, see test/fixtures/dev/README.md.
DEV := CONTAINER_CLI=$(CONTAINER_CLI) test/fixtures/dev/dev.sh

.PHONY: dev
dev: ## Start PostgreSQL, Keycloak, the binaries and sample targets, and wait until healthy
	$(DEV) up

.PHONY: dev-check
dev-check: ## Verify the Keycloak realm and that every development service answers
	$(DEV) check

.PHONY: dev-logs
dev-logs: ## Show development container logs (NAME=<container> follows one)
	$(DEV) logs $(NAME)

.PHONY: dev-down
dev-down: ## Remove the development containers (DEV_PURGE=1 also deletes bin/dev)
	$(DEV) down

.PHONY: clean
clean: ## Remove local build output in ./bin
	rm -rf ./bin
