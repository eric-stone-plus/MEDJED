VERSION := $(shell cat VERSION)
COMMIT := $(shell git describe --always --dirty 2>/dev/null || echo unknown)
BUILT_AT := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X medjed.dev/kernel/internal/buildinfo.Version=$(VERSION) \
	-X medjed.dev/kernel/internal/buildinfo.Commit=$(COMMIT) \
	-X medjed.dev/kernel/internal/buildinfo.BuiltAt=$(BUILT_AT)

PYTHON ?= python3
PREFIX ?= $(HOME)/.local
SHARE := $(PREFIX)/share/medjed
UNAME_S := $(shell uname -s)

# CAUSEWAY's dataplane links Linux resolver symbols (__h_errno_location) and
# supervises Linux adapter binaries, so the egress plane is not built on macOS.
# The kernel, engines and built-in proxy work on both platforms.
ifeq ($(UNAME_S),Darwin)
CAUSEWAY :=
else
CAUSEWAY := bin/causeway
endif

.PHONY: build test vet race py-test egress landing install clean check benchmark

# The ledger records buildinfo, so a release build must stamp VERSION: a record
# that names 0.0.0-dev cannot identify the gate that judged the work.
build:
	cd kernel && CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o ../bin/medjed ./cmd/medjed

test:
	cd kernel && go test ./...

vet:
	cd kernel && go vet ./...

race:
	cd kernel && go test -race ./...

# Each Python package is its own source root: medjed_recon lives in recon/, so
# the package name and the directory name intentionally differ.
py-test:
	cd recon && $(PYTHON) -m unittest discover -s tests -t .
	cd spend && $(PYTHON) -m unittest discover -s tests -t .
	cd intel && $(PYTHON) -m unittest discover -s tests -t .
	cd deepdive && $(PYTHON) -m unittest discover -s tests -t .
	cd benchmark && $(PYTHON) -m unittest discover -s tests -t .

# CAUSEWAY's build.rs insists on a Git checkout to stamp its identity, so
# build-causeway.sh supplies the vendored commit explicitly instead of relying
# on the surrounding tree being a checkout.
egress:
ifeq ($(UNAME_S),Darwin)
	@echo "CAUSEWAY's dataplane is Linux-only; egress is not built on macOS" >&2; exit 2
else
	bash scripts/build-causeway.sh
endif

landing: build
	bash scripts/landing.sh

# install ships the reviewed causeway binary on Linux. The file target builds
# it only when the tree does not have one (a clean checkout); a present binary
# is never rebuilt, so a seat install stays fast and uses the reviewed bytes.
bin/causeway:
ifeq ($(UNAME_S),Darwin)
	@echo "CAUSEWAY's dataplane is Linux-only; egress is not built on macOS" >&2; exit 2
else
	bash scripts/build-causeway.sh
endif

install: build $(CAUSEWAY)
	install -d $(PREFIX)/bin
	install -m 0755 bin/medjed $(PREFIX)/bin/medjed
	@if [ -n "$(CAUSEWAY)" ]; then install -m 0755 bin/causeway $(PREFIX)/bin/causeway; else echo "causeway: Linux-only; skipped on macOS"; fi
	install -d $(SHARE)
	cp -R recon spend intel deepdive rules instruments corpus roe $(SHARE)/
	find $(SHARE) -name __pycache__ -type d -prune -exec rm -rf {} +

# The deep-dive benchmark is a development harness: it builds disposable
# containers and is not part of the installed toolkit.
benchmark:
	$(PYTHON) benchmark/run.py run --all

check: test vet py-test
	gofmt -l kernel | tee /tmp/medjed-gofmt.$$$$; test ! -s /tmp/medjed-gofmt.$$$$
	rm -f /tmp/medjed-gofmt.$$$$

clean:
	rm -rf bin
