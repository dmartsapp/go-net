MAKEFLAGS += --silent

# Each directory is a Go module of its own: every target runs in each of them,
# without the go.work file, as the people who use a module get it.
MODULES := netlink ping dns telnet udp web speed iface addr route neigh ipvs wg multipath raft internal/pki ca examples docsite
# The modules with tests that need root (TestRoot*): Linux only.
ROOT_MODULES := addr iface route neigh ipvs wg
export GOWORK := off
# apidiff, for make api-check: the version CI installs (make install-apidiff).
# golang.org/x/exp has no tags, so this is the commit of 2026-11-28.
APIDIFF_VERSION := v0.0.0-20261128033645-f63ec7c7eed0
APIDIFF ?= apidiff

.PHONY: build vet test test-race test-root examples-linux examples-wg examples-raft examples-ca docs lint vulncheck vulncheck-daily api-check install-apidiff test-scripts fuzz check tidy

define each
	set -e; for m in $(MODULES); do echo "== $$m"; (cd $$m && $(1)); done
endef

build:
	$(call each,go build ./...)

vet:
	$(call each,go vet ./...)

test:
	$(call each,go test ./...)

test-race:
	$(call each,go test ./... -race)

# Linux, with sudo: the tests that change interfaces, addresses, routes,
# neighbours, IPVS and WireGuard. Each runs in a network namespace of its own, so this
# machine's own network is not touched. IPVS needs the ip_vs module.
test-root:
	set -e; for m in $(ROOT_MODULES); do echo "== $$m"; (cd $$m && go test -c -o /tmp/go-net-$$m.test . && sudo -n /tmp/go-net-$$m.test -test.run '^TestRoot' -test.count=1; rm -f /tmp/go-net-$$m.test); done

# Linux, with sudo: every example command, in a network namespace of its own.
examples-linux:
	bash examples/check-linux.sh

# Linux, with sudo and iproute2: a WireGuard tunnel between two sites, each a
# network namespace, through the wg example.
examples-wg:
	bash examples/check-wg.sh

# Any user, any system with bash: the raft example as three member processes.
examples-raft:
	bash examples/check-raft.sh

# Any user, any system with bash: the ca example through a CA's life, every
# file checked by openssl when there is an OpenSSL 3 (OPENSSL picks one).
examples-ca:
	bash examples/check-ca.sh

# The documentation site, as GitHub Pages serves it, into _site: open
# _site/index.html. It fails if an exported name has no example.
docs:
	cd docsite && go run . -root .. -out ../_site -strict

# golangci-lint, gosec included (.golangci.yml), as CI runs it: a file built
# for one system only is linted only when GOOS is that system.
lint:
	$(call each,for os in linux darwin windows; do GOOS=$$os golangci-lint run ./... || exit 1; done)

vulncheck:
	$(call each,govulncheck ./...)

# The daily check's own run (.github/workflows/vulncheck-daily.yaml): every module on main
# and at its latest release tag, with the report printed here - no issues, no Slack.
vulncheck-daily:
	SLACK_WEBHOOK_URL= DRY_RUN=1 python3 -B .github/scripts/vulncheck-daily.py

# Each tagged module's exported API here against its latest tag, as built for
# Linux, macOS and Windows: what changed, and the next version that fits. A
# change that breaks programs using a module released at v1 or later fails.
api-check:
	APIDIFF=$(APIDIFF) python3 -B .github/scripts/api-check.py

install-apidiff:
	GOFLAGS= go install golang.org/x/exp/cmd/apidiff@$(APIDIFF_VERSION)

# The tests of the workflows' scripts.
test-scripts:
	python3 -B .github/scripts/test_vulncheck_daily.py
	APIDIFF=$(APIDIFF) python3 -B .github/scripts/test_api_check.py

# Every fuzz test on generated input, FUZZTIME each (default 30s). make test runs
# them over their seeds only, as Go tests; CI runs this with FUZZTIME=10s. A
# failing input lands in the package's testdata/fuzz/: commit it with the fix.
FUZZTIME ?= 30s
fuzz:
	bash .github/scripts/fuzz.sh $(FUZZTIME) $(MODULES)

# Everything CI runs, in one place for local use before pushing.
check: build vet test-race lint test-scripts api-check

tidy:
	$(call each,go mod tidy)
