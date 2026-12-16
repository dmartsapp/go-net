MAKEFLAGS += --silent

# Each directory is a Go module of its own: every target runs in each of them,
# without the go.work file, as the people who use a module get it.
MODULES := netlink ping dns telnet udp web speed iface addr route neigh ipvs wg raft ca examples docsite
# The modules with tests that need root (TestRoot*): Linux only.
ROOT_MODULES := addr iface route neigh ipvs wg
export GOWORK := off

.PHONY: build vet test test-race test-root examples-linux examples-wg examples-raft examples-ca docs lint vulncheck vulncheck-daily test-scripts check tidy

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

# The tests of the workflows' scripts.
test-scripts:
	python3 -B .github/scripts/test_vulncheck_daily.py

# Everything CI runs, in one place for local use before pushing.
check: build vet test-race lint test-scripts

tidy:
	$(call each,go mod tidy)
