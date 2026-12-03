MAKEFLAGS += --silent

# Each directory is a Go module of its own: every target runs in each of them,
# without the go.work file, as the people who use a module get it.
MODULES := ping dns telnet udp web iface examples
export GOWORK := off

.PHONY: build vet test test-race lint vulncheck check tidy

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

lint:
	$(call each,golangci-lint run ./...)

vulncheck:
	$(call each,govulncheck ./...)

# Everything CI runs, in one place for local use before pushing.
check: build vet test-race lint

tidy:
	$(call each,go mod tidy)
