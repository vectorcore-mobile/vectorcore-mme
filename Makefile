.PHONY: ui update-ui build stressor test fuzz clean dev-ui all install uninstall version

BINARY     = mme
VERSION   ?= 1.6.0
FUZZ_TIME ?= 30s
PREFIX     = /opt/vectorcore
BINDIR     = $(PREFIX)/bin
ETCDIR     = $(PREFIX)/etc
LOGDIR     = $(PREFIX)/log
SYSTEMD    = /lib/systemd/system/
LDFLAGS    = -X github.com/vectorcore/mme/internal/buildinfo.Version=$(VERSION)

all: ui build

version:
	@echo $(VERSION)

# Build the React UI (required before `make build`)
ui:
	cd web && npm ci && npm run build

# Update the npm modules within the ranges of web/package.json, then build the UI
update-ui:
	cd web && npm update && npm run build
	cd web && npm audit || echo "warnings are left, see above"

# Build the Go binary (includes embedded UI if web/dist exists)
build:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/mme

# Build the S1AP load generator
stressor:
	go build -o bin/stressor ./cmd/stressor

# Formatting, go vet and all tests with race detection, as in CI
test:
	test -z "$$(gofmt -l cmd internal web/embed.go)"
	go vet ./...
	go test -race ./...

# Each fuzz test for FUZZ_TIME
fuzz:
	go test ./internal/nas -run '^$$' -fuzz '^FuzzNASDecode$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/gtpv2 -run '^$$' -fuzz '^FuzzGTPv2Decode$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/gtpv2 -run '^$$' -fuzz '^FuzzGTPv2DecodeAll$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/gtpv2 -run '^$$' -fuzz '^FuzzBearerResponseShapes$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/s1ap/pdu -run '^$$' -fuzz '^FuzzPDUDecode$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/s1ap/pdu -run '^$$' -fuzz '^FuzzPDUDecodeIEContainer$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/s1ap/ies -run '^$$' -fuzz '^FuzzDecodeUEIDHelpers$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/sbcap -run '^$$' -fuzz '^FuzzTypedPWSNestedCodecsNeverPanic$$' -fuzztime=$(FUZZ_TIME)

# Start Vite dev server (proxies API to localhost:8085)
dev-ui:
	cd web && npm run dev

# web/dist stays: it is committed, and `make build` needs it. `make ui` replaces it.
clean:
	rm -f bin/$(BINARY) bin/stressor

install: build
	install -d $(BINDIR)
	install -d $(ETCDIR)
	install -d $(LOGDIR)

	install -m755 bin/$(BINARY) $(BINDIR)/$(BINARY)

	if [ ! -f $(ETCDIR)/mme.yaml ]; then \
		install -m644 config/mme.yaml $(ETCDIR)/mme.yaml; \
		sed -i 's|# file:.*|file: "$(LOGDIR)/mme.log"|' $(ETCDIR)/mme.yaml; \
	fi

	touch $(LOGDIR)/mme.log
	chmod 644 $(LOGDIR)/mme.log

	install -m644 systemd/vectorcore-mme.service $(SYSTEMD)/vectorcore-mme.service

	systemctl daemon-reload
	systemctl enable vectorcore-mme
	systemctl start vectorcore-mme

uninstall:
	systemctl stop vectorcore-mme || true
	systemctl disable vectorcore-mme || true

	rm -f $(BINDIR)/$(BINARY)
	rm -f $(SYSTEMD)/vectorcore-mme.service

	systemctl daemon-reload
