# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
# mmt-ims-core build entry points. Pure Go toolchain wrapping — no
# codegen stage (the SIP/Diameter/DNS codecs are hand-written against
# their RFCs; see SPECS.md).

BINARIES := pcscf icscf scscf hss bgcf mgcf enumdns statestore speccheck
BIN_DIR  := bin

.PHONY: build test test-race vet fmt check speccheck run-lab clean

build:
	@for b in $(BINARIES); do \
		echo "  go build ./cmd/$$b"; \
		go build -o $(BIN_DIR)/$$b ./cmd/$$b || exit 1; \
	done

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

# The spec-citation gate: MISSING citations fail the build.
# SPECCHECK_STRICT=1 also fails on UNLOADED (see SPECS.md).
speccheck:
	go run ./cmd/speccheck .

check: vet test speccheck

run-lab: build
	bash deploy/run-lab.sh

clean:
	rm -rf $(BIN_DIR)
