# SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
# SPDX-License-Identifier: Apache-2.0

BINARY := minder-remediator
BIN_DIR := bin
GO ?= go
GOLANGCI_LINT ?= golangci-lint

.PHONY: all build test test-race vet lint fmt tidy clean run-rest-plan run-pr-plan

all: build

build:
	$(GO) build -trimpath -o $(BIN_DIR)/$(BINARY) ./cmd/$(BINARY)

test:
	$(GO) test ./... -count=1

test-race:
	$(GO) test -race ./... -count=1

vet:
	$(GO) vet ./...

lint:
	$(GOLANGCI_LINT) run ./...

fmt:
	gofmt -w ./cmd ./internal ./pkg

tidy:
	$(GO) mod tidy

clean:
	rm -rf $(BIN_DIR)

run-rest-plan: build
	./$(BIN_DIR)/$(BINARY) plan \
		--rule-type examples/rest-secret-scanning/rule-type.yaml \
		--profile examples/rest-secret-scanning/profile.yaml \
		--entity examples/rest-secret-scanning/entity.yaml \
		--eval-result examples/rest-secret-scanning/eval-result.json

run-pr-plan: build
	./$(BIN_DIR)/$(BINARY) plan \
		--rule-type examples/pull-request-security-policy/rule-type.yaml \
		--profile examples/pull-request-security-policy/profile.yaml \
		--entity examples/pull-request-security-policy/entity.yaml \
		--eval-result examples/pull-request-security-policy/eval-result.json
