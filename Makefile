.PHONY: help up down test test-race cover vet build verify tidy

help:
	@echo "Enterprise SSO & Agent Delegation Broker (Go 1.27)"
	@echo "  make tidy       - Sync go.mod and go.sum"
	@echo "  make vet        - Run go vet static analysis"
	@echo "  make test       - Run Go unit tests with race detector & coverage"
	@echo "  make cover      - Generate HTML coverage report"
	@echo "  make build      - Build static CGO_ENABLED=0 binary (bin/broker)"
	@echo "  make verify     - Run mandatory 5-gate verification harness"
	@echo "  make up         - Start PostgreSQL 18, Redis 7, and Jaeger via Docker Compose"
	@echo "  make down       - Stop Docker Compose stack"

tidy:
	go mod tidy

vet:
	go vet ./...

test:
	go test -race -cover ./internal/... ./cmd/...

cover:
	go test -race -coverprofile=coverage.out ./internal/... ./cmd/...
	go tool cover -func=coverage.out

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/broker ./cmd/broker

verify:
	./.agents/hooks/scripts/harness-verify.sh

up:
	docker compose up -d

down:
	docker compose down
