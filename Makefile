.PHONY: help up down test cover vet build verify tidy

help:
	@echo "Enterprise SSO & Agent Delegation Broker (Go 1.27)"
	@echo "  make tidy       - Sync go.mod and go.sum"
	@echo "  make vet        - Run go vet static analysis"
	@echo "  make test       - Run Go unit & E2E tests with race detector & coverage"
	@echo "  make cover      - Generate coverage report"
	@echo "  make build      - Build static CGO_ENABLED=0 binary (bin/broker)"
	@echo "  make verify     - Run go vet, race-enabled tests, and binary build"
	@echo "  make up         - Start PostgreSQL 18, Redis 7, and Jaeger via Docker Compose"
	@echo "  make down       - Stop Docker Compose stack"

tidy:
	go mod tidy

vet:
	go vet ./...

test:
	go test -race -cover ./internal/... ./cmd/... ./examples/...

cover:
	go test -race -coverprofile=coverage.out ./internal/... ./cmd/... ./examples/...
	go tool cover -func=coverage.out

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/broker ./cmd/broker

verify: vet test build

up:
	docker compose up -d

down:
	docker compose down
