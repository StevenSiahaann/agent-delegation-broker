package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/infrastructure/httpserver"
	delegationapp "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/application"
	delegationdomain "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
	delinfra "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/infrastructure"
	idinfra "github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/infrastructure"
	revocationapp "github.com/enterprise/agent-delegation-broker/internal/modules/revocation/application"
	revinfra "github.com/enterprise/agent-delegation-broker/internal/modules/revocation/infrastructure"
	"github.com/enterprise/agent-delegation-broker/internal/shared/telemetry"
	"github.com/enterprise/agent-delegation-broker/internal/shared/uuidv7"
)

type emptySessionLookup struct{}

func (emptySessionLookup) GetSessionSnapshot(_ context.Context, _, _ string, _ time.Time) (*delegationapp.SessionSnapshot, error) {
	return nil, nil
}

func main() {
	logger := telemetry.NewLogger("agent-delegation-broker", os.Stdout, os.Stderr)
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	baseURL := os.Getenv("BROKER_BASE_URL")
	if baseURL == "" {
		baseURL = "http://localhost:" + port
	}
	enableSwagger := os.Getenv("ENABLE_SWAGGER_UI") != "false"

	bootCtx := telemetry.WithTraceContext(context.Background(), telemetry.TraceContext{
		TraceID: telemetry.GenerateTraceID(),
		SpanID:  telemetry.GenerateSpanID(),
	})

	// Bootstrap default demo tenant with ephemeral runtime Ed25519 key ring
	defaultTenantID := uuidv7.MustNew()
	delStore := delinfra.NewInMemoryDelegationStore()
	delStore.PutTenant(delegationapp.TenantPolicySnapshot{
		TenantID:        defaultTenantID,
		Slug:            "default",
		RevocationEpoch: 1,
		AllowedScopes:   []string{"invoices:read", "reports:summary", "payments:transfer"},
		HighRiskScopes:  []string{"payments:transfer"},
		Active:          true,
	})
	ring := delegationdomain.NewTenantSigningKeyRing(defaultTenantID, baseURL+"/t/default")
	if _, err := ring.GenerateAndActivateKey(time.Now().UTC()); err != nil {
		logger.Error(bootCtx, "KEYRING_BOOT_ERROR", "Failed to generate initial Ed25519 signing key", map[string]any{"error": err})
		os.Exit(1)
	}
	delStore.PutKeyRing(defaultTenantID, ring)

	hitlRepo := delinfra.NewInMemoryHitlRepo()
	replayCache := idinfra.NewInMemoryReplayCache(nil)
	fastCache := revinfra.NewInMemoryRevocationBackend(revinfra.ErrFastCacheUnavailable, nil)
	authoritative := revinfra.NewInMemoryRevocationBackend(revinfra.ErrAuthoritativeStoreUnavailable, nil)
	rsRegistry := revinfra.NewInMemoryResourceServerRegistry()
	inbox := revinfra.NewInMemoryInboxStore()
	outbox := revinfra.NewInMemoryOutboxStore()

	revSvc := revocationapp.NewRevocationService(fastCache, authoritative, rsRegistry, delStore, replayCache, inbox, outbox, delStore, nil)
	delSvc := delegationapp.NewDelegationBrokerService(delStore, emptySessionLookup{}, delStore, delStore, hitlRepo, delStore, delStore, revSvc, replayCache, delStore, nil)

	brokerHTTP := httpserver.NewBrokerServer(httpserver.BrokerServerDeps{
		BaseURL:         baseURL,
		EnableSwaggerUI: enableSwagger,
		Logger:          logger,
		TenantsBySlug: map[string]httpserver.TenantRouteConfig{
			"default": {TenantID: defaultTenantID, Slug: "default"},
		},
		DelegationSvc:   delSvc,
		RevocationSvc:   revSvc,
		DelegationStore: delStore,
	})

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           brokerHTTP.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info(bootCtx, "SERVER_START", "Enterprise SSO & Agent Delegation Broker listening", map[string]any{
			"addr":        srv.Addr,
			"openapi_url": baseURL + "/api/openapi.json",
			"docs_url":    baseURL + "/api/docs",
		})
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error(bootCtx, "SERVER_FATAL", "HTTP server stopped unexpectedly", map[string]any{"error": err})
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	<-stop

	logger.Info(bootCtx, "SERVER_SHUTDOWN", "SIGTERM received; draining active connections", nil)
	shutdownCtx, cancel := context.WithTimeout(bootCtx, 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error(bootCtx, "SERVER_SHUTDOWN_ERROR", "Graceful shutdown failed", map[string]any{"error": err})
	}
}
