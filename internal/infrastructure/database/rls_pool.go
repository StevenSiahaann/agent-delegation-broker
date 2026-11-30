package database

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PoolConfig enforces Rule 04 defensive connection pool sizing & query timeouts.
type PoolConfig struct {
	DatabaseURL              string
	MaxConns                 int32
	StatementTimeoutMs       int
	LockTimeoutMs            int
	IdleInTxSessionTimeoutMs int
}

// NewBrokerPool initializes a PostgreSQL 18 pgxpool with defensive session timeouts.
func NewBrokerPool(ctx context.Context, cfg PoolConfig) (*pgxpool.Pool, error) {
	poolCfg, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}

	maxConns := cfg.MaxConns
	if maxConns <= 0 {
		maxConns = 10
	}
	stmtMs := cfg.StatementTimeoutMs
	if stmtMs <= 0 {
		stmtMs = 5000
	}
	lockMs := cfg.LockTimeoutMs
	if lockMs <= 0 {
		lockMs = 2000
	}
	idleTxMs := cfg.IdleInTxSessionTimeoutMs
	if idleTxMs <= 0 {
		idleTxMs = 10000
	}

	poolCfg.MaxConns = maxConns
	poolCfg.MaxConnIdleTime = 30 * time.Second
	poolCfg.ConnConfig.ConnectTimeout = 3 * time.Second
	poolCfg.ConnConfig.RuntimeParams["statement_timeout"] = fmt.Sprintf("%dms", stmtMs)
	poolCfg.ConnConfig.RuntimeParams["lock_timeout"] = fmt.Sprintf("%dms", lockMs)
	poolCfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = fmt.Sprintf("%dms", idleTxMs)

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create pgx pool: %w", err)
	}
	return pool, nil
}

// WithTenantTx runs fn inside an ACID transaction with PostgreSQL FORCE RLS bound
// strictly to a verified tenant UUID via `set_config('app.current_tenant_id', $1, true)` (Rule 18).
func WithTenantTx(
	ctx context.Context,
	pool *pgxpool.Pool,
	tenantID string,
	fn func(ctx context.Context, tx pgx.Tx) error,
) error {
	if _, err := uuid.Parse(tenantID); err != nil {
		return fmt.Errorf("invalid tenant UUID for RLS transaction: %w", err)
	}

	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin tenant transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if _, err := tx.Exec(ctx, "SELECT set_config('app.current_tenant_id', $1, true)", tenantID); err != nil {
		return fmt.Errorf("bind app.current_tenant_id: %w", err)
	}

	if err := fn(ctx, tx); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tenant transaction: %w", err)
	}
	return nil
}

