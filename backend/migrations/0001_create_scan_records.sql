-- Initial PostgreSQL schema for LinkShield scan metadata.
-- This migration has already been applied to the Neon production database.
-- It is retained as the version-controlled reference for the table structure.
-- Never add submitted passwords, API keys, database URLs, or raw secrets here.

CREATE TABLE IF NOT EXISTS scan_records (
    -- UUID identifies each scan without exposing a sequential record number.
    id UUID PRIMARY KEY,

    -- Restrict records to the two product modules agreed for LinkShield.
    scan_type VARCHAR(32) NOT NULL
        CHECK (scan_type IN ('link', 'password_audit')),

    -- Record the scanned URL or audit target; never store secret payloads.
    target TEXT NOT NULL,

    -- Track whether a scan is waiting, completed, or failed.
    status VARCHAR(16) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'completed', 'failed')),

    -- Risk scores are optional and, when present, must be between 0 and 100.
    risk_score INTEGER NULL
        CHECK (risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)),

    -- Store structured, non-secret findings as PostgreSQL JSONB.
    findings JSONB NOT NULL DEFAULT '{}'::jsonb,

    -- PostgreSQL supplies the creation time so records use the database clock.
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Remains empty until the scan has reached a terminal state.
    completed_at TIMESTAMPTZ NULL
);

-- Supports efficient newest-first scan history queries.
CREATE INDEX IF NOT EXISTS ix_scan_records_created_at
    ON scan_records (created_at DESC);
