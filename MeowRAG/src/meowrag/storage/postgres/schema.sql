-- MeowRAG Production PostgreSQL 16 Authoritative Schema
-- Enforces tenant & ACL isolation at BOTH SQL WHERE and Row-Level Security (RLS) layers.

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ---------------------------------------------------------------------------
-- 0. Lightweight Schema Version Ledger (Wave C-05)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS meow_schema_versions (
    component   TEXT        PRIMARY KEY,
    version     INTEGER     NOT NULL,
    description TEXT        NOT NULL DEFAULT '',
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS store_metadata (
    meta_key    TEXT        PRIMARY KEY,
    meta_value  TEXT        NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- 1. Authoritative Documents Table
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS documents (
    tenant_id      TEXT        NOT NULL,
    doc_id         TEXT        NOT NULL,
    title          TEXT        NOT NULL,
    category       TEXT        NOT NULL DEFAULT 'general',
    content        TEXT        NOT NULL,
    acl_roles      TEXT[]      NOT NULL DEFAULT ARRAY['public']::TEXT[],
    version        INTEGER     NOT NULL DEFAULT 1 CHECK (version >= 1),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    content_hash   TEXT        NOT NULL,
    status         TEXT        NOT NULL DEFAULT 'READY',
    taint_level    TEXT        NOT NULL DEFAULT 'TRUSTED',
    metadata       JSONB       NOT NULL DEFAULT '{}'::JSONB,
    PRIMARY KEY (tenant_id, doc_id)
);

CREATE INDEX IF NOT EXISTS idx_documents_tenant_cat ON documents (tenant_id, category);
CREATE INDEX IF NOT EXISTS idx_documents_acl_gin    ON documents USING GIN (acl_roles);

-- ---------------------------------------------------------------------------
-- 2. Chunks & Hybrid Search Index (pgvector HNSW + FTS GIN)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS chunks (
    tenant_id      TEXT        NOT NULL,
    chunk_id       TEXT        NOT NULL,
    doc_id         TEXT        NOT NULL,
    title          TEXT        NOT NULL DEFAULT '',
    section_path   TEXT        NOT NULL DEFAULT '',
    content        TEXT        NOT NULL,
    index_text     TEXT        NOT NULL DEFAULT '',
    search_tokens  TEXT        NOT NULL DEFAULT '',
    start_line     INTEGER     NOT NULL DEFAULT 1,
    end_line       INTEGER     NOT NULL DEFAULT 1,
    page_no        INTEGER,
    acl_roles      TEXT[]      NOT NULL DEFAULT ARRAY['public']::TEXT[],
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    content_hash   TEXT        NOT NULL,
    embedding      vector,
    fts_tsv        TSVECTOR GENERATED ALWAYS AS (
        to_tsvector(
            'simple',
            coalesce(
                nullif(search_tokens, ''),
                coalesce(nullif(index_text, ''), coalesce(title, '') || ' ' || coalesce(section_path, '') || ' ' || coalesce(content, ''))
            )
        )
    ) STORED,
    taint_level    TEXT        NOT NULL DEFAULT 'TRUSTED',
    metadata       JSONB       NOT NULL DEFAULT '{}'::JSONB,
    PRIMARY KEY (tenant_id, chunk_id),
    FOREIGN KEY (tenant_id, doc_id) REFERENCES documents (tenant_id, doc_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_chunks_tenant_doc  ON chunks (tenant_id, doc_id);
CREATE INDEX IF NOT EXISTS idx_chunks_acl_gin     ON chunks USING GIN (acl_roles);
CREATE INDEX IF NOT EXISTS idx_chunks_fts_gin     ON chunks USING GIN (fts_tsv);
-- Note: Create fixed-dimension HNSW index once your embedding provider dimension is pinned, e.g.:
-- CREATE INDEX IF NOT EXISTS idx_chunks_embed_hnsw ON chunks USING hnsw ((embedding::vector(1536)) vector_cosine_ops);

-- ---------------------------------------------------------------------------
-- 3. Track 0 Structured Business Catalog (Enterprise SKU Catalog)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sku_catalog (
    tenant_id       TEXT           NOT NULL,
    sku             TEXT           NOT NULL,
    name            TEXT           NOT NULL,
    category        TEXT           NOT NULL,
    list_price_cny  NUMERIC(12, 2) NOT NULL,
    stock_qty       INTEGER        NOT NULL CHECK (stock_qty >= 0),
    warranty_years  INTEGER        NOT NULL CHECK (warranty_years >= 0),
    updated_at      TIMESTAMPTZ    NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, sku)
);

-- ---------------------------------------------------------------------------
-- 4. Multi-Replica User Memories (Phase 2) + Bi-Temporal Validity
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_memories (
    tenant_id      TEXT        NOT NULL,
    memory_id      TEXT        NOT NULL,
    scope          TEXT        NOT NULL, -- session | user: | app: | temp:
    owner_id       TEXT        NOT NULL,
    content        TEXT        NOT NULL,
    version        INTEGER     NOT NULL DEFAULT 1,
    superseded_by  TEXT,
    valid_from     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    valid_to       TIMESTAMPTZ,
    embedding      vector,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, memory_id)
);

-- ---------------------------------------------------------------------------
-- 5. L2 Approval Tickets (Optimistic Locking + Idempotency Key)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS approval_tickets (
    tenant_id         TEXT        NOT NULL,
    ticket_id         TEXT        NOT NULL,
    idempotency_key   TEXT        NOT NULL,
    target_doc_id     TEXT,
    expected_version  INTEGER     NOT NULL DEFAULT 1,
    action_type       TEXT        NOT NULL,
    payload_jcs       TEXT        NOT NULL,
    status            TEXT        NOT NULL DEFAULT 'PENDING',
    human_receipt     JSONB,
    agent_receipt     JSONB,
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, ticket_id),
    UNIQUE (tenant_id, idempotency_key)
);

-- ---------------------------------------------------------------------------
-- 6. Monotonic Run Events (SSE Last-Event-ID durable fallback)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS run_events (
    run_id       TEXT        NOT NULL,
    seq          INTEGER     NOT NULL,
    tenant_id    TEXT        NOT NULL,
    event_type   TEXT        NOT NULL,
    payload      JSONB       NOT NULL DEFAULT '{}'::JSONB,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (run_id, seq)
);

-- ---------------------------------------------------------------------------
-- 7. Row-Level Security (RLS) — Defense-in-Depth Tenant & ACL Isolation
--    Enforced with FORCE ROW LEVEL SECURITY + WITH CHECK + NULLIF fail-closed on ALL 6 tenant tables!
-- ---------------------------------------------------------------------------
ALTER TABLE documents        ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents        FORCE  ROW LEVEL SECURITY;
ALTER TABLE chunks           ENABLE ROW LEVEL SECURITY;
ALTER TABLE chunks           FORCE  ROW LEVEL SECURITY;
ALTER TABLE sku_catalog      ENABLE ROW LEVEL SECURITY;
ALTER TABLE sku_catalog      FORCE  ROW LEVEL SECURITY;
ALTER TABLE user_memories    ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_memories    FORCE  ROW LEVEL SECURITY;
ALTER TABLE approval_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_tickets FORCE  ROW LEVEL SECURITY;
ALTER TABLE run_events       ENABLE ROW LEVEL SECURITY;
ALTER TABLE run_events       FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS documents_tenant_acl_policy ON documents;
CREATE POLICY documents_tenant_acl_policy ON documents
    USING (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
        AND (
            'public' = ANY(acl_roles)
            OR 'admin' = ANY(string_to_array(coalesce(current_setting('app.acl_roles', true), ''), ','))
            OR acl_roles && string_to_array(coalesce(current_setting('app.acl_roles', true), ''), ',')
        )
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    );

DROP POLICY IF EXISTS chunks_tenant_acl_policy ON chunks;
CREATE POLICY chunks_tenant_acl_policy ON chunks
    USING (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
        AND (
            'public' = ANY(acl_roles)
            OR 'admin' = ANY(string_to_array(coalesce(current_setting('app.acl_roles', true), ''), ','))
            OR acl_roles && string_to_array(coalesce(current_setting('app.acl_roles', true), ''), ',')
        )
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    );

DROP POLICY IF EXISTS sku_catalog_tenant_policy ON sku_catalog;
CREATE POLICY sku_catalog_tenant_policy ON sku_catalog
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS user_memories_tenant_policy ON user_memories;
CREATE POLICY user_memories_tenant_policy ON user_memories
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS approval_tickets_tenant_policy ON approval_tickets;
CREATE POLICY approval_tickets_tenant_policy ON approval_tickets
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS run_events_tenant_policy ON run_events;
CREATE POLICY run_events_tenant_policy ON run_events
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
