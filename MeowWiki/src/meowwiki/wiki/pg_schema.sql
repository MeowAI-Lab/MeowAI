-- MeowRAG Standalone Enterprise LLM Wiki — Production PostgreSQL 16 Authoritative Schema
-- Zero dependency on pgvector or Embedding models; enforces Tenant & ACL RLS on all tables.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 0. Lightweight Schema Version Ledger (Wave C-05)
CREATE TABLE IF NOT EXISTS meow_schema_versions (
    component   TEXT        PRIMARY KEY,
    version     INTEGER     NOT NULL,
    description TEXT        NOT NULL DEFAULT '',
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 1. Immutable Primary Sources (`raw/sources/`)
CREATE TABLE IF NOT EXISTS wiki_raw_sources (
    tenant_id    TEXT        NOT NULL,
    source_id    TEXT        NOT NULL,
    title        TEXT        NOT NULL,
    rel_path     TEXT        NOT NULL,
    category     TEXT        NOT NULL DEFAULT 'general',
    content      TEXT        NOT NULL,
    acl_roles    TEXT[]      NOT NULL DEFAULT ARRAY['public']::TEXT[],
    content_hash TEXT        NOT NULL,
    taint_level  TEXT        NOT NULL DEFAULT 'TRUSTED',
    metadata     JSONB       NOT NULL DEFAULT '{}'::JSONB,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, source_id)
);

CREATE INDEX IF NOT EXISTS idx_wiki_raw_acl ON wiki_raw_sources USING GIN (acl_roles);

-- 2. Compiled Wiki Pages (`wiki/`) with GIN Full-Text Search
CREATE TABLE IF NOT EXISTS wiki_pages (
    tenant_id           TEXT        NOT NULL,
    slug                TEXT        NOT NULL,
    page_id             TEXT        NOT NULL,
    title               TEXT        NOT NULL,
    page_type           TEXT        NOT NULL,
    summary             TEXT        NOT NULL DEFAULT '',
    aliases             TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    tags                TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    status              TEXT        NOT NULL DEFAULT 'active',
    confidence          TEXT        NOT NULL DEFAULT 'high',
    sources             TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    acl_roles           TEXT[]      NOT NULL DEFAULT ARRAY['public']::TEXT[],
    locked_by_human     BOOLEAN     NOT NULL DEFAULT FALSE,
    valid_from          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    valid_to            TIMESTAMPTZ,
    git_commit_sha      TEXT,
    version             INTEGER     NOT NULL DEFAULT 1 CHECK (version >= 1),
    body                TEXT        NOT NULL,
    markdown            TEXT        NOT NULL,
    search_tokens       TEXT        NOT NULL DEFAULT '',
    fts_tsv             TSVECTOR GENERATED ALWAYS AS (
        to_tsvector('simple', coalesce(title, '') || ' ' || coalesce(summary, '') || ' ' || coalesce(search_tokens, ''))
    ) STORED,
    human_locked_hashes JSONB       NOT NULL DEFAULT '[]'::JSONB,
    source_sha256       TEXT        NOT NULL,
    line_count          INTEGER     NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_verified       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_wiki_pages_acl   ON wiki_pages USING GIN (acl_roles);
CREATE INDEX IF NOT EXISTS idx_wiki_pages_tags  ON wiki_pages USING GIN (tags);
CREATE INDEX IF NOT EXISTS idx_wiki_pages_fts   ON wiki_pages USING GIN (fts_tsv);

-- 3. Explicit Wikilink Graph Edges (`[[target]]`)
CREATE TABLE IF NOT EXISTS wiki_page_links (
    tenant_id   TEXT NOT NULL,
    source_slug TEXT NOT NULL,
    target_slug TEXT NOT NULL,
    PRIMARY KEY (tenant_id, source_slug, target_slug),
    FOREIGN KEY (tenant_id, source_slug) REFERENCES wiki_pages (tenant_id, slug) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_wiki_links_target ON wiki_page_links (tenant_id, target_slug);

-- 4. Source-to-Page Contribution Ledger (Incremental Compile & Deletion Cascade)
CREATE TABLE IF NOT EXISTS wiki_contributions (
    tenant_id     TEXT        NOT NULL,
    source_id     TEXT        NOT NULL,
    page_slug     TEXT        NOT NULL,
    source_sha256 TEXT        NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, source_id, page_slug),
    FOREIGN KEY (tenant_id, page_slug) REFERENCES wiki_pages (tenant_id, slug) ON DELETE CASCADE
);

-- 5. Immutable Page Revision History (1-Click Rollback)
CREATE TABLE IF NOT EXISTS wiki_page_revisions (
    tenant_id   TEXT        NOT NULL,
    revision_id TEXT        NOT NULL,
    slug        TEXT        NOT NULL,
    version     INTEGER     NOT NULL,
    markdown    TEXT        NOT NULL,
    reason      TEXT        NOT NULL DEFAULT 'update',
    author_id   TEXT        NOT NULL DEFAULT 'system',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, revision_id)
);

CREATE INDEX IF NOT EXISTS idx_wiki_rev_slug ON wiki_page_revisions (tenant_id, slug, version DESC);

-- 6. HITL Review Queue
CREATE TABLE IF NOT EXISTS wiki_review_queue (
    tenant_id    TEXT        NOT NULL,
    review_id    TEXT        NOT NULL,
    kind         TEXT        NOT NULL,
    slug         TEXT        NOT NULL,
    severity     TEXT        NOT NULL DEFAULT 'MEDIUM',
    summary      TEXT        NOT NULL,
    diff_preview TEXT        NOT NULL DEFAULT '',
    status       TEXT        NOT NULL DEFAULT 'open',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at  TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, review_id)
);

-- 7. Append-Only Episodic Changelog (`wiki/log.md`)
CREATE TABLE IF NOT EXISTS wiki_log_entries (
    tenant_id      TEXT        NOT NULL,
    entry_id       TEXT        NOT NULL,
    operation      TEXT        NOT NULL,
    summary        TEXT        NOT NULL,
    affected_slugs TEXT[]      NOT NULL DEFAULT ARRAY[]::TEXT[],
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, entry_id)
);

-- 8. Row-Level Security (RLS) Defense-in-Depth — FORCE RLS + WITH CHECK + NULLIF on ALL 7 tables
ALTER TABLE wiki_raw_sources    ENABLE ROW LEVEL SECURITY;
ALTER TABLE wiki_raw_sources    FORCE  ROW LEVEL SECURITY;
ALTER TABLE wiki_pages          ENABLE ROW LEVEL SECURITY;
ALTER TABLE wiki_pages          FORCE  ROW LEVEL SECURITY;
ALTER TABLE wiki_page_links     ENABLE ROW LEVEL SECURITY;
ALTER TABLE wiki_page_links     FORCE  ROW LEVEL SECURITY;
ALTER TABLE wiki_contributions  ENABLE ROW LEVEL SECURITY;
ALTER TABLE wiki_contributions  FORCE  ROW LEVEL SECURITY;
ALTER TABLE wiki_page_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE wiki_page_revisions FORCE  ROW LEVEL SECURITY;
ALTER TABLE wiki_review_queue   ENABLE ROW LEVEL SECURITY;
ALTER TABLE wiki_review_queue   FORCE  ROW LEVEL SECURITY;
ALTER TABLE wiki_log_entries    ENABLE ROW LEVEL SECURITY;
ALTER TABLE wiki_log_entries    FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS wiki_raw_acl_policy ON wiki_raw_sources;
CREATE POLICY wiki_raw_acl_policy ON wiki_raw_sources
    USING (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
        AND (
            'public' = ANY(acl_roles)
            OR acl_roles && string_to_array(coalesce(current_setting('app.acl_roles', true), ''), ',')
        )
    )
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS wiki_pages_acl_policy ON wiki_pages;
CREATE POLICY wiki_pages_acl_policy ON wiki_pages
    USING (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
        AND (
            'public' = ANY(acl_roles)
            OR acl_roles && string_to_array(coalesce(current_setting('app.acl_roles', true), ''), ',')
        )
    )
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS wiki_links_tenant_policy ON wiki_page_links;
CREATE POLICY wiki_links_tenant_policy ON wiki_page_links
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS wiki_contrib_tenant_policy ON wiki_contributions;
CREATE POLICY wiki_contrib_tenant_policy ON wiki_contributions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS wiki_revs_tenant_policy ON wiki_page_revisions;
CREATE POLICY wiki_revs_tenant_policy ON wiki_page_revisions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS wiki_reviews_tenant_policy ON wiki_review_queue;
CREATE POLICY wiki_reviews_tenant_policy ON wiki_review_queue
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS wiki_logs_tenant_policy ON wiki_log_entries;
CREATE POLICY wiki_logs_tenant_policy ON wiki_log_entries
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
