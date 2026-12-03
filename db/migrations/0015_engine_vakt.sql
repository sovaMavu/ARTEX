-- The engine API (docs/engine-api.md) and the vakt build's monitoring state.
-- Empty on an ARTEX that runs without ARTEX_ENGINE_ADDR.

-- The change feed: an outbox the platform pulls with POST /engine/v1/changes.
-- Rows are inserted under an advisory lock, so ids commit in order and a cursor
-- never skips a row that commits late.
CREATE TABLE IF NOT EXISTS engine_feed (
    id       BIGSERIAL PRIMARY KEY,
    type     TEXT NOT NULL,
    version  INTEGER NOT NULL DEFAULT 1,
    site_id  UUID,
    order_id UUID,
    org_id   UUID,
    at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    data     JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_engine_feed_at ON engine_feed(at);

-- Files served by GET /engine/v1/evidence/{id}. delete_after is set when the
-- finding the file proves is no longer open.
CREATE TABLE IF NOT EXISTS engine_evidence (
    id           BIGSERIAL PRIMARY KEY,
    site_id      UUID,
    incident_id  BIGINT,
    content_type TEXT NOT NULL,
    body         BYTEA NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    delete_after TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_engine_evidence_incident ON engine_evidence(incident_id);

CREATE TABLE IF NOT EXISTS vakt_sites (
    site_id       UUID PRIMARY KEY,
    org_id        UUID NOT NULL,
    host          TEXT NOT NULL,
    start_url     TEXT NOT NULL,
    state         TEXT NOT NULL CHECK (state IN ('on','off','deleted')),
    config        JSONB NOT NULL,
    config_hash   TEXT NOT NULL,
    scope_version INTEGER NOT NULL,
    -- The watched pages in effect: the config's, or the ones picked at baseline.
    pages         JSONB NOT NULL DEFAULT '[]',
    company_id    BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    rebaseline    BOOLEAN NOT NULL DEFAULT true,
    -- When the state last became on; a check's first run is spread over the hour after it.
    on_since      TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at    TIMESTAMPTZ
);

-- The page facts a diff needs, per watched page. No page bodies.
CREATE TABLE IF NOT EXISTS vakt_baselines (
    site_id    UUID NOT NULL REFERENCES vakt_sites(site_id) ON DELETE CASCADE,
    page       TEXT NOT NULL,
    facts      JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (site_id, page)
);

-- One row per check run, kept 30 days. requests lists every web-runner call of
-- the run: the engine's request log.
CREATE TABLE IF NOT EXISTS vakt_results (
    id         BIGSERIAL PRIMARY KEY,
    site_id    UUID NOT NULL REFERENCES vakt_sites(site_id) ON DELETE CASCADE,
    check_name TEXT NOT NULL,
    status     TEXT NOT NULL,
    code       TEXT NOT NULL,
    params     JSONB NOT NULL DEFAULT '{}',
    measured   JSONB NOT NULL DEFAULT '{}',
    requests   JSONB NOT NULL DEFAULT '[]',
    at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_vakt_results_site ON vakt_results(site_id, check_name, at DESC);
CREATE INDEX IF NOT EXISTS idx_vakt_results_at ON vakt_results(at);

-- Incidents: kind 'down' (the up check) and 'content' (a finding of the triage).
-- The id of a content incident is the findingId of the feed.
CREATE TABLE IF NOT EXISTS vakt_incidents (
    id        BIGSERIAL PRIMARY KEY,
    site_id   UUID NOT NULL REFERENCES vakt_sites(site_id) ON DELETE CASCADE,
    kind      TEXT NOT NULL CHECK (kind IN ('down','content')),
    page      TEXT NOT NULL DEFAULT '',
    state     TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open','accepted','rejected','closed')),
    data      JSONB NOT NULL DEFAULT '{}',
    opened_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_vakt_incidents_site ON vakt_incidents(site_id, kind, opened_at DESC);

-- Every triage and retest the engine started or refused, for the feed loop, the
-- budgets and the retest limit. task_id is NULL when no ARTEX task was started.
CREATE TABLE IF NOT EXISTS vakt_tasks (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT UNIQUE,
    site_id     UUID NOT NULL REFERENCES vakt_sites(site_id) ON DELETE CASCADE,
    incident_id BIGINT NOT NULL REFERENCES vakt_incidents(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('triage','retest')),
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at    TIMESTAMPTZ,
    tokens_in   BIGINT NOT NULL DEFAULT 0,
    tokens_out  BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_vakt_tasks_open ON vakt_tasks(site_id) WHERE ended_at IS NULL;
