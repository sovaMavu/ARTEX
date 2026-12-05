-- The sec build of the engine API (docs/engine-api.md §6): one row per
-- security-check order, and what the feed has sent about it. Empty on an ARTEX
-- that runs without ARTEX_ENGINE_BUILD=sec.

CREATE TABLE IF NOT EXISTS sec_orders (
    order_id           UUID PRIMARY KEY,
    org_id             UUID NOT NULL,
    hosts              JSONB NOT NULL,
    profile            TEXT NOT NULL CHECK (profile IN ('passive','standard')),
    window_start       TIMESTAMPTZ NOT NULL,
    window_end         TIMESTAMPTZ NOT NULL,
    authorisation_hash TEXT NOT NULL,
    -- Who staff calls about the order: { name, phone }. Never in a task prompt.
    contact            JSONB NOT NULL,
    company_id         BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    task_id            BIGINT UNIQUE,
    state              TEXT NOT NULL DEFAULT 'started' CHECK (state IN ('started','finished','stopped','failed')),
    -- customer | staff: who called the stop route.
    stopped_by         TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at           TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_sec_orders_open ON sec_orders(window_end) WHERE state = 'started';

-- The last state of each ARTEX finding of an order's task the feed sent, so a
-- change of its status, severity or summary is sent again.
CREATE TABLE IF NOT EXISTS sec_findings (
    finding_id BIGINT PRIMARY KEY,
    order_id   UUID NOT NULL REFERENCES sec_orders(order_id) ON DELETE CASCADE,
    sent_hash  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sec_findings_order ON sec_findings(order_id);

-- The retests the engine started (finding_retests.id); sent once the outcome
-- went out.
CREATE TABLE IF NOT EXISTS sec_retests (
    retest_id  BIGINT PRIMARY KEY,
    order_id   UUID NOT NULL REFERENCES sec_orders(order_id) ON DELETE CASCADE,
    finding_id BIGINT NOT NULL,
    sent       BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS idx_sec_retests_open ON sec_retests(order_id) WHERE NOT sent;
