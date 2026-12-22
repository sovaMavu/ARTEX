-- What the vakt engine learns about a site at its first looks, the runs staff and
-- customers ask for, and the day summaries it has sent.

ALTER TABLE vakt_sites
    -- The word and text length the front page is recognised by; NULL until the first good look.
    ADD COLUMN IF NOT EXISTS front    JSONB,
    -- The name servers, mail servers and SPF record the site's domain had at the first look.
    ADD COLUMN IF NOT EXISTS dns      JSONB,
    -- The last Oslo day whose site.day event is written.
    ADD COLUMN IF NOT EXISTS day_sent DATE;

-- Checks asked for by hand: the daily limit counts them, and the next result of
-- the check is always reported. done_at is set when that result is written.
CREATE TABLE IF NOT EXISTS vakt_runs (
    id         BIGSERIAL PRIMARY KEY,
    site_id    UUID NOT NULL REFERENCES vakt_sites(site_id) ON DELETE CASCADE,
    check_name TEXT NOT NULL,
    at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    done_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_vakt_runs_site ON vakt_runs(site_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_vakt_runs_open ON vakt_runs(site_id, check_name) WHERE done_at IS NULL;
