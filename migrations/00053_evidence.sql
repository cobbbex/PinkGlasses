-- +goose Up
-- Evidence: what a scan received, kept so the fingerprint rules can be run
-- over it again without a request (wiki/Evidence-and-Rematching.md).
--
-- Bodies and certificate chains live in object storage under their sha256
-- (evidence/<2 hex>/<sha256>, gzip). A row here is the promise that the
-- object exists: the gateway writes it after the upload succeeded, workers
-- ask it which hashes are missing, and the sweep removes objects no response
-- references any more.
CREATE TABLE evidence_blob (
    sha256     text PRIMARY KEY,
    size       int NOT NULL,            -- bytes, uncompressed
    stored     int NOT NULL,            -- bytes in the bucket, gzip
    created_at timestamptz NOT NULL DEFAULT now()
);

-- One response a web stage received from one site (service + virtual host)
-- for one path. A response that says the same as one already kept (same
-- digest: status, headers less the volatile ones, cookie names, body hash)
-- moves that row's last_seen on; one that says something new gets its own
-- row. So the newest row per path is what the site serves now, and the
-- older ones are its history.
CREATE TABLE http_evidence (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id   uuid NOT NULL REFERENCES service(id) ON DELETE CASCADE,
    host         text NOT NULL DEFAULT '',
    path         text NOT NULL,
    digest       text NOT NULL,
    status       int,
    headers      jsonb,                 -- multi-valued; Set-Cookie never kept
    cookies      text[] NOT NULL DEFAULT '{}',   -- names only
    title        text,
    cert_subject text,
    body_sha256  text,                  -- NULL: empty, or not stored
    body_size    int NOT NULL DEFAULT 0,
    truncated    boolean NOT NULL DEFAULT false,
    tls          jsonb,                 -- front page only: version, cipher, alpn, chain
    ruleset      text,                  -- the worker's fingerprint rules when captured
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (service_id, host, path, digest)
);
CREATE INDEX idx_http_evidence_site ON http_evidence (service_id, host, path, last_seen DESC);
CREATE INDEX idx_http_evidence_body ON http_evidence (body_sha256) WHERE body_sha256 IS NOT NULL;
CREATE INDEX idx_http_evidence_chain ON http_evidence ((tls->>'chain_sha256')) WHERE tls IS NOT NULL;

-- Which runs received each response. Deleting a run removes its links, and
-- a response no remaining run received goes with it (store.DeleteRun): a
-- deleted run takes what it recorded, and nothing another run saw too.
CREATE TABLE http_evidence_run (
    evidence_id uuid NOT NULL REFERENCES http_evidence(id) ON DELETE CASCADE,
    run_id      uuid NOT NULL REFERENCES scan_run(id) ON DELETE CASCADE,
    PRIMARY KEY (evidence_id, run_id)
);
CREATE INDEX idx_http_evidence_run_run ON http_evidence_run (run_id);

-- A site with evidence, and the rules it was last judged by. The re-match
-- job takes sites whose matched_ruleset is not the current one, or whose
-- evidence arrived after they were judged.
CREATE TABLE evidence_site (
    service_id      uuid NOT NULL REFERENCES service(id) ON DELETE CASCADE,
    host            text NOT NULL DEFAULT '',
    captured_at     timestamptz NOT NULL DEFAULT now(),
    matched_ruleset text,
    matched_at      timestamptz,
    PRIMARY KEY (service_id, host)
);
CREATE INDEX idx_evidence_site_due ON evidence_site (matched_ruleset, captured_at);

-- Where a technology came from: 'scan' (a worker named it while scanning)
-- or 'rematch' (the rules named it later, over kept evidence). ruleset is
-- the rules a re-match ran under. A scan's sighting outranks a re-match's:
-- once a worker has named it, it stays 'scan'.
ALTER TABLE technology ADD COLUMN source  text NOT NULL DEFAULT 'scan';
ALTER TABLE technology ADD COLUMN ruleset text;

-- +goose Down
ALTER TABLE technology DROP COLUMN IF EXISTS ruleset;
ALTER TABLE technology DROP COLUMN IF EXISTS source;
DROP TABLE IF EXISTS evidence_site;
DROP TABLE IF EXISTS http_evidence_run;
DROP TABLE IF EXISTS http_evidence;
DROP TABLE IF EXISTS evidence_blob;
