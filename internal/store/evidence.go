package store

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

// Evidence: the responses scans kept, and the bookkeeping the re-match job
// runs on. Schema and reasoning in migrations/00053_evidence.sql and
// wiki/Evidence-and-Rematching.md.

// MissingEvidenceBlobs returns the hashes, of those given, that have no blob.
func (s *Store) MissingEvidenceBlobs(ctx context.Context, shas []string) ([]string, error) {
	missing := []string{}
	if len(shas) == 0 {
		return missing, nil
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT x FROM unnest($1::text[]) AS x
		WHERE NOT EXISTS (SELECT 1 FROM evidence_blob b WHERE b.sha256 = x)`, shas)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return nil, err
		}
		missing = append(missing, sha)
	}
	return missing, rows.Err()
}

// RecordEvidenceBlob notes that a blob is in the bucket.
func (s *Store) RecordEvidenceBlob(ctx context.Context, sha string, size, stored int) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO evidence_blob (sha256, size, stored) VALUES ($1,$2,$3)
		ON CONFLICT (sha256) DO NOTHING`, sha, size, stored)
	return err
}

// RecordHTTPEvidence keeps one response a site gave in a run. A response
// with a digest the site already has refreshes that row; the site is marked
// as having new evidence, which puts it in front of the re-match job.
func (s *Store) RecordHTTPEvidence(ctx context.Context, serviceID, runID uuid.UUID, host string, e scanproto.HTTPEvidence, digest string, at time.Time) error {
	var hdr, tlsDoc []byte
	if len(e.Headers) > 0 {
		h := http.Header{}
		for k, vs := range e.Headers {
			// Never kept, whatever a worker sends: a cookie's value is a session.
			if http.CanonicalHeaderKey(k) == "Set-Cookie" {
				continue
			}
			for _, v := range vs {
				h.Add(k, v)
			}
		}
		hdr, _ = json.Marshal(h)
	}
	if e.TLS != nil {
		tlsDoc, _ = json.Marshal(e.TLS)
	}
	cookies := e.Cookies
	if cookies == nil {
		cookies = []string{}
	}
	batch := &pgx.Batch{}
	batch.Queue(`
		WITH kept AS (
		  INSERT INTO http_evidence (service_id, host, path, digest, status, headers, cookies, title,
		    cert_subject, body_sha256, body_size, truncated, tls, ruleset, first_seen, last_seen)
		  VALUES ($1,$2,$3,$4,NULLIF($5,0),$6,$7,NULLIF($8,''),NULLIF($9,''),NULLIF($10,''),$11,$12,$13,NULLIF($14,''),$15,$15)
		  ON CONFLICT (service_id, host, path, digest) DO UPDATE SET
		    last_seen = GREATEST(http_evidence.last_seen, EXCLUDED.last_seen),
		    -- A body that could not be stored the first time may have been now.
		    body_sha256 = COALESCE(http_evidence.body_sha256, EXCLUDED.body_sha256)
		  RETURNING id)
		INSERT INTO http_evidence_run (evidence_id, run_id)
		SELECT id, $16 FROM kept
		ON CONFLICT DO NOTHING`,
		serviceID, host, e.Path, digest, e.Status, hdr, cookies, e.Title,
		e.CertSubject, e.BodySHA256, e.BodySize, e.Truncated, tlsDoc, e.Ruleset, at, runID)
	batch.Queue(`
		INSERT INTO evidence_site (service_id, host, captured_at) VALUES ($1,$2,$3)
		ON CONFLICT (service_id, host) DO UPDATE SET
		  captured_at = GREATEST(evidence_site.captured_at, EXCLUDED.captured_at)`,
		serviceID, host, at)
	return s.Pool.SendBatch(ctx, batch).Close()
}

// EvidenceSite is a site the re-match job has to judge.
type EvidenceSite struct {
	ServiceID  uuid.UUID
	Host       string
	CapturedAt time.Time
}

// SitesToRematch returns sites not yet judged by ruleset, or with evidence
// newer than their last judgement, oldest evidence first.
func (s *Store) SitesToRematch(ctx context.Context, ruleset string, limit int) ([]EvidenceSite, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT service_id, host, captured_at FROM evidence_site
		WHERE matched_ruleset IS DISTINCT FROM $1 OR matched_at < captured_at
		ORDER BY captured_at
		LIMIT $2`, ruleset, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EvidenceSite
	for rows.Next() {
		var e EvidenceSite
		if err := rows.Scan(&e.ServiceID, &e.Host, &e.CapturedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RematchBacklog counts the sites still to be judged by ruleset, and all
// sites with evidence.
func (s *Store) RematchBacklog(ctx context.Context, ruleset string) (pending, total int, err error) {
	err = s.Pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE matched_ruleset IS DISTINCT FROM $1 OR matched_at < captured_at), count(*)
		FROM evidence_site`, ruleset).Scan(&pending, &total)
	return
}

// MarkSiteMatched records that a site was judged by ruleset. `seen` is the
// captured_at the judgement covered: evidence that arrived while it ran
// keeps the site due.
func (s *Store) MarkSiteMatched(ctx context.Context, serviceID uuid.UUID, host, ruleset string, seen time.Time) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE evidence_site SET matched_ruleset=$3, matched_at=$4
		WHERE service_id=$1 AND host=$2`, serviceID, host, ruleset, seen)
	return err
}

// StoredResponse is one kept response, as the API lists it and as the
// re-match job reads it (with the body fetched separately by BodySHA256).
type StoredResponse struct {
	ID          uuid.UUID       `json:"id"`
	ServiceID   uuid.UUID       `json:"service_id"`
	Host        string          `json:"host"`
	Path        string          `json:"path"`
	Status      *int            `json:"status,omitempty"`
	Headers     json.RawMessage `json:"headers,omitempty"`
	Cookies     []string        `json:"cookies"`
	Title       *string         `json:"title,omitempty"`
	CertSubject *string         `json:"cert_subject,omitempty"`
	BodySHA256  *string         `json:"body_sha256,omitempty"`
	BodySize    int             `json:"body_size"`
	Truncated   bool            `json:"truncated"`
	TLS         json.RawMessage `json:"tls,omitempty"`
	Ruleset     *string         `json:"ruleset,omitempty"`
	FirstSeen   time.Time       `json:"first_seen"`
	LastSeen    time.Time       `json:"last_seen"`
}

const storedResponseCols = `id, service_id, host, path, status, headers, cookies, title, cert_subject,
	body_sha256, body_size, truncated, tls, ruleset, first_seen, last_seen`

func scanStoredResponse(row pgx.Row) (StoredResponse, error) {
	var r StoredResponse
	err := row.Scan(&r.ID, &r.ServiceID, &r.Host, &r.Path, &r.Status, &r.Headers, &r.Cookies, &r.Title,
		&r.CertSubject, &r.BodySHA256, &r.BodySize, &r.Truncated, &r.TLS, &r.Ruleset, &r.FirstSeen, &r.LastSeen)
	return r, err
}

func (s *Store) storedResponses(ctx context.Context, sql string, args ...any) ([]StoredResponse, error) {
	rows, err := s.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StoredResponse{}
	for rows.Next() {
		r, err := scanStoredResponse(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SiteResponses is what a site serves now, as far as the kept evidence
// says: the newest response for each path, front page first.
func (s *Store) SiteResponses(ctx context.Context, serviceID uuid.UUID, host string) ([]StoredResponse, error) {
	return s.storedResponses(ctx, `
		SELECT `+storedResponseCols+` FROM (
		  SELECT DISTINCT ON (path) * FROM http_evidence
		  WHERE service_id=$1 AND host=$2
		  ORDER BY path, last_seen DESC
		) latest
		ORDER BY (path = '/') DESC, first_seen, path`, serviceID, host)
}

// ServiceResponses lists every kept response of a service, every host and
// every version of each, newest first, for the host page.
func (s *Store) ServiceResponses(ctx context.Context, serviceID uuid.UUID, limit int) ([]StoredResponse, error) {
	return s.storedResponses(ctx, `
		SELECT `+storedResponseCols+` FROM http_evidence
		WHERE service_id=$1
		ORDER BY host, (path = '/') DESC, path, last_seen DESC
		LIMIT $2`, serviceID, limit)
}

// StoredResponseByID returns one kept response, or pgx.ErrNoRows.
func (s *Store) StoredResponseByID(ctx context.Context, id uuid.UUID) (StoredResponse, error) {
	return scanStoredResponse(s.Pool.QueryRow(ctx,
		`SELECT `+storedResponseCols+` FROM http_evidence WHERE id=$1`, id))
}

// OrphanEvidenceBlobs returns blobs older than grace that no kept response
// references. The grace covers the window between a worker uploading a body
// and its result batch, which names it, being ingested.
func (s *Store) OrphanEvidenceBlobs(ctx context.Context, grace time.Duration, limit int) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT b.sha256 FROM evidence_blob b
		WHERE b.created_at < now() - make_interval(secs => $1)
		  AND NOT EXISTS (SELECT 1 FROM http_evidence e WHERE e.body_sha256 = b.sha256)
		  AND NOT EXISTS (SELECT 1 FROM http_evidence e WHERE e.tls IS NOT NULL AND e.tls->>'chain_sha256' = b.sha256)
		LIMIT $2`, grace.Seconds(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return nil, err
		}
		out = append(out, sha)
	}
	return out, rows.Err()
}

// ForgetEvidenceBlob removes a blob's row once its object is gone.
func (s *Store) ForgetEvidenceBlob(ctx context.Context, sha string) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM evidence_blob WHERE sha256=$1`, sha)
	return err
}
