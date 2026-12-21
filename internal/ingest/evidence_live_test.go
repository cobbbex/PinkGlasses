package ingest

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"

	"github.com/cobbbex/pinkglasses/internal/evidence"
	"github.com/cobbbex/pinkglasses/internal/scanproto"
	"github.com/cobbbex/pinkglasses/internal/store"
)

// An evidence observation becomes a kept response: filed under the service
// and the virtual host as ingest normalises every name, with a digest the
// control plane computed itself (a worker's claim is not trusted), with a
// cookie value dropped even if a worker sent one, linked to its run, and
// with its site queued for the re-match job. Malformed ones are skipped
// without failing the batch. Runs only when ASM_TEST_DATABASE_URL is set.
func TestEvidenceIngestLive(t *testing.T) {
	dbURL := os.Getenv("ASM_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("ASM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var scope, run uuid.UUID
	if err := st.Pool.QueryRow(ctx, `INSERT INTO scope (name) VALUES ('ingest evidence test') RETURNING id`).Scan(&scope); err != nil {
		t.Fatal(err)
	}
	defer st.Pool.Exec(ctx, `DELETE FROM scope WHERE id=$1`, scope)
	_ = st.Pool.QueryRow(ctx, `INSERT INTO scan_run (scope_id, status) VALUES ($1,'running') RETURNING id`, scope).Scan(&run)

	e := scanproto.HTTPEvidence{Path: "/", Status: 200, BodySHA256: "ab", BodySize: 10,
		Headers: map[string][]string{"Server": {"nginx"}, "Set-Cookie": {"sid=SECRET-SESSION"}},
		Cookies: []string{"sid"}, Ruleset: "worker-rules"}
	obs := []scanproto.Observation{
		{Type: scanproto.ObsEvidence, IP: "192.0.2.123", Port: 443, Host: "WWW.Example.ORG.", Evidence: &e},
		{Type: scanproto.ObsEvidence, IP: "192.0.2.123", Port: 443},                                      // no evidence
		{Type: scanproto.ObsEvidence, Port: 443, Evidence: &e},                                           // no address
		{Type: scanproto.ObsEvidence, IP: "192.0.2.123", Port: 443, Evidence: &scanproto.HTTPEvidence{}}, // no path
	}
	if _, err := New(st).Process(ctx, run, nil, scanproto.StageTechDetect, obs); err != nil {
		t.Fatal(err)
	}

	var n int
	var host, digest, ruleset string
	var headers json.RawMessage
	var linked bool
	err = st.Pool.QueryRow(ctx, `
		SELECT count(*) OVER (), e.host, e.digest, e.ruleset, e.headers,
		       EXISTS (SELECT 1 FROM http_evidence_run r WHERE r.evidence_id = e.id AND r.run_id = $2)
		FROM http_evidence e JOIN service sv ON sv.id = e.service_id JOIN ip_address a ON a.id = sv.ip_id
		WHERE a.scope_id = $1`, scope, run).Scan(&n, &host, &digest, &ruleset, &headers, &linked)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d kept responses, want 1 (malformed ones skipped)", n)
	}
	if host != "www.example.org" {
		t.Errorf("host %q, want it normalised like every other name", host)
	}
	if digest != evidence.Digest(e) {
		t.Error("the digest is not the control plane's")
	}
	if ruleset != "worker-rules" || !linked {
		t.Errorf("ruleset %q, linked to run %v", ruleset, linked)
	}
	if len(headers) == 0 || containsSecret(headers) {
		t.Errorf("a cookie value was kept: %s", headers)
	}
	var due bool
	_ = st.Pool.QueryRow(ctx, `
		SELECT matched_ruleset IS NULL FROM evidence_site es JOIN service sv ON sv.id = es.service_id
		JOIN ip_address a ON a.id = sv.ip_id WHERE a.scope_id = $1 AND es.host = 'www.example.org'`, scope).Scan(&due)
	if !due {
		t.Error("the site was not queued for the re-match job")
	}

	// The same response in the next batch: still one row.
	if _, err := New(st).Process(ctx, run, nil, scanproto.StageTechDetect, obs[:1]); err != nil {
		t.Fatal(err)
	}
	_ = st.Pool.QueryRow(ctx, `SELECT count(*) FROM http_evidence e JOIN service sv ON sv.id = e.service_id
		JOIN ip_address a ON a.id = sv.ip_id WHERE a.scope_id = $1`, scope).Scan(&n)
	if n != 1 {
		t.Errorf("the same response twice made %d rows", n)
	}
}

func containsSecret(b []byte) bool {
	var h map[string][]string
	_ = json.Unmarshal(b, &h)
	for k, vs := range h {
		if k == "Set-Cookie" {
			return true
		}
		for _, v := range vs {
			if v == "sid=SECRET-SESSION" {
				return true
			}
		}
	}
	return false
}
