package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

// Against a real, migrated database: the evidence tables do what the
// re-match job and the API rely on. Runs only when ASM_TEST_DATABASE_URL is
// set (a throwaway database — it writes rows), so CI without one skips it.
func TestEvidenceLive(t *testing.T) {
	url := os.Getenv("ASM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("ASM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var scope, run1, run2, ipID uuid.UUID
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.Pool.QueryRow(ctx, `INSERT INTO scope (name) VALUES ('evidence test') RETURNING id`).Scan(&scope))
	defer st.Pool.Exec(ctx, `DELETE FROM scope WHERE id=$1`, scope)
	must(st.Pool.QueryRow(ctx, `INSERT INTO scan_run (scope_id, status) VALUES ($1,'completed') RETURNING id`, scope).Scan(&run1))
	must(st.Pool.QueryRow(ctx, `INSERT INTO scan_run (scope_id, status) VALUES ($1,'completed') RETURNING id`, scope).Scan(&run2))
	ipID, err = st.UpsertIP(ctx, scope, "192.0.2.77", time.Now())
	must(err)
	svc, err := st.UpsertService(ctx, ipID, 443, "tcp", "open", time.Now())
	must(err)

	body := "0000000000000000000000000000000000000000000000000000000000000001"
	missing, err := st.MissingEvidenceBlobs(ctx, []string{body})
	must(err)
	if len(missing) != 1 {
		t.Fatalf("missing = %v", missing)
	}
	must(st.RecordEvidenceBlob(ctx, body, 100, 40))
	must(st.RecordEvidenceBlob(ctx, body, 100, 40)) // twice is fine
	if missing, _ = st.MissingEvidenceBlobs(ctx, []string{body}); len(missing) != 0 {
		t.Fatalf("a recorded blob is still missing: %v", missing)
	}

	t0 := time.Now().Add(-time.Hour)
	root := scanproto.HTTPEvidence{Path: "/", Status: 200, BodySHA256: body, BodySize: 100,
		Headers: map[string][]string{"Server": {"nginx"}, "Set-Cookie": {"sid=secret"}}, Cookies: []string{"sid"},
		TLS: &scanproto.TLSEvidence{Version: "TLS 1.3", ChainSHA256: body}}
	must(st.RecordHTTPEvidence(ctx, svc, run1, "www.example.org", root, "d1", t0))
	// The same page in the next run: one row, last_seen moves on.
	must(st.RecordHTTPEvidence(ctx, svc, run2, "www.example.org", root, "d1", t0.Add(30*time.Minute)))
	// The page changed: a second row for the path; the newest is current.
	changed := root
	changed.Status = 302
	must(st.RecordHTTPEvidence(ctx, svc, run2, "www.example.org", changed, "d2", t0.Add(31*time.Minute)))
	robots := scanproto.HTTPEvidence{Path: "/robots.txt", Status: 404}
	must(st.RecordHTTPEvidence(ctx, svc, run2, "www.example.org", robots, "d3", t0.Add(31*time.Minute)))

	all, err := st.ServiceResponses(ctx, svc, 100)
	must(err)
	if len(all) != 3 {
		t.Fatalf("kept %d rows, want 3", len(all))
	}
	for _, r := range all {
		if strings.Contains(string(r.Headers), "secret") {
			t.Fatalf("a cookie value was kept: %s", r.Headers)
		}
	}
	cur, err := st.SiteResponses(ctx, svc, "www.example.org")
	must(err)
	if len(cur) != 2 || cur[0].Path != "/" || cur[0].Status == nil || *cur[0].Status != 302 {
		t.Fatalf("current responses: %+v", cur)
	}

	// The site is due under any ruleset until judged; judged, it is not.
	due, err := st.SitesToRematch(ctx, "r1", 10)
	must(err)
	if !hasSite(due, svc) {
		t.Fatal("new evidence is not due")
	}
	site := siteOf(due, svc)
	must(st.MarkSiteMatched(ctx, svc, site.Host, "r1", site.CapturedAt))
	if due, _ = st.SitesToRematch(ctx, "r1", 10); hasSite(due, svc) {
		t.Fatal("a judged site is still due")
	}
	if due, _ = st.SitesToRematch(ctx, "r2", 10); !hasSite(due, svc) {
		t.Fatal("new rules did not make the site due")
	}
	// Evidence arriving after the judgement makes it due again.
	must(st.RecordHTTPEvidence(ctx, svc, run2, "www.example.org", robots, "d3", time.Now()))
	if due, _ = st.SitesToRematch(ctx, "r1", 10); !hasSite(due, svc) {
		t.Fatal("newer evidence did not make the site due")
	}
	pending, total, err := st.RematchBacklog(ctx, "r1")
	must(err)
	if pending < 1 || total < 1 {
		t.Fatalf("backlog %d/%d", pending, total)
	}

	// A re-match's technology: new once, a scan's row stays a scan's.
	isNew, err := st.UpsertTechnologyMatched(ctx, svc, "Confluence", "7.19.16", 90, t0, t0.Add(time.Hour), "r1")
	must(err)
	if !isNew {
		t.Error("first sighting not reported new")
	}
	isNew, _ = st.UpsertTechnologyMatched(ctx, svc, "Confluence", "7.19.16", 90, t0, t0.Add(time.Hour), "r2")
	if isNew {
		t.Error("second sighting reported new")
	}
	must(st.UpsertTechnology(ctx, svc, "nginx", "", "", 60, time.Now()))
	_, _ = st.UpsertTechnologyMatched(ctx, svc, "nginx", "", 90, t0, t0, "r2")
	var src, rs string
	var first time.Time
	must(st.Pool.QueryRow(ctx, `SELECT source, COALESCE(ruleset,''), first_seen FROM technology WHERE service_id=$1 AND name='Confluence'`, svc).Scan(&src, &rs, &first))
	if src != "rematch" || rs != "r2" || !first.Equal(t0.Truncate(time.Microsecond)) {
		t.Errorf("confluence row: %s %s %v (want first_seen %v)", src, rs, first, t0)
	}
	must(st.Pool.QueryRow(ctx, `SELECT source FROM technology WHERE service_id=$1 AND name='nginx'`, svc).Scan(&src))
	if src != "scan" {
		t.Errorf("a scan's row became %s", src)
	}

	// Deleting run1 keeps what run2 saw again; the blob is still referenced.
	_, err = st.DeleteRun(ctx, run1)
	must(err)
	if all, _ = st.ServiceResponses(ctx, svc, 100); len(all) != 3 {
		t.Fatalf("after deleting run1: %d rows, want 3", len(all))
	}
	if orphans, _ := st.OrphanEvidenceBlobs(ctx, 0, 1000); containsStr(orphans, body) {
		t.Fatal("a referenced blob is an orphan")
	}
	// Deleting run2 takes everything only it saw — all of it now.
	_, err = st.DeleteRun(ctx, run2)
	must(err)
	if all, _ = st.ServiceResponses(ctx, svc, 100); len(all) != 0 {
		t.Fatalf("after deleting both runs: %d rows", len(all))
	}
	orphans, err := st.OrphanEvidenceBlobs(ctx, 0, 1000)
	must(err)
	if !containsStr(orphans, body) {
		t.Fatal("an unreferenced blob is not collected")
	}
	must(st.ForgetEvidenceBlob(ctx, body))

	// Three runs see one page; deleting the first and the last leaves the
	// middle one's record.
	var ra, rb, rc uuid.UUID
	for _, r := range []*uuid.UUID{&ra, &rb, &rc} {
		must(st.Pool.QueryRow(ctx, `INSERT INTO scan_run (scope_id, status) VALUES ($1,'completed') RETURNING id`, scope).Scan(r))
		must(st.RecordHTTPEvidence(ctx, svc, *r, "", robots, "d9", time.Now()))
	}
	_, _ = st.DeleteRun(ctx, ra)
	_, _ = st.DeleteRun(ctx, rc)
	if all, _ = st.ServiceResponses(ctx, svc, 100); len(all) != 1 {
		t.Fatalf("the middle run's record went with the others: %d rows", len(all))
	}
	_, _ = st.DeleteRun(ctx, rb)
	if all, _ = st.ServiceResponses(ctx, svc, 100); len(all) != 0 {
		t.Fatalf("no run left, yet %d rows", len(all))
	}
}

func hasSite(s []EvidenceSite, id uuid.UUID) bool { return siteOf(s, id).ServiceID == id }
func siteOf(s []EvidenceSite, id uuid.UUID) EvidenceSite {
	for _, x := range s {
		if x.ServiceID == id {
			return x
		}
	}
	return EvidenceSite{}
}
func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
