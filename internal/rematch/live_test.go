package rematch

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cobbbex/pinkglasses/internal/config"
	"github.com/cobbbex/pinkglasses/internal/evidence"
	"github.com/cobbbex/pinkglasses/internal/obj"
	"github.com/cobbbex/pinkglasses/internal/scanproto"
	"github.com/cobbbex/pinkglasses/internal/store"
)

// The whole re-match path against a real, migrated database and a real
// bucket: a response kept before any rule could name it, judged by the
// production job, recorded as a re-match. Runs only when both
// ASM_TEST_DATABASE_URL (throwaway — it writes rows) and ASM_S3_ENDPOINT are set.
func TestRematchLive(t *testing.T) {
	dbURL, endpoint := os.Getenv("ASM_TEST_DATABASE_URL"), os.Getenv("ASM_S3_ENDPOINT")
	if dbURL == "" || endpoint == "" {
		t.Skip("ASM_TEST_DATABASE_URL and ASM_S3_ENDPOINT not both set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	bucket := obj.New(config.S3{Endpoint: endpoint, Bucket: os.Getenv("ASM_S3_BUCKET"),
		AccessKey: os.Getenv("ASM_S3_ACCESS_KEY"), SecretKey: os.Getenv("ASM_S3_SECRET_KEY"), Region: "us-east-1"})
	if err := bucket.EnsureBucket(ctx); err != nil {
		t.Fatal(err)
	}

	var scope, run uuid.UUID
	if err := st.Pool.QueryRow(ctx, `INSERT INTO scope (name) VALUES ('rematch live') RETURNING id`).Scan(&scope); err != nil {
		t.Fatal(err)
	}
	defer st.Pool.Exec(ctx, `DELETE FROM scope WHERE id=$1`, scope)
	_ = st.Pool.QueryRow(ctx, `INSERT INTO scan_run (scope_id, status) VALUES ($1,'completed') RETURNING id`, scope).Scan(&run)
	ipID, _ := st.UpsertIP(ctx, scope, "192.0.2.88", time.Now())
	svc, _ := st.UpsertService(ctx, ipID, 443, "tcp", "open", time.Now())

	page := []byte(`<html><head><title>Log in - Confluence</title>` +
		`<meta name="ajs-version-number" content="7.19.16"><meta name="ajs-confluence-flavour" content="VANILLA">` +
		`<meta name="generator" content="WordPress 6.4.2"></head></html>`)
	sha, gz := evidence.Compress(page)
	if err := bucket.Put(ctx, evidence.Key(sha), bytes.NewReader(gz), int64(len(gz)), "application/gzip"); err != nil {
		t.Fatal(err)
	}
	_ = st.RecordEvidenceBlob(ctx, sha, len(page), len(gz))
	captured := time.Now().Add(-72 * time.Hour)
	e := scanproto.HTTPEvidence{Path: "/", Status: 200, BodySHA256: sha, BodySize: len(page),
		Headers: map[string][]string{"Content-Type": {"text/html"}, "X-Powered-By": {"PHP/8.2.1"}}}
	if err := st.RecordHTTPEvidence(ctx, svc, run, "wiki.example.org", e, evidence.Digest(e), captured); err != nil {
		t.Fatal(err)
	}

	job, err := New(st, bucket)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := job.Pass(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Sites < 1 || stats.New < 3 {
		t.Fatalf("stats %+v", stats)
	}
	got := map[string]string{}
	rows, _ := st.Pool.Query(ctx, `SELECT name, version, source, ruleset, last_seen FROM technology WHERE service_id=$1`, svc)
	for rows.Next() {
		var n, v, src, rs string
		var last time.Time
		_ = rows.Scan(&n, &v, &src, &rs, &last)
		got[n] = v
		if src != "rematch" || rs != job.Ruleset() {
			t.Errorf("%s: source %s ruleset %s", n, src, rs)
		}
		if last.After(captured.Add(time.Second)) {
			t.Errorf("%s: last_seen %v is the re-match's time, not the capture's (%v)", n, last, captured)
		}
	}
	rows.Close()
	for name, version := range map[string]string{"Atlassian Confluence": "7.19.16", "WordPress": "6.4.2", "PHP": "8.2.1"} {
		if got[name] != version {
			t.Errorf("%s: got %q, want %q (all: %v)", name, got[name], version, got)
		}
	}
	if again, _ := job.Pass(ctx, 1000); again.Sites != 0 {
		t.Errorf("judged again under the same rules: %+v", again)
	}
	_ = bucket.Delete(ctx, evidence.Key(sha))
	_ = st.ForgetEvidenceBlob(ctx, sha)
}
