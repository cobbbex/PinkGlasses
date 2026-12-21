package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cobbbex/pinkglasses/internal/config"
	"github.com/cobbbex/pinkglasses/internal/evidence"
	"github.com/cobbbex/pinkglasses/internal/obj"
	"github.com/cobbbex/pinkglasses/internal/scanproto"
	"github.com/cobbbex/pinkglasses/internal/store"
)

// The kept-response routes, behind the same company guard the router puts
// them behind, against a real database and bucket: a body comes back as
// the bytes kept, as an attachment that cannot run in this origin; a
// response asked for under another service, an unknown part, a response
// with no body and a company the caller cannot see all answer 404.
// Runs only when ASM_TEST_DATABASE_URL (throwaway) and ASM_S3_ENDPOINT are set.
func TestEvidenceRoutesLive(t *testing.T) {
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
	if err := st.Pool.QueryRow(ctx, `INSERT INTO scope (name) VALUES ('api evidence test') RETURNING id`).Scan(&scope); err != nil {
		t.Fatal(err)
	}
	defer st.Pool.Exec(ctx, `DELETE FROM scope WHERE id=$1`, scope)
	_ = st.Pool.QueryRow(ctx, `INSERT INTO scan_run (scope_id, status) VALUES ($1,'completed') RETURNING id`, scope).Scan(&run)
	ipID, _ := st.UpsertIP(ctx, scope, "192.0.2.99", time.Now())
	svcA, _ := st.UpsertService(ctx, ipID, 443, "tcp", "open", time.Now())
	svcB, _ := st.UpsertService(ctx, ipID, 8443, "tcp", "open", time.Now())

	page := []byte(`<html><script>alert(document.cookie)</script>` + uuid.NewString() + `</html>`)
	chain := []byte("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n")
	put := func(b []byte) string {
		sha, gz := evidence.Compress(b)
		if err := bucket.Put(ctx, evidence.Key(sha), bytes.NewReader(gz), int64(len(gz)), "application/gzip"); err != nil {
			t.Fatal(err)
		}
		_ = st.RecordEvidenceBlob(ctx, sha, len(b), len(gz))
		return sha
	}
	bodySHA, chainSHA := put(page), put(chain)
	defer func() {
		for _, sha := range []string{bodySHA, chainSHA} {
			_ = bucket.Delete(ctx, evidence.Key(sha))
			_ = st.ForgetEvidenceBlob(ctx, sha)
		}
	}()
	root := scanproto.HTTPEvidence{Path: "/", Status: 200, BodySHA256: bodySHA, BodySize: len(page),
		Headers: map[string][]string{"Server": {"nginx"}},
		TLS:     &scanproto.TLSEvidence{Version: "TLS 1.3", ChainSHA256: chainSHA, ChainLen: 1}}
	robots := scanproto.HTTPEvidence{Path: "/robots.txt", Status: 404}
	for _, e := range []scanproto.HTTPEvidence{root, robots} {
		if err := st.RecordHTTPEvidence(ctx, svcA, run, "www.example.org", e, evidence.Digest(e), time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{st: st, obj: bucket}
	r := chi.NewRouter()
	for _, rt := range []struct {
		pattern string
		h       http.HandlerFunc
	}{
		{"/services/{serviceID}/responses", s.serviceResponses},
		{"/services/{serviceID}/responses/{responseID}/{part}", s.serviceResponseBody},
	} {
		r.Get(rt.pattern, s.guardFor(rt.pattern, rt.h))
	}
	srv := httptest.NewServer(r)
	defer srv.Close()
	get := func(path string) (*http.Response, []byte) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	resp, b := get("/services/" + svcA.String() + "/responses")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %s %s", resp.Status, b)
	}
	var list []store.StoredResponse
	_ = json.Unmarshal(b, &list)
	if len(list) != 2 {
		t.Fatalf("listed %d responses, want 2", len(list))
	}
	if bytes.Contains(b, []byte("alert(")) {
		t.Error("the list carries a body; bodies are fetched one at a time")
	}
	var rootID, robotsID string
	for _, x := range list {
		switch x.Path {
		case "/":
			rootID = x.ID.String()
		case "/robots.txt":
			robotsID = x.ID.String()
		}
	}

	resp, b = get("/services/" + svcA.String() + "/responses/" + rootID + "/body")
	if resp.StatusCode != http.StatusOK || !bytes.Equal(b, page) {
		t.Fatalf("body: %s, %d bytes", resp.Status, len(b))
	}
	for h, want := range map[string]string{
		"Content-Type":            "application/octet-stream",
		"Content-Disposition":     "attachment",
		"Content-Security-Policy": "sandbox",
		"X-Body-Truncated":        "false",
	} {
		if !strings.Contains(resp.Header.Get(h), want) {
			t.Errorf("%s = %q, want it to contain %q", h, resp.Header.Get(h), want)
		}
	}
	if resp, b = get("/services/" + svcA.String() + "/responses/" + rootID + "/chain"); resp.StatusCode != http.StatusOK || !bytes.Equal(b, chain) {
		t.Errorf("chain: %s %q", resp.Status, b)
	}
	for name, path := range map[string]string{
		"another service's response": "/services/" + svcB.String() + "/responses/" + rootID + "/body",
		"an unknown part":            "/services/" + svcA.String() + "/responses/" + rootID + "/raw",
		"a response with no body":    "/services/" + svcA.String() + "/responses/" + robotsID + "/body",
		"a response with no chain":   "/services/" + svcA.String() + "/responses/" + robotsID + "/chain",
		"a response that is not":     "/services/" + svcA.String() + "/responses/" + uuid.NewString() + "/body",
	} {
		if resp, b := get(path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %s %s, want 404", name, resp.Status, b)
		}
	}
	if resp, _ := get("/services/not-a-uuid/responses"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a bad id: %s", resp.Status)
	}

	// A private company nobody shared with this caller does not exist to it.
	if _, err := st.Pool.Exec(ctx, `UPDATE scope SET visibility='private' WHERE id=$1`, scope); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/services/" + svcA.String() + "/responses",
		"/services/" + svcA.String() + "/responses/" + rootID + "/body",
	} {
		if resp, b := get(path); resp.StatusCode != http.StatusNotFound || bytes.Contains(b, []byte("alert(")) {
			t.Errorf("private company, %s: %s", path, resp.Status)
		}
	}
}
