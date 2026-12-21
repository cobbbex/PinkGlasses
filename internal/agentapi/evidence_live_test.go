package agentapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cobbbex/pinkglasses/internal/config"
	"github.com/cobbbex/pinkglasses/internal/evidence"
	"github.com/cobbbex/pinkglasses/internal/obj"
	"github.com/cobbbex/pinkglasses/internal/store"
)

// The evidence routes against a real database and bucket, as a worker uses
// them: ask what is missing, send it, ask again; a blob under the wrong name,
// a bomb and a caller without a credential are all refused. Runs only when
// ASM_TEST_DATABASE_URL (throwaway) and ASM_S3_ENDPOINT are both set.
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
	_ = bucket.EnsureBucket(ctx)

	raw, hash := newCredential()
	var wid uuid.UUID
	if err := st.Pool.QueryRow(ctx, `INSERT INTO worker (name, status, cred_hash, agent_version) VALUES ('evidence-test','active',$1,'test') RETURNING id`, hash).Scan(&wid); err != nil {
		t.Fatal(err)
	}
	defer st.Pool.Exec(ctx, `DELETE FROM worker WHERE id=$1`, wid)
	if _, _, err := st.WorkerForAuth(ctx, wid); err != nil {
		t.Fatalf("worker row: %v", err)
	}

	g := &Gateway{st: st, obj: bucket}
	r := chi.NewRouter()
	r.Post("/agent/v1/evidence/missing", g.evidenceMissing)
	r.Put("/agent/v1/evidence/blobs/{sha}", g.evidenceBlob)
	srv := httptest.NewServer(r)
	defer srv.Close()

	call := func(method, path string, body []byte, auth bool) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		if auth {
			req.Header.Set("X-Worker-Id", wid.String())
			req.Header.Set("X-Worker-Credential", raw)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	missing := func(shas ...string) []string {
		b, _ := json.Marshal(map[string][]string{"sha256": shas})
		resp := call("POST", "/agent/v1/evidence/missing", b, true)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("evidence/missing: %s", resp.Status)
		}
		var out struct{ Missing []string }
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.Missing
	}

	page := []byte("<html>" + strings.Repeat("evidence ", 200) + uuid.NewString() + "</html>")
	sha, gz := evidence.Compress(page)
	if m := missing(sha); len(m) != 1 {
		t.Fatalf("missing before upload = %v", m)
	}
	if resp := call("PUT", "/agent/v1/evidence/blobs/"+sha, gz, false); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no credential: %s", resp.Status)
	}
	_, other := evidence.Compress([]byte("something else"))
	if resp := call("PUT", "/agent/v1/evidence/blobs/"+sha, other, true); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("wrong bytes under the name: %s", resp.Status)
	}
	var bomb bytes.Buffer
	zw := gzip.NewWriter(&bomb)
	_, _ = zw.Write(make([]byte, evidence.MaxBlob*8))
	_ = zw.Close()
	if resp := call("PUT", "/agent/v1/evidence/blobs/"+sha, bomb.Bytes(), true); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a bomb: %s", resp.Status)
	}
	if m := missing(sha); len(m) != 1 {
		t.Fatal("a refused upload left a record")
	}
	if resp := call("PUT", "/agent/v1/evidence/blobs/"+sha, gz, true); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("upload: %s", resp.Status)
	}
	if m := missing(sha, "not-a-sha"); len(m) != 0 {
		t.Errorf("missing after upload = %v", m)
	}
	stored, err := bucket.Get(ctx, evidence.Key(sha), evidence.MaxCompressed)
	if err != nil {
		t.Fatal(err)
	}
	if back, _ := evidence.Decompress(stored, evidence.MaxBlob); !bytes.Equal(back, page) {
		t.Error("the stored blob is not what was sent")
	}
	_ = bucket.Delete(ctx, evidence.Key(sha))
	_ = st.ForgetEvidenceBlob(ctx, sha)
}
