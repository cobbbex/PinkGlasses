package agentapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/cobbbex/pinkglasses/internal/config"
	"github.com/cobbbex/pinkglasses/internal/obj"
	"github.com/cobbbex/pinkglasses/internal/store"
)

// A worker fetches a list larger than one store chunk, whole and from the
// middle, which is how it resumes one that was cut off.
func TestServeWordlistLive(t *testing.T) {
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
	data := make([]byte, 0, 10<<20)
	for i := 0; len(data) < 9<<20; i++ {
		data = append(data, fmt.Sprintf("name-%d\n", i)...)
	}
	sha := fmt.Sprintf("%x", sha256.Sum256(data))
	key := "wordlists/live-" + uuid.NewString()
	if err := bucket.Put(ctx, key, bytes.NewReader(data), int64(len(data)), "text/plain"); err != nil {
		t.Fatal(err)
	}
	defer bucket.Delete(ctx, key)
	id, err := st.CreateWordlist(ctx, key, "dns", key, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer st.DeleteWordlist(ctx, id)
	if err := st.MarkWordlistReady(ctx, id, sha, int64(len(data)), 1); err != nil {
		t.Fatal(err)
	}
	raw, hash := newCredential()
	var wid uuid.UUID
	if err := st.Pool.QueryRow(ctx, `INSERT INTO worker (name, status, cred_hash, agent_version) VALUES ('wordlist-test','active',$1,'test') RETURNING id`, hash).Scan(&wid); err != nil {
		t.Fatal(err)
	}
	defer st.Pool.Exec(ctx, `DELETE FROM worker WHERE id=$1`, wid)

	g := &Gateway{st: st, obj: bucket}
	r := chi.NewRouter()
	r.Get("/agent/v1/wordlists/{sha}", g.serveWordlist)
	srv := httptest.NewServer(r)
	defer srv.Close()
	get := func(rng string, auth bool) (int, []byte) {
		req, _ := http.NewRequest("GET", srv.URL+"/agent/v1/wordlists/"+sha, nil)
		if auth {
			req.Header.Set("X-Worker-Id", wid.String())
			req.Header.Set("X-Worker-Credential", raw)
		}
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, b
	}
	if code, b := get("", true); code != 200 || !bytes.Equal(b, data) {
		t.Errorf("whole list: %d, %d of %d bytes", code, len(b), len(data))
	}
	from := 5<<20 + 7
	if code, b := get(fmt.Sprintf("bytes=%d-", from), true); code != 206 || !bytes.Equal(b, data[from:]) {
		t.Errorf("the rest of the list: %d, %d of %d bytes", code, len(b), len(data)-from)
	}
	if code, _ := get("", false); code != 401 {
		t.Errorf("without a credential: %d", code)
	}
	_ = bucket.Delete(ctx, key)
	if code, _ := get("", true); code != 502 {
		t.Errorf("a list missing from the store: %d, want 502", code)
	}
}
