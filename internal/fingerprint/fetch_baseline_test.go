package fingerprint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The baseline pages are asked for once each, after the follow-ups, and
// come back with the rest; a body over the cap is cut and marked; over TLS
// the front page's handshake is kept.
func TestFetchBaselineTruncationAndTLS(t *testing.T) {
	asked := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path]++
		switch r.URL.Path {
		case "/":
			w.Write([]byte(strings.Repeat("x", MaxBody+10)))
		case "/robots.txt":
			w.Write([]byte("Disallow: /admin"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := Fetcher{Client: srv.Client(), Baseline: BaselinePaths}
	f.Client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := f.Run(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(res.Responses); got != 1+len(BaselinePaths) {
		t.Fatalf("got %d responses, want front page + %d baseline", got, len(BaselinePaths))
	}
	for _, p := range BaselinePaths {
		if asked[p] != 1 {
			t.Errorf("%s asked %d times, want once", p, asked[p])
		}
	}
	root := res.Responses[0]
	if !root.Truncated || len(root.Body) != MaxBody {
		t.Errorf("root: truncated=%v len=%d", root.Truncated, len(root.Body))
	}
	if res.Responses[1].Truncated {
		t.Error("a short body marked truncated")
	}
	if res.TLS == nil || len(res.TLS.Chain) == 0 || res.TLS.Version == "" {
		t.Errorf("tls not kept: %+v", res.TLS)
	}
	// Without a baseline nothing extra is asked for: the default stays as quiet as it was.
	clear(asked)
	f.Baseline = nil
	if res, _ := f.Run(context.Background(), srv.URL); len(res.Responses) != 1 || len(asked) != 1 {
		t.Errorf("without a baseline: %d responses, asked %v", len(res.Responses), asked)
	}
}
