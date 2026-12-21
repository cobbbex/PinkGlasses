package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cobbbex/pinkglasses/internal/evidence"
	"github.com/cobbbex/pinkglasses/internal/fingerprint"
	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

type fakeSink struct {
	have   map[string]bool
	failOn string
	put    []string
}

func (f *fakeSink) Missing(_ context.Context, shas []string) ([]string, error) {
	var out []string
	for _, s := range shas {
		if !f.have[s] {
			out = append(out, s)
		}
	}
	return out, nil
}

func (f *fakeSink) Put(_ context.Context, sha string, _ []byte) error {
	if sha == f.failOn {
		return errors.New("gateway said no")
	}
	f.put = append(f.put, sha)
	return nil
}

// A body the control plane has is not sent again; one that could not be
// sent is reported without its hash; every response is reported either way.
func TestEvidenceObservations(t *testing.T) {
	shared, _ := evidence.Compress([]byte("<html>default page</html>"))
	failing, _ := evidence.Compress([]byte("robots"))
	sink := &fakeSink{have: map[string]bool{shared: true}, failOn: failing}
	s := &Scanner{Evidence: sink}
	res := fingerprint.Result{
		Responses: []fingerprint.Response{
			{Path: "/", Status: 200, Body: "<html>default page</html>", Headers: http.Header{"Server": {"nginx"}}},
			{Path: "/robots.txt", Status: 200, Body: "robots"},
			{Path: "/favicon.ico", Status: 200, Body: "\x00\x01"},
			{Path: "/.well-known/security.txt", Status: 404},
		},
		TLS: &fingerprint.TLSInfo{Version: "TLS 1.3", Chain: [][]byte{{0x30, 0x01}}},
	}
	obs := s.evidenceObservations(context.Background(), "192.0.2.10", 443, "www.example.org", res)
	if len(obs) != 4 {
		t.Fatalf("got %d observations", len(obs))
	}
	for _, o := range obs {
		if o.Type != scanproto.ObsEvidence || o.IP != "192.0.2.10" || o.Host != "www.example.org" || o.Evidence.Ruleset == "" {
			t.Fatalf("bad observation %+v", o)
		}
	}
	if obs[0].Evidence.BodySHA256 != shared {
		t.Error("a body the store already had lost its hash")
	}
	for _, sha := range sink.put {
		if sha == shared {
			t.Error("a body the store already had was sent again")
		}
	}
	if obs[1].Evidence.BodySHA256 != "" || obs[1].Evidence.BodySize != 6 {
		t.Errorf("an unsent body must be reported without its hash: %+v", obs[1].Evidence)
	}
	if obs[2].Evidence.BodySHA256 == "" {
		t.Error("favicon bytes not kept")
	}
	if obs[3].Evidence.BodySHA256 != "" {
		t.Error("an empty body has no blob")
	}
	if obs[0].Evidence.TLS == nil || obs[0].Evidence.TLS.ChainSHA256 == "" || obs[1].Evidence.TLS != nil {
		t.Errorf("the handshake belongs to the front page only: %+v / %+v", obs[0].Evidence.TLS, obs[1].Evidence.TLS)
	}
	// No sink (stage-test mode): responses still reported, no hashes.
	obs = (&Scanner{}).evidenceObservations(context.Background(), "192.0.2.10", 443, "", res)
	if len(obs) != 4 || obs[0].Evidence.BodySHA256 != "" {
		t.Errorf("without a sink: %+v", obs[0].Evidence)
	}
}

// The switches inside tech_detect: Keep responses on (the default) asks for
// the baseline pages and reports evidence; off, the fetch is exactly what it
// was before; Product fingerprints off means no fetch at all.
func TestKeepEvidenceSwitch(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.Path]++
		mu.Unlock()
		if r.URL.Path == "/" {
			w.Write([]byte("<html><title>hello</title></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	job := func(tool map[string]string) scanproto.Job {
		return scanproto.Job{Stage: scanproto.StageTechDetect,
			Targets: []scanproto.Target{{IP: "127.0.0.1", Port: port, URL: srv.URL}},
			Params:  scanproto.Params{Tool: tool}}
	}
	run := func(tool map[string]string) ([]scanproto.Observation, map[string]int) {
		mu.Lock()
		clear(asked)
		mu.Unlock()
		sink := &fakeSink{have: map[string]bool{}}
		j := job(tool)
		obs := (&Scanner{Evidence: sink}).productObservations(context.Background(), j, jobParams(j), srv.URL, nil)
		mu.Lock()
		defer mu.Unlock()
		return obs, maps.Clone(asked)
	}
	evidenceOf := func(obs []scanproto.Observation) []string {
		var paths []string
		for _, o := range obs {
			if o.Type == scanproto.ObsEvidence {
				paths = append(paths, o.Evidence.Path)
			}
		}
		return paths
	}

	obs, got := run(nil)
	for _, p := range append([]string{"/"}, fingerprint.BaselinePaths...) {
		if got[p] != 1 {
			t.Errorf("default: %s asked %d times, want once", p, got[p])
		}
	}
	if paths := evidenceOf(obs); len(paths) != 1+len(fingerprint.BaselinePaths) || paths[0] != "/" {
		t.Errorf("default: evidence for %v", paths)
	}

	obs, got = run(map[string]string{"keep_evidence": "false"})
	if len(got) != 1 || got["/"] != 1 {
		t.Errorf("keep_evidence=false asked for %v, want the front page only", got)
	}
	if paths := evidenceOf(obs); len(paths) != 0 {
		t.Errorf("keep_evidence=false still reported evidence: %v", paths)
	}

	obs, got = run(map[string]string{"product_fingerprint": "false"})
	if len(got) != 0 || len(obs) != 0 {
		t.Errorf("product_fingerprint=false: asked %v, reported %d observations", got, len(obs))
	}
}

// The worker's side of the evidence routes: credentials on every request,
// questions split at the gateway's 256-hash limit, and a refusal surfaced as
// an error rather than taken for success.
func TestGatewayEvidenceClient(t *testing.T) {
	var asks []int
	var put []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Worker-Id") != "w1" || r.Header.Get("X-Worker-Credential") != "c1" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/agent/v1/evidence/missing":
			var in struct{ SHA256 []string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			if len(in.SHA256) > 256 {
				http.Error(w, "too many", http.StatusBadRequest)
				return
			}
			asks = append(asks, len(in.SHA256))
			// Everything ending in "0" is missing.
			var missing []string
			for _, s := range in.SHA256 {
				if strings.HasSuffix(s, "0") {
					missing = append(missing, s)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string][]string{"missing": missing})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/agent/v1/evidence/blobs/"):
			if r.Header.Get("Content-Type") != "application/gzip" {
				http.Error(w, "type", http.StatusBadRequest)
				return
			}
			sha := strings.TrimPrefix(r.URL.Path, "/agent/v1/evidence/blobs/")
			if sha == "bad" {
				http.Error(w, "blob does not match its sha256", http.StatusBadRequest)
				return
			}
			put = append(put, sha)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	a := &Agent{cfg: AgentConfig{GatewayURL: srv.URL}, workerID: "w1", cred: "c1", client: srv.Client()}
	g := gatewayEvidence{a}
	shas := make([]string, 600)
	for i := range shas {
		shas[i] = strconv.Itoa(i)
	}
	missing, err := g.Missing(context.Background(), shas)
	if err != nil {
		t.Fatal(err)
	}
	if len(asks) != 3 || asks[0] != 256 || asks[2] != 600-512 {
		t.Errorf("asked in batches of %v, want 256, 256, 88", asks)
	}
	if len(missing) != 60 {
		t.Errorf("%d missing, want 60", len(missing))
	}
	if err := g.Put(context.Background(), "abc", []byte{1}); err != nil || len(put) != 1 {
		t.Errorf("put: %v %v", err, put)
	}
	if err := g.Put(context.Background(), "bad", []byte{1}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("a refused blob: %v", err)
	}
	a.cred = "wrong"
	if _, err := g.Missing(context.Background(), []string{"x"}); err == nil {
		t.Error("a 401 was taken for an answer")
	}
}
