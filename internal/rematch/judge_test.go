package rematch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/cobbbex/pinkglasses/internal/evidence"
	"github.com/cobbbex/pinkglasses/internal/fingerprint"
	"github.com/cobbbex/pinkglasses/internal/store"
)

type fakeWap map[string]struct{}

func (f fakeWap) Fingerprint(map[string][]string, []byte) map[string]struct{} { return f }

// Judge must reach what the worker reaches: the product rules over all the
// responses together, the hints over each, the page fingerprint over pages.
func TestJudge(t *testing.T) {
	rs := []fingerprint.Response{
		{Path: "/", Status: 200, Headers: http.Header{"Content-Type": {"text/html"}, "X-Powered-By": {"PHP/8.1.2"}},
			Body:    `<meta name="application-name" content="JIRA" data-name="jira" data-version="9.12.2">`,
			Cookies: []string{"JSESSIONID"}},
		{Path: "/favicon.ico", Status: 200, Headers: http.Header{"Content-Type": {"image/x-icon"}}, Body: "\x00\x00\x01"},
	}
	got := map[string]Detection{}
	for _, d := range Judge(rs, fakeWap{"Nginx:1.25.3": {}, "PHP": {}}) {
		got[d.Name] = d
	}
	if d := got[fingerprint.Jira]; d.Version != "9.12.2" || d.By != "fingerprint" {
		t.Errorf("jira: %+v", d)
	}
	if d := got["PHP"]; d.Version != "8.1.2" {
		t.Errorf("PHP from X-Powered-By should keep its version when wappalyzer names it bare: %+v", d)
	}
	if d := got["Nginx"]; d.Version != "1.25.3" || d.By != "wappalyzer" {
		t.Errorf("nginx: %+v", d)
	}
}

// The real page fingerprint loads, names something obvious, and the
// ruleset it contributes to is stable within a build.
func TestWappalyzerAndRuleset(t *testing.T) {
	fp, err := Wappalyzer()
	if err != nil {
		t.Fatal(err)
	}
	rs := []fingerprint.Response{{Path: "/", Status: 200,
		Headers: http.Header{"Content-Type": {"text/html"}, "Server": {"nginx/1.24.0"}},
		Body:    `<html><head><meta name="generator" content="WordPress 6.4.2"></head></html>`}}
	names := map[string]string{}
	for _, d := range Judge(rs, fp) {
		names[d.Name] = d.Version
	}
	if names["WordPress"] != "6.4.2" {
		t.Errorf("wappalyzer missed WordPress 6.4.2: %v", names)
	}
	if Ruleset() == "" || Ruleset() != Ruleset() || len(Ruleset()) != 12 {
		t.Errorf("ruleset %q", Ruleset())
	}
	if fingerprint.RulesVersion() == "" {
		t.Error("no rules version")
	}
}

// --- the job, over a store and a bucket held in memory ---

type memStore struct {
	sites   []store.EvidenceSite
	kept    map[uuid.UUID][]store.StoredResponse
	tech    map[string]string // name -> version
	source  map[string]string
	matched map[uuid.UUID]string
}

func (m *memStore) SitesToRematch(_ context.Context, ruleset string, limit int) ([]store.EvidenceSite, error) {
	var out []store.EvidenceSite
	for _, s := range m.sites {
		if m.matched[s.ServiceID] != ruleset && len(out) < limit {
			out = append(out, s)
		}
	}
	return out, nil
}
func (m *memStore) SiteResponses(_ context.Context, id uuid.UUID, _ string) ([]store.StoredResponse, error) {
	return m.kept[id], nil
}
func (m *memStore) UpsertTechnologyMatched(_ context.Context, _ uuid.UUID, name, version string, _ int, _, _ time.Time, _ string) (bool, error) {
	_, had := m.tech[name]
	m.tech[name] = version
	if !had {
		m.source[name] = "rematch"
	}
	return !had, nil
}
func (m *memStore) MarkSiteMatched(_ context.Context, id uuid.UUID, _, ruleset string, _ time.Time) error {
	m.matched[id] = ruleset
	return nil
}

type memBlobs map[string][]byte

func (b memBlobs) Get(_ context.Context, key string, _ int64) ([]byte, error) {
	if v, ok := b[key]; ok {
		return v, nil
	}
	return nil, errors.New("get " + key + ": 404 Not Found")
}

// The case the whole feature exists for: a site scanned before a rule
// existed is named by it afterwards, from what the scan kept, with no
// request — and judged once, not again on the next pass.
func TestPassNamesWhatAScanKept(t *testing.T) {
	sha, gz := evidence.Compress([]byte(`<meta name="ajs-version-number" content="7.19.16"><meta name="ajs-confluence-flavour" content="VANILLA">`))
	svc := uuid.New()
	now := time.Now()
	st := &memStore{
		sites: []store.EvidenceSite{{ServiceID: svc, Host: "wiki.example.org", CapturedAt: now}},
		kept: map[uuid.UUID][]store.StoredResponse{svc: {{
			Path: "/", Status: ptr(200), BodySHA256: &sha,
			Headers:   json.RawMessage(`{"Content-Type":["text/html"],"X-Powered-By":["PHP/8.2.1"]}`),
			FirstSeen: now.Add(-48 * time.Hour), LastSeen: now,
		}}},
		tech: map[string]string{}, source: map[string]string{}, matched: map[uuid.UUID]string{},
	}
	j := &Job{st: st, blobs: memBlobs{evidence.Key(sha): gz}, fp: fakeWap{}, ruleset: "r1"}
	got, err := j.Pass(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if got.Sites != 1 || got.New == 0 {
		t.Fatalf("stats %+v", got)
	}
	if st.tech[fingerprint.Confluence] != "7.19.16" {
		t.Errorf("confluence not named from the kept body: %v", st.tech)
	}
	if st.tech["PHP"] != "8.2.1" {
		t.Errorf("header hint not applied: %v", st.tech)
	}
	again, _ := j.Pass(context.Background(), 10)
	if again.Sites != 0 {
		t.Errorf("a judged site was judged again under the same rules: %+v", again)
	}
	// New rules: due again.
	j.ruleset = "r2"
	if again, _ := j.Pass(context.Background(), 10); again.Sites != 1 || again.New != 0 {
		t.Errorf("new rules should judge again and find nothing new here: %+v", again)
	}
}

// A body the bucket no longer has is judged without; a bucket that does not
// answer stops the pass and leaves the site due.
func TestPassAndTheStore(t *testing.T) {
	sha := strings.Repeat("a", 64)
	svc := uuid.New()
	mk := func() *memStore {
		return &memStore{
			sites: []store.EvidenceSite{{ServiceID: svc, CapturedAt: time.Now()}},
			kept: map[uuid.UUID][]store.StoredResponse{svc: {{Path: "/", BodySHA256: &sha,
				Headers: json.RawMessage(`{"X-Generator":["Drupal 10"]}`)}}},
			tech: map[string]string{}, source: map[string]string{}, matched: map[uuid.UUID]string{},
		}
	}
	st := mk()
	j := &Job{st: st, blobs: memBlobs{}, fp: fakeWap{}, ruleset: "r1"}
	if got, err := j.Pass(context.Background(), 10); err != nil || got.Sites != 1 || st.tech["Drupal"] != "10" {
		t.Errorf("missing body: %+v %v %v", got, err, st.tech)
	}
	st = mk()
	j = &Job{st: st, blobs: downBlobs{}, fp: fakeWap{}, ruleset: "r1"}
	if _, err := j.Pass(context.Background(), 10); !errors.Is(err, errStoreDown) {
		t.Errorf("got %v, want errStoreDown", err)
	}
	if st.matched[svc] != "" {
		t.Error("a site judged without its bodies was marked as judged")
	}
}

type downBlobs struct{}

func (downBlobs) Get(context.Context, string, int64) ([]byte, error) {
	return nil, errors.New("dial tcp minio:9000: connection refused")
}

func ptr[T any](v T) *T { return &v }
