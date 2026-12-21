// Package rematch judges kept evidence again whenever the rules change.
//
// A worker names software while it scans, under the rules its image carries.
// It also keeps what it was answered (internal/evidence). This job, run by
// the scheduler leader, takes every site whose kept responses were last
// judged under rules other than the current ones — new rules, an older
// worker image, a wappalyzer update — and runs Judge over them. What it names
// is recorded with source 'rematch'; nothing is sent to any target, so it
// needs no scope or authorization, only CPU and reads from the store.
// wiki/Evidence-and-Rematching.md has the whole picture.
package rematch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cobbbex/pinkglasses/internal/evidence"
	"github.com/cobbbex/pinkglasses/internal/fingerprint"
	"github.com/cobbbex/pinkglasses/internal/store"
)

// Store is what the job reads and writes; *store.Store in production.
type Store interface {
	SitesToRematch(ctx context.Context, ruleset string, limit int) ([]store.EvidenceSite, error)
	SiteResponses(ctx context.Context, serviceID uuid.UUID, host string) ([]store.StoredResponse, error)
	UpsertTechnologyMatched(ctx context.Context, serviceID uuid.UUID, name, version string, confidence int, first, last time.Time, ruleset string) (bool, error)
	MarkSiteMatched(ctx context.Context, serviceID uuid.UUID, host, ruleset string, seen time.Time) error
}

// Blobs reads kept bodies; *obj.Store in production.
type Blobs interface {
	Get(ctx context.Context, key string, max int64) ([]byte, error)
}

// Job judges sites in passes.
type Job struct {
	st      Store
	blobs   Blobs
	fp      Fingerprinter
	ruleset string
}

// New builds a job under the current ruleset.
func New(st Store, blobs Blobs) (*Job, error) {
	fp, err := Wappalyzer()
	if err != nil {
		return nil, fmt.Errorf("page fingerprint: %w", err)
	}
	return &Job{st: st, blobs: blobs, fp: fp, ruleset: Ruleset()}, nil
}

// Ruleset is the rules this job judges by.
func (j *Job) Ruleset() string { return j.ruleset }

// Stats is what one pass did.
type Stats struct {
	Sites   int // judged and marked
	New     int // technologies a service had no row for
	Skipped int // left due: the store could not be read
}

// errStoreDown stops a pass: judging without the bodies would record a
// thinner answer as final.
var errStoreDown = errors.New("object store unavailable")

// Pass judges up to limit due sites.
func (j *Job) Pass(ctx context.Context, limit int) (Stats, error) {
	var st Stats
	sites, err := j.st.SitesToRematch(ctx, j.ruleset, limit)
	if err != nil {
		return st, err
	}
	for _, site := range sites {
		if ctx.Err() != nil {
			return st, ctx.Err()
		}
		n, err := j.judge(ctx, site)
		if errors.Is(err, errStoreDown) {
			st.Skipped++
			return st, err
		}
		if err != nil {
			slog.Warn("re-match: site not judged", "service", site.ServiceID, "host", site.Host, "err", err)
			st.Skipped++
			continue
		}
		st.Sites++
		st.New += n
	}
	return st, nil
}

func (j *Job) judge(ctx context.Context, site store.EvidenceSite) (int, error) {
	kept, err := j.st.SiteResponses(ctx, site.ServiceID, site.Host)
	if err != nil {
		return 0, err
	}
	if len(kept) == 0 {
		return 0, j.st.MarkSiteMatched(ctx, site.ServiceID, site.Host, j.ruleset, site.CapturedAt)
	}
	rs := make([]fingerprint.Response, 0, len(kept))
	first, last := kept[0].FirstSeen, kept[0].LastSeen
	for _, k := range kept {
		r, err := j.response(ctx, k)
		if err != nil {
			return 0, err
		}
		rs = append(rs, r)
		if k.FirstSeen.Before(first) {
			first = k.FirstSeen
		}
		if k.LastSeen.After(last) {
			last = k.LastSeen
		}
	}
	added := 0
	for _, d := range Judge(rs, j.fp) {
		isNew, err := j.st.UpsertTechnologyMatched(ctx, site.ServiceID, d.Name, d.Version, d.Confidence, first, last, j.ruleset)
		if err != nil {
			return added, err
		}
		if isNew {
			added++
			slog.Debug("re-match named what the scan did not", "service", site.ServiceID, "host", site.Host,
				"name", d.Name, "version", d.Version, "by", d.By)
		}
	}
	return added, j.st.MarkSiteMatched(ctx, site.ServiceID, site.Host, j.ruleset, site.CapturedAt)
}

// response rebuilds what the rules read from a kept row and its body.
func (j *Job) response(ctx context.Context, k store.StoredResponse) (fingerprint.Response, error) {
	r := fingerprint.Response{Path: k.Path, Cookies: k.Cookies, Truncated: k.Truncated}
	if k.Status != nil {
		r.Status = *k.Status
	}
	if k.Title != nil {
		r.Title = *k.Title
	}
	if k.CertSubject != nil {
		r.CertSubject = *k.CertSubject
	}
	r.Headers = http.Header{}
	if len(k.Headers) > 0 {
		_ = json.Unmarshal(k.Headers, &r.Headers)
	}
	if k.BodySHA256 == nil || *k.BodySHA256 == "" {
		return r, nil
	}
	gz, err := j.blobs.Get(ctx, evidence.Key(*k.BodySHA256), evidence.MaxCompressed)
	if err != nil {
		// Gone for good (a bucket emptied by hand): judge without it rather
		// than retry forever. Anything else is the store being down.
		if strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "NoSuchKey") {
			slog.Warn("re-match: kept body is missing from the store", "sha256", *k.BodySHA256)
			return r, nil
		}
		return r, fmt.Errorf("%w: %v", errStoreDown, err)
	}
	body, err := evidence.Decompress(gz, evidence.MaxBlob)
	if err != nil {
		slog.Warn("re-match: kept body is unreadable", "sha256", *k.BodySHA256, "err", err)
		return r, nil
	}
	r.Body = string(body)
	if r.Title == "" {
		r.Title = fingerprint.Title(r.Body)
	}
	return r, nil
}
