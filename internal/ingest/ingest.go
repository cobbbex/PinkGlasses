// Package ingest normalizes worker observations into the temporal asset graph.
// This is where facts become inventory: workers never write to the database and
// never dedupe or diff — that all happens here (wiki/Architecture.md §5.5, §8.4).
package ingest

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/cobbbex/pinkglasses/internal/evidence"
	"github.com/cobbbex/pinkglasses/internal/planner"
	"github.com/cobbbex/pinkglasses/internal/scanproto"
	"github.com/cobbbex/pinkglasses/internal/store"
)

// Ingestor writes observations for a run.
//
// One of these is built per gateway and shared by every /agent/v1/results
// request, so everything on it is touched concurrently.
type Ingestor struct {
	st    *store.Store
	scope *scopeCache // runID -> scopeID
}

// New builds an Ingestor.
func New(st *store.Store) *Ingestor {
	return &Ingestor{st: st, scope: newScopeCache()}
}

// maxScopeCache bounds the cache. The gateway is never told that a run has
// finished — the scheduler owns that — so without a ceiling this keeps one
// entry per run for as long as the process lives. A miss costs one indexed
// read, so dropping the whole map is cheaper than tracking ages.
const maxScopeCache = 4096

// scopeCache remembers which company a run belongs to, so ingesting a batch
// does not re-read the run row every time.
//
// It is locked because it is shared. A worker dispatches each job in its own
// goroutine and each one posts its own results, so a single worker at the
// default concurrency of 8 already has eight requests in here at once. Left
// unguarded the Go runtime does not merely corrupt the map, it throws — and
// `concurrent map writes` is fatal rather than recoverable, so one collision
// took the whole gateway down and every worker's control channel with it.
type scopeCache struct {
	mu sync.RWMutex
	m  map[uuid.UUID]uuid.UUID
}

func newScopeCache() *scopeCache {
	return &scopeCache{m: map[uuid.UUID]uuid.UUID{}}
}

func (c *scopeCache) get(runID uuid.UUID) (uuid.UUID, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	id, ok := c.m[runID]
	return id, ok
}

func (c *scopeCache) put(runID, scopeID uuid.UUID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= maxScopeCache {
		c.m = make(map[uuid.UUID]uuid.UUID, maxScopeCache)
	}
	c.m[runID] = scopeID
}

func (in *Ingestor) scopeOf(ctx context.Context, runID uuid.UUID) (uuid.UUID, error) {
	if id, ok := in.scope.get(runID); ok {
		return id, nil
	}
	run, err := in.st.GetRun(ctx, runID)
	if err != nil {
		return uuid.Nil, err
	}
	// Two requests for the same new run both miss and both land here. That is
	// harmless — they carry the same scope id — so this takes the simpler path
	// over single-flighting the read.
	in.scope.put(runID, run.ScopeID)
	return run.ScopeID, nil
}

// Process upserts a batch of observations and returns a stage summary the
// planner uses to enqueue the next stage.
func (in *Ingestor) Process(ctx context.Context, runID uuid.UUID, workerID *uuid.UUID, stage scanproto.Stage, obs []scanproto.Observation) (planner.StageSummary, error) {
	var sum planner.StageSummary
	scopeID, err := in.scopeOf(ctx, runID)
	if err != nil {
		return sum, err
	}
	now := time.Now()
	domSeen := map[string]bool{}
	ipSeen := map[string]bool{}
	svcSeen := map[string]bool{}
	urlSeen := map[string]bool{}
	nameSeen := map[string]bool{}

	skipped := 0
	for _, o := range obs {
		// Everything below that is recorded against a service is keyed by
		// address and port. An observation without an address cannot be stored,
		// and letting it reach the insert fails the whole batch — so one
		// unusable observation would discard every good one beside it, which is
		// how a stage's entire output once went missing without a trace.
		switch o.Type {
		case scanproto.ObsService, scanproto.ObsHTTP, scanproto.ObsTLS,
			scanproto.ObsTech, scanproto.ObsScreenshot, scanproto.ObsPath, scanproto.ObsEvidence:
			if o.IP == "" {
				skipped++
				continue
			}
		}
		switch o.Type {
		case scanproto.ObsWildcard:
			// The apex answers for any label. Flag it so the UI can say so, and
			// keep the addresses it answers with as WILDCARD records.
			if o.Domain != "" {
				_ = in.st.MarkWildcard(ctx, scopeID, norm(o.Domain), planner.Apex(o.Domain), strings.Split(o.Value, ","), now)
			}

		case scanproto.ObsSubdomain:
			if o.Domain == "" {
				continue
			}
			if _, err := in.st.UpsertDomain(ctx, scopeID, norm(o.Domain), planner.Apex(o.Domain), o.Source, now); err != nil {
				return sum, err
			}
			if !domSeen[o.Domain] {
				sum.Domains = append(sum.Domains, o.Domain)
				domSeen[o.Domain] = true
				for _, src := range strings.Split(o.Source, ",") {
					if src = strings.TrimSpace(src); src != "" {
						if sum.Sources == nil {
							sum.Sources = map[string]int{}
						}
						sum.Sources[src]++
					}
				}
			}

		case scanproto.ObsDNSRecord:
			domID, err := in.st.UpsertDomain(ctx, scopeID, norm(o.Domain), planner.Apex(o.Domain), "dns", now)
			if err != nil {
				return sum, err
			}
			if err := in.st.UpsertDNSRecord(ctx, domID, o.RType, o.Value, o.TTL, now); err != nil {
				return sum, err
			}
			if o.RType == "A" || o.RType == "AAAA" {
				ipID, err := in.st.UpsertIP(ctx, scopeID, o.Value, now)
				if err != nil {
					return sum, err
				}
				if err := in.st.LinkDomainIP(ctx, domID, ipID, o.RType, now); err != nil {
					return sum, err
				}
				// The per-run record behind the edge, for the host page's
				// resolution history. Best-effort: the edge is the fact, this
				// is the memory of when it was true.
				_ = in.st.RecordDomainIPObservation(ctx, domID, ipID, runID, now)
				if !ipSeen[o.Value] {
					sum.IPs = append(sum.IPs, o.Value)
					ipSeen[o.Value] = true
				}
			}

		case scanproto.ObsIP:
			ipID, err := in.st.UpsertIP(ctx, scopeID, o.IP, now)
			if err != nil {
				return sum, err
			}
			if o.PTR != "" || o.ASN != 0 || o.ASOrg != "" || o.ASRange != "" ||
				o.Country != "" || o.Cloud != "" || o.Shared {
				_ = in.st.EnrichIP(ctx, ipID, o.PTR, o.ASOrg, o.Country, o.Cloud, o.ASRange, o.ASN, o.Shared)
			}
			if !ipSeen[o.IP] {
				sum.IPs = append(sum.IPs, o.IP)
				ipSeen[o.IP] = true
			}

		case scanproto.ObsService:
			svcID, err := in.serviceID(ctx, scopeID, o.IP, o.Port, o.Proto, o.State, now)
			if err != nil {
				return sum, err
			}
			// One observation row per run for every open port, detail or not.
			// This used to be written only when nmap supplied a product,
			// version or banner, which made service_observation a record of
			// *details* rather than of *open*: on the test host, 18 of 22 runs
			// that found port 80 open left no row. A bare row is safe — the
			// upsert lets only non-empty values overwrite — and it is what
			// makes per-run banner and version history possible.
			if o.State == "" || o.State == "open" {
				so := domainObs(now)
				so.Product, so.Version, so.Banner = o.Product, o.Version, o.Banner
				_ = in.st.UpsertServiceObservation(ctx, svcID, runID, workerID, so)
			}
			key := fmt.Sprintf("%s:%d", o.IP, o.Port)
			if !svcSeen[key] {
				sum.Services = append(sum.Services, planner.IPPort{IP: o.IP, Port: o.Port})
				svcSeen[key] = true
			}

		case scanproto.ObsHTTP:
			svcID, err := in.serviceID(ctx, scopeID, o.IP, o.Port, "tcp", "open", now)
			if err != nil {
				return sum, err
			}
			so := domainObs(now)
			so.Host = norm(o.Host)
			so.Product = o.Product
			so.Version = o.Version
			// Only fields with a value. The store merges documents with jsonb
			// `||`, which takes the right-hand value for every key present — so
			// a stage that knows no title would erase one with "". And a nil
			// headers map marshals to JSON null, which `||` does not merge with
			// an object but concatenates into a two-element array; the host
			// page then had an array where it expected a map (React error #31).
			so.HTTP = map[string]any{}
			if o.Status != 0 {
				so.HTTP["status"] = o.Status
			}
			if o.Title != "" {
				so.HTTP["title"] = o.Title
			}
			if len(o.Headers) > 0 {
				so.HTTP["headers"] = o.Headers
			}
			if o.Favicon != "" {
				so.HTTP["favicon"] = o.Favicon
			}
			if len(o.Cookies) > 0 {
				so.HTTP["cookies"] = o.Cookies
			}
			if err := in.st.UpsertServiceObservation(ctx, svcID, runID, workerID, so); err != nil {
				return sum, err
			}
			if u := urlFor(o); u != "" && !urlSeen[u] {
				sum.WebURLs = append(sum.WebURLs, u)
				urlSeen[u] = true
			}

		case scanproto.ObsTLS:
			svcID, err := in.serviceID(ctx, scopeID, o.IP, o.Port, "tcp", "open", now)
			if err != nil {
				return sum, err
			}
			so := domainObs(now)
			so.TLS = map[string]any{"cert_sha256": o.CertSHA256, "subject_cn": o.SubjectCN, "issuer": o.Issuer, "sans": o.SANs, "not_after": o.NotAfter}
			if err := in.st.UpsertServiceObservation(ctx, svcID, runID, workerID, so); err != nil {
				return sum, err
			}
			// The names a certificate is for, for the planner to resolve in
			// a follow-up run (planner.resolveNewNames).
			for _, n := range append([]string{o.SubjectCN}, o.SANs...) {
				if n = norm(n); n != "" && !nameSeen[n] {
					nameSeen[n] = true
					sum.Names = append(sum.Names, n)
				}
			}
			// A date the certificate stops working on is the one thing a scan
			// learns with a deadline attached; raise it where findings live
			// rather than leaving it in the TLS details.
			for _, cf := range certFindings(o.NotAfter, o.SubjectCN, o.Issuer, norm(o.Host), now) {
				in.finding(ctx, runID, scopeID, svcID, "service", cf.Kind, cf.Severity, cf.Title, cf.Evidence, now)
			}

		case scanproto.ObsTech:
			svcID, err := in.serviceID(ctx, scopeID, o.IP, o.Port, "tcp", "open", now)
			if err != nil {
				return sum, err
			}
			if err := in.st.UpsertTechnology(ctx, svcID, o.TechName, o.TechVersion, o.TechCPE, o.TechConfidence, now); err != nil {
				return sum, err
			}

		case scanproto.ObsScreenshot:
			svcID, err := in.serviceID(ctx, scopeID, o.IP, o.Port, "tcp", "open", now)
			if err != nil {
				return sum, err
			}
			so := domainObs(now)
			so.Host = norm(o.Host)
			so.ScreenshotKey = o.ScreenshotKey
			if err := in.st.UpsertServiceObservation(ctx, svcID, runID, workerID, so); err != nil {
				return sum, err
			}

		case scanproto.ObsEvidence:
			// A kept response (wiki/Evidence-and-Rematching.md). Best-effort:
			// it is the raw material for judging the site again later, not a
			// fact the run's progress depends on, so a failure is logged and
			// the batch goes on.
			if o.Evidence == nil || o.Evidence.Path == "" {
				continue
			}
			svcID, err := in.serviceID(ctx, scopeID, o.IP, o.Port, "tcp", "open", now)
			if err != nil {
				return sum, err
			}
			if err := in.st.RecordHTTPEvidence(ctx, svcID, runID, norm(o.Host), *o.Evidence, evidence.Digest(*o.Evidence), now); err != nil {
				slog.Warn("evidence not kept", "run", runID, "ip", o.IP, "port", o.Port,
					"host", o.Host, "path", o.Evidence.Path, "err", err)
			}

		case scanproto.ObsPath:
			// content-discovery hit; surfaced as an informational finding on the service
			svcID, err := in.serviceID(ctx, scopeID, o.IP, o.Port, "tcp", "open", now)
			if err == nil {
				// The name is part of the finding: /admin on one virtual host is
				// not /admin on another that shares the address.
				title := "Discovered path: " + o.Path
				if h := norm(o.Host); h != "" {
					title += " on " + h
				}
				in.finding(ctx, runID, scopeID, svcID, "service", "content_discovery", "info",
					title, map[string]any{"path": o.Path, "status": o.Status, "host": norm(o.Host)}, now)
			}

		case scanproto.ObsFinding:
			var assetID uuid.UUID
			if o.IP != "" && o.Port != 0 {
				assetID, _ = in.serviceID(ctx, scopeID, o.IP, o.Port, "tcp", "open", now)
			}
			title := o.FindingTitle
			if h := norm(o.Host); h != "" {
				title += " on " + h
			}
			in.finding(ctx, runID, scopeID, assetID, "service", o.FindingKind, sev(o.FindingSeverity),
				title, map[string]any{"banner": o.Banner, "host": norm(o.Host)}, now)
		}
	}
	if skipped > 0 {
		slog.Warn("observations without an address were skipped",
			"stage", stage, "run", runID, "skipped", skipped, "of", len(obs))
	}
	return sum, nil
}

func (in *Ingestor) serviceID(ctx context.Context, scopeID uuid.UUID, ip string, port int, proto, state string, at time.Time) (uuid.UUID, error) {
	ipID, err := in.st.UpsertIP(ctx, scopeID, ip, at)
	if err != nil {
		return uuid.Nil, err
	}
	if proto == "" {
		proto = "tcp"
	}
	if state == "" {
		state = "open"
	}
	return in.st.UpsertService(ctx, ipID, port, proto, state, at)
}

func domainObs(at time.Time) domainServiceObs { return domainServiceObs{At: at} }

// domainServiceObs is an alias to the store's expected shape.
type domainServiceObs = domainObsAlias

func norm(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

func urlFor(o scanproto.Observation) string {
	if o.IP == "" || o.Port == 0 {
		return ""
	}
	scheme := "http"
	if o.Port == 443 || o.Port == 8443 {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s:%d", scheme, o.IP, o.Port)
}

func sev(s string) string {
	switch s {
	case "critical", "high", "medium", "low", "info":
		return s
	default:
		return "info"
	}
}

// finding upserts a finding and records that this run observed it. The
// observation is what makes history possible: without it a finding present in
// one scan and absent in the next looks identical to one present in both.
func (in *Ingestor) finding(ctx context.Context, runID, scopeID, assetID uuid.UUID,
	assetKind, kind, severity, title string, evidence map[string]any, at time.Time) {
	id, err := in.st.UpsertFinding(ctx, scopeID, assetID, assetKind, kind, severity, title, evidence, at)
	if err != nil {
		slog.Warn("finding not recorded", "kind", kind, "title", title, "err", err)
		return
	}
	if err := in.st.RecordFindingObservation(ctx, id, runID, severity, evidence, at); err != nil {
		slog.Warn("finding observation not recorded", "finding", id, "run", runID, "err", err)
	}
}
