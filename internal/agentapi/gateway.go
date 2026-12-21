// Package agentapi is the agent-facing gateway: the only internet-facing
// component. It terminates worker WebSocket control channels, leases and
// dispatches scan tasks, ingests confined results, and issues presigned
// artifact URLs (wiki/Architecture.md §3.2, §7, §8).
package agentapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cobbbex/pinkglasses/internal/store"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/cobbbex/pinkglasses/internal/config"
	"github.com/cobbbex/pinkglasses/internal/dispatch"
	"github.com/cobbbex/pinkglasses/internal/domain"
	"github.com/cobbbex/pinkglasses/internal/ingest"
	"github.com/cobbbex/pinkglasses/internal/obj"
	"github.com/cobbbex/pinkglasses/internal/planner"
	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

// Gateway serves the agent-facing API.
type Gateway struct {
	st       *store.Store
	cfg      config.Gateway
	proxies  *trustedProxies
	disp     *dispatch.Dispatcher
	ingest   *ingest.Ingestor
	obj      *obj.Store
	upgrader websocket.Upgrader

	mu    sync.Mutex
	conns map[uuid.UUID]*websocket.Conn // workerID -> control channel

	pmu       sync.Mutex
	runParams map[string]map[string]string // runID -> effective params (cache)

	// bmu guards the heartbeat bookkeeping: when each connected worker last
	// beat (for gap warnings), and which lost leases have been logged.
	bmu        sync.Mutex
	lastBeat   map[uuid.UUID]time.Time
	lostLeases map[string]bool
}

// New builds a Gateway.
func New(st *store.Store, cfg config.Gateway) *Gateway {
	return &Gateway{
		st:      st,
		proxies: parseTrustedProxies(cfg.TrustedProxies),
		cfg:     cfg,
		disp: dispatch.New(st, int(cfg.LeaseTTL.Seconds())).
			WithBruteCap(cfg.BrutePerWorker).
			WithBrowserCap(cfg.BrowserPerWorker).
			WithCompanyCap(cfg.TasksPerCompany),
		ingest:     ingest.New(st),
		obj:        obj.New(cfg.S3),
		conns:      map[uuid.UUID]*websocket.Conn{},
		runParams:  map[string]map[string]string{},
		lastBeat:   map[uuid.UUID]time.Time{},
		lostLeases: map[string]bool{},
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			CheckOrigin:     func(*http.Request) bool { return true }, // agents are non-browser
		},
	}
}

// SeedBootstrapToken registers the shared local-worker bootstrap token so
// containers on the internal network self-enroll without a manual token step.
// No-op when unconfigured.
func (g *Gateway) SeedBootstrapToken(ctx context.Context) error {
	if g.cfg.LocalBootstrapToken == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(g.cfg.LocalBootstrapToken))
	var poolID *uuid.UUID
	if id, err := g.st.PoolByName(ctx, "local"); err == nil {
		poolID = &id
	}
	return g.st.EnsureBootstrapToken(ctx, sum[:], poolID)
}

// isPrivateAddr reports whether an address is RFC1918/loopback/link-local, i.e.
// the worker connected from inside your network rather than the internet.
func isPrivateAddr(s string) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast()
}

// Routes returns the gateway HTTP handler.
func (g *Gateway) Routes() http.Handler {
	r := chi.NewRouter()
	// The api has had this since it was written; the gateway never did, so a
	// panic in a handler here closed one worker's connection and logged
	// nothing. It would not have caught the scope-cache race — a runtime throw
	// is not recoverable — but everything short of that is worth a 500 and a
	// line in the log rather than a silent hangup.
	r.Use(middleware.Recoverer)
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	r.Get("/install.sh", g.installScript)
	r.Route("/agent/v1", func(r chi.Router) {
		r.Post("/enroll", g.enroll)
		r.Get("/connect", g.connect)
		r.Post("/results", g.results)
		r.Post("/artifacts/presign", g.presign)
		// Wordlists come from the gateway, which every worker can reach by
		// definition — it is what they connect to — rather than from a
		// presigned object-store URL that names an internal host a fleet
		// worker inside a VPN namespace, or a VPS worker, may not resolve.
		r.Get("/wordlists", g.listWordlists)
		r.Get("/wordlists/{sha}", g.serveWordlist)
		// Kept responses (evidence/v1): ask what is missing, send that.
		r.Post("/evidence/missing", g.evidenceMissing)
		r.Put("/evidence/blobs/{sha}", g.evidenceBlob)
	})
	return r
}

// enroll redeems a one-time token and returns a worker identity + credential.
func (g *Gateway) enroll(w http.ResponseWriter, r *http.Request) {
	var req scanproto.EnrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(req.Token))
	tok, ok, _ := g.st.RedeemEnrollment(r.Context(), sum[:])
	poolID, kind := tok.PoolID, tok.Kind
	if !ok {
		http.Error(w, "invalid or expired token", http.StatusUnauthorized)
		return
	}
	if kind == "" {
		kind = string(scanproto.KindVPS)
	}

	raw, hash := newCredential()
	caps := make([]string, len(req.Capabilities))
	for i, c := range req.Capabilities {
		caps[i] = string(c)
	}

	srcIP := g.observedIP(r)
	isLocal := kind == string(scanproto.KindLocal)

	// A local worker is only trusted as local if it actually connected from a
	// private address. A bootstrap token that leaked to the internet therefore
	// cannot mint an auto-approved worker on someone else's machine.
	trustedLocal := isLocal && isPrivateAddr(srcIP)
	if isLocal && !trustedLocal {
		kind = string(scanproto.KindVPS)
		slog.Warn("local token redeemed from a public address; treating as remote", "src", srcIP)
	}

	status := domain.WorkerPending
	if trustedLocal {
		status = domain.WorkerActive // no human approval needed on your own network
	}
	// A token an SSH exit delivered: a signed-in user asked for this worker
	// and the app put the token on the box itself, over a session it
	// authenticated, so there is nobody left to ask.
	if tok.Preapproved {
		status = domain.WorkerActive
	}

	worker := domain.Worker{
		PoolID:       poolID,
		Name:         firstNonEmpty(req.Name, req.Hostname, "worker"),
		Kind:         kind,
		Capabilities: caps,
		Tools:        req.Tools,
		AgentVersion: req.AgentVersion,
		// What the worker says it can carry, not what we wish it could. This
		// was hardcoded to 8 and the reported value ignored, so a worker on a
		// small machine — or one deliberately given one slot — was handed
		// eight tasks and ran all eight.
		MaxConcurrency: workerSlots(req.MaxConcurrency),
		// The token's pool decides whose worker this is; the worker has no
		// say. Only that account sees it and only its runs are sent here.
		OwnerID: tok.OwnerID,
	}
	if tok.EgressHint != nil {
		// Through a tunnel the source is the tunnel's private end; the
		// token names the box the worker really runs on.
		worker.EgressIP = tok.EgressHint
	} else if srcIP != "" {
		worker.EgressIP = &srcIP
	}
	// A restarted container re-enrols under the same hostname; drop the row it
	// left behind so the fleet shows one entry per worker rather than a growing
	// column of duplicates.
	if n, _ := g.st.PruneReplacedWorker(r.Context(), worker.Name, worker.Kind, worker.OwnerID); n > 0 {
		slog.Info("replaced a disconnected worker of the same name",
			"name", worker.Name, "removed", n)
	}

	id, err := g.st.CreateWorker(r.Context(), worker, hash, status)
	if err != nil {
		http.Error(w, "enroll failed", http.StatusInternalServerError)
		return
	}
	slog.Info("worker enrolled", "worker", id, "kind", kind, "status", status, "src", srcIP)
	writeJSON(w, http.StatusCreated, scanproto.EnrollResponse{WorkerID: id.String(), Credential: raw})
}

// connect authenticates a worker and runs its control channel + dispatch loop.
func (g *Gateway) connect(w http.ResponseWriter, r *http.Request) {
	workerID, worker, ok := g.authWorker(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if worker.Status == domain.WorkerRevoked || worker.Status == domain.WorkerQuarantined {
		http.Error(w, "worker not permitted", http.StatusForbidden)
		return
	}
	// Where this worker reaches the gateway: the address its jobs' result
	// and wordlist URLs are built on.
	base := g.workerBase(r)
	conn, err := g.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	g.register(workerID, conn)
	defer g.unregister(workerID)
	_ = g.st.TouchWorker(r.Context(), workerID, egressToRecord(worker.Kind, g.observedIP(r)))

	// reader: heartbeats and acks
	// closed when the reader gives up, which is how a dead worker ends this
	// handler: the HTTP request context does not cancel on a killed peer, so
	// without this the dispatch loop would keep running against a corpse and
	// unregister would never fire.
	gone := make(chan struct{})
	// Tasks the worker should stop, found by the reader. The loop below is
	// this connection's only writer, so the reader hands them over rather
	// than writing itself.
	cancels := make(chan string, 64)
	go func() {
		defer close(gone)
		g.readLoop(workerID, conn, cancels)
	}()

	// dispatch loop: lease tasks and push them while the worker is active.
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	ctx := r.Context()
	for {
		select {
		case <-gone:
			return
		case <-ctx.Done():
			return
		case id := <-cancels:
			env := scanproto.Envelope{Type: "cancel", Cancel: &scanproto.CancelMessage{TaskID: id}}
			if err := conn.WriteJSON(env); err != nil {
				return
			}
		case <-ticker.C:
			cur, state := g.reloadWorker(ctx, workerID)
			if state == workerMissing {
				// The row is gone — reaped as stale, or removed in the UI — but
				// this socket is still open, so the worker keeps sending
				// heartbeats that update zero rows and keeps logging "control
				// channel up". Holding it here forever is how a whole fleet
				// once vanished while every worker believed it was fine. Close
				// with a reason; the reconnect gets a 401 and the worker
				// already knows to re-enrol on that.
				slog.Warn("worker has no record any more; closing its channel so it re-enrols",
					"worker", workerID)
				_ = conn.WriteControl(websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.ClosePolicyViolation,
						"unknown to the control plane; re-enrol"),
					time.Now().Add(2*time.Second))
				return
			}
			if state != workerOK || cur.Status != domain.WorkerActive {
				continue // db hiccup, or pending/draining/quarantined: hold, no new leases
			}
			// Counted from the task table on every tick, not from
			// worker.running_tasks: see store.WorkerInFlight.
			inFlight, err := g.st.WorkerInFlight(ctx, workerID)
			if err != nil {
				continue // unknown load: lease nothing rather than overfill
			}
			slots := cur.MaxConcurrency - inFlight
			if slots <= 0 {
				continue
			}
			jobs, err := g.disp.Lease(ctx, workerID, cur.Capabilities, cur.PoolID, slots)
			if err != nil {
				slog.Error("lease failed", "worker", workerID, "err", err)
				continue
			}
			if len(jobs) == 0 {
				continue
			}
			for i := range jobs {
				job := &jobs[i]
				job.Ingest = scanproto.IngestInfo{URL: base + "/agent/v1/results"}
				job.Params.Tool = g.paramsForRun(ctx, job.RunID)
				g.recordLists(ctx, job, g.attachWordlist(ctx, job, base))
				env := scanproto.Envelope{Type: "job", Job: job}
				if err := conn.WriteJSON(env); err != nil {
					return
				}
			}
			_ = g.st.TouchWorker(ctx, workerID, "")
		}
	}
}

// attachDirWordlist gives a dir_brute job the directory list its run selected.
//
// Unlike subdomain brute-forcing, which fans out one task per list, directory
// search runs one task per URL and uses a single list: the run's default. A run
// without one is not an error — the worker falls back to the list baked into
// its image.
func (g *Gateway) attachDirWordlist(ctx context.Context, job *scanproto.Job, base string) (used taskLists) {
	// Until a registry list is attached, the worker takes one from its
	// image, chosen by the dir_wordlist setting.
	used.name = imageDirList(job.Params.Tool)
	runID, err := uuid.Parse(job.RunID)
	if err != nil {
		return
	}
	lists, err := g.st.RunWordlistsByKind(ctx, runID, "dir")
	if err != nil || len(lists) == 0 {
		return
	}
	wl := lists[0]
	if len(lists) > 1 {
		// Subdomain brute-forcing fans out one task per default list; directory
		// search uses one. Marking several default is therefore not an error but
		// it is a surprise, so say which one is actually being used.
		names := make([]string, len(lists))
		for i, l := range lists {
			names[i] = l.Name
		}
		slog.Warn("several directory wordlists are marked default; using the first",
			"using", wl.Name, "available", strings.Join(names, ", "))
	}
	url, err := g.listURL(wl, base)
	if err != nil {
		slog.Warn("could not build a download url for the directory wordlist", "list", wl.Name, "err", err)
		return
	}
	job.Params.WordlistURL = url
	job.Params.WordlistName = wl.Name
	if wl.SHA256 != nil {
		job.Params.WordlistSHA = *wl.SHA256
	}
	id := wl.ID
	used.id, used.name = &id, wl.Name
	return
}

// taskLists is what a brute-force task was handed: its wordlist, and for a
// DNS brute force the resolvers it queries through. An empty name means the
// task uses no list.
type taskLists struct {
	id        *uuid.UUID
	name      string
	resolvers string
}

// The lists baked into the worker image, named as the run view shows them
// when a task falls back to one.
const (
	imageDNSList       = "built into the worker image (subdomains)"
	imageResolversList = "built into the worker image"
)

// imageDirList names the image list a directory search falls back to: the
// dir_wordlist setting picks between the two shipped. A run with gobuster
// switched off brute-forces nothing, so it has none.
func imageDirList(params map[string]string) string {
	if params["gobuster_enabled"] == "false" {
		return ""
	}
	if params["dir_wordlist"] == "dns" {
		return "built into the worker image (dns)"
	}
	return "built into the worker image (common)"
}

// recordLists notes on the task which lists it was handed, so the run view
// can say what each brute force is working through.
func (g *Gateway) recordLists(ctx context.Context, job *scanproto.Job, used taskLists) {
	if used.name == "" && used.resolvers == "" {
		return
	}
	id, err := uuid.Parse(job.TaskID)
	if err != nil {
		return
	}
	if err := g.st.SetTaskLists(ctx, id, used.id, used.name, used.resolvers); err != nil {
		slog.Warn("could not record a task's wordlist", "task", job.TaskID, "err", err)
	}
}

// workerBase is the gateway's address as the worker making this request
// reached it, for the URLs handed back to that worker. A fixed public URL was
// used once, and a worker that reaches the gateway any other way — through an
// SSH exit's tunnel (127.0.0.1:<port> on its VPS), a mesh VPN, a relay — was
// told to post its results somewhere it could not reach: the scan ran and
// nothing arrived. The Host the worker sent is by definition reachable from
// it. Behind a TLS-terminating proxy the scheme comes from X-Forwarded-Proto.
func (g *Gateway) workerBase(r *http.Request) string {
	if r.Host == "" {
		return g.cfg.PublicGatewayURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else if p := r.Header.Get("X-Forwarded-Proto"); p == "https" || p == "http" {
		scheme = p
	}
	return scheme + "://" + r.Host
}

// listURL is the download URL a job carries for a list: the gateway's own
// route when the list has a content hash, a presigned store URL otherwise.
func (g *Gateway) listURL(wl store.Wordlist, base string) (string, error) {
	if wl.SHA256 != nil && *wl.SHA256 != "" && base != "" {
		return base + "/agent/v1/wordlists/" + *wl.SHA256, nil
	}
	return g.obj.PresignGet(wl.ObjectKey, 2*time.Hour, time.Now())
}

// listWordlists tells a worker which lists exist, so it can fill its cache at
// start rather than in the middle of a scan.
func (g *Gateway) listWordlists(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := g.authWorker(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	base := g.workerBase(r)
	all, err := g.st.ListWordlists(r.Context(), "")
	if err != nil {
		http.Error(w, "wordlists unavailable", http.StatusInternalServerError)
		return
	}
	type entry struct {
		Name      string `json:"name"`
		Kind      string `json:"kind"`
		SHA256    string `json:"sha256"`
		SizeBytes int64  `json:"size_bytes"`
		URL       string `json:"url"`
	}
	out := []entry{}
	for _, wl := range all {
		if wl.Status != "ready" || wl.SHA256 == nil || *wl.SHA256 == "" {
			continue
		}
		u, err := g.listURL(wl, base)
		if err != nil {
			continue
		}
		out = append(out, entry{Name: wl.Name, Kind: wl.Kind, SHA256: *wl.SHA256, SizeBytes: wl.SizeBytes, URL: u})
	}
	writeJSON(w, http.StatusOK, out)
}

// serveWordlist streams one list by content hash. The gateway reads it from
// object storage itself — the worker never needs to reach the store.
func (g *Gateway) serveWordlist(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := g.authWorker(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	sha := chi.URLParam(r, "sha")
	if len(sha) != 64 {
		http.Error(w, "bad hash", http.StatusBadRequest)
		return
	}
	wl, err := g.st.WordlistBySHA(r.Context(), sha)
	if err != nil {
		http.Error(w, "no ready wordlist with that hash", http.StatusNotFound)
		return
	}
	u, err := g.obj.PresignGet(wl.ObjectKey, 5*time.Minute, time.Now())
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusBadGateway)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
	if err != nil {
		http.Error(w, "storage unavailable", http.StatusBadGateway)
		return
	}
	resp, err := wordlistClient.Do(req)
	if err != nil {
		http.Error(w, "storage unavailable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		http.Error(w, "storage answered "+resp.Status, http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if wl.SizeBytes > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(wl.SizeBytes, 10))
	}
	w.Header().Set("X-Wordlist-Name", wl.Name)
	_, _ = io.Copy(w, resp.Body)
}

var wordlistClient = &http.Client{Timeout: 30 * time.Minute}

// paramsForRun returns a run's validated scan params, cached to avoid a DB hit
// attachWordlist gives a dns_brute job a short-lived download URL for the list
// it must use. The URL is minted at dispatch rather than at planning time so it
// is still valid when the task is actually leased, which may be much later.
func (g *Gateway) attachWordlist(ctx context.Context, job *scanproto.Job, base string) (used taskLists) {
	if job.Stage == scanproto.StageDirBrute {
		return g.attachDirWordlist(ctx, job, base)
	}
	if job.Stage != scanproto.StageDNSBrute || len(job.Targets) == 0 {
		return
	}
	// Whatever is not attached below, the worker takes from its image.
	used.name, used.resolvers = imageDNSList, imageResolversList
	g.attachDNSList(ctx, job, base, &used)

	// Every brute task also needs resolvers. Take the run's selection; the
	// worker falls back to the list baked into its image if none is attached.
	runID, err := uuid.Parse(job.RunID)
	if err != nil {
		return
	}
	res, err := g.st.RunWordlistsByKind(ctx, runID, "resolvers")
	if err != nil || len(res) == 0 {
		return
	}
	rl := res[0]
	rurl, err := g.listURL(rl, base)
	if err != nil {
		slog.Warn("could not build a download url for the resolvers", "list", rl.Name, "err", err)
		return
	}
	job.Params.ResolversURL = rurl
	job.Params.ResolversName = rl.Name
	if rl.SHA256 != nil {
		job.Params.ResolversSHA = *rl.SHA256
	}
	used.resolvers = rl.Name
	return
}

// attachDNSList attaches the subdomain list a dns_brute task was planned
// with, and notes it in used.
func (g *Gateway) attachDNSList(ctx context.Context, job *scanproto.Job, base string, used *taskLists) {
	id, err := uuid.Parse(job.Targets[0].WordlistID)
	if err != nil {
		return
	}
	wl, err := g.st.GetWordlist(ctx, id)
	if err != nil || wl.Status != "ready" {
		return
	}
	url, err := g.listURL(wl, base)
	if err != nil {
		slog.Warn("could not build a download url for the wordlist", "wordlist", wl.Name, "err", err)
		return
	}
	job.Params.WordlistURL = url
	job.Params.WordlistName = wl.Name
	if wl.SHA256 != nil {
		job.Params.WordlistSHA = *wl.SHA256
	}
	used.id, used.name = &id, wl.Name
}

// per lease. Params were whitelisted server-side before storage.
func (g *Gateway) paramsForRun(ctx context.Context, runID string) map[string]string {
	g.pmu.Lock()
	if p, ok := g.runParams[runID]; ok {
		g.pmu.Unlock()
		return p
	}
	g.pmu.Unlock()
	id, err := uuid.Parse(runID)
	if err != nil {
		return nil
	}
	p, err := g.st.GetRunParams(ctx, id)
	if err != nil {
		return nil
	}
	g.pmu.Lock()
	g.runParams[runID] = p
	g.pmu.Unlock()
	return p
}

// controlIdleTimeout is how long the gateway waits for any message from a worker
// before treating the connection as dead. Workers heartbeat every 15s, so this
// allows two misses. Without a deadline a killed worker leaves the read blocked
// on a TCP connection that never closes, so the fleet keeps showing it active
// and its connection is never released.
const controlIdleTimeout = 45 * time.Second

func (g *Gateway) readLoop(workerID uuid.UUID, conn *websocket.Conn, cancels chan<- string) {
	_ = conn.SetReadDeadline(time.Now().Add(controlIdleTimeout))
	opened := time.Now()
	lastRunning := 0
	for {
		var hb scanproto.Heartbeat
		if err := conn.ReadJSON(&hb); err != nil {
			// What the worker last said it was running is what is now at
			// risk: those leases expire unless it is back within the TTL.
			slog.Info("control channel closed", "worker", workerID, "err", err,
				"open_for", time.Since(opened).Round(time.Second).String(),
				"tasks_last_reported", lastRunning, "lease_ttl", g.cfg.LeaseTTL.String())
			g.bmu.Lock()
			delete(g.lastBeat, workerID)
			g.bmu.Unlock()
			return
		}
		lastRunning = len(hb.RunningTasks)
		// Any message proves the worker is alive; push the deadline out.
		_ = conn.SetReadDeadline(time.Now().Add(controlIdleTimeout))
		ctx := context.Background()

		if hb.Stopping {
			// The worker is shutting down cleanly, so its tasks are not
			// continuing. Re-queue them now instead of stalling the run until
			// each lease expires.
			n, err := g.st.ReleaseWorkerLeases(ctx, workerID)
			if err != nil {
				slog.Warn("could not release leases on worker shutdown",
					"worker", workerID, "err", err)
			}
			slog.Info("worker is stopping", "worker", workerID, "requeued_tasks", n)
			_ = g.st.MarkWorkerDisconnected(ctx, workerID)
			return
		}

		// A late heartbeat is the early sign of the failures that show up
		// later as expired leases; say so while the worker is still here.
		if gap := g.beat(workerID); gap > 2*heartbeatEvery+5*time.Second {
			slog.Warn("heartbeat gap", "worker", workerID, "gap", gap.Round(time.Second).String(),
				"running_tasks", len(hb.RunningTasks), "lease_ttl", g.cfg.LeaseTTL.String())
		}
		_ = g.st.TouchWorker(ctx, workerID, "")
		if err := g.st.SetWorkerRunning(ctx, workerID, len(hb.RunningTasks)); err != nil {
			slog.Warn("could not record what the worker is running", "worker", workerID, "err", err)
		}
		// A worker keeps its credential across restarts, so a changed
		// ASM_WORKER_MAX_CONCURRENCY arrives on the heartbeat rather than at
		// enrolment. Only written when it differs, so this is a no-op read for
		// every beat after the first.
		if n := workerSlots(hb.MaxConcurrency); hb.MaxConcurrency > 0 {
			if changed, err := g.st.SetWorkerConcurrency(ctx, workerID, n); err != nil {
				slog.Warn("could not record what the worker can carry", "worker", workerID, "err", err)
			} else if changed {
				slog.Info("worker capacity changed", "worker", workerID, "max_concurrency", n)
			}
		}
		// What the worker says it is running: with lease tokens from a
		// current worker, ids only from an older one.
		held := hb.Leases
		if len(held) == 0 {
			for _, tid := range hb.RunningTasks {
				held = append(held, scanproto.HeldLease{TaskID: tid})
			}
		}
		ttl := int(g.cfg.LeaseTTL.Seconds())
		for _, h := range held {
			id, err := uuid.Parse(h.TaskID)
			if err != nil {
				continue
			}
			// The heartbeat proves ownership by worker identity, not by lease
			// token, so extend on that.
			ok, err := g.st.ExtendLeaseForWorker(ctx, id, workerID, ttl)
			if err != nil || ok {
				continue
			}
			// Not this worker's any more. If the reaper re-queued it and no
			// one has taken it since, hand it back on the lease the worker
			// still holds: the work in progress then lands instead of being
			// refused and redone. That needs the token, which only current
			// workers send.
			if tok, err := uuid.Parse(h.LeaseToken); err == nil {
				if back, err := g.st.ReadoptTask(ctx, id, workerID, tok, ttl); err == nil && back {
					b, _ := g.st.TaskBrief(ctx, id)
					slog.Info("lease re-adopted: the task had expired and been re-queued, but its worker is back and nobody else took it, so it keeps the task",
						"worker", workerID, "task", id, "stage", b.Stage, "target", b.Target)
					continue
				}
			}
			b, _ := g.st.TaskBrief(ctx, id)
			// Stopped, failed, or taken by another worker: whatever this one
			// is still doing will be refused, and its tools are load on the
			// machine for nothing — a stopped run's brute force went on for
			// hours. Tell it to stop. Done is a heartbeat that crossed the
			// result; pending is a re-queue an older worker could not re-adopt,
			// and is left to finish as before.
			if b.Status != "done" && b.Status != "pending" {
				select {
				case cancels <- id.String():
				default: // the writer is behind; the next heartbeat asks again
				}
			}
			if g.noteLostLease(workerID, id) {
				if b.Status == "done" {
					continue // it just finished; the heartbeat was in flight
				}
				slog.Warn("heartbeat names a task this worker no longer holds — its lease expired and another worker took it, or it was cancelled; the work in progress will be refused",
					"worker", workerID, "task", id, "stage", b.Stage, "target", b.Target,
					"task_status", b.Status, "now_held_by", b.WorkerName, "attempt", b.Attempts)
			}
		}
	}
}

// heartbeatEvery is how often a worker sends a heartbeat (scanner.Agent).
const heartbeatEvery = 15 * time.Second

// beat records a heartbeat's arrival and returns the time since the previous
// one from the same worker, or zero for the first after a connection.
func (g *Gateway) beat(workerID uuid.UUID) time.Duration {
	g.bmu.Lock()
	defer g.bmu.Unlock()
	now := time.Now()
	var gap time.Duration
	if last, ok := g.lastBeat[workerID]; ok {
		gap = now.Sub(last)
	}
	g.lastBeat[workerID] = now
	return gap
}

// noteLostLease reports whether this (worker, task) pair has not been logged
// yet, so a worker grinding on a task it lost is logged once, not on every
// heartbeat until it finishes.
func (g *Gateway) noteLostLease(workerID, taskID uuid.UUID) bool {
	g.bmu.Lock()
	defer g.bmu.Unlock()
	key := workerID.String() + "/" + taskID.String()
	if g.lostLeases[key] {
		return false
	}
	g.lostLeases[key] = true
	return true
}

// results ingests a batch of observations under lease-token authentication and
// result confinement.
func (g *Gateway) results(w http.ResponseWriter, r *http.Request) {
	workerID, _, ok := g.authWorker(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var res scanproto.Result
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&res); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	taskID, err := uuid.Parse(res.TaskID)
	if err != nil {
		slog.Warn("results refused: bad task id", "worker", workerID, "task", res.TaskID)
		http.Error(w, "bad task id", http.StatusBadRequest)
		return
	}
	leaseTok, err := uuid.Parse(res.LeaseToken)
	if err != nil {
		slog.Warn("results refused: bad lease token", "worker", workerID, "task", taskID)
		http.Error(w, "bad lease token", http.StatusBadRequest)
		return
	}

	// Verify the worker actually holds this task's lease.
	task, err := g.loadTask(r.Context(), taskID, workerID, leaseTok)
	if err != nil {
		// The lease may have expired while the worker was cut off, and the
		// task re-queued — but here is the worker, still holding the lease
		// and delivering. If nobody else took the task, hand it back on that
		// lease and accept the delivery: results arriving beat heartbeats
		// arriving when a worker comes back mid-post.
		if back, rerr := g.st.ReadoptTask(r.Context(), taskID, workerID, leaseTok, int(g.cfg.LeaseTTL.Seconds())); rerr == nil && back {
			if task, err = g.loadTask(r.Context(), taskID, workerID, leaseTok); err == nil {
				slog.Info("lease re-adopted on delivery: the task had expired and been re-queued, but its worker is back with results and nobody else took it",
					"worker", workerID, "task", taskID, "stage", task.stage, "observations", len(res.Observations))
			}
		}
	}
	if err != nil {
		// The observations in this batch are gone: the worker no longer holds
		// the task, so nothing may be written under it. Say what the task's
		// state is now, so the line explains itself: re-queued after its
		// lease expired, finished by another attempt, or simply gone.
		b, _ := g.st.TaskBrief(r.Context(), taskID)
		expired := ""
		if b.LeaseExpiresAt != nil {
			expired = time.Since(*b.LeaseExpiresAt).Round(time.Second).String() + " ago"
		}
		slog.Warn("results refused: the worker no longer holds this task's lease",
			"worker", workerID, "task", taskID, "stage", b.Stage, "target", b.Target,
			"task_status", b.Status, "now_held_by", b.WorkerName, "attempt", b.Attempts,
			"current_lease_expires", expired, "observations_discarded", len(res.Observations),
			"final", res.Final, "err", err)
		http.Error(w, "stale or invalid lease", http.StatusConflict)
		return
	}

	// Result confinement: reject assets outside the assigned target.
	if bad, why := confineViolation(task.target, res.Observations); bad {
		slog.Warn("confinement violation; quarantining worker", "worker", workerID, "why", why)
		_ = g.st.SetWorkerStatus(r.Context(), workerID, domain.WorkerQuarantined)
		http.Error(w, "confinement violation", http.StatusForbidden)
		return
	}

	summary, err := g.ingest.Process(r.Context(), task.runID, &workerID, scanproto.Stage(task.stage), res.Observations)
	if err != nil {
		slog.Error("ingest failed; observations dropped", "worker", workerID,
			"task", taskID, "stage", task.stage, "observations", len(res.Observations), "err", err)
		http.Error(w, "ingest error", http.StatusInternalServerError)
		return
	}

	// Merge every batch into the task's stored summary. Results arrive in
	// chunks and the closing batch carries no observations, so computing the
	// summary from one batch stored an empty one — which silently left the
	// planner with no addresses to scan and no services to probe.
	merged, err := g.mergeTaskSummary(r.Context(), taskID, summary)
	if err != nil {
		slog.Warn("could not merge task summary", "task", taskID, "err", err)
	}

	switch {
	case res.Final && res.Status == "error":
		// A failed task must be recorded as failed, so it retries and so the
		// run shows it. Completing it regardless of status made every error
		// look like a clean finish: dispatch.Fail existed and nothing called
		// it, which is why a stage could refuse to run and still read as done.
		msg := strings.Join(res.Errors, "; ")
		if msg == "" {
			msg = "worker reported an error with no detail"
		}
		slog.Warn("task failed on the worker", "task", taskID, "stage", task.stage,
			"worker", workerID, "err", msg, "permanent", res.Permanent)
		if res.Permanent {
			_ = g.disp.FailForGood(r.Context(), taskID, leaseTok, msg)
		} else {
			_ = g.disp.Fail(r.Context(), taskID, leaseTok, msg)
		}
	case res.Final:
		_ = g.disp.Complete(r.Context(), taskID, leaseTok, merged)
	default:
		_ = g.disp.Heartbeat(r.Context(), taskID, leaseTok)
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": len(res.Observations)})
}

// presign issues a presigned PUT URL for a raw artifact or screenshot.
func (g *Gateway) presign(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := g.authWorker(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var in struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Key == "" {
		http.Error(w, "key required", http.StatusBadRequest)
		return
	}
	url, err := g.obj.PresignPut(in.Key, 15*time.Minute, time.Now())
	if err != nil {
		http.Error(w, "presign failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": url, "key": in.Key})
}

func (g *Gateway) installScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript")
	_, _ = w.Write([]byte(installSh))
}

// --- worker auth + connection registry ---

type taskInfo struct {
	runID  uuid.UUID
	stage  string
	target []byte
}

func (g *Gateway) loadTask(ctx context.Context, taskID, workerID, leaseTok uuid.UUID) (taskInfo, error) {
	var ti taskInfo
	err := g.st.Pool.QueryRow(ctx, `
		SELECT run_id, stage, target FROM scan_task
		WHERE id=$1 AND worker_id=$2 AND lease_token=$3 AND status IN ('leased','running')`,
		taskID, workerID, leaseTok).Scan(&ti.runID, &ti.stage, &ti.target)
	return ti, err
}

func (g *Gateway) authWorker(r *http.Request) (uuid.UUID, domain.Worker, bool) {
	wid := r.Header.Get("X-Worker-Id")
	cred := r.Header.Get("X-Worker-Credential")
	if wid == "" || cred == "" {
		// also allow query params for the WSS handshake
		wid = firstNonEmpty(wid, r.URL.Query().Get("worker_id"))
		cred = firstNonEmpty(cred, r.URL.Query().Get("credential"))
	}
	id, err := uuid.Parse(wid)
	if err != nil {
		return uuid.Nil, domain.Worker{}, false
	}
	worker, hash, err := g.st.WorkerForAuth(r.Context(), id)
	if err != nil || !verifyCredential(cred, hash) {
		return uuid.Nil, domain.Worker{}, false
	}
	return id, worker, true
}

// workerState is what reloadWorker learned: the row is there, the row is gone,
// or the database could not say. The middle one is the only one that ends a
// connection; the last is waited out, because closing a healthy worker's
// channel over a transient error would make every blip a re-enrolment.
type workerState int

const (
	workerOK workerState = iota
	workerMissing
	workerUnknown
)

func (g *Gateway) reloadWorker(ctx context.Context, id uuid.UUID) (domain.Worker, workerState) {
	worker, _, err := g.st.WorkerForAuth(ctx, id)
	switch {
	case err == nil:
		return worker, workerOK
	case errors.Is(err, store.ErrNoWorker):
		return domain.Worker{}, workerMissing
	default:
		return domain.Worker{}, workerUnknown
	}
}

// Connected is how many workers hold a control channel right now.
func (g *Gateway) Connected() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.conns)
}

func (g *Gateway) register(id uuid.UUID, conn *websocket.Conn) {
	g.mu.Lock()
	g.conns[id] = conn
	g.mu.Unlock()
	slog.Info("control channel open", "worker", id)
	// A worker holding an open channel is demonstrably alive, so lift a stale
	// mark. Nothing else does, and the dispatcher only leases to active workers,
	// so leaving it stale benches a healthy worker permanently. Pending,
	// draining, quarantined and revoked are deliberate states and are untouched
	// — registration must never silently approve a pending worker (§7.2).
	if err := g.st.ReviveWorker(context.Background(), id); err != nil {
		slog.Warn("could not revive worker", "worker", id, "err", err)
	}
}

func (g *Gateway) unregister(id uuid.UUID) {
	g.mu.Lock()
	delete(g.conns, id)
	g.mu.Unlock()
	// Reflect the disconnect at once rather than leaving the fleet list claiming
	// the worker is active until the heartbeat sweep notices 90 seconds later.
	if err := g.st.MarkWorkerDisconnected(context.Background(), id); err != nil {
		slog.Warn("could not mark worker disconnected", "worker", id, "err", err)
	}
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// observedIP is where a worker's request came from (see proxies.go).
func (g *Gateway) observedIP(r *http.Request) string {
	return g.proxies.clientIP(r)
}

// egressToRecord is the address to store for a worker that just connected,
// "" to keep the one on record. A remote worker never legitimately arrives
// from a private address: when it does, it came through a tunnel (an SSH
// exit) or a relay, and the address is that end's, not the worker's.
func egressToRecord(kind, src string) string {
	if kind != string(scanproto.KindLocal) && isPrivateAddr(src) {
		return ""
	}
	return src
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

var _ = planner.Apex

// workerSlots is how many tasks a worker may be handed at once: what it says
// it can carry, held to a sane range. Zero means it did not say — an older
// agent — and keeps the historical default.
func workerSlots(reported int) int {
	const (
		fallback = 8
		most     = 64
	)
	switch {
	case reported <= 0:
		return fallback
	case reported > most:
		return most
	}
	return reported
}

// mergeTaskSummary folds a batch's summary into whatever the task has already
// recorded, de-duplicating as it goes, and returns the merged JSON.
func (g *Gateway) mergeTaskSummary(ctx context.Context, taskID uuid.UUID, add planner.StageSummary) ([]byte, error) {
	var cur planner.StageSummary
	if raw, err := g.st.TaskResult(ctx, taskID); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &cur)
	}

	cur.Domains = mergeStrings(cur.Domains, add.Domains)
	for src, n := range add.Sources {
		if cur.Sources == nil {
			cur.Sources = map[string]int{}
		}
		cur.Sources[src] += n
	}
	cur.IPs = mergeStrings(cur.IPs, add.IPs)
	cur.WebURLs = mergeStrings(cur.WebURLs, add.WebURLs)
	cur.Names = mergeStrings(cur.Names, add.Names)

	seen := make(map[string]bool, len(cur.Services))
	for _, s := range cur.Services {
		seen[fmt.Sprintf("%s:%d", s.IP, s.Port)] = true
	}
	for _, s := range add.Services {
		if k := fmt.Sprintf("%s:%d", s.IP, s.Port); !seen[k] {
			seen[k] = true
			cur.Services = append(cur.Services, s)
		}
	}

	out, err := json.Marshal(cur)
	if err != nil {
		return nil, err
	}
	return out, g.st.SetTaskResult(ctx, taskID, out)
}

// mergeStrings appends the values of b not already in a.
func mergeStrings(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	seen := make(map[string]bool, len(a))
	for _, v := range a {
		seen[v] = true
	}
	for _, v := range b {
		if !seen[v] {
			seen[v] = true
			a = append(a, v)
		}
	}
	return a
}
