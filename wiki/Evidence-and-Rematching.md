# Evidence and re-matching

A scan keeps the HTTP responses it received, and the control plane runs the
fingerprint rules over them again whenever the rules change. A product you
write a fingerprint for **today** is found in scans that finished **last
month**, without sending a single request.

This page is the map of how that is built: what is kept, where it lives, how
it travels, how it is judged again, and what to keep true when you change it.
The short version for the impatient is the picture and the code map; the rest
explains them.

- [Why: collect, then interpret](#why-collect-then-interpret)
- [The picture](#the-picture)
- [Code map](#code-map)
- [What is kept](#what-is-kept)
- [How it travels](#how-it-travels)
- [Where it is stored](#where-it-is-stored)
- [The ruleset version](#the-ruleset-version)
- [The re-match job](#the-re-match-job)
- [What people see](#what-people-see)
- [Retention and deletion](#retention-and-deletion)
- [Privacy and safety](#privacy-and-safety)
- [Operating it](#operating-it)
- [Testing it](#testing-it)
- [Invariants — read before changing anything here](#invariants--read-before-changing-anything-here)
- [Limits and what is next](#limits-and-what-is-next)

## Why: collect, then interpret

Before this, a worker named software while it scanned and sent back only the
verdict ("Confluence 7.19"). The response it judged — above all the page body —
was read and thrown away. A rule added later could not be applied to anything
already scanned: the only way to find the new product was to scan again.

The internet-scanning platforms solved this long ago by separating the two
steps:

| Platform | What it keeps | How it re-labels |
|---|---|---|
| **Censys** / ZMap project | `zgrab2` writes the full exchange as JSON: headers, body, TLS handshake | a separate annotation step (`ztag`, later Censys's own pipeline) labels stored records, and runs again when labels change |
| **Shodan** | a banner per service: the raw response (HTTP headers + HTML, truncated) plus parsed fields — `http.html`, `http.title`, `http.favicon.hash`, `ssl.cert` — and per-IP history | tags derived from the stored banners; the raw data is what makes `http.html:"…"` searchable |
| **Rapid7 Sonar + Recog** | raw banner datasets | Recog fingerprints applied offline, as a library |
| Web archives (WARC) | raw request/response pairs | deduplicated by content hash |

PinkGlasses now does the same: **the worker is a collector of evidence; naming
software is a step that can be run again.** The worker still names what it
sees while it scans — the follow-up probes depend on what the front page
resembles — but it also sends the evidence back.

## The picture

```mermaid
flowchart LR
  subgraph W["Worker (tech_detect)"]
    F["fingerprint.Fetcher<br/>front page · follow-ups · baseline pages"]
    S["scanner.evidenceObservations<br/>gzip + sha256 each body"]
  end
  F --> S
  S -- "1 · POST /agent/v1/evidence/missing" --> G
  S -- "2 · PUT /agent/v1/evidence/blobs/{sha}<br/>(only the missing ones)" --> G
  S -- "3 · POST /agent/v1/results<br/>obs type 'evidence' (headers, body hash)" --> G
  G["Gateway<br/>verify hash · cap size"] -- put --> M[("MinIO<br/>evidence/&lt;2hex&gt;/&lt;sha256&gt;")]
  G -- "ingest" --> P[("Postgres<br/>http_evidence · evidence_site<br/>evidence_blob")]
  R["Scheduler leader<br/>rematch.Job"] -- "sites judged under<br/>another ruleset" --> P
  M -- bodies --> R
  R -- "technology rows<br/>source='rematch'" --> P
  P --> A["API · host page · MCP<br/>kept responses, ↻ marker"]
```

## Code map

| Where | What |
|---|---|
| `internal/fingerprint/fetch.go` | `Fetcher.Run`: front page, follow-up probes, then `Baseline` paths. `Result.TLS` (chain + negotiated params). `Response.Truncated`. `MaxBody` (512 KB). `BaselinePaths`. |
| `internal/fingerprint/ruleset.go` | `RulesVersion()` — hash of the embedded rule sources. `MatchAll()` — the one definition of "what a site's responses name", used by the worker and the re-match job alike. |
| `internal/fingerprint/hints.go` | Header and cookie-name hints (`HeaderHints`, `CookieHints`, `MergeHints`). Moved here from the worker so the control plane can run them; `internal/scanner/headertech.go` keeps thin aliases. |
| `internal/scanner/evidence.go` | `evidenceObservations`: compress, ask what is missing, upload, emit one `evidence` observation per response. |
| `internal/scanner/stage_products.go` | Where the fetch runs inside `tech_detect`; turns on the baseline and evidence when `keep_evidence` is on. |
| `internal/scanner/agent.go` | `gatewayEvidence`: the worker's client for the two gateway routes. |
| `internal/scanproto/scanproto.go` | `ObsEvidence`, `HTTPEvidence`, `TLSEvidence` — the wire format. |
| `internal/evidence/` | `Compress`/`Decompress`/`Verify` (gzip, sha256, bomb-proof caps), `Key(sha)`, `Digest(e)` (dedup identity). Imported by worker, gateway and scheduler — keep it dependency-light. |
| `internal/agentapi/evidence.go` | Gateway routes `POST /agent/v1/evidence/missing`, `PUT /agent/v1/evidence/blobs/{sha}`. |
| `internal/agentapi/confine.go` | `evidence` observations are confined to the task's IP like every other web observation. |
| `internal/ingest/ingest.go` | `case ObsEvidence`: digest computed **here** (never trusted from the worker), row upserted. |
| `internal/store/evidence.go` | Every query: blobs, kept responses, due sites, backlog, orphans. |
| `internal/store/asset.go` | `UpsertTechnologyMatched` and the `source`/`ruleset` columns on `technology`. |
| `internal/store/run.go` | `DeleteRun` removes responses no remaining run received. |
| `internal/rematch/judge.go` | `Judge(responses, wappalyzer)`, `Ruleset()`, `Wappalyzer()`. Only the scheduler imports this package — it carries wappalyzergo's ~4 MB of fingerprints, which the worker and gateway must not. |
| `internal/rematch/job.go` | `Job.Pass`: pick due sites, load bodies, `Judge`, record, mark. |
| `cmd/scheduler/main.go` | `runRematch` loop (leader only), `collectEvidence` (orphan blobs) in the 5-minute sweep. |
| `internal/httpapi/evidence.go` | `GET /services/{id}/responses`, `GET /services/{id}/responses/{rid}/{body\|chain}`. |
| `internal/httpapi/health.go` | The *re-match* row on the System page. |
| `internal/mcpserver/server.go` | Resources `pinkglasses://services/{id}/responses` and `…/responses/{rid}/{part}`. |
| `web/src/components/KeptResponses.tsx` | The host page's **⧉ Responses** viewer. |
| `migrations/00053_evidence.sql` | The tables. |

## What is kept

For every web site `tech_detect` fingerprints (one per address:port and virtual
host), with **Keep responses** (`keep_evidence`, on by default) and
**Product fingerprints** both on:

1. **Every response the fingerprint fetch read**: the front page, and the up
   to six follow-up probes the rules asked for.
2. **Four baseline pages, asked of every site** — `fingerprint.BaselinePaths`:
   - `/favicon.ico` — the bytes, so any hash (mmh3, md5, sha256) can be computed later;
   - `/robots.txt` — paths that name the application;
   - `/nonexistent-page.jsp` — a not-found page. Error pages name the server,
     the servlet container and the framework (Tomcat, Jetty, IIS, Spring). It is
     the Java rules' own probe, so a site that earned it as a follow-up is not
     asked twice;
   - `/.well-known/security.txt`.

   Baseline answers are also read by the rules at scan time, so a scan and a
   later re-match of what it kept reach the same answer.
3. **The front page's TLS handshake**: protocol version, cipher, ALPN and the
   certificate chain as the server sent it (stored as PEM).

Per response: path, status, **all** header values (multi-valued), cookie
**names**, title, certificate subject, body (up to 512 KB, with a `truncated`
flag), body size, and the worker's `fingerprint.RulesVersion()`.

Not kept: `Set-Cookie` values (dropped by the fetch, dropped again at ingest),
anything from `service_probe`, `dir_brute`, nuclei or katana (see
[Limits](#limits-and-what-is-next)).

## How it travels

Bodies do **not** ride in the results batch, and do **not** go to a presigned
object-store URL:

- A presigned URL names the store as the control plane sees it (`minio:9000`),
  which a VPS worker cannot reach — that is TODO 32.22, still open for
  screenshots. The gateway is reachable by definition: it is what every worker
  connects to.
- Blobs are content-addressed. The worker asks `POST /agent/v1/evidence/missing`
  with the hashes it holds and sends only what is missing. A default nginx page
  on a thousand hosts crosses the wire once.

Sequence per site (`scanner.evidenceObservations`):

1. gzip + sha256 each non-empty body and the PEM chain;
2. `missing` → `PUT /agent/v1/evidence/blobs/{sha}` for each missing one. The
   gateway reads at most `evidence.MaxCompressed` bytes, **inflates with a cap
   of 512 KB** (a gzip bomb is refused before it is held), checks the bytes hash
   to the name, puts the object, then records the `evidence_blob` row;
3. emit one `evidence` observation per response in the task's normal results.
   A body that could not be stored is reported without its hash (headers alone
   still re-judge most header rules). Evidence never fails a task.

An older gateway answers the evidence routes 404 and ignores the unknown
observation type; the worker logs one warning and scans on.

## Where it is stored

**MinIO**, key `evidence/<first 2 hex>/<sha256>`, gzip, `application/gzip`.

**Postgres** (`migrations/00053_evidence.sql`):

| Table | One row per | Notes |
|---|---|---|
| `evidence_blob` | object in the bucket | written by the gateway **after** the upload succeeded; a row is the promise the object exists. Workers' "missing?" questions read this, not the bucket. |
| `http_evidence` | (service, host, path, **digest**) | the response minus body; `body_sha256` → blob; `first_seen`/`last_seen` |
| `http_evidence_run` | (response, run) | which runs received it — what run deletion reads |
| `evidence_site` | (service, host) | `captured_at` (newest evidence), `matched_ruleset`/`matched_at` (last judgement) — the re-match queue |
| `technology` (+2 columns) | | `source` = `scan` \| `rematch`, `ruleset` = the rules a re-match ran under |

**The digest** (`evidence.Digest`, computed at ingest) names a response by what
it *says*: path, status, headers, cookie names, title, body hash, TLS. Headers
whose value changes on every request (`Date`, `CF-Ray`, request ids, a CSP
nonce, …) count by **name only**, and a redirect's `Location` without its query
(where a state or session parameter changes every time). So:

- the same page in the next scan → same digest → that row's `last_seen` moves on;
- a page that changed → a new row. **The newest row per path is what the site
  serves now; the older rows are its history.** `SiteResponses` reads the newest
  per path; `ServiceResponses` lists all.

A page whose body changes on every request (a CSRF token in the HTML) gets a new
row per scan, like a Shodan history entry. That is correct, just not deduplicated.

## The ruleset version

The fingerprint rules are Go code, not data, so there is no rules file with a
version in it. Instead:

- `fingerprint.RulesVersion()` = 12 hex of sha256 over the **embedded source** of
  `fingerprint.go`, `rules.go`, `java.go`, `hints.go`, `device.go` (`//go:embed`).
  Any change to what a rule tests, weighs or reads changes it — nobody has to
  remember to bump a number. `fetch.go` is excluded on purpose: it decides what
  is *asked for*, not what an answer *means*.
- `rematch.Ruleset()` = hash of `judgeRevision` (a constant in `judge.go`),
  `fingerprint.RulesVersion()`, and wappalyzergo's **fingerprint data** (not its
  module version — a bump that brings no new fingerprints changes nothing).

A comment-only edit to a rule file also changes the hash. That costs one
needless pass over the stored evidence, which is cheap and changes nothing;
missing a real change would silently leave old scans judged by old rules.

The worker's `RulesVersion` is stored on each `http_evidence` row for
information; it never equals the control plane's `Ruleset()` (that one includes
wappalyzer), so **every site is judged by the control plane once after capture**.
That is by design: it is how scans from an older worker image get newer rules,
and how the Wappalyzer fingerprints bundled with the control plane are applied.

## The re-match job

`rematch.Job.Pass(ctx, batch)`, run by `runRematch` in the scheduler while it
holds the leader lock:

1. `SitesToRematch(ruleset, batch)` — sites whose `matched_ruleset` is not the
   current one, or whose evidence is newer than their judgement
   (`matched_at < captured_at`), oldest evidence first;
2. for each: the newest response per path, bodies fetched from MinIO and inflated;
3. `Judge` — exactly the worker's expansion, plus the page fingerprint:
   - `fingerprint.MatchAll` over all responses together (product, its release
     as a name of its own, each feature as `Product Feature`);
   - header and cookie hints over each response;
   - **wappalyzergo** (the library httpx's `-tech-detect` is built on) over each
     *page* — favicon, robots.txt and security.txt are skipped; cookie names are
     handed back as `Set-Cookie: name=`;
   - names unique case-insensitively; a versioned sighting upgrades an
     unversioned one; the highest confidence stands;
4. `UpsertTechnologyMatched` per detection, with `first_seen`/`last_seen` from
   **when the responses were captured**, not now — the product was there when
   the page was fetched. A row a scan wrote stays `source='scan'`;
5. `MarkSiteMatched(ruleset, captured_at)` — evidence that arrived meanwhile
   keeps the site due.

Failure handling: a body the bucket no longer has (404) is judged without; a
bucket that does not answer **stops the pass and leaves the site due** — judging
without bodies would record a thinner answer as final.

A full batch is followed at once by the next; a short one waits 30 s. Nothing
in the job sends a packet to a target, so it needs no scope or authorization
check — only CPU and reads.

## What people see

- **Host page → a web service → ⧉ Responses**: every kept response, grouped by
  site and path, versions over time, headers, cookie names, TLS, the chain, and
  the body on demand — shown as text (React escapes it), binary offered as a
  download. Never rendered as a page.
- Technology pills named by a re-match carry **↻**, with a tooltip saying so.
- **System page → re-match**: how many sites are still to be judged by the
  current rules.
- API: `GET /services/{serviceID}/responses`,
  `GET /services/{serviceID}/responses/{responseID}/{body|chain}` — see [API](API).
- MCP: resources `pinkglasses://services/{id}/responses` and
  `pinkglasses://services/{id}/responses/{responseID}/{body|chain}`; bodies go
  out as bytes, flagged as untrusted content from a scanned site.
- New technologies flow into search (`tech:`), host pages and the inventory
  like any other.

## Retention and deletion

Kept responses follow the install's rule for history: **kept until a person
deletes something.**

- **Delete a run** → its `http_evidence_run` links go; a response **no remaining
  run** received is deleted with it. A response another run also received stays.
  (A first/last-run pair cannot say this; the link table can — a live test
  covers deleting the first and last of three runs.)
- **Delete a company** → services cascade → responses cascade.
- **Blobs** no response references are removed by the scheduler's 5-minute
  sweep (`collectEvidence`), after a **24 h grace** that covers a body uploaded
  by a worker whose results have not been ingested yet. Up to 500 per sweep.

## Privacy and safety

- **Cookie values are never stored**: dropped by the fetch, dropped again at
  ingest whatever a worker sends. Names only, as everywhere else.
- **Bodies are attacker-controlled.** They are served as
  `application/octet-stream` attachments with `Content-Security-Policy: sandbox`,
  only through the API (no presigned URLs leave the server), addressed by
  response id under its service (company access is checked by the route guard
  on `{serviceID}`, and the handler checks the response belongs to it).
- **Bodies can contain sensitive data** (internal names, tokens in JavaScript,
  personal data on a login page). They are as sensitive as screenshots and are
  protected the same way. Turn on server-side encryption on the bucket if the
  install needs encryption at rest.
- **Upload limits**: 256 hashes per "missing" question; ~520 KB compressed, 512 KB
  inflated per blob; the name must be the sha256 of the bytes.
- **Confinement**: an `evidence` observation for an address outside the task's
  target is a confinement violation, like any web observation.

## Operating it

| Setting | Where | Default | Effect |
|---|---|---|---|
| `keep_evidence` (*Keep responses*) | scan settings, httpx group | on | keep responses and ask for the four baseline pages; needs *Product fingerprints* |
| `product_fingerprint` | scan settings | on | the fetch itself; off = no evidence either |
| `ASM_REMATCH_BATCH` | scheduler env | 100 | sites per pass; `0` turns the job off |

**Cost**: four extra requests per site; roughly 10–60 KB stored per site after
gzip and dedup; repeat scans of an unchanged site cost one index row.

**Logs** to look for: `re-match ready` (scheduler start, with the ruleset),
`re-match: judged kept responses under the current rules` (per pass, with
`new_technologies`), `re-match pass stopped`, `evidence: …` (worker),
`evidence blob refused` (gateway), `removed kept bodies nothing references`.

**SQL**, for a look by hand:

```sql
-- how much is kept, and how much is still to be judged
SELECT count(*) AS sites,
       count(*) FILTER (WHERE matched_ruleset IS NULL) AS never_judged
FROM evidence_site;
SELECT count(*), pg_size_pretty(sum(stored)::bigint) AS in_bucket FROM evidence_blob;

-- what re-matching found that scans did not
SELECT name, version, count(*) FROM technology
WHERE source = 'rematch' GROUP BY 1,2 ORDER BY 3 DESC LIMIT 30;

-- force a full re-judgement (e.g. after changing Judge without bumping judgeRevision)
UPDATE evidence_site SET matched_ruleset = NULL;
```

## Testing it

Unit tests (run in CI, no services needed):

| Test | Covers |
|---|---|
| `internal/evidence` `TestBlobRoundTrip`, `TestVerifyRefusesAMismatch`, `TestDecompressRefusesABomb`, `TestDigestIgnoresWhatChangesEveryRequest` | encoding, integrity, the dedup identity |
| `internal/fingerprint` `TestFetchBaselineTruncationAndTLS` | baseline asked once each, truncation flag, TLS kept, no baseline = no extra requests |
| `internal/scanner` `TestEvidenceObservations` | dedup on upload, an unsent body reported without hash, TLS only on the front page |
| `internal/rematch` `TestJudge`, `TestWappalyzerAndRuleset`, `TestPassNamesWhatAScanKept`, `TestPassAndTheStore` | the combination, the real wappalyzer data, judged once per ruleset, store-down vs body-gone |
| `internal/scanner` `TestKeepEvidenceSwitch` | *Keep responses* on asks for the baseline and reports evidence; off asks for the front page only; *Product fingerprints* off fetches nothing |
| `internal/scanner` `TestGatewayEvidenceClient` | the worker's client: credentials on every request, questions split at 256, a refusal is an error |
| `internal/agentapi` `TestConfineViolation` | an `evidence` observation for another address condemns the batch |
| `internal/mcpserver` `TestKeptBodyPath` | the MCP body resource passes only `{id}/responses/{id}/body\|chain` to the API |

Live tests (skip unless the env is set; use **throwaway** services — they write
rows). CI's `live` job runs them against a Postgres service and a MinIO
container, after applying every migration, rolling the newest back and
applying it again:

| Test | Needs | Covers |
|---|---|---|
| `internal/store` `TestEvidenceLive` | `ASM_TEST_DATABASE_URL` | dedup, history, the queue, deletion across three runs, orphans |
| `internal/ingest` `TestEvidenceIngestLive` | same | host normalised, digest the control plane's, cookie value dropped, run link, site queued, malformed ones skipped |
| `internal/rematch` `TestRematchLive` | + `ASM_S3_ENDPOINT` (+ bucket, keys) | the whole re-match path |
| `internal/agentapi` `TestEvidenceRoutesLive` | same | gateway routes: missing → put → present; wrong name, bomb, no credential |
| `internal/httpapi` `TestEvidenceRoutesLive` | same | API routes behind the company guard: bytes as kept, attachment + sandbox headers, another service's response / unknown part / no body / private company → 404 |

Not covered by a test: the scheduler loop (`runRematch`, `collectEvidence`
calling the tested store methods), the System page's *re-match* row, and the
⧉ Responses viewer (the web app has no tests; it is type-checked and built).

How they are run without anything installed on the host (CI does the same with
`-p 1`: the tests share one database, and the re-match job judges every due
site, not only its own test's):

```sh
docker network create pgtest-net
docker run -d --name pgtest --network pgtest-net -e POSTGRES_USER=asm -e POSTGRES_PASSWORD=asm -e POSTGRES_DB=asm postgres:16-alpine
docker run -d --name miniotest --network pgtest-net -e MINIO_ROOT_USER=minioadmin -e MINIO_ROOT_PASSWORD=minioadmin cgr.dev/chainguard/minio:latest server /data
docker run --rm --network pgtest-net -v "$PWD":/src -w /src \
  -e ASM_DATABASE_URL='postgres://asm:asm@pgtest:5432/asm?sslmode=disable' \
  -e ASM_TEST_DATABASE_URL='postgres://asm:asm@pgtest:5432/asm?sslmode=disable' \
  -e ASM_S3_ENDPOINT=http://miniotest:9000 -e ASM_S3_BUCKET=asm-test \
  -e ASM_S3_ACCESS_KEY=minioadmin -e ASM_S3_SECRET_KEY=minioadmin \
  golang:1.25 sh -c 'go run ./cmd/migrate up && go test -count=1 -p 1 -run "Live$" -v ./internal/store ./internal/ingest ./internal/obj ./internal/httpapi ./internal/agentapi ./internal/rematch'
docker rm -f pgtest miniotest && docker network rm pgtest-net
```

## Invariants — read before changing anything here

1. **A scan and a re-match must reach the same answer under the same rules.**
   The worker ends `Fetcher.Run` with `fingerprint.MatchAll`, and `Judge` calls
   the same function. If you add a detector to the worker's `tech_detect`, add it
   to `Judge` too (or say in this page why it cannot be).
2. **Rule files are embedded and hashed.** A new file of rules in
   `internal/fingerprint` must be added to the `//go:embed` line in `ruleset.go`,
   or changes to it will not trigger a re-match. If you change how `Judge`
   combines detectors, bump `judgeRevision`.
3. **`internal/evidence` stays light.** Worker, gateway and scheduler import it.
   Anything heavy (wappalyzer) belongs in `internal/rematch`, which only the
   scheduler imports. `go list -deps ./cmd/worker | grep wappalyzer` must be empty.
4. **Never store a cookie value.** The fetch removes `Set-Cookie`; ingest removes
   it again. Keep both.
5. **The digest is computed at ingest**, never taken from a worker.
6. **The blob row follows the object.** Write the object, then `evidence_blob`.
   The reverse order would let a worker skip an upload that never happened.
7. **Evidence never fails a task.** It is extra; the stage's own findings are the
   result. Log and carry on.
8. **Re-match never sends traffic.** If a new rule needs a page that was never
   fetched, that is a *targeted refresh run* (a scan, under the company's scope
   and authorization) — see below — not something the job does on its own.
9. **Re-match only adds and refreshes.** It never deletes a technology. A rule
   that stops matching leaves its old rows (see Limits).

## Limits and what is next

Tracked in `TODO.md`, Phase 33.

- **Pages never fetched cannot be re-judged.** A rule needing a new probe path
  only applies to sites scanned after it exists — or after a *targeted refresh
  run*: `tech_detect` only, on the services whose kept responses look like the
  product. Not built yet.
- **Retraction.** A rule that is removed or narrowed does not withdraw what it
  named earlier. Rows carry `source` and `ruleset`, so a later sweep can.
- **No notification** when a re-match names something new; it shows in the
  inventory, search and the System page, and in the log.
- **Non-HTTP services** keep only nmap's banner/product (already in
  `service_observation`); the device rules (`DetectDevice`) are not re-run over
  them yet. `service_probe`'s address-level response is not kept.
- **wappalyzergo is pinned at v0.3.4** (Oct 2026) — the last release that
  builds with Go 1.25. Newer releases need Go 1.26; moving the toolchain brings
  newer fingerprints, and the ruleset hash then re-judges everything on its own.
- **Content search** over kept bodies (Shodan's `http.html:`) is not built.
  Extract features (meta generator, script/link URLs, form actions) into
  Postgres at ingest; keep raw bodies in MinIO.
- **Imported evidence**: `fingerprint/banners.go` already turns Shodan, Censys
  and FOFA exports into `Response`; storing them as `source='import'` evidence
  would put passive data through the same pipeline.
