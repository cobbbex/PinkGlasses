<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-dark-1880.png">
    <img src="assets/brand/lockup-light-1880.png" alt="PinkGlasses — external attack surface, continuously watched." width="620">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/cobbbex/PinkGlasses/actions/workflows/ci.yml"><img src="https://github.com/cobbbex/PinkGlasses/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

# PinkGlasses — self-hosted external attack surface management

A self-hosted web application that discovers and continuously monitors the external attack
surface of one organization — domains, DNS, hosts, open ports, services, technologies, TLS
and findings. DNSDumpster-style discovery output; Shodan-style drill-down. Scanning runs on
a fleet of workers you own, including VPS boxes you enroll from the UI.

<p align="center">
  <img src="assets/screenshots/hosts.png"
       alt="The Hosts view: every name and address discovered for one company, enriched with reverse DNS, ASN, AS name and announced prefix."
       width="900">
</p>
<p align="center">
  <sub>The Hosts view — every name and address found for one company, with reverse DNS,
  ASN and announced prefix. Non-resolving names are folded away by default; here 24,947
  of them.</sub>
</p>

Design docs: [Architecture](wiki/Architecture.md) · [Worker pipeline](wiki/Worker-Pipeline.md) · [wiki](wiki/Home.md)
· API reference: [`wiki/API.md`](wiki/API.md) · OpenAPI: [`docs/openapi.yaml`](docs/openapi.yaml)
· build plan: [`TODO.md`](TODO.md)

## Architecture at a glance

```mermaid
flowchart TB
    browser(["Browser"])
    vps(["VPS workers<br/><i>optional exit</i>"])
    local(["Standing local worker<br/><i>passive stages only</i>"])

    subgraph cp["Control plane"]
        api["api<br/>REST + SSE + SPA"]
        gateway["gateway<br/><i>the only internet-facing service</i>"]
        pg[("PostgreSQL<br/>source of truth")]
        minio[("MinIO<br/>screenshots, wordlists")]
        scheduler["scheduler<br/>starts runs, advances the stage machine,<br/>diffs, alerts, sweeps"]
        provisioner["provisioner<br/><i>sole holder of the Docker socket</i>"]
    end

    subgraph fleet["Run fleet, per run"]
        vpngw["vpn-gateway<br/>holds the tunnel<br/><i>built at start, destroyed at the end</i>"]
        runw["run workers ×N<br/>share its network"]
        vpngw --- runw
    end

    browser -- HTTPS --> api
    api -- writes --> pg
    pg -. "LISTEN/NOTIFY → SSE" .-> api

    vps -- WSS --> gateway
    local -- WSS --> gateway
    runw -- WSS --> gateway

    gateway -- ingest --> pg
    gateway -- presigned uploads --> minio

    pg <--> scheduler
    scheduler --> provisioner
    provisioner -- per active run --> fleet
```

- **api** — the REST + SSE surface and the SPA. Writes go to PostgreSQL; changes made by
  any process reach open browsers through Postgres `LISTEN/NOTIFY`, so the api never has
  to be told what the scheduler or gateway did.
- **gateway** — the only internet-facing service. Terminates every worker's control
  channel, hands out task leases, ingests **confined** results (nothing a worker sends is
  trusted as markup or as an instruction), and presigns artifact uploads to MinIO.
- **scheduler** — the leader-elected loop. Starts runs a person or a schedule asked for,
  advances the stage machine, asks the provisioner for a run's fleet and tears it down,
  reaps expired leases, runs the differ and alert digests, sweeps stale workers and
  zombie runs.
- **provisioner** — a sidecar that alone holds the Docker socket, deliberately kept out of
  the api and the scheduler. It speaks a fixed vocabulary — build, list, remove labelled
  containers — so a bug in the api cannot become root on the host.
- **workers** — the same agent in three places. The **standing local worker** ships with
  the stack and runs only the passive stages (discovery, resolution, enrichment), which
  talk to public sources and never to the target. An **active run gets its own fleet**: a
  VPN gateway holding the tunnel plus N workers in its network namespace, built when the
  run starts and destroyed when it ends, so everything sent at the target leaves through
  the VPN. **VPS workers** you enrol are the alternative exit, leaving from their own
  addresses. Nothing active ever leaves from the control plane's own address.
- **PostgreSQL** is the source of truth; **MinIO** holds screenshots, wordlists and raw
  artifacts. **migrate** runs the schema forward once at start, and every other service
  waits for it.

The full design is in the wiki: [Architecture](wiki/Architecture.md) for the components
and their contracts, [Worker pipeline](wiki/Worker-Pipeline.md) for the tools each stage
runs, [Where scans run from](wiki/VPN-Scanning.md) for the exits and fleets, and
[Workers and containers](wiki/Workers-and-Containers.md) for a step-by-step picture of a
scan going through the VPN.

## Scan pipeline (per run, across many targets)

```
subdomains ─┬─────────────────┐
            └─ dns bruteforce ┴→ dns resolve ─→ [new addresses, deduped]
                                                  → port scan (batched, 64/task)
                                                         → service probe
                                                              ├─ tech detect
                                                              ├─ screenshot
                                                              ├─ directory brute
                                                              └─ vulnerability check
```

Tools per stage (ProjectDiscovery where it fits; the worker falls back to pure-Go
implementations when a binary is absent, so it works before you install anything):

| Stage | Primary tool | Fallback |
|---|---|---|
| Subdomains | subfinder | stdlib resolver |
| DNS bruteforce | shuffledns + massdns | skipped |
| Resolution & enrichment | dnsx, Team Cymru; a wildcard probe per apex | stdlib resolver |
| Ports & services | **nmap -sV** alone at top-100; naabu → nmap when wider | Go connect-scan |
| Tech & versions | httpx `-tech-detect`, cookie names | header/body fingerprint |
| Screenshots | httpx `-screenshot` | (needs `browser` capability) |
| Directory brute | katana, urlfinder → gobuster/ffuf | built-in common-path probe |
| Vulnerabilities | nuclei, default templates, severity low and up | skipped |

The directory stage is two tools behind one switch each. **Directory brute force** is the
wordlist; **Web crawling** is katana. With only the brute force off the stage still runs,
quietly, and reports the paths the crawl found. With both off no `dir_brute` task is
planned and the stage does not appear on the run. **Vulnerability checks** off likewise
plans no `vuln_check` task.

**Web stages ask for each site by name.** One address often serves many names, and a
server answers a request that carries no name with its default block — for nginx that
is typically a bare 403. So once the probe has found a live port, the planner makes one
target per name that resolves to that address, each carrying the name as SNI and Host
header, and tech detection, screenshots, the directory stage and the vulnerability check run
per name. What each name serves is stored under that name: the Hosts table shows the
screenshot of the row's own name, and a host page lists *Sites on this port* with each
name's status, title, cookies and headers. An address nothing resolves to is probed as
itself. *Virtual hosts per address* under Customize scanning caps the fan-out (default
20, shortest names first) so a wildcard-ish address with hundreds of names does not
multiply the loudest stages by hundreds.

**Every live web endpoint gets a nuclei pass.** Once the service probe has found what
answers HTTP on a host, `vuln_check` runs nuclei against each endpoint with its default
template set, at severity *low* and above by default — *Minimum severity* under
Customize scanning changes that per run, and `nuclei_enabled` turns the stage off. Each
match becomes a finding of kind `nuclei:<template-id>` with the template's severity and
the matched URL, so it shows on the Findings page and the host page with the same dot
history as every other finding. nuclei fetches its templates on a worker's first run;
to pin a revision or ship your own set, point `ASM_NUCLEI_TEMPLATES` at a directory
inside the worker container and it is passed as `-t`. That reaches the standing worker
service; the workers a run builds for itself start from the worker image and fetch the
default templates on first use, which is part of why the first nuclei task of a fleet
takes minutes.

**Addresses behind a CDN are scanned on 80 and 443 only.** A client's name resolving to
Cloudflare, Akamai or Fastly means their own host is somewhere behind that edge — what
answers on the address is shared with a few million other sites. Their *site* answers
there, on the web ports, so those are scanned and probed for the client's names; every
other port is the CDN's own, says nothing about the client, and aims traffic at a third
party who authorized nothing. The addresses stay in the inventory marked with the provider.
Measured on one real company: of the eight addresses its three domains resolved to, **six
were Cloudflare or Akamai** — three quarters of a full-port sweep was pointed at someone
else's edge. **Ports on CDN addresses** (`cdn_ports`) under Customize scanning changes it:
`80,443` by default, `all` to scan them like any other address, `none` to leave them out,
or a list of your own.

**No scan stage is given a fixed number of minutes.** Every tool's time budget comes from
the work in front of it — how many ports over how many addresses, at the rate and
concurrency the run asked for — floored so a small scan is never cut off by arithmetic and
capped by `ASM_PORT_SCAN_MAX` (default 4 h). And when a tool does run out, **the task
fails and says why**, keeping what it found: the ports are still ingested and still probed
for services, but the target the run covered is marked *incomplete* rather than reading
like a clean finish. A `top-1000` sweep over two addresses at the shipped rate of 20
packets a second used to exhaust a flat 30-minute budget and report whatever it had
reached as if it were the whole answer; raising **Concurrency** is what makes that sweep
quick — see [Port scanning](wiki/Port-Scanning.md).

**DNS bruteforce is a separate task per wordlist**, run one at a time per worker and
kept in bounds so it cannot take the host — and the web app on it — down: 300 queries
in flight to start with, then whatever the network proves it can carry; 500 resolvers per task (each is a NAT entry on your router), CPU and memory
caps on every worker container, and every hit confirmed through trusted resolvers before
it is reported. The list is worked through in pieces with progress saved, so even
a 9.5M-name list finishes, and a retry on the same worker resumes instead of starting over. Details and the settings are in the wiki's
[Worker pipeline](wiki/Worker-Pipeline.md); see also [Wordlists and resolvers](#wordlists-and-resolvers).

**Port scanning is batched and incremental.** Resolution feeds addresses forward as
they appear rather than waiting for every name to resolve, and each port-scan task
carries a pool of up to 64 addresses handed to nmap on stdin (`-iL -`). Both halves
matter:

- *Incremental* — a slow wordlist no longer holds back scanning of the hosts already
  found. Addresses are deduplicated as they arrive, so a shared IP behind twenty
  names is still scanned once.
- *Batched* — nmap is built to scan host groups. One address per task makes
  `--min-hostgroup` and `--min-rate` meaningless and pays process startup per host;
  a real pool makes the rate limits mean what they say.

**Only authorized targets are port-scanned.** The planner resolves each address back
to the scope target that produced it and drops the ones whose target is passive-only,
so a name discovered under passive authorization can be enumerated and resolved but
never has a packet sent to it. The scheduler log says so explicitly when it happens.

**Every resolved address carries its network provenance** — reverse DNS, AS
number, AS name and the announcing prefix. dnsx supplies PTR; the ASN details
come from Team Cymru's DNS interface, which needs no extra binary and no API key.
Enrichment runs once per unique address, not once per name.

## Run it (docker-compose)

```bash
cp .env.example .env
docker compose up --build -d      # postgres, minio, migrate, api, gateway, scheduler, worker
# UI:            http://localhost:8080
# gateway:       http://localhost:8090   (the only service you expose in production)
# MinIO console: http://localhost:9001   (minioadmin / minioadmin)
```

The bundled local worker enrols itself, is auto-approved, and appears under
**Workers → Local workers**. Add a company, add a group of targets on the **Dashboard**,
then **Runs → + New scan** and tick which groups the scan covers.

A good first target is `scanme.nmap.org`, which Nmap's authors publish for exactly this
purpose. Add it as an **active** target (port scanning is refused otherwise) and a
standard run walks the whole pipeline in about a minute, ending with 22/tcp and 80/tcp
open on `45.33.32.156`.

### Signing in

The first boot creates one administrator, **`admin`**, with a password it
generates and prints **once**, in the api log:

```
docker compose logs api | grep "default administrator"
  WARN created the default administrator account — this password is printed ONCE … username=admin password=Xk3…
```

Copy it, sign in, and change it under **password** at the foot of the sidebar —
the UI carries a banner until you do, and the api says so at every start. The
password appears nowhere else and is never printed again.

To choose it yourself instead, set this before first boot:

```bash
ASM_DEFAULT_ADMIN_PASSWORD=$(openssl rand -base64 24)
```

Or set it to `-` to create no account at all, in which case the first visit asks
you to create an administrator.

The account is only ever created on an empty database, so deleting or renaming
it is permanent — as is losing the password. If you lock yourself out,
`go run ./tools/pwhash 'new password'` prints a hash you can write straight into
`app_user.password_hash`.

## Run it from the published images

Every push to `main` publishes two images to the GitHub Container Registry, listed under
the repository's **Packages**: `ghcr.io/cobbbex/pinkglasses` (the control plane — api,
gateway, scheduler, provisioner, migrate and the stdio `mcp` binary are one image, chosen
by entrypoint) and
`ghcr.io/cobbbex/pinkglasses-worker` (the scanning agent with its tools). A tag `v1.2.3`
also publishes `1.2.3`, `1.2` and `1`; every push publishes `sha-<short>`.

To run without building anything, add the override file:

```bash
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d
```

`PINKGLASSES_IMAGE_TAG` in `.env` pins a version (default `latest`). The override also
points the provisioner at the published worker image, so a run's own workers come from it
too. The first publish creates each package **private**; to let others pull without a
token, open the package on GitHub → *Package settings* → *Change visibility* → Public,
once per image. The packages link to this repository through the image source label.

## HTTPS

Turn on the **https** profile and Caddy serves the app, the API, the run event streams and
the MCP server on 443, redirects 80, and serves the worker gateway on 8443:

```bash
# .env
PINKGLASSES_DOMAIN=asm.example.com       # the name the app is reached at
PINKGLASSES_TLS=you@example.com          # Let's Encrypt; or "internal" (see below)
ASM_API_PUBLISH=127.0.0.1:8080           # the app only through Caddy
ASM_GATEWAY_PUBLISH=127.0.0.1:8090       # workers only through 8443
ASM_PUBLIC_GATEWAY_URL=https://asm.example.com:8443   # what VPS workers are told

docker compose --profile https up -d
```

With an email address Caddy gets and renews a Let's Encrypt certificate: the name needs
public DNS pointing at the host and ports 80 and 443 open to the internet. For a host
reached only by address, `PINKGLASSES_TLS=internal` uses Caddy's own authority; browsers
and clients such as Cursor then refuse the connection until Caddy's root certificate
(`docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt .`) is trusted on
the machine. Event streams and MCP responses are passed on unbuffered, and the session
cookie is marked Secure. MCP clients then use `https://asm.example.com/mcp`.

## Upgrade it

Releases are tagged `vX.Y.Z`; [CHANGELOG.md](CHANGELOG.md) and the GitHub release say
what changed and **what an upgrade needs** beyond the commands below. The version an
install runs is at the foot of the sidebar and on the System page, and a tab left open
across a redeploy says so and offers a reload. A local build reports `dev` unless you set
`PINKGLASSES_VERSION` (and optionally `PINKGLASSES_COMMIT`) in `.env`.

```bash
git pull && docker compose up --build -d        # built locally
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull && \
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d   # published images
```

`migrate` runs first and applies any new schema; the standing worker reconnects on its
own. The web page tells browsers to revalidate the app shell on every load, so an open tab
picks up the new build on its next reload — no hard refresh needed. (Builds before
2026-09-18 sent no cache headers; a browser that last loaded one of those may keep its old
copy until you reload with the cache bypassed, `Ctrl+Shift+R`, once.)

**Workers**, **Wordlists** and **Accounts** belong to the install, not to a company, and
show before any company exists — so a fresh deployment can be checked from those pages
before anything is added.

## Stop it

```bash
docker compose down          # stop everything, KEEP scan data
docker compose down -v       # stop everything and DELETE the database + artifacts
```

`down` removes the containers but keeps the `pgdata` and `miniodata` volumes, so your
scopes, inventory and scan history survive. Add `-v` only when you want a clean slate —
it is irreversible.

Other useful forms:

```bash
docker compose stop                  # pause without removing containers (resume: start)
docker compose start                 # resume after `stop`
docker compose restart api           # restart one service
docker compose down --rmi local      # also delete the images this project built
docker compose ps                    # what is currently running
docker compose logs -f api worker    # follow logs
```

A run's own workers and VPN gateway are created by the `provisioner`, not by compose,
and are destroyed when the run ends. `docker compose down` while a run is going leaves
them until the scheduler comes back and sweeps them; to remove them by hand:

```bash
docker rm -f $(docker ps -aq --filter label=asm.managed=true)
```

### Workers: local or external

Every worker is the same agent; what differs is where it runs and what it is for.

| | Local | External (VPS) |
|---|---|---|
| Where it runs | A container beside the control plane | A box you rent and enrol |
| What it does | Passive stages on the standing worker; active stages on a run's own fleet behind a VPN | Active stages, as a run's chosen remote exit |
| Traffic leaves from | Third-party APIs from your address (passive); the VPN's address (active) | The provider's IP |
| How it appears | Automatically: the standing worker enrols itself, a run's fleet is built and destroyed with the run | Installer + manual approval under **Workers → Add VPS worker** |

Nothing local is created by hand. The `worker` service in docker-compose is the standing
worker: it runs the passive stages (subfinder, DNS brute force, resolution, enrichment)
and never touches a target. When you start an active scan from local workers, the
scheduler asks the `provisioner` for a VPN gateway and a fleet of workers sized from the
run's targets — one, plus one per CIDR /24-equivalent or per five targets, at most four —
unless you set a number under Customize scanning; they scan through the tunnel and are
removed when the run ends. Every run's workers share one tunnel and one target, so more
of them adds noise and RAM, not speed, which is why the count is not a decision the
dialog asks you to make. The
standing local pool is never offered as an exit, so no active scan can leave from this
host's own address.

The `provisioner` is an isolated sidecar — the **only** container with the Docker
socket. The socket is root-equivalent on the host, so it is deliberately kept out of the
`api`, which is internet-adjacent and holds your whole attack-surface map, and out of the
`scheduler`, which merely asks for fleets. The provisioner speaks a fixed vocabulary
(build, list and remove labelled containers) and cannot run arbitrary Docker commands.
Without it, scanning from local workers is refused with that reason, and remote workers
remain the way to scan.

If passive discovery ever queues behind a busy standing worker — many companies scanning
at once, or very large brute-force lists — add capacity with compose; each extra replica
enrols itself:

```bash
docker compose up -d --scale worker=3
```

**Run fleets on the Workers page.** While an active scan runs from local workers, the
Workers page shows its fleet under *Run fleets*: the VPN gateway with the tunnel's state,
the VPN configuration it uses and the exit address the target sees, and the workers beside
it by name. The gateway never enrols — it only holds the tunnel — so it is not a worker and
this is the one place it appears; its workers also show under *Local workers* while the run
lasts. Fleets that ended in the last day stay listed as *destroyed*, with the address they
had, so what a run did with its containers can be read after the fact.

### Managing workers

Each worker row in **Workers** offers these actions. The `i` buttons on the *Status* and
*Actions* column headers show the same summary in the UI.

| Action | Use it when |
|---|---|
| **approve** | A newly enrolled worker should start taking scan tasks. VPS workers need this; local ones are approved automatically. |
| **drain** | Planned wind-down — decommission, reboot or patch a worker. |
| **quarantine** | The worker may be compromised and must be cut off now. |
| **resume** | Return a draining or stale worker to active. |
| **remove** | Delete it from the fleet. A local worker's container is destroyed first. |

**drain vs. quarantine** — they take a worker out of service for opposite reasons, and the
difference matters:

- **drain is planned and graceful.** New leases stop, but tasks already running are allowed
  to finish and report their results. Use it to retire a VPS or reboot a host without
  breaking a scan in flight; **resume** puts it back. Without drain your only option is
  killing the worker mid-task and waiting for its lease to expire before another worker
  retries the work.
- **quarantine is unplanned and defensive.** It blocks new leases *and* refuses the control
  channel outright. Crucially it **keeps the worker record and its history**, which is the
  whole difference from removing it: every observation stores the `worker_id` that produced
  it, so after a quarantine you can find and re-verify exactly what that worker contributed
  instead of distrusting the entire inventory.

Quarantine is also applied **automatically**: if a worker reports observations for assets
outside the target it was assigned, the gateway quarantines it on the spot. Workers parse
hostile content from the internet, so one turning malicious must not be able to poison the
inventory with fabricated assets ([Architecture](wiki/Architecture.md) §10.4).

| | drain | quarantine |
|---|---|---|
| Reason | Routine maintenance | Suspected compromise |
| Tasks in flight | Allowed to finish | Should be cut off |
| Trust in its data | Unchanged | Suspect — re-verify what it reported |
| Triggered by | You | You, or automatically on a confinement violation |

### Add your own VPS as a worker

1. In the UI, **Workers → Add VPS worker** → copy the one-line install command.
2. Paste it on the VPS (it needs Docker). The worker connects **outbound only** — no inbound
   ports, works behind NAT.
3. Approve the new worker in **Workers**.

The install token is single-use and expires in 1 hour; the worker's long-lived credential is
minted on enrollment and never leaves the box. See `scripts/install.sh`.

## Accounts and access

A fresh install starts with one account, `admin`, whose password is generated at
first boot and printed once in the api log — see [Signing in](#signing-in). Change
it on first sign-in; the UI nags until you do. Every endpoint
requires a signed-in session or an API token.

### Roles

Three, and each adds to the one below it:

| Role | Can |
|---|---|
| **viewer** | Read everything — inventory, findings, runs, search. Change nothing. |
| **operator** | Also add companies and targets, edit wordlists and alerts, add their own VPN configurations, and **start scans**. |
| **admin** | Also manage accounts and API tokens, enrol and scale workers, and remove anyone's VPN configuration. |

Starting a scan is what separates viewer from operator, because a scan sends
packets at somebody's infrastructure. Enrolling a worker is admin, because it hands
out a credential for the control plane. A VPN configuration belongs to the account
that adds it — it is usable in every company that person scans and offered to nobody
else — so an operator adds their own.

Manage accounts under **Accounts** in the sidebar (administrators only). You can
change a username there; history stays attached to the account rather than to the
name, so renaming loses nothing (if an identity proxy is in front, change what it
sends to match). Disabling an account is reversible and keeps its history;
removing one is not. Either takes
effect immediately — changing a role, disabling an account or setting a new
password signs that person out everywhere on their next request.

The last enabled administrator cannot be demoted, disabled or deleted. Promote
someone else first; otherwise the only way back in is `psql`.

### API tokens

For scripts and CI, so automating something does not mean sharing a password.
Create one under **Accounts → API tokens**, then:

```bash
curl -H "Authorization: Bearer pgt_…" http://localhost:8080/api/v1/scopes
```

The secret is shown **once**, at creation — only a hash is stored, so it cannot
be retrieved later. Lose it and you revoke it and make another. A token may be
narrower than the person who created it, never wider: an admin can mint a
read-only token for a dashboard, and a viewer cannot mint an admin token.
Revoking one, or disabling its owner, stops it working immediately.

### Passwords

Minimum 12 characters, and that is the only rule — length is worth more than
punctuation, and composition rules mostly produce `Password1!`. They are stored
as argon2id.

Sign-in is rate limited to 10 attempts per 15 minutes, counted per username *and*
per source address, in the database rather than in each api process — so the limit
means the same whether one copy of the app is running or four. An unknown username takes the same time and gives the same
answer as a wrong password, so the login form does not tell you who has an
account.

### Putting an identity proxy in front

If you already run oauth2-proxy, Authelia or Cloudflare Access, the app can take
its word for who you are — but only if the proxy proves it is the proxy:

```bash
ASM_TRUSTED_PROXY_SECRET=$(openssl rand -base64 32)   # on the api
```

Then have the proxy send `X-Forwarded-User: <username>` **and**
`X-Proxy-Secret: <that value>`. The account still has to exist here, with a role;
the proxy says *who*, PinkGlasses says *what they may do*. Create the account
under Accounts with no password — it will only ever sign in through the proxy.

Leave the variable unset and header authentication is off. `X-Forwarded-User` on
its own is refused and logged, because it is just a request header: before this
existed, anything that could reach the API could set it and be anyone.

## Where scans run from

Every scan has two kinds of work, and they leave your network by different doors.

**Passive stages** — subdomain discovery, DNS, enrichment — talk to third-party
sources with your API keys and never send a packet at the target. They always
run on the standing local workers. Set `ASM_PASSIVE_PROXY` (http or socks5) to
put one hop in front of them; DNS stages speak UDP and cannot use it.

**Active stages** — port scan through vulnerability check — send traffic at the
target, so the launch dialog asks where they should leave from. Two choices:

| Exit | What runs the scan | Leaves from |
|---|---|---|
| **Local workers behind a VPN** | containers created for this run, sharing a gateway container's network namespace | the VPN's address |
| **Remote workers** | a pool of workers you enrolled — a VPS | those workers' addresses |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagrams/scan-fork-dark.svg">
  <img src="assets/diagrams/scan-fork.svg" alt="One run's tasks fork by stage class: passive stages to the standing local pool, active stages to the run's exit pool; a worker leases a task only when the pools match." width="960">
</picture>

There is deliberately no "from this host". **Local requires a VPN configuration**,
added once under **VPN** by the person scanning and usable in every company they
scan; an account with none cannot start a local active scan, and the dialog says so.
A **passive** scan needs no exit at all.

```
vpn gateway ──── tun0, default route ──── the internet
     ▲
     └── network namespace shared by ──── run worker 0, run worker 1, …
                                          (nmap, chromium, nuclei, gobuster)
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagrams/scan-exits-dark.svg">
  <img src="assets/diagrams/scan-exits.svg" alt="The two exits side by side: local is a gateway container holding the tunnel with the run's workers sharing its network namespace; remote is an existing pool of enrolled workers." width="960">
</picture>

Three things follow from that shape, and they are the reasons for it:

- **The workers never hold `NET_ADMIN` or `/dev/net/tun`.** The container running
  scanners over hostile output is the one most likely to be exploited; it should
  hold the least. Sharing a namespace gives it the tunnel's routing and none of
  its capability.
- **A worker cannot exist outside the tunnel.** Workers start only after the
  gateway is healthy, and it is healthy only once its public address has actually
  changed. If the tunnel never comes up, the run fails with the gateway's own
  error rather than quietly scanning from your address.
- **No other worker can take the run's active work.** Routing is per task and the
  lease is strict: a run's active tasks are leased only by its own fleet or its
  chosen remote pool, and a fleet worker cannot pick up anyone else's.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagrams/scan-timeline-dark.svg">
  <img src="assets/diagrams/scan-timeline.svg" alt="Timeline of a local run: passive stages start at once on the standing pool while the fleet is requested, built, runs the active stages, and is torn down." width="960">
</picture>

Up to 8 workers per local run; at most 3 runs hold their own containers at once
(`ASM_MAX_RUN_FLEETS`). A run over that limit waits — its discovery runs meanwhile
— and starts when a slot frees. The run view says why it is waiting.

### If a VPN does not come up

The run fails with the gateway's own output:

| Message | Cause |
|---|---|
| `the VPN gateway did not report a working tunnel within 90s` | Endpoint unreachable, or wrong credentials |
| `…stopped before its tunnel came up: …` | openvpn's or wg's own error — read it literally |
| `the VPN configuration could not be decrypted` | `ASM_SECRET_KEY` differs from the one it was stored under |
| `the provisioner is unreachable` | Provisioner settings missing on the **scheduler** |
| `enroll rejected: 401 Unauthorized`, over and over, from a run's own workers | Fixed 2026-09-28: a run that waited for a free slot had its workers' registration window close before the containers existed. Redeploy; older builds need the run restarted once a slot is free |
| `this run's own workers stopped reporting for 2m0s` | The tunnel dropped mid-scan, the gateway container stopped, or the control plane was down (a redeploy) for that long. The message goes on to say what the containers showed — a gateway that exited, was killed or went unhealthy, a worker killed for memory, or all still running (the control plane was away) — and the run view keeps each container's state and last log lines under *The containers as they were before removal* |

### If a task says "lease expired"

A worker holds a task on a **lease**, kept alive by its heartbeats (every 15 s, naming the
tasks it is running). When no heartbeat naming a task reaches the gateway for the lease
TTL (`ASM_LEASE_TTL`, default 5 m), the scheduler re-queues the task for another attempt
— or fails it when none is left — and marks it `[lease expired]`. A task that later
finished shows this as a muted note on the run page: the work was redone.

So the message means one thing: **for five minutes the gateway did not hear from the
worker that held the task**. The logs say why:

```bash
docker compose logs --since 2h scheduler | grep "lease expired"    # which tasks, held by whom, noticed when
docker compose logs --since 2h gateway | grep -i "control channel\|heartbeat gap\|no longer holds\|refused"
docker compose logs --since 2h worker | grep -i "heartbeat\|control channel\|refused"
```

The gateway log shows the worker's control channel closing and reopening, with how long
it was open and how many tasks it had reported, and warns of heartbeat gaps before that.
The usual causes: the control plane was redeployed or restarted while a run was going
(every running task expires together), a run's own workers lost their gateway container,
or a worker died. A worker that comes back after the TTL is still working on the task
and still holds its lease: its first heartbeat, sent the moment it reconnects, names the
task with that lease, and so does the delivery of its results. In either case, if the
task is still waiting in the queue — nobody else took it — the gateway **hands it back**
(`lease re-adopted` in its log) and the work lands as if nothing had happened. Only when
another worker has already taken the task are the late results refused (`results refused:
the worker no longer holds this task's lease`) and the work redone.

A WireGuard config whose `AllowedIPs` carries no default route is rejected at
upload. Config bodies are sealed with AES-256-GCM at rest, never returned by any
endpoint, never logged.

## The Hosts view

Every big table — Hosts, Findings, Search and Runs — has the same controls above it.
**Columns** chooses which columns to show; the column that identifies the row always
shows. By default the table **fits the screen**: the visible columns share its width and a
value that does not fit is clipped, with the whole of it on hover; *Fit screen* switches
to natural widths with sideways scrolling. Drag the right edge of a heading to resize
its column; double-click the edge to let it size itself again, or *Reset widths* for
all. Every choice is kept in the browser, so it holds across companies and reloads, and
*Show all* puts every column back.

Names and the machines they point at are one question in practice, so there is a
single **Hosts** page rather than separate Domains and Hosts pages. Each row is a
discovered name with the address it resolves to and that address's provenance:

| Subdomain | Address | Reverse DNS | ASN | AS name | AS range | Services |
|---|---|---|---|---|---|---|

**Names that no longer resolve are hidden by default.** Passive sources record
every name a domain has ever used — certificate transparency and passive DNS
archives go back years — and for a long-lived domain that is tens of thousands of
names, almost none of them current. They are still recorded, the count of what is
hidden is shown, and a checkbox brings them back. They are evidence of past
infrastructure, not present attack surface.

A Map toggle renders the same data as a force-directed asset graph.

**Clicking a row opens that address's own page** at `/host/<id>`, in a new tab — the
Shodan host page for your own inventory. It carries the enrichment, every name that
resolves there, each open port with what answered on it (banner, product and version,
HTTP title and status, response headers, fingerprinted technologies) and the findings
raised against the host or its services. It is a real URL, so it can be bookmarked and
shared, and it needs no company selected to open.

Services with a screenshot offer a **Screenshot** button — on the host page per service,
and in the Hosts list per row — which opens the captured page image.

**Private companies.** A company is **shared** — every account on the install sees it —
or **private**: only the account that created it and the accounts it is shared with. Tick
*Private* when adding one, or open *Share this company…* in the company picker to switch it
and to add or remove accounts by username. Nobody else sees a private company exist —
administrators included — in the app, through API tokens or through MCP: its runs, hosts,
findings, schedules and alerts answer "not found", and it is left out of global search and
the fleet list. Account roles still apply inside, so sharing with a viewer lets them read,
not scan. The owner deletes a private company; a shared one still needs an administrator.
If the owner's account is removed, the company falls to the administrators.

**Renaming a company.** *Rename this company…* at the foot of the company picker (operator
and up) changes the name and nothing else: everything the company owns is keyed by id.

**Deleting a company.** An administrator can delete the selected company from the company
picker (*Delete <name>…* at the foot of the list). The dialog counts what goes — target
groups and entries, the whole inventory of names, hosts and services with its history, every
run with its tasks and observations, screenshots, findings, schedules and alert channels —
asks for the name to be typed back, and refuses while a run of the company is still going.
Workers, wordlists, accounts and VPN configurations are not the company's and stay.

**Mine / All companies.** The company picker can narrow the list to the companies
you created. "You" is whatever `X-Forwarded-User` says, or `local` — so this tidies
a shared list, it does not protect anything. Real accounts are Phase 17; until then
anyone who can reach the API can list every company by not asking for the filter.


**Seen.** The last column is when that name was last seen resolving to that
address, with the time; hover it for when the pair was first seen. It is the
pair's timestamps, not the name's or the address's alone — a name that moves
between two addresses shows a different date on each row.

**History, per address.** Open a host and each name resolving to it carries a
row of dots, one per completed run that resolved the name: filled where it
pointed at this address, hollow where it pointed elsewhere. Hover a dot for the
date. Under a name that has pointed at other addresses, `also →` lists them, so
a move is visible from either side. Each open port carries the same strip, one
dot per run that port-scanned the address: filled where the port was open,
hollow where the scan ran and did not find it — which is how a port that closed
and came back shows the gap that *first seen / last seen* alone cannot.

Resolution history starts at migration 00023 and port history at 00016; runs
before those looked but left no per-run record, and are left out rather than
read as "did not find".

## Fingerprints added later

Scans keep what they were answered, not just what they concluded. The product
fingerprint step keeps every response it reads — status, headers (cookie values never),
the body up to 512 KB — and asks every site for four pages worth keeping: the favicon,
`robots.txt`, a not-found page and `security.txt`. Bodies are stored once per content,
however many sites serve them.

When the fingerprint rules change — a new product, a better version pattern, a newer
Wappalyzer — the scheduler runs them over everything kept and names what old scans
missed, **without sending a request**. Those technologies appear on the host page with a
**↻**; **⧉ Responses** on a web service shows the raw responses themselves, with their
history; the System page shows how many sites are still to be judged by the current
rules. *Keep responses* in the scan settings turns it off for a run. How it works, and
how Censys and Shodan do the same: [wiki/Evidence-and-Rematching.md](wiki/Evidence-and-Rematching.md).

## Search

The Dashboard's **Services** number is a shortcut here: it opens Search with `product:*`
already run, so the summary below shows every service the company exposes, by product,
port and technology, in one click.

**Search** is a Shodan-style query bar over the inventory of one company, or with
**Global search** over every company at once. Terms are `field:value` joined with
`AND` / `OR`; free text searches banners, titles and products. Fields: `port`, `proto`,
`ip`, `domain`, `site` (the virtual host a row is about), `country`, `cloud`, `asn`,
`product`, `version`, `tech`, `cookie`, `status`, `title`, `cert.expires`, `new`,
`severity` and, globally, `company`. Numeric fields take `>=` and friends.

`*` is a wildcard anywhere in a value: `product:nginx*`, `title:*login*`. `field:*` means
the field has a value, so `product:*` is every port whose product is known. A bare `*`
matches everything, which is how to read the whole inventory.

`tech:Name@version` matches a technology at its own version: `tech:Java@8*`,
`tech:"Apache Tomcat@9.0*"`. A trailing `+` is a minimum: `tech:Java@11+` is a server
known to need Java 11 or later, where nothing stated the exact release.

**Results are one row per site.** A port that serves several names is listed once per
name, with the *Site* column saying which one the row is about, because a shared address
answers differently per name; a row marked *by address* is what the port serves when
asked with no name. Above the rows, a **summary** says what the query matched in
aggregate — how many services across how many sites, and the products, ports,
technologies, titles and HTTP statuses behind them, each with a count. Click any value to
narrow the query by it: `*` → click *nginx* → click *443* is a three-click answer to "which
nginx ports do we expose on 443, and what do they say". A value with spaces is quoted,
`title:"403 Forbidden"`, and that is what clicking a facet writes.

### Certificate findings

A certificate carries the one thing a scan learns with a deadline on it. When the service
probe reads one, it raises a finding rated by how much time is left: **high** once it has
expired, **medium** inside 14 days, **low** inside 30, and **low** for a self-signed
certificate that is otherwise healthy. The days remaining are in the finding's evidence
rather than its title, so the finding persists across runs and resolves when the
certificate is renewed instead of being replaced by a new one every day.

## Finding history

Scanning the same host again does not overwrite what the last scan knew. Every run
that *could* have seen a finding — one that executed the stage which produces its
kind against that host — records whether it did, and a finding's presence is
computed from that record rather than set by hand:

- **active** — the latest run that looked for it found it;
- **gone since \<date\>** — a later run looked and did not find it.

Each row on the **Findings** page says where it was found: the **Host** it was observed
under (or *by address* when the request carried no name), the **IP**, which opens the
host page, and for a discovered path the **Status** it answered with — that, rather than
a presence badge, is what a path is about; a finding that has gone says so in the same
cell. Every finding that is a URL has an **Open** link, and every column sorts. The
Search table sorts the same way.

The Findings page and each host page show this as a **dot-strip**: one dot per run,
oldest on the left, filled when that run observed the finding and hollow when it
looked and did not. Hovering a dot shows the date and time of that run and the
severity it reported, so a gap or a severity change is readable in place. "Seen
7/8" beside it is the same thing as a number.

Presence is judged only against runs that actually looked. A passive scan never
probes for paths, so a path it did not report has not gone anywhere; without that
rule every passive scan would mark the whole inventory as vanished.

The differ records `finding_gone` and `finding_returned` alongside `new_finding`.
The one worth an alert is `finding_returned` — a new finding is noise until triaged,
but something that was gone and is back is a regression.

## Reports

**Report** on the Dashboard opens a printable page for the selected company: what it
exposes now, what changed over the last 7, 30 or 90 days, the findings still present, and
its names and hosts. It is one self-contained HTML file with no scripts and no external
requests, served under a policy that allows nothing but its own stylesheet, so a browser's
*Print → Save as PDF* turns it into something to send to a client. Informational findings
— the discovered paths, which run to hundreds on any crawlable site — are counted rather
than listed, so the report leads with what someone would act on.

## Alerts

**Alerts** is where a company's changes get sent. Add a channel — a Slack incoming
webhook or any URL that accepts JSON — and tick which changes it should hear about:
finding returned, new finding, finding gone, new open port, new subdomain, plus a
minimum severity that applies to findings. When a scan finishes, one digest per
channel goes out listing the changes it asked for, regressions first, capped so a
first scan of a big domain is a count rather than four thousand lines.

Every attempt is recorded under **Recent deliveries** with its outcome. A destination
returning 404 for a month is a row that says so, not a silence you discover when
someone asks why nobody heard about the open RDP port. **Send test** posts a sample
digest so a destination can be checked before anything real changes.

A Slack webhook URL is a bearer token; the API returns it masked and never logs it.

**How often.** A channel sends either **as each scan finishes** — a digest per run, which
is what every channel did before — or **once a day**, after an hour you choose (UTC),
covering every run of that company since the last digest. An install scanning hourly sent
24 messages a day; most people want one. A day with nothing worth saying sends nothing
rather than "no changes". Change it per channel on the Alerts page or with
`PATCH /notifications/{id}`.


## Wordlists and resolvers

**Wordlists** in the UI manages every list a scan needs: the subdomain wordlists
shuffledns brute-forces, the resolver lists it queries through, and the directory
wordlists gobuster brute-forces web services with. All three are the same kind of
object — a line-oriented file — so they share one registry, under three tabs.

Five lists ship as built-ins and are ready seconds after first boot:

| List | Kind | Size |
|---|---|---|
| assetnote `best-dns-wordlist` | subdomain | ~9.5M entries |
| assetnote `httparchive_subdomains` | subdomain | ~3.2M entries |
| SecLists `common.txt` | directory | ~4.7k entries |
| SecLists `raft-medium-directories` | directory | ~30k entries |
| trickest public resolvers | resolvers | ~12.7k entries |

Until a download finishes the entry shows as `pending` and scans skip it; a download that
fails shows the reason and is retried on every sweep, so a network blip heals itself
rather than disabling the list permanently.

**The shipped lists come with the deployment.** They are fetched once when the
control-plane image is built and carried inside it, gzip-compressed; at first start the
scheduler loads them from there into object storage in seconds, with no internet needed
at runtime, and they appear under **Wordlists** as ready for every user of the install.
A list the image lacks falls back to its source URL.

**Files live in object storage, not in the worker image, and no scan downloads one.** When the standing
worker starts it asks the gateway for every ready list and caches each on disk by
content hash, in a volume that a run's own workers mount too — so by the time anyone
scans, every list is already on disk, and a worker behind a VPN or on a VPS never has
to reach the object store: it asks the gateway, which it can reach by definition, and
only for a list it does not already have. Editing a list changes its hash, which is
what makes workers pick up the new version rather than serving the old one from cache.

You can **upload** your own list, mark which lists are **used by default**, and
**edit** entries in place. Editing is capped at 4 MB: resolver lists are kilobytes,
but the assetnote wordlists are hundreds of megabytes and are replaced by upload
instead.

Resolver entries are validated on save — each must be an IP, optionally with a
port — and bad lines are reported with their line numbers. A malformed resolver
otherwise degrades every brute force that uses the list with no visible error.

Every list marked default for the subdomain kind becomes **its own dns_brute task**,
so lists run in parallel across workers.

Directory brute force works the other way round: it uses **one** list per run, so marking
several `dir` lists default picks the first by name and the dispatch log says which. The
size of that list is the main thing deciding how loud a scan is — it is the only stage
that fires thousands of requests at a single host. A run with no `dir` list falls back to
the small list baked into the worker image.

## Scheduled scans

**Targets come in groups, and the Dashboard owns them.** *+ Add targets* takes a name and a
list of domains, IPs or CIDRs one per line, with optional tags and the active-scanning
authorization, and makes one entry of it: a group. The Dashboard lists groups; expand one
to see its entries. *Edit* is the same form and changes the group as one thing — rename it,
change its list (entries taken off it are removed, new lines added), its tags, tick or
untick the authorization for every entry, recorded with your name and the time. *Remove*
drops the group and its entries. What earlier scans discovered under them stays in the
inventory whatever you change. The same entry may sit in several groups; a scan covers it
once, and it counts as authorized if any of its groups authorizes it (and as excluded if
any excludes it). Anything added through the plain targets API without a group becomes a
group of its own, named after itself.

**Runs → + New scan → When.** The same dialog starts a scan now, once at a time
you pick, or on a repeat — and whatever it runs carries the targets, profile, exit
and customized settings chosen in that dialog. *What to scan* lists the company's
target groups with a checkbox each, all on by default — nothing about the groups is
edited here; that is the Dashboard. A schedule remembers the groups it was given and
expands them when each run starts, so editing a group later changes what its scheduled
runs cover; one left at "every group" also picks up groups added later. *Now* is a run. *Once* is a single
run started for you at that time (overnight, after a maintenance window). *Repeat*
offers hourly, daily, weekly, every 30 or 90 days, yearly, or a custom number of
hours, with the first run within a minute or at a time you set.

Scheduled scans are listed under the runs table, where they are paused, resumed
and removed. Four behaviours are worth knowing:

- **A schedule starts a run through the same code the button does**, so it is
  refused for exactly the same reasons — VPN configuration removed, pool emptied,
  no targets. The refusal is shown in the schedule's row as *did not start*, with
  the sentence, and a repeating schedule tries again next cadence. A broken
  schedule is visible, not silent.
- **A company with a run still going is skipped, never stacked.** The slot is
  re-checked five minutes later; a slow run is not treated as a broken schedule.
- **The cadence does not drift.** The next time is computed from the planned
  time, not from when the run actually started. Yearly is a plain 365 days.
- **A one-off does its job and stops.** Once it has started its run it disables
  itself and shows *ran*; the row stays as the record of what was asked for.

Runs a schedule started carry a **scheduled** label in the run list. History —
finding, resolution and port dots, the differ, alert digests — is what recurring
scans are for: it only accumulates if scans recur.

## Watching a scan

The **Runs** table gives each run a line: when it started, **who started it** — the account,
marked *API token* when a script or an MCP client did it through a token, and *schedule*
for a scheduled run, which is recorded as the account that saved the schedule — what it is scanning, how far
along it is, and its status. The target cell names the first few targets and counts the
rest; the progress bar counts failed tasks as finished — the run has dealt with them —
but marks them separately, because a full bar should not hide whether everything worked.
A run's task total climbs while it is running: the planner adds stages as it discovers
work, so 5/9 can become 5/12 without anything being wrong.

**Stop, pause, resume, rerun.** Each row offers what fits its state. *Pause* holds a
running scan: no further task is handed to any worker, the tasks already in flight finish
and report, and the run's own workers and VPN gateway stay up so *Resume* continues at
once. *Stop* ends it; unfinished tasks are cancelled and the run's containers come down.
A finished, failed or stopped run offers *Delete*, which removes it with everything it
recorded — tasks, per-host observations, screenshots, and the history dots it contributed;
hosts and findings other runs also saw stay. A run still going must be stopped first. It
also offers *Rerun*: a new run with the same profile,
settings, wordlists and exit, through the same checks as a fresh start — so a rerun whose
VPN configuration has since been removed is refused with that reason rather than started
from somewhere else. A paused run still counts as "going" for a schedule, which skips its
slot rather than stacking a second run.

Expanding a run shows, refreshed every few seconds:

- **Pipeline** — a chip per stage with done/total, a dot while work is in flight,
  a count of failures, and what the stage has found so far in its own unit: names
  for discovery and the brute force, addresses for resolution, open ports, web
  endpoints. Hover a discovery chip for the names by source — each subfinder
  provider, the brute force, the seed
- **Workers on this scan** — each worker, how many tasks it is running and has
  finished, and which stages it is on
- **Activity** — running tasks first, then recently finished: stage, target,
  which worker, status, what it found (a dns_brute task says "37 names (brute
  force 37)", a passive_enum task lists names per provider), retries and elapsed
  time

The same story appears in the worker log:

```
tool finished  tool=subfinder args="-silent -json -d example.com -max-time 3"
               results=24948 took=1.949s ok=true
passive enumeration  domain=example.com candidates=24949
               by_source="map[seed:1 subfinder:24948]"
dns_brute finished   wordlist="best-dns-wordlist" resolvers="trickest" found=37
address enrichment   addresses=4 with_asn=4 with_ptr=0
queued port scans    addresses=2 tasks=1
tool finished  tool=nmap args="-Pn --open --min-hostgroup 64 --min-rate 10000 ...
               --top-ports 100 -sV -oG - -iL -" results=4 took=8.936s ok=true
port scan      hosts=2 with_open_ports=1 open=2 scanner=nmap ports="--top-ports 100"
```

`addresses=2 tasks=1` is the batching: both addresses went to nmap as one host group.
A tool that exits cleanly but produces nothing while writing to stderr is reported as a
failure too — naabu rejecting a flag and exiting 0 looked exactly like "found nothing"
until that check existed.

`by_source` is worth watching: it distinguishes a dead API key or a rate-limited
provider from a domain that genuinely has few names.

Set `ASM_LOG_LEVEL` to `debug` for the individual findings behind those summaries —
every candidate name, port with its product, discovered path, and each tool's
command line before it runs:

```bash
ASM_LOG_LEVEL=debug docker compose up -d worker
```

`info` (the default) is every tool invocation and stage summary; `warn` and `error`
narrow it further.

### Backups

The **backup** service writes a set every `ASM_BACKUP_EVERY_HOURS` (default 24) into
`ASM_BACKUP_DIR` on the host (default `./backups`) and keeps `ASM_BACKUP_KEEP_DAYS` (default
14) of them:

| File | What it holds |
|---|---|
| `pg-<timestamp>.dump` | the whole database — companies, targets, inventory, runs, findings, accounts, sealed VPN configurations — as `pg_dump -Fc` |
| `artifacts-<timestamp>.tgz` | the object store: screenshots, raw tool output, uploaded wordlists |

Each finished set is reported to the System page, which turns amber when one is overdue
and red when two are, or the last one failed. Take one now with
`docker compose run --rm backup once`. Keep the directory on another disk, or copy it off
the machine: a backup on the same disk goes with it. Keep `ASM_SECRET_KEY` somewhere safe
too — without it the restored VPN configurations cannot be opened.

**Restoring** onto a fresh install (the same or a newer version):

```bash
docker compose down
docker volume rm scan_tool_pgdata scan_tool_miniodata        # the data being replaced
docker compose up -d postgres minio && sleep 10
docker compose exec -T postgres pg_restore -U asm -d asm --clean --if-exists --no-owner \
  < backups/pg-<timestamp>.dump
docker compose stop minio
docker run --rm -v scan_tool_miniodata:/data -v "$PWD/backups:/b" alpine \
  sh -c 'cd /data && tar -xzf /b/artifacts-<timestamp>.tgz'
docker compose up -d                                          # migrate brings the schema forward
```

### Moving discovery off this host

Discovery — public sources, DNS resolution, enrichment — never touches a target, so it
always ran on the standing workers beside the control plane. On a busy install every
company's discovery queues behind that one machine. On **Workers → Pools**, an
administrator can tick **Runs discovery** for a pool of enrolled workers, and the stages
move onto them; the standing workers take it back whenever that pool has no active
worker, so discovery never stalls. Active stages are unaffected: they still go to the exit
the run chose.

### Several companies scanning at once

Work is handed out **round-robin across companies**: the company with the fewest tasks in
flight is served first, and no company holds more than about `ASM_TASKS_PER_COMPANY`
(default 24) at a time. Without that, one company with a thousand queued tasks took every
worker and the rest waited — which is what several clients scanning together looks like.
The cap is approximate: a worker leasing a batch can exceed it slightly. Set it to 0 on an
install with a single company.

### How long history is kept

**Forever. Nothing in PinkGlasses deletes a past scan.**

Every run keeps its detail — its tasks, the observations it made, the change events it
raised, its screenshots and raw tool output — for as long as the install exists. A run is
the record of what a client exposed on one day; being able to open a scan from a year ago,
see what answered then, and compare it with today is most of the reason to keep scanning
the same targets. No sweep, no upgrade and no per-company setting throws that away.

A run goes only when a person removes it: **Scan runs → delete** for one run, or deleting
the company, which takes everything it owns. Both say what they are about to remove before
they do it.

The HTTP responses scans keep (see *Fingerprints added later*, below) follow the same
rule: a response goes when no remaining run received it, and a body nothing references
any more is removed from object storage a day later.

What that costs is a number you can watch rather than a surprise — see below.

### Watching what history costs

**System page → Storage** says how much the install holds and what it is: the database
split into the record of past runs and the current inventory, each folder in object
storage (screenshots are history; wordlists belong to the install and have nothing to do
with runs), how many runs are kept and how far back they reach, and about how much a run
costs. Sizes are re-measured every few minutes, not on every page load.

The same numbers are in the metrics as `pinkglasses_storage_bytes{kind}`,
`pinkglasses_runs_kept` and `pinkglasses_history_days` (below), so a monitoring system can
warn about growth weeks before a disk is full:

```yaml
      - alert: StorageGrowingToward80Percent
        # Where the database will be in 30 days at the last week's rate.
        expr: predict_linear(pinkglasses_storage_bytes{kind="database"}[7d], 30*86400) > 80e9
        annotations: {summary: "Run history is on course to fill the disk within a month"}
```

Rough figures from an install scanning three companies: about **0.75 MB per run**, database
and screenshots together, with no raw tool output uploaded. Ten clients scanned daily is
around 2.7 GB a year; fifty clients daily, around 13 GB — which is why keeping everything
is the design rather than a setting: the disk is the cheap side of that trade, and the
comparison is the expensive side. If a client ever requires their data to be removed, that
is a deliberate act on the Scan runs page or a company deletion, not a background sweep.

### Running a spare scheduler

Exactly one scheduler plans work; two would start every scheduled scan twice. The lock
that decides which one is a Postgres advisory lock, so any number of copies may run: the
others stand by, appear on the System page as *scheduler (standby …)*, and one takes over
within a tick of the leader's connection going away — a crash, a restart, a partition —
with nothing to configure. `docker compose up -d --scale scheduler=2` runs a spare.

### Running several copies of the app

One `api` container serves the app, the REST API, the run event streams and MCP. It holds
nothing that only it knows, so more than one may run:

- **Sessions and tokens** are rows in the database, so a browser is signed in whichever
  copy answers.
- **Live run events** reach every copy. They are raised as Postgres notifications by
  triggers on `scan_task`, `scan_run` and `run_fleet`, and each copy listens and fans them
  out to its own browsers — so a page watching a run stays live wherever the load balancer
  sent it.
- **Sign-in attempts** are counted in the database, per username and per source address.
  Counting them per process would have meant that two copies allowed twice the guesses.

With the https profile, Caddy is the load balancer. Give the copies a host port each and
scale:

```bash
# .env
ASM_API_PUBLISH=127.0.0.1:8080-8083     # one port per copy, loopback only

docker compose --profile https up -d --scale api=2
```

Caddy looks the copies up in Docker's own DNS every 10 seconds and rotates between them,
so scaling up or down needs nothing edited, and a copy that is restarting is skipped
rather than answering 502. Behind another proxy, point it at the published ports. The
**System page** lists each copy by host name with its last heartbeat, so you can see they
are all there.

What is *not* several: the **gateway** holds its workers' connections in memory, so
workers must keep talking to one gateway; and exactly one **scheduler** plans work, with
the rest standing by (above).

### The System page

Administrators have **System** in the sidebar: each service of the install (api and its
version, database, object storage, gateway, scheduler, provisioner) with a status, every
worker's last heartbeat, the queue by stage with how long the oldest task has waited, the
last day's lease expiries and failures, and **Storage**: what the install holds and how far
back its history reaches. Refreshed every 10 seconds;
the first place to look when something is off.

### Metrics for a monitoring system

The System page shows the state now; nothing on it pages anyone at three in the morning.
`GET /api/v1/metrics` is the same picture in Prometheus's text format, for a monitoring
stack you already run:

| Metric | What it says |
|---|---|
| `pinkglasses_queue_oldest_seconds{stage}` | how long the oldest waiting task of a stage has waited — work that stops moving shows here first |
| `pinkglasses_queue_tasks{stage,state}` | tasks waiting and in flight, per stage |
| `pinkglasses_runs{status}`, `pinkglasses_runs_finished_24h{status}` | runs now, and what finished in the last day |
| `pinkglasses_workers{status}` | workers active, stale, pending approval |
| `pinkglasses_component_heartbeat_age_seconds{component}` | seconds since the gateway, the scheduler, each api copy or the backup service last reported |
| `pinkglasses_idle_workers_with_work_waiting` | workers doing nothing beside work they could take that has waited over a minute — normally 0 |
| `pinkglasses_lease_expiries_24h`, `pinkglasses_failed_tasks_24h`, `pinkglasses_failed_runs_24h` | what went wrong in the last day |
| `pinkglasses_findings_open{severity}`, `pinkglasses_inventory{kind}` | what the install holds |
| `pinkglasses_storage_bytes{kind}` | bytes in the database (whole, history, inventory) and in each object-storage folder |
| `pinkglasses_runs_kept`, `pinkglasses_history_days` | how many runs are kept and how far back a comparison can reach |
| `pinkglasses_build_info{version,commit}`, `pinkglasses_schema_version` | what is running |

Everything is install-wide. Nothing carries a company label, so a scrape cannot tell the
holder of the token the name of a company they are not allowed to see.

Scraping needs a token: make one under **Accounts → API tokens** with the **viewer** role —
the smallest that works — and give Prometheus:

```yaml
scrape_configs:
  - job_name: pinkglasses
    metrics_path: /api/v1/metrics
    scheme: https                    # http if you have not turned on the https profile
    authorization: {credentials: "pgt_…"}
    static_configs:
      - targets: ["asm.example.com"]
```

The answer is cached for 10 seconds, so a tight scrape interval costs no more than a loose
one. Rules worth starting from:

```yaml
groups:
  - name: pinkglasses
    rules:
      - alert: ScanQueueStuck
        expr: max(pinkglasses_queue_oldest_seconds) > 3600
        for: 15m
        annotations: {summary: "A task has waited over an hour — no worker can take it"}
      - alert: SchedulerSilent
        expr: pinkglasses_component_heartbeat_age_seconds{component="scheduler"} > 120
        for: 5m
        annotations: {summary: "The scheduler has stopped reporting; nothing is being planned"}
      - alert: GatewaySilent
        expr: pinkglasses_component_heartbeat_age_seconds{component="gateway"} > 120
        for: 5m
        annotations: {summary: "The worker gateway has stopped reporting"}
      - alert: NoWorkers
        expr: sum(pinkglasses_workers{status="active"}) == 0
        for: 10m
        annotations: {summary: "No active worker; scans cannot run"}
      - alert: BackupOverdue
        expr: pinkglasses_component_heartbeat_age_seconds{component="backup"} > 172800
        annotations: {summary: "No backup set in two days"}
      - alert: RunsFailing
        expr: pinkglasses_failed_runs_24h > 3
        annotations: {summary: "More than three runs failed in the last day"}
      - alert: WorkersIdleWhileWorkWaits
        expr: pinkglasses_idle_workers_with_work_waiting > 0
        for: 10m
        annotations: {summary: "A worker has stood idle for ten minutes beside work it could take"}
```

### If a run does not move

A run that says *running* while its progress bar stays put is waiting for a worker,
not for a tool. Expand it: **Activity** shows every task in flight with its worker
and elapsed time, so an empty running list with pending tasks means nobody has leased
them. The scheduler says why, once tasks have waited two minutes:

```bash
docker compose logs -f scheduler
  WARN tasks pending with no active worker able to lease them run=… stage=port_scan
       tasks=6 pool=none waiting_since=…
```

`pool=none` means the tasks were planned without an exit and no worker will ever match
them (a bug, fixed 2026-09-19 — a rerun clears it). A pool id with no worker in it means
the run's own fleet never came up or died: `docker ps --filter label=asm.managed=true`
lists the run's containers, `docker logs <container>` shows a worker enrolling, its
control channel coming up, and the wordlists it cached, or the VPN gateway waiting for
its tunnel. A fleet worker that logs `control channel up` and then nothing is healthy
and idle — the problem is upstream of it. The scheduler's own log covers the rest:
`run fleet up` when the containers are ready, `reaped expired leases` when a worker died
mid-task, and `advance` errors when planning failed.

The same picture from the database, for a run id:

```bash
docker compose exec postgres psql -U asm -d asm -c \
  "select stage, status, pool_id, worker_name, attempts, left(error,80)
     from scan_task where run_id='<run id>' order by created_at"
```

## MCP server

An AI client — Claude Code, Claude Desktop, anything that speaks the Model Context
Protocol — can do what the web UI does through the built-in MCP server: read the
inventory and findings, manage target groups, start, watch, pause, stop and rerun
scans, keep schedules. It is a thin adapter over the HTTP API, authenticated with a
PinkGlasses API token, so every rule the UI obeys applies unchanged and every action is
audited under that account; a viewer token gives a read-only server. Destructive tools
require `confirm: true`; credentials (workers, VPN bodies, accounts, tokens) are not
exposed. The api serves it at `/mcp` on the same address as the web app, so it is up
whenever the app is; a local client can run it over stdio from the published image
instead. **MCP** in the sidebar has the address, a token form, copy-ready client
snippets and a downloadable **skill** — a folder that teaches an AI client how to use
this server, with a tool reference generated from the server itself. See the wiki page
[MCP server](wiki/MCP.md).

## End-to-end test

`deploy/e2e/run.sh` is the check that the parts work together: it brings the whole stack
up as its own compose project with its own volumes, starts a web server beside it, enrols
and approves a worker, scans that server through the remote pool, and asserts the run
completed with port 80 found and identified as nginx. It leaves a real install on the same
machine alone. `E2E_KEEP=1 deploy/e2e/run.sh` leaves it running to look at. CI runs it on
every push to main.

## Several scans at once, on purpose

`deploy/loadtest/run.sh` starts one **active** scan per company, all within a second of
each other, against a **real** install, and watches what happens to them. It exists because
the failures that matter with several clients only appear under contention: a company that
holds every worker, a task nobody can lease, a lease that expires while its worker is busy
elsewhere. A single scan never shows any of them.

```bash
export ASM_TOKEN=pgt_…                       # an operator or admin token (or ASM_ADMIN_PASSWORD)
LOAD_TARGETS="a.example b.example c.example d.example" deploy/loadtest/run.sh
```

One company per target, named `load-1…load-N`, each with that one target **authorized for
active scanning** — so only pass targets you are allowed to send traffic at. It never
touches an existing company, and it leaves its own behind for you to look at (delete them
from the company menu when you are done). The scan is `standard` with discovery off, so
each run resolves its seed target and then port-scans and probes what it finds: active, and
bounded, rather than a subdomain sweep that makes one run enormous.

It enrols its own workers into the **remote** pool — by default two for four companies,
with two task slots each, which is the point: four companies have to share four slots. A
worker with its usual eight slots would swallow everything four small scans can produce,
and then nothing would ever wait, so the fairness rotation and the per-company cap would
never be exercised. While the runs go it prints a line every
10 seconds per company (`running 3fly/5wait`) with the queue's oldest waiting task, lease
expiries, failed tasks and anything stranded, and writes the same as a TSV you can open in
a spreadsheet. At the end it reports each run's tasks by status with any failure, the most
tasks each company held at once (the fairness number), when each finished, and what the
System page says. It exits non-zero if any run did not complete.

| Knob | Default | |
|---|---|---|
| `LOAD_WORKERS` | 2 | workers enrolled for the test |
| `LOAD_WORKER_SLOTS` | 2 | tasks each test worker runs at once — low on purpose, so work actually queues |
| `LOAD_KEEP_WORKERS` | unset | `1` leaves them running afterwards |
| `LOAD_PREFIX` | `load` | company and worker name prefix |
| `LOAD_TIMEOUT_MINS` | 30 | how long to wait for every run |
| `LOAD_SLOW_TASK_MINS` | 10 | a task at least this long gets a line of its own — the shape of a tool that ran out of its time budget |
| `LOAD_SAMPLE_SECS` | 10 | how often to sample |
| `LOAD_PARAMS` | discovery off, top-1000 ports | the run's parameters, as JSON |
| `ASM_API_URL` | `http://127.0.0.1:8080` | the install to test |

## Develop

**The wiki is mirrored from `wiki/`.** The pages under `wiki/` are the GitHub wiki: `Home.md`
is its front page and links are by page name. A workflow copies the directory to the wiki
on every push to `main` that touches it — after the wiki has been created once in the
browser (repository → *Wiki* → *Create the first page*), since GitHub only makes the wiki
repository exist then. Edit the pages here, not in the wiki, or the next sync overwrites
the change.

**CI runs the same checks on every push and pull request** (`.github/workflows/ci.yml`):
gofmt, `go vet`, `go test -race` including the drift tests, the OpenAPI document against
the router, the SPA build, the control-plane image build and the compose file; the worker
image builds on pushes to `main`. Run them locally before pushing:

```bash
gofmt -l . && go vet ./... && go test -race -short ./...
go run ./tools/openapi | diff -u docs/openapi.yaml -
(cd web && npm ci && npm run build)
docker compose config -q && docker build .
```

Backend (Go 1.23):

```bash
make build            # builds api, gateway, scheduler, worker, migrate into ./bin
make migrate          # apply DB migrations (needs ASM_DATABASE_URL)
./bin/api             # :8080
./bin/gateway         # :8090
./bin/scheduler
go test ./... && go vet ./...
```

Frontend (Node 20):

```bash
cd web
npm install
npm run dev           # :5173, proxies /api to :8080
npm run build         # emits web/dist, served by the api binary
```

## Passive discovery API keys

Where to get each key, in the order of `.env.example`, is on the wiki page
[Passive discovery sources](wiki/Passive-Sources.md).

Passive enumeration finds subdomains without sending a single packet at the
target, and it gets substantially better with API keys. `.env.example` lists
**every source subfinder accepts a credential for** — 40 of them, grouped by what
they are. Copy it to `.env` and paste in whichever you have; every one is
optional and blanks are skipped.

```
# Certificate transparency and DNS history
CERTSPOTTER_API_KEY=   DNSDB_API_KEY=       DNSDUMPSTER_API_KEY=  DNSREPO_API_KEY=
MERKLEMAP_API_KEY=     SECURITYTRAILS_API_KEY=  WHOISXMLAPI_API_KEY=

# Internet-wide scan indexes
CENSYS_API_ID= / _SECRET=   FOFA_EMAIL= / FOFA_API_KEY=   FULLHUNT_API_KEY=
NETLAS_API_KEY=   ONYPHE_API_KEY=   QUAKE_API_KEY=   SHODAN_API_KEY=   ZOOMEYE_API_KEY=

# Threat intelligence and reputation
ALIENVAULT_API_KEY=  LEAKIX_API_KEY=  THREATBOOK_API_KEY=  URLSCAN_API_KEY=
VIRUSTOTAL_API_KEY=

# Recon platforms and aggregators
BEVIGIL_API_KEY=  BUFFEROVER_API_KEY=  BUILTWITH_API_KEY=  C99_API_KEY=
CHAOS_API_KEY=  CHINAZ_API_KEY=  DIGITALYAMA_API_KEY=  DOMAINSPROJECT_API_KEY=
DRIFTNET_API_KEY=  HACKERTARGET_API_KEY=  INTELX_HOST= / INTELX_API_KEY=
PROFUNDIS_API_KEY=  PUGRECON_API_KEY=  RECONEER_API_KEY=  REDHUNTLABS_API_KEY=
ROBTEX_API_KEY=  RSECLOUD_API_KEY=  SUBMD_API_KEY=  WINDVANE_API_KEY=

# Code search
GITHUB_TOKEN=
```

Twelve more sources need no key at all and are always used: `anubis`,
`commoncrawl`, `crtsh`, `digitorus`, `hudsonrock`, `rapiddns`, `scanmalware`,
`shodanct`, `sitedossier`, `thc`, `threatcrowd`, `waybackarchive`.

**Paste the value and nothing else.** A `.env` file has no inline comments, so
`SHODAN_API_KEY=abc123  # my key` sets the key to `abc123  # my key` and the
provider rejects it.

Three sources take two parts, which the worker joins the way subfinder expects —
Censys as `ID:SECRET`, FOFA as `EMAIL:KEY`, IntelX as `HOST:KEY`. Set both halves
or neither; half a credential is skipped and said so in the log.

Compose passes them to the worker, which renders subfinder's
`provider-config.yaml` at startup and logs which sources came up configured:

```
passive sources configured  count=3  sources="[censys github shodan]"
```

Keys live only in `.env` (git-ignored) and in the worker's environment. They are
never stored in the database, never shown in the UI, and never written to a log —
the config file is mode 0600 and only source *names* are logged.

These calls go to the providers, never to the target, so their exit is not a scan
concern — but it is still this host's address at forty APIs. `ASM_PASSIVE_PROXY`
(http or socks5) puts one hop in front of subfinder; DNS stages cannot use it.

If you upgrade subfinder and it renames or drops a source, the worker says so at
startup instead of ignoring your key. That check exists because it had already
happened: `zoomeye` had become `zoomeyeapi`, and `hunter` and `binaryedge` were
gone, so three keys were being written into a config subfinder read straight
past.

## Safety & authorization

This tool sends packets to real infrastructure. Read [Architecture](wiki/Architecture.md) §10 first.

- A target is **passive-only** unless it carries an explicit **active** authorization record.
- CDN / shared-hosting IPs are excluded from port scanning by default.
- RFC1918 / loopback targets are always rejected — this tool scans the external
  perimeter only, which is also what closes the scanner-as-SSRF hole. The check runs
  twice: once on the target itself, and once on every address discovery resolves, since
  a name under an authorized target can still point at 127.0.0.1 or a cloud metadata
  address. `ASM_ALLOW_PRIVATE_TARGETS=true` lifts it for a test target you run yourself on
  a private network, and must not be set on anything reachable by anyone else.
- **Cookie names are recorded; cookie values are not.** A name like `webvpn` or
  `BIGipServer...` identifies the appliance behind a port and is searchable with
  `cookie:webvpn*`; the value is a session token, so `Set-Cookie` is dropped from the
  stored headers rather than kept.
- Enrolled workers are **semi-trusted**: they only ever see their current job's targets, and
  the gateway rejects (and quarantines a worker for) any observation outside that set.
- Your VPS provider may suspend accounts over unsolicited scanning — set per-worker rate caps
  and keep an abuse-contact note. Never expose the UI to the internet; put an
  identity-aware proxy in front.

## Layout

```
cmd/         api · gateway · scheduler · worker · provisioner · migrate
internal/    domain · store · scanproto · scopeguard · planner · dispatch · ingest · diff
             search · notify · obj · audit · httpapi · agentapi · provisioner
             scanparams (the settable scan knobs) · wordlists (registry seeding)
             scanner (the pipeline)
migrations/  goose SQL
web/         Vite + React + TS SPA
deploy/      worker Dockerfile
```

## Status

Working end to end, verified against `scanme.nmap.org`: passive enumeration and DNS
brute-forcing, resolution with ASN and reverse-DNS enrichment, batched port and service
scanning, technology detection, screenshots, directory brute-forcing and the nuclei
vulnerability check — every stage confirmed by what it stored, not just by the tool
running. A scan of that host records
`OpenSSH 6.6.1p1` on 22, `Apache 2.4.7` with `Apache HTTP Server 2.4.7` and `Ubuntu` on
80, a page screenshot, and the paths its crawl and brute force found.

Supporting that: a wordlist registry for all three list kinds that workers fetch and
cache, per-worker scan visibility that survives a worker being replaced, and a per-address
page for drilling into any of it. The Go control plane and worker build and vet clean, the
test suite passes, and the SPA type-checks and builds.

The worker prefers real tools when installed and falls back to Go implementations
otherwise, so a tool can be swapped or removed behind the `scanner` package without
touching the rest of the system.

**The recurring failure mode in this project is a stage doing its work and the results
evaporating downstream**, which looks exactly like a clean "found nothing". Three checks
exist to make that visible, and each was added after it had already happened: every tool
invocation is logged with its result count and duration; a tool that exits 0 while
producing nothing and writing to stderr is reported as a failure; and a batch of results
the gateway refuses is logged by both the worker that sent it and the gateway that
rejected it, with the reason.

Deliberately deferred (see [Architecture](wiki/Architecture.md) §14): multi-tenancy, ClickHouse analytics,
SSH-push provisioning, worker auto-update, cloud-inventory connectors.

Known rough edges:

- Provisioner-created workers are not rebuilt by `docker compose up --build`, so they keep
  running an older image until removed and recreated.
- Wordlist downloads use the resolver a container was started with. If that resolver
  disappears — a VPN dropping is the usual cause — fetches fail until the service is
  recreated (`docker compose up -d --force-recreate scheduler`), at which point they
  retry themselves.
- Configuration keeps the `ASM_` environment-variable prefix and the `asm` database role
  from before the project was renamed, so existing `.env` files and volumes keep working.
  The compose volumes are pinned to their original `scan_tool_*` names for the same
  reason — renaming them would orphan the database.
