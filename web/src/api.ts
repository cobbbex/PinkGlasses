// Typed client for the ASM REST API. Untrusted, attacker-controlled strings
// (banners, HTTP titles, TLS subjects) are rendered as text by React by
// default — never with dangerouslySetInnerHTML (wiki/Architecture.md §10.3).

/** What a company owns — what deleting it removes; active_runs and live_fleets block a delete. */
export interface ScopeFootprint {
  name: string; target_groups: number; targets: number; names: number; hosts: number; services: number;
  runs: number; active_runs: number; findings: number; screenshots: number;
  schedules: number; alert_channels: number; live_fleets: number;
}
export interface Scope {
  id: string; name: string; created_at: string;
  /** "shared": every account sees it. "private": its owner and the accounts it is shared with. */
  visibility?: "shared" | "private";
  owner_id?: string | null; owner?: string;
  /** How many accounts a private company is shared with. */
  members?: number;
  /** Who created it. Free text until real accounts exist; "local" by default. */
  created_by?: string;
  /** The exit schedules use and the launch dialog pre-selects. "" until chosen. */
  default_exit?: "" | "local" | "remote";
  default_vpn_config_id?: string | null;
  default_pool_id?: string | null;
}
/** A recurring scan for one company. */
export interface Schedule {
  id: string; scope_id: string; profile: string; exit: "" | "local" | "remote";
  vpn_config_id?: string | null; pool_id?: string | null; worker_count: number;
  /** Cadence in hours; 0 is a one-off at next_run_at that disables itself once started. */
  every_hours: number; enabled: boolean; next_run_at: string;
  profile_id?: string | null; params?: Record<string, string>; wordlist_ids?: string[];
  /** Groups the schedule covers, expanded when each run starts; [] with targets [] means all. */
  target_group_ids?: string[]; targets?: string[];
  last_run_id?: string | null; last_run_at?: string | null;
  /** Why the last attempt did not start a run — shown until one does. */
  last_error?: string | null; created_at: string;
}
/** What a signed-in person may do. Ordered: admin > operator > viewer. */
export type Role = "admin" | "operator" | "viewer";
export interface ScopeAccess {
  visibility: "shared" | "private"; owner?: string; owner_id?: string | null; can_manage: boolean;
  members: { user_id: string; username: string; display_name: string; role: Role; added_by: string; created_at: string }[];
}
export interface User {
  id: string; username: string; display_name: string; role: Role;
  disabled: boolean; created_at: string; last_login_at?: string | null;
  has_password: boolean;
  /** Set on the seeded account until its printed password is replaced. */
  must_change_password?: boolean;
}
export interface AuthStatus {
  /** True on a fresh install: there are no accounts yet. */
  setup_required: boolean;
  user?: { id: string; username: string; role: Role; via: string };
  /** The version the api was built from: a release tag, main-<commit>, or dev. */
  version?: string;
}
/** A credential for automation. The secret is returned once, at creation. */
export interface ApiToken {
  id: string; prefix: string; name: string; user_id: string; username: string;
  role: Role; created_at: string; expires_at?: string | null;
  revoked_at?: string | null; last_used_at?: string | null;
}
export interface Summary { domains: number; domains_resolving: number; ips: number; services: number; open_findings: number }
/** A named list of targets — what one "Add targets" produced; the unit the Dashboard shows and a scan picks. */
export interface TargetGroup {
  id: string; scope_id: string; name: string; created_at: string;
  targets: Target[];
  /** Every entry is active with a recorded authorization. */
  authorized: boolean;
}
export interface Target {
  id: string; scope_id: string; kind: string; value: string; tags: string[]; group_id?: string | null;
  mode: string; authorized_by?: string | null; authorized_at?: string | null; created_at?: string;
}
export interface Domain {
  id: string; name: string; apex: string; is_wildcard: boolean;
  sources: string[]; first_seen: string; last_seen: string;
}
export interface Host {
  id: string; scope_id?: string; addr: string; ptr?: string | null; asn?: number | null;
  as_org?: string | null; as_range?: string | null;
  country?: string | null; cloud?: string | null;
  is_shared: boolean; first_seen: string; last_seen: string;
}
export interface Service {
  id: string; ip_id: string; port: number; proto: string; last_state: string;
  first_seen: string; last_seen: string;
}
export interface Run {
  id: string; scope_id: string; profile: string; status: string;
  /** "manual" when a person started it, "scheduled" when a schedule did. */
  trigger?: string;
  /** The account that started it; for a scheduled run, the schedule's creator. */
  started_by?: string | null;
  /** How: "session" (the app), "token" (API token — a script or MCP client), "proxy", "schedule". */
  started_via?: string | null;
  started_at?: string | null; finished_at?: string | null; created_at: string;
  /** A label for the row — the first few targets, not the whole list. */
  targets?: string[] | null; target_count?: number;
  tasks_total?: number; tasks_done?: number;
  tasks_failed?: number; tasks_outstanding?: number;
  /** Set on a follow-up: the run whose results it scans. */
  parent_run_id?: string | null;
}
/** Something a run found that a follow-up can scan (GET /runs/{id}/assets). */
export interface RunAsset {
  kind: "domain" | "ip" | "cidr";
  value: string;
  /** The run targets it was found below. */
  under: string[];
  /** One of the run's own targets. */
  target?: boolean;
  /** Addresses only: inside one of the company's own IP or CIDR targets. */
  declared?: boolean;
}
export interface RunTarget {
  id: string; run_id: string; kind: string; value: string; status: string;
  skip_reason?: string | null; tasks_total: number; tasks_done: number;
}
/** A run's own containers: the VPN gateway and the workers beside it. */
export interface FleetView {
  run_id: string; scope_id: string; company: string; profile: string; run_status: string;
  status: "requested" | "up" | "failed" | "torn_down"; error?: string | null; egress_ip?: string | null;
  workers: number; workers_auto: boolean; worker_names: string[];
  vpn_name?: string | null; vpn_kind?: string | null;
  created_at: string; ready_at?: string | null; torn_down_at?: string | null;
}
export interface Worker {
  id: string; name: string; kind: string; status: string; capabilities: string[];
  tools: Record<string, string>; agent_version: string; egress_ip?: string | null;
  country?: string | null; max_concurrency: number; running_tasks: number;
  last_seen_at?: string | null;
  /** Brought up by one scan for itself, and destroyed when that scan ends. */
  run_scoped?: boolean;
  /** The account a remote worker belongs to; only its scans run there. */
  owner_id?: string | null;
  /** That account's name, shown to an administrator. */
  owner?: string | null;
}
/**
 * The containers a run brought up for itself: its own workers, and a VPN
 * gateway when it scans through a tunnel. `error` is the only record of why a
 * run whose fleet failed to come up did — scan_run has no error column.
 */
export interface RunFleet {
  run_id: string; workers: number; workers_auto?: boolean; status: "requested" | "up" | "failed" | "torn_down";
  vpn_config_id?: string | null; error?: string | null; egress_ip?: string | null;
  created_at: string; ready_at?: string | null;
  /** A failed fleet's containers as they were just before removal. */
  evidence?: FleetContainer[] | null;
}
export interface FleetContainer {
  name: string; role: string; state: string; health?: string; exit_code: number;
  oom_killed: boolean; error?: string; finished_at?: string; logs?: string;
}
/** One run's verdict on a finding: it looked, and did or did not see it. */
export interface FindingRun {
  run_id: string; at: string; observed: boolean;
  observed_at?: string | null; severity?: string;
}
export interface Finding {
  id: string; asset_kind: string; asset_id: string; kind: string;
  severity: string; title: string; status: string; first_seen: string; last_seen: string;
  /** Every completed run that could have seen this finding, oldest first. */
  history?: FindingRun[] | null;
  /** What the stage recorded: a discovered path's path, host and status; a nuclei match's URL. */
  evidence?: Record<string, unknown> | null;
  /** "active" if the latest covering run observed it, else "gone". */
  presence?: "active" | "gone";
  /** The machine and port the finding is about; ip_id links to its host page. */
  ip?: string | null; ip_id?: string | null; port?: number | null;
  seen_in?: number; covered_runs?: number; gone_since?: string | null;
}
/** What a task found, counted; sources is names per discovery source. */
export interface TaskResult {
  names?: number; addresses?: number; services?: number; web_urls?: number;
  sources?: Record<string, number> | null;
}
export interface TaskActivity {
  task_id: string; stage: string; target: string; status: string; attempts: number;
  worker_name?: string | null; worker_kind?: string | null;
  started_at?: string | null; finished_at?: string | null; error?: string | null;
  result?: TaskResult | null;
  /** The list a brute-force task works through, and how many entries it has when it is a registry list. */
  wordlist?: string | null; wordlist_lines?: number | null;
  /** The resolver list a DNS brute force queries through. */
  resolvers?: string | null;
}
export interface StageWordlist {
  name: string; lines?: number; active: number; done: number; pending: number;
}
export interface StageCount {
  stage: string; pending: number; active: number; done: number; failed: number;
  /** What the stage's finished tasks reported, in found_kind units (names, addresses, open ports, web endpoints). */
  found?: number; found_kind?: string;
  /** For discovery stages: found broken down by source. */
  sources?: Record<string, number> | null;
  /** The lists this stage's tasks use, in use first. */
  wordlists?: StageWordlist[] | null;
}
export interface WorkerBusy {
  name: string; kind: string; running: number; done: number; stages: string[];
}
export interface RunActivity {
  tasks: TaskActivity[]; stages: StageCount[]; workers: WorkerBusy[];
}
/** What the wire may actually carry, before coercion. */
interface RunActivityWire {
  tasks: TaskActivity[] | null; stages: StageCount[] | null;
  workers: (Omit<WorkerBusy, "stages"> & { stages: string[] | null })[] | null;
}
export interface HostRow {
  screenshot_service_id?: string | null;
  /** The virtual host that capture is of; empty or absent means the bare address. */
  screenshot_host?: string | null;
  domain_id?: string | null; name: string;
  ip_id?: string | null; addr?: string | null; ptr?: string | null;
  asn?: number | null; as_org?: string | null; as_range?: string | null;
  country?: string | null; cloud?: string | null;
  is_shared: boolean; services: number;
  /** Where the name came from: "seed", "subfinder:<provider>", "shuffledns", "dns" once resolved. */
  sources?: string[] | null;
  /** The apex answers for any label; phantom names under it were dropped at discovery. */
  apex_wildcard?: boolean;
  /** When this name was first and most recently seen resolving to this address. */
  first_seen: string; last_seen: string;
}
export interface Wordlist {
  id: string; name: string; kind: string;
  sha256?: string | null; size_bytes: number; line_count: number;
  builtin: boolean; is_default: boolean; status: string; error?: string | null;
}
export interface ParamSpec {
  key: string; tool: string; label: string;
  kind: "int" | "enum" | "ports" | "cdn_ports" | "wordlist" | "bool" | "csv" | "text" | "proxy";
  min?: number; max?: number; enum?: string[];
  default: string; help: string;
}
export interface ScanProfilePreset {
  id: string; name: string; owner?: string | null;
  scope_id?: string | null; params: Record<string, string>; is_default: boolean;
}

export interface HostName {
  name: string; via: string; first_seen: string; last_seen: string;
  /** One entry per completed run that resolved this name; observed = it pointed here. */
  history?: FindingRun[] | null;
  /** Other addresses this name has resolved to, so a move shows from either side. */
  also_resolved_to?: string[] | null;
}
export interface HostTech {
  name: string; version?: string | null; cpe?: string | null;
  /** "rematch": named later, by newer rules run over the responses a scan kept. */
  source?: string;
}
/** One HTTP response a scan kept (wiki/Evidence-and-Rematching.md). No body: fetch it with responseBody. */
export interface StoredResponse {
  id: string; service_id: string; host: string; path: string;
  status?: number | null; headers?: Record<string, string[]> | null; cookies: string[];
  title?: string | null; cert_subject?: string | null;
  body_sha256?: string | null; body_size: number; truncated: boolean;
  tls?: { version?: string; cipher?: string; alpn?: string; chain_sha256?: string; chain_len?: number } | null;
  ruleset?: string | null; first_seen: string; last_seen: string;
}
export interface HostVhost {
  host: string; observed_at?: string | null; has_screenshot: boolean;
  http?: { title?: string; status?: number; favicon?: string;
           headers?: Record<string, string>; cookies?: string[] } | null;
}
/** An open port plus the most recent thing observed answering on it. */
export interface HostService extends Service {
  has_screenshot?: boolean;
  banner?: string | null; product?: string | null; version?: string | null;
  http?: { title?: string; status?: number; favicon?: string;
           headers?: Record<string, string>;
           /** Cookie names only — never values. A fingerprint, not a session. */
           cookies?: string[] } | null;
  tls?: Record<string, any> | null;
  observed_at?: string | null;
  /** What each name on this port serves — a shared address answers differently per name. */
  vhosts?: HostVhost[] | null;
  technologies: HostTech[];
  /** One entry per completed run that port-scanned this address; observed = found open. */
  history?: FindingRun[] | null;
}
export interface HostDetail {
  host: Host; names: HostName[]; services: HostService[]; findings: Finding[];
}

export interface SystemHealth {
  status: "ok" | "degraded" | "down"; checked_at: string;
  components: { name: string; status: "ok" | "degraded" | "down" | "off"; detail: string; extra?: Record<string, unknown> }[];
  counts: { runs_going: number; live_fleets: number; lease_expiries_24h: number; failed_tasks_24h: number;
    failed_runs_24h: number; workers_active: number; workers_stale: number };
  queue: { stage: string; pending: number; in_flight: number; oldest_pending_s: number }[] | null;
  workers: { name: string; kind: string; status: string; run_fleet: boolean; running_tasks: number;
    heartbeat_age_s: number; version: string }[] | null;
  stranded: { RunID: string; Stage: string; Tasks: number; Oldest: string }[] | null;
  /** What the install occupies. Measured every few minutes, not per request. */
  storage?: {
    database: {
      total_bytes: number; history_bytes: number; inventory_bytes: number;
      runs: number; oldest_run_at?: string | null;
    };
    objects?: { total_bytes: number; objects: number; by_prefix: Record<string, number>; count_by: Record<string, number>; truncated: boolean };
    objects_error?: string;
    measured_at: string;
  };
}
export interface MCPTool { name: string; description: string; read_only: boolean; destructive: boolean }
export interface VPNConfig {
  id: string; scope_id: string; name: string; kind: "wireguard" | "openvpn";
  endpoint?: string | null; last_egress_ip?: string | null; last_checked_at?: string | null;
  created_by: string; created_at: string;
}

/** A VPS the connector reaches over SSH to carry a worker for a stack the
 *  internet cannot reach. The private key never leaves the server. */
export interface SSHExit {
  id: string; owner_id: string; name: string; host: string; port: number; username: string;
  /** the authorized_keys line to add on the VPS */
  public_key: string;
  /** pinned on first contact */
  host_key?: string | null;
  remote_port: number; pool_id?: string | null; worker_name: string;
  status: "connecting" | "connected" | "error";
  last_error?: string | null; connected_at?: string | null; remote_addr?: string | null;
  install_status: "none" | "pending" | "running" | "done" | "failed";
  install_log?: string | null; installed_at?: string | null;
  deleting: boolean; created_by: string; created_at: string;
}

export interface NotificationChannel {
  id: string; scope_id: string; name: string; kind: "webhook" | "slack";
  /** masked — the path of a Slack webhook is the secret */
  url: string; events: string[]; min_severity: string; enabled: boolean;
  /** "per_run": a message as each run finishes. "daily": one a day, after digest_hour UTC. */
  cadence?: "per_run" | "daily"; digest_hour?: number; digest_through?: string | null;
  created_by: string; created_at: string;
}
export interface NotificationDelivery {
  id: string; channel_id: string; channel: string; run_id?: string | null;
  events: number; status: "sent" | "failed" | "skipped"; error?: string | null; sent_at: string;
}

export interface Facet { value: string; count: number }
/** What a search matched, summarized: counts of services per value. */
export interface SearchFacets {
  services: number; sites: number;
  products: Facet[]; ports: Facet[]; techs: Facet[]; titles: Facet[]; statuses: Facet[];
}
export interface SearchResult {
  service_id: string; ip_id?: string; scope_id?: string; company?: string;
  /** The virtual host this row is about; "" is the address itself. */
  host?: string;
  ip: string; port: number; product?: string | null;
  version?: string | null; title?: string | null; domain?: string | null;
}

/**
 * Fired when the API says we are not signed in, so the shell can return to the
 * login screen from wherever the user happened to be. A session can end while a
 * tab sits idle — it expired, an administrator disabled the account, or a role
 * changed — and the first sign of that is a 401 on an ordinary request.
 */
export const UNAUTHENTICATED = "pg:unauthenticated";

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch("/api/v1" + path, {
    ...init,
    // The session cookie is HttpOnly, so it is never touched by this code;
    // same-origin requests carry it automatically.
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (res.status === 401 && !path.startsWith("/auth/")) {
    window.dispatchEvent(new CustomEvent(UNAUTHENTICATED));
  }
  if (!res.ok) {
    const body = (await res.text()).trim();
    // The API answers errors as {"error": "..."}; show that sentence rather
    // than the JSON around it.
    let msg = body || res.statusText;
    try {
      const j = JSON.parse(body);
      if (j && typeof j.error === "string") msg = j.error;
    } catch { /* not json; use the text */ }
    throw new Error(msg);
  }
  const text = await res.text();
  return text ? (JSON.parse(text) as T) : (undefined as T);
}

/** A pool a run may choose as its remote exit. */
export interface WorkerPool {
  id: string; name: string; description?: string | null; is_default: boolean;
  /** How many of its workers can take work right now. Zero means "cannot run a scan". */
  active_workers: number; created_at: string;
  /** This pool runs your scans' stages that never touch a target, off the control-plane host. */
  takes_discovery?: boolean;
  /** The account whose pool this is: always the requester's own. */
  owner_id?: string | null;
}

/** Role ranking, mirroring internal/auth.Role.AtLeast. */
const RANK: Record<string, number> = { viewer: 1, operator: 2, admin: 3 };
export function atLeast(have: Role | undefined, min: Role): boolean {
  return (RANK[have ?? ""] ?? 0) >= RANK[min];
}

export const api = {
  // --- authentication ---
  authStatus: () => req<AuthStatus>("/auth/status"),
  setup: (body: { username: string; display_name: string; password: string }) =>
    req<{ user: User }>("/auth/setup", { method: "POST", body: JSON.stringify(body) }),
  login: (username: string, password: string) =>
    req<{ user: User }>("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  logout: () => req<{ ok: boolean }>("/auth/logout", { method: "POST" }),
  me: () => req<{ user: User; via: string; must_change_password?: boolean }>("/auth/me"),
  changePassword: (current_password: string, new_password: string) =>
    req<{ user: User }>("/auth/password", {
      method: "POST", body: JSON.stringify({ current_password, new_password }),
    }),

  // --- users (admin) ---
  users: () => req<User[] | null>("/users").then((x) => x ?? []),
  createUser: (body: unknown) => req<User>("/users", { method: "POST", body: JSON.stringify(body) }),
  patchUser: (id: string, body: unknown) =>
    req<User>(`/users/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteUser: (id: string) => req<{ deleted: boolean }>(`/users/${id}`, { method: "DELETE" }),

  // --- API tokens ---
  tokens: () => req<ApiToken[] | null>("/tokens").then((x) => x ?? []),
  createToken: (body: { name: string; role: Role; ttl_days?: number }) =>
    req<{ token: ApiToken; secret: string }>("/tokens", { method: "POST", body: JSON.stringify(body) }),
  revokeToken: (id: string) => req<{ revoked: boolean }>(`/tokens/${id}`, { method: "DELETE" }),

  // mine=true narrows the list to companies this caller created. It is a view,
  // not a permission: without verified identity anyone can ask for all of them.
  scopes: (mine = false) =>
    req<Scope[] | null>("/scopes" + (mine ? "?mine=true" : "")).then((x) => x ?? []),
  createScope: (name: string, isPrivate = false) =>
    req<Scope>("/scopes", { method: "POST", body: JSON.stringify({ name, private: isPrivate }) }),
  scopeAccess: (s: string) => req<ScopeAccess>(`/scopes/${s}/access`),
  shareScope: (s: string, username: string) =>
    req<ScopeAccess>(`/scopes/${s}/members`, { method: "POST", body: JSON.stringify({ username }) }),
  unshareScope: (s: string, userID: string) => req(`/scopes/${s}/members/${userID}`, { method: "DELETE" }),
  setScopeVisibility: (s: string, visibility: "shared" | "private") =>
    req<Scope>(`/scopes/${s}`, { method: "PATCH", body: JSON.stringify({ visibility }) }),
  renameScope: (s: string, name: string) => req<Scope>(`/scopes/${s}`, { method: "PATCH", body: JSON.stringify({ name }) }),
  scopeFootprint: (s: string) => req<ScopeFootprint>(`/scopes/${s}/footprint`),
  deleteScope: (s: string) =>
    req<{ deleted: boolean; artifacts_removed: number; artifacts_failed: number }>(`/scopes/${s}`, { method: "DELETE" }),
  summary: (s: string) => req<Summary>(`/scopes/${s}/summary`),
  targets: (s: string) => req<Target[] | null>(`/scopes/${s}/targets`).then((x) => x ?? []),
  addTarget: (s: string, body: unknown) =>
    req<Target[] | null>(`/scopes/${s}/targets`, { method: "POST", body: JSON.stringify(body) }).then((x) => x ?? []),
  targetGroups: (s: string) => req<TargetGroup[] | null>(`/scopes/${s}/target-groups`).then((x) => x ?? []),
  createTargetGroup: (s: string, body: unknown) =>
    req<TargetGroup>(`/scopes/${s}/target-groups`, { method: "POST", body: JSON.stringify(body) }),
  patchTargetGroup: (s: string, id: string, body: unknown) =>
    req<TargetGroup>(`/scopes/${s}/target-groups/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteTargetGroup: (s: string, id: string) =>
    req<{ deleted: boolean }>(`/scopes/${s}/target-groups/${id}`, { method: "DELETE" }),
  patchTarget: (s: string, id: string, body: unknown) =>
    req<Target>(`/scopes/${s}/targets/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteTarget: (s: string, id: string) =>
    req<{ deleted: boolean }>(`/scopes/${s}/targets/${id}`, { method: "DELETE" }),
  domains: (s: string, q = "") => req<Domain[] | null>(`/scopes/${s}/domains?q=${encodeURIComponent(q)}`).then((x) => x ?? []),
  graph: (s: string) =>
    req<{ nodes: any[] | null; edges: any[] | null }>(`/scopes/${s}/graph`)
      .then((g) => ({ nodes: g.nodes ?? [], edges: g.edges ?? [] })),
  hostRows: (s: string, q = "", unresolved = false) =>
    req<{ rows: HostRow[] | null; unresolved_hidden: number }>(
      `/scopes/${s}/hostrows?q=${encodeURIComponent(q)}&unresolved=${unresolved}`,
    ).then((r) => ({ rows: r.rows ?? [], unresolvedHidden: r.unresolved_hidden })),
  hosts: (s: string) => req<Host[] | null>(`/scopes/${s}/hosts`).then((x) => x ?? []),
  // Served by the API, not object storage: the CSP allows images from 'self'
  // only, and a presigned URL in the page would be a bearer token for it.
  screenshotURL: (serviceID: string, host?: string | null) =>
    `/api/v1/services/${serviceID}/screenshot${host ? `?host=${encodeURIComponent(host)}` : ""}`,
  serviceResponses: (serviceID: string) =>
    req<StoredResponse[] | null>(`/services/${serviceID}/responses`).then((x) => x ?? []),
  // The bytes a scanned site sent, as received. Returned raw for the caller
  // to show as text (React escapes it) or offer as a download — never as HTML.
  responseBody: async (serviceID: string, responseID: string, part: "body" | "chain") => {
    const res = await fetch(`/api/v1/services/${serviceID}/responses/${responseID}/${part}`, { credentials: "same-origin" });
    if (!res.ok) throw new Error((await res.text()).trim() || res.statusText);
    return new Uint8Array(await res.arrayBuffer());
  },
  host: (ip: string) =>
    req<HostDetail>(`/hosts/${ip}`).then((h) => ({
      ...h,
      names: h.names ?? [],
      services: (h.services ?? []).map((sv) => ({ ...sv, technologies: sv.technologies ?? [] })),
      findings: (h.findings ?? []).map((f) => ({ ...f, history: f.history ?? [] })),
    })),
  hostServices: (ip: string) => req<Service[] | null>(`/hosts/${ip}/services`).then((x) => x ?? []),
  search: (s: string, q: string) => req<SearchResult[] | null>(`/scopes/${s}/search?q=${encodeURIComponent(q)}`).then((x) => x ?? []),
  searchGlobal: (q: string, scope?: string) =>
    req<SearchResult[] | null>(`/search?q=${encodeURIComponent(q)}${scope ? "&scope=" + scope : ""}`).then((x) => x ?? []),
  searchFacets: (s: string, q: string) => req<SearchFacets>(`/scopes/${s}/search/facets?q=${encodeURIComponent(q)}`),
  searchFacetsGlobal: (q: string) => req<SearchFacets>(`/search/facets?q=${encodeURIComponent(q)}`),
  findings: (s: string) =>
    req<Finding[] | null>(`/scopes/${s}/findings`)
      .then((x) => (x ?? []).map((f) => ({ ...f, history: f.history ?? [] }))),
  // Configs are write-only: the body is sealed server-side and no endpoint
  // ever returns it.
  /** Admin: is every part of the install up, and is work flowing. */
  systemHealth: () => req<SystemHealth>("/system/health"),
  /** What the built-in MCP server exposes, for the MCP page. */
  mcpSettings: () => req<{ path: string; tools: MCPTool[]; allow_delete_company: boolean; allow_workers: boolean }>("/mcp/settings"),
  /** The skill download; a plain link, since it is a file. */
  mcpSkillURL: "/api/v1/mcp/skill.zip",
  /** The signed-in account's VPN configurations; usable in every company. */
  vpnConfigs: () =>
    req<{ configs: VPNConfig[] | null; secrets_ready: boolean; secrets_reason: string }>(
      `/vpn-configs`).then((r) => ({ ...r, configs: r.configs ?? [] })),
  createVPNConfig: (body: { name: string; config: string }) =>
    req<VPNConfig>(`/vpn-configs`, { method: "POST", body: JSON.stringify(body) }),
  deleteVPNConfig: (id: string) => req(`/vpn-configs/${id}`, { method: "DELETE" }),
  /** Admin: VPS boxes reached over SSH, each carrying a worker. */
  sshExits: () =>
    req<{ exits: SSHExit[] | null; secrets_ready: boolean; secrets_reason: string }>(
      `/ssh-exits`).then((r) => ({ ...r, exits: r.exits ?? [] })),
  createSSHExit: (body: {
    name: string; host: string; port?: number; username?: string;
    private_key?: string; remote_port?: number; worker_name?: string;
  }) => req<SSHExit>(`/ssh-exits`, { method: "POST", body: JSON.stringify(body) }),
  installSSHExit: (id: string) => req(`/ssh-exits/${id}/install`, { method: "POST" }),
  deleteSSHExit: (id: string) => req(`/ssh-exits/${id}`, { method: "DELETE" }),
  notifications: (s: string) =>
    req<{ channels: NotificationChannel[] | null; events: string[] | null }>(`/scopes/${s}/notifications`)
      .then((r) => ({ channels: r.channels ?? [], events: r.events ?? [] })),
  createNotification: (s: string, body: unknown) =>
    req<NotificationChannel>(`/scopes/${s}/notifications`, { method: "POST", body: JSON.stringify(body) }),
  setNotificationEnabled: (id: string, enabled: boolean) =>
    req(`/notifications/${id}`, { method: "PATCH", body: JSON.stringify({ enabled }) }),
  setNotificationCadence: (id: string, cadence: "per_run" | "daily", digest_hour?: number) =>
    req<NotificationChannel>(`/notifications/${id}`, { method: "PATCH", body: JSON.stringify({ cadence, digest_hour }) }),
  deleteNotification: (id: string) => req(`/notifications/${id}`, { method: "DELETE" }),
  testNotification: (id: string) =>
    req<{ sent: boolean; error?: string }>(`/notifications/${id}/test`, { method: "POST" }),
  notificationDeliveries: (s: string) =>
    req<NotificationDelivery[] | null>(`/scopes/${s}/notifications/deliveries`).then((x) => x ?? []),
  patchFinding: (id: string, status: string) =>
    req(`/findings/${id}`, { method: "PATCH", body: JSON.stringify({ status }) }),
  runs: (s: string) => req<Run[] | null>(`/scopes/${s}/runs`).then((x) => x ?? []),
  scanParams: () => req<ParamSpec[] | null>("/scan-params").then((x) => x ?? []),
  scanProfiles: (s: string) =>
    req<ScanProfilePreset[] | null>(`/scopes/${s}/scan-profiles`).then((x) => x ?? []),
  saveScanProfile: (s: string, body: unknown) =>
    req<{ id: string }>(`/scopes/${s}/scan-profiles`, { method: "POST", body: JSON.stringify(body) }),
  createRun: (s: string, body: unknown) =>
    req<Run>(`/scopes/${s}/runs`, { method: "POST", body: JSON.stringify(body) }),
  run: (id: string) =>
    req<{ run: Run; progress: any; fleet?: RunFleet }>(`/runs/${id}`),
  // The server answers [] for an empty list, but the panels here read .length
  // off every one of these, so a null from an older build white-screens the run
  // view rather than degrading. Coerce on the way in.
  runActivity: (id: string) =>
    req<RunActivityWire>(`/runs/${id}/activity`).then((a) => ({
      tasks: a.tasks ?? [],
      stages: a.stages ?? [],
      workers: (a.workers ?? []).map((w) => ({ ...w, stages: w.stages ?? [] })),
    })),
  runTargets: (id: string) => req<RunTarget[] | null>(`/runs/${id}/targets`).then((x) => x ?? []),
  cancelRun: (id: string) => req(`/runs/${id}/cancel`, { method: "POST" }),
  pauseRun: (id: string) => req(`/runs/${id}/pause`, { method: "POST" }),
  resumeRun: (id: string) => req(`/runs/${id}/resume`, { method: "POST" }),
  rerunRun: (id: string) => req<Run>(`/runs/${id}/rerun`, { method: "POST" }),
  runAssets: (id: string) =>
    req<{ run_id: string; status: string; assets: RunAsset[] | null }>(`/runs/${id}/assets`)
      .then((x) => x.assets ?? []),
  runFootprint: (id: string) =>
    req<{ tasks: number; targets: number; service_observations: number; screenshots: number;
          resolution_records: number; finding_observations: number; change_events: number; has_fleet: boolean }>(`/runs/${id}/footprint`),
  deleteRun: (id: string) =>
    req<{ deleted: boolean; artifacts_removed: number; artifacts_failed: number }>(`/runs/${id}`, { method: "DELETE" }),
  schedules: (s: string) => req<Schedule[] | null>(`/scopes/${s}/schedules`).then((x) => x ?? []),
  createSchedule: (s: string, body: unknown) =>
    req<Schedule>(`/scopes/${s}/schedules`, { method: "POST", body: JSON.stringify(body) }),
  patchSchedule: (id: string, body: unknown) =>
    req<Schedule>(`/schedules/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteSchedule: (id: string) => req<{ deleted: boolean }>(`/schedules/${id}`, { method: "DELETE" }),
  patchScope: (s: string, body: unknown) =>
    req<{ ok: boolean }>(`/scopes/${s}`, { method: "PATCH", body: JSON.stringify(body) }),
  workers: () => req<Worker[] | null>("/workers").then((x) => x ?? []),
  fleets: () => req<FleetView[] | null>("/fleets").then((x) => x ?? []),
  pools: () => req<WorkerPool[] | null>("/pools").then((x) => x ?? []),
  setPoolDiscovery: (id: string, takes_discovery: boolean) =>
    req(`/pools/${id}`, { method: "PATCH", body: JSON.stringify({ takes_discovery }) }),
  enrollToken: (body: unknown) =>
    req<{ kind: string; token?: string; install_command: string; expires_in?: string; note?: string }>(
      "/workers/enrollment-tokens", { method: "POST", body: JSON.stringify(body) }),
  workerAction: (id: string, action: string) => req(`/workers/${id}/${action}`, { method: "POST" }),
  deleteWorker: (id: string) =>
    req<{ deleted: boolean; warning?: string }>(`/workers/${id}`, { method: "DELETE" }),
  wordlists: (kind = "dns") =>
    req<Wordlist[] | null>(`/wordlists?kind=${kind}`).then((x) => x ?? []),
  uploadWordlist: async (file: File, name: string, kind = "dns") => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("name", name);
    fd.append("kind", kind);
    const res = await fetch("/api/v1/wordlists", { method: "POST", body: fd });
    if (!res.ok) throw new Error((await res.text()) || res.statusText);
    return (await res.json()) as Wordlist;
  },
  wordlistContent: (id: string) =>
    req<{ id: string; name: string; kind: string; builtin: boolean; content: string }>(
      `/wordlists/${id}/content`),
  saveWordlistContent: (id: string, content: string) =>
    req<Wordlist>(`/wordlists/${id}/content`, {
      method: "PUT", body: JSON.stringify({ content }),
    }),
  setWordlistDefault: (id: string, isDefault: boolean) =>
    req(`/wordlists/${id}`, { method: "PATCH", body: JSON.stringify({ is_default: isDefault }) }),
  deleteWordlist: (id: string) => req(`/wordlists/${id}`, { method: "DELETE" }),
};
