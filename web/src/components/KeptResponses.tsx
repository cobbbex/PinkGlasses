import { useEffect, useMemo, useState } from "react";
import { Modal } from "./ui";
import { api, StoredResponse } from "../api";

/**
 * The HTTP responses scans kept from a service's sites: what the fingerprint
 * rules read, kept so newer rules can read it again without a scan
 * (wiki/Evidence-and-Rematching.md). Grouped by site and path, newest first;
 * a body is fetched only when opened, and shown as text — it is whatever the
 * scanned site sent, so it is never rendered as a page.
 */
export function KeptResponsesButton({ serviceID, title }: { serviceID: string; title: string }) {
  const [open, setOpen] = useState(false);
  return (
    <span onClick={(e) => e.stopPropagation()}>
      <button className="ghost sm" title="The raw HTTP responses scans kept from this service"
        onClick={() => setOpen(true)}>⧉ Responses</button>
      {open && <KeptResponsesModal serviceID={serviceID} title={title} onClose={() => setOpen(false)} />}
    </span>
  );
}

function KeptResponsesModal({ serviceID, title, onClose }: { serviceID: string; title: string; onClose: () => void }) {
  const [rows, setRows] = useState<StoredResponse[] | null>(null);
  const [err, setErr] = useState("");
  const [openID, setOpenID] = useState<string | null>(null);
  useEffect(() => {
    api.serviceResponses(serviceID).then(setRows).catch((e) => setErr(String(e.message ?? e)));
  }, [serviceID]);

  const groups = useMemo(() => {
    const m = new Map<string, StoredResponse[]>();
    for (const r of rows ?? []) {
      const k = (r.host || "(by address)") + "\u0000" + r.path;
      m.set(k, [...(m.get(k) ?? []), r]);
    }
    return [...m.entries()];
  }, [rows]);

  return (
    <Modal title={`Kept responses — ${title}`} open onClose={onClose} xl
      footer={<button className="ghost" onClick={onClose}>Close</button>}>
      {err && <div className="empty">{err}</div>}
      {!err && rows === null && <div className="muted">Loading…</div>}
      {rows !== null && rows.length === 0 && (
        <div className="empty">
          No responses were kept for this service. It was scanned before responses were kept, or with
          <i> Keep responses</i> or <i>Product fingerprints</i> off.
        </div>
      )}
      {groups.map(([key, versions]) => {
        const [host, path] = key.split("\u0000");
        return (
          <div key={key} style={{ marginBottom: 10 }}>
            <div className="mono" style={{ fontSize: 13 }}>
              <span className="muted">{host}</span> {path}
              {versions.length > 1 && (
                <span className="muted" style={{ fontSize: 11 }}> · {versions.length} versions over time</span>
              )}
            </div>
            {versions.map((r, i) => (
              <div key={r.id} style={{ marginLeft: 12 }}>
                <button className="ghost sm" style={{ textAlign: "left" }}
                  onClick={() => setOpenID(openID === r.id ? null : r.id)}>
                  {openID === r.id ? "▾" : "▸"} {r.status ? `HTTP ${r.status}` : "no status"}
                  {r.title ? ` · ${r.title}` : ""} · {fmtSize(r.body_size)}{r.truncated ? " (cut at 512 KB)" : ""}
                  <span className="muted"> · {i === 0 ? "current, " : ""}seen {fmtRange(r.first_seen, r.last_seen)}</span>
                </button>
                {openID === r.id && <ResponseDetail serviceID={serviceID} r={r} />}
              </div>
            ))}
          </div>
        );
      })}
    </Modal>
  );
}

function ResponseDetail({ serviceID, r }: { serviceID: string; r: StoredResponse }) {
  const [body, setBody] = useState<Uint8Array | null>(null);
  const [chain, setChain] = useState<string | null>(null);
  const [err, setErr] = useState("");
  const headers = Object.entries(r.headers ?? {}).sort(([a], [b]) => a.localeCompare(b));
  const load = (part: "body" | "chain") =>
    api.responseBody(serviceID, r.id, part)
      .then((b) => (part === "body" ? setBody(b) : setChain(new TextDecoder().decode(b))))
      .catch((e) => setErr(String(e.message ?? e)));
  const pre: React.CSSProperties = {
    margin: "4px 0", padding: 8, maxHeight: 360, overflow: "auto", fontSize: 12,
    background: "var(--bg-alt, rgba(127,127,127,.08))", borderRadius: 6, whiteSpace: "pre-wrap", wordBreak: "break-all",
  };
  return (
    <div style={{ margin: "4px 0 10px 18px" }}>
      {headers.length > 0 && (
        <pre className="mono" style={pre}>
          {headers.map(([k, vs]) => vs.map((v) => `${k}: ${v}`).join("\n")).join("\n")}
        </pre>
      )}
      {r.cookies.length > 0 && (
        <div className="muted" style={{ fontSize: 12 }}>Cookies set (names only): {r.cookies.join(", ")}</div>
      )}
      {r.tls && (
        <div className="muted" style={{ fontSize: 12 }}>
          TLS: {[r.tls.version, r.tls.cipher, r.tls.alpn && `ALPN ${r.tls.alpn}`].filter(Boolean).join(" · ")}
          {r.tls.chain_sha256 && !chain && (
            <> · <button className="ghost sm" onClick={() => load("chain")}>certificate chain ({r.tls.chain_len})</button></>
          )}
        </div>
      )}
      {chain && <pre className="mono" style={pre}>{chain}</pre>}
      {r.body_sha256 && !body && (
        <button className="ghost sm" onClick={() => load("body")}>Show body ({fmtSize(r.body_size)})</button>
      )}
      {!r.body_sha256 && r.body_size > 0 && (
        <div className="muted" style={{ fontSize: 12 }}>The body ({fmtSize(r.body_size)}) was read but could not be stored.</div>
      )}
      {body && (isText(body)
        ? <pre className="mono" style={pre}>{new TextDecoder().decode(body)}</pre>
        : <div className="muted" style={{ fontSize: 12 }}>
            Binary, {fmtSize(body.length)}.{" "}
            <a href={`/api/v1/services/${serviceID}/responses/${r.id}/body`}>Download</a>
          </div>)}
      {err && <div className="muted">{err}</div>}
      {r.ruleset && (
        <div className="muted" style={{ fontSize: 11 }}>
          sha256 {r.body_sha256 ?? "—"} · judged at scan time by rules {r.ruleset}
        </div>
      )}
    </div>
  );
}

function isText(b: Uint8Array): boolean {
  const n = Math.min(b.length, 4096);
  let odd = 0;
  for (let i = 0; i < n; i++) {
    const c = b[i];
    if (c === 0) return false;
    if (c < 9 || (c > 13 && c < 32)) odd++;
  }
  return odd < n / 50;
}

function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function fmtRange(a: string, b: string): string {
  const da = new Date(a).toLocaleString(), db = new Date(b).toLocaleString();
  return da === db ? da : `${da} – ${db}`;
}
