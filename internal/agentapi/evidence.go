package agentapi

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/cobbbex/pinkglasses/internal/evidence"
)

// Evidence blobs — response bodies and certificate chains a web stage kept —
// come through the gateway, not to a presigned object-store URL. A presigned
// URL names the store as the control plane sees it (minio:9000), which a VPS
// worker cannot reach (TODO 32.22); the gateway is reachable by definition,
// since it is what every worker connects to. Blobs are content-addressed, so
// a worker first asks which of its hashes are missing and sends only those:
// the same default page on a thousand hosts crosses the wire, and is stored,
// once. See wiki/Evidence-and-Rematching.md.

// maxMissingAsk bounds one question; a worker asks per site, a dozen at most.
const maxMissingAsk = 256

// evidenceMissing answers which of the named blobs the store does not have.
func (g *Gateway) evidenceMissing(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := g.authWorker(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var in struct {
		SHA256 []string `json:"sha256"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil || len(in.SHA256) > maxMissingAsk {
		http.Error(w, "a list of at most 256 sha256 values is required", http.StatusBadRequest)
		return
	}
	var valid []string
	for _, s := range in.SHA256 {
		if evidence.ValidSHA(s) {
			valid = append(valid, s)
		}
	}
	missing, err := g.st.MissingEvidenceBlobs(r.Context(), valid)
	if err != nil {
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string][]string{"missing": missing})
}

// evidenceBlob stores one gzip blob under its sha256, after checking that it
// inflates to no more than a body is allowed to be and hashes to its name.
func (g *Gateway) evidenceBlob(w http.ResponseWriter, r *http.Request) {
	workerID, _, ok := g.authWorker(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	sha := chi.URLParam(r, "sha")
	gz, err := io.ReadAll(http.MaxBytesReader(w, r.Body, evidence.MaxCompressed))
	if err != nil {
		http.Error(w, "blob too large", http.StatusRequestEntityTooLarge)
		return
	}
	data, err := evidence.Verify(sha, gz)
	if err != nil {
		slog.Warn("evidence blob refused", "worker", workerID, "sha256", sha, "err", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if g.obj == nil {
		http.Error(w, "no object store configured", http.StatusServiceUnavailable)
		return
	}
	if err := g.obj.Put(r.Context(), evidence.Key(sha), bytes.NewReader(gz), int64(len(gz)), "application/gzip"); err != nil {
		slog.Error("evidence blob not stored", "sha256", sha, "err", err)
		http.Error(w, "object store unavailable", http.StatusBadGateway)
		return
	}
	// The row after the object: a row is the promise that the object is
	// there, and a crash between the two leaves an object nobody points at
	// (collected later) rather than a row pointing at nothing.
	if err := g.st.RecordEvidenceBlob(r.Context(), sha, len(data), len(gz)); err != nil {
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
