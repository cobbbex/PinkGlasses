package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/cobbbex/pinkglasses/internal/evidence"
)

// Kept responses (wiki/Evidence-and-Rematching.md): what scans received from
// a service's sites, listed without bodies; a body, or a certificate chain,
// fetched one at a time. Like screenshots, bodies are relayed by the API
// rather than handed out as presigned URLs, and addressed by the response's
// id under its service, so no caller can name an arbitrary object.

// serviceResponses lists a service's kept responses, every virtual host and
// every version of each path, newest first per path.
func (s *Server) serviceResponses(w http.ResponseWriter, r *http.Request) {
	serviceID, err := uuid.Parse(chi.URLParam(r, "serviceID"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad service id")
		return
	}
	limit := 500
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v < limit {
		limit = v
	}
	list, err := s.st.ServiceResponses(r.Context(), serviceID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// serviceResponseBody relays one kept body, or with part=chain the front
// page's certificate chain (PEM). The bytes are what a site under scan sent,
// so they are served as an attachment of an opaque type: never rendered or
// run in this origin.
func (s *Server) serviceResponseBody(w http.ResponseWriter, r *http.Request) {
	serviceID, err1 := uuid.Parse(chi.URLParam(r, "serviceID"))
	respID, err2 := uuid.Parse(chi.URLParam(r, "responseID"))
	if err1 != nil || err2 != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	kept, err := s.st.StoredResponseByID(r.Context(), respID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && kept.ServiceID != serviceID) {
		writeErr(w, http.StatusNotFound, "no such response on this service")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var sha string
	switch chi.URLParam(r, "part") {
	case "body":
		if kept.BodySHA256 != nil {
			sha = *kept.BodySHA256
		}
	case "chain":
		var t struct {
			Chain string `json:"chain_sha256"`
		}
		_ = json.Unmarshal(kept.TLS, &t)
		sha = t.Chain
	default:
		writeErr(w, http.StatusNotFound, "part is body or chain")
		return
	}
	if !evidence.ValidSHA(sha) {
		writeErr(w, http.StatusNotFound, "this response kept no "+chi.URLParam(r, "part"))
		return
	}
	gz, err := s.obj.Get(r.Context(), evidence.Key(sha), evidence.MaxCompressed)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no longer in the object store")
		return
	}
	data, err := evidence.Decompress(gz, evidence.MaxBlob)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "stored blob is unreadable")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+sha[:16]+`.bin"`)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Header().Set("X-Body-Truncated", strconv.FormatBool(kept.Truncated))
	_, _ = w.Write(data)
}
