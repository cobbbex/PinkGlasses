package scanner

import (
	"context"
	"encoding/pem"
	"log/slog"
	"time"

	"github.com/cobbbex/pinkglasses/internal/evidence"
	"github.com/cobbbex/pinkglasses/internal/fingerprint"
	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

// evidenceObservations reports every response a fetch read as kept evidence
// (scanproto.ObsEvidence) and sends their bodies, and the front page's
// certificate chain, to the control plane by hash. Only what the store is
// missing is sent: a default page shared by many hosts travels once.
//
// A body that could not be stored is reported without its hash rather than
// not at all — the headers alone still judge most header rules again — and
// a failure here never fails the stage: the stage's own findings are the
// task's result, evidence is extra.
func (s *Scanner) evidenceObservations(ctx context.Context, ip string, port int, host string, res fingerprint.Result) []scanproto.Observation {
	blobs := map[string][]byte{}
	bodySHA := make([]string, len(res.Responses))
	for i, r := range res.Responses {
		if r.Body == "" {
			continue
		}
		sha, gz := evidence.Compress([]byte(r.Body))
		bodySHA[i] = sha
		blobs[sha] = gz
	}
	var chainSHA string
	if res.TLS != nil && len(res.TLS.Chain) > 0 {
		var pemChain []byte
		for _, der := range res.TLS.Chain {
			pemChain = append(pemChain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		sha, gz := evidence.Compress(pemChain)
		chainSHA = sha
		blobs[sha] = gz
	}
	stored := s.storeBlobs(ctx, blobs)

	ruleset := fingerprint.RulesVersion()
	var obs []scanproto.Observation
	for i, r := range res.Responses {
		e := scanproto.HTTPEvidence{
			Path:        r.Path,
			Status:      r.Status,
			Headers:     r.Headers, // Set-Cookie already removed by the fetch
			Cookies:     r.Cookies,
			Title:       r.Title,
			CertSubject: r.CertSubject,
			BodySize:    len(r.Body),
			Truncated:   r.Truncated,
			Ruleset:     ruleset,
		}
		if stored[bodySHA[i]] {
			e.BodySHA256 = bodySHA[i]
		}
		if i == 0 && res.TLS != nil {
			e.TLS = &scanproto.TLSEvidence{Version: res.TLS.Version, Cipher: res.TLS.Cipher,
				ALPN: res.TLS.ALPN, ChainLen: len(res.TLS.Chain)}
			if stored[chainSHA] {
				e.TLS.ChainSHA256 = chainSHA
			}
		}
		obs = append(obs, scanproto.Observation{
			Type: scanproto.ObsEvidence, IP: ip, Port: port, Host: host, Evidence: &e,
		})
	}
	return obs
}

// storeBlobs sends the blobs the control plane does not have and returns
// the hashes it now has, whether sent now or before.
func (s *Scanner) storeBlobs(ctx context.Context, blobs map[string][]byte) map[string]bool {
	have := map[string]bool{}
	if s.Evidence == nil || len(blobs) == 0 {
		return have
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	shas := make([]string, 0, len(blobs))
	for sha := range blobs {
		shas = append(shas, sha)
	}
	missing, err := s.Evidence.Missing(ctx, shas)
	if err != nil {
		slog.Warn("evidence: could not ask which bodies are missing; keeping headers only", "err", err)
		return have
	}
	for _, sha := range shas {
		have[sha] = true
	}
	for _, sha := range missing {
		if err := s.Evidence.Put(ctx, sha, blobs[sha]); err != nil {
			slog.Warn("evidence: body not stored", "sha256", sha, "bytes", len(blobs[sha]), "err", err)
			delete(have, sha)
		}
	}
	return have
}
