package rematch

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"

	"github.com/cobbbex/pinkglasses/internal/fingerprint"
)

// Detection is one technology a site's stored responses name.
type Detection struct {
	Name       string
	Version    string
	Confidence int
	// By says which detector named it: "fingerprint" (the product rules),
	// "headers" (header and cookie-name hints) or "wappalyzer".
	By string
}

// Fingerprinter is the page fingerprint: wappalyzergo's, the library httpx's
// -tech-detect is built on, here run over stored responses. An interface so
// tests can stand in for it.
type Fingerprinter interface {
	Fingerprint(headers map[string][]string, body []byte) map[string]struct{}
}

var (
	wapOnce sync.Once
	wap     *wappalyzer.Wappalyze
	wapErr  error
)

// Wappalyzer is the shared page fingerprint, built once: compiling its few
// thousand patterns takes a moment and the result is read-only.
func Wappalyzer() (Fingerprinter, error) {
	wapOnce.Do(func() { wap, wapErr = wappalyzer.New() })
	if wapErr != nil {
		return nil, wapErr
	}
	return wap, nil
}

// judgeRevision changes when Judge itself changes how it combines the
// detectors: a change here is a change of rules as much as one in them.
const judgeRevision = "1"

var ruleset = sync.OnceValue(func() string {
	h := sha256.New()
	h.Write([]byte("judge:" + judgeRevision + "\x00"))
	h.Write([]byte("fingerprint:" + fingerprint.RulesVersion() + "\x00"))
	h.Write([]byte(wappalyzer.GetRawFingerprints()))
	return hex.EncodeToString(h.Sum(nil))[:12]
})

// Ruleset names every rule Judge applies: the product rules and hints (by a
// hash of their source) and wappalyzer's fingerprints (by a hash of the data,
// so a dependency bump that brings new fingerprints counts, and one that
// does not, does not). A stored site last judged under another ruleset is
// judged again.
func Ruleset() string { return ruleset() }

// Judge names what a site's responses show, as the scan itself would have
// with today's rules: the product rules over all responses together, the
// header and cookie hints over each, and the page fingerprint over each.
// Names are unique, case-insensitively; a versioned sighting upgrades an
// unversioned one, and the highest confidence stands.
func Judge(rs []fingerprint.Response, fp Fingerprinter) []Detection {
	var out []Detection
	index := map[string]int{}
	add := func(d Detection) {
		if d.Name == "" {
			return
		}
		k := strings.ToLower(d.Name)
		if i, ok := index[k]; ok {
			o := &out[i]
			if o.Version == "" && d.Version != "" {
				o.Version = d.Version
			}
			o.Confidence = max(o.Confidence, d.Confidence)
			return
		}
		index[k] = len(out)
		out = append(out, d)
	}

	// The product rules first: they are the most specific, and the same
	// expansion as the worker's (internal/scanner/stage_products.go) — the
	// product, its release as a name of its own, each feature as one.
	for _, m := range fingerprint.MatchAll(rs) {
		add(Detection{m.Product, m.Version, m.Confidence, "fingerprint"})
		if m.Release != "" {
			add(Detection{m.Release, m.Version, m.Confidence, "fingerprint"})
		}
		for _, f := range m.Features {
			add(Detection{m.Product + " " + f, "", m.Confidence, "fingerprint"})
		}
	}
	for _, r := range rs {
		for _, h := range fingerprint.MergeHints(fingerprint.HeaderHints(r.Headers.Get), fingerprint.CookieHints(r.Cookies)) {
			add(Detection{h.Name, h.Version, h.Confidence, "headers"})
		}
	}
	if fp != nil {
		for _, r := range rs {
			// Only pages: a favicon or a robots.txt fed to the page
			// fingerprint names nothing true and costs a parse.
			if !looksLikePage(r) {
				continue
			}
			// wappalyzer reads cookies from Set-Cookie, which is never kept;
			// the names are, so it gets them back without values.
			hdr := map[string][]string(r.Headers.Clone())
			if hdr == nil {
				hdr = map[string][]string{}
			}
			for _, c := range r.Cookies {
				hdr["Set-Cookie"] = append(hdr["Set-Cookie"], c+"=")
			}
			for name := range fp.Fingerprint(hdr, []byte(r.Body)) {
				// "Nginx:1.25.3", as httpx reports it.
				n, v := name, ""
				if i := strings.LastIndex(name, ":"); i > 0 {
					n, v = name[:i], name[i+1:]
				}
				add(Detection{n, v, 90, "wappalyzer"})
			}
		}
	}
	return out
}

func looksLikePage(r fingerprint.Response) bool {
	switch r.Path {
	case "/favicon.ico", "/robots.txt", "/.well-known/security.txt":
		return false
	}
	ct := strings.ToLower(r.Headers.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "html") || strings.Contains(ct, "xml") ||
		strings.Contains(ct, "json") || strings.Contains(ct, "javascript") || strings.Contains(ct, "text/plain")
}
