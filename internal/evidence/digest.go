package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

// volatile headers change on every request while saying nothing new about
// the site: the time, a request or trace id, a cache's hit counter, a CSP
// nonce. Their presence still counts (CF-Ray says Cloudflare whatever its
// value), so the digest keeps their names and drops their values.
var volatile = map[string]bool{
	"Date": true, "Expires": true, "Age": true, "Last-Modified": true, "Etag": true,
	"Cf-Ray": true, "X-Amz-Cf-Id": true, "X-Amz-Cf-Pop": true, "X-Amz-Request-Id": true,
	"X-Amz-Id-2": true, "X-Request-Id": true, "X-Correlation-Id": true, "X-Trace-Id": true,
	"Traceparent": true, "Request-Id": true, "X-Varnish": true, "X-Cache": true,
	"X-Cache-Hits": true, "X-Served-By": true, "X-Timer": true, "X-Runtime": true,
	"Server-Timing": true, "Report-To": true, "Nel": true, "X-Wix-Request-Id": true,
	"X-Github-Request-Id": true, "X-Sucuri-Id": true, "Content-Security-Policy": true,
	"Content-Security-Policy-Report-Only": true, "X-Azure-Ref": true, "X-Ms-Request-Id": true,
	"X-B3-Traceid": true, "X-B3-Spanid": true, "X-Iinfo": true, "Content-Length": true,
}

// Digest names a response by what it says rather than when it was said: two
// scans that got the same page, the same status and the same headers (less
// the volatile ones, and the query of a redirect, where a state or session
// parameter changes every time) share one stored record whose last_seen
// moves on. A response that differs gets a record of its own, which is what
// makes the store a history.
func Digest(e scanproto.HTTPEvidence) string {
	h := sha256.New()
	w := func(s string) { h.Write([]byte(s)); h.Write([]byte{0}) }
	w(e.Path)
	w(strconv.Itoa(e.Status))
	names := make([]string, 0, len(e.Headers))
	for k := range e.Headers {
		names = append(names, http.CanonicalHeaderKey(k))
	}
	sort.Strings(names)
	for _, k := range names {
		w(k)
		if volatile[k] {
			continue
		}
		vals := e.Headers[k]
		if vals == nil {
			vals = e.Headers[strings.ToLower(k)]
		}
		for _, v := range vals {
			if k == "Location" {
				if i := strings.IndexAny(v, "?#"); i >= 0 {
					v = v[:i]
				}
			}
			w(v)
		}
	}
	cookies := append([]string(nil), e.Cookies...)
	sort.Strings(cookies)
	w(strings.Join(cookies, ","))
	w(e.Title)
	w(e.CertSubject)
	w(e.BodySHA256)
	w(strconv.Itoa(e.BodySize))
	if e.Truncated {
		w("truncated")
	}
	if e.TLS != nil {
		w(e.TLS.Version + "|" + e.TLS.Cipher + "|" + e.TLS.ALPN + "|" + e.TLS.ChainSHA256)
	}
	return hex.EncodeToString(h.Sum(nil))
}
