package fingerprint

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Fetcher asks one site for its front page and then for the follow-up paths
// Probes names, one request at a time. The client must not follow
// redirects: a redirect's Location is itself a signal, and following it
// could take the request to a host nobody authorized.
type Fetcher struct {
	Client    *http.Client
	UserAgent string
	Delay     time.Duration // between requests to the same site
	Timeout   time.Duration // per request; 8s when zero
	// Baseline paths are asked for on every site once the follow-ups are
	// done, whatever the site resembles, unless a round already fetched
	// them. Their answers are read by the rules like any other, but they are
	// there mostly to be kept: a rule written next year can only be run over
	// old scans if the page it reads was fetched (BaselinePaths).
	Baseline []string
}

// BaselinePaths are the pages worth keeping from every web service. The
// favicon (its bytes, so any hash can be computed later), robots.txt (paths
// that name the application), a page that does not exist (error pages name
// the server, the container and the framework: Tomcat, Jetty, IIS, Spring)
// and security.txt. The not-found page is the Java rules' own probe, so a
// site that earns it as a follow-up is not asked twice.
var BaselinePaths = []string{"/favicon.ico", "/robots.txt", javaNotFound, "/.well-known/security.txt"}

// Result is what a fetch found, with every response it read, root first.
type Result struct {
	Matches   []Match
	Responses []Response
	// TLS is the front page's handshake, nil over plain HTTP.
	TLS *TLSInfo
}

// TLSInfo is what a handshake showed, kept as evidence: the certificate chain
// as the server sent it (DER, leaf first) and what was negotiated.
type TLSInfo struct {
	Version string
	Cipher  string
	ALPN    string
	Chain   [][]byte
}

// Run fetches base ("https://host:port") and up to MaxProbes follow-ups, and
// returns the merged matches that reached Reported.
func (f Fetcher) Run(ctx context.Context, base string) (Result, error) {
	base = strings.TrimRight(base, "/")
	root, state, err := f.fetch(ctx, base, "/")
	if err != nil {
		return Result{}, err
	}
	res := Result{Responses: []Response{root}}
	if state != nil {
		res.TLS = tlsInfo(state)
	}
	sets := [][]Match{Detect(root)}
	done := map[string]bool{"/": true}
	// Probes come in rounds: what one round's pages resemble can earn the
	// next its own paths — a JSESSIONID earns the shared not-found page,
	// Spring Boot's error there earns /actuator. All rounds together stay
	// within MaxProbes.
	asked := 0
	next := Probes(SameSitePath(base, root), sets[0], done)
	for len(next) > 0 && asked < MaxProbes && ctx.Err() == nil {
		for _, path := range next {
			if ctx.Err() != nil || asked >= MaxProbes {
				break
			}
			done[path] = true
			asked++
			if f.Delay > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(f.Delay):
				}
			}
			r, err := f.get(ctx, base, path)
			if err != nil {
				continue
			}
			res.Responses = append(res.Responses, r)
			sets = append(sets, Detect(r))
		}
		next = Probes("", Merge(sets...), done)
	}
	for _, path := range f.Baseline {
		if ctx.Err() != nil || done[path] {
			continue
		}
		done[path] = true
		if f.Delay > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(f.Delay):
			}
		}
		if r, err := f.get(ctx, base, path); err == nil {
			res.Responses = append(res.Responses, r)
		}
	}
	res.Matches = MatchAll(res.Responses)
	return res, nil
}

const maxBody = 512 * 1024

// MaxBody is the most of one body a fetch keeps, and so the most of one
// body stored as evidence.
const MaxBody = maxBody

func (f Fetcher) get(ctx context.Context, base, path string) (Response, error) {
	r, _, err := f.fetch(ctx, base, path)
	return r, err
}

// fetch is get with the TLS state of the connection, for the front page.
func (f Fetcher) fetch(ctx context.Context, base, path string) (Response, *tls.ConnectionState, error) {
	timeout := f.Timeout
	if timeout == 0 {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return Response{}, nil, err
	}
	if f.UserAgent != "" {
		req.Header.Set("User-Agent", f.UserAgent)
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return Response{}, nil, err
	}
	defer resp.Body.Close()
	// One byte past the cap tells a body of exactly maxBody from a longer one.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	truncated := len(body) > maxBody
	if truncated {
		body = body[:maxBody]
	}
	r := Response{
		Path:      path,
		Status:    resp.StatusCode,
		Headers:   resp.Header.Clone(),
		Body:      string(body),
		Title:     Title(string(body)),
		Truncated: truncated,
	}
	for _, c := range resp.Cookies() {
		if c.Name != "" {
			r.Cookies = append(r.Cookies, c.Name)
		}
	}
	// The cookies are kept by name above; their values are sessions.
	r.Headers.Del("Set-Cookie")
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		r.CertSubject = resp.TLS.PeerCertificates[0].Subject.String()
	}
	return r, resp.TLS, nil
}

func tlsInfo(st *tls.ConnectionState) *TLSInfo {
	t := &TLSInfo{
		Version: tls.VersionName(st.Version),
		Cipher:  tls.CipherSuiteName(st.CipherSuite),
		ALPN:    st.NegotiatedProtocol,
	}
	for _, c := range st.PeerCertificates {
		t.Chain = append(t.Chain, c.Raw)
	}
	return t
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// Title is the page's <title>, whitespace collapsed.
func Title(body string) string {
	m := titleRe.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return strings.Join(strings.Fields(m[1]), " ")
}
