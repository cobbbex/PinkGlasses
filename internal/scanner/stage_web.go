package scanner

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func webClient() *http.Client { return proxiedClient("") }

// proxiedClient is webClient routed through a proxy, for the pure-Go probes
// that run when a tool is missing or disabled. They must leave by the same
// address as the tools, or a proxied scan would still leak the worker's own IP
// from whichever stage happened to fall back.
func proxiedClient(px string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: proxyTransport(&http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // we inspect, not trust
			DisableKeepAlives: true,
		}, px),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// serviceProbe: httpx when present, else stdlib HTTP + TLS capture
// (wiki/Worker-Pipeline.md §3 / §2 web versions).
func (s *Scanner) serviceProbe(ctx context.Context, job scanproto.Job) ([]scanproto.Observation, error) {
	ip, port := targetIPPort(job)
	host := targetHost(job)
	if ip == "" {
		return nil, nil
	}
	var obs []scanproto.Observation
	pr := jobParams(job)
	px := proxyFor(job, pr)
	logProxy("service_probe", "built-in prober", px)
	client := proxiedClient(px)

	for _, scheme := range schemesFor(port) {
		url := scheme + "://" + ip + portSuffix(scheme, port)
		req, _ := http.NewRequestWithContext(withTimeout(ctx, 10*time.Second), http.MethodGet, url, nil)
		req.Header.Set("User-Agent", userAgent(pr))
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()

		headers := map[string]string{}
		for k := range resp.Header {
			// Set-Cookie carries session tokens. The names are the fingerprint
			// and are recorded separately; the values must not be stored, so
			// the header is dropped rather than kept verbatim.
			if http.CanonicalHeaderKey(k) == "Set-Cookie" {
				continue
			}
			headers[k] = resp.Header.Get(k)
		}
		obs = append(obs, scanproto.Observation{
			Type: scanproto.ObsHTTP, IP: ip, Port: port, Host: host,
			Status: resp.StatusCode, Title: extractTitle(body), Headers: headers,
			Favicon: "", Product: resp.Header.Get("Server"),
			Cookies: cookieNamesFromResponse(resp),
		})
		// What the headers say about the software behind the site, recorded
		// here as well as by tech_detect: this stage always runs, sees the
		// raw response, and a redirect or error page is where the page
		// fingerprint has nothing to go on.
		hints := mergeHints(techFromHeaders(resp.Header.Get), techFromCookies(cookieNamesFromResponse(resp)))
		obs = append(obs, techObservations(ip, port, host, hints, nil)...)
		// TLS certificate capture on https.
		if scheme == "https" && resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			c := resp.TLS.PeerCertificates[0]
			sum := sha256.Sum256(c.Raw)
			na := c.NotAfter
			obs = append(obs, scanproto.Observation{
				Type: scanproto.ObsTLS, IP: ip, Port: port, Host: host,
				CertSHA256: hex.EncodeToString(sum[:]),
				SubjectCN:  c.Subject.CommonName,
				Issuer:     c.Issuer.CommonName,
				SANs:       c.DNSNames,
				NotAfter:   &na,
			})
		}
		break // first responsive scheme wins
	}
	for _, o := range obs {
		switch o.Type {
		case scanproto.ObsHTTP:
			slog.Info("web service", "ip", ip, "port", port,
				"status", o.Status, "title", o.Title, "server", o.Product)
		case scanproto.ObsTLS:
			slog.Info("tls certificate", "ip", ip, "port", port,
				"subject", o.SubjectCN, "issuer", o.Issuer,
				"sans", len(o.SANs), "not_after", o.NotAfter)
		}
	}
	if len(obs) == 0 {
		slog.Info("service probe", "ip", ip, "port", port, "result", "no HTTP response")
	}
	return obs, nil
}

// techDetect probes a URL with httpx using the Tools.md flag set and records
// status, title, content-length, redirect chain and detected technologies.
func (s *Scanner) techDetect(ctx context.Context, job scanproto.Job) ([]scanproto.Observation, error) {
	url := targetURL(job)
	if url == "" {
		return nil, nil
	}
	ip, port := targetIPPort(job)
	host := targetHost(job)
	var obs []scanproto.Observation

	pr := jobParams(job)
	hxNamed := map[string]bool{}
	if have("httpx") && pr.enabled("httpx") {
		// Tools.md: httpx -title -sc -cl -location -fr -silent -delay 1s
		hxArgs := []string{
			"-silent", "-json", "-title", "-sc", "-cl", "-location",
			"-tech-detect",
			"-delay", pr.intStr("httpx_delay_s", "1") + "s",
			"-timeout", pr.intStr("httpx_timeout_s", "10"),
			"-threads", pr.intStr("httpx_threads", "50"),
			"-retries", pr.intStr("httpx_retries", "1"),
			// The response headers are what carry Set-Cookie; without this httpx
			// reports only the fields it has parsed itself.
			"-irh",
			// httpx randomises the User-Agent by default, which would override
			// the one configured for this scan.
			"-random-agent=false",
			"-H", "User-Agent: " + userAgent(pr),
		}
		if px := proxyFor(job, pr); proxyUsableBy("httpx", px) {
			logProxy("tech_detect", "httpx", px)
			hxArgs = append(hxArgs, "-proxy", px)
		}
		if pr.boolVal("httpx_follow_redirects", true) {
			hxArgs = append(hxArgs, "-fr")
		}
		hxArgs = append(hxArgs, "-u", url)
		rows, runErr := runJSONLChecked(ctx, 3*time.Minute, "httpx", hxArgs...)
		// httpx killed by the OOM killer, or never started because the box
		// was out of processes, printed nothing. Falling through to the
		// header-only probe below would record a thin result as done and the
		// service would never get its fingerprint; fail so it is retried.
		var killed *ToolKilled
		var notStarted *ToolNotStarted
		if (errors.As(runErr, &killed) || errors.As(runErr, &notStarted)) && len(rows) == 0 {
			return nil, runErr
		}
		for _, r := range rows {
			hxProduct, hxVersion := splitProductVersion(str(r, "webserver"))
			obs = append(obs, scanproto.Observation{
				Type: scanproto.ObsHTTP, IP: ip, Port: port, Host: host,
				Status: num(r, "status_code"),
				Title:  str(r, "title"),
				// Only headers that actually carry a value: an empty one is not a
				// fact about the service, and it would overwrite what a stage
				// with a fuller view of the response already recorded.
				// Canonical header casing, matching what the service probe
				// records — otherwise the two stages contribute "Server" and
				// "server" and the merged document carries both.
				Headers: nonEmpty(map[string]string{
					"Server":         str(r, "webserver"),
					"Content-Length": str(r, "content_length"),
					"Location":       str(r, "location"),
				}),
				Favicon: str(r, "favicon"),
				Cookies: cookieNamesFromHeader(headerField(r, "set_cookie")),
				// Parsed, not the raw header: product must hold a product name.
				// Storing "Apache/2.4.7 (Ubuntu)" here left the version beside
				// it duplicated in the UI, and made the field useless to search.
				// The header itself is still recorded, under Headers.
				Product: hxProduct,
				Version: hxVersion,
			})
			named := map[string]bool{}
			if techs, ok := r["tech"].([]any); ok {
				for _, t := range techs {
					name, _ := t.(string)
					if name == "" {
						continue
					}
					// httpx reports "Nginx:1.25.3" when it knows a version
					n, v := name, ""
					if i := strings.LastIndex(name, ":"); i > 0 {
						n, v = name[:i], name[i+1:]
					}
					named[strings.ToLower(n)] = true
					obs = append(obs, scanproto.Observation{
						Type: scanproto.ObsTech, IP: ip, Port: port, Host: host,
						TechName: n, TechVersion: v, TechConfidence: 90,
					})
				}
			}
			// Headers name what the page fingerprint missed — WordPress behind
			// a redirect, for one. -irh above is what puts them in the row.
			hints := mergeHints(techFromHeaders(httpxHeader(r)),
				techFromCookies(cookieNamesFromHeader(headerField(r, "set_cookie"))))
			obs = append(obs, techObservations(ip, port, host, hints, named)...)
			for n := range named {
				hxNamed[n] = true
			}
		}
		if len(obs) > 0 {
			return append(obs, productObservations(ctx, job, pr, url, hxNamed)...), nil
		}
	}

	// Fallback: stdlib probe, fingerprinting from response headers.
	client := proxiedClient(proxyFor(job, pr))
	req, _ := http.NewRequestWithContext(withTimeout(ctx, 8*time.Second), http.MethodGet, url, nil)
	req.Header.Set("User-Agent", userAgent(pr))
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()
	if server := resp.Header.Get("Server"); server != "" {
		name, version := splitProductVersion(server)
		obs = append(obs, scanproto.Observation{Type: scanproto.ObsTech, IP: ip, Port: port, Host: host,
			TechName: name, TechVersion: version, TechConfidence: 60})
	}
	hints := mergeHints(techFromHeaders(resp.Header.Get), techFromCookies(cookieNamesFromResponse(resp)))
	obs = append(obs, techObservations(ip, port, host, hints, nil)...)
	if names := cookieNamesFromResponse(resp); len(names) > 0 {
		obs = append(obs, scanproto.Observation{Type: scanproto.ObsHTTP, IP: ip, Port: port, Host: host,
			Status: resp.StatusCode, Cookies: names})
	}
	return append(obs, productObservations(ctx, job, pr, url, nil)...), nil
}

// screenshot captures a page with httpx and uploads the PNG to object storage.
//
// Previously this emitted an object key without ever uploading the file, so
// every screenshot reference in the UI pointed at nothing.
func (s *Scanner) screenshot(ctx context.Context, job scanproto.Job) ([]scanproto.Observation, error) {
	pr := jobParams(job)
	if !s.Detected[scanproto.CapBrowser] || !have("httpx") || !pr.enabled("httpx") {
		return nil, nil
	}
	url := targetURL(job)
	if url == "" {
		return nil, nil
	}
	ip, port := targetIPPort(job)
	host := targetHost(job)

	outDir, err := os.MkdirTemp("", "asm-shot-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(outDir)

	// Tools.md: httpx -sc -title -tech-detect -screenshot -timeout 200 -screenshot-timeout 200
	shotArgs := []string{
		"-silent", "-sc", "-title", "-tech-detect", "-screenshot",
		"-timeout", "200", "-screenshot-timeout", "200",
		"-random-agent=false", "-H", "User-Agent: " + userAgent(pr),
	}
	if px := proxyFor(job, pr); proxyUsableBy("httpx", px) {
		logProxy("screenshot", "httpx", px)
		shotArgs = append(shotArgs, "-proxy", px)
	}
	shotArgs = append(shotArgs, "-srd", outDir, "-u", url)
	_, _ = runLines(ctx, 5*time.Minute, "httpx", shotArgs...)

	png := findFirstFile(outDir, ".png")
	if png == "" {
		return nil, nil // nothing captured; not an error
	}
	data, err := os.ReadFile(png)
	if err != nil || len(data) == 0 {
		return nil, nil
	}

	key := "screenshots/" + job.RunID + "/" + sanitizeKey(url) + ".png"
	if s.Upload == nil {
		// stage-test mode: report what would be stored, without persisting.
		return []scanproto.Observation{{
			Type: scanproto.ObsScreenshot, IP: ip, Port: port, Host: host,
			ScreenshotKey: key + " (not uploaded: no store configured)",
		}}, nil
	}
	stored, err := s.Upload(ctx, key, data)
	if err != nil {
		return nil, err
	}
	return []scanproto.Observation{{
		Type: scanproto.ObsScreenshot, IP: ip, Port: port, Host: host, ScreenshotKey: stored,
	}}, nil
}

// findFirstFile returns the first file under dir with the given extension.
func findFirstFile(dir, ext string) string {
	var found string
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() || found != "" {
			return nil
		}
		if strings.EqualFold(filepath.Ext(p), ext) && info.Size() > 0 {
			found = p
		}
		return nil
	})
	return found
}

// sanitizeKey turns a URL into a safe object-storage key segment.
func sanitizeKey(u string) string {
	r := strings.NewReplacer("://", "_", "/", "_", ":", "_", "?", "_", "&", "_", "=", "_", " ", "_")
	k := r.Replace(u)
	if len(k) > 120 {
		k = k[:120]
	}
	return k
}

func extractTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(html(string(m[1])))
}

func html(s string) string {
	s = strings.ReplaceAll(s, "&amp;", "&")
	s = strings.ReplaceAll(s, "&lt;", "<")
	s = strings.ReplaceAll(s, "&gt;", ">")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// splitProductVersion parses a Server-style banner into a product and a
// version: "Apache/2.4.7 (Ubuntu)" -> ("Apache", "2.4.7").
//
// Only the version token is kept. The trailing build or distribution note is
// not a version, and carrying it makes version search ("version:2.4.7") miss.
func splitProductVersion(s string) (string, string) {
	s = strings.TrimSpace(s)
	i := strings.IndexByte(s, '/')
	if i <= 0 {
		return s, ""
	}
	product := strings.TrimSpace(s[:i])
	version := strings.TrimSpace(s[i+1:])
	if j := strings.IndexAny(version, " \t"); j > 0 {
		version = version[:j]
	}
	return product, strings.Trim(version, "()")
}

func schemesFor(port int) []string {
	switch port {
	case 443, 8443:
		return []string{"https"}
	case 80, 8080, 8000, 8888:
		return []string{"http"}
	default:
		return []string{"https", "http"}
	}
}

func portSuffix(scheme string, port int) string {
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return ""
	}
	return ":" + itoaSafe(port)
}

// targetHost is the virtual host a web job is for, "" for an address-only job.
// Stamped on every observation so ingest records what that name serves.
func targetHost(job scanproto.Job) string {
	if len(job.Targets) == 0 {
		return ""
	}
	return job.Targets[0].Host
}

func targetIPPort(job scanproto.Job) (string, int) {
	if len(job.Targets) == 0 {
		return "", 0
	}
	t := job.Targets[0]
	if t.IP != "" {
		return t.IP, t.Port
	}
	// Web stages are addressed by URL. Deriving the address from it keeps every
	// observation attributable to a service: an observation with no IP cannot be
	// stored against one, and ingest rejects the batch it arrives in.
	return ipPortFromURL(t.URL, t.Port)
}

// nonEmpty drops map entries with an empty value.
func nonEmpty(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

// ipPortFromURL pulls the host and port out of a service URL, falling back to
// the scheme's default port.
func ipPortFromURL(raw string, fallbackPort int) (string, int) {
	if raw == "" {
		return "", fallbackPort
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fallbackPort
	}
	host := u.Hostname() // strips the brackets around an IPv6 literal
	port := fallbackPort
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	} else if port == 0 {
		switch u.Scheme {
		case "https":
			port = 443
		case "http":
			port = 80
		}
	}
	return host, port
}

func itoaSafe(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
