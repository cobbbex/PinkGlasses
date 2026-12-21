package fingerprint

import "strings"

// Response headers name the software behind a site more often than the page
// does. WordPress core sends X-Redirect-By on every redirect it issues and a
// Link to its REST API on every page; Drupal, Shopify, ASP.NET, Magento and
// the rest each leave a header of their own. The page fingerprint (httpx's
// wappalyzer) misses these whenever it gets a redirect, an error page or a
// front page that is not the application — which is exactly when a site was
// seen to carry "X-Redirect-By: WordPress" and no WordPress tag.
//
// Server's first product is left to the stages that already parse it into
// the service's product; the rule below reads only the modules after it.
//
// These rules lived in the worker (internal/scanner/headertech.go) until the
// control plane needed them too: they are pure functions of a stored
// response, so internal/rematch runs them again over kept evidence whenever
// they change (wiki/Evidence-and-Rematching.md).

// Hint is one technology a header or cookie name points to.
type Hint struct {
	Name, Version string
	Confidence    int
}

// HeaderRules maps a header to what its presence, or its value, says.
// Each rule may return no hint (value did not match) or several (a plugin
// header names the platform and the plugin).
var HeaderRules = []struct {
	Header string
	Hints  func(value string) []Hint
}{
	// WordPress core sets it on redirects; the value names what asked for
	// the redirect — "WordPress" itself or a plugin such as "Yoast SEO".
	{"X-Redirect-By", func(v string) []Hint {
		hs := []Hint{{"WordPress", "", 85}}
		if !strings.EqualFold(v, "WordPress") && v != "" {
			hs = append(hs, Hint{v, "", 70})
		}
		return hs
	}},
	{"Link", func(v string) []Hint {
		if strings.Contains(v, "api.w.org") || strings.Contains(v, "/wp-json/") {
			return []Hint{{"WordPress", "", 85}}
		}
		return nil
	}},
	{"X-Pingback", func(v string) []Hint {
		if strings.Contains(v, "xmlrpc.php") {
			return []Hint{{"WordPress", "", 80}}
		}
		return nil
	}},
	// "Drupal 10 (https://www.drupal.org)", "WordPress 6.4.2",
	// "Joomla! - Open Source Content Management".
	{"X-Generator", func(v string) []Hint {
		name, version := generatorNameVersion(v)
		if name == "" {
			return nil
		}
		return []Hint{{name, version, 85}}
	}},
	{"X-Drupal-Cache", constant("Drupal", 80)},
	{"X-Drupal-Dynamic-Cache", constant("Drupal", 80)},
	// "PHP/8.1.2", "ASP.NET", "Express", "Next.js"; sometimes several,
	// comma-separated.
	{"X-Powered-By", func(v string) []Hint {
		var hs []Hint
		for _, part := range strings.Split(v, ",") {
			name, version := SplitProductVersion(strings.TrimSpace(part))
			if name == "" {
				continue
			}
			if strings.EqualFold(name, "PleskLin") || strings.EqualFold(name, "PleskWin") {
				name = "Plesk"
			}
			hs = append(hs, Hint{name, version, 75})
		}
		return hs
	}},
	// "Apache/2.4.41 (Ubuntu) PHP/7.4.3 OpenSSL/1.1.1f": Apache with
	// mod_php announces PHP here and nowhere else, and the product parse
	// stops at the first token.
	{"Server", serverModules},
	{"X-AspNet-Version", func(v string) []Hint { return []Hint{{"ASP.NET", v, 85}} }},
	{"X-AspNetMvc-Version", func(v string) []Hint { return []Hint{{"ASP.NET MVC", v, 85}} }},
	{"X-Shopify-Stage", constant("Shopify", 85)},
	{"X-ShopId", constant("Shopify", 80)},
	{"X-Magento-Tags", constant("Magento", 85)},
	{"X-Magento-Cache-Debug", constant("Magento", 85)},
	{"X-Wix-Request-Id", constant("Wix", 85)},
	{"X-Varnish", constant("Varnish", 80)},
	{"X-Litespeed-Cache", constant("LiteSpeed Cache", 80)},
	{"X-Nextjs-Cache", constant("Next.js", 80)},
	{"X-Vercel-Id", constant("Vercel", 80)},
	{"X-Github-Request-Id", constant("GitHub Pages", 80)},
	{"X-Amz-Cf-Id", constant("Amazon CloudFront", 80)},
	{"CF-Ray", constant("Cloudflare", 80)},
	{"X-Sucuri-ID", constant("Sucuri", 80)},
	{"X-Akamai-Transformed", constant("Akamai", 80)},
}

// cookieRules: a cookie name a language or framework sets by default.
// Only names are ever recorded (cookies.go), so this reads nothing private.
// XSRF-TOKEN on its own is left out — Angular, Axios and Laravel all use it —
// and is only read beside a *_session cookie, below.
var cookieRules = []struct {
	Name  string
	Hints []Hint
}{
	{"PHPSESSID", []Hint{{"PHP", "", 75}}},
	{"laravel_session", []Hint{{"Laravel", "", 90}, {"PHP", "", 80}}},
	{"ci_session", []Hint{{"CodeIgniter", "", 85}, {"PHP", "", 80}}},
	// symfony 1.x named its session after itself; sf_redirect is the
	// web profiler's, set only by a Symfony app.
	{"symfony", []Hint{{"Symfony", "", 80}, {"PHP", "", 75}}},
	{"sf_redirect", []Hint{{"Symfony", "", 85}, {"PHP", "", 75}}},
}

// CookieHints names what a response's cookie names say. A Laravel app
// that renamed its session (to "<app>_session", as config/session.php
// derives it from APP_NAME) still sets XSRF-TOKEN beside it, and the pair is
// Laravel's signature.
func CookieHints(names []string) []Hint {
	var out []Hint
	session, xsrf := false, false
	for _, n := range names {
		for _, rule := range cookieRules {
			if strings.EqualFold(n, rule.Name) {
				out = append(out, rule.Hints...)
			}
		}
		lower := strings.ToLower(n)
		if strings.HasSuffix(lower, "_session") && lower != "ci_session" {
			session = true
		}
		if lower == "xsrf-token" {
			xsrf = true
		}
	}
	if session && xsrf {
		out = append(out, Hint{"Laravel", "", 75}, Hint{"PHP", "", 70})
	}
	return MergeHints(out)
}

// MergeHints makes hints unique by name: the first to name a technology
// keeps its place and confidence, and a later versioned hint upgrades a
// versionless one.
func MergeHints(sets ...[]Hint) []Hint {
	var out []Hint
	index := map[string]int{}
	for _, set := range sets {
		for _, h := range set {
			key := strings.ToLower(h.Name)
			if i, seen := index[key]; seen {
				if out[i].Version == "" && h.Version != "" {
					out[i].Version = h.Version
				}
				continue
			}
			index[key] = len(out)
			out = append(out, h)
		}
	}
	return out
}

// serverModules names every product/version token in a Server value after
// the first. Parenthesised comments ("(Ubuntu)", "(Win64)") are skipped.
func serverModules(v string) []Hint {
	var out []Hint
	for i, tok := range strings.Fields(v) {
		if i == 0 || strings.HasPrefix(tok, "(") || !strings.Contains(tok, "/") {
			continue
		}
		name, version := SplitProductVersion(tok)
		if name == "" {
			continue
		}
		confidence := 70
		if strings.EqualFold(name, "PHP") {
			name, confidence = "PHP", 85
		}
		out = append(out, Hint{name, version, confidence})
	}
	return out
}

func constant(name string, confidence int) func(string) []Hint {
	return func(string) []Hint { return []Hint{{name, "", confidence}} }
}

// generatorNameVersion reads an X-Generator value: the parenthesised URL and
// any " - tagline" go, then a trailing version token splits off the name.
func generatorNameVersion(v string) (name, version string) {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, "("); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if i := strings.Index(v, " - "); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if v == "" {
		return "", ""
	}
	fields := strings.Fields(v)
	last := fields[len(fields)-1]
	if len(fields) > 1 && last[0] >= '0' && last[0] <= '9' {
		return strings.Join(fields[:len(fields)-1], " "), last
	}
	return v, ""
}

// HeaderHints applies the rules to a response, through `get`, which
// returns a header's value or "" — so a net/http header and an httpx JSON
// row can both be read. Hints are unique by name; the first rule to name a
// technology wins, and a later versioned hint upgrades a versionless one.
func HeaderHints(get func(header string) string) []Hint {
	var sets [][]Hint
	for _, rule := range HeaderRules {
		if v := get(rule.Header); v != "" {
			sets = append(sets, rule.Hints(v))
		}
	}
	return MergeHints(sets...)
}

// techObservations turns hints into observations for a service, leaving out

// SplitProductVersion splits "Apache/2.4.41 (Ubuntu)" into "Apache" and
// "2.4.41". A value with no slash is all product.
func SplitProductVersion(s string) (string, string) {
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
