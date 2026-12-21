package scanner

import (
	"strings"

	"github.com/cobbbex/pinkglasses/internal/fingerprint"
	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

// The header and cookie rules live in internal/fingerprint (hints.go), where
// the control plane can run them again over stored responses. These names
// keep the worker's call sites as they were.

type techHint = fingerprint.Hint

var headerTechRules = fingerprint.HeaderRules

func techFromHeaders(get func(header string) string) []techHint { return fingerprint.HeaderHints(get) }
func techFromCookies(names []string) []techHint                 { return fingerprint.CookieHints(names) }
func mergeHints(sets ...[]techHint) []techHint                  { return fingerprint.MergeHints(sets...) }

// techObservations turns hints into observations for a service, leaving out
// any technology `already` named (by a fuller fingerprint in the same batch).
func techObservations(ip string, port int, host string, hints []techHint, already map[string]bool) []scanproto.Observation {
	var obs []scanproto.Observation
	for _, h := range hints {
		if already[strings.ToLower(h.Name)] {
			continue
		}
		obs = append(obs, scanproto.Observation{
			Type: scanproto.ObsTech, IP: ip, Port: port, Host: host,
			TechName: h.Name, TechVersion: h.Version, TechConfidence: h.Confidence,
		})
	}
	return obs
}

// httpxHeader reads a header from an httpx JSON row, whose "header" object
// keys are lower-case with underscores ("x_redirect_by").
func httpxHeader(row map[string]any) func(string) string {
	return func(name string) string {
		return headerField(row, strings.ReplaceAll(strings.ToLower(name), "-", "_"))
	}
}
