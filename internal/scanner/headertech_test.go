package scanner

import "testing"

// httpx lower-cases header names and swaps '-' for '_' in its JSON; the
// rules are written against the canonical names, so the lookup maps them.
func TestHTTPXHeaderLookup(t *testing.T) {
	row := map[string]any{"header": map[string]any{"x_redirect_by": "WordPress", "content_type": "text/html"}}
	got := techFromHeaders(httpxHeader(row))
	if len(got) != 1 || got[0].Name != "WordPress" {
		t.Fatalf("got %+v, want WordPress", got)
	}
}

// A technology the page fingerprint already named is not added again, whatever
// its version — the store keeps one row per name and precision, and the
// fingerprint's is the fuller sighting.
func TestTechObservationsSkipNamed(t *testing.T) {
	hints := []techHint{{Name: "WordPress", Confidence: 85}, {Name: "PHP", Version: "8.1", Confidence: 75}}
	obs := techObservations("1.2.3.4", 443, "example.org", hints, map[string]bool{"wordpress": true})
	if len(obs) != 1 || obs[0].TechName != "PHP" || obs[0].TechVersion != "8.1" || obs[0].Host != "example.org" {
		t.Fatalf("got %+v", obs)
	}
}
