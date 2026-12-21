package fingerprint

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"sort"
	"sync"
)

// The rules are Go code, not data, so there is no rules file whose version
// could be read. Their source is embedded instead and hashed: any change to
// what a rule tests, weighs or reads changes RulesVersion, with nobody having
// to remember to bump a number. A detection records the version it was made
// under, and internal/rematch runs the rules again over stored evidence
// wherever that version is not the current one (wiki/Evidence-and-Rematching.md).
//
// A comment-only edit changes the hash too. That costs one needless pass over
// the stored evidence, which is cheap and changes nothing; missing a real
// change would leave old scans silently judged by old rules.
//
// fetch.go is left out on purpose: it decides what is asked for, not what an
// answer means.
//
//go:embed fingerprint.go rules.go java.go hints.go device.go
var ruleSources embed.FS

var rulesVersion = sync.OnceValue(func() string {
	names, _ := fs.Glob(ruleSources, "*.go")
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		b, _ := ruleSources.ReadFile(n)
		h.Write([]byte(n))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
})

// RulesVersion names the rule set this binary carries: the first 12 hex
// characters of a hash over the rules' source.
func RulesVersion() string { return rulesVersion() }

// MatchAll is what a site's responses name, together: each response read on
// its own, merged, Java inferred from what runs on it, and only what is
// confident enough to state. Fetcher.Run ends with this, and the re-match
// job calls it on stored responses, so a scan and a re-match of what the
// scan kept reach the same answer under the same rules.
func MatchAll(rs []Response) []Match {
	sets := make([][]Match, 0, len(rs))
	for _, r := range rs {
		sets = append(sets, Detect(r))
	}
	return Settled(InferJava(Merge(sets...)))
}
