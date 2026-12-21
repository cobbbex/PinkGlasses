package evidence

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"

	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

func TestBlobRoundTrip(t *testing.T) {
	body := []byte(strings.Repeat("<html>hello</html>", 100))
	sha, gz := Compress(body)
	if !ValidSHA(sha) {
		t.Fatalf("bad sha %q", sha)
	}
	if len(gz) >= len(body) {
		t.Errorf("not compressed: %d >= %d", len(gz), len(body))
	}
	got, err := Verify(sha, gz)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("verify: %v", err)
	}
	if Key(sha) != "evidence/"+sha[:2]+"/"+sha {
		t.Errorf("key %q", Key(sha))
	}
}

// A worker names a blob by its hash; the gateway must not store bytes under
// a name they do not hash to, or one site's evidence could be swapped for
// another's.
func TestVerifyRefusesAMismatch(t *testing.T) {
	sha, _ := Compress([]byte("one"))
	_, gz := Compress([]byte("two"))
	if _, err := Verify(sha, gz); err == nil {
		t.Fatal("accepted a blob under another blob's name")
	}
	if _, err := Verify("not-a-sha", gz); err == nil {
		t.Fatal("accepted a name that is not a sha256")
	}
}

// A few kilobytes that inflate to megabytes must be refused before they are
// held in memory whole.
func TestDecompressRefusesABomb(t *testing.T) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(make([]byte, MaxBlob*4))
	_ = w.Close()
	if buf.Len() > MaxCompressed {
		t.Fatalf("test bomb is too big to be a bomb: %d", buf.Len())
	}
	if _, err := Decompress(buf.Bytes(), MaxBlob); err != ErrTooLarge {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}

func TestDigestIgnoresWhatChangesEveryRequest(t *testing.T) {
	a := scanproto.HTTPEvidence{Path: "/", Status: 302, BodySHA256: "x",
		Headers: map[string][]string{"Date": {"Mon, 01 Dec 2026 10:00:00 GMT"}, "Cf-Ray": {"abc-AMS"},
			"Location": {"/login?state=123"}, "Server": {"nginx"}}}
	b := a
	b.Headers = map[string][]string{"Date": {"Tue, 02 Dec 2026 11:00:00 GMT"}, "Cf-Ray": {"def-FRA"},
		"Location": {"/login?state=456"}, "Server": {"nginx"}}
	if Digest(a) != Digest(b) {
		t.Error("the same page seen twice got two digests")
	}
	// What the site says did change: a new record.
	c := b
	c.Headers = map[string][]string{"Date": {"x"}, "Cf-Ray": {"y"}, "Location": {"/login?state=1"}, "Server": {"Apache"}}
	if Digest(a) == Digest(c) {
		t.Error("a different Server header kept the digest")
	}
	d := a
	d.BodySHA256 = "y"
	if Digest(a) == Digest(d) {
		t.Error("a different body kept the digest")
	}
	// A volatile header appearing still counts: CF-Ray says Cloudflare.
	e := a
	e.Headers = map[string][]string{"Date": {"x"}, "Location": {"/login"}, "Server": {"nginx"}}
	if Digest(a) == Digest(e) {
		t.Error("losing a header kept the digest")
	}
}
