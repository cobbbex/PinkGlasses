// Package evidence is what a scan keeps of the responses it received, and
// how what was kept is judged again.
//
// Scanning collects; naming software is a separate step that can be re-run.
// A worker still names what it sees while it scans, because the follow-up
// probes depend on it, but it also sends back the responses themselves: the
// headers and status as an observation, the body as a content-addressed blob
// in object storage. When the rules change, internal/rematch runs Judge over
// what is stored and records what the new rules find, without a request to
// anybody. The design, and how other platforms do the same, is in
// wiki/Evidence-and-Rematching.md.
package evidence

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/cobbbex/pinkglasses/internal/fingerprint"
)

// MaxBlob is the largest blob, uncompressed: one body as a fetch keeps it.
// A certificate chain in PEM is far smaller.
const MaxBlob = fingerprint.MaxBody

// MaxCompressed bounds a blob as it travels and is stored. gzip can grow
// incompressible input slightly; this leaves room for that and no more.
const MaxCompressed = MaxBlob + MaxBlob/64 + 1024

// Compress returns a blob's hash (of the uncompressed bytes, which is what
// names it) and its gzip form.
func Compress(data []byte) (sha string, gz []byte) {
	sum := sha256.Sum256(data)
	var buf bytes.Buffer
	w, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = w.Write(data)
	_ = w.Close()
	return hex.EncodeToString(sum[:]), buf.Bytes()
}

// ErrTooLarge is a blob over MaxBlob once decompressed.
var ErrTooLarge = errors.New("evidence blob is larger than the limit")

// Decompress inflates a stored blob, refusing anything that inflates past
// max: a small upload must not be able to make the gateway hold gigabytes.
func Decompress(gz []byte, max int) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > max {
		return nil, ErrTooLarge
	}
	return data, nil
}

// Verify decompresses an uploaded blob and checks it is what its name says.
func Verify(sha string, gz []byte) ([]byte, error) {
	if !ValidSHA(sha) {
		return nil, fmt.Errorf("not a sha256: %q", sha)
	}
	data, err := Decompress(gz, MaxBlob)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != sha {
		return nil, errors.New("blob does not match its sha256")
	}
	return data, nil
}

// Key is where a blob lives in the bucket. The first two hex digits fan the
// objects out, as git does, so no listing is ever one enormous prefix.
func Key(sha string) string { return "evidence/" + sha[:2] + "/" + sha }

// ValidSHA reports whether s is a lower-case hex sha256.
func ValidSHA(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
