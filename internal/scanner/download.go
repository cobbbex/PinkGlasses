package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// How patient a list download is. Variables so tests need not wait.
var (
	// listStall ends one request that has delivered nothing for this long.
	listStall = 90 * time.Second
	// listGiveUp ends the download after this long without getting further
	// than it had already got.
	listGiveUp = 10 * time.Minute
	// listRetryWait is the pause between two requests.
	listRetryWait = 3 * time.Second
)

// listLocks holds one slot per file being downloaded: the prefetch at start
// and several brute-force tasks all want the same list, and downloading it
// side by side split a slow link between copies, none of which finished.
var listLocks sync.Map // path -> chan struct{}

func lockList(ctx context.Context, path string) (unlock func(), err error) {
	v, _ := listLocks.LoadOrStore(path, make(chan struct{}, 1))
	ch := v.(chan struct{})
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// listRefused is an answer that asking again will not change.
type listRefused struct{ status string }

func (e *listRefused) Error() string { return "refused: " + e.status }

// downloadList fetches url into path, continuing where a cut connection left
// off. The partial file outlives a failed call, so a retried task resumes
// too; the hash is checked over the whole file before it gets its name.
func (s *Scanner) downloadList(ctx context.Context, url, sha, name, path string) error {
	dir := filepath.Dir(path)
	sweepPartials(dir)
	// The host is in the name because workers of one fleet share this
	// directory, and two of them must not write the same file.
	host, _ := os.Hostname()
	partial := filepath.Join(dir, ".partial-"+strings.TrimSuffix(filepath.Base(path), ".txt")+"-"+host)
	if sha == "" {
		_ = os.Remove(partial) // nothing to check a resumed file against
	}
	f, err := os.OpenFile(partial, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	var best int64
	of := "an unknown size"
	if fi, err := f.Stat(); err == nil {
		best = fi.Size()
	}
	started, lastProgress := time.Now(), time.Now()
	slog.Info("downloading list", "name", name, "resuming_at", best)
	for {
		size, err := s.fetchList(ctx, f, url)
		if size > 0 {
			of = megabytes(size)
		}
		if err == nil {
			break
		}
		got := int64(0)
		if fi, serr := f.Stat(); serr == nil {
			got = fi.Size()
		}
		if got > best {
			best, lastProgress = got, time.Now()
		}
		var no *listRefused
		if ctx.Err() != nil || errors.As(err, &no) || time.Since(lastProgress) >= listGiveUp {
			return fmt.Errorf("downloading list %q from the gateway stopped at %s of %s after %s: %w",
				name, megabytes(got), of, time.Since(started).Round(time.Second), err)
		}
		slog.Warn("list download interrupted; resuming", "name", name,
			"got", megabytes(got), "of", of, "err", err)
		select {
		case <-ctx.Done():
		case <-time.After(listRetryWait):
		}
	}

	if sha != "" {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return err
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != sha {
			_ = os.Remove(partial)
			return fmt.Errorf("%s hash mismatch: got %s want %s", name, got, sha)
		}
	}
	if err := os.Rename(partial, path); err != nil {
		return err
	}
	slog.Info("list downloaded", "name", name, "size", of, "took", time.Since(started).Round(time.Second).String())
	return nil
}

// fetchList makes one request for the part of the list f does not have yet
// and appends it. It returns the list's full size when the server says it.
func (s *Scanner) fetchList(ctx context.Context, f *os.File, url string) (int64, error) {
	have, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	// A stall ends the request, not a clock on the whole transfer: a big list
	// over a slow link is fine for as long as it keeps moving.
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stalled := fmt.Errorf("nothing received for %s", listStall)
	watch := time.AfterFunc(listStall, func() { cancel(stalled) })
	defer watch.Stop()
	why := func(err error) error {
		if errors.Is(context.Cause(ctx), stalled) {
			return stalled
		}
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, &listRefused{err.Error()}
	}
	if s.Authorize != nil {
		s.Authorize(req) // the gateway serves lists to enrolled workers only
	}
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, why(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusPartialContent:
	case resp.StatusCode == http.StatusOK:
		// The whole list, whatever was asked for: start over.
		have = 0
		if err := f.Truncate(0); err != nil {
			return 0, err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return 0, err
		}
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && have > 0:
		return have, nil // nothing after what we have; the hash decides
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return 0, errors.New(resp.Status)
	default:
		return 0, &listRefused{resp.Status}
	}
	total := int64(0)
	if resp.ContentLength >= 0 {
		total = have + resp.ContentLength
	}
	_, err = io.Copy(f, &progressReader{resp.Body, func() { watch.Reset(listStall) }})
	if err != nil {
		return total, why(err)
	}
	return total, nil
}

type progressReader struct {
	r    io.Reader
	tick func()
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.tick()
	}
	return n, err
}

// sweepPartials removes partial downloads nobody has touched for a day, left
// by workers that are gone.
func sweepPartials(dir string) {
	old, _ := filepath.Glob(filepath.Join(dir, ".partial-*"))
	for _, p := range old {
		if fi, err := os.Stat(p); err == nil && time.Since(fi.ModTime()) > 24*time.Hour {
			_ = os.Remove(p)
		}
	}
}

func megabytes(n int64) string {
	return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
}
