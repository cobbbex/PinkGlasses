package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func listFixture(t *testing.T) (data []byte, sha string, dir string) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv("ASM_WORDLIST_CACHE", dir)
	stall, giveUp, wait := listStall, listGiveUp, listRetryWait
	listStall, listGiveUp, listRetryWait = 300*time.Millisecond, time.Second, 5*time.Millisecond
	t.Cleanup(func() { listStall, listGiveUp, listRetryWait = stall, giveUp, wait })
	data = bytes.Repeat([]byte("www\nmail\napi\n"), 20000)
	return data, fmt.Sprintf("%x", sha256.Sum256(data)), dir
}

// cutAfter serves data honouring Range, but drops every connection after n
// bytes, as a slow link did to each wordlist.
func cutAfter(data []byte, n int, requests *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.ServeContent(&cutWriter{ResponseWriter: w, left: n}, r, "", time.Time{}, bytes.NewReader(data))
	}
}

type cutWriter struct {
	http.ResponseWriter
	left int
}

func (c *cutWriter) Write(p []byte) (int, error) {
	if len(p) > c.left {
		_, _ = c.ResponseWriter.Write(p[:c.left])
		c.ResponseWriter.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	c.left -= len(p)
	return c.ResponseWriter.Write(p)
}

func TestListDownloadResumes(t *testing.T) {
	data, sha, dir := listFixture(t)
	var requests atomic.Int32
	srv := httptest.NewServer(cutAfter(data, len(data)/3, &requests))
	defer srv.Close()
	path, err := (&Scanner{}).cachedList(context.Background(), srv.URL, sha, "big", "")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
		t.Fatalf("got %d bytes, want %d", len(got), len(data))
	}
	if n := requests.Load(); n < 3 || n > 5 {
		t.Errorf("%d requests; a list cut every third should take about four", n)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".partial-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A retried task goes on from what the failed one had.
func TestListDownloadResumesAcrossCalls(t *testing.T) {
	data, sha, _ := listFixture(t)
	var requests atomic.Int32
	var down atomic.Bool
	cut := cutAfter(data, len(data)/2, &requests)
	var ranges sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		ranges.Store(r.Header.Get("Range"), true)
		down.Store(true)
		cut(w, r)
	}))
	defer srv.Close()
	s := &Scanner{}
	_, err := s.cachedList(context.Background(), srv.URL, sha, "big", "")
	if err == nil || !strings.Contains(err.Error(), `"big"`) || !strings.Contains(err.Error(), "0.1 MB of 0.2 MB") {
		t.Fatalf("the error should name the list and how far it got: %v", err)
	}
	down.Store(false)
	listGiveUp = 50 * time.Millisecond
	_, _ = s.cachedList(context.Background(), srv.URL, sha, "big", "")
	if _, ok := ranges.Load(fmt.Sprintf("bytes=%d-", len(data)/2)); !ok {
		t.Error("the second call did not resume where the first stopped")
	}
}

func TestListDownloadOnePerFile(t *testing.T) {
	data, sha, _ := listFixture(t)
	var requests atomic.Int32
	srv := httptest.NewServer(cutAfter(data, len(data), &requests))
	defer srv.Close()
	s := &Scanner{}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.cachedList(context.Background(), srv.URL, sha, "big", ""); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := requests.Load(); n != 1 {
		t.Errorf("the list was downloaded %d times", n)
	}
}

func TestListDownloadFailures(t *testing.T) {
	data, sha, dir := listFixture(t)
	s := &Scanner{}
	var requests atomic.Int32
	refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer refuse.Close()
	if _, err := s.cachedList(context.Background(), refuse.URL, sha, "big", ""); err == nil || requests.Load() != 1 {
		t.Errorf("a refusal should end it at once: %d requests, err=%v", requests.Load(), err)
	}

	stop := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(data[:100])
		w.(http.Flusher).Flush()
		<-stop
	}))
	defer hang.Close()
	defer close(stop)
	if _, err := s.cachedList(context.Background(), hang.URL, sha, "big", ""); err == nil || !strings.Contains(err.Error(), "nothing received") {
		t.Errorf("a stalled transfer should end and say so: %v", err)
	}

	wrong := httptest.NewServer(cutAfter([]byte("something else entirely"), 1<<20, &requests))
	defer wrong.Close()
	_ = os.RemoveAll(dir)
	if _, err := s.cachedList(context.Background(), wrong.URL, sha, "big", ""); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Errorf("wrong content accepted: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("a file that failed its hash was kept: %v", left)
	}
}
