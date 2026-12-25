package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bruteLab is a link that finishes at most `capacity` names a second and
// loses more the further it is overdriven, on a clock of its own.
type bruteLab struct {
	t        *testing.T
	clock    time.Time
	capacity float64
	asked    map[string]int
	threads  []int
	fail     func(call int) error
	calls    int
}

func (l *bruteLab) run(_ context.Context, _ time.Duration, words string, threads int) ([]string, error) {
	l.calls++
	l.threads = append(l.threads, threads)
	if l.fail != nil {
		if err := l.fail(l.calls); err != nil {
			l.clock = l.clock.Add(time.Minute)
			return []string{"half-done"}, err
		}
	}
	raw, err := os.ReadFile(words)
	if err != nil {
		l.t.Fatal(err)
	}
	var hits []string
	names := strings.Fields(string(raw))
	for _, w := range names {
		l.asked[w]++
		if strings.HasPrefix(w, "hit") {
			hits = append(hits, w+".example.test")
		}
	}
	rate := float64(threads) * 3.3
	if rate > l.capacity {
		rate = l.capacity * (0.7 + 0.3*l.capacity/rate)
	}
	l.clock = l.clock.Add(time.Duration(float64(len(names)) / rate * float64(time.Second)))
	return hits, nil
}

func newBruteLab(t *testing.T, names int, capacity float64) (*bruteLab, *bruteForce) {
	old := bruteRetryWait
	bruteRetryWait = time.Millisecond
	t.Cleanup(func() { bruteRetryWait = old })
	var b strings.Builder
	b.WriteString("\n") // the real list starts with a blank line
	for i := 0; i < names; i++ {
		if i%100_000 == 77 {
			fmt.Fprintf(&b, "hit%d\r\n", i)
		} else {
			fmt.Fprintf(&b, "n%d\n", i)
		}
	}
	dir := t.TempDir()
	list := filepath.Join(dir, "list.txt")
	if err := os.WriteFile(list, []byte(strings.TrimSuffix(b.String(), "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	l := &bruteLab{t: t, clock: time.Unix(0, 0), capacity: capacity, asked: map[string]int{}}
	return l, &bruteForce{list: list, total: names, threads: 300, state: filepath.Join(dir, "state"),
		run: l.run, now: func() time.Time { return l.clock }}
}

func (l *bruteLab) each(want int) {
	l.t.Helper()
	if len(l.asked) != want {
		l.t.Errorf("%d different names asked, want %d", len(l.asked), want)
	}
	for w, n := range l.asked {
		if n != 1 {
			l.t.Fatalf("%q asked %d times", w, n)
		}
	}
}

func TestBruteForceAsksEveryNameOnce(t *testing.T) {
	l, b := newBruteLab(t, 1_000_001, 1000)
	found, done, err := b.work(context.Background())
	if err != nil || done != 1_000_001 || len(found) != 10 {
		t.Fatalf("done=%d found=%d err=%v", done, len(found), err)
	}
	l.each(1_000_001)
}

// Threads settle by what the link carries, in both directions.
func TestBruteForceFindsTheLinksPace(t *testing.T) {
	for _, c := range []struct {
		capacity float64
		lo, hi   int
	}{
		{300, 75, 150},      // a home router: fewer than configured
		{1000, 300, 300},    // about right already
		{20000, 1200, 1200}, // plenty: up to four times
	} {
		l, b := newBruteLab(t, 2_000_000, c.capacity)
		if _, _, err := b.work(context.Background()); err != nil {
			t.Fatal(err)
		}
		uses, most, common := map[int]int{}, 0, 0
		for _, n := range l.threads[len(l.threads)/2:] {
			if uses[n]++; uses[n] > most {
				most, common = uses[n], n
			}
		}
		if c.capacity == 20000 { // few pieces: the last one tells
			common = l.threads[len(l.threads)-1]
		}
		if common < c.lo || common > c.hi {
			t.Errorf("capacity %.0f/s: settled at %d threads, want %d to %d (%v)", c.capacity, common, c.lo, c.hi, l.threads)
		}
	}
}

// A task that failed goes on where it stopped, with what it had found.
func TestBruteForceResumes(t *testing.T) {
	l, b := newBruteLab(t, 1_000_000, 1000)
	l.fail = func(call int) error {
		if call > 3 {
			return errors.New("no route to host")
		}
		return nil
	}
	found, done, err := b.work(context.Background())
	if err == nil || isPermanent(err) || done == 0 || len(found) == 0 {
		t.Fatalf("done=%d found=%v err=%v; want a retryable failure with progress", done, found, err)
	}
	if l.calls != 3+bruteTries {
		t.Errorf("%d calls, want 3 good and %d failed", l.calls, bruteTries)
	}
	l.fail = nil
	found, done, err = b.work(context.Background())
	if err != nil || done != 1_000_000 || len(found) != 10 {
		t.Fatalf("after the retry: done=%d found=%d err=%v", done, len(found), err)
	}
	l.each(1_000_000)
}

// A piece that crawls because the link dropped is asked again, not counted.
func TestBruteForceRepeatsAPieceTheLinkLost(t *testing.T) {
	l, b := newBruteLab(t, 1_000_000, 1000)
	real, n := b.run, 0
	b.run = func(ctx context.Context, d time.Duration, w string, th int) ([]string, error) {
		if n++; n == 3 {
			l.clock = l.clock.Add(10 * time.Hour / 2)
			return nil, nil // "finished", with every name given up on
		}
		return real(ctx, d, w, th)
	}
	if _, done, err := b.work(context.Background()); err != nil || done != 1_000_000 {
		t.Fatalf("done=%d err=%v", done, err)
	}
	l.each(1_000_000)
}

func TestBruteForceStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	l, b := newBruteLab(t, 1_000_000, 1000)
	l.fail = func(call int) error {
		if call == 2 {
			cancel()
		}
		return nil
	}
	if _, _, err := b.work(ctx); !errors.Is(err, context.Canceled) || l.calls != 2 {
		t.Errorf("cancelled: %d calls, err=%v", l.calls, err)
	}
	_, slow := newBruteLab(t, 1_000_000, 5)
	if _, done, err := slow.work(context.Background()); !isPermanent(err) || done == 0 {
		t.Errorf("a hopeless link: done=%d err=%v, want a permanent stop", done, err)
	}
}
