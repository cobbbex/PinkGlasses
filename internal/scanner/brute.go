package scanner

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

// A brute force works through its list in pieces of a few minutes each.
//
// It used to be one shuffledns run under one time budget. shuffledns prints
// only when it is done, so a 9.5M-name list that needed minutes more than its
// 2h46m was killed with "0 names found" and nothing to show for the time. In
// pieces, what is found is kept, a retry goes on from the last finished piece,
// and there is no guess to make about how long a whole list takes.
//
// Pieces also measure the link. Past what the network carries, more queries
// in flight are only more lost ones: on a path that passed 300 answers a
// second, 300 in flight answered 93% of names in five tries and 3000 answered
// 13%. So the number in flight follows the names finished per second.

const (
	bruteFirstPiece = 20_000
	bruteMinPiece   = 1_000
	bruteMaxPiece   = 1_000_000
	bruteMinThreads = 25
	bruteMaxThreads = 5_000
	// bruteTries is how many times in a row a piece may fail.
	bruteTries = 3
	// bruteCeiling stops a brute force that is alive but hopeless.
	bruteCeiling = 24 * time.Hour
	// pieceTimeout is how long a piece meant to take pieceTarget may take.
	pieceTimeout = 15 * time.Minute
	pieceTarget  = 3 * time.Minute
)

var bruteRetryWait = 30 * time.Second // a variable so tests need not wait

// bruteProgress is what survives a failed or interrupted task, on the disk of
// the worker that ran it.
type bruteProgress struct {
	Offset  int64    `json:"offset"` // bytes of the list finished
	Done    int      `json:"done"`   // names finished
	Threads int      `json:"threads"`
	Found   []string `json:"found"`
}

// brutePiece runs the tool over one file of words.
type brutePiece func(ctx context.Context, timeout time.Duration, words string, threads int) ([]string, error)

type bruteForce struct {
	list    string // the wordlist
	total   int    // names in it
	threads int    // where to start
	state   string // progress file, "" for none
	run     brutePiece
	now     func() time.Time
	log     []any // attributes for every log line
}

// work goes through the list and returns every name found, with an error when
// it stopped before the end. What was found is returned either way.
func (b *bruteForce) work(ctx context.Context) (found []string, done int, err error) {
	p := bruteProgress{Threads: b.threads}
	if b.state != "" {
		if raw, err := os.ReadFile(b.state); err == nil && json.Unmarshal(raw, &p) == nil && p.Offset > 0 {
			slog.Info("dns_brute resuming", append(b.log, "done", p.Done, "of", b.total, "found", len(p.Found))...)
		}
	}
	f, err := os.Open(b.list)
	if err != nil {
		return p.Found, p.Done, err
	}
	defer f.Close()
	tmp, err := os.CreateTemp("", "asm-brute-*.txt")
	if err != nil {
		return p.Found, p.Done, err
	}
	tmp.Close()
	defer os.Remove(tmp.Name())

	tune := newTuner(p.Threads, b.threads)
	piece, failed := bruteFirstPiece, 0
	started, startedAt := b.now(), p.Done
	for {
		n, size, err := cutPiece(f, p.Offset, piece, tmp.Name())
		if err != nil {
			return p.Found, p.Done, err
		}
		if size == 0 {
			break
		}
		if b.now().Sub(started) > bruteCeiling {
			return p.Found, p.Done, permanent(fmt.Errorf("stopped after %s at %s of %s names",
				bruteCeiling, humanCount(p.Done), humanCount(b.total)))
		}
		var lines []string
		took := time.Second
		if n > 0 {
			t0 := b.now()
			lines, err = b.run(ctx, pieceTimeout, tmp.Name(), tune.threads)
			if took = b.now().Sub(t0); took < time.Millisecond {
				took = time.Millisecond
			}
			if ctx.Err() != nil {
				return p.Found, p.Done, ctx.Err()
			}
			rate := float64(n) / took.Seconds()
			// A piece that crawled mostly gave up on names it got no answer
			// for — the link dropped. Taken as done, those names were never
			// really asked. If it stays that slow, slow is what it is.
			if err == nil && failed < bruteTries-1 && n == piece && tune.best > 0 && rate < tune.best/5 {
				err = fmt.Errorf("only %.0f names a second, after %.0f", rate, tune.best)
			}
			if err != nil {
				failed++
				var to *ToolTimeout
				if errors.As(err, &to) {
					piece = max(piece/4, bruteMinPiece)
				}
				slog.Warn("dns_brute piece failed", append(b.log, "try", failed, "threads", tune.threads, "err", err)...)
				if failed >= bruteTries {
					return p.Found, p.Done, fmt.Errorf("stopped at %s of %s names after %d failed tries in a row: %w",
						humanCount(p.Done), humanCount(b.total), failed, err)
				}
				tune.backOff()
				select {
				case <-ctx.Done():
					return p.Found, p.Done, ctx.Err()
				case <-time.After(time.Duration(failed) * bruteRetryWait):
				}
				continue
			}
			failed = 0
			used := tune.threads
			if n == piece { // a short last piece measures little
				tune.report(rate)
				piece = min(max(int(rate*pieceTarget.Seconds()), bruteMinPiece), bruteMaxPiece)
			}
			left := time.Duration(float64(b.total-p.Done-n)/(float64(p.Done+n-startedAt)/b.now().Sub(started).Seconds()+1e-9)) * time.Second
			slog.Info("dns_brute progress", append(b.log, "done", p.Done+n, "of", b.total,
				"found", len(p.Found)+len(lines), "threads", used, "names_per_s", int(rate),
				"left", max(left, 0).Round(time.Minute).String())...)
		}
		p.Offset += size
		p.Done += n
		p.Threads = tune.settled
		p.Found = append(p.Found, lines...)
		b.save(p)
	}
	return p.Found, p.Done, nil
}

func (b *bruteForce) save(p bruteProgress) {
	if b.state == "" {
		return
	}
	raw, _ := json.Marshal(p)
	err := os.WriteFile(b.state+".new", raw, 0o600)
	if err == nil {
		err = os.Rename(b.state+".new", b.state)
	}
	if err != nil {
		slog.Warn("could not save brute-force progress; a retry would start over", "err", err)
	}
}

// cutPiece copies up to n names of the list, from a byte offset, to a file.
// It returns how many names that was and how many bytes of the list; blank
// lines count as bytes only.
func cutPiece(list io.ReadSeeker, offset int64, n int, to string) (names int, size int64, err error) {
	if _, err := list.Seek(offset, io.SeekStart); err != nil {
		return 0, 0, err
	}
	out, err := os.Create(to)
	if err != nil {
		return 0, 0, err
	}
	defer out.Close()
	r, w := bufio.NewReaderSize(list, 1<<16), bufio.NewWriter(out)
	for names < n {
		line, err := r.ReadString('\n')
		size += int64(len(line))
		if word := strings.TrimSpace(line); word != "" {
			names++
			if _, err := w.WriteString(word + "\n"); err != nil {
				return 0, 0, err
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, 0, err
		}
	}
	return names, size, w.Flush()
}

// tuner picks how many queries to keep in flight. It tries twice as many and
// keeps that only when names finish clearly faster; it tries half as many and
// keeps that when it costs nothing.
type tuner struct {
	threads int     // to use now
	settled int     // the best so far
	best    float64 // names a second at settled
	max     int
	up      bool // the direction of the next trial
	hold    int  // pieces to run before it
}

// tuneHold is how many pieces run at the settled number between trials.
const tuneHold = 6

func newTuner(start, configured int) *tuner {
	limit := min(configured*4, bruteMaxThreads)
	start = min(max(start, bruteMinThreads), limit)
	return &tuner{threads: start, settled: start, max: limit, up: true}
}

func (t *tuner) report(rate float64) {
	switch {
	case t.threads == t.settled:
		t.best = rate
		if t.hold > 0 {
			t.hold--
			return
		}
	case t.threads > t.settled && rate >= t.best*1.15,
		t.threads < t.settled && rate >= t.best*0.95:
		t.settled, t.best = t.threads, rate // and once more the same way
	default:
		t.up = t.threads < t.settled // that way was worse; the other one next
		t.threads, t.hold = t.settled, tuneHold
		return
	}
	next := t.settled / 2
	if t.up {
		next = t.settled * 2
	}
	next = min(max(next, bruteMinThreads), t.max)
	if next == t.settled { // at the edge
		t.up, t.hold = !t.up, tuneHold
	}
	t.threads = next
}

// backOff follows a failed piece: fewer in flight, and no trials for a while.
func (t *tuner) backOff() {
	t.settled = max(min(t.threads, t.settled)/2, bruteMinThreads)
	t.threads, t.hold = t.settled, tuneHold
}

// bruteStatePath names the progress file of one run's domain and list. A new
// run asks everything again: it has another id.
func bruteStatePath(job scanproto.Job, root string) string {
	dir := envOr("ASM_WORDLIST_CACHE", "/var/cache/asm/wordlists")
	if job.RunID == "" || os.MkdirAll(dir, 0o755) != nil {
		return ""
	}
	old, _ := filepath.Glob(filepath.Join(dir, ".brute-*"))
	for _, p := range old {
		if fi, err := os.Stat(p); err == nil && time.Since(fi.ModTime()) > 7*24*time.Hour {
			_ = os.Remove(p)
		}
	}
	id := sha256.Sum256([]byte(job.RunID + "\n" + root + "\n" + job.Params.WordlistSHA + "\n" + job.Params.WordlistName))
	return filepath.Join(dir, fmt.Sprintf(".brute-%x.json", id[:12]))
}

// shufflednsPiece is the brutePiece that runs shuffledns.
//
// No -mode flag: this shuffledns build rejects it and exits with a usage
// error. Passing -d with -w is what selects brute-force mode.
// -strict-wildcard re-checks every hit for wildcard DNS. Without it a
// wildcarded domain (or a resolver that hijacks NXDOMAIN) turns the whole
// wordlist into "found" subdomains.
func shufflednsPiece(root, resolvers string) brutePiece {
	return func(ctx context.Context, timeout time.Duration, words string, threads int) ([]string, error) {
		e := runTool(ctx, timeout, "", "shuffledns", "-d", root, "-w", words, "-r", resolvers,
			"-t", fmt.Sprint(threads), "-strict-wildcard", "-silent")
		lines, err := parseLines(e)
		switch {
		case err != nil:
		case e.notStarted:
			err = &ToolNotStarted{Tool: e.name, Err: e.err}
		case e.killed:
			err = &ToolKilled{Tool: e.name}
		case e.err != nil:
			err = fmt.Errorf("shuffledns: %w: %s", e.err, lastLine(e.stderr))
		}
		return lines, err
	}
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndexByte(s, '\n')+1:]
}
