// Package scanner implements the worker's scan pipeline. Each stage prefers the
// real tool (wiki/Worker-Pipeline.md) when its binary is present and parses its JSON
// output; otherwise it falls back to a pure-Go implementation so the worker is
// useful out of the box. Swapping a fallback for the linked library later is a
// localized change (wiki/Architecture.md §6.1).
package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// have reports whether a tool binary is on PATH.
func have(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// execution is the outcome of running one scan tool.
type execution struct {
	name   string
	args   []string
	stdout bytes.Buffer
	stderr string
	took   time.Duration
	err    error
	// timedOut: the tool was killed at `timeout`. Whatever it had written
	// by then is in stdout; the stage decides whether that is worth keeping.
	timedOut bool
	timeout  time.Duration
	// killed: SIGKILL from outside — not our timeout, not a cancelled
	// context. On a worker that is the kernel's OOM killer, and the output
	// is whatever the tool had written before it died.
	killed bool
	// notStarted: the tool never ran — fork/exec failed, typically EAGAIN
	// when the machine is out of processes or threads.
	notStarted bool
}

// ToolNotStarted is the error a checked runner returns when the tool could
// not be started at all. There is no output to keep, and an empty result is
// not "found nothing": the task should fail and be retried.
type ToolNotStarted struct {
	Tool string
	Err  error
}

func (t *ToolNotStarted) Error() string {
	return t.Tool + " could not be started: " + t.Err.Error()
}

// ToolKilled is the error a checked runner returns when the tool was killed
// by a signal it was not sent by us — in practice the OOM killer on a worker
// with too little memory for what it was given. Its output is partial at
// best, so a stage that reports it gets the task retried instead of
// recording a thinner result as if it were complete.
type ToolKilled struct {
	Tool string
}

func (t *ToolKilled) Error() string {
	return t.Tool + " was killed (out of memory?) before it finished"
}

// ToolTimeout is the error a runner returns when the tool was killed at its
// time budget. Stages that ignore the error keep the partial output, as
// before; a stage whose whole job is one long tool run reports it.
type ToolTimeout struct {
	Tool    string
	Timeout time.Duration
}

func (t *ToolTimeout) Error() string {
	return t.Tool + " did not finish within " + t.Timeout.Round(time.Second).String()
}

// permanentError marks a stage failure that a retry would only repeat.
type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }
func (p permanentError) Unwrap() error { return p.err }

// permanent wraps err so the agent reports it as not worth retrying.
func permanent(err error) error { return permanentError{err: err} }

// permanentJoin combines stage errors, keeping "not worth retrying" if any of
// them said so. A stage can have more than one tool run out of its budget, and
// each reason tells the operator something different.
func permanentJoin(errs ...error) error {
	var kept []error
	perm := false
	for _, e := range errs {
		if e == nil {
			continue
		}
		if isPermanent(e) {
			perm = true
		}
		kept = append(kept, e)
	}
	switch len(kept) {
	case 0:
		return nil
	case 1:
		return kept[0]
	}
	joined := errors.Join(kept...)
	if perm {
		return permanent(joined)
	}
	return joined
}

// isPermanent reports whether err, anywhere in its chain, was marked permanent.
func isPermanent(err error) bool {
	var p permanentError
	return errors.As(err, &p)
}

// runTool executes a scan tool, capturing output and timing. Every invocation
// is logged: which tool, against what, how long it took and how much it
// produced. Without that a stage that quietly does nothing is invisible, which
// this pipeline has already been bitten by more than once.
func runTool(ctx context.Context, timeout time.Duration, stdin string, name string, args ...string) *execution {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	e := &execution{name: name, args: args, timeout: timeout}
	cmd := exec.CommandContext(cctx, name, args...)
	ownGroup(cmd)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var errb bytes.Buffer
	cmd.Stdout = &e.stdout
	cmd.Stderr = &errb

	slog.Debug("tool starting", "tool", name, "args", argSummary(args))
	start := time.Now()
	e.err = cmd.Run()
	e.took = time.Since(start)
	e.stderr = errb.String()

	if e.err != nil {
		// Tools often exit non-zero yet still produce useful lines, so this is
		// not fatal — but it must not be silent either: a rejected flag makes a
		// stage return nothing at all, which is otherwise indistinguishable
		// from a clean "found nothing".
		logToolFailure(name, args, e.err, e.stderr)
	}
	var exitErr *exec.ExitError
	if e.err != nil && cctx.Err() == nil && !errors.As(e.err, &exitErr) {
		e.notStarted = true
	}
	if cctx.Err() == nil && signalledKill(e.err) {
		e.killed = true
		slog.Warn("tool was killed from outside — likely out of memory; results are partial",
			"tool", name, "args", argSummary(args))
	}
	if errors.Is(cctx.Err(), context.DeadlineExceeded) {
		e.timedOut = true
		slog.Warn("tool timed out — results are partial",
			"tool", name, "timeout", timeout, "args", argSummary(args))
	}
	return e
}

// logResult records what an invocation produced, so a run can be followed
// tool by tool rather than only stage by stage.
//
// A tool that produced nothing while writing to stderr is reported even when it
// exited 0. Not every tool sets a failing status on a fatal error — naabu
// rejects an argument, prints FTL and exits cleanly — and without this the run
// looks like an honest "found nothing".
func (e *execution) logResult(results int) {
	if results == 0 && e.err == nil && strings.TrimSpace(e.stderr) != "" {
		logToolFailure(e.name, e.args, errNoOutput, e.stderr)
	}
	slog.Info("tool finished",
		"tool", e.name,
		"args", argSummary(e.args),
		"results", results,
		"took", e.took.Round(time.Millisecond).String(),
		"ok", e.err == nil,
	)
}

// errNoOutput marks a tool that exited cleanly but produced nothing while
// complaining on stderr.
var errNoOutput = errors.New("exited 0 but produced no output")

// argSummary renders a command line for logs, bounded so a port list or a
// thousand-name stdin batch cannot flood the output.
func argSummary(args []string) string {
	s := strings.Join(args, " ")
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}

// runJSONL executes a command and returns each stdout line parsed as JSON into
// a map. Most ProjectDiscovery tools emit newline-delimited JSON with -json.
func runJSONL(ctx context.Context, timeout time.Duration, name string, args ...string) ([]map[string]any, error) {
	return parseJSONL(runTool(ctx, timeout, "", name, args...))
}

// runJSONLChecked is runJSONL that also reports a tool killed from outside
// as *ToolKilled. A *ToolTimeout still comes first: partial output at the
// budget is a stage's own decision, as with runJSONL.
func runJSONLChecked(ctx context.Context, timeout time.Duration, name string, args ...string) ([]map[string]any, error) {
	e := runTool(ctx, timeout, "", name, args...)
	rows, err := parseJSONL(e)
	if err == nil && e.notStarted {
		err = &ToolNotStarted{Tool: name, Err: e.err}
	}
	if err == nil && e.killed {
		err = &ToolKilled{Tool: name}
	}
	return rows, err
}

// signalledKill reports whether a command ended on SIGKILL.
func signalledKill(err error) bool {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	ws, ok := ee.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL
}

// runJSONLStdin pipes stdin into a command and parses newline-delimited JSON
// from its stdout. Several Tools.md pipelines are `cat <list> | tool ...`.
func runJSONLStdin(ctx context.Context, timeout time.Duration, stdin string, name string, args ...string) ([]map[string]any, error) {
	e := runTool(ctx, timeout, stdin, name, args...)
	slog.Debug("tool stdin", "tool", name, "lines", strings.Count(stdin, "\n"))
	return parseJSONL(e)
}

// parseJSONL turns an invocation's stdout into rows of newline-delimited JSON.
func parseJSONL(e *execution) ([]map[string]any, error) {
	var rows []map[string]any
	sc := bufio.NewScanner(&e.stdout)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err == nil {
			rows = append(rows, m)
		}
	}
	e.logResult(len(rows))
	return rows, e.timeoutErr()
}

// timeoutErr is the error a parse returns: a ToolTimeout when the tool was
// killed at its budget, nil otherwise. Exit status is deliberately not an
// error here — tools exit non-zero and still produce useful lines.
func (e *execution) timeoutErr() error {
	if e.timedOut {
		return &ToolTimeout{Tool: e.name, Timeout: e.timeout}
	}
	return nil
}

// parseLines turns an invocation's stdout into trimmed non-empty lines.
func parseLines(e *execution) ([]string, error) {
	var lines []string
	sc := bufio.NewScanner(&e.stdout)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			lines = append(lines, l)
		}
	}
	e.logResult(len(lines))
	return lines, e.timeoutErr()
}

// runLinesStdin pipes stdin into a command and returns its stdout lines.
func runLinesStdin(ctx context.Context, timeout time.Duration, stdin string, name string, args ...string) ([]string, error) {
	e := runTool(ctx, timeout, stdin, name, args...)
	slog.Debug("tool stdin", "tool", name, "lines", strings.Count(stdin, "\n"))
	return parseLines(e)
}

// runLines executes a command and returns trimmed non-empty stdout lines.
func runLines(ctx context.Context, timeout time.Duration, name string, args ...string) ([]string, error) {
	return parseLines(runTool(ctx, timeout, "", name, args...))
}

func str(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func num(m map[string]any, key string) int {
	if v, ok := m[key]; ok {
		if f, ok := v.(float64); ok {
			return int(f)
		}
	}
	return 0
}

// logToolFailure reports a scan tool exiting non-zero, with the first line of
// its stderr. Silent failures here look exactly like empty results, which is
// how an unsupported flag can quietly disable a whole stage.
func logToolFailure(name string, args []string, err error, stderr string) {
	first := strings.TrimSpace(stderr)
	if i := strings.IndexByte(first, '\n'); i >= 0 {
		first = first[:i]
	}
	if len(first) > 200 {
		first = first[:200]
	}
	slog.Warn("scan tool exited non-zero",
		"tool", name, "args", strings.Join(args, " "), "err", err, "stderr", first)
}
