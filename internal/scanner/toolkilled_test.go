package scanner

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A tool SIGKILLed from outside (the OOM killer) is reported as *ToolKilled;
// one stopped at its own budget stays a *ToolTimeout, and a clean exit is no
// error at all.
func TestRunJSONLCheckedReportsOutsideKill(t *testing.T) {
	if !have("sh") {
		t.Skip("no sh")
	}
	ctx := context.Background()

	_, err := runJSONLChecked(ctx, 10*time.Second, "sh", "-c", `kill -9 $$`)
	var killed *ToolKilled
	if !errors.As(err, &killed) {
		t.Fatalf("self-SIGKILL: want *ToolKilled, got %v", err)
	}

	_, err = runJSONLChecked(ctx, 200*time.Millisecond, "sh", "-c", `sleep 5`)
	var to *ToolTimeout
	if !errors.As(err, &to) {
		t.Fatalf("budget: want *ToolTimeout, got %v", err)
	}
	if errors.As(err, &killed) {
		t.Fatalf("our own timeout must not read as an outside kill")
	}

	rows, err := runJSONLChecked(ctx, 10*time.Second, "sh", "-c", `echo '{"a":1}'`)
	if err != nil || len(rows) != 1 {
		t.Fatalf("clean run: rows=%d err=%v", len(rows), err)
	}
}

// A tool that cannot be started at all is *ToolNotStarted, not an empty result.
func TestRunJSONLCheckedReportsNotStarted(t *testing.T) {
	_, err := runJSONLChecked(context.Background(), 5*time.Second, "/nonexistent/no-such-tool")
	var ns *ToolNotStarted
	if !errors.As(err, &ns) {
		t.Fatalf("want *ToolNotStarted, got %v", err)
	}
}
