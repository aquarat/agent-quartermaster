package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A command's timeout stops what the command started too, not its first process only.
func TestRunCapturedTimeoutStopsTheGroup(t *testing.T) {
	late := filepath.Join(t.TempDir(), "late")
	start := time.Now()
	res, err := runCaptured(context.Background(), time.Second, "/bin/sh", []string{"sh", "-c", `(sleep 3; echo late > "$0") & echo started; wait`, late}, nil, "")
	if err != nil || !res.TimedOut || res.ExitCode != -1 || res.Stdout != "started\n" {
		t.Fatalf("%+v %v", res, err)
	}
	// Nothing of the group is left to hold the output open, so there is no further wait.
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("returned after %s", d)
	}
	time.Sleep(time.Until(start.Add(4500 * time.Millisecond)))
	if _, err := os.Stat(late); err == nil {
		t.Fatal("a process the command started ran on after the timeout")
	}
}

// A command that ends and leaves a process holding its output has still ended: its exit
// code and output are the result, with a warning, not an error.
func TestRunCapturedOutputLeftOpen(t *testing.T) {
	defer func(d time.Duration) { runWaitDelay = d }(runWaitDelay)
	runWaitDelay = 300 * time.Millisecond
	res, err := runCaptured(context.Background(), 30*time.Second, "/bin/sh", []string{"sh", "-c", "echo started; sleep 2 & exit 0"}, nil, "")
	if err != nil || res.ExitCode != 0 || res.TimedOut || res.Stdout != "started\n" || !strings.Contains(res.Warning, "may still be running") {
		t.Fatalf("%+v %v", res, err)
	}
	// Without such a process there is no warning.
	if res, err = runCaptured(context.Background(), 30*time.Second, "/bin/sh", []string{"sh", "-c", "echo done; exit 3"}, nil, ""); err != nil || res.ExitCode != 3 || res.Warning != "" {
		t.Fatalf("%+v %v", res, err)
	}
}

// The command has no controlling terminal: a tool that wants to prompt fails instead of
// reading the terminal the server was started from.
func TestRunCapturedHasNoTerminal(t *testing.T) {
	res, err := runCaptured(context.Background(), 30*time.Second, "/bin/sh", []string{"sh", "-c", ": < /dev/tty"}, nil, "")
	if err != nil || res.ExitCode == 0 {
		t.Fatalf("%+v %v", res, err)
	}
}

// Only a wait that the approval deadline ended is an approval timeout: an error that comes
// back after the deadline for another reason is reported as it is.
func TestApprovalTimeoutOnlyForAWait(t *testing.T) {
	ctx := context.Background()
	failed := errors.New("fork/exec ./tool: exec format error")
	err := approval(ctx, 20*time.Millisecond, func(actx context.Context) error {
		// Approved at once; the command runs past the approval deadline and then fails.
		time.Sleep(60 * time.Millisecond)
		return failed
	})
	if !errors.Is(err, failed) || errors.Is(err, errApprovalTimeout) {
		t.Fatalf("a late failure: %v", err)
	}
	if msg := mcpFailure(err, ""); strings.Contains(msg, "did not decide") || !strings.Contains(msg, "exec format error") {
		t.Fatalf("message: %s", msg)
	}
	for name, wait := range map[string]func(context.Context) error{
		"a flow's sleep":   func(actx context.Context) error { return sleepCtx(actx, time.Minute) },
		"a wrapped cancel": func(actx context.Context) error { <-actx.Done(); return &UnreachableError{Err: actx.Err()} },
	} {
		if err := approval(ctx, 20*time.Millisecond, wait); !errors.Is(err, errApprovalTimeout) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The call itself was cancelled: not an approval timeout.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := approval(cctx, time.Minute, func(actx context.Context) error { return sleepCtx(actx, time.Minute) }); errors.Is(err, errApprovalTimeout) || !errors.Is(err, ErrCancelled) {
		t.Fatalf("a cancelled call: %v", err)
	}
	if err := approval(ctx, time.Minute, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
