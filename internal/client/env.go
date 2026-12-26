package client

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/release"
)

// Version is set at build time with -ldflags "-X .../internal/client.Version=...".
var Version = "dev"

// Env is everything the commands read from the outside world, so tests can replace it.
type Env struct {
	Paths      Paths
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
	StdinIsTTY bool
	// StdoutIsTTY: `cf token` prints a token only when stdout is not a terminal (or --print).
	StdoutIsTTY bool
	Getenv      func(string) string
	Environ     func() []string
	Now         func() time.Time
	Getwd       func() (string, error)
	// Hostname gives `aqmas enroll` its default name (nil: os.Hostname).
	Hostname func() (string, error)
	PID      int
	User     string
	// Elevate, when set, takes root back just before `upgrade` replaces the executable: the
	// rest of a `sudo aqmas upgrade` runs as the invoking user (sudo.go).
	Elevate func() error
	// Invoker is the user who ran sudo, when a root command runs with that user's enrolment
	// (upgrade, autoupgrade): `autoupgrade enable` writes their uid into the system timer.
	Invoker *Invoker
	// Pinned, for a system timer's run, is what root fixed at `enable`: the bastion and its
	// CA pin. The user's configuration then supplies only the client certificate and key.
	Pinned *TimerPin
	// Command runs a program and returns its combined output (nil: the real one). Used by
	// `autoupgrade` for systemctl, launchctl and loginctl.
	Command func(name string, args ...string) (string, error)
	// PollMin is the minimum delay between polls when the server answers a long-poll at once.
	PollMin time.Duration
	// RetryDelay is the backoff unit for transient failures while waiting (default 2 s).
	RetryDelay time.Duration
	// goos/goarch stand in for runtime.GOOS/GOARCH in tests of `upgrade` ("": the real ones).
	goos, goarch string
	// autoDirs and exe stand in for where `autoupgrade` writes its timer and which executable
	// it is about, in tests (nil: the real ones).
	autoDirs *autoDirs
	exe      string
	// timerGitHub is the GitHub API a pinned (root) timer uses: the zero value, the public
	// API, except in tests.
	timerGitHub release.Source
}

func (e *Env) retryBase() time.Duration {
	if e.RetryDelay > 0 {
		return e.RetryDelay
	}
	return 2 * time.Second
}

func (e *Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// logf prints one line on stderr. The line is sanitised whole, after formatting: many of its
// arguments are the broker's words (paths, names, statuses), and none of them may move the
// cursor, start a line of its own or hide in the terminal.
func (e *Env) logf(format string, args ...any) {
	fmt.Fprintf(e.Stderr, "aqmas: %s\n", sanitize(fmt.Sprintf(format, args...)))
}

// authedClient loads the config, trust and client certificate and returns an mTLS API client.
func (e *Env) authedClient() (*Config, *APIClient, error) {
	cfg, err := LoadConfig(e.Paths)
	if err != nil {
		return nil, nil, err
	}
	if cfg.ClientCert == "" || cfg.ClientKey == "" {
		return nil, nil, ErrNotEnrolled
	}
	trust, err := LoadTrust(cfg)
	if err != nil {
		return nil, nil, err
	}
	pair, err := e.clientPair(cfg)
	if err != nil {
		return nil, nil, err
	}
	c, err := NewAPIClient(cfg.Server, trust, &pair, e.now)
	if err != nil {
		return nil, nil, err
	}
	return cfg, c, nil
}

// clientPair loads the enrolment's client certificate and key, with the ownership and
// permission checks.
func (e *Env) clientPair(cfg *Config) (tls.Certificate, error) {
	if cfg.ClientCert == "" || cfg.ClientKey == "" {
		return tls.Certificate{}, ErrNotEnrolled
	}
	keyPath, certPath := expandHome(cfg.ClientKey), expandHome(cfg.ClientCert)
	if err := checkSecretFile(keyPath); err != nil {
		return tls.Certificate{}, fmt.Errorf("client key: %w", err)
	}
	if err := checkPrivatePath(certPath, false); err != nil {
		return tls.Certificate{}, fmt.Errorf("client certificate: %w", err)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("client key/certificate: %w", err)
	}
	if pair.Leaf != nil && e.now().After(pair.Leaf.NotAfter) {
		return tls.Certificate{}, fmt.Errorf("client certificate expired at %s; re-enroll with `aqmas enroll --name %s --force`",
			pair.Leaf.NotAfter.UTC().Format(time.RFC3339), cfg.HostName)
	}
	return pair, nil
}

// sleepCtx sleeps d or until ctx is done.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ErrCancelled
	case <-t.C:
		return nil
	}
}

// pollDelay is how long to wait before the next poll after a pending answer that took took.
func (e *Env) pollDelay(pollAfterMS int, took time.Duration) time.Duration {
	min := e.PollMin
	if min == 0 {
		min = time.Second
	}
	d := time.Duration(pollAfterMS) * time.Millisecond
	if d < min {
		d = min
	}
	if d > 10*time.Second {
		d = 10 * time.Second
	}
	// A real long-poll already waited; only throttle answers that came back quickly.
	if took >= d {
		return 0
	}
	return d - took
}

// DefaultEnv is the real process environment.
func DefaultEnv(stdinIsTTY bool) (*Env, error) {
	p, err := DefaultPaths(os.Getenv)
	if err != nil {
		return nil, err
	}
	return &Env{
		Paths:      p,
		Stdin:      os.Stdin,
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		StdinIsTTY: stdinIsTTY,
		Getenv:     os.Getenv,
		Environ:    os.Environ,
		Now:        time.Now,
		Getwd:      os.Getwd,
		Hostname:   os.Hostname,
		PID:        os.Getpid(),
		User:       currentUser(),
	}, nil
}
