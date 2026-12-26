package client

import (
	"context"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// aqmas get writes a value to a terminal only with --print, and never one that holds
// control characters; off a terminal it writes the value as stored.
func TestGetToATerminal(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	const path, value = "acme/infra/tailnet-api-key", "get-value-sentinel-0193"
	f.iface.sets[path] = []envset.Entry{{Name: "TAILNET_API_KEY", Value: value}}
	ctx := context.Background()
	set := func(v string) {
		f.mu.Lock()
		f.iface.sets[path][0].Value = v
		f.mu.Unlock()
	}
	get := func(print bool) error {
		e.stdout.Reset()
		return e.EnvDeliver(ctx, EnvOptions{Path: path, Mode: "get", Why: "configure the exporter", Print: print})
	}

	e.StdoutIsTTY = true
	// Refused before the owner is asked.
	if err := get(false); err == nil || !strings.Contains(err.Error(), "--print") || len(f.iface.modes) != 0 || e.stdout.Len() != 0 {
		t.Fatalf("get to a terminal: %v, %d request(s), printed %q", err, len(f.iface.modes), e.stdout)
	}
	if err := get(true); err != nil || e.stdout.String() != value+"\n" {
		t.Fatalf("get --print: %v %q", err, e.stdout)
	}
	// Line breaks and tabs are text.
	set("line one\n\tline two")
	if err := get(true); err != nil || e.stdout.String() != "line one\n\tline two\n" {
		t.Fatalf("several lines: %v %q", err, e.stdout)
	}
	for name, v := range map[string]string{
		"an escape sequence": "value\x1b]0;title\x07-sentinel",
		"a C1 control":       "value\u009b31m-sentinel",
		"a carriage return":  "shown\rhidden",
		"a delete":           "value\x7f-sentinel",
	} {
		set(v)
		if err := get(true); err == nil || !strings.Contains(err.Error(), "control characters") || e.stdout.Len() != 0 {
			t.Errorf("%s with --print: %v, printed %q", name, err, e.stdout)
		}
		// Not a terminal: as stored, with or without --print.
		e.StdoutIsTTY = false
		if err := get(false); err != nil || e.stdout.String() != v+"\n" {
			t.Errorf("%s off a terminal: %v %q", name, err, e.stdout)
		}
		e.StdoutIsTTY = true
	}
	// A file entry: text with an escape sequence is refused like a binary one.
	f.mu.Lock()
	f.iface.sets[path] = []envset.Entry{{Name: "TLS_CERT", Value: "-----BEGIN\x1b[2J", File: "site.crt"}}
	f.mu.Unlock()
	if err := get(true); err == nil || !strings.Contains(err.Error(), "control characters") || e.stdout.Len() != 0 {
		t.Fatalf("a file with an escape sequence: %v, printed %q", err, e.stdout)
	}
	set("-----BEGIN CERTIFICATE-----\nAAAA\n")
	if err := get(true); err != nil || e.stdout.String() != "-----BEGIN CERTIFICATE-----\nAAAA\n" {
		t.Fatalf("a text file: %v %q", err, e.stdout)
	}
}
