package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSend(t *testing.T) {
	got := make(chan *http.Request, 1)
	bodies := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- string(b)
		got <- r
	}))
	defer srv.Close()
	n := &Notifier{TopicURL: srv.URL + "/topic"}
	n.Send("aqmas: host", "aqmas: host wants ssh a@b\r\nInjected: x", "https://aqmas.example.com/requests/1")
	select {
	case r := <-got:
		body := <-bodies
		if r.Header.Get("Click") != "https://aqmas.example.com/requests/1" || r.Header.Get("Title") != "aqmas: host" {
			t.Fatalf("headers %v", r.Header)
		}
		if strings.Contains(body, "\r") || !strings.Contains(body, "wants ssh a@b") {
			t.Fatalf("body %q", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no publish")
	}
	// Text in a notice comes from requests: a control, direction or invisible character in it
	// is a space in what is published (internal/plaintext), and the cut still applies.
	for in, want := range map[string]string{
		"pushed main abc1234\u202e..def\u200b5678":          "pushed main abc1234 ..def 5678",
		"a\x1b[31mb\u009bc\u2028d\ufeffe\U000e0041f":        "a [31mb c d e f",
		"caf\u00e9 \u65e5\u672c\u8a9e \U0001f680 done":      "caf\u00e9 \u65e5\u672c\u8a9e \U0001f680 done",
		"emoji \u26a0\ufe0f and \U0001f468\u200d\U0001f4bb": "emoji \u26a0  and \U0001f468 \U0001f4bb",
	} {
		if got := clean(in, 300); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
	if got := clean("abc\u200bdef", 4); got != "abc " {
		t.Errorf("cut: %q", got)
	}
	// A dead endpoint must not block the caller.
	start := time.Now()
	(&Notifier{TopicURL: "http://127.0.0.1:1/x"}).Send("t", "x", "u")
	(&Notifier{}).Send("t", "x", "u")
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("Send blocked")
	}
}

// Fit keeps the fixed part whole and shortens only the text after it, on a character boundary.
func TestFit(t *testing.T) {
	const fixed = "aqmas: approve cloudflare cf.call (token) for hosta, ttl 28800s, standing 24h [ref 3F9A1C] INDEFINITE until revoked"
	if got := Fit(fixed, ""); got != fixed {
		t.Fatalf("nothing chosen: %q", got)
	}
	if got := Fit(fixed, "method=PUT;path=/zones"); got != fixed+": method=PUT;path=/zones" {
		t.Fatalf("a short text: %q", got)
	}
	for _, chosen := range []string{strings.Repeat("a", 4*MaxText), strings.Repeat("é", MaxText), "a" + strings.Repeat("é", MaxText), strings.Repeat("\u202e", MaxText)} {
		got := Fit(fixed, chosen)
		rest, ok := strings.CutPrefix(got, fixed+": ")
		if !ok || !strings.HasSuffix(rest, "…") || !strings.HasPrefix(chosen, strings.TrimSuffix(rest, "…")) {
			t.Fatalf("a long text: %q", got)
		}
		if len(got) > MaxText || len(got) < MaxText-3 || !utf8.ValidString(got) {
			t.Fatalf("a long text: %d bytes, valid UTF-8 %t", len(got), utf8.ValidString(got))
		}
	}
	// Without room for any of it the fixed part still arrives as it is.
	for _, n := range []int{MaxText - 4, MaxText, MaxText + 50} {
		if full := strings.Repeat("x", n); Fit(full, "chosen") != full {
			t.Fatalf("a fixed part of %d bytes was changed", n)
		}
	}
}

// What is published is at most MaxText bytes of text, cut between characters.
func TestPublishedTextIsCutBetweenCharacters(t *testing.T) {
	bodies := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- string(b)
	}))
	defer srv.Close()
	n := &Notifier{TopicURL: srv.URL + "/topic", Client: srv.Client()}
	for _, text := range []string{"a" + strings.Repeat("é", MaxText), strings.Repeat("a", MaxText) + "tail", "short"} {
		if err := n.Deliver(context.Background(), "aqmas: test", text, "https://aqmas.example.com/"); err != nil {
			t.Fatal(err)
		}
		got, ok := strings.CutSuffix(<-bodies, "\nhttps://aqmas.example.com/")
		if !ok || !utf8.ValidString(got) || len(got) > MaxText || !strings.HasPrefix(text, got) || len(got) < min(len(text), MaxText-1) {
			t.Fatalf("published %d bytes of %d, valid UTF-8 %t", len(got), len(text), utf8.ValidString(got))
		}
	}
}
