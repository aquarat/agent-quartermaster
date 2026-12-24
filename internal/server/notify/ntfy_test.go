package notify

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
