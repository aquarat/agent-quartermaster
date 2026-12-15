// Command fakelinear is a small fake of Linear's GraphQL endpoint for the interop tests:
// aqmasd (built with -tags interop) sends Linear calls to it through
// AQMASD_LINEAR_TEST_ENDPOINT.
//
//	go run ./test/interop/fakelinear -listen 127.0.0.1:0 -key-file /tmp/x/linear-key
//
// It accepts only the key in the file (sent as Linear's `Authorization: KEY`), answers the
// broker's key check (operation AqmasCheck) with a fixed identity, workspace and two teams, and
// any other operation with {"data":{...}} naming the root fields it was asked for. GET
// /__fake/calls lists the operations it received (each query on one line, and whether the key
// matched); the key is never printed. It prints one line "fakelinear: listening on <url>"
// when ready, the URL being the GraphQL endpoint.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
)

type call struct {
	Operation string `json:"operation"`
	Query     string `json:"query"`
	KeyOK     bool   `json:"key_ok"`
}

var rootField = regexp.MustCompile(`(?s)^\s*(?:query|mutation)?[^{]*\{\s*(\w+)`)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "listen address")
	keyFile := flag.String("key-file", "", "file holding the one key accepted")
	flag.Parse()
	raw, err := os.ReadFile(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	key := strings.TrimSpace(string(raw))
	var mu sync.Mutex
	var calls []call
	mux := http.NewServeMux()
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Query         string `json:"query"`
			OperationName string `json:"operationName"`
		}
		ok := r.Header.Get("Authorization") == key
		_ = json.NewDecoder(r.Body).Decode(&in)
		mu.Lock()
		calls = append(calls, call{Operation: in.OperationName, Query: strings.Join(strings.Fields(in.Query), " "), KeyOK: ok})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"errors":[{"message":"Authentication required, not authenticated","extensions":{"type":"authentication error","code":"AUTHENTICATION_ERROR"}}]}`)
			return
		}
		w.Header().Set("X-RateLimit-Requests-Remaining", "2499")
		if strings.Contains(in.Query, "AqmasCheck") {
			fmt.Fprint(w, `{"data":{"viewer":{"id":"0b1d9c5e-0000-4a1b-9d2e-00000000000a","name":"Interop Owner","admin":false},"organization":{"id":"9c1e2d3f-0000-4b2c-8e3f-00000000000b","name":"Interop Co","urlKey":"interop"},"teams":{"nodes":[{"id":"t-eng","key":"ENG","name":"Engineering"},{"id":"t-ops","key":"OPS","name":"Operations"}],"pageInfo":{"hasNextPage":false}}}}`)
			return
		}
		name := "data"
		if m := rootField.FindStringSubmatch(in.Query); m != nil {
			name = m[1]
		}
		switch name {
		case "viewer":
			fmt.Fprint(w, `{"data":{"viewer":{"id":"0b1d9c5e-0000-4a1b-9d2e-00000000000a","name":"Interop Owner"}}}`)
		default:
			b, _ := json.Marshal(map[string]any{"data": map[string]any{name: map[string]any{"success": true}}})
			w.Write(b)
		}
	})
	mux.HandleFunc("GET /__fake/calls", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(calls)
	})
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("fakelinear: listening on http://%s/graphql\n", ln.Addr())
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
		<-c
		os.Exit(0)
	}()
	log.Fatal(http.Serve(ln, mux))
}
