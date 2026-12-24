package server

import (
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/server/cfproxy"
	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// A host's Cloudflare writes become vetting inputs only up to a bound per window, its refused
// writes (which need no grant) and its forwarded ones counted apart. The rest are dropped and
// counted; another host's writes are not affected, and the next window starts afresh.
func TestVettingCloudflareWritesBoundedPerHost(t *testing.T) {
	e, _ := newVetEnv(t)
	queued := func() (n int) {
		for {
			select {
			case ev := <-e.s.vet.ch:
				if ev.kind != vetapi.KindCFWrite || ev.write == nil {
					t.Fatalf("queued %+v", ev)
				}
				n++
			default:
				return n
			}
		}
	}
	write := func(host int64, refused bool) {
		w := cfproxy.WriteEvent{HostID: host, PeerAddress: "192.0.2.10", Method: "POST", Path: "/zones/0123456789abcdef0123456789abcdef/dns_records", Status: 200}
		if refused {
			w.Status, w.Refused, w.Refusal = 0, true, "no_grant"
		}
		e.s.vetCFWrite(w)
	}
	dropped := func() int64 { return e.s.vet.dropped.Load() }

	// Far fewer than the queue holds, so every drop here is the host's bound.
	const flood = 300
	for range flood {
		write(1, true)
	}
	if n, d := queued(), dropped(); n != vetWriteLimit || d != flood-vetWriteLimit {
		t.Fatalf("refused writes of one host: %d queued, %d dropped, want %d and %d", n, d, vetWriteLimit, flood-vetWriteLimit)
	}
	// The same host's forwarded writes have their own room.
	for range vetWriteLimit + 5 {
		write(1, false)
	}
	if n, d := queued(), dropped(); n != vetWriteLimit || d != flood-vetWriteLimit+5 {
		t.Fatalf("forwarded writes of the same host: %d queued, %d dropped", n, d)
	}
	// Another host is not held back by the first.
	write(2, true)
	write(2, false)
	if n := queued(); n != 2 {
		t.Fatalf("another host: %d queued", n)
	}
	// Still within the window: nothing more from the first host.
	e.clock.Advance(vetWriteWindow - 1)
	write(1, true)
	if n := queued(); n != 0 {
		t.Fatalf("within the window: %d queued", n)
	}
	// The next window: counted afresh, and the hosts whose window is over are forgotten.
	e.clock.Advance(1)
	write(1, true)
	if n := queued(); n != 1 {
		t.Fatalf("next window: %d queued", n)
	}
	e.s.vet.writeMu.Lock()
	hosts := len(e.s.vet.writes)
	e.s.vet.writeMu.Unlock()
	if hosts != 1 {
		t.Fatalf("%d hosts remembered, want 1", hosts)
	}
}

// The proxy calls the write hook in the request's own goroutine: a panic in it is logged and
// goes no further.
func TestVettingWriteHookRecovers(t *testing.T) {
	e, _ := newVetEnv(t)
	e.s.vet.writeMu.Lock()
	e.s.vet.writes = map[int64]*vetWriteCount{7: nil} // reading this entry panics
	e.s.vet.writeMu.Unlock()
	e.s.vetCFWrite(cfproxy.WriteEvent{HostID: 8, Method: "POST", Path: "/zones"}) // must not panic
	select {
	case ev := <-e.s.vet.ch:
		t.Fatalf("queued %+v", ev)
	default:
	}
	// The lock was released: the hook still works afterwards.
	e.s.vet.writeMu.Lock()
	e.s.vet.writes = nil
	e.s.vet.writeMu.Unlock()
	e.s.vetCFWrite(cfproxy.WriteEvent{HostID: 8, Method: "POST", Path: "/zones"})
	select {
	case <-e.s.vet.ch:
	default:
		t.Fatal("nothing queued after the recovered panic")
	}
}
