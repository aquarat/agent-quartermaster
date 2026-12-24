package server

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Hourly bounds on what one enrolled host makes the broker record and announce (decision
// 261224-203153-01). The pending cap (MaxPendingPerHost) frees a slot at every cancel, and a
// report or a refusal never waits at all, so without these one host could fill the audit log
// and the owner's notification channel as fast as it could send.

// RequestsPerHour bounds the SSH, exec, Cloudflare and bastion requests of one host that wait
// for the owner in an hour, whatever became of them: each one notifies the owner (as
// organisation requests and target proposals). A request approved as it is made (a standing
// rule, a template, an automatic scope) notifies nobody and does not count.
const RequestsPerHour = 120

// fleetReportsPerHour bounds the upgrade outcomes of one host that are recorded and audited in
// an hour, whatever they say: what a host reports that checks in on schedule (FleetInterval).
const fleetReportsPerHour = int(time.Hour / FleetInterval)

// execRefusedPerHour bounds the commands of one host that the static analysis refuses in an
// hour: each refusal is audited, and none asks the owner.
const execRefusedPerHour = 60

// hostLimits are the counts kept in memory (a restart forgets them; the request count is the
// store's).
type hostLimits struct {
	fleetReports hostHourly
	execRefused  hostHourly
}

// hostHourly counts one kind of event per host over the last hour.
type hostHourly struct {
	mu sync.Mutex
	at map[int64][]time.Time
}

// take records an event of host at now, unless the host already has max in the last hour.
func (c *hostHourly) take(host int64, now time.Time, max int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.at == nil {
		c.at = map[int64][]time.Time{}
	}
	// An event from after now (the clock was set back) no longer counts.
	at := slices.DeleteFunc(c.at[host], func(t time.Time) bool { return now.Sub(t) >= time.Hour || now.Before(t) })
	ok := len(at) < max
	if ok {
		at = append(at, now)
	}
	c.at[host] = at
	return ok
}

// giveBack forgets the event take recorded at now: it came to nothing.
func (c *hostHourly) giveBack(host int64, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if i := slices.IndexFunc(c.at[host], now.Equal); i >= 0 {
		c.at[host] = slices.Delete(c.at[host], i, i+1)
	}
}

// requestRoom refuses a request that would wait for the owner once the host made
// RequestsPerHour of them in the last hour. Called in the transaction that inserts it, after
// the pending cap.
func (s *Server) requestRoom(ctx context.Context, q *store.Q, host int64, now time.Time) error {
	n, err := q.CountWaitedRequests(ctx, host, now.Add(-time.Hour))
	if err != nil {
		return err
	}
	if n >= RequestsPerHour {
		return &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, fmt.Sprintf("this host made %d requests that waited for the owner in the last hour: wait, or ask the owner directly", RequestsPerHour)}
	}
	return nil
}
