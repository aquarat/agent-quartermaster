package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/secretfile"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// maxAPNSKeyBytes bounds the provider key file (an Apple .p8 is about 250 bytes).
const maxAPNSKeyBytes = 8 << 10

// Pending rows are the durable queue. Re-scan after restart, on every wakeup
// and periodically (including when a post-commit signal was lost).
type applePush struct {
	cfg        config.APNS
	key        *ecdsa.PrivateKey
	client     *http.Client
	mu         sync.Mutex
	issued     time.Time
	bearer     string
	cancel     context.CancelFunc // set once the loop runs (runApple)
	stopped    bool
	wake, done chan struct{}
}

func (s *Server) startApple(injected *http.Client) error {
	c := s.cfg.APNS
	// Like the Cloudflare token files: owned by aqmasd's uid, mode 0600 or 0400, one link and
	// no symbolic link on the way. Errors name the file, never its contents.
	raw, err := secretfile.Read(c.File, false, maxAPNSKeyBytes)
	if err != nil {
		return fmt.Errorf("apns key_file: %w", err)
	}
	defer clear(raw)
	key, err := jwt.ParseECPrivateKeyFromPEM(raw)
	if err != nil || key.Curve != elliptic.P256() {
		return errors.New("apns requires a P-256 provider key")
	}
	if err := s.store.InitApple(); err != nil {
		return err
	}
	s.apple = &applePush{cfg: c, key: key, wake: make(chan struct{}, 1), done: make(chan struct{}),
		client: &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if injected != nil && injected.Transport != nil {
		s.apple.client.Transport = injected.Transport
	}
	return nil
}

// runApple starts the delivery loop. Run calls it once it holds the data directory, like the
// sweeper: an aqmasd that only got as far as New (a second one on the same data, a start that
// fails) never sends. The loop ends with ctx or Close.
func (s *Server) runApple(ctx context.Context) {
	a := s.apple
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped || a.cancel != nil {
		return
	}
	ctx, a.cancel = context.WithCancel(ctx)
	go s.appleLoop(ctx)
}

// stop ends the loop, if it runs, and waits for it.
func (a *applePush) stop() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.stopped = true
	cancel := a.cancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
		<-a.done
	}
}

func (a *applePush) channel() string { return a.cfg.Environment + ":" + a.cfg.Topic }

func (s *Server) wakeApple() {
	if a := s.apple; a != nil {
		select {
		case a.wake <- struct{}{}:
		default:
		}
	}
}

func (s *Server) mobilePending(ctx context.Context) ([]store.PendingNote, error) {
	snap, err := s.store.Q().PendingSnapshot(ctx, s.now(), config.InspectUser, secs(s.cfg.TTL.PendingExpirySeconds), ProposalTTL)
	if err != nil {
		return nil, err
	}
	return s.asListed(snap), nil
}

func (s *Server) mobileInbox(w http.ResponseWriter, r *http.Request, _ string) {
	if s.push == nil {
		s.writeErr(w, r, errConflict("not serving approvals"))
		return
	}
	snap, err := s.mobilePending(r.Context())
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	list := make([]map[string]any, 0, len(snap))
	for _, n := range snap {
		list = append(list, map[string]any{"id": n.ID, "host": cleanHost(n.Host), "kind": n.Kind, "expires": n.Until})
	}
	channel := ""
	if s.apple != nil {
		channel = s.apple.channel()
	}
	writeJSON(w, 200, map[string]any{"pending": list, "channel": channel})
}

// Like Web Push, enrollment requires the owner's Access-bound UI session,
// an audit entry and an independent notification. Never return or log tokens.
func (s *Server) mobileDevice(w http.ResponseWriter, r *http.Request, _ string) {
	a := s.apple
	if a == nil {
		s.writeErr(w, r, errConflict("Apple notifications unavailable"))
		return
	}
	var in struct{ Channel, Installation, Token string }
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	ctx, op := r.Context(), r.PathValue("action")
	id, err := hex.DecodeString(in.Installation)
	if err != nil || len(id) != 16 || hex.EncodeToString(id) != in.Installation || in.Channel != a.channel() {
		s.writeErr(w, r, errBad("invalid installation or APNs channel"))
		return
	}
	var token string
	err = s.store.DB().QueryRowContext(ctx, "SELECT token FROM apple_devices WHERE channel=? AND installation=?", in.Channel, in.Installation).Scan(&token)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.writeErr(w, r, err)
		return
	}
	switch op {
	case "test":
		if token == "" {
			s.writeErr(w, r, errConflict("register this device first"))
			return
		}
		if !s.testAllowed("apple") {
			s.writeErr(w, r, &apiErr{429, "rate_limited", "wait before another test"})
			return
		}
		if a.send(ctx, token, "", s.now().Add(time.Minute)) != accepted {
			s.writeErr(w, r, errConflict("Apple did not accept the test"))
			return
		}
	case "register", "remove":
		if op == "register" {
			b, e := hex.DecodeString(in.Token)
			if e != nil || len(b) < 16 || len(b) > 256 || hex.EncodeToString(b) != in.Token {
				s.writeErr(w, r, errBad("invalid APNs token"))
				return
			}
		} else {
			in.Token = ""
		}
		if token != in.Token {
			if !s.push.changeAllowed() {
				s.writeErr(w, r, errTooManyChanges())
				return
			}
			err = s.store.Tx(ctx, func(q *store.Q) error {
				if err := q.ReplaceAppleDevice(ctx, in.Channel, in.Installation, in.Token); err != nil {
					return err
				}
				return q.Audit(ctx, s.now(), "owner", "apple_"+op, "notifications", "")
			})
			if err != nil {
				s.writeErr(w, r, errConflict("could not update Apple notification registration"))
				return
			}
			s.settingsNotice("Apple notification device: "+op, "")
			s.wakeApple()
		}
	default:
		s.writeErr(w, r, errBad("unknown device operation"))
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *applePush) authorization() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.issued) >= 45*time.Minute {
		now := time.Now()
		t := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iss": a.cfg.Team, "iat": now.Unix()})
		t.Header["kid"] = a.cfg.Key
		signed, err := t.SignedString(a.key)
		if err != nil {
			return "", err
		}
		a.issued, a.bearer = now, signed
	}
	return "bearer " + a.bearer, nil
}

type appleResult int

const (
	retryApple appleResult = iota
	accepted
	retired
)

func (a *applePush) send(ctx context.Context, token, id string, until time.Time) appleResult {
	base := "https://api.push.apple.com"
	if a.cfg.Environment == "sandbox" {
		base = "https://api.sandbox.push.apple.com"
	}
	alert := "An approval is waiting."
	if id == "" {
		alert = "Test notification received."
	}
	body, _ := json.Marshal(map[string]any{"aps": map[string]any{"alert": alert, "sound": "default", "thread-id": "approvals"}, "request": id})
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/3/device/"+token, bytes.NewReader(body))
	if err != nil {
		return retryApple
	}
	auth, err := a.authorization()
	if err != nil {
		return retryApple
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("apns-topic", a.cfg.Topic)
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("apns-expiration", strconv.FormatInt(until.Unix(), 10))
	if id != "" {
		req.Header.Set("apns-collapse-id", id)
	}
	// A transport error can contain the device token; don't propagate it.
	res, err := a.client.Do(req)
	if err != nil {
		return retryApple
	}
	defer res.Body.Close()
	var info struct{ Reason string }
	_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&info)
	if res.StatusCode == 200 {
		return accepted
	}
	if res.StatusCode == 410 || res.StatusCode == 400 && info.Reason == "BadDeviceToken" {
		return retired
	}
	return retryApple
}

func (s *Server) appleLoop(ctx context.Context) {
	a := s.apple
	defer close(a.done)
	defer a.client.CloseIdleConnections()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		if err := s.flushApple(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("APNs delivery incomplete; will retry pending requests")
		}
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
		case <-t.C:
		}
	}
}

func (s *Server) flushApple(ctx context.Context) error {
	db, a := s.store.DB(), s.apple
	if _, err := db.ExecContext(ctx, "DELETE FROM apple_sent WHERE until_ms<=?", s.now().UnixMilli()); err != nil {
		return err
	}
	pending, err := s.mobilePending(ctx)
	if err != nil {
		return err
	}
	var failed error
	for _, n := range pending {
		if !validCardID(n.ID) {
			continue
		}
		rows, err := db.QueryContext(ctx, `SELECT installation,token FROM apple_devices d WHERE channel=? AND NOT EXISTS
			(SELECT 1 FROM apple_sent WHERE channel=d.channel AND installation=d.installation AND request=?)`, a.channel(), n.ID)
		if err != nil {
			return err
		}
		devices := map[string]string{}
		for rows.Next() {
			var id, token string
			if err := rows.Scan(&id, &token); err != nil {
				rows.Close()
				return err
			}
			devices[id] = token
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for id, token := range devices {
			if n.Until <= s.now().UnixMilli() {
				break
			}
			switch a.send(ctx, token, n.ID, time.UnixMilli(n.Until)) {
			case accepted:
				_, err = db.ExecContext(ctx, `INSERT OR IGNORE INTO apple_sent SELECT channel,installation,?,? FROM apple_devices
					WHERE channel=? AND installation=? AND token=?`, n.ID, n.Until, a.channel(), id, token)
			case retired:
				_, err = db.ExecContext(ctx, "DELETE FROM apple_devices WHERE channel=? AND installation=? AND token=?", a.channel(), id, token)
			default:
				failed = errors.New("APNs unavailable")
			}
			if err != nil {
				return err
			}
		}
	}
	return failed
}
