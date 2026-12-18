package hysteria2_realm

import (
	"context"
	"testing"
	"time"
)

func TestReaper_ParksWhenEmptyAndRearmsOnInsert(t *testing.T) {
	srv := newServer(serverConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.reaperWithInterval(ctx, 15*time.Millisecond)
	}()

	insertExpiring := func(id, realm string, ttl time.Duration) *session {
		sess := &session{
			id:       id,
			realmID:  realm,
			expires:  time.Now().Add(ttl),
			events:   make(chan sessionEvent, eventsBufferSize),
			done:     make(chan struct{}),
			clientIP: "127.0.0.1",
			pending:  make(map[string]chan punchResponsePayload),
		}
		srv.mu.Lock()
		srv.realms[realm] = sess
		srv.sessions[id] = sess
		srv.ipCounts[sess.clientIP]++
		srv.mu.Unlock()
		srv.notifyReaper()
		return sess
	}

	// 1. Insert first session while reaper is parked; verify it expires & gets reaped.
	s1 := insertExpiring("sess-1", "realm-1", 30*time.Millisecond)
	select {
	case <-s1.done:
	case <-time.After(2 * time.Second):
		t.Fatal("first session was not reaped")
	}

	// Allow reaper to observe empty sessions map and park its ticker.
	time.Sleep(50 * time.Millisecond)

	// 2. Insert second session after parking; verify reaper wakes, rearms, and reaps it too.
	s2 := insertExpiring("sess-2", "realm-2", 30*time.Millisecond)
	select {
	case <-s2.done:
	case <-time.After(2 * time.Second):
		t.Fatal("second session was not reaped after parking")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reaper goroutine did not exit on cancel")
	}
}
