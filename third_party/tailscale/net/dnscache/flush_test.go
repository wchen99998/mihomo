package dnscache

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolverFlushAndFlushGlobal(t *testing.T) {
	var calls atomic.Int32
	r := &Resolver{
		LookupIPForTest: func(ctx context.Context, host string) ([]netip.Addr, error) {
			n := calls.Add(1)
			return []netip.Addr{netip.AddrFrom4([4]byte{198, 51, 100, byte(n)})}, nil
		},
		TTL:         time.Minute,
		UseLastGood: true,
	}

	ctx := context.Background()
	ip1, _, _, err := r.LookupIP(ctx, "example.test")
	if err != nil {
		t.Fatalf("first LookupIP: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}

	// Cached hit should not invoke resolver again.
	ip2, _, _, err := r.LookupIP(ctx, "example.test")
	if err != nil {
		t.Fatalf("cached LookupIP: %v", err)
	}
	if ip2 != ip1 || calls.Load() != 1 {
		t.Fatalf("expected cached hit ip=%v calls=%d", ip2, calls.Load())
	}

	// Per-resolver Flush forces re-lookup.
	r.Flush()
	ip3, _, _, err := r.LookupIP(ctx, "example.test")
	if err != nil {
		t.Fatalf("post-Flush LookupIP: %v", err)
	}
	if ip3 == ip1 || calls.Load() != 2 {
		t.Fatalf("expected fresh lookup after Flush: ip3=%v calls=%d", ip3, calls.Load())
	}

	// Global FlushGlobal invalidates all resolvers.
	FlushGlobal()
	ip4, _, _, err := r.LookupIP(ctx, "example.test")
	if err != nil {
		t.Fatalf("post-FlushGlobal LookupIP: %v", err)
	}
	if ip4 == ip3 || calls.Load() != 3 {
		t.Fatalf("expected fresh lookup after FlushGlobal: ip4=%v calls=%d", ip4, calls.Load())
	}
}

func TestResolverFlushInFlightRace(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flush func(r *Resolver)
	}{
		{name: "local-flush", flush: func(r *Resolver) { r.Flush() }},
		{name: "global-flush", flush: func(r *Resolver) { FlushGlobal() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldIP := netip.MustParseAddr("198.51.100.1")
			newIP := netip.MustParseAddr("198.51.100.2")

			firstStarted := make(chan struct{})
			unblockFirst := make(chan struct{})
			var callNum atomic.Int32

			r := &Resolver{
				LookupIPForTest: func(ctx context.Context, host string) ([]netip.Addr, error) {
					if callNum.Add(1) == 1 {
						close(firstStarted)
						<-unblockFirst
						return []netip.Addr{oldIP}, nil
					}
					return []netip.Addr{newIP}, nil
				},
				TTL: time.Minute,
			}

			firstDone := make(chan error, 1)
			go func() {
				_, _, _, err := r.LookupIP(context.Background(), "race.example.test")
				firstDone <- err
			}()

			<-firstStarted
			// Flush while the first lookup is in flight.
			tc.flush(r)

			// A new lookup must NOT join the pre-flush singleflight; it gets newIP.
			got2, _, _, err := r.LookupIP(context.Background(), "race.example.test")
			if err != nil {
				t.Fatalf("post-flush LookupIP: %v", err)
			}
			if got2 != newIP {
				t.Fatalf("post-flush LookupIP = %v; want %v", got2, newIP)
			}

			// Now let the stale first lookup complete.
			close(unblockFirst)
			if err := <-firstDone; err != nil {
				t.Fatalf("first LookupIP: %v", err)
			}

			// Subsequent cached lookup must still return newIP, NOT stale oldIP.
			got3, _, _, err := r.LookupIP(context.Background(), "race.example.test")
			if err != nil {
				t.Fatalf("subsequent LookupIP: %v", err)
			}
			if got3 != newIP {
				t.Fatalf("cache polluted by stale in-flight lookup: got %v, want %v", got3, newIP)
			}
		})
	}
}
