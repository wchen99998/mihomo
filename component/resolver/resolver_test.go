package resolver

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/trie"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestHostsSearchEmptyDomainZeroAllocs(t *testing.T) {
	h := NewHosts(trie.New[HostValue]())
	allocs := testing.AllocsPerRun(100, func() {
		v, ok := h.Search("", true)
		if v != nil || ok {
			t.Fatal("expected nil, false for empty domain")
		}
	})
	require.Equal(t, float64(0), allocs)
}

func TestPickPreferredIP(t *testing.T) {
	v4a := netip.MustParseAddr("1.1.1.1")
	v4b := netip.MustParseAddr("8.8.8.8")
	v6a := netip.MustParseAddr("2606:4700::1")

	mixed := []netip.Addr{v6a, v4a, v4b}
	for i := 0; i < 32; i++ {
		got := pickPreferredIP(mixed, false)
		require.True(t, got.Is4())
	}
	for i := 0; i < 32; i++ {
		got := pickPreferredIP(mixed, true)
		require.Equal(t, v6a, got)
	}

	onlyV6 := []netip.Addr{v6a}
	require.Equal(t, v6a, pickPreferredIP(onlyV6, false))

	onlyV4 := []netip.Addr{v4a, v4b}
	require.True(t, pickPreferredIP(onlyV4, true).Is4())

	allocs := testing.AllocsPerRun(100, func() {
		_ = pickPreferredIP(mixed, false)
	})
	require.Equal(t, float64(0), allocs)
}

func TestRelayDnsConnFraming(t *testing.T) {
	prevService := DefaultService
	defer func() { DefaultService = prevService }()
	DefaultService = nil // triggers SERVFAIL reply cleanly without network

	c1, c2 := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- RelayDnsConn(context.Background(), c2, time.Second)
	}()

	req := new(D.Msg)
	req.SetQuestion("example.com.", D.TypeA)
	wire, err := req.Pack()
	require.NoError(t, err)

	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(wire)))
	_, err = c1.Write(hdr[:])
	require.NoError(t, err)
	_, err = c1.Write(wire)
	require.NoError(t, err)

	_, err = io.ReadFull(c1, hdr[:])
	require.NoError(t, err)
	respLen := binary.BigEndian.Uint16(hdr[:])
	respWire := make([]byte, respLen)
	_, err = io.ReadFull(c1, respWire)
	require.NoError(t, err)

	var resp D.Msg
	require.NoError(t, resp.Unpack(respWire))
	require.Equal(t, req.Id, resp.Id)
	require.Equal(t, D.RcodeServerFailure, resp.Rcode)

	require.NoError(t, c1.Close())
	require.NoError(t, <-done)
}
