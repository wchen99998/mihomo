//go:build !windows

package packet

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEnhanceUDPConnRawConnInitRaceAndError(t *testing.T) {
	// Closed UDPConn returns an error from SyscallConn() rather than panicking on nil RawConn.
	closedConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	require.NoError(t, closedConn.Close())

	epc := NewEnhancePacketConn(closedConn)
	_, _, _, err = epc.WaitReadFrom()
	require.Error(t, err)

	// Concurrent first WaitReadFrom calls must not race on rawConn initialization.
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer srv.Close()

	cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer cli.Close()

	srvEPC := NewEnhancePacketConn(srv)
	require.NoError(t, srv.SetReadDeadline(time.Now().Add(time.Second)))

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data, put, _, err := srvEPC.WaitReadFrom()
			if err == nil && put != nil {
				require.NotEmpty(t, data)
				put()
			}
		}()
	}
	for i := 0; i < 4; i++ {
		_, err := cli.WriteToUDP([]byte("ping"), srv.LocalAddr().(*net.UDPAddr))
		require.NoError(t, err)
	}
	wg.Wait()
}
