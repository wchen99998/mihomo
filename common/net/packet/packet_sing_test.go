package packet

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/bufio"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

type fakeSingWaitPacketConn struct {
	initCalls atomic.Int32
	mu        sync.Mutex
	dests     []M.Socksaddr
	idx       int
}

func (f *fakeSingWaitPacketConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	f.initCalls.Add(1)
	return false
}

func (f *fakeSingWaitPacketConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	f.mu.Lock()
	d := f.dests[f.idx%len(f.dests)]
	f.idx++
	f.mu.Unlock()
	b := buf.NewSize(16)
	_, _ = b.Write([]byte("pkt"))
	return b, d, nil
}

func (f *fakeSingWaitPacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, nil
}
func (f *fakeSingWaitPacketConn) WritePacket(b *buf.Buffer, d M.Socksaddr) error { return nil }
func (f *fakeSingWaitPacketConn) ReadFrom(p []byte) (int, net.Addr, error)       { return 0, nil, nil }
func (f *fakeSingWaitPacketConn) WriteTo(p []byte, a net.Addr) (int, error)      { return len(p), nil }
func (f *fakeSingWaitPacketConn) Close() error                                   { return nil }
func (f *fakeSingWaitPacketConn) LocalAddr() net.Addr                            { return &net.UDPAddr{} }
func (f *fakeSingWaitPacketConn) SetDeadline(t time.Time) error                  { return nil }
func (f *fakeSingWaitPacketConn) SetReadDeadline(t time.Time) error              { return nil }
func (f *fakeSingWaitPacketConn) SetWriteDeadline(t time.Time) error             { return nil }

func TestEnhanceSingPacketConn_WaitReadFrom_InitOnceAndFreshOwnedAddr(t *testing.T) {
	d1 := M.SocksaddrFrom(netip.MustParseAddr("8.8.8.8"), 53)
	d2 := M.SocksaddrFrom(netip.MustParseAddr("1.1.1.1"), 53)
	dFqdn := M.ParseSocksaddrHostPort("dns.google", 53)

	fake := &fakeSingWaitPacketConn{dests: []M.Socksaddr{d1, d1, d2, dFqdn}}
	epc := newEnhanceSingPacketConn(fake)

	if got := fake.initCalls.Load(); got != 1 {
		t.Fatalf("expected InitializeReadWaiter called once in constructor, got %d", got)
	}

	_, put1, a1, err := epc.WaitReadFrom()
	if err != nil {
		t.Fatal(err)
	}
	put1()
	// Mutating returned *net.UDPAddr / IP must NOT affect subsequent reads.
	u1 := a1.(*net.UDPAddr)
	u1.IP[0] ^= 0xFF
	u1.Port = 9999

	_, put2, a2, err := epc.WaitReadFrom()
	if err != nil {
		t.Fatal(err)
	}
	put2()
	if a2.String() != "8.8.8.8:53" {
		t.Fatalf("caller mutation leaked into subsequent read: got %s, want 8.8.8.8:53", a2.String())
	}

	_, put3, a3, err := epc.WaitReadFrom()
	if err != nil {
		t.Fatal(err)
	}
	put3()
	if a3.String() != "1.1.1.1:53" {
		t.Fatalf("expected 1.1.1.1:53, got %s", a3.String())
	}

	_, put4, a4, err := epc.WaitReadFrom()
	if err != nil {
		t.Fatal(err)
	}
	put4()
	if a4.String() != "dns.google:53" {
		t.Fatalf("expected dns.google:53, got %s", a4.String())
	}

	if got := fake.initCalls.Load(); got != 1 {
		t.Fatalf("InitializeReadWaiter should not be re-called per packet, got %d", got)
	}
}

func TestEnhanceSingPacketConn_RealUDPWaiter_ConcurrentReadRace(t *testing.T) {
	srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()

	cliUDP, err := net.DialUDP("udp", nil, srvUDP.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Close()

	epc := newEnhanceSingPacketConn(bufio.NewPacketConn(srvUDP))
	if epc.packetReadWaiter == nil {
		t.Fatalf("expected real syscallPacketReadWaiter on *net.UDPConn")
	}

	const totalPackets = 64
	go func() {
		payload := []byte("hello-udp-waiter")
		for i := 0; i < totalPackets; i++ {
			_, _ = cliUDP.Write(payload)
		}
	}()

	var received atomic.Int32
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if received.Add(1) > totalPackets {
					return
				}
				data, put, addr, err := epc.WaitReadFrom()
				if err != nil {
					t.Errorf("WaitReadFrom: %v", err)
					return
				}
				if string(data) != "hello-udp-waiter" || addr == nil {
					t.Errorf("unexpected packet data=%q addr=%v", data, addr)
				}
				put()
			}
		}()
	}
	wg.Wait()
}
