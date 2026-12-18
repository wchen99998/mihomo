package sniffer

import (
	"net"
	"net/netip"
	"sync"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

type noopPacketSender struct{}

func (noopPacketSender) Send(C.PacketAdapter)                       {}
func (noopPacketSender) Process(C.PacketConn, C.WriteBackProxy)     {}
func (noopPacketSender) DoSniff(*C.Metadata) error                  { return nil }
func (noopPacketSender) Close()                                     {}
func (noopPacketSender) AddMapping(*C.Metadata, *C.Metadata)        {}
func (noopPacketSender) RestoreReadFrom(addr netip.Addr) netip.Addr { return addr }

type dummyPacketAdapter struct {
	data []byte
}

func (d dummyPacketAdapter) Data() []byte                            { return d.data }
func (d dummyPacketAdapter) WriteBack([]byte, net.Addr) (int, error) { return 0, nil }
func (d dummyPacketAdapter) Drop()                                   {}
func (d dummyPacketAdapter) LocalAddr() net.Addr                     { return nil }
func (d dummyPacketAdapter) Metadata() *C.Metadata                   { return &C.Metadata{} }
func (d dummyPacketAdapter) Key() string                             { return "k" }

func TestQUICPacketSenderClosedFastPathAndKeyRelease(t *testing.T) {
	q := &quicPacketSender{
		PacketSender: noopPacketSender{},
		replaceDomain: func(metadata *C.Metadata, host string) {
			metadata.Host = host
		},
		done: make(chan struct{}),
		initialKeys: []quicInitialKey{
			{destConnID: []byte{1, 2, 3, 4}},
		},
		result: "example.com",
	}

	q.close()
	if !q.closed || !q.isClosed.Load() {
		t.Fatal("expected q.closed and q.isClosed to be true")
	}
	if q.initialKeys != nil {
		t.Fatal("expected q.initialKeys to be nil after close")
	}

	meta := &C.Metadata{}
	if err := q.DoSniff(meta); err != nil {
		t.Fatalf("DoSniff failed: %v", err)
	}
	if meta.Host != "example.com" {
		t.Fatalf("expected replaced host example.com, got %q", meta.Host)
	}

	// Concurrent Send + Close after close must be race-free.
	pkt := dummyPacketAdapter{data: []byte{0x40, 1, 2, 3}}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				q.Send(pkt)
				q.Close()
			}
		}()
	}
	wg.Wait()
}

func BenchmarkQUICDoSniffAlreadyDone(b *testing.B) {
	q := &quicPacketSender{
		PacketSender:  noopPacketSender{},
		replaceDomain: func(*C.Metadata, string) {},
		done:          make(chan struct{}),
		result:        "example.com",
	}
	q.close()
	meta := &C.Metadata{}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := q.DoSniff(meta); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkQUICSendAfterClose(b *testing.B) {
	q := &quicPacketSender{
		PacketSender:  noopPacketSender{},
		replaceDomain: func(*C.Metadata, string) {},
		done:          make(chan struct{}),
	}
	q.close()
	var pkt C.PacketAdapter = dummyPacketAdapter{data: []byte{0x40, 1, 2, 3}}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q.Send(pkt)
	}
}

func BenchmarkReplaceDomainDebugDisabled(b *testing.B) {
	prevLevel := log.Level()
	log.SetLevel(log.INFO)
	defer log.SetLevel(prevLevel)

	meta := &C.Metadata{
		NetWork: C.TCP,
		SrcIP:   netip.MustParseAddr("192.168.1.2"),
		SrcPort: 54321,
		DstIP:   netip.MustParseAddr("93.184.216.34"),
		DstPort: 443,
		Process: "curl",
		Uid:     1000,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		meta.Host = ""
		meta.DstIP = netip.MustParseAddr("93.184.216.34")
		replaceDomain(meta, "example.com", true)
	}
}
