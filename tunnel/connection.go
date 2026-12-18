package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

const udpDeadlineRefreshInterval = time.Second

// udpDeadlineMonoBase anchors monotonic elapsed nanoseconds so backward wall-clock
// adjustments (e.g. NTP step) cannot suppress UDP read-deadline refreshes.
var udpDeadlineMonoBase = time.Now()

type udpDeadlineTracker struct {
	mu          sync.Mutex
	lastRefresh atomic.Int64
}

func (u *udpDeadlineTracker) init(pc C.PacketConn) {
	u.mu.Lock()
	now := time.Now()
	_ = pc.SetReadDeadline(now.Add(udpTimeout))
	u.lastRefresh.Store(int64(now.Sub(udpDeadlineMonoBase)) + 1)
	u.mu.Unlock()
}

func (u *udpDeadlineTracker) refresh(pc C.PacketConn) {
	if u == nil {
		_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))
		return
	}
	quarter := udpTimeout / 4
	if quarter <= 0 {
		u.mu.Lock()
		_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))
		u.mu.Unlock()
		return
	}
	interval := udpDeadlineRefreshInterval
	if quarter < interval {
		interval = quarter
	}
	now := time.Now()
	nowMono := int64(now.Sub(udpDeadlineMonoBase)) + 1
	last := u.lastRefresh.Load()
	if last != 0 && nowMono >= last && nowMono-last < int64(interval) {
		return
	}
	u.mu.Lock()
	now = time.Now()
	nowMono = int64(now.Sub(udpDeadlineMonoBase)) + 1
	last = u.lastRefresh.Load()
	if last == 0 || nowMono < last || nowMono-last >= int64(interval) {
		_ = pc.SetReadDeadline(now.Add(udpTimeout))
		u.lastRefresh.Store(nowMono)
	}
	u.mu.Unlock()
}

type packetSender struct {
	ctx    context.Context
	cancel context.CancelFunc
	ch     chan C.PacketAdapter

	deadlineTracker udpDeadlineTracker

	// single-goroutine cache for processPacket (only accessed from Process)
	lastHost    string
	lastDstIP   netip.Addr
	lastDstPort uint16
	lastUDPAddr *net.UDPAddr

	// destination NAT mapping
	originToTarget map[string]netip.Addr
	targetToOrigin map[netip.Addr]netip.Addr
	mappingMutex   sync.RWMutex
}

// newPacketSender return a chan based *packetSender
// It ensures that packets can be sent sequentially and without blocking
func newPacketSender() *packetSender {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan C.PacketAdapter, senderCapacity)
	return &packetSender{
		ctx:    ctx,
		cancel: cancel,
		ch:     ch,

		originToTarget: make(map[string]netip.Addr),
		targetToOrigin: make(map[netip.Addr]netip.Addr),
	}
}

func (s *packetSender) AddMapping(originMetadata *C.Metadata, metadata *C.Metadata) {
	s.mappingMutex.Lock()
	defer s.mappingMutex.Unlock()
	originKey := originMetadata.String()
	originAddr := originMetadata.DstIP
	targetAddr := metadata.DstIP
	if addr := s.originToTarget[originKey]; !addr.IsValid() { // overwrite only if the record is illegal
		s.originToTarget[originKey] = targetAddr
	}
	if addr := s.targetToOrigin[targetAddr]; !addr.IsValid() { // overwrite only if the record is illegal
		s.targetToOrigin[targetAddr] = originAddr
	}
}

func (s *packetSender) RestoreReadFrom(addr netip.Addr) netip.Addr {
	s.mappingMutex.RLock()
	defer s.mappingMutex.RUnlock()
	if originAddr := s.targetToOrigin[addr]; originAddr.IsValid() {
		return originAddr
	}
	return addr
}

func (s *packetSender) processPacket(pc C.PacketConn, packet C.PacketAdapter) {
	defer packet.Drop()
	metadata := packet.Metadata()

	var addr *net.UDPAddr
	if s.lastUDPAddr != nil &&
		metadata.DstPort == s.lastDstPort &&
		metadata.DstIP == s.lastDstIP &&
		metadata.Host == s.lastHost {
		addr = s.lastUDPAddr
	} else {
		s.mappingMutex.RLock()
		targetAddr := s.originToTarget[metadata.String()]
		s.mappingMutex.RUnlock()

		if targetAddr.IsValid() {
			addr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(targetAddr, metadata.DstPort))
		}

		if addr == nil {
			originMetadata := metadata  // save origin metadata
			metadata = metadata.Clone() // don't modify PacketAdapter's metadata

			_ = preHandleMetadata(metadata) // error was pre-checked
			metadata = metadata.Pure()
			if metadata.Host != "" {
				// TODO: ResolveUDP may take a long time to block the Process loop
				//       but we want keep sequence sending so can't open a new goroutine
				if err := pc.ResolveUDP(s.ctx, metadata); err != nil {
					log.Warnln("[UDP] Resolve Ip error: %s", err)
					return
				}
			}

			if !metadata.DstIP.IsValid() {
				log.Warnln("[UDP] Destination ip not valid: %#v", metadata)
				return
			}
			s.AddMapping(originMetadata, metadata)
			addr = metadata.UDPAddr()
		}

		if addr != nil {
			orig := packet.Metadata()
			s.lastHost = orig.Host
			s.lastDstIP = orig.DstIP
			s.lastDstPort = orig.DstPort
			s.lastUDPAddr = addr
		}
	}
	_ = handleUDPToRemote(packet, pc, addr, &s.deadlineTracker)
}

func (s *packetSender) Process(pc C.PacketConn, proxy C.WriteBackProxy) {
	for {
		select {
		case <-s.ctx.Done():
			return // sender closed
		case packet := <-s.ch:
			if proxy != nil {
				proxy.UpdateWriteBack(packet)
			}
			s.processPacket(pc, packet)
		}
	}
}

func (s *packetSender) dropAll() {
	for {
		select {
		case data := <-s.ch:
			data.Drop() // drop all data still in chan
		default:
			return // no data, exit goroutine
		}
	}
}

func (s *packetSender) Send(packet C.PacketAdapter) {
	select {
	case <-s.ctx.Done():
		packet.Drop() // sender closed before Send()
		return
	default:
	}

	select {
	case s.ch <- packet:
		// put ok, so don't drop packet, will process by other side of chan
	case <-s.ctx.Done():
		packet.Drop() // sender closed when putting data to chan
	default:
		packet.Drop() // chan is full
	}
}

func (s *packetSender) Close() {
	s.cancel()
	s.dropAll()
}

func (s *packetSender) DoSniff(metadata *C.Metadata) error { return nil }

func handleUDPToRemote(packet C.UDPPacket, pc C.PacketConn, addr *net.UDPAddr, deadlineTracker *udpDeadlineTracker) error {
	if addr == nil {
		return errors.New("udp addr invalid")
	}

	if _, err := pc.WriteTo(packet.Data(), addr); err != nil {
		return err
	}
	// reset timeout (coalesced to avoid per-packet syscall/timer churn)
	deadlineTracker.refresh(pc)

	return nil
}

func handleUDPToLocal(writeBack C.WriteBack, pc C.PacketConn, sender C.PacketSender, key string, oAddrPort netip.AddrPort, deadlineTracker *udpDeadlineTracker) {
	defer func() {
		sender.Close()
		_ = pc.Close()
		closeAllLocalCoon(key)
		natTable.Delete(key)
	}()

	for {
		deadlineTracker.refresh(pc)
		data, put, from, err := pc.WaitReadFrom()
		if err != nil {
			if put != nil {
				put()
			}
			return
		}

		fromUDPAddr, isUDPAddr := from.(*net.UDPAddr)
		if !isUDPAddr {
			fromUDPAddr = net.UDPAddrFromAddrPort(oAddrPort) // oAddrPort was Unmapped
			log.Warnln("server return a [%T](%s) which isn't a *net.UDPAddr, force replace to (%s), this may be caused by a wrongly implemented server", from, from, oAddrPort)
		} else if fromUDPAddr == nil {
			fromUDPAddr = net.UDPAddrFromAddrPort(oAddrPort) // oAddrPort was Unmapped
			log.Warnln("server return a nil *net.UDPAddr, force replace to (%s), this may be caused by a wrongly implemented server", oAddrPort)
		}

		fromAddrPort := fromUDPAddr.AddrPort()
		fromAddr := fromAddrPort.Addr().Unmap()

		// restore DestinationNAT
		restoredAddr := sender.RestoreReadFrom(fromAddr).Unmap()

		writeBackAddr := fromUDPAddr
		if restoredAddr != fromAddr || fromAddrPort.Addr().Is4In6() {
			writeBackAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(restoredAddr, fromAddrPort.Port()))
		}

		_, err = writeBack.WriteBack(data, writeBackAddr)
		if put != nil {
			put()
		}
		if err != nil {
			return
		}
	}
}

func closeAllLocalCoon(lAddr string) {
	natTable.RangeForLocalConn(lAddr, func(key string, value *net.UDPConn) bool {
		conn := value

		conn.Close()
		log.Debugln("Closing TProxy local conn... lAddr=%s rAddr=%s", lAddr, key)
		return true
	})
}

func handleSocket(inbound, outbound net.Conn) {
	N.Relay(inbound, outbound)
}
