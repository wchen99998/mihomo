package sing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/mihomo/log"

	"github.com/gofrs/uuid/v5"
	mux "github.com/metacubex/sing-mux"
	vmess "github.com/metacubex/sing-vmess"
	"github.com/metacubex/sing-vmess/packetaddr"
	"github.com/metacubex/sing/common"
	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/bufio"
	"github.com/metacubex/sing/common/bufio/deadline"
	E "github.com/metacubex/sing/common/exceptions"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
	"github.com/metacubex/sing/common/uot"
)

const UDPTimeout = 5 * time.Minute
const ICMPTimeout = 10 * time.Second

type ListenerConfig struct {
	Tunnel                 C.Tunnel
	Type                   C.Type
	Additions              []inbound.Addition
	UDPTimeout             time.Duration
	MuxOption              MuxOption
	DestinationAwareUDPNAT bool
}

type MuxOption struct {
	Padding bool          `yaml:"padding" json:"padding,omitempty"`
	Brutal  BrutalOptions `yaml:"brutal" json:"brutal,omitempty"`
}

type BrutalOptions struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Up      string `yaml:"up" json:"up,omitempty"`
	Down    string `yaml:"down" json:"down,omitempty"`
}

type ListenerHandler struct {
	ListenerConfig
	handlerId    uuid.UUID
	handlerIdStr string
	muxService   *mux.Service
}

func UpstreamMetadata(metadata M.Metadata) M.Metadata {
	return M.Metadata{
		Source:      metadata.Source,
		Destination: metadata.Destination,
	}
}

func ConvertMetadata(metadata *C.Metadata) M.Metadata {
	return M.Metadata{
		Protocol:    metadata.Type.String(),
		Source:      M.SocksaddrFrom(metadata.SrcIP, metadata.SrcPort),
		Destination: M.ParseSocksaddrHostPort(metadata.String(), metadata.DstPort),
	}
}

func NewListenerHandler(lc ListenerConfig) (h *ListenerHandler, err error) {
	h = &ListenerHandler{ListenerConfig: lc}
	h.handlerId = utils.NewUUIDV4()
	h.handlerIdStr = h.handlerId.String()
	h.muxService, err = mux.NewService(mux.ServiceOptions{
		NewStreamContext: func(ctx context.Context, conn net.Conn) context.Context {
			return ctx
		},
		Logger:  log.SingInfoToDebugLogger, // convert sing-mux info log to debug
		Handler: h,
		Padding: lc.MuxOption.Padding,
		Brutal: mux.BrutalOptions{
			Enabled:    lc.MuxOption.Brutal.Enabled,
			SendBPS:    utils.StringToBps(lc.MuxOption.Brutal.Up),
			ReceiveBPS: utils.StringToBps(lc.MuxOption.Brutal.Down),
		},
	})
	return
}

func (h *ListenerHandler) IsSpecialFqdn(fqdn string) bool {
	switch fqdn {
	case mux.Destination.Fqdn,
		vmess.MuxDestination.Fqdn,
		uot.MagicAddress,
		uot.LegacyMagicAddress:
		return true
	default:
		return false
	}
}

func (h *ListenerHandler) ParseSpecialFqdn(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	switch metadata.Destination.Fqdn {
	case mux.Destination.Fqdn:
		return h.muxService.NewConnection(ctx, conn, UpstreamMetadata(metadata))
	case vmess.MuxDestination.Fqdn:
		return vmess.HandleMuxConnection(ctx, conn, metadata, h)
	case uot.MagicAddress:
		request, err := uot.ReadRequest(conn)
		if err != nil {
			return E.Cause(err, "read UoT request")
		}
		metadata.Destination = request.Destination
		return h.NewPacketConnection(ctx, uot.NewConn(conn, *request), metadata)
	case uot.LegacyMagicAddress:
		metadata.Destination = M.Socksaddr{Addr: netip.IPv4Unspecified()}
		return h.NewPacketConnection(ctx, uot.NewConn(conn, uot.Request{}), metadata)
	}
	return errors.New("not special fqdn")
}

func (h *ListenerHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	if h.IsSpecialFqdn(metadata.Destination.Fqdn) {
		return h.ParseSpecialFqdn(ctx, conn, metadata)
	}

	if deadline.NeedAdditionalReadDeadline(conn) {
		conn = N.NewDeadlineConn(conn) // conn from sing should check NeedAdditionalReadDeadline
	}

	cMetadata := &C.Metadata{
		NetWork: C.TCP,
		Type:    h.Type,
	}
	if metadata.Source.IsIP() && metadata.Source.Fqdn == "" {
		cMetadata.RawSrcAddr = metadata.Source.Unwrap().TCPAddr()
	}
	if metadata.Destination.IsIP() && metadata.Destination.Fqdn == "" {
		cMetadata.RawDstAddr = metadata.Destination.Unwrap().TCPAddr()
	}
	inbound.ApplyAdditions(cMetadata, inbound.WithDstAddr(metadata.Destination), inbound.WithSrcAddr(metadata.Source), inbound.WithInAddr(conn.LocalAddr()))
	inbound.ApplyAdditions(cMetadata, h.Additions...)
	inbound.ApplyAdditions(cMetadata, getAdditions(ctx)...)

	h.Tunnel.HandleTCPConn(conn, cMetadata) // this goroutine must exit after conn unused
	return nil
}

func (h *ListenerHandler) NewPacketConnection(ctx context.Context, conn network.PacketConn, metadata M.Metadata) error {
	if metadata.Destination.Fqdn == packetaddr.SeqPacketMagicAddress {
		conn = packetaddr.NewConn(bufio.NewNetPacketConn(conn), M.Socksaddr{})
	}

	connID := utils.NewUUIDV4().String() // make a new SNAT key

	defer func() { _ = conn.Close() }()
	mutex := sync.Mutex{}
	writer := bufio.NewNetPacketWriter(conn) // a new interface to set nil in defer
	defer func() {
		mutex.Lock() // this goroutine must exit after all conn.WritePacket() is not running
		defer mutex.Unlock()
		writer = nil
	}()
	rwOptions := network.ReadWaitOptions{}
	readWaiter, isReadWaiter := bufio.CreatePacketReadWaiter(conn)
	if isReadWaiter {
		readWaiter.InitializeReadWaiter(rwOptions)
	}
	baseRAddr := metadata.Source.UDPAddr()
	rAddr := N.NewCustomAddr(h.Type.String(), connID, baseRAddr) // for tunnel's handleUDPConn
	lAddr := conn.LocalAddr()
	if inAddr := getInAddr(ctx); inAddr != nil {
		lAddr = inAddr
	}
	var rawSrcAddr net.Addr
	if metadata.Source.IsIP() && metadata.Source.Fqdn == "" {
		rawSrcAddr = metadata.Source.Unwrap().UDPAddr()
	}
	srcIP, srcPort := parseSrcSocksaddr(metadata.Source)
	inIP, inPort := parseInAddr(lAddr)
	ctxAdditions := getAdditions(ctx)
	for {
		var (
			buff *buf.Buffer
			dest M.Socksaddr
			err  error
		)
		if isReadWaiter {
			buff, dest, err = readWaiter.WaitReadPacket()
		} else {
			buff = rwOptions.NewPacketBuffer()
			dest, err = conn.ReadPacket(buff)
			if buff != nil {
				rwOptions.PostReturn(buff)
			}
		}
		if err != nil {
			buff.Release()
			if ShouldIgnorePacketError(err) {
				break
			}
			return err
		}
		cPacket := &packet{
			writer: &writer,
			mutex:  &mutex,
			rAddr:  rAddr,
			lAddr:  lAddr,
			buff:   buff,
		}
		h.handlePacketPrecomputed(cPacket, rawSrcAddr, srcIP, srcPort, inIP, inPort, dest, ctxAdditions)
	}
	return nil
}

type localAddr interface {
	LocalAddr() net.Addr
}

type singlePacket struct {
	packet packet
	writer network.NetPacketWriter
	mutex  sync.Mutex
}

func (h *ListenerHandler) NewPacket(ctx context.Context, key netip.AddrPort, buffer *buf.Buffer, metadata M.Metadata, init func(natConn network.PacketConn) network.PacketWriter) {
	sp := &singlePacket{
		writer: bufio.NewNetPacketWriter(init(nil)),
	}
	cPacket := &sp.packet
	cPacket.writer = &sp.writer
	cPacket.mutex = &sp.mutex
	cPacket.buff = buffer
	var rawSrcAddr net.Addr
	if metadata.Source.IsIP() && metadata.Source.Fqdn == "" {
		rawSrcAddr = metadata.Source.Unwrap().UDPAddr()
		cPacket.rAddr = rawSrcAddr
	} else {
		cPacket.rAddr = metadata.Source.UDPAddr()
	}
	if h.Type != C.TUN { // make the handler-related SNAT key for not TUN listener
		connID := h.handlerIdStr
		if connID == "" {
			connID = h.handlerId.String()
		}
		connID = fmt.Sprintf("%s:%s", connID, key)
		cPacket.rAddr = N.NewCustomAddr(h.Type.String(), connID, cPacket.rAddr) // for tunnel's handleUDPConn
	} else if h.DestinationAwareUDPNAT || features.IOSNE || runtime.GOOS == "ios" {
		// Isolate per-destination UDP routing on iOS TUN so a single source port
		// reaching distinct rules (e.g. DIRECT vs PROXY) does not pin the first outbound.
		connID := fmt.Sprintf("%s->%s", key, metadata.Destination.String())
		cPacket.rAddr = N.NewCustomAddr(h.Type.String(), connID, cPacket.rAddr)
	}
	if conn, ok := common.Cast[localAddr](sp.writer); ok { // tun does not have real inAddr
		cPacket.lAddr = conn.LocalAddr()
	}
	srcIP, srcPort := parseSrcSocksaddr(metadata.Source)
	inIP, inPort := parseInAddr(cPacket.lAddr)
	h.handlePacketPrecomputed(cPacket, rawSrcAddr, srcIP, srcPort, inIP, inPort, metadata.Destination, getAdditions(ctx))
}

func (h *ListenerHandler) handlePacketPrecomputed(cPacket *packet, rawSrcAddr net.Addr, srcIP netip.Addr, srcPort uint16, inIP netip.Addr, inPort uint16, destination M.Socksaddr, ctxAdditions []inbound.Addition) {
	cMetadata := &C.Metadata{
		NetWork:    C.UDP,
		Type:       h.Type,
		SrcIP:      srcIP,
		SrcPort:    srcPort,
		InIP:       inIP,
		InPort:     inPort,
		RawSrcAddr: rawSrcAddr,
	}
	if destination.IsIP() && destination.Fqdn == "" {
		cMetadata.RawDstAddr = destination.Unwrap().UDPAddr()
	}
	if destination.Port != 0 {
		cMetadata.DstPort = destination.Port
		if destination.Addr.IsValid() {
			cMetadata.DstIP = destination.Addr.Unmap()
		} else {
			cMetadata.Host = destination.AddrString()
		}
	} else {
		_ = cMetadata.SetRemoteAddr(destination)
	}
	if len(h.Additions) > 0 {
		inbound.ApplyAdditions(cMetadata, h.Additions...)
	}
	if len(ctxAdditions) > 0 {
		inbound.ApplyAdditions(cMetadata, ctxAdditions...)
	}

	h.Tunnel.HandleUDPPacket(cPacket, cMetadata)
}

func parseSrcSocksaddr(source M.Socksaddr) (netip.Addr, uint16) {
	if source.Port != 0 {
		if source.Addr.IsValid() {
			return source.Addr.Unmap(), source.Port
		}
		return netip.Addr{}, source.Port
	}
	var m C.Metadata
	if err := m.SetRemoteAddr(source); err == nil {
		return m.DstIP, m.DstPort
	}
	return netip.Addr{}, 0
}

func parseInAddr(addr net.Addr) (netip.Addr, uint16) {
	ip, port, _ := parseInAddrOk(addr)
	return ip, port
}

func parseInAddrOk(addr net.Addr) (netip.Addr, uint16, bool) {
	if addr == nil {
		return netip.Addr{}, 0, false
	}
	if rawAddr, ok := addr.(interface{ RawAddr() net.Addr }); ok {
		if ra := rawAddr.RawAddr(); ra != nil {
			if ip, port, ok := parseInAddrOk(ra); ok {
				return ip, port, true
			}
		}
	}
	if ap, ok := addr.(interface{ AddrPort() netip.AddrPort }); ok {
		if addrPort := ap.AddrPort(); addrPort.IsValid() && addrPort.Port() != 0 {
			return addrPort.Addr().Unmap(), addrPort.Port(), true
		}
	}
	var m C.Metadata
	if err := m.SetRemoteAddr(addr); err == nil {
		return m.DstIP, m.DstPort, true
	}
	return netip.Addr{}, 0, false
}

func (h *ListenerHandler) NewError(ctx context.Context, err error) {
	log.Warnln("%s listener get error: %+v", h.Type.String(), err)
}

func (h *ListenerHandler) TypeMutation(typ C.Type) *ListenerHandler {
	handler := *h
	handler.Type = typ
	return &handler
}

func ShouldIgnorePacketError(err error) bool {
	// ignore simple error
	if E.IsTimeout(err) || E.IsClosed(err) || E.IsCanceled(err) {
		return true
	}
	return false
}

type packet struct {
	writer *network.NetPacketWriter
	mutex  *sync.Mutex
	rAddr  net.Addr
	lAddr  net.Addr
	buff   *buf.Buffer
}

func (c *packet) Data() []byte {
	return c.buff.Bytes()
}

// WriteBack wirtes UDP packet with source(ip, port) = `addr`
func (c *packet) WriteBack(b []byte, addr net.Addr) (n int, err error) {
	if addr == nil {
		err = errors.New("address is invalid")
		return
	}

	c.mutex.Lock()
	defer c.mutex.Unlock()
	conn := *c.writer
	if conn == nil {
		err = errors.New("writeBack to closed connection")
		return
	}

	return conn.WriteTo(b, addr)
}

// LocalAddr returns the source IP/Port of UDP Packet
func (c *packet) LocalAddr() net.Addr {
	return c.rAddr
}

func (c *packet) Drop() {
	c.buff.Release()
}

func (c *packet) InAddr() net.Addr {
	return c.lAddr
}
