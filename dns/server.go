package dns

import (
	"context"
	"net"
	"sync"

	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
)

var (
	serverMux sync.Mutex
	address   string
	server    = &Server{}

	dnsDefaultTTL uint32 = 600
)

type Server struct {
	serviceMu sync.RWMutex
	service   resolver.Service
	tcpServer *D.Server
	udpServer *D.Server
	wg        sync.WaitGroup
}

type serverHandler struct {
	*Server
	isUDP bool
}

// ServeDNS implement D.Handler ServeDNS
func (s serverHandler) ServeDNS(w D.ResponseWriter, r *D.Msg) {
	svc := s.getService()
	if svc == nil {
		m := new(D.Msg)
		m.SetRcode(r, D.RcodeServerFailure)
		_ = w.WriteMsg(m)
		return
	}
	msg, err := svc.ServeMsg(context.Background(), r)
	if err != nil {
		m := new(D.Msg)
		m.SetRcode(r, D.RcodeServerFailure)
		// does not matter if this write fails
		w.WriteMsg(m)
		return
	}
	if s.isUDP {
		// RFC 6891: fit the reply into the client's advertised buffer size,
		// setting the TC bit if records must be dropped; 512 when no OPT present
		msg.Truncate(resolver.RequestUDPSize(r))
	}
	msg.Compress = true
	w.WriteMsg(msg)
}

func (s *Server) UDPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: true}
}

func (s *Server) TCPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: false}
}

func (s *Server) SetService(service resolver.Service) {
	s.serviceMu.Lock()
	s.service = service
	s.serviceMu.Unlock()
}

func (s *Server) getService() resolver.Service {
	s.serviceMu.RLock()
	svc := s.service
	s.serviceMu.RUnlock()
	return svc
}

func (s *Server) shutdown() {
	if s == nil {
		return
	}
	if s.tcpServer != nil {
		_ = s.tcpServer.Shutdown()
		s.tcpServer = nil
	}
	if s.udpServer != nil {
		_ = s.udpServer.Shutdown()
		s.udpServer = nil
	}
	s.wg.Wait()
	s.SetService(nil)
}

func ReCreateServer(addr string, lc C.InboundListenConfig, service resolver.Service) {
	serverMux.Lock()
	defer serverMux.Unlock()

	if addr == address && service != nil && addr != "" {
		server.SetService(service)
		return
	}

	server.shutdown()
	address = ""

	if addr == "" || lc == nil || service == nil {
		return
	}

	var err error
	defer func() {
		if err != nil {
			log.Errorln("Start DNS server error: %s", err.Error())
		}
	}()

	_, port, err := net.SplitHostPort(addr)
	if port == "0" || port == "" || err != nil {
		return
	}

	s := &Server{service: service}

	if p, listenErr := lc.ListenPacket(context.Background(), "udp", addr); listenErr != nil {
		log.Errorln("Start DNS server(UDP) error: %s", listenErr.Error())
	} else {
		if optErr := sockopt.UDPReuseaddr(p); optErr != nil {
			log.Warnln("Failed to Reuse UDP Address: %s", optErr)
		}
		log.Infoln("DNS server(UDP) listening at: %s", p.LocalAddr().String())
		started := make(chan struct{})
		done := make(chan struct{})
		udpSrv := &D.Server{
			Addr:              addr,
			PacketConn:        p,
			Handler:           s.UDPHandler(),
			NotifyStartedFunc: func() { close(started) },
		}
		s.udpServer = udpSrv
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer close(done)
			_ = udpSrv.ActivateAndServe()
		}()
		select {
		case <-started:
		case <-done:
		}
	}

	if l, listenErr := lc.Listen(context.Background(), "tcp", addr); listenErr != nil {
		log.Errorln("Start DNS server(TCP) error: %s", listenErr.Error())
	} else {
		log.Infoln("DNS server(TCP) listening at: %s", l.Addr().String())
		started := make(chan struct{})
		done := make(chan struct{})
		tcpSrv := &D.Server{
			Addr:              addr,
			Listener:          l,
			Handler:           s.TCPHandler(),
			NotifyStartedFunc: func() { close(started) },
		}
		s.tcpServer = tcpSrv
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer close(done)
			_ = tcpSrv.ActivateAndServe()
		}()
		select {
		case <-started:
		case <-done:
		}
	}

	if s.udpServer == nil && s.tcpServer == nil {
		// Neither listener bound; leave address empty so retries on the same
		// address are not short-circuited as already running.
		server = &Server{}
		return
	}
	address = addr
	server = s
}
