package v4

import (
	"bufio"
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	atomic2 "github.com/metacubex/mihomo/common/atomic"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/common/xsync"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/tuic/types"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/randv2"
)

type ClientOption struct {
	Token                 [32]byte
	UdpRelayMode          types.UdpRelayMode
	RequestTimeout        time.Duration
	MaxUdpRelayPacketSize int
	FastOpen              bool
	MaxOpenStreams        int64
}

type clientImpl struct {
	*ClientOption
	dialFn types.DialFunc
	udp    bool

	quicConn  *quic.Conn
	connMutex sync.Mutex
	dialing   chan struct{}
	closeOnce sync.Once
	closedCh  chan struct{}

	openStreams atomic.Int64
	closed      atomic.Bool

	udpInputMap xsync.Map[uint32, net.Conn]

	// only ready for PoolClient
	lastVisited atomic2.TypedValue[time.Time]
}

func (t *clientImpl) OpenStreams() int64 {
	return t.openStreams.Load()
}

func (t *clientImpl) LastVisited() time.Time {
	return t.lastVisited.Load()
}

func (t *clientImpl) SetLastVisited(last time.Time) {
	t.lastVisited.Store(last)
}

func (t *clientImpl) acquireQuicConn(ctx context.Context) (*quic.Conn, error) {
	for {
		t.connMutex.Lock()
		if t.closed.Load() {
			t.connMutex.Unlock()
			return nil, net.ErrClosed
		}
		if t.quicConn != nil {
			openStreams := t.openStreams.Add(1)
			if openStreams >= t.MaxOpenStreams {
				t.openStreams.Add(-1)
				t.connMutex.Unlock()
				return nil, types.TooManyOpenStreams
			}
			qc := t.quicConn
			t.connMutex.Unlock()
			return qc, nil
		}
		if waitCh := t.dialing; waitCh != nil {
			closedCh := t.closedCh
			t.connMutex.Unlock()
			select {
			case <-waitCh:
				continue
			case <-closedCh:
				return nil, net.ErrClosed
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		dialCh := make(chan struct{})
		t.dialing = dialCh
		t.connMutex.Unlock()

		quicConn, err := t.dialFn(ctx)

		t.connMutex.Lock()
		t.dialing = nil
		close(dialCh)
		if err != nil {
			t.connMutex.Unlock()
			return nil, err
		}
		if t.closed.Load() {
			t.connMutex.Unlock()
			_ = quicConn.CloseWithError(ProtocolError, types.ClientClosed.Error())
			return nil, net.ErrClosed
		}

		go func() {
			_ = t.sendAuthentication(quicConn)
		}()

		if t.udp {
			go func() {
				switch t.UdpRelayMode {
				case types.QUIC:
					_ = t.handleUniStream(quicConn)
				default: // native
					_ = t.handleMessage(quicConn)
				}
			}()
		}

		t.quicConn = quicConn
		t.openStreams.Store(0)
		openStreams := t.openStreams.Add(1)
		if openStreams >= t.MaxOpenStreams {
			t.openStreams.Add(-1)
			t.connMutex.Unlock()
			return nil, types.TooManyOpenStreams
		}
		t.connMutex.Unlock()
		return quicConn, nil
	}
}

func (t *clientImpl) releaseStream(quicConn *quic.Conn) {
	t.connMutex.Lock()
	defer t.connMutex.Unlock()
	if t.quicConn != quicConn {
		return
	}
	openStreams := t.openStreams.Add(-1)
	if openStreams == 0 && t.closed.Load() {
		t.forceCloseLocked(quicConn, types.ClientClosed)
	}
}

func (t *clientImpl) sendAuthentication(quicConn *quic.Conn) (err error) {
	defer func() {
		t.deferQuicConn(quicConn, err)
	}()
	stream, err := quicConn.OpenUniStream()
	if err != nil {
		return err
	}
	buf := pool.GetBuffer()
	defer pool.PutBuffer(buf)
	err = NewAuthenticate(t.Token).WriteTo(buf)
	if err != nil {
		return err
	}
	_, err = buf.WriteTo(stream)
	if err != nil {
		return err
	}
	err = stream.Close()
	if err != nil {
		return
	}
	return nil
}

func (t *clientImpl) handleUniStream(quicConn *quic.Conn) (err error) {
	defer func() {
		t.deferQuicConn(quicConn, err)
	}()
	for {
		var stream *quic.ReceiveStream
		stream, err = quicConn.AcceptUniStream(context.Background())
		if err != nil {
			return err
		}
		go func() (err error) {
			var assocId uint32
			defer func() {
				t.deferQuicConn(quicConn, err)
				if err != nil && assocId != 0 {
					if val, ok := t.udpInputMap.LoadAndDelete(assocId); ok {
						if conn, ok := val.(net.Conn); ok {
							_ = conn.Close()
						}
					}
				}
				stream.CancelRead(0)
			}()
			reader := bufio.NewReader(stream)
			commandHead, err := ReadCommandHead(reader)
			if err != nil {
				return
			}
			switch commandHead.TYPE {
			case PacketType:
				var packet Packet
				packet, err = ReadPacketWithHead(commandHead, reader)
				if err != nil {
					return
				}
				if t.udp && t.UdpRelayMode == types.QUIC {
					assocId = packet.ASSOC_ID
					if val, ok := t.udpInputMap.Load(assocId); ok {
						if conn, ok := val.(net.Conn); ok {
							buf := pool.GetBuffer()
							if writeErr := packet.WriteTo(buf); writeErr == nil {
								_, _ = conn.Write(buf.Bytes())
							}
							pool.PutBuffer(buf)
						}
					}
				}
			}
			return
		}()
	}
}

func (t *clientImpl) handleMessage(quicConn *quic.Conn) (err error) {
	defer func() {
		t.deferQuicConn(quicConn, err)
	}()
	for {
		var message []byte
		message, err = quicConn.ReceiveDatagram(context.Background())
		if err != nil {
			return err
		}
		go func() (err error) {
			var assocId uint32
			defer func() {
				t.deferQuicConn(quicConn, err)
				if err != nil && assocId != 0 {
					if val, ok := t.udpInputMap.LoadAndDelete(assocId); ok {
						if conn, ok := val.(net.Conn); ok {
							_ = conn.Close()
						}
					}
				}
			}()
			if len(message) < 2 {
				return
			}
			switch CommandType(message[1]) {
			case PacketType:
				if t.udp && t.UdpRelayMode == types.NATIVE {
					parsedAssocId, ok := ParsePacketAssocID(message)
					if !ok {
						return
					}
					assocId = parsedAssocId
					if val, ok := t.udpInputMap.Load(assocId); ok {
						if conn, ok := val.(net.Conn); ok {
							_, _ = conn.Write(message)
						}
					}
				}
			}
			return
		}()
	}
}

func (t *clientImpl) deferQuicConn(quicConn *quic.Conn, err error) {
	var netError net.Error
	if err != nil && errors.As(err, &netError) {
		t.forceClose(quicConn, err)
	}
}

func (t *clientImpl) forceClose(quicConn *quic.Conn, err error) {
	t.connMutex.Lock()
	defer t.connMutex.Unlock()
	t.forceCloseLocked(quicConn, err)
}

func (t *clientImpl) forceCloseLocked(quicConn *quic.Conn, err error) {
	isCurrent := false
	if quicConn == nil {
		quicConn = t.quicConn
		isCurrent = true
	}
	if quicConn != nil && quicConn == t.quicConn {
		t.quicConn = nil
		isCurrent = true
	}
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	if quicConn != nil {
		_ = quicConn.CloseWithError(ProtocolError, errStr)
	}
	if isCurrent {
		t.openStreams.Store(0)
		udpInputMap := &t.udpInputMap
		udpInputMap.Range(func(key uint32, value net.Conn) bool {
			conn := value
			_ = conn.Close()
			udpInputMap.Delete(key)
			return true
		})
	}
}

func (t *clientImpl) Close() {
	t.closed.Store(true)
	t.closeOnce.Do(func() {
		if t.closedCh != nil {
			close(t.closedCh)
		}
	})
	t.connMutex.Lock()
	if t.openStreams.Load() == 0 {
		t.forceCloseLocked(nil, types.ClientClosed)
	}
	t.connMutex.Unlock()
}

func (t *clientImpl) DialContext(ctx context.Context, metadata *C.Metadata) (net.Conn, error) {
	quicConn, err := t.acquireQuicConn(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := func() (stream net.Conn, err error) {
		defer func() {
			t.deferQuicConn(quicConn, err)
		}()
		buf := pool.GetBuffer()
		defer pool.PutBuffer(buf)
		err = NewConnect(NewAddress(metadata)).WriteTo(buf)
		if err != nil {
			t.releaseStream(quicConn)
			return nil, err
		}
		quicStream, err := quicConn.OpenStream()
		if err != nil {
			t.releaseStream(quicConn)
			return nil, err
		}
		stream = types.NewQuicStreamConn(
			quicStream,
			quicConn.LocalAddr(),
			quicConn.RemoteAddr(),
			func() {
				time.AfterFunc(C.DefaultTCPTimeout, func() {
					t.releaseStream(quicConn)
				})
			},
		)
		_, err = buf.WriteTo(stream)
		if err != nil {
			_ = stream.Close()
			return nil, err
		}
		return stream, err
	}()
	if err != nil {
		return nil, err
	}

	bufConn := N.NewBufferedConn(stream)
	response := func() error {
		if t.RequestTimeout > 0 {
			_ = bufConn.SetReadDeadline(time.Now().Add(t.RequestTimeout))
		}
		response, err := ReadResponse(bufConn)
		if err != nil {
			_ = bufConn.Close()
			return err
		}
		if response.IsFailed() {
			_ = bufConn.Close()
			return errors.New("connect failed")
		}
		_ = bufConn.SetReadDeadline(time.Time{})
		return nil
	}
	if t.FastOpen {
		return N.NewEarlyConn(bufConn, response), nil
	}
	err = response()
	if err != nil {
		return nil, err
	}
	return bufConn, nil
}

func (t *clientImpl) ListenPacket(ctx context.Context, metadata *C.Metadata) (net.PacketConn, error) {
	quicConn, err := t.acquireQuicConn(ctx)
	if err != nil {
		return nil, err
	}

	pipe1, pipe2 := N.Pipe()
	var connId uint32
	t.connMutex.Lock()
	if t.quicConn != quicConn {
		t.connMutex.Unlock()
		_ = pipe1.Close()
		_ = pipe2.Close()
		t.releaseStream(quicConn)
		return nil, net.ErrClosed
	}
	for {
		connId = randv2.Uint32()
		_, loaded := t.udpInputMap.LoadOrStore(connId, pipe1)
		if !loaded {
			break
		}
	}
	t.connMutex.Unlock()
	pc := &quicStreamPacketConn{
		connId:                connId,
		quicConn:              quicConn,
		inputConn:             N.NewBufferedConn(pipe2),
		udpRelayMode:          t.UdpRelayMode,
		maxUdpRelayPacketSize: t.MaxUdpRelayPacketSize,
		deferQuicConnFn:       t.deferQuicConn,
		closeDeferFn: func() {
			t.udpInputMap.Compute(connId, func(oldValue net.Conn, loaded bool) (net.Conn, xsync.ComputeOp) {
				if loaded && oldValue == pipe1 {
					return nil, xsync.DeleteOp
				}
				return oldValue, xsync.CancelOp
			})
			time.AfterFunc(C.DefaultUDPTimeout, func() {
				t.releaseStream(quicConn)
			})
		},
	}
	return pc, nil
}

type Client struct {
	*clientImpl // use an independent pointer to let Finalizer can work no matter somewhere handle an influence in clientImpl inner
}

func (t *Client) DialContext(ctx context.Context, metadata *C.Metadata) (net.Conn, error) {
	conn, err := t.clientImpl.DialContext(ctx, metadata)
	if err != nil {
		return nil, err
	}
	return N.NewRefConn(conn, t), err
}

func (t *Client) ListenPacket(ctx context.Context, metadata *C.Metadata) (net.PacketConn, error) {
	pc, err := t.clientImpl.ListenPacket(ctx, metadata)
	if err != nil {
		return nil, err
	}
	return N.NewRefPacketConn(pc, t), nil
}

func (t *Client) forceClose() {
	t.clientImpl.forceClose(nil, types.ClientClosed)
}

func NewClient(clientOption *ClientOption, udp bool, dialFn types.DialFunc) *Client {
	ci := &clientImpl{
		ClientOption: clientOption,
		dialFn:       dialFn,
		udp:          udp,
		closedCh:     make(chan struct{}),
	}
	c := &Client{ci}
	runtime.SetFinalizer(c, closeClient)
	log.Debugln("New TuicV4 Client at %p", c)
	return c
}

func closeClient(client *Client) {
	log.Debugln("Close TuicV4 Client at %p", client)
	client.forceClose()
}
