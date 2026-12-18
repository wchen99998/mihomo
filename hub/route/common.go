package route

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	N "github.com/metacubex/mihomo/common/net"

	"github.com/metacubex/chi"
	"github.com/metacubex/http"
)

// When name is composed of a partial escape string, Golang does not unescape it
func getEscapeParam(r *http.Request, paramName string) string {
	param := chi.URLParam(r, paramName)
	if newParam, err := url.PathUnescape(param); err == nil {
		param = newParam
	}
	return param
}

// wsUpgrade upgrades http connection to the websocket connection.
//
// It hijacks net.Conn from w and returns received net.Conn and
// bufio.ReadWriter.
func wsUpgrade(r *http.Request, w http.ResponseWriter) (conn net.Conn, rw *bufio.ReadWriter, err error) {
	// See https://tools.ietf.org/html/rfc6455#section-4.1
	// The method of the request MUST be GET, and the HTTP version MUST be at least 1.1.
	var nonce string
	if r.Method != http.MethodGet {
		err = errors.New("handshake error: bad HTTP request method")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusMethodNotAllowed)
		w.Write([]byte(body))
		return nil, nil, err
	} else if r.ProtoMajor < 1 || (r.ProtoMajor == 1 && r.ProtoMinor < 1) {
		err = errors.New("handshake error: bad HTTP protocol version")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusHTTPVersionNotSupported)
		w.Write([]byte(body))
		return nil, nil, err
	} else if r.Host == "" {
		err = errors.New("handshake error: bad Host header")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(body))
		return nil, nil, err
	} else if u := r.Header.Get("Upgrade"); u != "websocket" && !strings.EqualFold(u, "websocket") {
		err = errors.New("handshake error: bad Upgrade header")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(body))
		return nil, nil, err
	} else if c := r.Header.Get("Connection"); c != "Upgrade" && !strings.Contains(strings.ToLower(c), "upgrade") {
		err = errors.New("handshake error: bad Connection header")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(body))
		return nil, nil, err
	} else if nonce = r.Header.Get("Sec-WebSocket-Key"); len(nonce) != 24 {
		err = errors.New("handshake error: bad Sec-WebSocket-Key header")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(body))
		return nil, nil, err
	} else if v := r.Header.Get("Sec-WebSocket-Version"); v != "13" {
		err = errors.New("handshake error: bad Sec-WebSocket-Version header")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if v != "" {
			// According to RFC6455:
			// If this version does not match a version understood by the server, the
			// server MUST abort the WebSocket handshake described in this section and
			// instead send an appropriate HTTP error code (such as 426 Upgrade Required)
			// and a |Sec-WebSocket-Version| header field indicating the version(s) the
			// server is capable of understanding.
			w.Header().Set("Sec-WebSocket-Version", "13")
			w.WriteHeader(http.StatusUpgradeRequired)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		w.Write([]byte(body))
		return nil, nil, err
	}

	conn, rw, err = http.NewResponseController(w).Hijack()
	if err != nil {
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(body))
		return nil, nil, err
	}

	// Clear deadlines set by server.
	conn.SetDeadline(time.Time{})

	rw.Writer.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	header := http.Header{}
	header.Set("Upgrade", "websocket")
	header.Set("Connection", "Upgrade")
	header.Set("Sec-WebSocket-Accept", N.GetWebSocketSecAccept(nonce))
	header.Write(rw.Writer)
	rw.Writer.WriteString("\r\n")
	err = rw.Writer.Flush()
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	return conn, rw, nil
}

type wsSession struct {
	conn    net.Conn
	writeMu sync.Mutex
	closed  atomic.Bool
	done    chan struct{}
}

var (
	wsCloseProtocolError  = []byte{0x03, 0xea} // RFC 6455 close status 1002
	wsCloseInvalidPayload = []byte{0x03, 0xef} // RFC 6455 close status 1007
)

func isValidWSCloseCode(code uint16) bool {
	switch {
	case code >= 1000 && code <= 1003:
		return true
	case code >= 1007 && code <= 1011:
		return true
	case code >= 3000 && code <= 4999:
		return true
	default:
		return false
	}
}

func newWSSession(conn net.Conn, rw *bufio.ReadWriter) *wsSession {
	s := &wsSession{
		conn: conn,
		done: make(chan struct{}),
	}
	var r io.Reader = conn
	if rw != nil && rw.Reader != nil {
		r = rw.Reader
	}
	go s.readLoop(r)
	return s
}

func (s *wsSession) Done() <-chan struct{} {
	return s.done
}

func (s *wsSession) WriteText(p []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	return wsWriteServerText(s.conn, p)
}

func (s *wsSession) Close() error {
	s.closed.Store(true)
	return s.conn.Close()
}

func (s *wsSession) sendCloseBestEffort(payload []byte) {
	if s.writeMu.TryLock() {
		if s.closed.CompareAndSwap(false, true) {
			_ = s.conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_ = wsWriteServerMessage(s.conn, 0x8, payload)
		}
		s.writeMu.Unlock()
	} else {
		s.closed.Store(true)
	}
}

// readLoop reads client-to-server RFC 6455 frames until EOF, read error,
// protocol violation, or a Close control frame arrives. On exit it marks the
// session closed, expires the write deadline to interrupt any blocked server
// Write, and closes s.done.
func (s *wsSession) readLoop(r io.Reader) {
	defer func() {
		s.closed.Store(true)
		_ = s.conn.SetWriteDeadline(time.Now())
		close(s.done)
	}()

	const (
		opClose = 0x8
		opPing  = 0x9
		opPong  = 0xa
	)

	var (
		hdr     [14]byte
		ctrlBuf [125]byte
	)
	for {
		if _, err := io.ReadFull(r, hdr[:2]); err != nil {
			return
		}
		fin := hdr[0]&0x80 != 0
		rsv := hdr[0] & 0x70
		opcode := hdr[0] & 0x0f
		masked := hdr[1]&0x80 != 0
		rawLen := hdr[1] & 0x7f

		// RFC 6455 §5.1 & §5.2: client frames MUST be masked, RSV bits MUST be 0
		// (no extensions negotiated), and opcodes 0x3-0x7 are reserved.
		if !masked || rsv != 0 || (opcode >= 0x3 && opcode <= 0x7) {
			s.sendCloseBestEffort(wsCloseProtocolError)
			return
		}

		isControl := opcode >= 0x8
		// RFC 6455 §5.5: control frames MUST NOT be fragmented and MUST have length <= 125.
		if isControl && (!fin || rawLen > 125) {
			s.sendCloseBestEffort(wsCloseProtocolError)
			return
		}

		payloadLen := uint64(rawLen)
		switch rawLen {
		case 126:
			if _, err := io.ReadFull(r, hdr[2:4]); err != nil {
				return
			}
			payloadLen = uint64(binary.BigEndian.Uint16(hdr[2:4]))
		case 127:
			if _, err := io.ReadFull(r, hdr[2:10]); err != nil {
				return
			}
			payloadLen = binary.BigEndian.Uint64(hdr[2:10])
		}

		if _, err := io.ReadFull(r, hdr[10:14]); err != nil {
			return
		}
		maskKey := hdr[10:14]

		if isControl {
			payload := ctrlBuf[:payloadLen]
			if payloadLen > 0 {
				if _, err := io.ReadFull(r, payload); err != nil {
					return
				}
				for i := range payload {
					payload[i] ^= maskKey[i&3]
				}
			}
			switch opcode {
			case opClose:
				var closePayload []byte
				switch {
				case len(payload) == 1:
					closePayload = wsCloseProtocolError
				case len(payload) >= 2:
					if !isValidWSCloseCode(binary.BigEndian.Uint16(payload[:2])) {
						closePayload = wsCloseProtocolError
					} else if len(payload) > 2 && !utf8.Valid(payload[2:]) {
						closePayload = wsCloseInvalidPayload
					} else {
						closePayload = payload[:2]
					}
				}
				s.sendCloseBestEffort(closePayload)
				return
			case opPing:
				// Avoid blocking readLoop if a handler WriteText is stalled.
				if s.writeMu.TryLock() {
					if s.closed.Load() {
						s.writeMu.Unlock()
						return
					}
					_ = s.conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
					err := wsWriteServerMessage(s.conn, opPong, payload)
					_ = s.conn.SetWriteDeadline(time.Time{})
					s.writeMu.Unlock()
					if err != nil {
						return
					}
				}
			case opPong:
				// Valid unsolicited Pong; ignore.
			default:
				// Reserved control opcode.
				s.sendCloseBestEffort(wsCloseProtocolError)
				return
			}
			continue
		}

		if payloadLen > 0 {
			if payloadLen > math.MaxInt64 {
				s.sendCloseBestEffort(wsCloseProtocolError)
				return
			}
			if _, err := io.CopyN(io.Discard, r, int64(payloadLen)); err != nil {
				return
			}
		}
	}
}

// wsWriteServerMessage writes message to w, considering that caller represents server side.
func wsWriteServerMessage(w io.Writer, op byte, p []byte) error {
	dataLen := len(p)

	// Make slice of bytes with capacity 14 that could hold any header.
	bts := make([]byte, 14)

	bts[0] |= 0x80   //FIN
	bts[0] |= 0 << 4 //RSV
	bts[0] |= op     //OPCODE

	var n int
	switch {
	case dataLen < 126:
		bts[1] = byte(dataLen)
		n = 2
	case dataLen < 65536:
		bts[1] = 126
		binary.BigEndian.PutUint16(bts[2:4], uint16(dataLen))
		n = 4
	default:
		bts[1] = 127
		binary.BigEndian.PutUint64(bts[2:10], uint64(dataLen))
		n = 10
	}

	_, err := w.Write(bts[:n])
	if err != nil {
		return err
	}
	_, err = w.Write(p)
	return err
}

// wsWriteServerText is the same as wsWriteServerMessage with ws.OpText.
func wsWriteServerText(w io.Writer, p []byte) error {
	const opText = 0x1
	return wsWriteServerMessage(w, opText, p)
}

// wsWriteServerBinary is the same as wsWriteServerMessage with ws.OpBinary.
func wsWriteServerBinary(w io.Writer, p []byte) error {
	const opBinary = 0x2
	return wsWriteServerMessage(w, opBinary, p)
}
