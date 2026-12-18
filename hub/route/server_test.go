package route

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

func TestGetLogsCancelsImmediatelyAndReleasesDebugFlag(t *testing.T) {
	prevLevel := log.Level()
	log.SetLevel(log.INFO)
	defer log.SetLevel(prevLevel)

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/logs?level=error", nil).WithContext(ctx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		getLogs(rec, req)
	}()

	// Wait briefly for subscription to register.
	deadline := time.Now().Add(time.Second)
	for !log.IsDebugEnabled() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !log.IsDebugEnabled() {
		cancel()
		t.Fatal("expected log.IsDebugEnabled() to become true while subscriber is active")
	}

	// Cancel client context with zero logs emitted; handler must exit immediately.
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("getLogs did not exit promptly after HTTP context cancellation")
	}

	if log.IsDebugEnabled() {
		t.Fatal("expected log.IsDebugEnabled() to return false after subscriber exited")
	}
}

func TestGetConnectionsInvalidIntervalRejectedBeforeUpgrade(t *testing.T) {
	for _, query := range []string{"?interval=bad", "?interval=0", "?interval=-10", "?interval=9223372036855"} {
		req := httptest.NewRequest(http.MethodGet, "/connections"+query, nil)
		req.Header.Set("Upgrade", "websocket")
		rec := httptest.NewRecorder()
		getConnections(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("query %s: status=%d want=%d", query, rec.Code, http.StatusBadRequest)
		}
	}
}

type hijackableRecorder struct {
	*httptest.ResponseRecorder
	conn net.Conn
	rw   *bufio.ReadWriter
}

func (h *hijackableRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, h.rw, nil
}

type failingWriteConn struct {
	net.Conn
	closed atomic.Bool
}

func (f *failingWriteConn) Write(p []byte) (int, error) { return 0, errors.New("broken pipe") }
func (f *failingWriteConn) SetDeadline(time.Time) error { return nil }
func (f *failingWriteConn) Close() error {
	f.closed.Store(true)
	return nil
}

func newWSRequest(target string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Host = "127.0.0.1:9090"
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Version", "13")
	return req
}

func TestWSUpgradeClosesConnOnFlushError(t *testing.T) {
	fc := &failingWriteConn{}
	rw := bufio.NewReadWriter(bufio.NewReader(fc), bufio.NewWriter(fc))
	rec := &hijackableRecorder{
		ResponseRecorder: httptest.NewRecorder(),
		conn:             fc,
		rw:               rw,
	}

	conn, _, err := wsUpgrade(newWSRequest("/logs"), rec)
	if err == nil {
		t.Fatal("expected flush error from wsUpgrade")
	}
	if conn != nil {
		t.Fatalf("expected nil conn on error, got %v", conn)
	}
	if !fc.closed.Load() {
		t.Fatal("expected hijacked conn to be closed when wsUpgrade flush fails")
	}
}

func TestGetLogsWebSocketDisconnectReleasesDebugFlag(t *testing.T) {
	prevLevel := log.Level()
	log.SetLevel(log.INFO)
	defer log.SetLevel(prevLevel)

	for _, mode := range []string{"close_frame", "tcp_eof"} {
		t.Run(mode, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()

			rw := bufio.NewReadWriter(bufio.NewReader(serverConn), bufio.NewWriter(serverConn))
			rec := &hijackableRecorder{
				ResponseRecorder: httptest.NewRecorder(),
				conn:             serverConn,
				rw:               rw,
			}

			done := make(chan struct{})
			go func() {
				defer close(done)
				getLogs(rec, newWSRequest("/logs?level=error"))
			}()

			// Consume the 101 Switching Protocols response from client side.
			br := bufio.NewReader(clientConn)
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					t.Fatalf("read ws handshake failed: %v", err)
				}
				if line == "\r\n" {
					break
				}
			}

			deadline := time.Now().Add(time.Second)
			for !log.IsDebugEnabled() && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if !log.IsDebugEnabled() {
				t.Fatal("expected log.IsDebugEnabled() to be true while WS /logs is open")
			}

			if mode == "close_frame" {
				// Masked empty Close frame: FIN=1, opcode=0x8, MASK=1, len=0, 4-byte mask.
				if _, err := clientConn.Write([]byte{0x88, 0x80, 0x11, 0x22, 0x33, 0x44}); err != nil {
					t.Fatalf("write close frame failed: %v", err)
				}
			} else {
				_ = clientConn.Close()
			}

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatalf("getLogs WS handler did not exit promptly on %s", mode)
			}

			if log.IsDebugEnabled() {
				t.Fatalf("expected log.IsDebugEnabled() to return false after %s", mode)
			}
			// Ensure serverConn was closed.
			if _, err := io.ReadAll(clientConn); err != nil && !errors.Is(err, net.ErrClosed) {
				// Ignore pipe closed error on client side when already closed.
			}
		})
	}
}

func makeMaskedClientFrame(fin bool, opcode byte, payload []byte) []byte {
	var b0 byte = opcode & 0x0f
	if fin {
		b0 |= 0x80
	}
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	frame := []byte{b0, 0x80 | byte(len(payload)), mask[0], mask[1], mask[2], mask[3]}
	for i, c := range payload {
		frame = append(frame, c^mask[i&3])
	}
	return frame
}

func TestWSDisconnectInterruptsBlockedWrite(t *testing.T) {
	prevLevel := log.Level()
	log.SetLevel(log.INFO)
	defer log.SetLevel(prevLevel)

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()

	rw := bufio.NewReadWriter(bufio.NewReader(serverConn), bufio.NewWriter(serverConn))
	rec := &hijackableRecorder{
		ResponseRecorder: httptest.NewRecorder(),
		conn:             serverConn,
		rw:               rw,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		getLogs(rec, newWSRequest("/logs?level=error"))
	}()

	// Consume 101 handshake, then deliberately stop reading so server's Write blocks.
	br := bufio.NewReader(clientConn)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read ws handshake failed: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	deadline := time.Now().Add(time.Second)
	for !log.IsDebugEnabled() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !log.IsDebugEnabled() {
		t.Fatal("expected log.IsDebugEnabled() to be true")
	}

	// Emit an error log so getLogs enters ws.WriteText() and blocks on unbuffered net.Pipe.
	log.Errorln("trigger blocked write")
	time.Sleep(20 * time.Millisecond)

	// Send masked Close frame while NOT reading from clientConn.
	if _, err := clientConn.Write(makeMaskedClientFrame(true, 0x8, nil)); err != nil {
		t.Fatalf("write close frame failed: %v", err)
	}

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("getLogs stayed blocked in conn.Write() after client Close frame")
	}

	if log.IsDebugEnabled() {
		t.Fatal("expected log.IsDebugEnabled() to return false after interrupted write")
	}
}

func TestWSControlFramesPingPongCloseAndProtocolErrors(t *testing.T) {
	t.Run("ping_pong_then_close_reply", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer func() { _ = clientConn.Close() }()

		ws := newWSSession(serverConn, nil)
		defer func() { _ = ws.Close() }()

		// Send Ping("hi")
		if _, err := clientConn.Write(makeMaskedClientFrame(true, 0x9, []byte("hi"))); err != nil {
			t.Fatalf("write ping failed: %v", err)
		}
		var pong [4]byte
		if _, err := io.ReadFull(clientConn, pong[:]); err != nil {
			t.Fatalf("read pong failed: %v", err)
		}
		if pong[0] != 0x8a || pong[1] != 2 || string(pong[2:]) != "hi" {
			t.Fatalf("unexpected pong frame: %x", pong)
		}

		// Send Close(1000)
		if _, err := clientConn.Write(makeMaskedClientFrame(true, 0x8, []byte{0x03, 0xe8})); err != nil {
			t.Fatalf("write close failed: %v", err)
		}
		var closeReply [4]byte
		if _, err := io.ReadFull(clientConn, closeReply[:]); err != nil {
			t.Fatalf("read close reply failed: %v", err)
		}
		if closeReply[0] != 0x88 || closeReply[1] != 2 || closeReply[2] != 0x03 || closeReply[3] != 0xe8 {
			t.Fatalf("unexpected close reply: %x", closeReply)
		}

		select {
		case <-ws.Done():
		case <-time.After(time.Second):
			t.Fatal("expected ws.Done() to close after Close frame")
		}

		// Subsequent WriteText after Close reply must be rejected.
		if err := ws.WriteText([]byte("after-close")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("WriteText after Close: got %v want net.ErrClosed", err)
		}
	})

	for _, tc := range []struct {
		name     string
		payload  []byte
		wantCode [2]byte
	}{
		{name: "one_byte_close", payload: []byte{0x03}, wantCode: [2]byte{0x03, 0xea}},
		{name: "reserved_code_1005", payload: []byte{0x03, 0xed}, wantCode: [2]byte{0x03, 0xea}},
		{name: "reserved_code_1006", payload: []byte{0x03, 0xee}, wantCode: [2]byte{0x03, 0xea}},
		{name: "invalid_code_999", payload: []byte{0x03, 0xe7}, wantCode: [2]byte{0x03, 0xea}},
		{name: "invalid_utf8_reason_1007", payload: []byte{0x03, 0xe8, 0xff, 0xfe}, wantCode: [2]byte{0x03, 0xef}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()

			ws := newWSSession(serverConn, nil)
			defer func() { _ = ws.Close() }()

			if _, err := clientConn.Write(makeMaskedClientFrame(true, 0x8, tc.payload)); err != nil {
				t.Fatalf("write invalid close failed: %v", err)
			}
			var closeReply [4]byte
			if _, err := io.ReadFull(clientConn, closeReply[:]); err != nil {
				t.Fatalf("read close reply failed: %v", err)
			}
			if closeReply[0] != 0x88 || closeReply[1] != 2 || closeReply[2] != tc.wantCode[0] || closeReply[3] != tc.wantCode[1] {
				t.Fatalf("expected close %x reply, got %x", tc.wantCode, closeReply)
			}
			select {
			case <-ws.Done():
			case <-time.After(time.Second):
				t.Fatalf("expected ws.Done() to close for %s", tc.name)
			}
		})
	}

	t.Run("ping_behind_stalled_write_does_not_block_close", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer func() { _ = clientConn.Close() }()

		ws := newWSSession(serverConn, nil)
		defer func() { _ = ws.Close() }()

		writeDone := make(chan error, 1)
		go func() {
			writeDone <- ws.WriteText([]byte("stalled-payload"))
		}()
		time.Sleep(15 * time.Millisecond)

		// Send Ping while WriteText is blocked (non-reading peer), then Close.
		if _, err := clientConn.Write(makeMaskedClientFrame(true, 0x9, []byte("p"))); err != nil {
			t.Fatalf("write ping failed: %v", err)
		}
		if _, err := clientConn.Write(makeMaskedClientFrame(true, 0x8, nil)); err != nil {
			t.Fatalf("write close failed: %v", err)
		}

		select {
		case <-ws.Done():
		case <-time.After(time.Second):
			t.Fatal("readLoop blocked on Ping behind stalled WriteText")
		}
		select {
		case err := <-writeDone:
			if err == nil {
				t.Fatal("expected stalled WriteText to fail when interrupted")
			}
		case <-time.After(time.Second):
			t.Fatal("stalled WriteText did not unblock")
		}
		if err := ws.WriteText([]byte("after-stalled-close")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("WriteText after stalled Close: got %v want net.ErrClosed", err)
		}
	})

	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{name: "unmasked_frame", frame: []byte{0x81, 0x00}},
		{name: "nonzero_rsv_bit", frame: []byte{0xc1, 0x80, 1, 2, 3, 4}},
		{name: "reserved_data_opcode_3", frame: []byte{0x83, 0x80, 1, 2, 3, 4}},
		{name: "fragmented_ping", frame: makeMaskedClientFrame(false, 0x9, []byte("x"))},
		{name: "oversized_control_len126", frame: []byte{0x89, 0x80 | 126, 0x00, 126, 1, 2, 3, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()

			ws := newWSSession(serverConn, nil)
			defer func() { _ = ws.Close() }()

			go func() {
				_, _ = clientConn.Write(tc.frame)
			}()
			select {
			case <-ws.Done():
			case <-time.After(time.Second):
				t.Fatalf("expected protocol error %s to close ws.Done()", tc.name)
			}
		})
	}
}
