package vmess

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type memReadConn struct {
	bytes.Reader
}

func (*memReadConn) Write(p []byte) (int, error)        { return len(p), nil }
func (*memReadConn) Close() error                       { return nil }
func (*memReadConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (*memReadConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (*memReadConn) SetDeadline(t time.Time) error      { return nil }
func (*memReadConn) SetReadDeadline(t time.Time) error  { return nil }
func (*memReadConn) SetWriteDeadline(t time.Time) error { return nil }

type oneShotErrConn struct {
	payload []byte
	err     error
	reads   int
}

func (c *oneShotErrConn) Read(p []byte) (int, error) {
	c.reads++
	if c.reads == 1 {
		n := copy(p, c.payload)
		return n, c.err
	}
	return 0, errors.New("unexpected second underlying read")
}
func (*oneShotErrConn) Write(p []byte) (int, error)        { return len(p), nil }
func (*oneShotErrConn) Close() error                       { return nil }
func (*oneShotErrConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (*oneShotErrConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (*oneShotErrConn) SetDeadline(t time.Time) error      { return nil }
func (*oneShotErrConn) SetReadDeadline(t time.Time) error  { return nil }
func (*oneShotErrConn) SetWriteDeadline(t time.Time) error { return nil }

func TestHTTPConnDropsReaderOnceDrained(t *testing.T) {
	wire := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nhello-world")
	raw := &memReadConn{Reader: *bytes.NewReader(wire)}
	c := StreamHTTPConn(raw, &HTTPConfig{}).(*httpConn)

	p := make([]byte, 5)
	n, err := c.Read(p)
	if err != nil || string(p[:n]) != "hello" {
		t.Fatalf("first Read=(%q, %v), want (hello, nil)", string(p[:n]), err)
	}
	if c.reader == nil {
		t.Fatalf("expected buffered tail to keep reader until drained")
	}

	rest, err := io.ReadAll(c)
	if err != nil || string(rest) != "-world" {
		t.Fatalf("second Read=(%q, %v), want (-world, nil)", string(rest), err)
	}
	if c.reader != nil {
		t.Fatalf("expected hc.reader == nil once drained")
	}
}

func TestHTTPConnPreservesPendingReaderError(t *testing.T) {
	sentinel := errors.New("peer reset after body")
	raw := &oneShotErrConn{
		payload: []byte("HTTP/1.1 200 OK\r\nX-Test: 1\r\n\r\nbody"),
		err:     sentinel,
	}
	c := StreamHTTPConn(raw, &HTTPConfig{}).(*httpConn)

	p := make([]byte, 16)
	n, err := c.Read(p)
	if err != nil || string(p[:n]) != "body" {
		t.Fatalf("first Read=(%q, %v), want (body, nil)", string(p[:n]), err)
	}
	if c.reader != nil {
		t.Fatalf("expected hc.reader == nil after draining buffer")
	}

	n2, err2 := c.Read(p)
	if n2 != 0 || !errors.Is(err2, sentinel) {
		t.Fatalf("second Read=(%d, %v), want (0, %v)", n2, err2, sentinel)
	}
	if raw.reads != 1 {
		t.Fatalf("expected exactly 1 underlying Read, got %d", raw.reads)
	}
}

func TestHTTPConnReadNilDoesNotBlockAndConcurrentReadRace(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		_, _ = c2.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nabcd"))
	}()

	hc := StreamHTTPConn(c1, &HTTPConfig{})
	buf := make([]byte, 4)
	if _, err := io.ReadFull(hc, buf); err != nil || string(buf) != "abcd" {
		t.Fatalf("ReadFull=(%q, %v), want (abcd, nil)", string(buf), err)
	}

	// Read(nil) after drain must return immediately without blocking on c1.Read(nil)
	done := make(chan struct{})
	go func() {
		n, err := hc.Read(nil)
		if n != 0 || err != nil {
			t.Errorf("Read(nil)=(%d, %v), want (0, nil)", n, err)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("Read(nil) blocked after header drain")
	}

	// Concurrent Read calls must not race on hc.reader / hc.pendingErr
	wire := []byte("HTTP/1.1 200 OK\r\n\r\n" + string(bytes.Repeat([]byte("x"), 256)))
	hc2 := StreamHTTPConn(&memReadConn{Reader: *bytes.NewReader(wire)}, &HTTPConfig{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := make([]byte, 16)
			for {
				if _, err := hc2.Read(p); err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
}
