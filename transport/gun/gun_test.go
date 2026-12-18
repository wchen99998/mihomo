package gun

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/httputils"
	tlsC "github.com/metacubex/mihomo/component/tls"
)

func TestGunConnFrameReadWriteAndDeadlineCloseRace(t *testing.T) {
	pr, pw := io.Pipe()
	c := &Conn{
		initFn: func(*httputils.NetAddr) (io.ReadCloser, error) {
			return pr, nil
		},
		writer: pw,
	}

	payload := bytes.Repeat([]byte("grpc-gun-frame"), 80)
	errCh := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		errCh <- err
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("ReadFull error: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("frame round-trip mismatch")
	}

	// Concurrent SetDeadline + Close must be race-free and stop the timer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = c.SetDeadline(time.Now().Add(time.Hour))
		}
	}()
	go func() {
		defer wg.Done()
		_ = c.Close()
	}()
	wg.Wait()

	c.deadlineMu.Lock()
	timerStillActive := c.deadline != nil
	c.deadlineMu.Unlock()
	if timerStillActive {
		t.Fatalf("expected deadline timer stopped and cleared after Close")
	}
}

func TestGunConnConcurrentReadRace(t *testing.T) {
	pr, pw := io.Pipe()
	c := &Conn{
		initFn: func(*httputils.NetAddr) (io.ReadCloser, error) {
			return pr, nil
		},
		writer: pw,
	}
	defer c.Close()

	go func() {
		defer pw.Close()
		frame := bytes.Repeat([]byte("abcd"), 16)
		for i := 0; i < 40; i++ {
			if _, err := c.Write(frame); err != nil {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 32)
			for {
				if _, err := c.Read(buf); err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
}

type trackCloser struct {
	closed atomic.Bool
}

func (c *trackCloser) Close() error {
	c.closed.Store(true)
	return nil
}

func TestGunConnZeroLength5ByteFrameAndRealityCloserSkip(t *testing.T) {
	// Genuine 5-byte empty gRPC frame (00 00000000) followed by normal frame "hi"
	var wire bytes.Buffer
	wire.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00})             // 5-byte empty frame
	wire.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x02, 0x0A, 0x00}) // empty protobuf payload
	wire.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x04, 0x0A, 0x02, 'h', 'i'})

	c := &Conn{
		initFn: func(*httputils.NetAddr) (io.ReadCloser, error) {
			return io.NopCloser(&wire), nil
		},
		writer: io.Discard,
	}
	got := make([]byte, 2)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hi" {
		t.Fatalf("ReadFull=(%q, %v), want (hi, nil)", string(got), err)
	}

	// StreamGunWithConn closer must NOT be closed when Init fails with ErrRealityAuthFailed
	tc := &trackCloser{}
	c2 := &Conn{
		initFn: func(*httputils.NetAddr) (io.ReadCloser, error) {
			return nil, errors.Join(tlsC.ErrRealityAuthFailed)
		},
		writer: io.Discard,
		closer: tc,
	}
	if err := c2.Init(); !errors.Is(err, tlsC.ErrRealityAuthFailed) {
		t.Fatalf("expected ErrRealityAuthFailed, got %v", err)
	}
	_ = c2.Close()
	if tc.closed.Load() {
		t.Fatalf("expected gun.Conn.Close() to skip closing raw conn on ErrRealityAuthFailed")
	}
}
