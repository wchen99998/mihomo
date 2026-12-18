package encryption

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mlkem"
)

func makeTestEncInstances(tb testing.TB, xorMode, seconds uint32) (*ClientInstance, *ServerInstance) {
	tb.Helper()
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	mKey, err := mlkem.GenerateKey768()
	if err != nil {
		tb.Fatal(err)
	}
	cli := &ClientInstance{}
	if err := cli.Init([][]byte{xPriv.PublicKey().Bytes(), mKey.EncapsulationKey().Bytes()}, xorMode, seconds, "100-35-35.0-0-0"); err != nil {
		tb.Fatal(err)
	}
	srv := &ServerInstance{}
	if err := srv.Init([][]byte{xPriv.Bytes(), mKey.Bytes()}, xorMode, int64(seconds*600), int64(seconds*600), "100-35-35.0-0-0"); err != nil {
		tb.Fatal(err)
	}
	return cli, srv
}

func makeTestTCPPair(tb testing.TB) (net.Conn, net.Conn) {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	defer ln.Close()
	var sConn net.Conn
	var sErr error
	done := make(chan struct{})
	go func() {
		sConn, sErr = ln.Accept()
		close(done)
	}()
	cConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		tb.Fatal(err)
	}
	<-done
	if sErr != nil {
		cConn.Close()
		tb.Fatal(sErr)
	}
	return cConn, sConn
}

type memConn struct {
	r *bytes.Reader
	w *bytes.Buffer
}

func (m *memConn) Read(b []byte) (int, error)         { return m.r.Read(b) }
func (m *memConn) Write(b []byte) (int, error)        { return m.w.Write(b) }
func (m *memConn) Close() error                       { return nil }
func (m *memConn) LocalAddr() net.Addr                { return nil }
func (m *memConn) RemoteAddr() net.Addr               { return nil }
func (m *memConn) SetDeadline(t time.Time) error      { return nil }
func (m *memConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *memConn) SetWriteDeadline(t time.Time) error { return nil }

type failAfterNWritesConn struct {
	net.Conn
	allowed int
	writes  int
	err     error
}

func (f *failAfterNWritesConn) Write(b []byte) (int, error) {
	f.writes++
	if f.writes > f.allowed {
		return 0, f.err
	}
	return len(b), nil
}

func TestEncryption_1RTT_And_0RTT_Concurrent_Race(t *testing.T) {
	for _, xorMode := range []uint32{0, 1, 2} {
		cli, srv := makeTestEncInstances(t, xorMode, 1)

		// 1-RTT warms up 0-RTT ticket
		c1, s1 := makeTestTCPPair(t)
		srvDone := make(chan error, 1)
		go func() {
			defer s1.Close()
			sc, err := srv.Handshake(s1, nil)
			if err != nil {
				srvDone <- err
				return
			}
			buf := make([]byte, 16)
			n, err := sc.Read(buf)
			if err != nil {
				srvDone <- err
				return
			}
			_, err = sc.Write(buf[:n])
			srvDone <- err
		}()
		cc, err := cli.Handshake(c1)
		if err != nil {
			t.Fatalf("xorMode=%d 1RTT handshake: %v", xorMode, err)
		}
		if _, err := cc.Write([]byte("hello-1rtt")); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, 10)
		if _, err := io.ReadFull(cc, resp); err != nil {
			t.Fatal(err)
		}
		if string(resp) != "hello-1rtt" {
			t.Fatalf("1RTT mismatch: %q", resp)
		}
		cc.Close()
		if err := <-srvDone; err != nil {
			t.Fatal(err)
		}

		// Concurrent 0-RTT handshakes under -race
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c2, s2 := makeTestTCPPair(t)
				defer c2.Close()
				defer s2.Close()
				done := make(chan error, 1)
				go func() {
					sc, err := srv.Handshake(s2, nil)
					if err != nil {
						done <- err
						return
					}
					buf := make([]byte, 10)
					if _, err := io.ReadFull(sc, buf); err != nil {
						done <- err
						return
					}
					_, err = sc.Write(buf)
					done <- err
				}()
				cc2, err := cli.Handshake(c2)
				if err != nil {
					t.Errorf("0RTT handshake: %v", err)
					return
				}
				if _, err := cc2.Write([]byte("hello-0rtt")); err != nil {
					t.Errorf("0RTT write: %v", err)
					return
				}
				got := make([]byte, 10)
				if _, err := io.ReadFull(cc2, got); err != nil {
					t.Errorf("0RTT read: %v", err)
					return
				}
				if string(got) != "hello-0rtt" {
					t.Errorf("0RTT mismatch: %q", got)
				}
				if err := <-done; err != nil {
					t.Errorf("0RTT server: %v", err)
				}
			}()
		}
		wg.Wait()
	}
}

func TestEncryption_CommonConn_ConcurrentReadWrite_Race(t *testing.T) {
	c1, s1 := makeTestTCPPair(t)
	defer c1.Close()
	defer s1.Close()

	key := bytes.Repeat([]byte{0x55}, 32)
	cc := NewCommonConn(c1, true)
	cc.AEAD = NewAEAD([]byte("c2s"), key, true)
	cc.PeerAEAD = NewAEAD([]byte("s2c"), key, true)
	sc := NewCommonConn(s1, true)
	sc.AEAD = NewAEAD([]byte("s2c"), key, true)
	sc.PeerAEAD = NewAEAD([]byte("c2s"), key, true)

	// Server drains client writes and concurrently writes frames for concurrent client readers.
	const frames = 64
	payload := bytes.Repeat([]byte("R"), 256)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			buf := make([]byte, 512)
			for i := 0; i < frames; i++ {
				if _, err := sc.Read(buf); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < frames; i++ {
				if _, err := sc.Write(payload); err != nil {
					return
				}
			}
		}()
		wg.Wait()
	}()

	var wg sync.WaitGroup
	// Multiple concurrent readers on the SAME CommonConn
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 256)
			for i := 0; i < frames/4; i++ {
				if _, err := io.ReadFull(cc, buf); err != nil {
					t.Errorf("concurrent Read: %v", err)
					return
				}
			}
		}()
	}
	// Multiple concurrent writers on the SAME CommonConn
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < frames/4; i++ {
				if _, err := cc.Write(payload); err != nil {
					t.Errorf("concurrent Write: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	<-srvDone
}

func TestEncryption_CommonConn_MultiChunkWritePartialError(t *testing.T) {
	writeErr := errors.New("injected write error")
	mc := &failAfterNWritesConn{allowed: 1, err: writeErr}
	key := bytes.Repeat([]byte{0x77}, 32)
	cc := NewCommonConn(mc, true)
	cc.AEAD = NewAEAD([]byte("c2s"), key, true)

	payload := bytes.Repeat([]byte("M"), 20000) // 3 chunks: 8192 + 8192 + 3616
	n, err := cc.Write(payload)
	if !errors.Is(err, writeErr) {
		t.Fatalf("expected %v, got %v", writeErr, err)
	}
	if n != 8192 {
		t.Fatalf("expected partial completed bytes=8192, got %d", n)
	}
}

func TestXorConn_WriteDoesNotMutateCallerBuffer(t *testing.T) {
	c1, s1 := makeTestTCPPair(t)
	defer c1.Close()
	defer s1.Close()

	key := bytes.Repeat([]byte{0x11}, 32)
	iv := bytes.Repeat([]byte{0x22}, 16)
	xc := NewXorConn(c1, NewCTR(key, iv), NewCTR(key, iv), 0, 0)
	xs := NewXorConn(s1, NewCTR(key, iv), NewCTR(key, iv), 0, 0)

	orig := make([]byte, 5+32)
	EncodeHeader(orig, 32)
	copy(orig[5:], bytes.Repeat([]byte("X"), 32))
	snapshot := bytes.Clone(orig)

	done := make(chan []byte, 1)
	go func() {
		rb := make([]byte, len(orig))
		_, _ = io.ReadFull(xs, rb)
		done <- rb
	}()
	if _, err := xc.Write(orig); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(orig, snapshot) {
		t.Fatalf("XorConn.Write mutated caller's input slice!")
	}
	got := <-done
	if !bytes.Equal(got, snapshot) {
		t.Fatalf("XorConn round-trip mismatch")
	}
}

func TestEncryption_CommonConn_Read_ZeroAllocs(t *testing.T) {
	// Pre-encrypt 120 frames into a single deterministic in-memory buffer so
	// testing.AllocsPerRun measures ONLY CommonConn.Read with zero concurrent goroutines.
	key := bytes.Repeat([]byte{0x33}, 32)
	var wire bytes.Buffer
	writer := NewCommonConn(&memConn{w: &wire}, true)
	writer.AEAD = NewAEAD([]byte("s2c"), key, true)

	payload := bytes.Repeat([]byte("A"), 4096)
	const totalFrames = 120
	for i := 0; i < totalFrames; i++ {
		if _, err := writer.Write(payload); err != nil {
			t.Fatal(err)
		}
	}

	readerConn := &memConn{r: bytes.NewReader(wire.Bytes())}
	cc := NewCommonConn(readerConn, true)
	cc.PeerAEAD = NewAEAD([]byte("s2c"), key, true)

	readBuf := make([]byte, 4096)
	// Warmup rawInput capacity once
	if n, err := cc.Read(readBuf); err != nil || n != 4096 {
		t.Fatalf("warmup read: n=%d err=%v", n, err)
	}

	allocs := testing.AllocsPerRun(100, func() {
		n, err := cc.Read(readBuf)
		if err != nil || n != 4096 {
			t.Fatalf("steady-state read: n=%d err=%v", n, err)
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op on steady-state CommonConn.Read, got %v", allocs)
	}
}

func TestEncryption_ClientHandshake_PropagatesAEADError(t *testing.T) {
	cli, _ := makeTestEncInstances(t, 0, 0)
	c1, s1 := makeTestTCPPair(t)
	defer c1.Close()
	defer s1.Close()

	go func() {
		tmp := make([]byte, 4096)
		_, _ = s1.Read(tmp)
		_, _ = s1.Write(bytes.Repeat([]byte{0xFF}, 1088+32+16))
	}()

	_, err := cli.Handshake(c1)
	if err == nil {
		t.Fatalf("expected AEAD authentication error on corrupted PFS response, got nil")
	}
	if err.Error() != "cipher: message authentication failed" {
		t.Fatalf("expected exact error %q, got: %v", "cipher: message authentication failed", err)
	}
}
