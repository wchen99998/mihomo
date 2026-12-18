package vision_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/vless"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	"github.com/metacubex/mihomo/transport/vless/vision"

	"github.com/gofrs/uuid/v5"
	utls "github.com/metacubex/utls"
)

var (
	visionTestCertOnce sync.Once
	visionTestCert     gotls.Certificate
	visionTestUUID     = uuid.Must(uuid.FromString("b831381d-6324-4d53-ad4f-8cda48b30811"))
	visionTestUUIDStr  = "b831381d-6324-4d53-ad4f-8cda48b30811"
)

func getVisionTestCert(tb testing.TB) gotls.Certificate {
	tb.Helper()
	visionTestCertOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "localhost"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{"localhost"},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			panic(err)
		}
		visionTestCert = gotls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}
	})
	return visionTestCert
}

func makeVisionTCPPair(tb testing.TB) (net.Conn, net.Conn) {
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

func makeVisionTLS13Pair(tb testing.TB, useUTLS bool) (clientTLS net.Conn, serverTLS *gotls.Conn, rawClient net.Conn, rawServer net.Conn) {
	tb.Helper()
	rawClient, rawServer = makeVisionTCPPair(tb)
	cert := getVisionTestCert(tb)
	srvCfg := &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS13,
		MaxVersion:   gotls.VersionTLS13,
	}
	serverTLS = gotls.Server(rawServer, srvCfg)
	errCh := make(chan error, 1)
	go func() { errCh <- serverTLS.Handshake() }()
	if useUTLS {
		uCfg := &utls.Config{
			ServerName:         "localhost",
			InsecureSkipVerify: true,
			MinVersion:         utls.VersionTLS13,
			MaxVersion:         utls.VersionTLS13,
		}
		uConn := utls.UClient(rawClient, uCfg, utls.HelloChrome_120)
		if err := uConn.Handshake(); err != nil {
			tb.Fatal(err)
		}
		clientTLS = uConn
	} else {
		cliCfg := &gotls.Config{
			ServerName:         "localhost",
			InsecureSkipVerify: true,
			MinVersion:         gotls.VersionTLS13,
			MaxVersion:         gotls.VersionTLS13,
		}
		cTLS := gotls.Client(rawClient, cliCfg)
		if err := cTLS.Handshake(); err != nil {
			tb.Fatal(err)
		}
		clientTLS = cTLS
	}
	if err := <-errCh; err != nil {
		tb.Fatal(err)
	}
	return clientTLS, serverTLS, rawClient, rawServer
}

func makeTestClientHello() []byte {
	p := make([]byte, 200)
	p[0], p[1], p[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(p[3:5], uint16(len(p)-5))
	p[5] = 0x01
	return p
}

func makeTestServerHelloTLS13() []byte {
	// RFC 8446 compliant TLS 1.3 ServerHello:
	// record header (5) + handshake header (4) + legacy_version (2) + random (32) +
	// session_id_len (1) + session_id (32) + cipher_suite (2) + compression (1) +
	// ext_total_len (2) + supported_versions ext (6: 00 2b 00 02 03 04) = 87 bytes.
	const hsBodyLen = 2 + 32 + 1 + 32 + 2 + 1 + 2 + 6 // 78
	const recLen = 4 + hsBodyLen                      // 82
	p := make([]byte, 5+recLen)
	p[0], p[1], p[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(p[3:5], recLen)
	p[5] = 0x02 // ServerHello
	p[6], p[7], p[8] = 0x00, 0x00, hsBodyLen
	p[9], p[10] = 0x03, 0x03 // legacy_version TLS 1.2
	p[43] = 32               // session_id_len
	p[76], p[77] = 0x13, 0x01
	p[78] = 0x00                                             // legacy_compression_method = 0
	binary.BigEndian.PutUint16(p[79:81], 6)                  // extensions length = 6
	copy(p[81:], []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}) // supported_versions TLS 1.3
	return p
}

func makeTestServerHelloTLS12() []byte {
	const hsBodyLen = 2 + 32 + 1 + 32 + 2 + 1 // 70 (no extensions)
	const recLen = 4 + hsBodyLen              // 74
	p := make([]byte, 5+recLen)
	p[0], p[1], p[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(p[3:5], recLen)
	p[5] = 0x02
	p[6], p[7], p[8] = 0x00, 0x00, hsBodyLen
	p[9], p[10] = 0x03, 0x03
	p[43] = 32
	p[76], p[77] = 0xc0, 0x2f
	p[78] = 0x00
	return p
}

func makeTestAppData(n int) []byte {
	p := make([]byte, 5+n)
	p[0], p[1], p[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(p[3:5], uint16(n))
	return p
}

func encodeTestVisionFrame(uid []byte, cmd byte, payload []byte, padLen int) []byte {
	out := make([]byte, 0, len(uid)+5+len(payload)+padLen)
	if uid != nil {
		out = append(out, uid...)
	}
	out = append(out, cmd)
	var lens [4]byte
	binary.BigEndian.PutUint16(lens[0:2], uint16(len(payload)))
	binary.BigEndian.PutUint16(lens[2:4], uint16(padLen))
	out = append(out, lens[:]...)
	out = append(out, payload...)
	if padLen > 0 {
		out = append(out, make([]byte, padLen)...)
	}
	return out
}

func readTestVLESSAndVisionFrame(r io.Reader, hasVLESSHeader, hasUUID bool) (byte, []byte, error) {
	if hasVLESSHeader {
		var hdr [18]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return 0, nil, err
		}
		if hdr[17] > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(hdr[17])); err != nil {
				return 0, nil, err
			}
		}
		var dstHdr [4]byte
		if _, err := io.ReadFull(r, dstHdr[:]); err != nil {
			return 0, nil, err
		}
		addrLen := 0
		switch dstHdr[3] {
		case vless.AtypIPv4:
			addrLen = 4
		case vless.AtypIPv6:
			addrLen = 16
		case vless.AtypDomainName:
			var l [1]byte
			if _, err := io.ReadFull(r, l[:]); err != nil {
				return 0, nil, err
			}
			addrLen = int(l[0])
		}
		if addrLen > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(addrLen)); err != nil {
				return 0, nil, err
			}
		}
	}
	if hasUUID {
		var u [16]byte
		if _, err := io.ReadFull(r, u[:]); err != nil {
			return 0, nil, err
		}
	}
	var vh [5]byte
	if _, err := io.ReadFull(r, vh[:]); err != nil {
		return 0, nil, err
	}
	cLen := int(binary.BigEndian.Uint16(vh[1:3]))
	pLen := int(binary.BigEndian.Uint16(vh[3:5]))
	payload := make([]byte, cLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if pLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(pLen)); err != nil {
			return 0, nil, err
		}
	}
	return vh[0], payload, nil
}

func TestVision_PaddingClearsStaleBytes(t *testing.T) {
	backing := bytes.Repeat([]byte{0xAA}, 2048)
	b := buf.With(backing)
	b.Resize(vision.PaddingHeaderLen, 0)
	payload := []byte("hello-vision-payload")
	_, _ = b.Write(payload)

	uid := visionTestUUID.Bytes()
	vision.ApplyPadding(b, 0x00, &uid, true)
	if uid != nil {
		t.Fatalf("expected userUUID pointer to be cleared after first ApplyPadding")
	}

	out := b.Bytes()
	if !bytes.Equal(out[:16], visionTestUUID[:]) {
		t.Fatalf("UUID mismatch")
	}
	cLen := int(binary.BigEndian.Uint16(out[17:19]))
	pLen := int(binary.BigEndian.Uint16(out[19:21]))
	if cLen != len(payload) {
		t.Fatalf("contentLen=%d want %d", cLen, len(payload))
	}
	if pLen <= 0 {
		t.Fatalf("expected non-zero paddingLen for TLS short payload, got %d", pLen)
	}
	padding := out[21+cLen : 21+cLen+pLen]
	for i, v := range padding {
		if v != 0 {
			t.Fatalf("stale byte 0x%02x leaked in Vision padding at offset %d", v, i)
		}
	}
}

func TestVision_FilterTLS_OffsetServerHello(t *testing.T) {
	rawC, rawS := makeVisionTCPPair(t)
	defer rawC.Close()
	defer rawS.Close()
	cc := encryption.NewCommonConn(rawC, true)
	vc, err := vision.NewConn(rawC, cc, visionTestUUID)
	if err != nil {
		t.Fatal(err)
	}

	// Prefix 10 arbitrary non-TLS bytes before ServerHello to verify offset indexing.
	prefixed := append(bytes.Repeat([]byte{0x99}, 10), makeTestServerHelloTLS13()...)
	idx := vc.FilterTLS(prefixed)
	if idx != 10 {
		t.Fatalf("FilterTLS index=%d want 10", idx)
	}

	// Now write an inner TLS AppData packet and verify Vision selects commandPaddingDirect (0x02)!
	done := make(chan []byte, 1)
	go func() {
		tmp := make([]byte, 4096)
		n, _ := rawS.Read(tmp)
		done <- tmp[:n]
	}()
	app := makeTestAppData(32)
	wb := buf.NewSize(2048)
	wb.Resize(vc.FrontHeadroom(), 0)
	_, _ = wb.Write(app)
	if err := vc.WriteBuffer(wb); err != nil {
		t.Fatal(err)
	}
	wire := <-done
	if len(wire) < 21 || wire[16] != 0x02 {
		t.Fatalf("expected commandPaddingDirect (0x02) after offset ServerHello, got cmd=0x%02x", wire[16])
	}
	if !vc.WriterReplaceable() {
		t.Fatalf("expected WriterReplaceable=true after commandPaddingDirect")
	}
}

func TestVision_FilterTLS_MalformedOffsetServerHelloFailsClosed(t *testing.T) {
	rawC, rawS := makeVisionTCPPair(t)
	defer rawC.Close()
	defer rawS.Close()
	cc := encryption.NewCommonConn(rawC, true)
	vc, err := vision.NewConn(rawC, cc, visionTestUUID)
	if err != nil {
		t.Fatal(err)
	}

	// Nonzero prefix + TLS record header + bogus handshake length (0) + raw TLS 1.3 marker substring.
	malformed := make([]byte, 120)
	copy(malformed[:10], bytes.Repeat([]byte{0x99}, 10))
	malformed[10], malformed[11], malformed[12] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(malformed[13:15], 105)
	malformed[15] = 0x02 // ServerHello type, but hsLen at [16:19] is 0 (invalid) and legacy_version is 0
	malformed[10+43] = 32
	malformed[10+76], malformed[10+77] = 0x13, 0x01
	copy(malformed[10+90:], []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04})

	vc.FilterTLS(malformed)

	done := make(chan []byte, 1)
	go func() {
		tmp := make([]byte, 4096)
		n, _ := rawS.Read(tmp)
		done <- tmp[:n]
	}()
	wb := buf.NewSize(2048)
	wb.Resize(vc.FrontHeadroom(), 0)
	_, _ = wb.Write(makeTestAppData(32))
	if err := vc.WriteBuffer(wb); err != nil {
		t.Fatal(err)
	}
	wire := <-done
	if len(wire) < 21 || wire[16] == 0x02 {
		t.Fatalf("malformed ServerHello must fail closed and NOT authorize commandPaddingDirect (got cmd=0x%02x)", wire[16])
	}
}

func TestVision_FilterTLS_FragmentedAndDuplicateAndRecordAlignment(t *testing.T) {
	t.Run("split_across_supported_versions_succeeds", func(t *testing.T) {
		rawC, rawS := makeVisionTCPPair(t)
		defer rawC.Close()
		defer rawS.Close()
		cc := encryption.NewCommonConn(rawC, true)
		vc, err := vision.NewConn(rawC, cc, visionTestUUID)
		if err != nil {
			t.Fatal(err)
		}
		sh := makeTestServerHelloTLS13()
		// Split right inside the 6-byte supported_versions extension!
		split := len(sh) - 3
		vc.FilterTLS(sh[:split])
		vc.FilterTLS(sh[split:])

		done := make(chan []byte, 1)
		go func() {
			tmp := make([]byte, 4096)
			n, _ := rawS.Read(tmp)
			done <- tmp[:n]
		}()
		wb := buf.NewSize(2048)
		wb.Resize(vc.FrontHeadroom(), 0)
		_, _ = wb.Write(makeTestAppData(32))
		if err := vc.WriteBuffer(wb); err != nil {
			t.Fatal(err)
		}
		wire := <-done
		if len(wire) < 21 || wire[16] != 0x02 {
			t.Fatalf("expected valid split TLS 1.3 ServerHello to enable direct (0x02), got 0x%02x", wire[16])
		}
	})

	t.Run("duplicate_supported_versions_fails_closed", func(t *testing.T) {
		rawC, rawS := makeVisionTCPPair(t)
		defer rawC.Close()
		defer rawS.Close()
		cc := encryption.NewCommonConn(rawC, true)
		vc, err := vision.NewConn(rawC, cc, visionTestUUID)
		if err != nil {
			t.Fatal(err)
		}
		// Valid framing EXCEPT duplicate supported_versions extensions.
		const hsBodyLen = 2 + 32 + 1 + 32 + 2 + 1 + 2 + 12 // 84
		const recLen = 4 + hsBodyLen                       // 88
		p := make([]byte, 5+recLen)
		p[0], p[1], p[2] = 0x16, 0x03, 0x03
		binary.BigEndian.PutUint16(p[3:5], recLen)
		p[5] = 0x02
		p[6], p[7], p[8] = 0x00, 0x00, hsBodyLen
		p[9], p[10] = 0x03, 0x03
		p[43] = 32
		p[76], p[77] = 0x13, 0x01
		p[78] = 0x00
		binary.BigEndian.PutUint16(p[79:81], 12)
		copy(p[81:87], []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04})
		copy(p[87:93], []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04})
		vc.FilterTLS(p)

		done := make(chan []byte, 1)
		go func() {
			tmp := make([]byte, 4096)
			n, _ := rawS.Read(tmp)
			done <- tmp[:n]
		}()
		wb := buf.NewSize(2048)
		wb.Resize(vc.FrontHeadroom(), 0)
		_, _ = wb.Write(makeTestAppData(32))
		if err := vc.WriteBuffer(wb); err != nil {
			t.Fatal(err)
		}
		wire := <-done
		if len(wire) < 21 || wire[16] == 0x02 {
			t.Fatalf("duplicate supported_versions must fail closed, got cmd=0x%02x", wire[16])
		}
	})

	t.Run("record_boundary_mismatch_fails_closed", func(t *testing.T) {
		rawC, rawS := makeVisionTCPPair(t)
		defer rawC.Close()
		defer rawS.Close()
		cc := encryption.NewCommonConn(rawC, true)
		vc, err := vision.NewConn(rawC, cc, visionTestUUID)
		if err != nil {
			t.Fatal(err)
		}
		sh := makeTestServerHelloTLS13()
		// Inflate recLen by 10 bytes beyond hsLen+4 so TLS 1.3 record alignment fails!
		origRecLen := binary.BigEndian.Uint16(sh[3:5])
		binary.BigEndian.PutUint16(sh[3:5], origRecLen+10)
		sh = append(sh, make([]byte, 10)...)
		vc.FilterTLS(sh)

		done := make(chan []byte, 1)
		go func() {
			tmp := make([]byte, 4096)
			n, _ := rawS.Read(tmp)
			done <- tmp[:n]
		}()
		wb := buf.NewSize(2048)
		wb.Resize(vc.FrontHeadroom(), 0)
		_, _ = wb.Write(makeTestAppData(32))
		if err := vc.WriteBuffer(wb); err != nil {
			t.Fatal(err)
		}
		wire := <-done
		if len(wire) < 21 || wire[16] == 0x02 {
			t.Fatalf("record-boundary mismatch must fail closed for TLS 1.3, got cmd=0x%02x", wire[16])
		}
	})
}

type nonComparableWrapper struct {
	net.Conn
	tags []string // makes struct non-comparable
}

func (w nonComparableWrapper) Upstream() any           { return w.Conn }
func (w nonComparableWrapper) ReaderReplaceable() bool { return true }

func TestVision_NewConn_TypedNilAndNonComparableWrapperSafety(t *testing.T) {
	rawC, rawS := makeVisionTCPPair(t)
	defer rawC.Close()
	defer rawS.Close()

	// Typed-nil *N.BufferedConn must not panic.
	var typedNilBuf *N.BufferedConn
	if _, err := vision.NewConn(rawC, typedNilBuf, visionTestUUID); err == nil {
		t.Fatalf("expected error on typed-nil *N.BufferedConn")
	}
	// Typed-nil *net.TCPConn inside CommonConn must be rejected.
	var typedNilTCP *net.TCPConn
	ccNil := encryption.NewCommonConn(typedNilTCP, true)
	if _, err := vision.NewConn(rawC, ccNil, visionTestUUID); err == nil {
		t.Fatalf("expected error on typed-nil *net.TCPConn netConn")
	}
	// Non-comparable wrapper must not panic on interface comparison.
	cc := encryption.NewCommonConn(rawC, true)
	wrap := nonComparableWrapper{Conn: cc, tags: []string{"a"}}
	vc, err := vision.NewConn(rawC, wrap, visionTestUUID)
	if err != nil || vc == nil {
		t.Fatalf("non-comparable wrapper unwrap failed: vc=%v err=%v", vc, err)
	}
}

func TestVision_ConcurrentFirstWrites_Race(t *testing.T) {
	rawC, rawS := makeVisionTCPPair(t)
	defer rawC.Close()
	defer rawS.Close()
	cc := encryption.NewCommonConn(rawC, true)
	vc, err := vision.NewConn(rawC, cc, visionTestUUID)
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		_, _ = io.Copy(io.Discard, rawS)
	}()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if id%2 == 0 {
				if _, err := vc.Write([]byte("concurrent-write-bytes")); err != nil {
					t.Errorf("Write: %v", err)
				}
			} else {
				b := buf.NewSize(2048)
				b.Resize(vision.PaddingHeaderLen, 0)
				_, _ = b.Write([]byte("concurrent-writebuffer"))
				if err := vc.WriteBuffer(b); err != nil {
					t.Errorf("WriteBuffer: %v", err)
				}
			}
		}(g)
	}
	wg.Wait()
}

type zeroReadConn struct {
	net.Conn
	headerSent bool
	header     []byte
}

func (z *zeroReadConn) Read(b []byte) (int, error) {
	if !z.headerSent {
		z.headerSent = true
		return copy(b, z.header), nil
	}
	return 0, nil // simulates misbehaving reader returning (0, nil)
}

func TestVision_ReadBuffer_PreservesPriorBytesAndNoProgressGuard(t *testing.T) {
	rawC, rawS := makeVisionTCPPair(t)
	defer rawC.Close()
	defer rawS.Close()
	cc := encryption.NewCommonConn(rawC, true)

	// 1. Verify ReadBuffer preserves bytes already in caller buffer on Truncate.
	vc1, err := vision.NewConn(rawC, cc, visionTestUUID)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = rawS.Write(encodeTestVisionFrame(visionTestUUID[:], 0x00, []byte("WORLD"), 0))
	}()
	b := buf.NewSize(64)
	defer b.Release()
	_, _ = b.Write([]byte("HELLO_"))
	if err := vc1.ReadBuffer(b); err != nil {
		t.Fatalf("ReadBuffer with pre-populated buffer: %v", err)
	}
	if string(b.Bytes()) != "HELLO_WORLD" {
		t.Fatalf("prior buffer bytes overwritten: got %q want HELLO_WORLD", b.Bytes())
	}

	// 2. Verify padding discard returns io.ErrNoProgress on (0, nil) instead of spinning forever.
	var hdr [21]byte
	copy(hdr[:16], visionTestUUID[:])
	hdr[16] = 0x00
	binary.BigEndian.PutUint16(hdr[17:19], 0)  // contentLen=0
	binary.BigEndian.PutUint16(hdr[19:21], 16) // paddingLen=16
	zc := &zeroReadConn{Conn: rawC, header: hdr[:]}
	vc2, err := vision.NewConn(zc, cc, visionTestUUID)
	if err != nil {
		t.Fatal(err)
	}
	b2 := buf.NewSize(64)
	defer b2.Release()
	if err := vc2.ReadBuffer(b2); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("expected io.ErrNoProgress on zero-progress padding discard, got %v", err)
	}

	// 3. Verify delegated ReadBuffer AFTER commandPaddingEnd preserves pre-populated buffer bytes.
	rawC3, rawS3 := makeVisionTCPPair(t)
	defer rawC3.Close()
	defer rawS3.Close()
	cc3 := encryption.NewCommonConn(rawC3, true)
	vc3, err := vision.NewConn(rawC3, cc3, visionTestUUID)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = rawS3.Write(encodeTestVisionFrame(visionTestUUID[:], 0x01, []byte("END"), 0))
		_, _ = rawS3.Write([]byte("AFTER"))
	}()
	b3 := buf.NewSize(64)
	defer b3.Release()
	if err := vc3.ReadBuffer(b3); err != nil {
		t.Fatalf("read end frame: %v", err)
	}
	b3.Reset()
	_, _ = b3.Write([]byte("PRE_"))
	if err := vc3.ReadBuffer(b3); err != nil {
		t.Fatalf("post-transition delegated ReadBuffer: %v", err)
	}
	if string(b3.Bytes()) != "PRE_AFTER" {
		t.Fatalf("delegated ReadBuffer clobbered pre-populated buffer: got %q want PRE_AFTER", b3.Bytes())
	}

	// 4. Verify Read() after End/Direct transition drains readPendingErr before delegating.
	rawC4, rawS4 := makeVisionTCPPair(t)
	defer rawC4.Close()
	defer rawS4.Close()
	cc4 := encryption.NewCommonConn(rawC4, true)
	eofErr := io.EOF
	var endEOFConn = &bytesThenErrConn{
		Conn: rawC4,
		reads: []struct {
			data []byte
			err  error
		}{
			{data: encodeTestVisionFrame(visionTestUUID[:], 0x01, []byte("END"), 0), err: nil},
			{data: []byte("TAIL"), err: eofErr},
		},
	}
	vc4, err := vision.NewConn(endEOFConn, cc4, visionTestUUID)
	if err != nil {
		t.Fatal(err)
	}
	b4 := buf.NewSize(64)
	defer b4.Release()
	if err := vc4.ReadBuffer(b4); err != nil {
		t.Fatalf("read end frame: %v", err)
	}
	b4.Reset()
	_, _ = b4.Write([]byte("X_"))
	if err := vc4.ReadBuffer(b4); err != nil {
		t.Fatalf("expected nil err on (TAIL, EOF) so bytes are delivered first, got %v", err)
	}
	if string(b4.Bytes()) != "X_TAIL" {
		t.Fatalf("got %q want X_TAIL", b4.Bytes())
	}
	var out [8]byte
	if n, err := vc4.Read(out[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected Read() to drain pending io.EOF, got n=%d err=%v", n, err)
	}
}

type bytesThenErrConn struct {
	net.Conn
	idx   int
	reads []struct {
		data []byte
		err  error
	}
}

func (c *bytesThenErrConn) Read(b []byte) (int, error) {
	if c.idx >= len(c.reads) {
		return 0, io.ErrUnexpectedEOF
	}
	r := &c.reads[c.idx]
	n := copy(b, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		err := r.err
		c.idx++
		return n, err
	}
	return n, nil
}

func TestVision_ReshapeBuffer_SplitsAndPreservesData(t *testing.T) {
	rawC, rawS := makeVisionTCPPair(t)
	defer rawC.Close()
	defer rawS.Close()
	cc := encryption.NewCommonConn(rawC, true)
	vc, err := vision.NewConn(rawC, cc, visionTestUUID)
	if err != nil {
		t.Fatal(err)
	}

	// Build a 16 KiB payload with TLS AppData marker at offset 5000 (<= 8171) and partial false markers.
	orig := bytes.Repeat([]byte{0x17, 0x03, 0x02, 0x41}, 4096)
	copy(orig[5000:], []byte{0x17, 0x03, 0x03})
	b := buf.NewSize(len(orig) + 64)
	b.Resize(vision.PaddingHeaderLen, 0)
	_, _ = b.Write(orig)

	bufs := vc.ReshapeBuffer(b)
	defer buf.ReleaseMulti(bufs)

	if len(bufs) < 2 {
		t.Fatalf("expected multiple reshaped buffers, got %d", len(bufs))
	}
	if bufs[0].Len() != 5000 {
		t.Fatalf("expected first split at TLS AppData marker 5000, got %d", bufs[0].Len())
	}
	var reassembled []byte
	for _, chunk := range bufs {
		reassembled = append(reassembled, chunk.Bytes()...)
	}
	if !bytes.Equal(reassembled, orig) {
		t.Fatalf("reshaped bytes mismatch")
	}
}

func TestVision_ReadBuffer_ExactFitInputRawInputDrain(t *testing.T) {
	rawC, rawS := makeVisionTCPPair(t)
	defer rawC.Close()
	defer rawS.Close()
	cc := encryption.NewCommonConn(rawC, true)
	vc, err := vision.NewConn(rawC, cc, visionTestUUID)
	if err != nil {
		t.Fatal(err)
	}

	// Pre-populate CommonConn's input (8 bytes) and rawInput (8 bytes) directly via VisionBuffers.
	inReader, rawBuf := cc.VisionBuffers()
	inReader.Reset([]byte("INPUT123"))
	rawBuf.WriteString("RAWIN456")

	// Server writes a single commandPaddingDirect frame with 4 bytes payload, then 8 raw bytes on TCP.
	go func() {
		frame := encodeTestVisionFrame(visionTestUUID[:], 0x02, []byte("BODY"), 16)
		_, _ = rawS.Write(frame)
		_, _ = rawS.Write([]byte("POST7890"))
	}()

	// 1. Read BODY
	b1 := buf.NewSize(32)
	if err := vc.ReadBuffer(b1); err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(b1.Bytes()) != "BODY" {
		t.Fatalf("got %q want BODY", b1.Bytes())
	}
	b1.Release()

	// 2. Drain with EXACT 8-byte buffer (must drain INPUT123 cleanly without ErrShortBuffer on rawInput!)
	b2 := buf.NewSize(8)
	if err := vc.ReadBuffer(b2); err != nil {
		t.Fatalf("exact-fit input drain returned error: %v", err)
	}
	if string(b2.Bytes()) != "INPUT123" {
		t.Fatalf("got %q want INPUT123", b2.Bytes())
	}
	b2.Release()

	// 3. Next call drains RAWIN456 and finishes transition to direct read!
	b3 := buf.NewSize(8)
	if err := vc.ReadBuffer(b3); err != nil {
		t.Fatalf("rawInput drain returned error: %v", err)
	}
	if string(b3.Bytes()) != "RAWIN456" {
		t.Fatalf("got %q want RAWIN456", b3.Bytes())
	}
	b3.Release()
	if !vc.ReaderReplaceable() {
		t.Fatalf("expected ReaderReplaceable=true after input and rawInput drained")
	}

	// 4. Subsequent read reads raw TCP bytes directly.
	var post [8]byte
	if _, err := io.ReadFull(vc, post[:]); err != nil {
		t.Fatalf("read post-direct: %v", err)
	}
	if string(post[:]) != "POST7890" {
		t.Fatalf("got %q want POST7890", post[:])
	}
}

func TestVision_ReadBuffer_PendingErrorPreservesBytes(t *testing.T) {
	rawC, rawS := makeVisionTCPPair(t)
	defer rawC.Close()
	defer rawS.Close()
	cc := encryption.NewCommonConn(rawC, true)
	vc, err := vision.NewConn(rawC, cc, visionTestUUID)
	if err != nil {
		t.Fatal(err)
	}

	// Server writes a frame header claiming 100 bytes payload, sends only 20 bytes, then closes (EOF).
	go func() {
		var hdr [21]byte
		copy(hdr[:16], visionTestUUID[:])
		hdr[16] = 0x00 // commandPaddingContinue
		binary.BigEndian.PutUint16(hdr[17:19], 100)
		binary.BigEndian.PutUint16(hdr[19:21], 0)
		_, _ = rawS.Write(hdr[:])
		_, _ = rawS.Write([]byte("0123456789abcdefghij"))
		rawS.Close()
	}()

	// Use tiny 8-byte caller buffer to trigger readRemainingBuffer + pending EOF!
	var got []byte
	var finalErr error
	for {
		b := buf.NewSize(8)
		err := vc.ReadBuffer(b)
		if b.Len() > 0 {
			got = append(got, b.Bytes()...)
		}
		b.Release()
		if err != nil {
			finalErr = err
			break
		}
	}
	if string(got) != "0123456789abcdefghij" {
		t.Fatalf("lost bytes before EOF: got %q", got)
	}
	if !errors.Is(finalErr, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", finalErr)
	}
}

func TestVision_CommandPaddingEnd_UnwrapsAndZeroHeadroom(t *testing.T) {
	cTLS, sTLS, rawC, rawS := makeVisionTLS13Pair(t, false)
	defer rawC.Close()
	defer rawS.Close()

	client, _ := vless.NewClient(visionTestUUIDStr, &vless.Addons{Flow: vless.XRV})
	dst := &vless.DstAddr{AddrType: vless.AtypIPv4, Addr: []byte{1, 1, 1, 1}, Port: 443}
	vConn, err := client.StreamConn(cTLS, dst)
	if err != nil {
		t.Fatal(err)
	}
	vc := vConn.(*vision.Conn)

	go func() {
		_, _, _ = readTestVLESSAndVisionFrame(sTLS, true, true)
		resp := append([]byte{0x00, 0x00}, encodeTestVisionFrame(visionTestUUID[:], 0x01, makeTestServerHelloTLS12(), 32)...)
		_, _ = sTLS.Write(resp)
		_, _, _ = readTestVLESSAndVisionFrame(sTLS, false, false)
		_, _ = sTLS.Write([]byte("PLAIN_AFTER_END"))
	}()

	if _, err := vc.Write(makeTestClientHello()); err != nil {
		t.Fatal(err)
	}
	tmp := make([]byte, 4096)
	if _, err := vc.Read(tmp); err != nil {
		t.Fatal(err)
	}
	if _, err := vc.Write(makeTestAppData(32)); err != nil {
		t.Fatal(err)
	}
	n, err := vc.Read(tmp)
	if err != nil || string(tmp[:n]) != "PLAIN_AFTER_END" {
		t.Fatalf("post-end read: n=%d got=%q err=%v", n, tmp[:n], err)
	}

	if !vc.ReaderReplaceable() || !vc.WriterReplaceable() {
		t.Fatalf("expected ReaderReplaceable & WriterReplaceable = true after commandPaddingEnd")
	}
	if vc.FrontHeadroom() != 0 || vc.RearHeadroom() != 0 {
		t.Fatalf("expected zero headroom after commandPaddingEnd, got front=%d rear=%d", vc.FrontHeadroom(), vc.RearHeadroom())
	}
	if vc.UpstreamReader() == rawC || vc.UpstreamWriter() == rawC {
		t.Fatalf("commandPaddingEnd must unwrap to vless/TLS conn, NOT raw TCPConn")
	}
}

func TestVision_FullDuplexRelay_DirectCopy_Race(t *testing.T) {
	appC, inS := makeVisionTCPPair(t)
	defer appC.Close()
	defer inS.Close()
	outTLS, srvTLS, rawOutC, rawOutS := makeVisionTLS13Pair(t, true)
	defer rawOutC.Close()
	defer rawOutS.Close()

	client, _ := vless.NewClient(visionTestUUIDStr, &vless.Addons{Flow: vless.XRV})
	dst := &vless.DstAddr{AddrType: vless.AtypIPv4, Addr: []byte{1, 1, 1, 1}, Port: 443}
	vConn, err := client.StreamConn(outTLS, dst)
	if err != nil {
		t.Fatal(err)
	}
	vc := vConn.(*vision.Conn)
	dConn := N.NewDeadlineConn(vc)

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		N.Relay(inS, dConn)
	}()

	srvErr := make(chan error, 1)
	srvDirectReady := make(chan struct{})
	go func() {
		if _, _, err := readTestVLESSAndVisionFrame(srvTLS, true, true); err != nil {
			close(srvDirectReady)
			srvErr <- err
			return
		}
		resp := append([]byte{0x00, 0x00}, encodeTestVisionFrame(visionTestUUID[:], 0x00, makeTestServerHelloTLS13(), 64)...)
		resp = append(resp, encodeTestVisionFrame(nil, 0x02, makeTestAppData(32), 32)...)
		if _, err := srvTLS.Write(resp); err != nil {
			close(srvDirectReady)
			srvErr <- err
			return
		}
		if _, _, err := readTestVLESSAndVisionFrame(srvTLS, false, false); err != nil {
			close(srvDirectReady)
			srvErr <- err
			return
		}
		// Signal that mock server's crypto/tls.Conn is done reading so rawOutS won't lose bytes to srvTLS.rawInput.
		close(srvDirectReady)
		// Full-duplex direct raw transfer on rawOutS
		payload := bytes.Repeat([]byte("Z"), 64*1024)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = rawOutS.Write(payload)
		}()
		go func() {
			defer wg.Done()
			got := make([]byte, len(payload))
			_, _ = io.ReadFull(rawOutS, got)
		}()
		wg.Wait()
		srvErr <- nil
	}()

	if _, err := appC.Write(makeTestClientHello()); err != nil {
		t.Fatal(err)
	}
	wantHS := len(makeTestServerHelloTLS13()) + len(makeTestAppData(32))
	hsBuf := make([]byte, wantHS)
	if _, err := io.ReadFull(appC, hsBuf); err != nil {
		t.Fatal(err)
	}
	if _, err := appC.Write(makeTestAppData(32)); err != nil {
		t.Fatal(err)
	}
	<-srvDirectReady

	payload := bytes.Repeat([]byte("Z"), 64*1024)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = appC.Write(payload)
	}()
	go func() {
		defer wg.Done()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(appC, got); err != nil {
			t.Errorf("appC read bulk: %v", err)
		} else if !bytes.Equal(got, payload) {
			t.Errorf("bulk payload mismatch")
		}
	}()
	wg.Wait()

	if err := <-srvErr; err != nil {
		t.Fatal(err)
	}
	if N.UnwrapReader(dConn) != rawOutC || N.UnwrapWriter(dConn) != rawOutC {
		t.Fatalf("expected direct-copy unwrap to raw *net.TCPConn")
	}
	appC.Close()
	rawOutS.Close()
	<-relayDone
}
