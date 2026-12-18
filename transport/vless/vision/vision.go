// Package vision implements VLESS flow `xtls-rprx-vision` introduced by Xray-core.
//
// same logic as https://github.com/XTLS/Xray-core/blob/v25.9.11/proxy/proxy.go
package vision

import (
	"bytes"
	gotls "crypto/tls"
	"errors"
	"fmt"
	"net"
	"reflect"
	"unsafe"

	N "github.com/metacubex/mihomo/common/net"
	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/vless/encryption"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/tls"
)

var ErrNotHandshakeComplete = errors.New("tls connection not handshake complete")
var ErrNotTLS13 = errors.New("XTLS Vision based on TLS 1.3 outer connection")

type tlsBufferOffsets struct {
	inputOffset    uintptr
	rawInputOffset uintptr
	hasInput       bool
	hasRawInput    bool
}

var (
	bytesReaderType = reflect.TypeOf(bytes.Reader{})
	bytesBufferType = reflect.TypeOf(bytes.Buffer{})

	gotlsConnOffsets   = lookupTLSBufferOffsets(reflect.TypeOf(gotls.Conn{}))
	metaTLSConnOffsets = lookupTLSBufferOffsets(reflect.TypeOf(tls.Conn{}))
	utlsConnOffsets    = lookupTLSBufferOffsets(reflect.TypeOf(tlsC.Conn{}))
)

func lookupTLSBufferOffsets(t reflect.Type) (o tlsBufferOffsets) {
	if f, ok := t.FieldByName("input"); ok && f.Type == bytesReaderType {
		o.inputOffset = f.Offset
		o.hasInput = true
	}
	if f, ok := t.FieldByName("rawInput"); ok && f.Type == bytesBufferType {
		o.rawInputOffset = f.Offset
		o.hasRawInput = true
	}
	return o
}

const maxUnwrapDepth = 64

func isNilAny(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

func isNilNetConn(c net.Conn) bool {
	if c == nil {
		return true
	}
	if tc, ok := c.(*net.TCPConn); ok {
		return tc == nil
	}
	return isNilAny(c)
}

func NewConn(conn net.Conn, tlsConn net.Conn, userUUID uuid.UUID) (*Conn, error) {
	c := &Conn{
		ExtendedReader:             N.NewExtendedReader(conn),
		ExtendedWriter:             N.NewExtendedWriter(conn),
		Conn:                       conn,
		userUUID:                   userUUID,
		packetsToFilter:            8,
		readProcess:                true,
		readFilterUUID:             true,
		writeFilterApplicationData: true,
	}
	c.writeOnceUserUUID = c.userUUID[:]
	c.writeHasUUID.Store(true)

	var (
		offsets tlsBufferOffsets
		p       unsafe.Pointer
		found   bool
	)
	var upstream any = tlsConn
	for depth := 0; depth < maxUnwrapDepth && upstream != nil; depth++ {
		matchedKnown := false
		switch underlying := upstream.(type) {
		case *gotls.Conn:
			matchedKnown = true
			if underlying != nil {
				tlsConn = underlying
				c.netConn = underlying.NetConn()
				offsets = gotlsConnOffsets
				p = unsafe.Pointer(underlying)
				found = true
			}
		case *tls.Conn:
			matchedKnown = true
			if underlying != nil {
				tlsConn = underlying
				c.netConn = underlying.NetConn()
				offsets = metaTLSConnOffsets
				p = unsafe.Pointer(underlying)
				found = true
			}
		case *tlsC.Conn:
			matchedKnown = true
			if underlying != nil {
				tlsConn = underlying
				c.netConn = underlying.NetConn()
				offsets = utlsConnOffsets
				p = unsafe.Pointer(underlying)
				found = true
			}
		case *tlsC.UConn:
			matchedKnown = true
			if underlying != nil && underlying.Conn != nil {
				tlsConn = underlying
				c.netConn = underlying.NetConn()
				offsets = utlsConnOffsets
				p = unsafe.Pointer(underlying.Conn)
				found = true
			}
		case *encryption.CommonConn:
			matchedKnown = true
			if underlying != nil {
				tlsConn = underlying
				c.netConn = underlying.Conn
				c.input, c.rawInput = underlying.VisionBuffers()
				p = nil
				found = true
			}
		}
		if !matchedKnown && isNilAny(upstream) {
			break
		}
		if u, ok := upstream.(N.ReaderWithUpstream); !ok || !u.ReaderReplaceable() { // must replaceable
			break
		}
		var next any
		if u, ok := upstream.(N.WithUpstreamReader); ok {
			next = u.UpstreamReader()
		} else if u, ok := upstream.(N.WithUpstream); ok {
			next = u.Upstream()
		} else {
			break
		}
		if next == nil {
			break
		}
		upstream = next
	}
	if !found || isNilNetConn(c.netConn) {
		log.Warnln("vision: not a valid supported TLS connection: %s", reflect.TypeOf(tlsConn))
		return nil, fmt.Errorf(`failed to use vision, maybe "tls" is not enable and "encryption" is empty`)
	}

	if err := checkTLSVersion(tlsConn); err != nil {
		if errors.Is(err, ErrNotHandshakeComplete) {
			log.Warnln("vision: TLS connection not handshake complete: %s", reflect.TypeOf(tlsConn))
		} else {
			return nil, err
		}
	}

	if p != nil {
		if offsets.hasInput {
			c.input = (*bytes.Reader)(unsafe.Add(p, offsets.inputOffset))
		}
		if offsets.hasRawInput {
			c.rawInput = (*bytes.Buffer)(unsafe.Add(p, offsets.rawInputOffset))
		}
	}
	return c, nil
}

func checkTLSVersion(tlsConn net.Conn) error {
	switch underlying := tlsConn.(type) {
	case *gotls.Conn:
		state := underlying.ConnectionState()
		if !state.HandshakeComplete {
			return ErrNotHandshakeComplete
		}
		if state.Version != gotls.VersionTLS13 {
			return ErrNotTLS13
		}
	case *tls.Conn:
		state := underlying.ConnectionState()
		if !state.HandshakeComplete {
			return ErrNotHandshakeComplete
		}
		if state.Version != tls.VersionTLS13 {
			return ErrNotTLS13
		}
	case *tlsC.Conn:
		state := underlying.ConnectionState()
		if !state.HandshakeComplete {
			return ErrNotHandshakeComplete
		}
		if state.Version != tlsC.VersionTLS13 {
			return ErrNotTLS13
		}
	case *tlsC.UConn:
		state := underlying.ConnectionState()
		if !state.HandshakeComplete {
			return ErrNotHandshakeComplete
		}
		if state.Version != tlsC.VersionTLS13 {
			return ErrNotTLS13
		}
	}
	return nil
}
