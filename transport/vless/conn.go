package vless

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/vless/vision"

	"github.com/gofrs/uuid/v5"
	"google.golang.org/protobuf/proto"
)

type Conn struct {
	N.ExtendedConn
	dst         *DstAddr
	id          uuid.UUID
	addons      *Addons
	addonsBytes []byte
	readMu      sync.Mutex
	writeMu     sync.Mutex
	received    atomic.Bool
	sent        atomic.Bool
}

func (vc *Conn) Read(b []byte) (int, error) {
	if !vc.received.Load() {
		vc.readMu.Lock()
		if !vc.received.Load() {
			if err := vc.recvResponse(); err != nil {
				vc.readMu.Unlock()
				return 0, err
			}
			vc.received.Store(true)
		}
		vc.readMu.Unlock()
	}
	return vc.ExtendedConn.Read(b)
}

func (vc *Conn) ReadBuffer(buffer *buf.Buffer) error {
	if !vc.received.Load() {
		vc.readMu.Lock()
		if !vc.received.Load() {
			if err := vc.recvResponse(); err != nil {
				vc.readMu.Unlock()
				return err
			}
			vc.received.Store(true)
		}
		vc.readMu.Unlock()
	}
	return vc.ExtendedConn.ReadBuffer(buffer)
}

func (vc *Conn) Write(p []byte) (int, error) {
	if !vc.sent.Load() {
		vc.writeMu.Lock()
		if !vc.sent.Load() {
			err := vc.sendRequest(p)
			if err == nil {
				vc.sent.Store(true)
			}
			vc.writeMu.Unlock()
			if err != nil {
				return 0, err
			}
			return len(p), nil
		}
		vc.writeMu.Unlock()
	}

	return vc.ExtendedConn.Write(p)
}

func (vc *Conn) WriteBuffer(buffer *buf.Buffer) error {
	if !vc.sent.Load() {
		vc.writeMu.Lock()
		if !vc.sent.Load() {
			addonsBytes, err := vc.marshalAddons()
			if err != nil {
				vc.writeMu.Unlock()
				buffer.Release()
				return err
			}
			headerLen := vc.requestHeaderLen(len(addonsBytes))
			downstreamHeadroom := N.CalculateFrontHeadroom(vc.ExtendedConn)
			if buffer.Start() >= headerLen+downstreamHeadroom {
				vc.writeRequestHeader(buffer.ExtendHeader(headerLen), addonsBytes)
				err = vc.ExtendedConn.WriteBuffer(buffer)
				if err == nil {
					vc.sent.Store(true)
				}
				vc.writeMu.Unlock()
				return err
			}
			err = vc.sendRequestWithAddons(buffer.Bytes(), addonsBytes)
			buffer.Release()
			if err == nil {
				vc.sent.Store(true)
			}
			vc.writeMu.Unlock()
			return err
		}
		vc.writeMu.Unlock()
	}

	return vc.ExtendedConn.WriteBuffer(buffer)
}

func (vc *Conn) marshalAddons() ([]byte, error) {
	if vc.addonsBytes != nil {
		return vc.addonsBytes, nil
	}
	if vc.addons != nil {
		return proto.Marshal(vc.addons)
	}
	return nil, nil
}

func (vc *Conn) requestHeaderLen(addonsLen int) int {
	headerLen := 1 + 16 + 1 + addonsLen + 1 // version + uuid + addonsLen + addons + command
	if !vc.dst.Mux {
		headerLen += 2 + 1 + len(vc.dst.Addr) // port + addrType + addr
	}
	return headerLen
}

func (vc *Conn) writeRequestHeader(dst, addonsBytes []byte) {
	off := 0
	dst[off] = Version
	off++
	off += copy(dst[off:], vc.id[:])
	dst[off] = byte(len(addonsBytes))
	off++
	off += copy(dst[off:], addonsBytes)
	if vc.dst.Mux {
		dst[off] = CommandMux
		return
	}
	if vc.dst.UDP {
		dst[off] = CommandUDP
	} else {
		dst[off] = CommandTCP
	}
	off++
	binary.BigEndian.PutUint16(dst[off:off+2], vc.dst.Port)
	off += 2
	dst[off] = vc.dst.AddrType
	off++
	copy(dst[off:], vc.dst.Addr)
}

func (vc *Conn) sendRequest(p []byte) error {
	addonsBytes, err := vc.marshalAddons()
	if err != nil {
		return err
	}
	return vc.sendRequestWithAddons(p, addonsBytes)
}

func (vc *Conn) sendRequestWithAddons(p, addonsBytes []byte) (err error) {
	headerLen := vc.requestHeaderLen(len(addonsBytes))
	buffer := buf.NewSize(headerLen + len(p))
	defer buffer.Release()

	vc.writeRequestHeader(buffer.Extend(headerLen), addonsBytes)
	buf.Must(buf.Error(buffer.Write(p)))

	_, err = vc.ExtendedConn.Write(buffer.Bytes())
	return
}

func (vc *Conn) recvResponse() (err error) {
	var buffer [2]byte
	_, err = io.ReadFull(vc.ExtendedConn, buffer[:])
	if err != nil {
		return err
	}

	if buffer[0] != Version {
		return errors.New("unexpected response version")
	}

	length := int64(buffer[1])
	if length != 0 { // addon data length > 0
		if _, err = io.CopyN(io.Discard, vc.ExtendedConn, length); err != nil { // just discard
			return err
		}
	}

	return
}

func (vc *Conn) Upstream() any {
	return vc.ExtendedConn
}

func (vc *Conn) ReaderReplaceable() bool {
	return vc.received.Load()
}

func (vc *Conn) WriterReplaceable() bool {
	return vc.sent.Load()
}

func (vc *Conn) NeedHandshake() bool {
	return !vc.sent.Load()
}

// newConn return a Conn instance
func newConn(conn net.Conn, client *Client, dst *DstAddr) (net.Conn, error) {
	c := &Conn{
		ExtendedConn: N.NewExtendedConn(conn),
		id:           client.uuid,
		addons:       client.Addons,
		addonsBytes:  client.addonsBytes,
		dst:          dst,
	}

	if client.Addons != nil {
		switch client.Addons.Flow {
		case XRV:
			visionConn, err := vision.NewConn(c, conn, c.id)
			if err != nil {
				return nil, err
			}
			return visionConn, nil
		}
	}

	return c, nil
}
