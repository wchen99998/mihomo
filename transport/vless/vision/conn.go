package vision

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/log"

	"github.com/gofrs/uuid/v5"
)

const (
	visionStateProcessing uint32 = iota
	visionStateEnd
	visionStateDirect
)

var (
	_ N.ExtendedConn       = (*Conn)(nil)
	_ N.WithUpstreamReader = (*Conn)(nil)
	_ N.WithUpstreamWriter = (*Conn)(nil)
)

type Conn struct {
	net.Conn // should be *vless.Conn
	N.ExtendedReader
	N.ExtendedWriter
	userUUID uuid.UUID

	// [*tls.Conn] or other tls-like [net.Conn]'s internal variables
	netConn  net.Conn      // tlsConn.NetConn()
	input    *bytes.Reader // &tlsConn.input or nil
	rawInput *bytes.Buffer // &tlsConn.rawInput or nil

	// Shared negotiation state protected by filterMu (fast-pathed by filterDone).
	filterDone        atomic.Bool
	filterMu          sync.Mutex
	packetsToFilter   int
	isTLS             bool
	isTLS12orAbove    bool
	enableXTLS        bool
	cipher            uint16
	serverHelloBuf    []byte
	serverHelloTarget int
	serverHelloRecLen int

	// Directional atomic states for race-free Upstream*/Replaceable/Headroom/Close checks.
	readState    atomic.Uint32
	writeState   atomic.Uint32
	writeHasUUID atomic.Bool

	// Independent read & write mutexes preserve full-duplex concurrency while
	// preventing races if multiple callers invoke Read/Write concurrently.
	readMu               sync.Mutex
	readRemainingBuffer  *buf.Buffer
	readPendingErr       error
	readRemainingContent int
	readRemainingPadding int
	readProcess          bool
	readFilterUUID       bool
	readLastCommand      byte
	readDiscardScratch   [PaddingHeaderLen]byte

	writeMu                    sync.Mutex
	writeFilterApplicationData bool
	writeOnceUserUUID          []byte
}

func (vc *Conn) Read(b []byte) (int, error) {
	vc.readMu.Lock()
	defer vc.readMu.Unlock()

	for vc.readProcess {
		buffer := buf.With(b)
		err := vc.readBufferLocked(buffer)
		if buffer.Len() > 0 && unsafe.SliceData(buffer.Bytes()) != unsafe.SliceData(b) { // buffer.Bytes() not at the beginning of b
			copy(b, buffer.Bytes())
		}
		if buffer.Len() > 0 || err != nil {
			return buffer.Len(), err
		}
	}
	if vc.readPendingErr != nil {
		err := vc.readPendingErr
		vc.readPendingErr = nil
		return 0, err
	}
	return vc.ExtendedReader.Read(b)
}

func (vc *Conn) ReadBuffer(buffer *buf.Buffer) error {
	vc.readMu.Lock()
	defer vc.readMu.Unlock()
	return vc.readBufferLocked(buffer)
}

func (vc *Conn) readBufferLocked(buffer *buf.Buffer) error {
	for {
		if vc.readRemainingBuffer != nil {
			_, err := buffer.ReadOnceFrom(vc.readRemainingBuffer)
			if vc.readRemainingBuffer.IsEmpty() {
				vc.readRemainingBuffer.Release()
				vc.readRemainingBuffer = nil
			}
			if buffer.Len() > 0 || err != nil {
				return err
			}
			continue
		}
		if vc.readPendingErr != nil {
			err := vc.readPendingErr
			vc.readPendingErr = nil
			return err
		}
		if vc.readRemainingContent > 0 {
			readSize := xrayBufSize          // at least read xrayBufSize
			if buffer.FreeLen() > readSize { // input buffer larger than xrayBufSize, read as much as possible
				readSize = buffer.FreeLen()
			}
			if readSize > vc.readRemainingContent { // don't read out of bounds
				readSize = vc.readRemainingContent
			}

			readBuffer := buffer
			useRemaining := buffer.FreeLen() < readSize
			if useRemaining {
				readBuffer = buf.NewSize(readSize)
				vc.readRemainingBuffer = readBuffer
			}
			prevLen := readBuffer.Len()
			n, err := vc.ExtendedReader.Read(readBuffer.FreeBytes()[:readSize])
			if n > 0 {
				readBuffer.Truncate(prevLen + n)
				vc.readRemainingContent -= n
				vc.FilterTLS(readBuffer.Bytes()[prevLen:])
			}
			if useRemaining {
				if err != nil {
					vc.readPendingErr = err
				}
				if vc.readRemainingBuffer.IsEmpty() {
					vc.readRemainingBuffer.Release()
					vc.readRemainingBuffer = nil
					pending := vc.readPendingErr
					vc.readPendingErr = nil
					return pending
				}
				continue
			}
			if n > 0 && err != nil {
				vc.readPendingErr = err
				return nil
			}
			return err
		}
		if vc.readRemainingPadding > 0 {
			scratch := buffer.FreeBytes()
			if len(scratch) == 0 {
				scratch = vc.readDiscardScratch[:]
			}
			for vc.readRemainingPadding > 0 {
				toRead := vc.readRemainingPadding
				if toRead > len(scratch) {
					toRead = len(scratch)
				}
				n, err := vc.ExtendedReader.Read(scratch[:toRead])
				vc.readRemainingPadding -= n
				if err != nil {
					return err
				}
				if n == 0 {
					return io.ErrNoProgress
				}
			}
		}
		if vc.readProcess {
			switch vc.readLastCommand {
			case commandPaddingContinue:
				need := PaddingHeaderLen
				if !vc.readFilterUUID {
					need = PaddingHeaderLen - uuid.Size
				}
				var header []byte
				if buffer.FreeLen() >= need {
					header = buffer.FreeBytes()[:need]
				} else {
					header = vc.readDiscardScratch[:need]
				}
				_, err := io.ReadFull(vc.ExtendedReader, header)
				if err != nil {
					return err
				}
				if vc.readFilterUUID {
					vc.readFilterUUID = false
					if !bytes.Equal(vc.userUUID[:], header[:uuid.Size]) {
						err = fmt.Errorf("XTLS Vision server responded unknown UUID: %s", uuid.FromBytesOrNil(header[:uuid.Size]))
						log.Errorln(err.Error())
						return err
					}
					header = header[uuid.Size:]
				}
				vc.readRemainingPadding = int(binary.BigEndian.Uint16(header[3:]))
				vc.readRemainingContent = int(binary.BigEndian.Uint16(header[1:]))
				vc.readLastCommand = header[0]
				if log.IsDebugEnabled() {
					log.Debugln("XTLS Vision read padding: command=%d, payloadLen=%d, paddingLen=%d",
						vc.readLastCommand, vc.readRemainingContent, vc.readRemainingPadding)
				}
				continue
			case commandPaddingEnd:
				vc.readProcess = false
				vc.readState.Store(visionStateEnd)
				continue
			case commandPaddingDirect:
				needReturn := false
				if vc.input != nil {
					_, err := buffer.ReadOnceFrom(vc.input)
					if err != nil && !errors.Is(err, io.EOF) {
						return err
					}
					if vc.input.Len() == 0 {
						needReturn = true
						*vc.input = bytes.Reader{} // full reset
						vc.input = nil
					} else { // buffer is full
						return nil
					}
				}
				if vc.rawInput != nil {
					if buffer.FreeLen() == 0 {
						return nil
					}
					_, err := buffer.ReadOnceFrom(vc.rawInput)
					if err != nil && !errors.Is(err, io.EOF) {
						return err
					}
					needReturn = true
					if vc.rawInput.Len() == 0 {
						*vc.rawInput = bytes.Buffer{} // full reset
						vc.rawInput = nil
					}
				}
				if vc.input == nil && vc.rawInput == nil {
					vc.readProcess = false
					vc.ExtendedReader = N.NewExtendedReader(vc.netConn)
					vc.readState.Store(visionStateDirect)
					if log.IsDebugEnabled() {
						log.Debugln("XTLS Vision direct read start")
					}
				}
				if needReturn {
					return nil
				}
			default:
				err := fmt.Errorf("XTLS Vision read unknown command: %d", vc.readLastCommand)
				if log.IsDebugEnabled() {
					log.Debugln(err.Error())
				}
				return err
			}
		}
		if buffer.Len() > 0 {
			prevLen := buffer.Len()
			n, err := vc.ExtendedReader.Read(buffer.FreeBytes())
			if n > 0 {
				buffer.Truncate(prevLen + n)
			}
			if n > 0 && err != nil {
				vc.readPendingErr = err
				return nil
			}
			return err
		}
		return vc.ExtendedReader.ReadBuffer(buffer)
	}
}

func (vc *Conn) Write(p []byte) (int, error) {
	vc.writeMu.Lock()
	defer vc.writeMu.Unlock()

	if !vc.writeFilterApplicationData {
		return vc.ExtendedWriter.Write(p)
	}
	// Handle empty initial write (Vision long-padding hide VLESS header).
	if len(p) == 0 {
		front := vc.FrontHeadroom()
		rear := vc.RearHeadroom()
		b := buf.NewSize(front + rear)
		b.Resize(front, 0)
		if err := vc.writeBufferLocked(b); err != nil {
			return 0, err
		}
		return 0, nil
	}
	written := 0
	for written < len(p) {
		if !vc.writeFilterApplicationData {
			nw, err := vc.ExtendedWriter.Write(p[written:])
			return written + nw, err
		}
		chunk := p[written:]
		if len(chunk) > 32768 {
			chunk = chunk[:32768]
		}
		front := vc.FrontHeadroom()
		rear := vc.RearHeadroom()
		b := buf.NewSize(front + len(chunk) + rear)
		b.Resize(front, 0)
		_, _ = b.Write(chunk)
		if err := vc.writeBufferLocked(b); err != nil {
			return written, err
		}
		written += len(chunk)
	}
	return written, nil
}

func (vc *Conn) writeFilteredBuffer(buffer *buf.Buffer, applyPadding *bool) error {
	command := commandPaddingContinue
	var nextWriteState uint32 = visionStateProcessing
	if *applyPadding {
		isTLS, isTLS12orAbove, enableXTLS, packetsToFilter := vc.filterSnapshot()
		if isTLS && buffer.Len() > 6 && bytes.Equal(tlsApplicationDataStart, buffer.To(3)) {
			command = commandPaddingEnd
			nextWriteState = visionStateEnd
			if enableXTLS {
				command = commandPaddingDirect
				nextWriteState = visionStateDirect
			}
			vc.writeFilterApplicationData = false
			*applyPadding = false
		} else if !isTLS12orAbove && packetsToFilter <= 1 {
			command = commandPaddingEnd
			nextWriteState = visionStateEnd
			vc.writeFilterApplicationData = false
			*applyPadding = false
		}
		ApplyPadding(buffer, command, &vc.writeOnceUserUUID, isTLS)
		if vc.writeOnceUserUUID == nil {
			vc.writeHasUUID.Store(false)
		}
	}

	err := vc.ExtendedWriter.WriteBuffer(buffer)
	if err != nil {
		return err
	}
	if nextWriteState == visionStateDirect {
		vc.ExtendedWriter = N.NewExtendedWriter(vc.netConn)
		vc.writeState.Store(visionStateDirect)
		if log.IsDebugEnabled() {
			log.Debugln("XTLS Vision direct write start")
		}
	} else if nextWriteState == visionStateEnd {
		vc.writeState.Store(visionStateEnd)
	}
	return nil
}

func (vc *Conn) WriteBuffer(buffer *buf.Buffer) error {
	vc.writeMu.Lock()
	defer vc.writeMu.Unlock()
	return vc.writeBufferLocked(buffer)
}

func (vc *Conn) writeBufferLocked(buffer *buf.Buffer) (err error) {
	if vc.writeFilterApplicationData {
		if buffer.IsEmpty() {
			ApplyPadding(buffer, commandPaddingContinue, &vc.writeOnceUserUUID, true) // we do a long padding to hide vless header
			if vc.writeOnceUserUUID == nil {
				vc.writeHasUUID.Store(false)
			}
			return vc.ExtendedWriter.WriteBuffer(buffer)
		}

		vc.FilterTLS(buffer.Bytes())
		applyPadding := true
		const bufferLimit = xrayBufSize - PaddingHeaderLen
		if buffer.Len() < bufferLimit {
			return vc.writeFilteredBuffer(buffer, &applyPadding)
		}

		buffers := vc.ReshapeBuffer(buffer)
		for i, b := range buffers {
			err = vc.writeFilteredBuffer(b, &applyPadding)
			if err != nil {
				buf.ReleaseMulti(buffers[i+1:]) // buffers[i] was already released by WriteBuffer
				return err
			}
		}
		return nil
	}
	return vc.ExtendedWriter.WriteBuffer(buffer)
}

func (vc *Conn) FrontHeadroom() int {
	if vc.writeState.Load() != visionStateProcessing {
		return 0
	}
	frontHeadroom := PaddingHeaderLen - uuid.Size
	if vc.writeHasUUID.Load() {
		frontHeadroom = PaddingHeaderLen
	}
	if abs := N.CalculateFrontHeadroom(vc.netConn) - N.CalculateFrontHeadroom(vc.Conn); abs > 0 {
		frontHeadroom += abs
	}
	return frontHeadroom
}

func (vc *Conn) RearHeadroom() int {
	if vc.writeState.Load() != visionStateProcessing {
		return 0
	}
	rearHeadroom := 500 + 900
	if abs := N.CalculateRearHeadroom(vc.netConn) - N.CalculateRearHeadroom(vc.Conn); abs > 0 {
		rearHeadroom += abs
	}
	return rearHeadroom
}

func (vc *Conn) NeedHandshake() bool {
	return vc.writeHasUUID.Load()
}

func (vc *Conn) NeedAdditionalReadDeadline() bool {
	return true
}

func (vc *Conn) UpstreamReader() any {
	if vc.readState.Load() == visionStateDirect {
		return vc.netConn
	}
	return vc.Conn
}

func (vc *Conn) UpstreamWriter() any {
	if vc.writeState.Load() == visionStateDirect {
		return vc.netConn
	}
	return vc.Conn
}

func (vc *Conn) Upstream() any {
	if vc.writeState.Load() == visionStateDirect || vc.readState.Load() == visionStateDirect {
		return vc.netConn
	}
	return vc.Conn
}

func (vc *Conn) ReaderPossiblyReplaceable() bool {
	return vc.readState.Load() == visionStateProcessing
}

func (vc *Conn) ReaderReplaceable() bool {
	return vc.readState.Load() != visionStateProcessing
}

func (vc *Conn) WriterPossiblyReplaceable() bool {
	return vc.writeState.Load() == visionStateProcessing
}

func (vc *Conn) WriterReplaceable() bool {
	return vc.writeState.Load() != visionStateProcessing
}

func (vc *Conn) Close() error {
	if vc.readState.Load() == visionStateDirect || vc.writeState.Load() == visionStateDirect { // ignore send closeNotify alert in tls.Conn
		return vc.netConn.Close()
	}
	return vc.Conn.Close()
}
