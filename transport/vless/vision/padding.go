package vision

import (
	"bytes"
	"encoding/binary"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/log"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/randv2"
)

const (
	PaddingHeaderLen = uuid.Size + 1 + 2 + 2 // =21

	commandPaddingContinue byte = 0x00
	commandPaddingEnd      byte = 0x01
	commandPaddingDirect   byte = 0x02
)

func ApplyPadding(buffer *buf.Buffer, command byte, userUUID *[]byte, paddingTLS bool) {
	contentLen := int32(buffer.Len())
	var paddingLen int32
	if contentLen < 900 {
		if paddingTLS {
			//log.Debugln("long padding")
			paddingLen = randv2.Int32N(500) + 900 - contentLen
		} else {
			paddingLen = randv2.Int32N(256)
		}
	}

	binary.BigEndian.PutUint16(buffer.ExtendHeader(2), uint16(paddingLen))
	binary.BigEndian.PutUint16(buffer.ExtendHeader(2), uint16(contentLen))
	buffer.ExtendHeader(1)[0] = command
	if userUUID != nil && *userUUID != nil {
		copy(buffer.ExtendHeader(uuid.Size), *userUUID)
		*userUUID = nil
	}

	if paddingLen > 0 {
		clear(buffer.Extend(int(paddingLen)))
	}
	if log.IsDebugEnabled() {
		log.Debugln("XTLS Vision write padding: command=%d, payloadLen=%d, paddingLen=%d", command, contentLen, paddingLen)
	}
}

const xrayBufSize = 8192

// lastIndexTLSAppData finds the last occurrence of tlsApplicationDataStart ({0x17, 0x03, 0x03})
// using SIMD-accelerated bytes.LastIndexByte instead of scalar Rabin-Karp bytes.LastIndex.
func lastIndexTLSAppData(b []byte) int {
	if len(b) < 3 {
		return -1
	}
	end := len(b) - 2
	for end > 0 {
		i := bytes.LastIndexByte(b[:end], 0x17)
		if i < 0 {
			return -1
		}
		if b[i+1] == 0x03 && b[i+2] == 0x03 {
			return i
		}
		end = i
	}
	return -1
}

func (vc *Conn) ReshapeBuffer(buffer *buf.Buffer) []*buf.Buffer {
	const bufferLimit = xrayBufSize - PaddingHeaderLen
	if buffer.Len() < bufferLimit {
		return []*buf.Buffer{buffer}
	}
	frontHeadroom := N.CalculateFrontHeadroom(vc)
	rearHeadroom := N.CalculateRearHeadroom(vc)
	buffers := make([]*buf.Buffer, 0, buffer.Len()/(xrayBufSize/2)+1)
	for buffer.Len() >= bufferLimit {
		cutAt := lastIndexTLSAppData(buffer.Bytes())
		if cutAt < 21 || cutAt > bufferLimit {
			cutAt = xrayBufSize / 2
		}
		buffer2 := buf.NewSize(frontHeadroom + cutAt + rearHeadroom)
		buffer2.Resize(frontHeadroom, 0)
		buf.Must(buf.Error(buffer2.ReadFullFrom(buffer, cutAt)))
		buffers = append(buffers, buffer2)
	}
	buffers = append(buffers, buffer)
	return buffers
}
