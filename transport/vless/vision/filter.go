package vision

import (
	"bytes"
	"encoding/binary"

	"github.com/metacubex/mihomo/log"
)

var (
	tlsClientHandshakeStart = []byte{0x16, 0x03}
	tlsServerHandshakeStart = []byte{0x16, 0x03, 0x03}
	tlsApplicationDataStart = []byte{0x17, 0x03, 0x03}

	tls13CipherSuiteMap = map[uint16]string{
		0x1301: "TLS_AES_128_GCM_SHA256",
		0x1302: "TLS_AES_256_GCM_SHA384",
		0x1303: "TLS_CHACHA20_POLY1305_SHA256",
		0x1304: "TLS_AES_128_CCM_SHA256",
		0x1305: "TLS_AES_128_CCM_8_SHA256",
	}
)

const (
	tlsHandshakeTypeClientHello byte   = 0x01
	tlsHandshakeTypeServerHello byte   = 0x02
	tlsExtSupportedVersions     uint16 = 0x002b
	tlsMaxRecordPayload         int    = 16384
)

// parseServerHelloExtensionsTLS13 walks a complete TLS ServerHello extensions block
// (starting immediately after the 2-byte extensions length) and returns (isTLS13, validFraming).
// Duplicate supported_versions extensions or truncated/malformed TLV entries fail closed.
func parseServerHelloExtensionsTLS13(exts []byte) (isTLS13 bool, valid bool) {
	pos := 0
	seenSupportedVersions := false
	for pos < len(exts) {
		if pos+4 > len(exts) {
			return false, false
		}
		extType := binary.BigEndian.Uint16(exts[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(exts[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > len(exts) {
			return false, false
		}
		if extType == tlsExtSupportedVersions {
			if seenSupportedVersions || extLen != 2 {
				return false, false
			}
			seenSupportedVersions = true
			if exts[pos] == 0x03 && exts[pos+1] == 0x04 {
				isTLS13 = true
			}
		}
		pos += extLen
	}
	return isTLS13, true
}

func (vc *Conn) FilterTLS(buffer []byte) (index int) {
	if vc.filterDone.Load() {
		return 0
	}
	vc.filterMu.Lock()
	defer vc.filterMu.Unlock()

	if vc.packetsToFilter <= 0 {
		vc.filterDone.Store(true)
		return 0
	}
	lenP := len(buffer)
	vc.packetsToFilter--

	// Continue bounded reassembly of a previously validated fragmented ServerHello.
	if vc.serverHelloTarget > 0 {
		need := vc.serverHelloTarget - len(vc.serverHelloBuf)
		take := lenP
		if take > need {
			take = need
		}
		vc.serverHelloBuf = append(vc.serverHelloBuf, buffer[:take]...)
		if len(vc.serverHelloBuf) == vc.serverHelloTarget {
			full := vc.serverHelloBuf
			recLen := vc.serverHelloRecLen
			vc.serverHelloBuf = nil
			vc.serverHelloTarget = 0
			vc.serverHelloRecLen = 0
			vc.validateCompleteServerHello(full, recLen)
		} else if vc.packetsToFilter <= 0 {
			vc.serverHelloBuf = nil
			vc.serverHelloTarget = 0
			vc.serverHelloRecLen = 0
			vc.filterDone.Store(true)
			if log.IsDebugEnabled() {
				log.Debugln("XTLS Vision stop filtering")
			}
		}
		return 0
	}

	if index = bytes.Index(buffer, tlsServerHandshakeStart); index != -1 {
		if lenP > index+5 {
			vc.isTLS = true
			if buffer[index+5] == tlsHandshakeTypeServerHello {
				vc.inspectServerHello(buffer[index:])
				if vc.packetsToFilter <= 0 {
					vc.serverHelloBuf = nil
					vc.serverHelloTarget = 0
					vc.serverHelloRecLen = 0
					vc.filterDone.Store(true)
				}
				return
			}
		}
	} else if index = bytes.Index(buffer, tlsClientHandshakeStart); index != -1 {
		if lenP > index+5 && buffer[index+5] == tlsHandshakeTypeClientHello {
			vc.isTLS = true
		}
	}

	if vc.packetsToFilter <= 0 {
		vc.filterDone.Store(true)
		if log.IsDebugEnabled() {
			log.Debugln("XTLS Vision stop filtering")
		}
	}
	return
}

// inspectServerHello validates TLS ServerHello record & handshake framing strictly.
// Complete ServerHellos are validated in-place (zero allocation); valid fragmented
// ServerHellos are buffered up to hsEnd (<= 16389 B) across reads without raw substring matching.
func (vc *Conn) inspectServerHello(rec []byte) {
	// Need at least record header (5) + handshake header (4) + legacy_version (2) = 11 bytes.
	if len(rec) < 11 {
		return
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	// Minimum valid ServerHello handshake message: 4 (hdr) + 2 (ver) + 32 (rand) + 1 (sid len) + 2 (cipher) + 1 (comp) = 42.
	if recLen < 42 || recLen > tlsMaxRecordPayload {
		return
	}
	hsLen := int(rec[6])<<16 | int(rec[7])<<8 | int(rec[8])
	if hsLen < 38 || hsLen+4 > recLen {
		return
	}
	// RFC 5246 / RFC 8446: TLS 1.2 & TLS 1.3 ServerHello legacy_version must be 0x03 0x03.
	if rec[9] != 0x03 || rec[10] != 0x03 {
		return
	}
	vc.isTLS12orAbove = true

	hsEnd := 9 + hsLen
	if len(rec) >= hsEnd {
		vc.validateCompleteServerHello(rec[:hsEnd], recLen)
		return
	}

	// Validated header spanning multiple reads: buffer exact hsEnd bytes (bounded by tlsMaxRecordPayload+5).
	vc.serverHelloBuf = make([]byte, len(rec), hsEnd)
	copy(vc.serverHelloBuf, rec)
	vc.serverHelloTarget = hsEnd
	vc.serverHelloRecLen = recLen
	if log.IsDebugEnabled() {
		log.Debugln("XTLS Vision found inconclusive server hello, packetLength=%d, remainingServerHelloBytes=%d", len(rec), hsEnd-len(rec))
	}
}

func (vc *Conn) validateCompleteServerHello(rec []byte, recLen int) {
	hsEnd := len(rec)
	if hsEnd < 44 {
		return
	}
	hsLen := hsEnd - 9
	sessionIDLen := int(rec[43])
	if sessionIDLen > 32 || 38+sessionIDLen > hsLen {
		return
	}
	cipherOffset := 44 + sessionIDLen
	if cipherOffset+3 > hsEnd {
		return
	}
	// RFC 8446 §4.1.3: legacy_compression_method MUST be 0x00.
	if rec[cipherOffset+2] != 0x00 {
		return
	}
	vc.cipher = binary.BigEndian.Uint16(rec[cipherOffset : cipherOffset+2])

	extHeaderOffset := cipherOffset + 3
	if extHeaderOffset == hsEnd {
		// Valid TLS 1.2 ServerHello without extensions.
		if log.IsDebugEnabled() {
			log.Debugln("XTLS Vision found TLS 1.2, packetLength=%d", len(rec))
		}
		vc.packetsToFilter = 0
		vc.filterDone.Store(true)
		return
	}
	if extHeaderOffset+2 > hsEnd {
		// Malformed trailing byte(s) in ServerHello handshake body; fail closed.
		return
	}
	extTotalLen := int(binary.BigEndian.Uint16(rec[extHeaderOffset : extHeaderOffset+2]))
	if extHeaderOffset+2+extTotalLen != hsEnd {
		// Extension length does not match handshake length; fail closed.
		return
	}
	isTLS13, valid := parseServerHelloExtensionsTLS13(rec[extHeaderOffset+2 : hsEnd])
	if !valid {
		return
	}
	if isTLS13 {
		// RFC 8446 §5.1: TLS 1.3 ServerHello must occupy its exact plaintext record boundary.
		if hsLen+4 != recLen {
			return
		}
		cs, ok := tls13CipherSuiteMap[vc.cipher]
		if ok && cs != "TLS_AES_128_CCM_8_SHA256" {
			vc.enableXTLS = true
		}
		if log.IsDebugEnabled() {
			log.Debugln("XTLS Vision found TLS 1.3, packetLength=%d， CipherSuite=%s", len(rec), cs)
		}
	} else if log.IsDebugEnabled() {
		log.Debugln("XTLS Vision found TLS 1.2, packetLength=%d", len(rec))
	}
	vc.packetsToFilter = 0
	vc.filterDone.Store(true)
}

func (vc *Conn) filterSnapshot() (isTLS, isTLS12orAbove, enableXTLS bool, packetsToFilter int) {
	vc.filterMu.Lock()
	isTLS = vc.isTLS
	isTLS12orAbove = vc.isTLS12orAbove
	enableXTLS = vc.enableXTLS
	packetsToFilter = vc.packetsToFilter
	vc.filterMu.Unlock()
	return
}
