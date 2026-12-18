package obfs

import (
	"crypto/rand"
	"crypto/sha256"
)

// [salt][obfuscated payload]

const saltLen = 16

type XPlusObfuscator struct {
	Key []byte
}

func NewXPlusObfuscator(key []byte) *XPlusObfuscator {
	return &XPlusObfuscator{
		Key: key,
	}
}

func (x *XPlusObfuscator) deriveKey(salt []byte) [sha256.Size]byte {
	var stackBuf [256]byte
	if len(x.Key)+len(salt) <= len(stackBuf) {
		n := copy(stackBuf[:], x.Key)
		n += copy(stackBuf[n:], salt)
		return sha256.Sum256(stackBuf[:n])
	}
	h := sha256.New()
	_, _ = h.Write(x.Key)
	_, _ = h.Write(salt)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

func (x *XPlusObfuscator) Deobfuscate(in []byte, out []byte) int {
	pLen := len(in) - saltLen
	if pLen <= 0 || len(out) < pLen {
		// Invalid
		return 0
	}
	key := x.deriveKey(in[:saltLen])
	// Deobfuscate the payload
	for i, c := range in[saltLen:] {
		out[i] = c ^ key[i&(sha256.Size-1)]
	}
	return pLen
}

func (x *XPlusObfuscator) Obfuscate(in []byte, out []byte) int {
	_, _ = rand.Read(out[:saltLen]) // salt
	// Obfuscate the payload
	key := x.deriveKey(out[:saltLen])
	for i, c := range in {
		out[i+saltLen] = c ^ key[i&(sha256.Size-1)]
	}
	return len(in) + saltLen
}
