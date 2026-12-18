package obfs

import (
	"bytes"
	"sync"
	"testing"
)

func TestXPlusConcurrentObfuscateDeobfuscateRace(t *testing.T) {
	// Deliberately provide extra capacity on Key so append(x.Key, salt...) would have raced.
	key := make([]byte, 8, 64)
	copy(key, "testkey!")
	ob := NewXPlusObfuscator(key)
	msg := bytes.Repeat([]byte("hello-hysteria-xplus"), 20)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			enc := make([]byte, len(msg)+saltLen)
			dec := make([]byte, len(msg))
			for i := 0; i < 200; i++ {
				n := ob.Obfuscate(msg, enc)
				if n != len(msg)+saltLen {
					t.Errorf("Obfuscate len=%d, want %d", n, len(msg)+saltLen)
					return
				}
				dn := ob.Deobfuscate(enc[:n], dec)
				if dn != len(msg) || !bytes.Equal(dec[:dn], msg) {
					t.Errorf("Deobfuscate mismatch: dn=%d", dn)
					return
				}
			}
		}()
	}
	wg.Wait()
}
