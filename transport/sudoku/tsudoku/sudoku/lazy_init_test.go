package sudoku

import (
	"bytes"
	"sync"
	"testing"
)

func TestAlphabetCompileTimeLiteral(t *testing.T) {
	var want [93]byte
	n := 0
	for b := 0; b < 256; b++ {
		if b&0x90 == 0 || b&0xF8 == 0x10 || b&0xF8 == 0x80 || (0x30 <= b && b <= 0x3C) {
			want[n] = byte(b)
			n++
		}
	}
	if n != len(want) {
		t.Fatalf("expected 93 alphabet entries, got %d", n)
	}
	if Alphabet != want {
		t.Fatalf("compile-time Alphabet literal mismatch")
	}
}

func TestLazyInitAndConcurrentCodecRoundTrip(t *testing.T) {
	// Before any codec construction, the heavy ASCII puzzle table (~103 KiB)
	// must not have been eagerly allocated at package init time.
	if puzzles != nil {
		t.Fatalf("expected puzzles to be lazily initialized, got len=%d", len(puzzles))
	}

	keys := Keys{
		Up:   []byte("test-up-key-0123456789abcdef"),
		Down: []byte("test-down-key-fedcba9876543210"),
	}
	payload := make([]byte, 256)
	for i := range payload {
		payload[i] = byte(i)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			layout := Dense
			if id%2 == 1 {
				layout = LowEntropy
			}

			// ASCII handshake round-trip
			a := NewASCII(keys.Up, "lazy-test")
			enc := a.NewEncoder(layout, 0.25)
			wire := enc.Append(nil, payload)
			if gotLayout := LayoutOf(wire[0]); gotLayout != layout {
				t.Errorf("LayoutOf(wire[0]) = %v, want %v", gotLayout, layout)
				return
			}
			dec := a.NewDecoder(layout)
			out := make([]byte, len(payload))
			n, used, err := dec.Decode(out, wire)
			if err != nil || n != len(payload) || used == 0 || !bytes.Equal(out, payload) {
				t.Errorf("ASCII round-trip failed (layout=%v): n=%d used=%d err=%v", layout, n, used, err)
				return
			}

			// Packed stream round-trip
			pe := NewPackedEncoder(keys, Up, layout, 0.2)
			pd := NewPackedDecoder(keys, Up, layout)
			pWire := pe.Append(nil, payload)
			pOut := make([]byte, len(pWire))
			pn, err := pd.Decode(pOut, pWire)
			if err != nil || pn != len(payload) || !bytes.Equal(pOut[:pn], payload) {
				t.Errorf("Packed round-trip failed (layout=%v): pn=%d err=%v", layout, pn, err)
				return
			}

			// Datagram round-trip
			dg := NewDatagrams(keys, Down, layout)
			dWire := dg.NewEncoder(0.2).Append(nil, payload[:64])
			dOut := make([]byte, len(dWire))
			dn, err := dg.Decode(dOut, dWire)
			if err != nil || dn != 64 || !bytes.Equal(dOut[:dn], payload[:64]) {
				t.Errorf("Datagram round-trip failed (layout=%v): dn=%d err=%v", layout, dn, err)
				return
			}
		}(g)
	}
	wg.Wait()

	if len(puzzles) != puzzleCount {
		t.Fatalf("expected puzzles len=%d after codec use, got %d", puzzleCount, len(puzzles))
	}
}
