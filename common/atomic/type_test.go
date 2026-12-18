package atomic

import (
	"bytes"
	"encoding/json"
	"math"
	"testing"
)

func TestAtomicMarshalJSON(t *testing.T) {
	for _, v := range []bool{false, true} {
		a := NewBool(v)
		got, err := a.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(v)
		if !bytes.Equal(got, want) {
			t.Fatalf("Bool(%v): got %q want %q", v, got, want)
		}
		var out Bool
		if err := out.UnmarshalJSON(got); err != nil || out.Load() != v {
			t.Fatalf("Bool roundtrip failed: err=%v got=%v want=%v", err, out.Load(), v)
		}
	}

	for _, v := range []int32{math.MinInt32, -1, 0, 42, math.MaxInt32} {
		a := NewInt32(v)
		got, err := a.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(v)
		if !bytes.Equal(got, want) {
			t.Fatalf("Int32(%d): got %q want %q", v, got, want)
		}
	}

	for _, v := range []int64{math.MinInt64, -1, 0, 12345678, math.MaxInt64} {
		a := NewInt64(v)
		got, err := a.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(v)
		if !bytes.Equal(got, want) {
			t.Fatalf("Int64(%d): got %q want %q", v, got, want)
		}
		var out Int64
		if err := out.UnmarshalJSON(got); err != nil || out.Load() != v {
			t.Fatalf("Int64 roundtrip failed: err=%v got=%v want=%v", err, out.Load(), v)
		}
	}

	for _, v := range []uint32{0, 1, math.MaxUint32} {
		a := NewUint32(v)
		got, err := a.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(v)
		if !bytes.Equal(got, want) {
			t.Fatalf("Uint32(%d): got %q want %q", v, got, want)
		}
	}

	for _, v := range []uint64{0, 1, 9876543210, math.MaxUint64} {
		a := NewUint64(v)
		got, err := a.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(v)
		if !bytes.Equal(got, want) {
			t.Fatalf("Uint64(%d): got %q want %q", v, got, want)
		}
	}

	for _, v := range []uintptr{0, 1, 4096} {
		a := NewUintptr(v)
		got, err := a.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(v)
		if !bytes.Equal(got, want) {
			t.Fatalf("Uintptr(%d): got %q want %q", v, got, want)
		}
	}
}

func BenchmarkInt64MarshalJSON(b *testing.B) {
	v := NewInt64(12345678)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := v.MarshalJSON(); err != nil {
			b.Fatal(err)
		}
	}
}
