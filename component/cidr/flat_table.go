package cidr

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"go4.org/netipx"
)

const (
	flatCIDRHeaderSize = 16
	flatCIDRRecordSize = 32 // [16]byte from + [16]byte to (canonical 16-byte IPv6 / v4-in-v6)
	flatCIDRVersion    = 1
)

var flatCIDRMagic = [4]byte{'F', 'C', 'I', 'D'}

// FlatCIDRTable is a zero-pointer, read-only sorted IP range table backed by a
// flat byte slice (safe to back directly with PROT_READ mmap without inventing
// Go pointers or touching GC scan graphs).
type FlatCIDRTable struct {
	data  []byte
	count int
}

// EncodeFlatIPSet serializes an IpCidrSet into the flat, pointer-free binary
// format consumable by LoadFlatCIDRTable. It merges overlapping ranges first.
func EncodeFlatIPSet(set *IpCidrSet) ([]byte, error) {
	if set == nil || set.IsEmpty() {
		out := make([]byte, flatCIDRHeaderSize)
		copy(out[0:4], flatCIDRMagic[:])
		out[4] = flatCIDRVersion
		return out, nil
	}

	merged := &IpCidrSet{rr: append([]netipx.IPRange(nil), set.rr...)}
	if err := merged.Merge(); err != nil {
		return nil, err
	}

	type rawRange struct {
		from [16]byte
		to   [16]byte
	}
	records := make([]rawRange, 0, len(merged.rr))
	for _, r := range merged.rr {
		records = append(records, rawRange{
			from: r.From().Unmap().As16(),
			to:   r.To().Unmap().As16(),
		})
	}
	slices.SortFunc(records, func(a, b rawRange) int {
		if c := bytes.Compare(a.from[:], b.from[:]); c != 0 {
			return c
		}
		return bytes.Compare(a.to[:], b.to[:])
	})

	count := len(records)
	out := make([]byte, flatCIDRHeaderSize+count*flatCIDRRecordSize)
	copy(out[0:4], flatCIDRMagic[:])
	out[4] = flatCIDRVersion
	binary.LittleEndian.PutUint32(out[8:12], uint32(count))

	off := flatCIDRHeaderSize
	for _, rec := range records {
		copy(out[off:off+16], rec.from[:])
		copy(out[off+16:off+32], rec.to[:])
		off += flatCIDRRecordSize
	}
	return out, nil
}

// LoadFlatCIDRTable validates a flat CIDR byte buffer (e.g. a PROT_READ mmap
// slice) and returns a zero-copy matcher with zero Go pointers inside records.
func LoadFlatCIDRTable(data []byte) (*FlatCIDRTable, error) {
	if len(data) < flatCIDRHeaderSize {
		return nil, errors.New("flat cidr table truncated header")
	}
	if data[0] != flatCIDRMagic[0] || data[1] != flatCIDRMagic[1] || data[2] != flatCIDRMagic[2] || data[3] != flatCIDRMagic[3] {
		return nil, errors.New("flat cidr table invalid magic")
	}
	if data[4] != flatCIDRVersion {
		return nil, fmt.Errorf("flat cidr table unsupported version %d", data[4])
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	expected := flatCIDRHeaderSize + count*flatCIDRRecordSize
	if count < 0 || expected != len(data) {
		return nil, fmt.Errorf("flat cidr table length mismatch: got %d, want %d", len(data), expected)
	}

	var prevTo []byte
	for i := 0; i < count; i++ {
		off := flatCIDRHeaderSize + i*flatCIDRRecordSize
		from := data[off : off+16]
		to := data[off+16 : off+32]
		if bytes.Compare(from, to) > 0 {
			return nil, fmt.Errorf("flat cidr table record %d has from > to", i)
		}
		if prevTo != nil && bytes.Compare(prevTo, from) >= 0 {
			return nil, fmt.Errorf("flat cidr table records %d and %d are unsorted or overlapping", i-1, i)
		}
		prevTo = to
	}

	return &FlatCIDRTable{
		data:  data,
		count: count,
	}, nil
}

func (t *FlatCIDRTable) Count() int {
	if t == nil {
		return 0
	}
	return t.count
}

func (t *FlatCIDRTable) IsEmpty() bool {
	return t == nil || t.count == 0
}

// IsContain performs a zero-allocation O(log N) binary search over the flat
// sorted byte table.
func (t *FlatCIDRTable) IsContain(ip netip.Addr) bool {
	if t == nil || t.count == 0 || !ip.IsValid() {
		return false
	}
	key := ip.Unmap().As16()
	keySlice := key[:]

	lo, hi := 0, t.count
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		off := flatCIDRHeaderSize + mid*flatCIDRRecordSize
		from := t.data[off : off+16]
		if bytes.Compare(keySlice, from) < 0 {
			hi = mid
			continue
		}
		to := t.data[off+16 : off+32]
		if bytes.Compare(keySlice, to) > 0 {
			lo = mid + 1
			continue
		}
		return true
	}
	return false
}

// MatchIp implements C.IpMatcher.
func (t *FlatCIDRTable) MatchIp(ip netip.Addr) bool {
	return t.IsContain(ip)
}
