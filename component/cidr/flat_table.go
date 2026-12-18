package cidr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"go4.org/netipx"
)

const (
	flatCIDRHeaderSize = 16
	flatCIDRRecordSize = 32 // [16]byte from + [16]byte to (canonical 16-byte big-endian IPv6 / v4-in-v6)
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

func cmp128(aHi, aLo, bHi, bLo uint64) int {
	if aHi != bHi {
		if aHi < bHi {
			return -1
		}
		return 1
	}
	if aLo != bLo {
		if aLo < bLo {
			return -1
		}
		return 1
	}
	return 0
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
		fromHi, fromLo uint64
		toHi, toLo     uint64
	}
	records := make([]rawRange, 0, len(merged.rr))
	for _, r := range merged.rr {
		from := r.From().Unmap().As16()
		to := r.To().Unmap().As16()
		records = append(records, rawRange{
			fromHi: binary.BigEndian.Uint64(from[0:8]),
			fromLo: binary.BigEndian.Uint64(from[8:16]),
			toHi:   binary.BigEndian.Uint64(to[0:8]),
			toLo:   binary.BigEndian.Uint64(to[8:16]),
		})
	}
	slices.SortFunc(records, func(a, b rawRange) int {
		if c := cmp128(a.fromHi, a.fromLo, b.fromHi, b.fromLo); c != 0 {
			return c
		}
		return cmp128(a.toHi, a.toLo, b.toHi, b.toLo)
	})

	count := len(records)
	out := make([]byte, flatCIDRHeaderSize+count*flatCIDRRecordSize)
	copy(out[0:4], flatCIDRMagic[:])
	out[4] = flatCIDRVersion
	binary.LittleEndian.PutUint32(out[8:12], uint32(count))

	off := flatCIDRHeaderSize
	for _, rec := range records {
		dst := out[off : off+flatCIDRRecordSize]
		binary.BigEndian.PutUint64(dst[0:8], rec.fromHi)
		binary.BigEndian.PutUint64(dst[8:16], rec.fromLo)
		binary.BigEndian.PutUint64(dst[16:24], rec.toHi)
		binary.BigEndian.PutUint64(dst[24:32], rec.toLo)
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

	var prevToHi, prevToLo uint64
	for i := 0; i < count; i++ {
		off := flatCIDRHeaderSize + i*flatCIDRRecordSize
		rec := data[off : off+flatCIDRRecordSize]
		fHi := binary.BigEndian.Uint64(rec[0:8])
		fLo := binary.BigEndian.Uint64(rec[8:16])
		tHi := binary.BigEndian.Uint64(rec[16:24])
		tLo := binary.BigEndian.Uint64(rec[24:32])
		if cmp128(fHi, fLo, tHi, tLo) > 0 {
			return nil, fmt.Errorf("flat cidr table record %d has from > to", i)
		}
		if i > 0 && cmp128(prevToHi, prevToLo, fHi, fLo) >= 0 {
			return nil, fmt.Errorf("flat cidr table records %d and %d are unsorted or overlapping", i-1, i)
		}
		prevToHi, prevToLo = tHi, tLo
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
// sorted byte table using direct big-endian uint64 (hi, lo) comparisons.
func (t *FlatCIDRTable) IsContain(ip netip.Addr) bool {
	if t == nil || t.count == 0 || !ip.IsValid() {
		return false
	}
	key := ip.Unmap().As16()
	kHi := binary.BigEndian.Uint64(key[0:8])
	kLo := binary.BigEndian.Uint64(key[8:16])

	data := t.data
	lo, hi := 0, t.count
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		off := flatCIDRHeaderSize + mid*flatCIDRRecordSize
		rec := data[off : off+flatCIDRRecordSize]
		fHi := binary.BigEndian.Uint64(rec[0:8])
		if kHi < fHi || (kHi == fHi && kLo < binary.BigEndian.Uint64(rec[8:16])) {
			hi = mid
			continue
		}
		tHi := binary.BigEndian.Uint64(rec[16:24])
		if kHi > tHi || (kHi == tHi && kLo > binary.BigEndian.Uint64(rec[24:32])) {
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
