package hub

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
)

// A heap segment containing many byte arrays of the same size, as a
// workload might use for buffers. Each is considered for the largest 100.
func BenchmarkHeapObjects(b *testing.B) {
	const count = 50000
	var dump bytes.Buffer
	dump.WriteString("JAVA PROFILE 1.0.2\x00")
	binary.Write(&dump, binary.BigEndian, uint32(8))
	binary.Write(&dump, binary.BigEndian, uint64(0))
	dump.WriteByte(0x1c)
	binary.Write(&dump, binary.BigEndian, uint32(0))
	binary.Write(&dump, binary.BigEndian, uint32(count*(1+8+4+4+1+32)))
	for id := uint64(1); id <= count; id++ {
		dump.WriteByte(0x23)
		binary.Write(&dump, binary.BigEndian, id)
		binary.Write(&dump, binary.BigEndian, uint32(0))
		binary.Write(&dump, binary.BigEndian, uint32(32))
		dump.WriteByte(8)
		dump.Write(make([]byte, 32))
	}
	b.ReportAllocs()
	for b.Loop() {
		sum, err := summarizeHeap(bytes.NewReader(dump.Bytes()))
		if err != nil || len(sum.Biggest) != biggestObjects {
			b.Fatal("summarizing heap objects", err)
		}
	}
}

// Equal-sized objects keep their places. When one must go, the first of
// the smallest yields its place, as in the original sequential scan.
func TestLargestHeapObjectsKeepTheirOrderOnTies(t *testing.T) {
	var list largestObjects[int]
	size := func(n int) int64 { return int64(n) }
	for range biggestObjects {
		list.add(8, size)
	}
	for _, n := range []int{8, 24, 16, 7, 8, 32} {
		list.add(n, size)
	}
	want := []int{24, 16, 32}
	for len(want) < biggestObjects {
		want = append(want, 8)
	}
	if !slices.Equal(list.items, want) {
		t.Fatal("retained sizes in list order", list.items)
	}
}
