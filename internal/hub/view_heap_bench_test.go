package hub

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// Heap dumps contain a string record for each field and method name.
func BenchmarkHeapStringRecords(b *testing.B) {
	var dump bytes.Buffer
	dump.WriteString("JAVA PROFILE 1.0.2\x00")
	binary.Write(&dump, binary.BigEndian, uint32(8))
	binary.Write(&dump, binary.BigEndian, uint64(0))
	for id := uint64(1); id <= 10000; id++ {
		const name = "syntheticField"
		dump.WriteByte(1)
		binary.Write(&dump, binary.BigEndian, uint32(0))
		binary.Write(&dump, binary.BigEndian, uint32(8+len(name)))
		binary.Write(&dump, binary.BigEndian, id)
		dump.WriteString(name)
	}
	b.ReportAllocs()
	b.SetBytes(int64(dump.Len()))
	for b.Loop() {
		if _, err := summarizeHeap(bytes.NewReader(dump.Bytes())); err != nil {
			b.Fatal(err)
		}
	}
}
