package cpmhuf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

type lsbBitWriter struct {
	buf      []byte
	curByte  byte
	bitCount uint
}

func (w *lsbBitWriter) writeBit(b byte) {
	w.curByte |= (b & 1) << w.bitCount
	w.bitCount++
	if w.bitCount == 8 {
		w.buf = append(w.buf, w.curByte)
		w.curByte = 0
		w.bitCount = 0
	}
}

func (w *lsbBitWriter) flush() []byte {
	if w.bitCount > 0 {
		w.buf = append(w.buf, w.curByte)
		w.curByte = 0
		w.bitCount = 0
	}
	return w.buf
}

func TestCPMHufRoundTrip(t *testing.T) {
	// 4 symbols: 0x00, 'A', 'B', 'C' in a balanced 2-bit tree:
	// Preorder bits: 1 (root), 1 (left), 0 (0x00 -> path 1,1), 0 ('A' -> path 1,0),
	//                1 (right), 0 ('B' -> path 0,1), 0 ('C' -> path 0,0)
	// Remember decode: bit 1 -> left, bit 0 -> right.
	charTable := []byte{0x00, 'A', 'B', 'C'}
	codeOf := map[byte][]byte{
		0x00: {1, 1},
		'A':  {1, 0},
		'B':  {0, 1},
		'C':  {0, 0},
	}

	var treeBW lsbBitWriter
	for _, bit := range []byte{1, 1, 0, 0, 1, 0, 0} {
		treeBW.writeBit(bit)
	}
	treeBytes := treeBW.flush()

	encodeStr := func(s []byte) []byte {
		var bw lsbBitWriter
		for _, ch := range s {
			for _, bit := range codeOf[ch] {
				bw.writeBit(bit)
			}
		}
		return bw.flush()
	}

	nameEnc := encodeStr([]byte{'A', 'B', 'C', 0x00})
	bodyEnc := encodeStr([]byte("CBAAB"))

	nameOff := uint32(10 + len(charTable) + len(treeBytes))
	bodyOff := nameOff + uint32(len(nameEnc))
	dirOff := bodyOff + uint32(len(bodyEnc))

	var arc bytes.Buffer
	_ = binary.Write(&arc, binary.LittleEndian, uint16(0x01bd))
	_ = binary.Write(&arc, binary.LittleEndian, uint16(1))
	_ = binary.Write(&arc, binary.LittleEndian, uint16(len(charTable)))
	_ = binary.Write(&arc, binary.LittleEndian, dirOff)
	arc.Write(charTable)
	arc.Write(treeBytes)
	arc.Write(nameEnc)
	arc.Write(bodyEnc)
	// Directory record (13 bytes)
	_ = binary.Write(&arc, binary.LittleEndian, nameOff)
	_ = binary.Write(&arc, binary.LittleEndian, uint32(5))
	_ = binary.Write(&arc, binary.LittleEndian, bodyOff)
	arc.WriteByte(0)

	f := New()
	r := bytes.NewReader(arc.Bytes())
	size := int64(arc.Len())

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "ABC" || entries[0].Size != 5 {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["ABC"]) != "CBAAB" {
		t.Fatalf("ABC = %q, want CBAAB", sink.Files["ABC"])
	}

	// Random 0x01BD binary data rejected.
	junk := append([]byte{0xbd, 0x01}, bytes.Repeat([]byte{0x55}, 40)...)
	if pr := f.Probe(bytes.NewReader(junk), int64(len(junk))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(junk) = %+v, want None", pr)
	}
}
