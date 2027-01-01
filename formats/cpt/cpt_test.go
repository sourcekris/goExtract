package cpt

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func encodeRLE8182(src []byte) []byte {
	var out bytes.Buffer
	i := 0
	for i < len(src) {
		b := src[i]
		if b == 0x81 {
			if i+1 < len(src) && src[i+1] == 0x82 {
				out.Write([]byte{0x81, 0x82, 0x00})
				i += 2
				continue
			}
			out.WriteByte(0x81)
			if i+1 < len(src) && src[i+1] == 0x81 {
				out.WriteByte(0x81)
				i += 2
			} else {
				i++
			}
			continue
		}
		run := 1
		for i+run < len(src) && src[i+run] == b && run < 255 {
			run++
		}
		if run >= 4 {
			out.WriteByte(b)
			out.Write([]byte{0x81, 0x82, byte(run)})
			i += run
		} else {
			out.WriteByte(b)
			i++
		}
	}
	return out.Bytes()
}

type msbWriter struct {
	buf   bytes.Buffer
	cur   byte
	nbits int
}

func (w *msbWriter) writeBits(v uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		w.cur = (w.cur << 1) | byte((v>>uint(i))&1)
		w.nbits++
		if w.nbits == 8 {
			w.buf.WriteByte(w.cur)
			w.cur = 0
			w.nbits = 0
		}
	}
}

func (w *msbWriter) flush() []byte {
	if w.nbits > 0 {
		w.buf.WriteByte(w.cur << uint(8-w.nbits))
		w.cur = 0
		w.nbits = 0
	}
	return w.buf.Bytes()
}

// encodeTestLZH encodes a fixed-code-length Compact Pro LZH block using both
// literals and a back-reference match to exercise all three Huffman tables.
func encodeTestLZH(plain []byte) []byte {
	var bw msbWriter
	// Literal table: 256 symbols all length 8 -> 128 bytes of 0x88.
	bw.writeBits(128, 8)
	for i := 0; i < 128; i++ {
		bw.writeBits(0x88, 8)
	}
	// Length table: 64 symbols all length 6 -> 32 bytes of 0x66.
	bw.writeBits(32, 8)
	for i := 0; i < 32; i++ {
		bw.writeBits(0x66, 8)
	}
	// Offset table: 128 symbols all length 7 -> 64 bytes of 0x77.
	bw.writeBits(64, 8)
	for i := 0; i < 64; i++ {
		bw.writeBits(0x77, 8)
	}

	// Emit first 12 bytes as literals, then encode any repeated 12-byte chunk as a match.
	i := 0
	for i < len(plain) {
		if i >= 12 && i+12 <= len(plain) && bytes.Equal(plain[i:i+12], plain[i-12:i]) {
			bw.writeBits(0, 1)    // match flag
			bw.writeBits(12, 6)   // length = 12
			bw.writeBits(0, 7)    // high offset = 0
			bw.writeBits(12, 6)   // low offset = 12 (dist = 12)
			i += 12
			continue
		}
		bw.writeBits(1, 1) // literal flag
		bw.writeBits(uint32(plain[i]), 8)
		i++
	}
	return bw.flush()
}

func TestCompactProRLEAndLZH(t *testing.T) {
	rleData := []byte("AAAAAAAAABBBBB\x81\x82\x81\x81Hello Compact Pro RLE!")
	rleRsrc := []byte("RSRC\x00\x00\x00\x00\x00\x00END!")
	lzhData := bytes.Repeat([]byte("CompactPro! "), 8) // 96 bytes, triggers LZSS matches

	rleRsrcComp := encodeRLE8182(rleRsrc)
	rleDataComp := encodeRLE8182(rleData)
	lzhDataComp := encodeTestLZH(encodeRLE8182(lzhData))

	var body bytes.Buffer
	// 8-byte placeholder header
	body.Write(make([]byte, 8))

	off1 := uint32(body.Len())
	body.Write(rleRsrcComp)
	body.Write(rleDataComp)

	off2 := uint32(body.Len())
	body.Write(lzhDataComp)

	dirOff := uint32(body.Len())

	// Build directory block (everything after the 4-byte dirCRC).
	var dir bytes.Buffer
	var u16 [2]byte
	var u32 [4]byte

	// Total entries = 3 (1 folder + 2 files inside it)
	binary.BigEndian.PutUint16(u16[:], 3)
	dir.Write(u16[:])
	dir.WriteByte(0) // commentLen = 0

	// Folder entry: "docs" with 2 subentries
	dir.WriteByte(0x80 | byte(len("docs")))
	dir.WriteString("docs")
	binary.BigEndian.PutUint16(u16[:], 2)
	dir.Write(u16[:])

	writeFileEntry := func(name string, foff uint32, flags uint16, rsrc, data, rsrcComp, dataComp []byte) {
		dir.WriteByte(byte(len(name)))
		dir.WriteString(name)
		var meta [45]byte
		meta[0] = 1 // volume
		binary.BigEndian.PutUint32(meta[1:5], foff)
		copy(meta[5:9], "TEXT")
		copy(meta[9:13], "ttxt")
		binary.BigEndian.PutUint32(meta[13:17], 2700000000)
		binary.BigEndian.PutUint32(meta[17:21], 2700000000)
		h := crc32.NewIEEE()
		h.Write(rsrc)
		h.Write(data)
		binary.BigEndian.PutUint32(meta[23:27], ^h.Sum32())
		binary.BigEndian.PutUint16(meta[27:29], flags)
		binary.BigEndian.PutUint32(meta[29:33], uint32(len(rsrc)))
		binary.BigEndian.PutUint32(meta[33:37], uint32(len(data)))
		binary.BigEndian.PutUint32(meta[37:41], uint32(len(rsrcComp)))
		binary.BigEndian.PutUint32(meta[41:45], uint32(len(dataComp)))
		dir.Write(meta[:])
	}

	writeFileEntry("note.txt", off1, 0, rleRsrc, rleData, rleRsrcComp, rleDataComp)
	writeFileEntry("lzh.txt", off2, 4, nil, lzhData, nil, lzhDataComp)

	dirBytes := dir.Bytes()
	binary.BigEndian.PutUint32(u32[:], uninvertedCRC32(dirBytes))
	body.Write(u32[:])
	body.Write(dirBytes)

	raw := body.Bytes()
	raw[0] = 0x01
	raw[1] = 0x01
	binary.BigEndian.PutUint16(raw[2:4], 0x0000)
	binary.BigEndian.PutUint32(raw[4:8], dirOff)

	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v, want Exact", pr.Confidence)
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List error: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("len(entries) = %d, want 4 (dir + note + note.rsrc + lzh)", len(entries))
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["docs/note.txt"], rleData) {
		t.Fatalf("docs/note.txt mismatch: got %q", sink.Files["docs/note.txt"])
	}
	if !bytes.Equal(sink.Files["docs/note.txt.rsrc"], rleRsrc) {
		t.Fatalf("docs/note.txt.rsrc mismatch")
	}
	if !bytes.Equal(sink.Files["docs/lzh.txt"], lzhData) {
		t.Fatalf("docs/lzh.txt mismatch: got %q", sink.Files["docs/lzh.txt"])
	}

	// Corrupt directory CRC must fail Probe cleanly.
	corrupt := append([]byte(nil), raw...)
	corrupt[dirOff+6] ^= 0xFF
	if pr := f.Probe(bytes.NewReader(corrupt), int64(len(corrupt))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone for corrupt dir CRC, got %v", pr.Confidence)
	}
}

func TestCompactProMultiBlockLZH(t *testing.T) {
	// Exercise block boundary transition (blockcount >= 0x1FFF0) including
	// skipToByteBoundary + 2/3-byte inter-block padding.
	writeFixedTables := func(bw *msbWriter) {
		bw.writeBits(128, 8)
		for i := 0; i < 128; i++ {
			bw.writeBits(0x88, 8)
		}
		bw.writeBits(32, 8)
		for i := 0; i < 32; i++ {
			bw.writeBits(0x66, 8)
		}
		bw.writeBits(64, 8)
		for i := 0; i < 64; i++ {
			bw.writeBits(0x77, 8)
		}
	}

	var bw msbWriter
	var expected bytes.Buffer
	writeFixedTables(&bw)
	blockStart := bw.buf.Len()
	// Emit 12 seed literals (blockcount += 24), then 43678 matches of len 12
	// (43678 * 3 + 24 = 131058 >= 0x1FFF0 = 131056) to cross 1 full LZH block!
	seed := []byte("0123456789AB")
	for _, b := range seed {
		bw.writeBits(1, 1)
		bw.writeBits(uint32(b), 8)
	}
	expected.Write(seed)
	const matchesInBlock1 = 43678
	for i := 0; i < matchesInBlock1; i++ {
		bw.writeBits(0, 1)
		bw.writeBits(12, 6)
		bw.writeBits(0, 7)
		bw.writeBits(12, 6)
		expected.Write(seed)
	}
	// Align to byte boundary, then add 2 (even) or 3 (odd) inter-block skip bytes.
	if bw.nbits > 0 {
		bw.buf.WriteByte(bw.cur << uint(8-bw.nbits))
		bw.cur = 0
		bw.nbits = 0
	}
	skip := 2
	if (bw.buf.Len()-blockStart)&1 != 0 {
		skip = 3
	}
	for i := 0; i < skip; i++ {
		bw.buf.WriteByte(0x00)
	}
	// Block 2: write fresh tables + 4 literals "END!".
	writeFixedTables(&bw)
	tail := []byte("END!")
	for _, b := range tail {
		bw.writeBits(1, 1)
		bw.writeBits(uint32(b), 8)
	}
	expected.Write(tail)

	got, err := decodeRLE8182(newLZHReader(bw.flush(), lzhBlockSize), int64(expected.Len()))
	if err != nil {
		t.Fatalf("multi-block LZH decode failed: %v", err)
	}
	if !bytes.Equal(got, expected.Bytes()) {
		t.Fatalf("multi-block LZH output mismatch (len %d vs %d)", len(got), expected.Len())
	}
}
