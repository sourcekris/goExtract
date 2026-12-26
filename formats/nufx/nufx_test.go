package nufx

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

// --- Test encoders for ShrinkIt RLE + LZW/1 + LZW/2 ---

func encodeShrinkItRLE(chunk []byte, rleChar byte) []byte {
	var out bytes.Buffer
	for i := 0; i < len(chunk); {
		b := chunk[i]
		run := 1
		for i+run < len(chunk) && chunk[i+run] == b && run < 256 {
			run++
		}
		if run >= 4 || b == rleChar {
			out.Write([]byte{rleChar, b, byte(run - 1)})
			i += run
		} else {
			out.WriteByte(b)
			i++
		}
	}
	return out.Bytes()
}

type lzwEncoder struct {
	allowClear bool
	table      map[uint32]int
	nextCode   int
	currBits   int
	hasPrev    bool
	prevCode   int
}

func newLZWEncoder(allowClear bool) *lzwEncoder {
	e := &lzwEncoder{allowClear: allowClear}
	e.reset()
	return e
}

func (e *lzwEncoder) reset() {
	e.table = make(map[uint32]int, 4096)
	e.nextCode = 257
	e.currBits = 9
	e.hasPrev = false
	e.prevCode = 0
}

func (e *lzwEncoder) addEntry(parent int, c byte) {
	if e.nextCode < 4096 {
		e.table[(uint32(parent)<<8)|uint32(c)] = e.nextCode
		e.nextCode++
		if e.currBits < 12 && e.nextCode > (1<<uint(e.currBits))-1 {
			e.currBits++
		}
	}
}

func (e *lzwEncoder) encode(src []byte) []byte {
	var out bytes.Buffer
	var bitBuf uint32
	nbits := 0
	writeCode := func(code, width int) {
		bitBuf |= uint32(code) << uint(nbits)
		nbits += width
		for nbits >= 8 {
			out.WriteByte(byte(bitBuf & 0xFF))
			bitBuf >>= 8
			nbits -= 8
		}
	}

	prefix := int(src[0])
	if e.hasPrev {
		// Continuing an LZW/2 stream across consecutive LZW chunks: the decoder
		// keeps oldCode from the previous chunk and inserts (prevCode, firstByteOfChunk)
		// upon reading the first code of this chunk.
		firstOutWidth := e.currBits
		i := 1
		for i < len(src) {
			key := (uint32(prefix) << 8) | uint32(src[i])
			if code, ok := e.table[key]; ok {
				prefix = code
				i++
			} else {
				break
			}
		}
		writeCode(prefix, firstOutWidth)
		e.addEntry(e.prevCode, src[0])
		if i < len(src) {
			e.addEntry(prefix, src[i])
			prefix = int(src[i])
			for j := i + 1; j < len(src); j++ {
				c := src[j]
				key := (uint32(prefix) << 8) | uint32(c)
				if code, ok := e.table[key]; ok {
					prefix = code
					continue
				}
				writeCode(prefix, e.currBits)
				e.addEntry(prefix, c)
				prefix = int(c)
			}
			writeCode(prefix, e.currBits)
		}
		e.prevCode = prefix
		if nbits > 0 {
			out.WriteByte(byte(bitBuf & 0xFF))
		}
		return out.Bytes()
	}

	for i := 1; i < len(src); i++ {
		c := src[i]
		key := (uint32(prefix) << 8) | uint32(c)
		if code, ok := e.table[key]; ok {
			prefix = code
			continue
		}
		writeCode(prefix, e.currBits)
		e.addEntry(prefix, c)
		prefix = int(c)
	}
	writeCode(prefix, e.currBits)
	e.hasPrev = true
	e.prevCode = prefix
	if nbits > 0 {
		out.WriteByte(byte(bitBuf & 0xFF))
	}
	return out.Bytes()
}

func encodeLZW1Stream(plain []byte) []byte {
	const rleChar = 0xDB
	var chunks bytes.Buffer
	var crc uint16

	for off := 0; off < len(plain); off += nufxChunkSize {
		chunk := make([]byte, nufxChunkSize)
		copy(chunk, plain[off:])
		crc = crc16.UpdateXMODEM(crc, chunk)

		rled := encodeShrinkItRLE(chunk, rleChar)
		enc := newLZWEncoder(false)
		lzwData := enc.encode(rled)

		var ch [3]byte
		binary.LittleEndian.PutUint16(ch[0:2], uint16(len(rled)))
		ch[2] = 1 // uses LZW
		chunks.Write(ch[:])
		chunks.Write(lzwData)
	}

	var out bytes.Buffer
	var hdr [4]byte
	binary.LittleEndian.PutUint16(hdr[0:2], crc)
	hdr[2] = 0 // volume
	hdr[3] = rleChar
	out.Write(hdr[:])
	out.Write(chunks.Bytes())
	return out.Bytes()
}

func encodeLZW2Stream(plain []byte) []byte {
	const rleChar = 0xDB
	var out bytes.Buffer
	out.Write([]byte{0, rleChar}) // vol=0, rleChar=0xDB

	enc := newLZWEncoder(true)
	for off := 0; off < len(plain); off += nufxChunkSize {
		chunk := make([]byte, nufxChunkSize)
		copy(chunk, plain[off:])

		rled := encodeShrinkItRLE(chunk, rleChar)
		lzwData := enc.encode(rled)

		var ch [4]byte
		binary.LittleEndian.PutUint16(ch[0:2], uint16(len(rled))|0x8000)
		binary.LittleEndian.PutUint16(ch[2:4], uint16(len(lzwData)+4))
		out.Write(ch[:])
		out.Write(lzwData)
	}
	return out.Bytes()
}

func buildNuFXRecord(name string, method uint16, origData, compData, rsrcData []byte) []byte {
	// Threads: filename thread + data thread (+ optional rsrc thread)
	numThreads := uint32(2)
	if len(rsrcData) > 0 {
		numThreads = 3
	}

	const attribCount = 58
	hdrLen := attribCount + int(numThreads)*16
	hdr := make([]byte, hdrLen)
	copy(hdr[0:4], nufxRecordMagic)
	binary.LittleEndian.PutUint16(hdr[6:8], attribCount)
	binary.LittleEndian.PutUint16(hdr[8:10], 3) // record version 3
	binary.LittleEndian.PutUint32(hdr[10:14], numThreads)
	binary.LittleEndian.PutUint16(hdr[14:16], 1) // ProDOS
	binary.LittleEndian.PutUint16(hdr[16:18], '/')
	// modTime at 40..48: 1991-06-15 12:30:00
	hdr[40] = 0
	hdr[41] = 30
	hdr[42] = 12
	hdr[43] = 91
	hdr[44] = 14
	hdr[45] = 5

	writeThread := func(idx int, class, meth, kind, crc uint16, eof, clen uint32) {
		off := attribCount + idx*16
		binary.LittleEndian.PutUint16(hdr[off:off+2], class)
		binary.LittleEndian.PutUint16(hdr[off+2:off+4], meth)
		binary.LittleEndian.PutUint16(hdr[off+4:off+6], kind)
		binary.LittleEndian.PutUint16(hdr[off+6:off+8], crc)
		binary.LittleEndian.PutUint32(hdr[off+8:off+12], eof)
		binary.LittleEndian.PutUint32(hdr[off+12:off+16], clen)
	}

	writeThread(0, 3, 0, 0, 0, uint32(len(name)), uint32(len(name)))
	writeThread(1, 2, method, 0, crc16.ChecksumIBM3740(origData), uint32(len(origData)), uint32(len(compData)))
	if len(rsrcData) > 0 {
		writeThread(2, 2, 0, 2, crc16.ChecksumIBM3740(rsrcData), uint32(len(rsrcData)), uint32(len(rsrcData)))
	}

	binary.LittleEndian.PutUint16(hdr[4:6], crc16.ChecksumXMODEM(hdr[6:]))

	var out bytes.Buffer
	out.Write(hdr)
	out.WriteString(name)
	out.Write(compData)
	out.Write(rsrcData)
	return out.Bytes()
}

func TestNuFXStoreLZW1LZW2(t *testing.T) {
	storeData := []byte("Apple II ProDOS ShrinkIt Store fork!")
	rsrcData := []byte{0x10, 0x20, 0x30, 0x40}
	lzw1Data := bytes.Repeat([]byte("SHRINKIT LZW/1 TEST DATA WITH RUNS AAAAAAAAAA! "), 60)
	// Multi-chunk LZW/2 (> 4096 bytes) exercises persistent dictionary across chunks.
	lzw2Data := bytes.Repeat([]byte("APPLE IIGS SHRINKIT LZW/2 PERSISTENT DICT 00000000! "), 110)

	rec1 := buildNuFXRecord("DIR/README.TXT", 0, storeData, storeData, rsrcData)
	rec2 := buildNuFXRecord("LZW1.BIN", 2, lzw1Data, encodeLZW1Stream(lzw1Data), nil)
	rec3 := buildNuFXRecord("LZW2.BIN", 3, lzw2Data, encodeLZW2Stream(lzw2Data), nil)

	totalLen := masterHeaderSize + len(rec1) + len(rec2) + len(rec3)
	var mhdr [masterHeaderSize]byte
	copy(mhdr[0:6], nufxMasterMagic)
	binary.LittleEndian.PutUint32(mhdr[8:12], 3)
	binary.LittleEndian.PutUint16(mhdr[28:30], 2) // master version 2
	binary.LittleEndian.PutUint32(mhdr[38:42], uint32(totalLen))
	binary.LittleEndian.PutUint16(mhdr[6:8], crc16.ChecksumXMODEM(mhdr[8:48]))

	var arc bytes.Buffer
	arc.Write(mhdr[:])
	arc.Write(rec1)
	arc.Write(rec2)
	arc.Write(rec3)
	raw := arc.Bytes()

	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List error: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("len(entries) = %d, want 4", len(entries))
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["DIR/README.TXT"], storeData) {
		t.Fatalf("DIR/README.TXT mismatch")
	}
	if !bytes.Equal(sink.Files["DIR/README.TXT.rsrc"], rsrcData) {
		t.Fatalf("DIR/README.TXT.rsrc mismatch")
	}
	if !bytes.Equal(sink.Files["LZW1.BIN"], lzw1Data) {
		t.Fatalf("LZW1.BIN mismatch")
	}
	if !bytes.Equal(sink.Files["LZW2.BIN"], lzw2Data) {
		t.Fatalf("LZW2.BIN mismatch")
	}

	// Corrupt master CRC must fail Probe cleanly.
	corrupt := append([]byte(nil), raw...)
	corrupt[10] ^= 0xFF
	if pr2 := f.Probe(bytes.NewReader(corrupt), int64(len(corrupt))); pr2.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone for corrupt master CRC, got %v", pr2.Confidence)
	}
}

func TestNuFXLZW2TrailingClearAndZeroEOFNameAndDisk(t *testing.T) {
	// B1 regression: LZW/2 chunk 1 ends with a trailing 0x100 clear code inside cmprLen,
	// so chunk 2 starts with a reset dictionary!
	const rleChar = 0xDB
	plain := append(bytes.Repeat([]byte("CHUNK1-CLEAR-TEST! "), 220), bytes.Repeat([]byte("CHUNK2-FRESH-DICT! "), 40)...)
	chunk1 := make([]byte, nufxChunkSize)
	copy(chunk1, plain[:nufxChunkSize])
	chunk2 := make([]byte, nufxChunkSize)
	copy(chunk2, plain[nufxChunkSize:])

	rle1 := encodeShrinkItRLE(chunk1, rleChar)
	rle2 := encodeShrinkItRLE(chunk2, rleChar)

	// Encode chunk 1 with an explicit trailing clear code 0x100 right after the last symbol.
	enc1 := newLZWEncoder(true)
	var b1 bytes.Buffer
	var bitBuf uint32
	nbits := 0
	writeCode := func(buf *bytes.Buffer, code, width int) {
		bitBuf |= uint32(code) << uint(nbits)
		nbits += width
		for nbits >= 8 {
			buf.WriteByte(byte(bitBuf & 0xFF))
			bitBuf >>= 8
			nbits -= 8
		}
	}
	prefix := int(rle1[0])
	for i := 1; i < len(rle1); i++ {
		c := rle1[i]
		key := (uint32(prefix) << 8) | uint32(c)
		if code, ok := enc1.table[key]; ok {
			prefix = code
			continue
		}
		writeCode(&b1, prefix, enc1.currBits)
		enc1.addEntry(prefix, c)
		prefix = int(c)
	}
	writeCode(&b1, prefix, enc1.currBits)
	writeCode(&b1, 256, enc1.currBits) // trailing clear code inside chunk 1!
	if nbits > 0 {
		b1.WriteByte(byte(bitBuf & 0xFF))
	}
	lzw1Bytes := b1.Bytes()

	// Because chunk 1 ended with 0x100, chunk 2 encodes with a brand-new dictionary!
	enc2 := newLZWEncoder(true)
	lzw2Bytes := enc2.encode(rle2)

	var lzw2Stream bytes.Buffer
	lzw2Stream.Write([]byte{0, rleChar})
	_ = binary.Write(&lzw2Stream, binary.LittleEndian, uint16(len(rle1))|0x8000)
	_ = binary.Write(&lzw2Stream, binary.LittleEndian, uint16(len(lzw1Bytes)+4))
	lzw2Stream.Write(lzw1Bytes)
	_ = binary.Write(&lzw2Stream, binary.LittleEndian, uint16(len(rle2))|0x8000)
	_ = binary.Write(&lzw2Stream, binary.LittleEndian, uint16(len(lzw2Bytes)+4))
	lzw2Stream.Write(lzw2Bytes)

	// B2 regression: filename thread with threadEOF == 0 and compLen == len(name) (plus NUL padding).
	nameBuf := append([]byte("CLEARED.BIN"), 0, 0, 0)
	const attrib = 58
	hdr := make([]byte, attrib+2*16)
	copy(hdr[0:4], nufxRecordMagic)
	binary.LittleEndian.PutUint16(hdr[6:8], attrib)
	binary.LittleEndian.PutUint16(hdr[8:10], 3)
	binary.LittleEndian.PutUint32(hdr[10:14], 2)
	binary.LittleEndian.PutUint16(hdr[14:16], 1)
	binary.LittleEndian.PutUint16(hdr[16:18], '/')
	// Filename thread: origLen=0, compLen=len(nameBuf)
	binary.LittleEndian.PutUint16(hdr[attrib:attrib+2], 3)
	binary.LittleEndian.PutUint32(hdr[attrib+8:attrib+12], 0)
	binary.LittleEndian.PutUint32(hdr[attrib+12:attrib+16], uint32(len(nameBuf)))
	// Data thread: method 3 (LZW/2)
	t1 := attrib + 16
	binary.LittleEndian.PutUint16(hdr[t1:t1+2], 2)
	binary.LittleEndian.PutUint16(hdr[t1+2:t1+4], 3)
	binary.LittleEndian.PutUint16(hdr[t1+6:t1+8], crc16.ChecksumIBM3740(plain))
	binary.LittleEndian.PutUint32(hdr[t1+8:t1+12], uint32(len(plain)))
	binary.LittleEndian.PutUint32(hdr[t1+12:t1+16], uint32(lzw2Stream.Len()))
	binary.LittleEndian.PutUint16(hdr[4:6], crc16.ChecksumXMODEM(hdr[6:]))

	// Second record: Disk image thread (class=2, kind=1, extraType=2 blocks * 512 bytes = 1024)
	diskImg := bytes.Repeat([]byte{0xAA, 0x55}, 512)
	dhdr := make([]byte, attrib+2*16)
	copy(dhdr[0:4], nufxRecordMagic)
	binary.LittleEndian.PutUint16(dhdr[6:8], attrib)
	binary.LittleEndian.PutUint16(dhdr[8:10], 3)
	binary.LittleEndian.PutUint32(dhdr[10:14], 2)
	binary.LittleEndian.PutUint16(dhdr[14:16], 1)
	binary.LittleEndian.PutUint16(dhdr[16:18], '/')
	binary.LittleEndian.PutUint32(dhdr[26:30], 2)   // extraType = 2 blocks
	binary.LittleEndian.PutUint16(dhdr[30:32], 512) // storageType = 512 bytes/block
	binary.LittleEndian.PutUint16(dhdr[attrib:attrib+2], 3)
	binary.LittleEndian.PutUint32(dhdr[attrib+8:attrib+12], 4)
	binary.LittleEndian.PutUint32(dhdr[attrib+12:attrib+16], 4)
	binary.LittleEndian.PutUint16(dhdr[t1:t1+2], 2)
	binary.LittleEndian.PutUint16(dhdr[t1+4:t1+6], 1) // kind=1 disk image
	binary.LittleEndian.PutUint16(dhdr[t1+6:t1+8], crc16.ChecksumIBM3740(diskImg))
	binary.LittleEndian.PutUint32(dhdr[t1+12:t1+16], uint32(len(diskImg)))
	binary.LittleEndian.PutUint16(dhdr[4:6], crc16.ChecksumXMODEM(dhdr[6:]))

	var recs bytes.Buffer
	recs.Write(hdr)
	recs.Write(nameBuf)
	recs.Write(lzw2Stream.Bytes())
	recs.Write(dhdr)
	recs.WriteString("DISK")
	recs.Write(diskImg)

	var mhdr [masterHeaderSize]byte
	copy(mhdr[0:6], nufxMasterMagic)
	binary.LittleEndian.PutUint32(mhdr[8:12], 2)
	binary.LittleEndian.PutUint16(mhdr[28:30], 2)
	binary.LittleEndian.PutUint32(mhdr[38:42], uint32(masterHeaderSize+recs.Len()))
	binary.LittleEndian.PutUint16(mhdr[6:8], crc16.ChecksumXMODEM(mhdr[8:48]))

	raw := append(mhdr[:], recs.Bytes()...)
	f := &Format{}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract B1/B2/disk failed: %v", err)
	}
	if !bytes.Equal(sink.Files["CLEARED.BIN"], plain) {
		t.Fatalf("CLEARED.BIN mismatch")
	}
	if !bytes.Equal(sink.Files["DISK.po"], diskImg) {
		t.Fatalf("DISK.po mismatch")
	}
}
