package c64arc

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func calcV2Check(data []byte) uint16 {
	var sum uint16
	var crc2 byte
	for _, b := range data {
		crc2++
		sum += uint16(b ^ crc2)
	}
	return sum
}

func encodeC64RLE(src []byte, ctrl byte) []byte {
	var out bytes.Buffer
	for i := 0; i < len(src); {
		b := src[i]
		run := 1
		for i+run < len(src) && src[i+run] == b && run < 255 {
			run++
		}
		if run >= 4 || b == ctrl {
			out.Write([]byte{ctrl, byte(run), b})
			i += run
		} else {
			out.WriteByte(b)
			i++
		}
	}
	return out.Bytes()
}

type lsbByteBitWriter struct {
	buf   bytes.Buffer
	cur   byte
	nbits int
}

func (w *lsbByteBitWriter) writeBit(b uint32) {
	w.cur |= byte((b & 1) << uint(w.nbits))
	w.nbits++
	if w.nbits == 8 {
		w.buf.WriteByte(w.cur)
		w.cur = 0
		w.nbits = 0
	}
}

func (w *lsbByteBitWriter) writeBitsLSB(v uint32, n int) {
	for i := 0; i < n; i++ {
		w.writeBit((v >> uint(i)) & 1)
	}
}

func (w *lsbByteBitWriter) writeBitsMSB(v uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		w.writeBit((v >> uint(i)) & 1)
	}
}

func (w *lsbByteBitWriter) flush() []byte {
	if w.nbits > 0 {
		w.buf.WriteByte(w.cur)
		w.cur = 0
		w.nbits = 0
	}
	return w.buf.Bytes()
}

// encodeC64Crunch encodes data using Chris Smeets C64 ARC LZW (mode 3) + RLE.
func encodeC64Crunch(plain []byte) []byte {
	rled := encodeC64RLE(plain, 0xFE)
	var bw lsbByteBitWriter

	table := make(map[uint32]int, 4096)
	ncodes := 258
	cdlen := 9
	wtcl := 256
	wttcl := 254

	emitCode := func(code int) {
		bw.writeBitsMSB(uint32(code), cdlen)
		if cdlen < 12 {
			wttcl--
			if wttcl == 0 {
				wtcl <<= 1
				cdlen++
				wttcl = wtcl
			}
		}
	}

	prefix := int(rled[0])
	for i := 1; i < len(rled); i++ {
		c := rled[i]
		key := (uint32(prefix) << 8) | uint32(c)
		if code, ok := table[key]; ok {
			prefix = code
			continue
		}
		emitCode(prefix)
		if ncodes < 4096 {
			table[key] = ncodes
			ncodes++
		}
		prefix = int(c)
	}
	emitCode(prefix)
	emitCode(256) // EOF
	return bw.flush()
}

// encodeC64FixedHuff encodes data with fixed 8-bit Huffman codes (mode 2).
func encodeC64FixedHuff(plain []byte) []byte {
	var bw lsbByteBitWriter
	for sym := 0; sym < 256; sym++ {
		bw.writeBitsLSB(8, 5)
		bw.writeBitsLSB(uint32(sym), 8)
	}
	for _, b := range plain {
		bw.writeBitsLSB(uint32(b), 8)
	}
	return bw.flush()
}

func buildV2Member(mode, typ byte, name string, orig, payload []byte, extraCtrl []byte) []byte {
	hdrLen := 11 + len(name) + 3 + len(extraCtrl)
	blocks := (hdrLen + len(payload) + sectorSize - 1) / sectorSize
	if blocks < 1 {
		blocks = 1
	}

	var out bytes.Buffer
	out.WriteByte(2) // version 2
	out.WriteByte(mode)
	_ = binary.Write(&out, binary.LittleEndian, calcV2Check(orig))
	out.WriteByte(byte(len(orig)))
	out.WriteByte(byte(len(orig) >> 8))
	out.WriteByte(byte(len(orig) >> 16))
	_ = binary.Write(&out, binary.LittleEndian, uint16(blocks))
	out.WriteByte(typ)
	out.WriteByte(byte(len(name)))
	out.WriteString(name)
	out.WriteByte(0)                                          // rl
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x1491)) // 1990-04-17
	out.Write(extraCtrl)
	out.Write(payload)
	for out.Len() < blocks*sectorSize {
		out.WriteByte(0)
	}
	return out.Bytes()
}

func TestC64ARCModesAndSDA(t *testing.T) {
	storeData := []byte("C64 ARC v2 stored PRG file!")
	rleData := []byte("AAAAAAAABBBBBBBB\xFEHello C64 RLE Pack!")
	huffData := []byte("C64 ARC Squeeze Huffman payload!")
	crunchData := bytes.Repeat([]byte("COMMODORE 64 CRUNCH LZW+RLE AAAAAAAA! "), 25)

	var arc bytes.Buffer
	arc.Write(buildV2Member(0, 'P', "STORE.PRG", storeData, storeData, nil))
	arc.Write(buildV2Member(1, 'S', "PACK.SEQ", rleData, encodeC64RLE(rleData, 0xFE), []byte{0xFE}))
	arc.Write(buildV2Member(2, 'U', "HUFF.USR", huffData, encodeC64FixedHuff(huffData), nil))
	arc.Write(buildV2Member(3, 'P', "CRUNCH.PRG", crunchData, encodeC64Crunch(crunchData), nil))
	raw := arc.Bytes()

	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(ARC) = %+v, want Exact", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(ARC) error: %v", err)
	}
	if !bytes.Equal(sink.Files["STORE.PRG"], storeData) {
		t.Fatalf("STORE.PRG mismatch")
	}
	if !bytes.Equal(sink.Files["PACK.SEQ"], rleData) {
		t.Fatalf("PACK.SEQ mismatch")
	}
	if !bytes.Equal(sink.Files["HUFF.USR"], huffData) {
		t.Fatalf("HUFF.USR mismatch")
	}
	if !bytes.Equal(sink.Files["CRUNCH.PRG"], crunchData) {
		t.Fatalf("CRUNCH.PRG mismatch")
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil || len(entries) != 4 {
		t.Fatalf("List(ARC) = (%d, %v), want 4", len(entries), err)
	}

	// Test SDA self-dissolving prefix (lineNum = 8 => skip = (8-6)*254 = 508 bytes).
	sdaStub := make([]byte, 2*sectorSize)
	sdaStub[0] = 0x01
	sdaStub[1] = 0x08
	binary.LittleEndian.PutUint16(sdaStub[4:6], 8) // lineNum = 8
	sdaStub[6] = 0x9E                              // SYS token
	sdaStub[7] = '2'
	sdaStub[8] = '0'
	sda := append(sdaStub, raw...)

	prSDA := f.Probe(bytes.NewReader(sda), int64(len(sda)))
	if prSDA.Confidence != format.ConfidenceExact || prSDA.Variant != "C64 SDA v2" {
		t.Fatalf("Probe(SDA) = %+v, want Exact / C64 SDA v2", prSDA)
	}
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(sda), int64(len(sda)), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(SDA) error: %v", err)
	}
	if !bytes.Equal(sink2.Files["CRUNCH.PRG"], crunchData) {
		t.Fatalf("SDA CRUNCH.PRG mismatch")
	}
}

func TestC64ARCSquashMode4Mode5AndV1(t *testing.T) {
	// Mode 4: Squash (Huffman + RLE)
	squashData := []byte("QQQQQQQQWWWWWWWW Squash mode 4 payload!")
	squashPayload := encodeC64FixedHuff(encodeC64RLE(squashData, 0xFE))
	m4 := buildV2Member(4, 'S', "SQUASH.SEQ", squashData, squashPayload, nil)

	// Mode 5: 1-pass Crunch (trailing 16-bit check + 24-bit size + 16-bit pad after code 256)
	m5Data := []byte("AAAAAAAA 1-pass C64 Crunch mode 5 test!")
	rled := encodeC64RLE(m5Data, 0xFE)
	var bw lsbByteBitWriter
	table := make(map[uint32]int, 4096)
	ncodes, cdlen, wtcl, wttcl := 258, 9, 256, 254
	emitCode := func(code int) {
		bw.writeBitsMSB(uint32(code), cdlen)
		if cdlen < 12 {
			wttcl--
			if wttcl == 0 {
				wtcl <<= 1
				cdlen++
				wttcl = wtcl
			}
		}
	}
	prefix := int(rled[0])
	for i := 1; i < len(rled); i++ {
		c := rled[i]
		key := (uint32(prefix) << 8) | uint32(c)
		if code, ok := table[key]; ok {
			prefix = code
			continue
		}
		emitCode(prefix)
		if ncodes < 4096 {
			table[key] = ncodes
			ncodes++
		}
		prefix = int(c)
	}
	emitCode(prefix)
	emitCode(256) // EOF
	bw.writeBitsMSB(uint32(calcV2Check(m5Data)), 16)
	bw.writeBitsMSB(uint32(len(m5Data)), 24)
	bw.writeBitsMSB(0, 16)
	m5Payload := bw.flush()

	var m5 bytes.Buffer
	m5.WriteByte(2) // version 2
	m5.WriteByte(5) // mode 5
	_ = binary.Write(&m5, binary.LittleEndian, uint16(0)) // check at EOF
	m5.Write([]byte{0, 0, 0})                             // size at EOF
	_ = binary.Write(&m5, binary.LittleEndian, uint16(0)) // blocks at EOF
	m5.WriteByte('P')
	m5.WriteByte(byte(len("PASS1.PRG")))
	m5.WriteString("PASS1.PRG")
	m5.WriteByte(0)
	_ = binary.Write(&m5, binary.LittleEndian, uint16(0x1491))
	m5.Write(m5Payload)
	for m5.Len()%sectorSize != 0 {
		m5.WriteByte(0)
	}

	arc := append(m4, m5.Bytes()...)
	f := &Format{}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract mode 4/5 error: %v", err)
	}
	if !bytes.Equal(sink.Files["SQUASH.SEQ"], squashData) {
		t.Fatalf("SQUASH.SEQ mismatch")
	}
	if !bytes.Equal(sink.Files["PASS1.PRG"], m5Data) {
		t.Fatalf("PASS1.PRG mismatch")
	}

	// Version 1 simple byte-sum checksum check.
	v1Data := []byte("C64 ARC v1 stored!")
	var v1Sum uint16
	for _, b := range v1Data {
		v1Sum += uint16(b)
	}
	var v1 bytes.Buffer
	v1.WriteByte(1) // version 1
	v1.WriteByte(0) // Store
	_ = binary.Write(&v1, binary.LittleEndian, v1Sum)
	v1.Write([]byte{byte(len(v1Data)), 0, 0})
	_ = binary.Write(&v1, binary.LittleEndian, uint16(1))
	v1.WriteByte('S')
	v1.WriteByte(byte(len("V1.SEQ")))
	v1.WriteString("V1.SEQ")
	v1.Write(v1Data)
	for v1.Len() < sectorSize {
		v1.WriteByte(0)
	}
	sinkV1 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(v1.Bytes()), int64(v1.Len()), sinkV1, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract v1 error: %v", err)
	}
	if !bytes.Equal(sinkV1.Files["V1.SEQ"], v1Data) {
		t.Fatalf("V1.SEQ mismatch")
	}
}
