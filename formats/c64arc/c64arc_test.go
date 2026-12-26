package c64arc

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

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

	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(ARC) error: %v", err)
	}
	if !bytes.Equal(sink.files["STORE.PRG"], storeData) {
		t.Fatalf("STORE.PRG mismatch")
	}
	if !bytes.Equal(sink.files["PACK.SEQ"], rleData) {
		t.Fatalf("PACK.SEQ mismatch")
	}
	if !bytes.Equal(sink.files["HUFF.USR"], huffData) {
		t.Fatalf("HUFF.USR mismatch")
	}
	if !bytes.Equal(sink.files["CRUNCH.PRG"], crunchData) {
		t.Fatalf("CRUNCH.PRG mismatch")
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
	sink2 := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(sda), int64(len(sda)), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(SDA) error: %v", err)
	}
	if !bytes.Equal(sink2.files["CRUNCH.PRG"], crunchData) {
		t.Fatalf("SDA CRUNCH.PRG mismatch")
	}
}
