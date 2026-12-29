package diet

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

// dietEncoder mirrors dietReader's exact 16-bit flag word interleaving.
type dietEncoder struct {
	out     []byte
	flagPos int
	flagVal uint16
	bitIdx  int
	inited  bool
}

func (e *dietEncoder) putBit(b byte) {
	if !e.inited {
		e.flagPos = len(e.out)
		e.out = append(e.out, 0, 0)
		e.inited = true
	}
	if b != 0 {
		e.flagVal |= 1 << uint(e.bitIdx)
	}
	e.bitIdx++
	if e.bitIdx == 16 {
		binary.LittleEndian.PutUint16(e.out[e.flagPos:e.flagPos+2], e.flagVal)
		e.flagVal = 0
		e.bitIdx = 0
		e.flagPos = len(e.out)
		e.out = append(e.out, 0, 0)
	}
}

func (e *dietEncoder) putByte(b byte) {
	e.out = append(e.out, b)
}

func (e *dietEncoder) finish() []byte {
	if e.inited {
		binary.LittleEndian.PutUint16(e.out[e.flagPos:e.flagPos+2], e.flagVal)
	}
	return e.out
}

func buildDIETData144() ([]byte, []byte) {
	// Encode "ABCD" literals, then a 4-byte match at dist=4 (matchDist=3 -> 01 [v] a1=1, a2=1:
	// 511 - (256*1 + v) = 3 => v = 252 (0xFC); length 4 -> bits 0, 1), then stop code 00 [FF] 00.
	want := []byte("ABCDABCD")
	enc := &dietEncoder{}
	for _, b := range []byte("ABCD") {
		enc.putBit(1)
		enc.putByte(b)
	}
	// 01 [0xFC] 1 1 -> matchDist = 3 (dist = 4)
	enc.putBit(0)
	enc.putBit(1)
	enc.putByte(0xfc)
	enc.putBit(1) // a1
	enc.putBit(1) // a2
	// length 4: bit1=0, bit2=1 -> 2 + 2 = 4
	enc.putBit(0)
	enc.putBit(1)
	// stop code: 00 [0xFF] 0 0
	enc.putBit(0)
	enc.putBit(0)
	enc.putByte(0xff)
	enc.putBit(0)
	enc.putBit(0)
	comp := enc.finish()

	var buf bytes.Buffer
	buf.Write(sigInt21)
	buf.Write(sig9d89)
	buf.Write(sigDLZ)
	// dlz+3..6: flags1(0) | cmprLen(20b)
	buf.WriteByte(byte((len(comp) >> 16) & 0x0f))
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], uint16(len(comp)&0xffff))
	buf.Write(u16[:])
	// dlz+6..8: CRC-16/ARC of comp
	binary.LittleEndian.PutUint16(u16[:], crc16.ChecksumARC(comp))
	buf.Write(u16[:])
	// dlz+8..11: origLen
	buf.WriteByte(byte((len(want) >> 14) & 0xfc))
	binary.LittleEndian.PutUint16(u16[:], uint16(len(want)&0xffff))
	buf.Write(u16[:])
	buf.Write(comp)
	return buf.Bytes(), want
}

func TestDIETRoundTrip(t *testing.T) {
	arc, want := buildDIETData144()
	f := New()
	r := bytes.NewReader(arc)
	if res := f.Probe(r, int64(len(arc))); res.Confidence < format.ConfidenceExact || res.Variant != "data-v1.44" {
		t.Fatalf("Probe failed: %+v", res)
	}
	entries, err := f.List(r, int64(len(arc)), format.ExtractOptions{OriginalName: "hello.txt.diet"})
	if err != nil || len(entries) != 1 || entries[0].Size != int64(len(want)) {
		t.Fatalf("List unexpected: %+v %v", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{OriginalName: "hello.txt.diet"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["hello.txt"], want) {
		t.Fatalf("payload mismatch: got %q want %q", sink.Files["hello.txt"], want)
	}
}

func buildDIETStreamWithSegRefresh() ([]byte, []byte) {
	// Emit "MZ", a segment-refresh code (00 [FF] 01), then "OK", then stop code (00 [FF] 00).
	want := []byte("MZOK")
	enc := &dietEncoder{}
	for _, b := range []byte("MZ") {
		enc.putBit(1)
		enc.putByte(b)
	}
	// Segment refresh: 00 [0xFF] 0 1
	enc.putBit(0)
	enc.putBit(0)
	enc.putByte(0xff)
	enc.putBit(0)
	enc.putBit(1)
	for _, b := range []byte("OK") {
		enc.putBit(1)
		enc.putByte(b)
	}
	// Stop code: 00 [0xFF] 0 0
	enc.putBit(0)
	enc.putBit(0)
	enc.putByte(0xff)
	enc.putBit(0)
	enc.putBit(0)
	return enc.finish(), want
}

func writeDLZHeader(buf *bytes.Buffer, tag []byte, comp, want []byte) {
	buf.Write(tag)
	buf.WriteByte(byte((len(comp) >> 16) & 0x0f))
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], uint16(len(comp)&0xffff))
	buf.Write(u16[:])
	binary.LittleEndian.PutUint16(u16[:], crc16.ChecksumARC(comp))
	buf.Write(u16[:])
	buf.WriteByte(byte((len(want) >> 14) & 0xfc))
	binary.LittleEndian.PutUint16(u16[:], uint16(len(want)&0xffff))
	buf.Write(u16[:])
	buf.Write(comp)
}

func TestDIETDisguisedCOMAndEXE(t *testing.T) {
	f := New()

	// 1. Disguised COM v1.02 (no literal "dlz" tag at 35..37, verified via CRC-16).
	compData, wantData := buildDIETStreamWithSegRefresh()
	_ = compData
	_ = wantData
	arcData, wantSimple := buildDIETData144()
	compSimple := arcData[17:] // after int21(4) + 9d89(2) + dlz(3) + hdr(8)

	var comBuf bytes.Buffer
	comStub := make([]byte, 35)
	comStub[0] = 0xbe
	copy(comStub[17:25], sigOld)
	comStub[32] = 0xe9
	comBuf.Write(comStub)
	writeDLZHeader(&comBuf, []byte{0x90, 0x90, 0x90}, compSimple, wantSimple)
	comBytes := comBuf.Bytes()

	if res := f.Probe(bytes.NewReader(comBytes), int64(len(comBytes))); res.Confidence != format.ConfidenceExact || res.Variant != "com-v1.02" {
		t.Fatalf("Probe(disguised COM) = %+v, want Exact com-v1.02", res)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(comBytes), int64(len(comBytes)), sink, format.ExtractOptions{OriginalName: "ACE.COM"}); err != nil {
		t.Fatalf("Extract(disguised COM) failed: %v", err)
	}
	if !bytes.Equal(sink.Files["ACE.COM.out"], wantSimple) {
		t.Fatalf("disguised COM payload mismatch: got %q want %q", sink.Files["ACE.COM.out"], wantSimple)
	}
	// Flip a payload byte -> CRC-16 check in parseHeader must reject to prevent FPs.
	badCOM := append([]byte(nil), comBytes...)
	badCOM[len(badCOM)-1] ^= 0x01
	if res := f.Probe(bytes.NewReader(badCOM), int64(len(badCOM))); res.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(bad disguised COM) = %+v, want ConfidenceNone", res)
	}

	// 2. DIET EXE v1.02 (with "dlz" + segment-refresh code) and EXE v1.00 (without "dlz").
	buildEXE := func(v102 bool, comp, want []byte) []byte {
		const ep = 64
		var b bytes.Buffer
		mz := make([]byte, ep)
		mz[0], mz[1] = 'M', 'Z'
		binary.LittleEndian.PutUint16(mz[8:10], 4) // hdrPar = 4 -> 64 bytes
		binary.LittleEndian.PutUint16(mz[20:22], 0)
		binary.LittleEndian.PutUint16(mz[22:24], 0)
		b.Write(mz)

		stub := make([]byte, 55)
		copy(stub[0:8], sigEXELdr)
		copy(stub[20:43], sigEXEMov)
		b.Write(stub)
		if v102 {
			writeDLZHeader(&b, sigDLZ, comp, want)
		} else {
			b.Write(comp)
		}
		// Pad to >= 128 bytes as real MZ executables are.
		for b.Len() < 128 {
			b.WriteByte(0)
		}
		return b.Bytes()
	}

	exe102 := buildEXE(true, compData, wantData)
	if res := f.Probe(bytes.NewReader(exe102), int64(len(exe102))); res.Confidence != format.ConfidenceExact || res.Variant != "exe-v1.02" {
		t.Fatalf("Probe(exe-v1.02) = %+v, want Exact exe-v1.02", res)
	}
	sink102 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(exe102), int64(len(exe102)), sink102, format.ExtractOptions{OriginalName: "PROG.EXE"}); err != nil {
		t.Fatalf("Extract(exe-v1.02) failed: %v", err)
	}
	if !bytes.Equal(sink102.Files["PROG.EXE.out"], wantData) {
		t.Fatalf("exe-v1.02 payload mismatch: got %q want %q", sink102.Files["PROG.EXE.out"], wantData)
	}

	exe100 := buildEXE(false, compData, wantData)
	if res := f.Probe(bytes.NewReader(exe100), int64(len(exe100))); res.Confidence != format.ConfidenceExact || res.Variant != "exe-v1.00" {
		t.Fatalf("Probe(exe-v1.00) = %+v, want Exact exe-v1.00", res)
	}
	sink100 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(exe100), int64(len(exe100)), sink100, format.ExtractOptions{OriginalName: "OLD.EXE"}); err != nil {
		t.Fatalf("Extract(exe-v1.00) failed: %v", err)
	}
	if !bytes.Equal(sink100.Files["OLD.EXE.out"], wantData) {
		t.Fatalf("exe-v1.00 payload mismatch: got %q want %q", sink100.Files["OLD.EXE.out"], wantData)
	}
}
