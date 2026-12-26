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
