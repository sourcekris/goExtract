package binscii

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const testAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789()"

func encodeBinSCIIUnits(raw []byte) string {
	var sb strings.Builder
	for i := 0; i < len(raw); i += 3 {
		b0, b1, b2 := raw[i], raw[i+1], raw[i+2]
		ib3 := b0 >> 2
		ib2 := ((b0 & 0x03) << 4) | (b1 >> 4)
		ib1 := ((b1 & 0x0f) << 2) | (b2 >> 6)
		ib0 := b2 & 0x3f
		sb.WriteByte(testAlphabet[ib0])
		sb.WriteByte(testAlphabet[ib1])
		sb.WriteByte(testAlphabet[ib2])
		sb.WriteByte(testAlphabet[ib3])
	}
	return sb.String()
}

func TestBinSCIIProbeListExtract(t *testing.T) {
	f := New()
	want := []byte("Hello Apple II BinSCII world!")
	name := "HELLO.TXT"

	var hdrRaw [27]byte
	hdrRaw[0] = byte(len(want))
	hdrRaw[1] = byte(len(want) >> 8)
	hdrRaw[2] = byte(len(want) >> 16)
	// segOff = 0 at [3:6]
	hdrRaw[21] = byte(len(want))
	hdrRaw[22] = byte(len(want) >> 8)
	hdrRaw[23] = byte(len(want) >> 16)
	binary.LittleEndian.PutUint16(hdrRaw[24:26], crc16.ChecksumXMODEM(hdrRaw[:24]))

	var dataBlock [48]byte
	copy(dataBlock[:], want)
	var crcRaw [3]byte
	binary.LittleEndian.PutUint16(crcRaw[:2], crc16.ChecksumXMODEM(dataBlock[:]))

	var doc strings.Builder
	doc.WriteString("From: apple2@example.org\n\n")
	doc.WriteString(segMarker + "\n")
	doc.WriteString(testAlphabet + "\n")
	doc.WriteByte(byte(64 + len(name)))
	doc.WriteString(name)
	doc.WriteString(strings.Repeat(" ", 15-len(name)))
	doc.WriteString(encodeBinSCIIUnits(hdrRaw[:]) + "\n")
	doc.WriteString(encodeBinSCIIUnits(dataBlock[:]) + "\n")
	doc.WriteString(encodeBinSCIIUnits(crcRaw[:]) + "\n")

	raw := []byte(doc.String())
	r := bytes.NewReader(raw)
	sz := int64(len(raw))
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	ents, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(ents) != 1 || ents[0].Name != "HELLO.TXT" {
		t.Fatalf("List = (%+v, %v)", ents, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["HELLO.TXT"], want) {
		t.Fatalf("got %q want %q", sink.Files["HELLO.TXT"], want)
	}
}
