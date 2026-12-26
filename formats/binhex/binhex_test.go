package binhex

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func encodeBinHex4(name string, dataFork, rsrcFork []byte, withBanner bool) []byte {
	var raw bytes.Buffer
	raw.WriteByte(byte(len(name)))
	raw.WriteString(name)
	raw.WriteByte(0x00) // version
	raw.WriteString("TEXT")
	raw.WriteString("ttxt")
	_ = binary.Write(&raw, binary.BigEndian, uint16(0))
	_ = binary.Write(&raw, binary.BigEndian, uint32(len(dataFork)))
	_ = binary.Write(&raw, binary.BigEndian, uint32(len(rsrcFork)))
	hdrCRC := crc16.ChecksumXMODEM(raw.Bytes())
	_ = binary.Write(&raw, binary.BigEndian, hdrCRC)

	raw.Write(dataFork)
	_ = binary.Write(&raw, binary.BigEndian, crc16.ChecksumXMODEM(dataFork))
	raw.Write(rsrcFork)
	_ = binary.Write(&raw, binary.BigEndian, crc16.ChecksumXMODEM(rsrcFork))

	// Apply BinHex RLE90 encoding (runs of >= 4 identical bytes and literal 0x90).
	src := raw.Bytes()
	var rle bytes.Buffer
	for i := 0; i < len(src); {
		b := src[i]
		run := 1
		for i+run < len(src) && src[i+run] == b && run < 255 {
			run++
		}
		if b == 0x90 {
			rle.Write([]byte{0x90, 0x00})
			i++
			continue
		}
		if run >= 4 {
			rle.WriteByte(b)
			rle.WriteByte(0x90)
			rle.WriteByte(byte(run))
			i += run
		} else {
			rle.WriteByte(b)
			i++
		}
	}

	// 8-to-6 bit encode with 64-char line wrapping.
	var encoded bytes.Buffer
	if withBanner {
		encoded.WriteString("(This file must be converted with BinHex 4.0)\r\n\r\n")
	}
	encoded.WriteByte(':')
	col := 1
	var bitBuf uint32
	bits := 0
	emitChar := func(idx byte) {
		if col == 64 {
			encoded.WriteString("\r\n")
			col = 0
		}
		encoded.WriteByte(binhexAlphabet[idx])
		col++
	}
	for _, b := range rle.Bytes() {
		bitBuf = (bitBuf << 8) | uint32(b)
		bits += 8
		for bits >= 6 {
			bits -= 6
			emitChar(byte((bitBuf >> uint(bits)) & 0x3F))
		}
	}
	if bits > 0 {
		emitChar(byte((bitBuf << uint(6-bits)) & 0x3F))
	}
	encoded.WriteString(":\r\n")
	return encoded.Bytes()
}

func TestBinHex4RoundTripAndCRC(t *testing.T) {
	dataFork := []byte(strings.Repeat("A", 12) + "Hello\x90BinHex!" + strings.Repeat("Z", 8))
	rsrcFork := []byte{0x00, 0x00, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}
	hqx := encodeBinHex4("ReadMe.txt", dataFork, rsrcFork, true)

	f := &Format{}
	pr := f.Probe(bytes.NewReader(hqx), int64(len(hqx)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "BinHex 4.0" {
		t.Fatalf("Probe = %+v, want Exact BinHex 4.0", pr)
	}

	entries, err := f.List(bytes.NewReader(hqx), int64(len(hqx)), format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%+v, %v), want 2 entries", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(hqx), int64(len(hqx)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["ReadMe.txt"], dataFork) {
		t.Fatalf("data fork mismatch: got %q, want %q", sink.Files["ReadMe.txt"], dataFork)
	}
	if !bytes.Equal(sink.Files["ReadMe.txt.rsrc"], rsrcFork) {
		t.Fatalf("resource fork mismatch: got %x, want %x", sink.Files["ReadMe.txt.rsrc"], rsrcFork)
	}

	// Bare ':' payload without banner also probes cleanly via Header CRC-16 + closing ':'.
	bare := encodeBinHex4("Bare.dat", []byte("BINHEX"), nil, false)
	prBare := f.Probe(bytes.NewReader(bare), int64(len(bare)))
	if prBare.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(bare) = %+v, want Exact", prBare)
	}
}
