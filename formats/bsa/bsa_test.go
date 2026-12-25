package bsa_test

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"github.com/sourcekris/goExtract/formats/bsa"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

type testBSNMember struct {
	name     string
	eflags   uint16
	origSize uint32
	data     []byte
	crc      uint32
	useInv   bool // store bitwise complement of L-block CRC-32
}

func buildTestBSN(gflags uint16, comment string, members []testBSNMember) []byte {
	var buf bytes.Buffer
	buf.WriteString("\xffBSG")
	var gfb [2]byte
	binary.BigEndian.PutUint16(gfb[:], gflags)
	buf.Write(gfb[:])
	if gflags&0x0100 != 0 {
		buf.WriteString(comment)
		buf.WriteByte(0)
	}
	for _, m := range members {
		var blk bytes.Buffer
		var u16 [2]byte
		var u32 [4]byte

		binary.BigEndian.PutUint16(u16[:], m.eflags)
		blk.Write(u16[:])
		blk.Write([]byte{0, 0}) // format byte
		binary.BigEndian.PutUint32(u32[:], 0x21210000)
		blk.Write(u32[:])
		blk.WriteString(m.name)
		blk.WriteByte(0)

		binary.BigEndian.PutUint32(u32[:], m.origSize)
		blk.Write(u32[:])
		binary.BigEndian.PutUint32(u32[:], uint32(len(m.data)))
		blk.Write(u32[:])
		binary.BigEndian.PutUint32(u32[:], m.crc)
		blk.Write(u32[:])

		blkBytes := blk.Bytes()
		buf.WriteString("\xffBSA")
		binary.BigEndian.PutUint16(u16[:], uint16(len(blkBytes)))
		buf.Write(u16[:])
		buf.Write(blkBytes)

		c := crc32.ChecksumIEEE(blkBytes)
		if m.useInv {
			c = ^c
		}
		binary.BigEndian.PutUint32(u32[:], c)
		buf.Write(u32[:])
		buf.Write(m.data)
	}
	return buf.Bytes()
}

func buildTestBSA(entries []struct {
	name     string
	method   byte
	origSize uint32
	sum16    uint16
	data     []byte
}, loneZeroTrailer bool) []byte {
	var buf bytes.Buffer
	for _, e := range entries {
		hlen := byte(22 + len(e.name))
		buf.WriteByte(hlen)
		buf.WriteByte(0x00)
		buf.WriteByte(0xae)
		buf.WriteByte(e.method)
		var u32 [4]byte
		binary.LittleEndian.PutUint32(u32[:], uint32(len(e.data)))
		buf.Write(u32[:])
		binary.LittleEndian.PutUint32(u32[:], e.origSize)
		buf.Write(u32[:])
		binary.LittleEndian.PutUint32(u32[:], 0x21210000)
		buf.Write(u32[:])
		var u16 [2]byte
		binary.LittleEndian.PutUint16(u16[:], e.sum16)
		buf.Write(u16[:])
		buf.Write([]byte{0, 0, 0, 0})
		buf.WriteByte(byte(len(e.name)))
		buf.WriteString(e.name)
		buf.WriteByte(0)
		buf.Write(e.data)
	}
	if loneZeroTrailer {
		buf.WriteByte(0)
	} else {
		buf.Write([]byte{0, 0})
	}
	return buf.Bytes()
}

func TestBSNStoreAndDirectoryAndComment(t *testing.T) {
	payload := []byte("hello from PhysTechSoft BSN archive!")
	// Build a minimal Method 7 constant-tree stream producing 8 'A' bytes:
	// n=8 (16b) | meta const=0 (5b=0, 5b=0) | lit const='A' (9b=0, 9b=65) | dist const=0 (5b=0, 5b=0)
	// Bits (MSB-first):
	// 00000000 00001000 (16b: n=8)
	// 00000 00000 (10b: meta const 0)
	// 000000000 001000001 (18b: lit const 65)
	// 00000 00000 (10b: dist const 0)
	// Total 54 bits -> 7 bytes:
	// [0..15]:  00000000 00001000 -> 0x00, 0x08
	// [16..23]: 00000000 -> 0x00
	// [24..31]: 00000000 -> 0x00
	// [32..39]: 00000100 -> 0x04
	// [40..47]: 00010000 -> 0x10
	// [48..55]: 00000000 -> 0x00
	// Wait: let's count carefully:
	// 0..15  (16b): 0x0008
	// 16..25 (10b): 0
	// 26..34 (9b):  0 (lit cnt=0)
	// 35..43 (9b):  001000001 (65 = 0x41) -> bit 37 = 1, bit 43 = 1
	//   byte 4 (bits 32..39): bit 37 is offset 5 from MSB -> 1<<(7-5) = 0x04
	//   byte 5 (bits 40..47): bit 43 is offset 3 from MSB -> 1<<(7-3) = 0x10
	// 44..53 (10b): 0
	m7Stream := []byte{0x00, 0x08, 0x00, 0x00, 0x04, 0x10, 0x00}
	m7Expected := bytes.Repeat([]byte{'A'}, 8)

	arc := buildTestBSN(0x0100, "PTS Archive Comment", []testBSNMember{
		{
			name:     "sub",
			eflags:   0x0a00,
			origSize: 0,
			data:     nil,
			crc:      0,
		},
		{
			name:     "sub/hello.txt",
			eflags:   0x0000,
			origSize: uint32(len(payload)),
			data:     payload,
			crc:      crc32.ChecksumIEEE(payload),
			useInv:   true, // verify complemented L-block CRC acceptance
		},
		{
			name:     "sub/const_m7.bin",
			eflags:   0x0000,
			origSize: uint32(len(m7Expected)),
			data:     m7Stream,
			crc:      crc32.ChecksumIEEE(m7Expected),
		},
	})

	f := &bsa.Format{}
	r := bytes.NewReader(arc)
	pr := f.Probe(r, int64(len(arc)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "BSN" {
		t.Fatalf("Probe(BSN) = %+v, want Exact variant BSN", pr)
	}

	entries, err := f.List(r, int64(len(arc)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List(BSN) error: %v", err)
	}
	if len(entries) != 3 || !entries[0].IsDir || entries[1].Method != "Store" || entries[2].Method != "LZ77-M7" {
		t.Fatalf("unexpected List entries: %+v", entries)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(BSN) error: %v", err)
	}
	if !bytes.Equal(sink.Files["sub/hello.txt"], payload) {
		t.Fatalf("sub/hello.txt = %q, want %q", sink.Files["sub/hello.txt"], payload)
	}
	if !bytes.Equal(sink.Files["sub/const_m7.bin"], m7Expected) {
		t.Fatalf("sub/const_m7.bin = %q, want %q", sink.Files["sub/const_m7.bin"], m7Expected)
	}
}

func TestBSALoneZeroTrailerAndChecksumRejection(t *testing.T) {
	payload := []byte("legacy BSA16 stored file")
	arc := buildTestBSA([]struct {
		name     string
		method   byte
		origSize uint32
		sum16    uint16
		data     []byte
	}{
		{
			name:     `DIR\TEST.TXT`,
			method:   0,
			origSize: uint32(len(payload)),
			sum16:    crc16.Sum16(payload),
			data:     payload,
		},
	}, true)

	f := &bsa.Format{}
	r := bytes.NewReader(arc)
	pr := f.Probe(r, int64(len(arc)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "BSA" {
		t.Fatalf("Probe(BSA) = %+v, want Exact variant BSA", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(BSA) error: %v", err)
	}
	if !bytes.Equal(sink.Files["DIR/TEST.TXT"], payload) {
		t.Fatalf("DIR/TEST.TXT = %q, want %q", sink.Files["DIR/TEST.TXT"], payload)
	}

	// Corrupt checksum byte and ensure Extract rejects it.
	bad := append([]byte(nil), arc...)
	bad[16] ^= 0xff
	if err := f.Extract(bytes.NewReader(bad), int64(len(bad)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected checksum mismatch error on corrupted BSA archive")
	}
}
