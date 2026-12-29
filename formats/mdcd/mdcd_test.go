package mdcd

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildMDCDStore(t *testing.T, baseName, pathStr string, payload []byte) []byte {
	t.Helper()
	hdrLen := 55 + len(pathStr)
	hdr := make([]byte, hdrLen)
	copy(hdr[0:4], magic)
	hdr[4] = 1
	hdr[5] = 1
	binary.LittleEndian.PutUint16(hdr[6:8], uint16(hdrLen))
	hdr[24] = 0 // Store
	binary.LittleEndian.PutUint32(hdr[25:29], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[29:33], uint32(len(payload)))
	binary.LittleEndian.PutUint16(hdr[39:41], crc16.ChecksumXMODEM(payload))
	hdr[41] = byte(len(baseName))
	copy(hdr[42:42+len(baseName)], baseName)
	hdr[54] = byte(len(pathStr))
	copy(hdr[55:55+len(pathStr)], pathStr)
	return append(hdr, payload...)
}

func TestMDCDSubdirectoryPaths(t *testing.T) {
	f := &Format{}
	var arc bytes.Buffer
	arc.Write(buildMDCDStore(t, "ALPHA.TXT", `E:\WORK\SUBA\`, []byte("alpha in suba")))
	arc.Write(buildMDCDStore(t, "BETA.TXT", `SUBB\DEEP\`, []byte("beta in deep")))
	data := arc.Bytes()

	r := bytes.NewReader(data)
	if pr := f.Probe(r, int64(len(data))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if string(sink.Files["WORK/SUBA/ALPHA.TXT"]) != "alpha in suba" {
		t.Fatalf("got WORK/SUBA/ALPHA.TXT = %q", sink.Files["WORK/SUBA/ALPHA.TXT"])
	}
	if string(sink.Files["SUBB/DEEP/BETA.TXT"]) != "beta in deep" {
		t.Fatalf("got SUBB/DEEP/BETA.TXT = %q", sink.Files["SUBB/DEEP/BETA.TXT"])
	}
}

func buildMDCDBigEndian(t *testing.T, name string, method byte, payload, compressed []byte, withCRC bool) []byte {
	t.Helper()
	const hdrLen = 122
	hdr := make([]byte, hdrLen)
	copy(hdr[0:4], magic)
	hdr[4] = 10     // v1.0
	hdr[5] = method // 0=Store, 1=LZD
	hdr[6] = 1      // hdrType
	hdr[7] = 0
	binary.BigEndian.PutUint16(hdr[8:10], hdrLen)
	binary.BigEndian.PutUint32(hdr[24:28], uint32(len(payload)))
	binary.BigEndian.PutUint32(hdr[28:32], uint32(len(compressed)))
	if withCRC {
		binary.BigEndian.PutUint16(hdr[38:40], crc16.ChecksumXMODEM(payload))
	}
	hdr[40] = byte(len(name))
	copy(hdr[41:41+len(name)], name)
	return append(hdr, compressed...)
}

func encodeSimpleLZD9(data []byte) []byte {
	// Emit 9-bit LSB-first literal codes (plus 257 EOF) — valid LZD stream.
	var out []byte
	var bitbuf uint32
	var bitcnt uint
	put9 := func(code uint32) {
		bitbuf |= code << bitcnt
		bitcnt += 9
		for bitcnt >= 8 {
			out = append(out, byte(bitbuf))
			bitbuf >>= 8
			bitcnt -= 8
		}
	}
	for _, b := range data {
		put9(uint32(b))
	}
	put9(257) // EOF
	if bitcnt > 0 {
		out = append(out, byte(bitbuf))
	}
	return out
}

func TestMDCDBigEndianCRS(t *testing.T) {
	f := &Format{}
	rawStore := []byte("stored course tile data")
	rawLZD := []byte("hello big-endian MDCD LZD")
	compLZD := encodeSimpleLZD9(rawLZD)

	var arc bytes.Buffer
	arc.Write(buildMDCDBigEndian(t, "TILE.BLK", 0, rawStore, rawStore, false))
	arc.Write(buildMDCDBigEndian(t, "COURSE.DAT", 1, rawLZD, compLZD, true))
	data := arc.Bytes()

	r := bytes.NewReader(data)
	if pr := f.Probe(r, int64(len(data))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(BE) = %+v, want Exact", pr)
	}
	entries, err := f.List(r, int64(len(data)), format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List(BE) = (%d, %v), want 2 entries", len(entries), err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(BE) error: %v", err)
	}
	if !bytes.Equal(sink.Files["TILE.BLK"], rawStore) {
		t.Fatalf("TILE.BLK = %q, want %q", sink.Files["TILE.BLK"], rawStore)
	}
	if !bytes.Equal(sink.Files["COURSE.DAT"], rawLZD) {
		t.Fatalf("COURSE.DAT = %q, want %q", sink.Files["COURSE.DAT"], rawLZD)
	}
}
