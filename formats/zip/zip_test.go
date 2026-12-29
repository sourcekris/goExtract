package zip_test

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"testing"

	zipfmt "github.com/sourcekris/goExtract/formats/zip"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	w1, err := zw.CreateHeader(&zip.FileHeader{Name: "hello.txt", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w1.Write([]byte("stored hello"))

	w2, err := zw.CreateHeader(&zip.FileHeader{Name: "sub/nested.txt", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write(bytes.Repeat([]byte("deflated payload "), 50))

	// Symlink entry should be safely skipped.
	lh := &zip.FileHeader{Name: "evil_link"}
	lh.SetMode(0o777 | (1 << 27)) // os.ModeSymlink
	lw, _ := zw.CreateHeader(lh)
	_, _ = lw.Write([]byte("/etc/passwd"))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestZipStandardAndPreambleAndSFX(t *testing.T) {
	f := &zipfmt.Format{}
	raw := buildTestZip(t)

	for _, tc := range []struct {
		name        string
		data        []byte
		wantVariant string
	}{
		{"Standard", raw, "ZIP"},
		{"ZipApp", append([]byte("#!/usr/bin/env python3\n"), raw...), "ZIP (preamble)"},
		{"SFX", append(append([]byte("MZ"), make([]byte, 126)...), raw...), "ZIP SFX"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bytes.NewReader(tc.data)
			sz := int64(len(tc.data))
			pr := f.Probe(r, sz)
			if pr.Confidence != format.ConfidenceExact || pr.Variant != tc.wantVariant {
				t.Fatalf("Probe = %+v, want Exact %q", pr, tc.wantVariant)
			}
			ents, err := f.List(r, sz, format.ExtractOptions{})
			if err != nil || len(ents) != 2 {
				t.Fatalf("List = (%d, %v), want 2", len(ents), err)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract error: %v", err)
			}
			if string(sink.Files["hello.txt"]) != "stored hello" {
				t.Fatalf("hello.txt = %q", string(sink.Files["hello.txt"]))
			}
			if string(sink.Files["sub/nested.txt"]) != string(bytes.Repeat([]byte("deflated payload "), 50)) {
				t.Fatalf("sub/nested.txt mismatch")
			}
			if _, ok := sink.Files["evil_link"]; ok {
				t.Fatalf("symlink entry should have been skipped")
			}
		})
	}
}

func buildSingleRawMethodZip(t *testing.T, name string, method, flags uint16, comp, wantPlain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fh := &zip.FileHeader{
		Name:               name,
		Method:             method,
		Flags:              flags,
		CRC32:              crc32.ChecksumIEEE(wantPlain),
		CompressedSize64:   uint64(len(comp)),
		UncompressedSize64: uint64(len(wantPlain)),
	}
	w, err := zw.CreateRaw(fh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(comp); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestZipLegacyShrinkImplodeAndLZMA(t *testing.T) {
	f := &zipfmt.Format{}

	// 1. Method 1 (Shrink): encode "ABABABAB" in 9-bit LSB LZW (A=65, B=66, 257="AB", 258="BA", 259="ABA" -> A, B, 257, 259, B).
	// Codes: 65, 66, 257, 259, 66 (5 * 9 = 45 bits -> 6 bytes).
	pack9 := func(codes ...uint32) []byte {
		var out []byte
		var bitBuf uint64
		var nbits uint
		for _, c := range codes {
			bitBuf |= uint64(c) << nbits
			nbits += 9
			for nbits >= 8 {
				out = append(out, byte(bitBuf))
				bitBuf >>= 8
				nbits -= 8
			}
		}
		if nbits > 0 {
			out = append(out, byte(bitBuf))
		}
		return out
	}
	shrinkPlain := []byte("ABABABAB")
	// Add control 256+1 (grow to 10 bits) and verify simple 9-bit stream:
	// 65('A'), 66('B') [257="AB"], 257("AB") [258="BA"], 259("ABA") [259="ABA" KwKwK!], 66('B') => "ABABABAB"
	shrinkComp := pack9(65, 66, 257, 259, 66)
	shrinkZip := buildSingleRawMethodZip(t, "shrink.txt", 1, 0, shrinkComp, shrinkPlain)
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(shrinkZip), int64(len(shrinkZip)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract Shrink: %v", err)
	}
	if string(sink.Files["shrink.txt"]) != string(shrinkPlain) {
		t.Fatalf("Shrink = %q, want %q", sink.Files["shrink.txt"], shrinkPlain)
	}

	// 2. Method 6 (Implode, 2-tree 4K, flags=0): uniform 6-bit length & distance SF trees
	// (4 groups of 16 symbols with bitLen=6 -> byte = ((16-1)<<4)|(6-1) = 0xF5 repeated 4 times),
	// followed by 3 raw literals ('H','i','!') each prefixed by flag bit 1.
	var imp bytes.Buffer
	imp.Write([]byte{3, 0xF5, 0xF5, 0xF5, 0xF5}) // length tree (64 syms, all 6 bits)
	imp.Write([]byte{3, 0xF5, 0xF5, 0xF5, 0xF5}) // distance tree (64 syms, all 6 bits)
	impPlain := []byte("Hi!")
	var bitBuf uint64
	var nbits uint
	for _, ch := range impPlain {
		bitBuf |= 1 << nbits // literal flag=1
		nbits++
		bitBuf |= uint64(ch) << nbits
		nbits += 8
		for nbits >= 8 {
			imp.WriteByte(byte(bitBuf))
			bitBuf >>= 8
			nbits -= 8
		}
	}
	if nbits > 0 {
		imp.WriteByte(byte(bitBuf))
	}
	impZip := buildSingleRawMethodZip(t, "implode.txt", 6, 0, imp.Bytes(), impPlain)
	sink = testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(impZip), int64(len(impZip)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract Implode: %v", err)
	}
	if string(sink.Files["implode.txt"]) != string(impPlain) {
		t.Fatalf("Implode = %q, want %q", sink.Files["implode.txt"], impPlain)
	}

	// 3. Method 14 (LZMA): reuse the real GNU lzip LZMA1 stream (lc=3,lp=0,pb=2 -> 0x5D, dict=4096).
	lzipRaw, err := base64.StdEncoding.DecodeString("TFpJUAEMACQZSZhvEBWITIn8mZl1NRlpn17XoLJxIeWkQ5VkbSS/OFW0SfT4iFp3q4noh7FejyzNsY3/+5zQAGG9WoQvAAAAAAAAAFQAAAAAAAAA")
	if err != nil {
		t.Fatal(err)
	}
	lzmaStream := lzipRaw[6 : len(lzipRaw)-20]
	lzmaPlain := []byte("Hello from GNU lzip 1.26!\nSecond line of text.\n")
	var zipLZMA bytes.Buffer
	zipLZMA.Write([]byte{9, 20, 5, 0}) // SDK version 9.20, propSize=5
	zipLZMA.WriteByte(0x5D)
	_ = binary.Write(&zipLZMA, binary.LittleEndian, uint32(4096))
	zipLZMA.Write(lzmaStream)
	lzmaZip := buildSingleRawMethodZip(t, "lzma.txt", 14, 0x02, zipLZMA.Bytes(), lzmaPlain)
	sink = testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(lzmaZip), int64(len(lzmaZip)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract ZIP LZMA: %v", err)
	}
	if string(sink.Files["lzma.txt"]) != string(lzmaPlain) {
		t.Fatalf("ZIP LZMA = %q, want %q", sink.Files["lzma.txt"], lzmaPlain)
	}

	// 4. XMODEM 0x1A-padded ZIP after EOCD.
	paddedZip := append(append([]byte(nil), shrinkZip...), bytes.Repeat([]byte{0x1a}, 97)...)
	if pr := f.Probe(bytes.NewReader(paddedZip), int64(len(paddedZip))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(padded ZIP) = %+v", pr)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(paddedZip), int64(len(paddedZip)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(padded ZIP): %v", err)
	}
	if string(sink.Files["shrink.txt"]) != string(shrinkPlain) {
		t.Fatalf("padded ZIP = %q, want %q", sink.Files["shrink.txt"], shrinkPlain)
	}
}
