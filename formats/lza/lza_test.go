package lza

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	lzaGoldenB64 = "H4sIAHgf1GEC/+Nh4XXOSPOJijdiZWNhgANGIGaGYhDb+/6GAgY0wMLCysj0cd3//zCBOf/////3/f9/nn///z/48/9/zR+IHM9/PgElNxczMSe+hnYGDMBoAGPBbJyySiVEAUjnZfodZwRZz2TiE+VIA/sBjQBDoP4AAAA="
	lzaAllB64    = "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"
	lzaM4B64     = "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"
)

func TestLZAGoldenLZSSAndChiefLZ(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, lzaGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "ChiefLZA v2" {
		t.Fatalf("Probe(golden) = %+v, want Exact ChiefLZA v2", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "LZA" {
		t.Fatalf("golden '0' = %q, want LZA", string(sink.Files["0"]))
	}

	wantSHA := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"BIG.TXT":   "def68033",
		"EMPTY.BIN": "e3b0c442",
		"HELLO.TXT": "abfb20ce",
		"RAND.BIN":  "3b6b6de4",
		"TINY.TXT":  "ade09975",
	}

	for _, tc := range []struct {
		name string
		b64  string
	}{
		{"v2_LZSS", lzaAllB64},
		{"v2_ChiefLZ", lzaM4B64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(data)
			entries, err := f.List(r, int64(len(data)), format.ExtractOptions{})
			if err != nil || len(entries) != 6 {
				t.Fatalf("List = (%d entries, %v), want 6", len(entries), err)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract error: %v", err)
			}
			for name, want := range wantSHA {
				got, ok := sink.Files[name]
				if !ok {
					t.Fatalf("missing extracted file %q", name)
				}
				h := sha256.Sum256(got)
				if hex.EncodeToString(h[:4]) != want {
					t.Errorf("file %q sha256 = %s, want %s", name, hex.EncodeToString(h[:4]), want)
				}
			}
		})
	}
}

func TestLZAV1SyntheticStore(t *testing.T) {
	f := &Format{}
	payload := []byte("ChiefLZA v1 stored member")
	hdr := make([]byte, lzaV1DataOffset)
	copy(hdr[:11], lzaV1Magic[:])
	binary.LittleEndian.PutUint16(hdr[0x13:0x15], 1)

	entry := make([]byte, lzaV1EntrySize)
	entry[0x0E] = 0 // Store
	binary.LittleEndian.PutUint32(entry[0x0F:0x13], uint32(len(payload)))
	binary.LittleEndian.PutUint32(entry[0x13:0x17], uint32(len(payload)))
	name := "V1.TXT"
	entry[0x1B] = byte(len(name))
	copy(entry[0x1C:], name)

	data := append(hdr, entry...)
	data = append(data, payload...)
	r := bytes.NewReader(data)
	if pr := f.Probe(r, int64(len(data))); pr.Confidence != format.ConfidenceExact || pr.Variant != "ChiefLZA v1" {
		t.Fatalf("Probe(v1) = %+v, want Exact ChiefLZA v1", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(v1) error: %v", err)
	}
	if !bytes.Equal(sink.Files[name], payload) {
		t.Fatalf("v1 extracted = %q, want %q", sink.Files[name], payload)
	}
}

func TestLZACorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, lzaM4B64)

	// Corrupt stored CRC-32 of first v2 entry (dir offset 0x7E + 0x1F).
	corruptCRC := append([]byte(nil), data...)
	corruptCRC[lzaV2DirOffset+0x1F] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corruptCRC), int64(len(corruptCRC)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC-32 error on corrupted entry")
	}

	gData := testutil.DecodeGzipBase64(t, lzaGoldenB64)
	for n := 0; n < len(gData); n++ {
		r := bytes.NewReader(gData[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

func TestLZAV2NestedDirectories(t *testing.T) {
	f := &Format{}
	// Build a minimal ChiefLZA v2 archive with directory "SUBA" (e[0]=1, id=1, parent=0)
	// and stored file "ALPHA.TXT" (e[0]=0, parent=1) inside SUBA.
	encodeName := func(s string) []byte {
		b := make([]byte, len(s))
		for i := 0; i < len(s); i++ {
			b[i] = s[i] + byte(i+4)
		}
		return b
	}
	payload := []byte("nested lza file")
	dirName := encodeName("SUBA")
	fileName := encodeName("ALPHA.TXT")
	nameBytes := append(dirName, fileName...)

	hdr := make([]byte, lzaV2DirOffset)
	copy(hdr[:13], lzaV2Magic[:])
	binary.LittleEndian.PutUint32(hdr[0x17:0x1B], 2)
	binary.LittleEndian.PutUint32(hdr[0x23:0x27], uint32(len(nameBytes)))

	dirEnt := make([]byte, lzaV2EntrySize)
	dirEnt[0] = 1
	binary.LittleEndian.PutUint16(dirEnt[0x01:0x03], 1)
	dirEnt[0x23] = byte(len(dirName))
	dirEnt[0x28] = 1

	fileEnt := make([]byte, lzaV2EntrySize)
	fileEnt[0] = 0
	binary.LittleEndian.PutUint16(fileEnt[0x01:0x03], 1) // parent = entry 1 ("SUBA")
	binary.LittleEndian.PutUint32(fileEnt[0x0F:0x13], uint32(len(payload)))
	binary.LittleEndian.PutUint32(fileEnt[0x13:0x17], uint32(len(payload)))
	binary.LittleEndian.PutUint32(fileEnt[0x1F:0x23], crc32.ChecksumIEEE(payload))
	fileEnt[0x23] = byte(len(fileName))
	fileEnt[0x28] = lzaMethodStore

	var buf bytes.Buffer
	buf.Write(hdr)
	buf.Write(dirEnt)
	buf.Write(fileEnt)
	buf.Write(nameBytes)
	buf.Write(payload)
	data := buf.Bytes()

	r := bytes.NewReader(data)
	entries, err := f.List(r, int64(len(data)), format.ExtractOptions{})
	if err != nil || len(entries) != 2 || !entries[0].IsDir || entries[0].Name != "SUBA" || entries[1].IsDir || entries[1].Name != "SUBA/ALPHA.TXT" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	hasDir := false
	for _, e := range sink.Order {
		if e.IsDir && e.Name == "SUBA" {
			hasDir = true
		}
	}
	if !hasDir {
		t.Fatalf("missing directory entry SUBA in sink.Order=%+v", sink.Order)
	}
	if string(sink.Files["SUBA/ALPHA.TXT"]) != string(payload) {
		t.Fatalf("SUBA/ALPHA.TXT = %q, want %q", sink.Files["SUBA/ALPHA.TXT"], payload)
	}
}
