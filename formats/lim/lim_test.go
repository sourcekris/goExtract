package lim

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
	limGoldenB64 = "H4sIAAAAAAAEAPPxleJgEBJgaLjIysCg/FGagYGBa7JaiAIDA5APxhe0DnUYMPh4+nqGCP8ACgAAPkf+4DIAAAA="
	limAllB64    = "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"
)

func TestLIMGoldenAndMultiFile(t *testing.T) {
	f := &Format{}

	// 1. Golden fixture.
	gData := testutil.DecodeGzipBase64(t, limGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(golden) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "LIMIT" {
		t.Fatalf("golden '0' = %q, want LIMIT", string(sink.Files["0"]))
	}

	// 2. Multi-file archive (Store + LZH + 0-byte).
	allData := testutil.DecodeGzipBase64(t, limAllB64)
	ar := bytes.NewReader(allData)
	if pr := f.Probe(ar, int64(len(allData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "LIMIT v1.2" {
		t.Fatalf("Probe(all) = %+v, want Exact LIMIT v1.2", pr)
	}
	entries, err := f.List(ar, int64(len(allData)), format.ExtractOptions{})
	if err != nil || len(entries) != 6 {
		t.Fatalf("List(all) = (%d entries, %v), want 6", len(entries), err)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(ar, int64(len(allData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(all) error: %v", err)
	}
	wantSHA := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"BIG.TXT":   "def68033",
		"EMPTY.BIN": "e3b0c442",
		"HELLO.TXT": "abfb20ce",
		"RAND.BIN":  "3b6b6de4",
		"TINY.TXT":  "ade09975",
	}
	for name, want := range wantSHA {
		got, ok := sink.Files[name]
		if !ok {
			t.Fatalf("missing extracted file %q", name)
		}
		h := sha256.Sum256(got)
		if hex.EncodeToString(h[:4]) != want {
			t.Errorf("file %q sha256 prefix = %s, want %s", name, hex.EncodeToString(h[:4]), want)
		}
	}
}

func TestLIMCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, limGoldenB64)

	// Corrupt payload byte (right before trailing 5-byte EOF marker) -> CRC-32 mismatch.
	corrupt := append([]byte(nil), data...)
	corrupt[len(corrupt)-6] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on corrupted payload")
	}

	// Prefix truncation must never panic.
	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

func TestLIMFileRecordDirectoryAttr(t *testing.T) {
	f := &Format{}
	var arc bytes.Buffer
	// 8-byte archive header: "LM\x1a" + hdrLen(8) + ver(0x12) + 2 reserved
	arc.Write([]byte{'L', 'M', 0x1A, 8, 0, 0x12, 0, 0})

	// 1. limSigFile record for directory "SUBA" with DOS dir attr 0x0010 (like LIMIT a -r -s)
	dirFileRec := make([]byte, 25+len("SUBA")+1)
	binary.LittleEndian.PutUint16(dirFileRec[0:2], limSigFile)
	binary.LittleEndian.PutUint16(dirFileRec[2:4], uint16(len(dirFileRec)))
	binary.LittleEndian.PutUint16(dirFileRec[10:12], 0x0010) // DOS directory attr
	copy(dirFileRec[25:], "SUBA")
	arc.Write(dirFileRec)

	// 2. limSigDir record switching into "SUBA"
	dirRec := make([]byte, 4+len("SUBA")+1)
	binary.LittleEndian.PutUint16(dirRec[0:2], limSigDir)
	binary.LittleEndian.PutUint16(dirRec[2:4], uint16(len(dirRec)))
	copy(dirRec[4:], "SUBA")
	arc.Write(dirRec)

	// 3. limSigFile stored file "ALPHA.TXT" inside SUBA
	payload := []byte("limit nested payload")
	fileRec := make([]byte, 25+len("ALPHA.TXT")+1)
	binary.LittleEndian.PutUint16(fileRec[0:2], limSigFile)
	binary.LittleEndian.PutUint16(fileRec[2:4], uint16(len(fileRec)))
	binary.LittleEndian.PutUint16(fileRec[10:12], 0x0020)
	fileRec[12] = limMethodStore
	binary.LittleEndian.PutUint32(fileRec[13:17], uint32(len(payload)))
	binary.LittleEndian.PutUint32(fileRec[17:21], uint32(len(payload)))
	binary.LittleEndian.PutUint32(fileRec[21:25], crc32.ChecksumIEEE(payload))
	copy(fileRec[25:], "ALPHA.TXT")
	arc.Write(fileRec)
	arc.Write(payload)

	// 4. EOF record
	arc.Write([]byte{byte(limSigEOF & 0xFF), byte(limSigEOF >> 8), 5, 0, 0})

	data := arc.Bytes()
	r := bytes.NewReader(data)
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	dirSeen := false
	for _, e := range sink.Order {
		if e.Name == "SUBA" {
			if !e.IsDir {
				t.Fatalf("SUBA must not be extracted as a regular file")
			}
			dirSeen = true
		}
	}
	if !dirSeen {
		t.Fatalf("missing directory SUBA")
	}
	if string(sink.Files["SUBA/ALPHA.TXT"]) != string(payload) {
		t.Fatalf("SUBA/ALPHA.TXT = %q, want %q", sink.Files["SUBA/ALPHA.TXT"], payload)
	}
}
