package zet

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	zetGoldenB64 = "H4sIAAAAAAAEAPOPuiuUxsMABCkMjCCKwT/qAY/2VAYo+5Fc1TJ+IIuR4WZMUj0Dg2ZIkaACAzNQxAAo+5DHgokByGNmiHIN8Y+6x5ZRAwC8F9IAUQAAAA=="
	zetAllB64    = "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"
)

func TestZETGoldenAndMultiFile(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, zetGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(golden) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "ZET" {
		t.Fatalf("golden '0' = %q, want ZET", string(sink.Files["0"]))
	}

	allData := testutil.DecodeGzipBase64(t, zetAllB64)
	ar := bytes.NewReader(allData)
	if pr := f.Probe(ar, int64(len(allData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(all) = %+v, want Exact", pr)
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
			t.Errorf("file %q sha256 = %s, want %s", name, hex.EncodeToString(h[:4]), want)
		}
	}
}

func TestZETCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, zetGoldenB64)

	// Flip EOF chunk byte -> chunk CRC-16 failure.
	corruptEOF := append([]byte(nil), data...)
	corruptEOF[len(corruptEOF)-1] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corruptEOF), int64(len(corruptEOF)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on corrupted EOF chunk")
	}

	// Flip data payload byte (right before trailing 6-byte EOF chunk) -> file CRC-32 failure.
	corruptData := append([]byte(nil), data...)
	corruptData[len(corruptData)-7] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corruptData), int64(len(corruptData)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC-32 error on corrupted payload")
	}

	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

func TestZETDirectoryChunksAndSolidGroups(t *testing.T) {
	f := &Format{}
	makeChunk := func(typ byte, body []byte) []byte {
		hdr := make([]byte, 6+len(body))
		hdr[0], hdr[1], hdr[2], hdr[3] = 'O', 'Z', typ, byte(len(hdr))
		copy(hdr[6:], body)
		binary.LittleEndian.PutUint16(hdr[4:6], archiveutil.CRC16HoleIEEE(hdr, 4))
		return hdr
	}
	makeFileHdr := func(name string, data []byte, blockCount uint16) []byte {
		body := make([]byte, 22+len(name)+1)
		binary.LittleEndian.PutUint32(body[0:4], uint32(len(data)))
		binary.LittleEndian.PutUint16(body[4:6], blockCount)
		binary.LittleEndian.PutUint32(body[6:10], crc32.ChecksumIEEE(data))
		binary.LittleEndian.PutUint32(body[18:22], uint32(len(data)))
		copy(body[22:], name)
		return makeChunk(zetTypeFile, body)
	}
	makeDataHdr := func(n int) []byte {
		body := make([]byte, 6)
		body[0] = zetMethodStore
		binary.LittleEndian.PutUint16(body[2:4], uint16(n))
		binary.LittleEndian.PutUint16(body[4:6], uint16(n))
		return makeChunk(zetTypeData, body)
	}
	makeDirChunk := func(dir string) []byte {
		body := make([]byte, 4+len(dir)+2)
		copy(body[4:], dir)
		return makeChunk(zetTypeVolume, body)
	}

	var arc bytes.Buffer
	// Archive header
	ahBody := make([]byte, 12)
	binary.LittleEndian.PutUint16(ahBody[4:6], 100)
	arc.Write(makeChunk(zetTypeArchive, ahBody))
	// Dir "SUBA\" + solid group with 2 files
	p1 := []byte("alpha in suba")
	p2 := []byte("same in suba")
	arc.Write(makeDirChunk(`SUBA\`))
	arc.Write(makeChunk(zetTypeSolid, []byte{2, 0}))
	arc.Write(makeDataHdr(len(p1) + len(p2)))
	arc.Write(p1)
	arc.Write(p2)
	arc.Write(makeFileHdr("ALPHA.TXT", p1, 0))
	arc.Write(makeFileHdr("SAME.TXT", p2, 0))
	// Dir "SUBB\DEEP\" + non-solid file
	p3 := []byte("same in deep")
	arc.Write(makeDirChunk(`SUBB\DEEP\`))
	arc.Write(makeFileHdr("SAME.TXT", p3, 1))
	arc.Write(makeDataHdr(len(p3)))
	arc.Write(p3)
	// EOF
	arc.Write(makeChunk(zetTypeEOF, nil))

	data := arc.Bytes()
	r := bytes.NewReader(data)
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if string(sink.Files["SUBA/ALPHA.TXT"]) != string(p1) {
		t.Fatalf("SUBA/ALPHA.TXT = %q", sink.Files["SUBA/ALPHA.TXT"])
	}
	if string(sink.Files["SUBA/SAME.TXT"]) != string(p2) {
		t.Fatalf("SUBA/SAME.TXT = %q", sink.Files["SUBA/SAME.TXT"])
	}
	if string(sink.Files["SUBB/DEEP/SAME.TXT"]) != string(p3) {
		t.Fatalf("SUBB/DEEP/SAME.TXT = %q", sink.Files["SUBB/DEEP/SAME.TXT"])
	}
}
