package pft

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
	pftGoldenB64 = "H4sIAO8+2GEC/2MIYBD5y/SXiZGL0YCNgYFBI+QP0/Fjt1QZREC8AEdnb9cgOQYA65kXZiYAAAA="
	pftAllB64    = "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"
)

func TestPFTGoldenAndMultiFile(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, pftGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "PACKER 2.0" {
		t.Fatalf("Probe(golden) = %+v, want Exact PACKER 2.0", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "PACKER" {
		t.Fatalf("golden '0' = %q, want PACKER", string(sink.Files["0"]))
	}

	allData := testutil.DecodeGzipBase64(t, pftAllB64)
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

func TestPFTCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, pftGoldenB64)

	// Corrupt stored CRC-32 in member header.
	corruptCRC := append([]byte(nil), data...)
	corruptCRC[24] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corruptCRC), int64(len(corruptCRC)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on corrupted CRC")
	}

	// Corrupt magic.
	badMagic := append([]byte(nil), data...)
	badMagic[0] = 'X'
	if pr := f.Probe(bytes.NewReader(badMagic), int64(len(badMagic))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone for bad magic, got %+v", pr)
	}

	// Truncation prefixes must never panic.
	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

func TestPFTSubdirectoryRecords(t *testing.T) {
	f := &Format{}
	writeFile := func(buf *bytes.Buffer, name string, payload []byte) {
		buf.WriteByte(pftTagFile)
		buf.WriteByte(byte(len(name)))
		buf.WriteString(name)
		var meta [18]byte
		binary.LittleEndian.PutUint32(meta[0:4], uint32(len(payload)))
		binary.LittleEndian.PutUint32(meta[8:12], crc32.ChecksumIEEE(payload))
		meta[12] = pftMethodStore
		meta[13] = pftTagData
		binary.LittleEndian.PutUint32(meta[14:18], uint32(len(payload)))
		buf.Write(meta[:])
		buf.Write(payload)
		buf.WriteByte(pftTagEndMember)
	}

	var arc bytes.Buffer
	arc.Write([]byte{0x00, 'P', 0x00, 0x14, 0x43, 0x53, 0x43, 0x53, 0x01})
	writeFile(&arc, "ROOT.TXT", []byte("root"))
	arc.WriteByte(pftTagDir)
	arc.WriteByte(byte(len(`SUBA\`)))
	arc.WriteString(`SUBA\`)
	writeFile(&arc, "SAME.TXT", []byte("in suba"))
	arc.WriteByte(pftTagDir)
	arc.WriteByte(byte(len(`SUBB\DEEP\`)))
	arc.WriteString(`SUBB\DEEP\`)
	writeFile(&arc, "SAME.TXT", []byte("in deep"))
	arc.WriteByte(pftTagEOF)

	data := arc.Bytes()
	r := bytes.NewReader(data)
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	dirs := map[string]bool{}
	for _, e := range sink.Order {
		if e.IsDir {
			dirs[e.Name] = true
		}
	}
	if !dirs["SUBA"] || !dirs["SUBB/DEEP"] {
		t.Fatalf("missing dirs in %v", dirs)
	}
	if string(sink.Files["ROOT.TXT"]) != "root" ||
		string(sink.Files["SUBA/SAME.TXT"]) != "in suba" ||
		string(sink.Files["SUBB/DEEP/SAME.TXT"]) != "in deep" {
		t.Fatalf("unexpected files: %v", sink.Files)
	}
}

func TestPFTV3Header(t *testing.T) {
	f := &Format{}
	payload := []byte("Hello, World!\n")
	var arc bytes.Buffer
	arc.Write([]byte{0x00, 'P', 0x00, 0x1E, 0x4A, 0x95, 0x4A, 0x95, 0x01})
	arc.WriteByte(pftTagFile)
	arc.WriteByte(byte(len("DEXVERT.TXT")))
	arc.WriteString("DEXVERT.TXT")
	var meta [18]byte
	binary.LittleEndian.PutUint32(meta[0:4], uint32(len(payload)))
	binary.LittleEndian.PutUint32(meta[8:12], crc32.ChecksumIEEE(payload))
	meta[12] = pftMethodStore
	meta[13] = pftTagData
	binary.LittleEndian.PutUint32(meta[14:18], uint32(len(payload)))
	arc.Write(meta[:])
	arc.Write(payload)
	arc.WriteByte(pftTagEndMember)
	arc.WriteByte(pftTagEOF)

	data := arc.Bytes()
	if pr := f.Probe(bytes.NewReader(data), int64(len(data))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(v3) = %+v", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(v3) error: %v", err)
	}
	if !bytes.Equal(sink.Files["DEXVERT.TXT"], payload) {
		t.Fatalf("v3 payload = %q, want %q", sink.Files["DEXVERT.TXT"], payload)
	}
}
