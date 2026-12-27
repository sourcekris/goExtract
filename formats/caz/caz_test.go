package caz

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
	cazGoldenB64 = "H4sIAIUd1GEC/3N2jPIMYFFQULAwNTRTMFQwYTCxZGAwYDE2NjIwUzBSMFcwNDMxNLI0NDS2xME0VzBgcAYZExEAAIXLYrROAAAA"
	cazAAAB64    = "H4sIAAAAAAAA/3J2jPIMYFFQULAwNTRTMFQwYTC1YPjv6OioFxIRwmJsbGRgpmCgYGRgoGBobmlhZGJmbmQMYRqYmplZIIsamSkYMMjP7XFk4pLx2LDgYDOHsFbMiQ0LD7cLKHv5cAACAAD//6eeUfdqAAAA"
	cazRandB64   = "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"
)

func TestCAZGoldenCompressAndStore(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, cazGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "CAZIPXP" {
		t.Fatalf("Probe(golden) = %+v, want Exact CAZIPXP", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "CAZIPXP" {
		t.Fatalf("golden '0' = %q, want CAZIPXP", string(sink.Files["0"]))
	}

	// Compressed CAZIPXP.
	aaaData := testutil.DecodeGzipBase64(t, cazAAAB64)
	ar := bytes.NewReader(aaaData)
	entries, err := f.List(ar, int64(len(aaaData)), format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "AAA.TXT" || entries[0].Method != "Compress" {
		t.Fatalf("List(AAA) = (%+v, %v)", entries, err)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(ar, int64(len(aaaData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(AAA) error: %v", err)
	}
	h := sha256.Sum256(sink.Files["AAA.TXT"])
	if hex.EncodeToString(h[:4]) != "70d3bf8b" {
		t.Fatalf("AAA.TXT sha256 = %s, want 70d3bf8b", hex.EncodeToString(h[:4]))
	}

	// Stored CAZIPXP.
	randData := testutil.DecodeGzipBase64(t, cazRandB64)
	rr := bytes.NewReader(randData)
	entries, err = f.List(rr, int64(len(randData)), format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "RAND.BIN" || entries[0].Method != "Store" {
		t.Fatalf("List(RAND) = (%+v, %v)", entries, err)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(rr, int64(len(randData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(RAND) error: %v", err)
	}
	h = sha256.Sum256(sink.Files["RAND.BIN"])
	if hex.EncodeToString(h[:4]) != "3b6b6de4" {
		t.Fatalf("RAND.BIN sha256 = %s, want 3b6b6de4", hex.EncodeToString(h[:4]))
	}
}

func TestCAZClassicSynthetic(t *testing.T) {
	f := &Format{}
	// Real 9-byte PKWARE DCL Implode stream decoding to "ZAR".
	dclPayload := []byte{0x01, 0x06, 0x20, 0x22, 0xe6, 0x04, 0xfc, 0x03, 0x81}
	want := []byte("ZAR")

	// CAZIP 3.3 (20-byte header + IEEE CRC-32).
	hdr33 := make([]byte, cazClassicFullHdr)
	copy(hdr33[0:8], cazClassicMagic[:])
	hdr33[8], hdr33[9] = '3', '3'
	binary.LittleEndian.PutUint16(hdr33[10:12], 1)
	binary.LittleEndian.PutUint16(hdr33[12:14], 1)
	binary.LittleEndian.PutUint32(hdr33[14:18], crc32.ChecksumIEEE(want))
	data33 := append(hdr33, dclPayload...)

	r33 := bytes.NewReader(data33)
	pr := f.Probe(r33, int64(len(data33)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "CAZIP 3.3" {
		t.Fatalf("Probe(classic 3.3) = %+v, want Exact CAZIP 3.3", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r33, int64(len(data33)), sink, format.ExtractOptions{OriginalName: "hello.txt.caz"}); err != nil {
		t.Fatalf("Extract(classic 3.3) error: %v", err)
	}
	if !bytes.Equal(sink.Files["hello.txt"], want) {
		t.Fatalf("classic 3.3 payload = %q, want %q", sink.Files["hello.txt"], want)
	}

	// Corrupt classic 3.3 CRC-32 must fail.
	bad33 := append([]byte(nil), data33...)
	bad33[14] ^= 0xFF
	if err := f.Extract(bytes.NewReader(bad33), int64(len(bad33)), testutil.NewMemorySink(), format.ExtractOptions{OriginalName: "hello.txt.caz"}); err == nil {
		t.Fatalf("expected CRC-32 error on corrupted classic 3.3 archive")
	}

	// CAZIP 1.0 (short 10-byte header, no CRC).
	hdr10 := make([]byte, cazClassicShortHdr)
	copy(hdr10[0:8], cazClassicMagic[:])
	hdr10[8], hdr10[9] = '1', '0'
	data10 := append(hdr10, dclPayload...)
	r10 := bytes.NewReader(data10)
	pr = f.Probe(r10, int64(len(data10)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "CAZIP 1.0" {
		t.Fatalf("Probe(classic 1.0) = %+v, want Exact CAZIP 1.0", pr)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(r10, int64(len(data10)), sink, format.ExtractOptions{OriginalName: "sample.tx_"}); err != nil {
		t.Fatalf("Extract(classic 1.0) error: %v", err)
	}
	if !bytes.Equal(sink.Files["sample.tx"], want) {
		t.Fatalf("classic 1.0 payload = %q, want %q", sink.Files["sample.tx"], want)
	}
}

func TestCAZCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, cazAAAB64)

	badMagic := append([]byte(nil), data...)
	badMagic[0] = 'X'
	if pr := f.Probe(bytes.NewReader(badMagic), int64(len(badMagic))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone for bad magic, got %+v", pr)
	}

	// Corrupt DCL stream inside compressed chunk.
	corrupt := append([]byte(nil), data...)
	corrupt[len(corrupt)-3] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on corrupted DCL payload")
	}

	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

func TestCAZIPXPRawChunkFlags(t *testing.T) {
	f := &Format{}
	// Start from cazAAAB64 (a real 1-chunk compressed CAZIPXP archive) and append
	// two fixed 10-byte CAZIPXP raw-chunk records: flag=3 (raw, more follows) and flag=2 (raw, last).
	base := testutil.DecodeGzipBase64(t, cazAAAB64)
	sinkBase := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(base), int64(len(base)), sinkBase, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(base) error: %v", err)
	}
	basePlain := sinkBase.Files["AAA.TXT"]

	part1 := []byte("CAZIPXP raw chunk #1 (flag=3) ")
	part2 := []byte("and final raw chunk #2 (flag=2)!")
	want := append(append(append([]byte(nil), basePlain...), part1...), part2...)

	makeChunkRec := func(n, flag int) []byte {
		var rec [cazXPChunkRecSz]byte
		copy(rec[:], formatInt(n)+" "+formatInt(flag))
		return rec[:]
	}

	var arc bytes.Buffer
	// Update the member's ASCII origSize field in the header from len(basePlain) to len(want).
	hdrPatched := bytes.Replace(base, []byte(" "+formatInt(len(basePlain))+" "), []byte(" "+formatInt(len(want))+" "), 1)
	arc.Write(hdrPatched)
	arc.Write(makeChunkRec(len(part1), 3))
	arc.Write(part1)
	arc.Write(makeChunkRec(len(part2), 2))
	arc.Write(part2)

	raw := arc.Bytes()
	r := bytes.NewReader(raw)
	if pr := f.Probe(r, int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(raw chunks) = %+v, want ConfidenceExact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(raw chunks) error: %v", err)
	}
	if !bytes.Equal(sink.Files["AAA.TXT"], want) {
		t.Fatalf("raw chunks mismatch: got len=%d, want len=%d", len(sink.Files["AAA.TXT"]), len(want))
	}
}

func formatInt(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
