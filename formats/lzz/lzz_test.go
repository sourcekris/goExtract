package lzz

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
	lzzGoldenB64 = "H4sIAOUf1GEC/+NIdM7ITE3zVWZgYGZgYGAB4nOrVEIUgHTTAm1fRgMGCIAzBhKw0MDM6wkOsQCKPPdsBQEAAA=="
	lzzAAAB64    = "H4sIAAAAAAAA/+JIdM7ITE3zVWZgOMHAwCDAwMDgzzIrVoGBgWGG7W4NRgMGCGB3dHTUC4kIYRhIwEIDMzmj/7P/////f8gvNWYX/hXMgAAAAP//JSwoHREBAAA="
	lzzBigB64    = "H4sIAAAAAAAA/+JIdM7ITE3zVWZgUDBlYKhjYmDwZ5kVq8DAwDBvq+pnRgMGCGB38nTXC4kIYRhIwEIDM6cnHGbIcT2ze9//dPb7atsSTp2x5J292aE9uOU2e+2lOkVlpmsv6tvcFD1W9PhlZxu9TX9SfL3rqdM53v9H1E4qPf6hvmWie8mm6Ep39ZaZn1/M3cAh0+cnLLVysTdHB4Pb7QA1t3OKahJz22YklRil+PQEtil2Jk1J9Zgk4SbJoyq8eM9iocWBbc6dRzSmLAxIMjyVqjFFosdI0kvV7RgPj6r6sQnuqsdALGwkD0+/n4SGwRQNw6SEAwELj3Q2Mju3CamxSUgkzEhM6mz8nNHJyNYmoTZDIimhMbG904cnyeJwIp/wDIkjBec7hA9L8BXMOHxErc1Q5qEBQnaixAQJTFGQnrbDbioSetj0gGSPdgg7YzdxmkT97gaeLQES37Db92h9QMObmQaGnQ952i18EpOQXaav4MHDk5/v4cGTZcguJHS4rfy9iiePxL09k9UNkyr+OYgk/FZEdaOFAnOSQluSBUTOgedIAQ97gQP7EQTLg+eMfAtToj1fR4NEx0MJvocNCBZzZ8PP/oCkG23MMHMQrH8OGgfeuDMaChw2lDnMKCOAYCkaNvzFpeubvxMjNrt+NAipM0gCAgAA///FjG+vfwMAAA=="
)

func TestLZZGoldenAndChiefLZ(t *testing.T) {
	f := &Format{}

	// Golden LZZ exercises LZA32.EXE's historical short-file (<= 67B) off-by-one quirk.
	gData := testutil.DecodeGzipBase64(t, lzzGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "ChiefLZ Single" {
		t.Fatalf("Probe(golden) = %+v, want Exact ChiefLZ Single", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "LZ" {
		t.Fatalf("golden '0' = %q, want LZ", string(sink.Files["0"]))
	}

	// Full ChiefLZ decompression + exact IEEE CRC-32.
	for _, tc := range []struct {
		name     string
		b64      string
		wantName string
		wantSize int
		wantSHA  string
	}{
		{"AAA", lzzAAAB64, "AAA.TXT", 200, "70d3bf8b"},
		{"BIG", lzzBigB64, "BIG.TXT", 13600, "def68033"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(data)
			entries, err := f.List(r, int64(len(data)), format.ExtractOptions{})
			if err != nil || len(entries) != 1 || entries[0].Name != tc.wantName || entries[0].Method != "ChiefLZ" {
				t.Fatalf("List = (%+v, %v)", entries, err)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract error: %v", err)
			}
			got := sink.Files[tc.wantName]
			if len(got) != tc.wantSize {
				t.Fatalf("len = %d, want %d", len(got), tc.wantSize)
			}
			h := sha256.Sum256(got)
			if hex.EncodeToString(h[:4]) != tc.wantSHA {
				t.Fatalf("sha256 = %s, want %s", hex.EncodeToString(h[:4]), tc.wantSHA)
			}
		})
	}
}

func TestLZZStoreMethod(t *testing.T) {
	f := &Format{}
	payload := []byte("Stored ChiefLZ single-file payload")
	hdr := make([]byte, lzzHeaderSize)
	copy(hdr[:9], lzzMagic[:])
	binary.LittleEndian.PutUint32(hdr[0x0B:0x0F], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[0x1B:0x1F], crc32.ChecksumIEEE(payload))
	name := "STORED.TXT"
	hdr[lzzNameOffset] = byte(len(name))
	copy(hdr[lzzNameOffset+1:], name)
	hdr[lzzMethodOffset] = lzzMethodStore
	data := append(hdr, payload...)

	r := bytes.NewReader(data)
	if pr := f.Probe(r, int64(len(data))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(store) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(store) error: %v", err)
	}
	if !bytes.Equal(sink.Files[name], payload) {
		t.Fatalf("store output = %q, want %q", sink.Files[name], payload)
	}
}

func TestLZZCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	for _, b64 := range []string{lzzGoldenB64, lzzAAAB64} {
		data := testutil.DecodeGzipBase64(t, b64)
		corruptCRC := append([]byte(nil), data...)
		corruptCRC[0x1B] ^= 0xFF
		corruptCRC[0x1C] ^= 0xAA
		if err := f.Extract(bytes.NewReader(corruptCRC), int64(len(corruptCRC)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
			t.Fatalf("expected CRC-32 error on corrupted header CRC")
		}
	}

	data := testutil.DecodeGzipBase64(t, lzzAAAB64)
	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
