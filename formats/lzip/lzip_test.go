package lzip

import (
	"bytes"
	"encoding/base64"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

// Real test vectors produced by GNU lzip 1.26.
const (
	fixtureSingleB64 = "TFpJUAEMACQZSZhvEBWITIn8mZl1NRlpn17XoLJxIeWkQ5VkbSS/OFW0SfT4iFp3q4noh7FejyzNsY3/+5zQAGG9WoQvAAAAAAAAAFQAAAAAAAAA"
	fixtureMultiB64  = "TFpJUAEMACgYSkdsmpQJ+1v///9nGAAAPnYf8AcAAAAAAAAALAAAAAAAAABMWklQAQwAKBhKR2yamNYyu////2cYAABrFTWsBwAAAAAAAAAsAAAAAAAAAA=="
	fixtureTarLzB64  = "TFpJUAHOADQZSe6N8LrI/5v/8gxprxHrZ8+34qQkRUunp66qDh0UnHZh+ds3n6Lw6lwfj9DEyOAX5//eIk3+uVKryqW90WZLJYxsJbGn2bhds9cs/qsnuPLD6cEKEubSuQ3tOAPRml9hYRegpun0AdKzDpggklo66nrONwjJcqHEqis1Pu8wqyO6DmdpodXxGC+z9S005wMb//8CWX4AbmtRUQAoAAAAAAAAswAAAAAAAAA="
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	if e.IsDir {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("b64 decode: %v", err)
	}
	return b
}

func TestLzipSingleMember(t *testing.T) {
	raw := mustB64(t, fixtureSingleB64)
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "lzip" {
		t.Fatalf("Probe = %+v, want Exact/lzip", pr)
	}
	sink := &memSink{files: map[string][]byte{}}
	opts := format.ExtractOptions{OriginalName: "hello.txt.lz"}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, opts); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	want := "Hello from GNU lzip 1.26!\nSecond line of text.\n"
	if string(sink.files["hello.txt"]) != want {
		t.Fatalf("got %q, want %q", sink.files["hello.txt"], want)
	}
}

func TestLzipMultiMember(t *testing.T) {
	raw := mustB64(t, fixtureMultiB64)
	f := &Format{}
	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{OriginalName: "multi.lz"}); err != nil {
		t.Fatalf("Extract multi: %v", err)
	}
	if string(sink.files["multi"]) != "Part A Part B!" {
		t.Fatalf("got %q, want %q", sink.files["multi"], "Part A Part B!")
	}
}

func TestLzipTarCompound(t *testing.T) {
	raw := mustB64(t, fixtureTarLzB64)
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "tar.lz" {
		t.Fatalf("Probe = %+v, want Exact/tar.lz", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("List len = %d, want 2", len(entries))
	}
	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract tar.lz: %v", err)
	}
	if string(sink.files["hello.txt"]) != "hello tar.lz\n" {
		t.Errorf("hello.txt = %q", sink.files["hello.txt"])
	}
	if string(sink.files["sub/deep.txt"]) != "nested file\n" {
		t.Errorf("sub/deep.txt = %q", sink.files["sub/deep.txt"])
	}
}

func TestLzipCorruptCRC(t *testing.T) {
	raw := mustB64(t, fixtureSingleB64)
	raw[len(raw)-20] ^= 0xFF // flip CRC byte
	f := &Format{}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), &memSink{files: map[string][]byte{}}, format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC mismatch error, got nil")
	}
}
