package bar

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
	dirs  map[string]bool
}

func newMemSink() *memSink {
	return &memSink{files: make(map[string][]byte), dirs: make(map[string]bool)}
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	if e.IsDir {
		m.dirs[e.Name] = true
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

func writeBarChecksum(blk []byte) {
	for i := 48; i < 56; i++ {
		blk[i] = ' '
	}
	var sum int
	for _, b := range blk {
		sum += int(b)
	}
	copy(blk[48:56], fmt.Sprintf("%06o\x00 ", sum))
}

func buildTestBar(t *testing.T, compressed bool, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer

	// Block 0: volume header
	var vhdr [512]byte
	copy(vhdr[0:8], "0000000\x00")
	copy(vhdr[8:16], "0000000\x00")
	copy(vhdr[16:24], "0000000\x00")
	copy(vhdr[24:36], "00000000000\x00")
	copy(vhdr[36:48], fmt.Sprintf("%011o\x00", 1700000000))
	copy(vhdr[56:64], "0000000\x00")
	vhdr[65] = 'V'
	copy(vhdr[67:71], "1\x00\x00\x00")
	if compressed {
		vhdr[71] = '1'
	} else {
		vhdr[71] = '0'
	}
	copy(vhdr[72:84], "0101000090\x00")
	writeBarChecksum(vhdr[:])
	buf.Write(vhdr[:])

	for name, data := range files {
		var fhdr [512]byte
		copy(fhdr[0:8], " 100644\x00")
		copy(fhdr[8:16], "0001000\x00")
		copy(fhdr[16:24], "0001000\x00")
		copy(fhdr[24:36], fmt.Sprintf("%011o\x00", len(data)))
		copy(fhdr[36:48], fmt.Sprintf("%011o\x00", 1700000000))
		copy(fhdr[56:64], "0000000\x00")
		fhdr[64] = '0'
		copy(fhdr[84:], name+"\x00")
		writeBarChecksum(fhdr[:])
		buf.Write(fhdr[:])
		buf.Write(data)
		if rem := len(data) % 512; rem != 0 {
			buf.Write(make([]byte, 512-rem))
		}
	}

	// Trailing zero block
	buf.Write(make([]byte, 512))
	return buf.Bytes()
}

func TestSunBarRoundTrip(t *testing.T) {
	want := map[string][]byte{
		"hello.txt":    []byte("Hello SunOS 4 BAR!\n"),
		"sub/deep.txt": []byte("Nested directory file inside SunOS BAR.\n"),
	}
	raw := buildTestBar(t, false, want)

	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v, want ConfidenceExact", pr.Confidence)
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("List len = %d, want 2", len(entries))
	}

	sink := newMemSink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	for name, body := range want {
		if !bytes.Equal(sink.files[name], body) {
			t.Errorf("file %s mismatch: got %q, want %q", name, sink.files[name], body)
		}
	}
}

func TestSunBarRejectInvalid(t *testing.T) {
	f := &Format{}
	if pr := f.Probe(bytes.NewReader([]byte("not a bar")), 9); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("unexpected match on garbage: %+v", pr)
	}
	raw := buildTestBar(t, false, map[string][]byte{"a.txt": []byte("abc")})
	raw[48] = '9' // corrupt checksum
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("unexpected match with corrupt checksum: %+v", pr)
	}
}
